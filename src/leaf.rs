//! Leafnode connections: spoke servers dial a hub and exchange a compact
//! protocol — `LS+`/`LS-` for interest and `LMSG`/`HMSG` for messages.
//! Unlike routes, leaf frames carry NO account (the connection is bound to
//! one account, `$G` by default via CONNECT's `remote_account`) and NO sid.
//!
//! Wire protocol (verified against Go nats-server sources, leafnode.go):
//!
//! * Hub (accept side) sends `INFO {...}` immediately on TCP accept. The
//!   JSON must carry a non-zero `client_id` and a `leafnode_urls` array or
//!   Go leaves close with "attempted to connect to wrong port".
//! * The leaf sends `CONNECT {...}` (never an INFO; Go's accept side
//!   "receives only the CONNECT protocol, and no INFO"). `lang` must be
//!   absent — Go uses it to detect clients hitting the leafnode port.
//! * Both sides then exchange their full interest graph as `LS+` lines and
//!   keep it current incrementally. The hub includes a `$LDS.<rand>`
//!   loop-detection subject; if it comes back via `LS+`, the link loops.
//! * `LS+ <subject> [queue weight]`, `LS- <subject> [queue]`
//! * `LMSG <subject> [reply] <size>` or with queue guidance
//!   `LMSG <subject> + <reply> <q...> <size>` / `LMSG <subject> | <q...> <size>`
//! * `HMSG` mirrors `LMSG` with two trailing sizes `<hdr> <total>`; used
//!   only when the peer's CONNECT/INFO advertised `headers: true`.
//! * `PING`/`PONG` like clients and routes.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify};

use crate::opts::GLOBAL_ACCOUNT;
use crate::route::RouteInterest;
use crate::s2frame::{
    announce_mode, level_for, needs_compression, resolve_auto, select_compression_mode, S2Reader,
    S2Writer,
};
use crate::server::{Server, OUT_QUEUE};
use crate::sublist::{subject_is_valid, Sublist, Subscription};

/// Delay between outbound leaf (re)connect attempts.
const REDIAL_DELAY: Duration = Duration::from_secs(2);
/// Go's DEFAULT_LEAFNODE_PORT — remotes without a port get it appended
/// (opts.go: "Set baseline connect port for remotes").
const DEFAULT_LEAFNODE_PORT: u16 = 7422;
/// Keepalive interval for leaf connections.
const PING_INTERVAL: Duration = Duration::from_secs(30);
/// Upper bound for one coalesced leaf-writer flush (4 MiB).
const MAX_LEAF_WRITE_BATCH: usize = 4 * 1024 * 1024;
/// Longest control line accepted from a leaf peer.
const MAX_LEAF_LINE: usize = 32 * 1024;
/// Go's maxQueueWeight: LS+ weights saturate here.
const MAX_QUEUE_WEIGHT: u64 = 999_999_999;
/// Go's leafNodeLoopDetectionSubjectPrefix.
const LDS_PREFIX: &str = "$LDS.";

// ---------------------------------------------------------------------------
// Compression negotiation lives in crate::s2frame (shared with routes).
// The handshake sequencing (plaintext INFO#2 from the soliciting side,
// compressed INFO#2 from the accepting side) mirrors Go's
// negotiateLeafCompression, leafnode.go.
// ---------------------------------------------------------------------------

/// An s2-compressed leaf stream: the base stream is split and each half
/// gets its framing codec. Constructed once the INFO#2 exchange decided
/// on compression; steady_leaf sees it as an ordinary stream.
struct CompressedStream<S> {
    rd: S2Reader<tokio::io::ReadHalf<S>>,
    wr: S2Writer<tokio::io::WriteHalf<S>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for CompressedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().rd).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CompressedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.get_mut().wr).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.get_mut().wr).poll_flush(cx)
    }
    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.get_mut().wr).poll_shutdown(cx)
    }
}

/// One established leafnode connection.
pub struct Leaf {
    pub id: u64,
    /// Remote server name from CONNECT (accept) or INFO (solicit).
    pub remote_name: String,
    /// Peer advertised `headers: true` — it accepts HMSG frames.
    pub peer_headers: bool,
    /// Account this leaf is bound to (CONNECT `remote_account`, default $G).
    pub account: String,
    /// Loop-detection subject we advertised to this leaf. If it arrives
    /// back as an `LS+`, the topology loops and the link is closed.
    pub lds: String,
    /// Peer TCP address for /leafz.
    pub peer_ip: String,
    pub peer_port: u16,
    /// WE dialed this leaf (Go: isSpokeLeafNode — /leafz `is_spoke`).
    pub is_spoke: bool,
    /// The link runs over websocket (Go: LeafInfo `websocket` — /leafz).
    pub is_ws: bool,
    /// Negotiated compression mode for /leafz ("" when plain).
    pub compression: String,
    /// Per-conn message counters (Go's c.inMsgs/outMsgs — /leafz fields;
    /// messages only, never LS±/PING control frames).
    pub in_msgs: std::sync::atomic::AtomicU64,
    pub out_msgs: std::sync::atomic::AtomicU64,
    pub in_bytes: std::sync::atomic::AtomicU64,
    pub out_bytes: std::sync::atomic::AtomicU64,
    tx: mpsc::Sender<Bytes>,
    /// Interest advertised by the leaf for its bound account.
    interest: RwLock<Sublist>,
    /// Key (`subject` or `subject\x00queue`) -> subscription, so `LS-` and
    /// disconnect cleanup can find what to remove and with what weight.
    remote_subs: RwLock<HashMap<String, Subscription>>,
}

impl Leaf {
    #[allow(clippy::too_many_arguments)]
    fn new(
        id: u64,
        remote_name: String,
        peer_headers: bool,
        account: String,
        lds: String,
        peer: std::net::SocketAddr,
        is_spoke: bool,
        is_ws: bool,
        compression: String,
        tx: mpsc::Sender<Bytes>,
    ) -> Self {
        Self {
            id,
            remote_name,
            peer_headers,
            account,
            lds,
            peer_ip: peer.ip().to_string(),
            peer_port: peer.port(),
            is_spoke,
            is_ws,
            compression,
            in_msgs: std::sync::atomic::AtomicU64::new(0),
            out_msgs: std::sync::atomic::AtomicU64::new(0),
            in_bytes: std::sync::atomic::AtomicU64::new(0),
            out_bytes: std::sync::atomic::AtomicU64::new(0),
            tx,
            interest: RwLock::new(Sublist::default()),
            remote_subs: RwLock::new(HashMap::new()),
        }
    }

    /// Count a received leaf message (LMSG/HMSG payload+headers bytes).
    pub fn note_in(&self, bytes: u64) {
        use std::sync::atomic::Ordering;
        self.in_msgs.fetch_add(1, Ordering::Relaxed);
        self.in_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Count a sent leaf message frame.
    pub fn note_out(&self, bytes: u64) {
        use std::sync::atomic::Ordering;
        self.out_msgs.fetch_add(1, Ordering::Relaxed);
        self.out_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Number of subscriptions this leaf advertised (Go: len(ln.subs)).
    pub fn sub_count(&self) -> usize {
        self.remote_subs.read().unwrap().len()
    }

    /// The advertised subjects (for /leafz?subs=1; queue members show as
    /// `subject queue`, mirroring the interest keys).
    pub fn subscription_list(&self) -> Vec<String> {
        self.remote_subs
            .read()
            .unwrap()
            .values()
            .map(|s| match &s.queue {
                Some(q) => format!("{} {}", s.subject, q),
                None => s.subject.clone(),
            })
            .collect()
    }

    /// Detailed interest for a concrete subject (plain + queue weights).
    pub fn match_interest(&self, subject: &str) -> RouteInterest {
        let interest = self.interest.read().unwrap();
        let m = interest.match_subject(subject);
        let has_plain = !m.plain.is_empty();
        let mut agg: HashMap<String, u64> = HashMap::new();
        for (qname, subs) in &m.queues {
            let w: u64 = subs.iter().map(|s| s.weight).sum();
            *agg.entry(qname.clone()).or_insert(0) += w;
        }
        RouteInterest {
            has_plain,
            queues: agg.into_iter().collect(),
        }
    }

    /// Does this leaf have a queue group of this name matching the subject?
    pub fn has_queue(&self, subject: &str, queue: &str) -> bool {
        let interest = self.interest.read().unwrap();
        let m = interest.match_subject(subject);
        m.queues.contains_key(queue)
    }

    /// Queue a frame for the peer. Returns false on a slow/dead leaf.
    pub fn send(&self, frame: Bytes) -> bool {
        match self.tx.try_send(frame) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::warn!(leaf = self.id, "slow leafnode, dropping frame");
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    /// Record advertised interest. Re-advertisement of the same key updates
    /// the weight. Returns the NET delta (new_weight - old_weight) so the
    /// caller can propagate the change to routes and other leaves.
    pub fn apply_ls_plus(&self, subject: String, queue: Option<String>, weight: u64) -> i64 {
        if !subject_is_valid(&subject) {
            return 0;
        }
        let w = weight.clamp(1, MAX_QUEUE_WEIGHT);
        let key = leaf_sub_key(&subject, queue.as_deref());
        // Lock order: remote_subs -> interest (never the reverse).
        let mut remote = self.remote_subs.write().unwrap();
        let old = remote.remove(&key);
        if let Some(old) = &old {
            self.interest.write().unwrap().remove(&old.subject, 0, &key);
        }
        let mut sub = Subscription::new(0, key.clone(), subject, queue);
        sub.weight = w;
        let mut interest = self.interest.write().unwrap();
        if interest.insert(sub.clone()).is_ok() {
            remote.insert(key, sub);
        }
        w as i64 - old.map(|o| o.weight as i64).unwrap_or(0)
    }

    /// Remove advertised interest. Returns the removed weight (0 if the key
    /// was unknown — Go likewise ignores unmatched LS-).
    pub fn apply_ls_minus(&self, subject: &str, queue: Option<&str>) -> u64 {
        let key = leaf_sub_key(subject, queue);
        let old = self.remote_subs.write().unwrap().remove(&key);
        if let Some(old) = old {
            self.interest.write().unwrap().remove(&old.subject, 0, &key);
            old.weight
        } else {
            0
        }
    }

    /// Snapshot of all advertised interest as (subject, queue, weight) for
    /// disconnect cleanup.
    pub fn advertised(&self) -> Vec<(String, Option<String>, u64)> {
        self.remote_subs
            .read()
            .unwrap()
            .values()
            .map(|s| (s.subject.clone(), s.queue.clone(), s.weight))
            .collect()
    }
}

fn leaf_sub_key(subject: &str, queue: Option<&str>) -> String {
    match queue {
        Some(q) => format!("{}\u{0}{}", subject, q),
        None => subject.to_string(),
    }
}

/// Start the leafnode subsystem: accept inbound leaves (if a leafnode port
/// is configured) and dial every configured remote hub.
pub async fn start(server: Arc<Server>) -> std::io::Result<()> {
    if let Some(lport) = server.opts.leaf_listen {
        let addr = format!("{}:{}", server.opts.host, lport);
        let listener = TcpListener::bind(&addr).await?;
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            let _ = accept_leaves(srv, listener).await;
        });
        tracing::info!(%addr, "leafnode listener started");
    }
    for url in &server.opts.leaf_remotes {
        // Websocket remotes (B35): ws:// / wss:// dial through the ws
        // upgrade handshake instead of the raw leaf protocol. Checked
        // FIRST — split_leaf_url would otherwise misread "ws://host:port"
        // as a bare host:port authority.
        if let Some(target) = parse_ws_leaf_url(url) {
            let auth = resolve_spoke_auth(&server.opts, target.creds.clone())
                .unwrap_or_else(|e| panic!("invalid leafnode credentials for {}: {}", url, e));
            let srv = Arc::clone(&server);
            tokio::spawn(async move {
                dial_loop_ws(srv, target, auth).await;
            });
            continue;
        }
        let (addr, url_creds) = match split_leaf_url(url) {
            Some(a) => a,
            None => {
                tracing::error!(leaf = %url, "invalid leafnode remote URL, skipping");
                continue;
            }
        };
        // Per-remote credentials: URL user:pass wins, else the global
        // --leaf-creds / --leaf-nkey-seed (resolved once; errors are fatal
        // at startup like every other credential problem).
        let auth = resolve_spoke_auth(&server.opts, url_creds)
            .unwrap_or_else(|e| panic!("invalid leafnode credentials for {}: {}", url, e));
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            dial_loop(srv, addr, auth).await;
        });
    }
    Ok(())
}

/// Strip a leafnode URL scheme (`nats-leaf://`, `leaf://`, `nats://`).
pub fn normalize_leaf_url(url: &str) -> Option<String> {
    split_leaf_url(url).map(|(addr, _)| addr)
}

/// Split a leafnode remote URL into `host:port` and optional `user:pass`
/// credentials (Go remote URLs accept `nats-leaf://user:pass@host:port`).
pub fn split_leaf_url(url: &str) -> Option<(String, Option<(String, String)>)> {
    let u = url.trim();
    let u = u
        .strip_prefix("nats-leaf://")
        .or_else(|| u.strip_prefix("leaf://"))
        .or_else(|| u.strip_prefix("nats://"))
        .unwrap_or(u);
    if u.is_empty() {
        return None;
    }
    // user:pass@host:port — credentials optional; userinfo must not appear
    // after the host part.
    let (creds, hostport) = match u.rsplit_once('@') {
        Some((userinfo, hp)) => {
            let (user, pass) = userinfo.split_once(':')?;
            if user.is_empty() {
                return None;
            }
            (Some((user.to_string(), pass.to_string())), hp)
        }
        None => (None, u),
    };
    if hostport.is_empty() {
        return None;
    }
    // Go (opts.go): leaf remotes without a port get DEFAULT_LEAFNODE_PORT.
    let hostport = if hostpart_has_port(hostport) {
        hostport.to_string()
    } else {
        format!("{}:{}", hostport, DEFAULT_LEAFNODE_PORT)
    };
    Some((hostport, creds))
}

fn hostpart_has_port(hp: &str) -> bool {
    match hp.rsplit_once(':') {
        Some((_, port)) => !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

/// A parsed `ws://` / `wss://` leafnode remote (B35; Go: remote URLs with
/// a websocket scheme → leafNodeSolicitWSConnection).
#[derive(Clone, Debug)]
pub struct WsLeafTarget {
    /// `host:port` to TCP-connect to (also the handshake Host header —
    /// Go's `req.Host = u.Host` excludes any userinfo).
    pub addr: String,
    /// Handshake request path: the URL path joined with "leafnode"
    /// (Go: `path.Join(userPath, "leafnode")`; default `/leafnode`).
    pub path: String,
    /// `wss://` — TLS wraps the TCP conn BEFORE the ws handshake
    /// (Go: `if !cfg.TLS && isWSSURL(u) { cfg.TLS = true }`).
    pub tls: bool,
    /// Optional `user:pass@` credentials for the spoke CONNECT.
    pub creds: Option<(String, String)>,
}

/// Parse a websocket leafnode remote URL. Go parity (parseLeafNodes +
/// leafNodeSolicitWSConnection): case-sensitive `ws://`/`wss://` prefix,
/// optional userinfo, portless hosts get Go's DEFAULT_LEAFNODE_PORT
/// (7422), and the request path is the user path joined with "leafnode"
/// ("/foo" → "/foo/leafnode", absent → "/leafnode"). Query strings are
/// dropped.
pub fn parse_ws_leaf_url(url: &str) -> Option<WsLeafTarget> {
    let u = url.trim();
    let (rest, tls) = if let Some(r) = u.strip_prefix("wss://") {
        (r, true)
    } else {
        (u.strip_prefix("ws://")?, false)
    };
    // user:pass@host:port — credentials optional; userinfo must not
    // appear after the host part (same rule as split_leaf_url).
    let (creds, rest) = match rest.rsplit_once('@') {
        Some((userinfo, r)) => {
            let (user, pass) = userinfo.split_once(':')?;
            if user.is_empty() {
                return None;
            }
            (Some((user.to_string(), pass.to_string())), r)
        }
        None => (None, rest),
    };
    // host:port[/path][?query]
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (hostport, tail) = rest.split_at(end);
    if hostport.is_empty() || hostport.starts_with(':') {
        return None;
    }
    // Go (opts.go) applies the baseline remote port to ws URLs too.
    let addr = if hostpart_has_port(hostport) {
        hostport.to_string()
    } else {
        format!("{}:{}", hostport, DEFAULT_LEAFNODE_PORT)
    };
    let raw_path = tail.split('?').next().unwrap_or("");
    let joined = raw_path.trim_matches('/');
    let path = if joined.is_empty() {
        "/leafnode".to_string()
    } else {
        format!("/{}/leafnode", joined)
    };
    Some(WsLeafTarget {
        addr,
        path,
        tls,
        creds,
    })
}

/// Credentials a soliciting leaf presents in its CONNECT.
#[derive(Clone, Debug)]
pub enum SpokeAuth {
    None,
    UserPass(String, String),
    /// nkey + signature over the hub's INFO nonce.
    Nkey {
        pubkey: String,
        seed: [u8; 32],
    },
    /// user JWT + signature over the hub's INFO nonce (.creds file).
    Creds {
        jwt: String,
        seed: [u8; 32],
    },
}

/// Resolve spoke credentials: URL user:pass first, then --leaf-creds, then
/// --leaf-nkey-seed (inline "S..." or a file path), else no credentials.
pub fn resolve_spoke_auth(
    opts: &crate::opts::Options,
    url_creds: Option<(String, String)>,
) -> Result<SpokeAuth, String> {
    if let Some((u, p)) = url_creds {
        return Ok(SpokeAuth::UserPass(u, p));
    }
    if let Some(path) = &opts.leaf_creds {
        let (jwt, seed) = parse_creds_file(path)?;
        return Ok(SpokeAuth::Creds { jwt, seed });
    }
    if let Some(spec) = &opts.leaf_nkey_seed {
        let seed_str = if spec.trim_start().starts_with('S') && !spec.contains('\n') {
            spec.trim().to_string()
        } else {
            std::fs::read_to_string(spec)
                .map_err(|e| format!("cannot read seed file {}: {}", spec, e))?
                .trim()
                .to_string()
        };
        let seed = crate::nkeys::decode_seed(&seed_str)?;
        let pubkey = crate::nkeys::pubkey_from_seed(&seed)?;
        return Ok(SpokeAuth::Nkey { pubkey, seed });
    }
    Ok(SpokeAuth::None)
}

/// Parse a NATS `.creds` file: the user JWT between the
/// `BEGIN NATS USER JWT` markers and the seed between
/// `BEGIN USER NKEY SEED` markers (Go's credsRe equivalent).
pub fn parse_creds_file(path: &str) -> Result<(String, [u8; 32]), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {}", path, e))?;
    let grab = |begin: &str| -> Option<String> {
        let mut hit = false;
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with("-----BEGIN") && t.contains(begin) {
                hit = true;
                continue;
            }
            if hit {
                if t.starts_with("-----END") || t.is_empty() && false {
                    return None;
                }
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
        None
    };
    let jwt = grab("NATS USER JWT").ok_or("no user JWT block in creds file")?;
    let seed_str = grab("USER NKEY SEED").ok_or("no NKEY seed block in creds file")?;
    let seed = crate::nkeys::decode_seed(&seed_str)?;
    Ok((jwt, seed))
}

/// Outbound leaf: connect to a remote hub, serve until it drops, retry.
pub async fn dial_loop(server: Arc<Server>, addr: String, auth: SpokeAuth) {
    loop {
        match TcpStream::connect(&addr).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                tracing::info!(%addr, "leafnode connected (outbound)");
                if let Err(e) =
                    handle_leaf_dial(Arc::clone(&server), stream, &addr, auth.clone()).await
                {
                    tracing::warn!(%addr, error = %e, "leafnode closed");
                }
            }
            Err(e) => {
                tracing::debug!(%addr, error = %e, "leafnode dial failed, retrying");
            }
        }
        tokio::time::sleep(REDIAL_DELAY).await;
    }
}

/// Outbound WEBSOCKET leaf (B35; Go: leafNodeSolicitWSConnection):
/// TCP connect → (wss: TLS first) → ws upgrade handshake on the
/// `/leafnode` path → the ordinary spoke handshake over the ws stream.
/// Retries forever like the plain dial loop.
pub async fn dial_loop_ws(server: Arc<Server>, target: WsLeafTarget, auth: SpokeAuth) {
    loop {
        match TcpStream::connect(&target.addr).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                let peer = stream
                    .peer_addr()
                    .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap());
                let res = if target.tls {
                    ws_leaf_establish_tls(&server, stream, &target, peer, auth.clone()).await
                } else {
                    ws_leaf_establish(&server, stream, &target, peer, auth.clone()).await
                };
                if let Err(e) = res {
                    tracing::warn!(addr = %target.addr, error = %e, "websocket leafnode closed");
                }
            }
            Err(e) => {
                tracing::debug!(addr = %target.addr, error = %e, "websocket leafnode dial failed, retrying");
            }
        }
        tokio::time::sleep(REDIAL_DELAY).await;
    }
}

/// wss:// variant: TLS wraps the TCP conn BEFORE the ws handshake (Go
/// forces `cfg.TLS = true` for wss URLs). DIVERGENCE from Go: Go trusts
/// the system CA store for the hub's certificate; we reuse the leafnode
/// TLS client configuration (--leaf-tls-ca / --leaf-tls-cert/key), so
/// wss remotes require it to be present.
async fn ws_leaf_establish_tls(
    server: &Arc<Server>,
    stream: TcpStream,
    target: &WsLeafTarget,
    peer: std::net::SocketAddr,
    auth: SpokeAuth,
) -> Result<(), String> {
    let conn = server.leaf_tls_connector.as_ref().ok_or(
        "wss:// leafnode remote requires leafnode TLS client configuration (--leaf-tls-ca or --leaf-tls-cert/key)",
    )?;
    let host = target.addr.split(':').next().unwrap_or("localhost");
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .or_else(|_| rustls::pki_types::ServerName::try_from("localhost".to_string()))
        .expect("localhost is a valid server name");
    let tls = conn
        .connect(name, stream)
        .await
        .map_err(|e| format!("wss TLS handshake failed: {}", e))?;
    ws_leaf_establish(server, tls, target, peer, auth).await
}

/// Run the ws upgrade handshake (Go's leafNodeSolicitWSConnection
/// request + response validation live in websocket::dial_ws), wrap the
/// conn as a client-mode WsStream, then hand it to the generic spoke
/// handshake with the over-ws flags.
async fn ws_leaf_establish<S>(
    server: &Arc<Server>,
    mut stream: S,
    target: &WsLeafTarget,
    peer: std::net::SocketAddr,
    auth: SpokeAuth,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let res = crate::websocket::dial_ws(
        &mut stream,
        &target.addr,
        &target.path,
        server.opts.leaf_ws_compression,
        server.opts.leaf_ws_no_masking,
    )
    .await?;
    tracing::info!(
        addr = %target.addr,
        tls = target.tls,
        compress = res.compress,
        "leafnode connected (outbound websocket)"
    );
    let ws = crate::websocket::WsStream::new_client(
        stream,
        res.compress,
        res.mask_write,
        server.opts.max_payload,
        res.pre,
        crate::websocket::WsCloseHint::new(),
    );
    handle_leaf_dial_generic(
        Arc::clone(server),
        ws,
        peer,
        &target.addr,
        auth,
        true,
        res.compress,
    )
    .await
}

pub async fn accept_leaves(server: Arc<Server>, listener: TcpListener) -> std::io::Result<()> {
    let local = listener.local_addr()?;
    tracing::info!(%local, "listening for leafnode connections");
    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let srv = Arc::clone(&server);
        // Advertise our real bound address so Go leaves accept the INFO
        // (they require a reachable leafnode_urls entry).
        let adv_host = match local.ip() {
            std::net::IpAddr::V4(ip) if ip.is_unspecified() => "127.0.0.1".to_string(),
            std::net::IpAddr::V6(ip) if ip.is_unspecified() => "[::1]".to_string(),
            ip => ip.to_string(),
        };
        let adv = format!("nats-leaf://{}:{}", adv_host, local.port());
        tracing::debug!(%peer, "inbound leafnode connection");
        tokio::spawn(async move {
            if let Err(e) = handle_leaf_accept(srv, stream, adv).await {
                tracing::debug!(%peer, error = %e, "leafnode closed");
            }
        });
    }
}

/// Hub side: send plaintext INFO (carrying `tls_required` when leafnode
/// TLS is configured), upgrade to TLS if so, then run the steady state.
/// Go parity: leafnode.go sends INFO via sendProtoNow BEFORE
/// doTLSServerHandshake — client-style upgrade, not route-style tunnel.
async fn handle_leaf_accept(
    server: Arc<Server>,
    mut stream: TcpStream,
    advertise_url: String,
) -> Result<(), String> {
    let start = Instant::now();
    let leaf_id = server.next_leaf_id();
    // Peer address for /leafz (captured before any TLS upgrade).
    let peer = stream
        .peer_addr()
        .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap());
    // Fresh per-connection nonce whenever any leaf credential check could
    // apply (token/user-pass, nkey list, or JWT operators), Go parity.
    let nonce = if hub_auth_active(&server.opts) {
        Some(crate::nkeys::generate_nonce())
    } else {
        None
    };
    let info_line = format!(
        "INFO {}\r\n",
        leaf_info_json(
            &server,
            leaf_id,
            &advertise_url,
            nonce.as_deref(),
            server.opts.leaf_compression.as_deref()
        )
    );
    stream
        .write_all(info_line.as_bytes())
        .await
        .map_err(|e| format!("cannot send leafnode INFO: {}", e))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("cannot flush leafnode INFO: {}", e))?;
    match &server.leaf_tls_acceptor {
        Some(acc) => match acc.accept(stream).await {
            Ok(tls) => {
                hub_handshake(
                    &server,
                    tls,
                    leaf_id,
                    peer,
                    &advertise_url,
                    nonce,
                    start,
                    false,
                )
                .await
            }
            Err(e) => Err(format!("leafnode TLS handshake failed: {}", e)),
        },
        None => {
            hub_handshake(
                &server,
                stream,
                leaf_id,
                peer,
                &advertise_url,
                nonce,
                start,
                false,
            )
            .await
        }
    }
}

/// The leafnode advertise URL derived from config (for leaf conns
/// accepted through the WEBSOCKET listener, where there is no leaf
/// TcpListener to read the bound address from — same wildcard rules as
/// accept_leaves).
pub(crate) fn ws_leaf_advertise_url(server: &Server) -> String {
    let port = server.opts.leaf_listen.unwrap_or(0);
    let h = server.opts.host.trim();
    let adv_host = if h.is_empty() || h == "0.0.0.0" {
        "127.0.0.1"
    } else if h == "::" || h == "[::]" {
        "[::1]"
    } else {
        h
    };
    format!("nats-leaf://{}:{}", adv_host, port)
}

/// Hub side for a leafnode-over-websocket conn (B34; Go: wsUpgrade kind
/// LEAF → createLeafNode with the ws wrapper). The INFO is the SAME as
/// the TCP path — Go sends its leaf INFO verbatim over ws, including
/// `tls_required` when leafnode TLS is configured — but NO in-frame TLS
/// upgrade ever runs on a websocket conn (Go: the server-side handshake
/// is gated on `!c.isWebsocket() && info.TLSRequired`, and Go's dial
/// side skips it symmetrically; the ws/wss listener is the encryption
/// boundary).
pub(crate) async fn handle_leaf_accept_ws<S>(
    server: Arc<Server>,
    mut stream: S,
    peer: std::net::SocketAddr,
    ws_compress: bool,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let start = Instant::now();
    let leaf_id = server.next_leaf_id();
    let advertise_url = ws_leaf_advertise_url(&server);
    let nonce = if hub_auth_active(&server.opts) {
        Some(crate::nkeys::generate_nonce())
    } else {
        None
    };
    // Go parity (createLeafNode): when permessage-deflate was negotiated
    // on the ws layer, the hub SUPPRESSES `compression` in its leaf INFO
    // so the spoke never proposes s2 on top of it ("otherwise an old
    // soliciting peer would honor the advertised mode, switch to S2, and
    // then wait forever").
    let compression = if ws_compress {
        None
    } else {
        server.opts.leaf_compression.as_deref()
    };
    let info_line = format!(
        "INFO {}\r\n",
        leaf_info_json(
            &server,
            leaf_id,
            &advertise_url,
            nonce.as_deref(),
            compression
        )
    );
    stream
        .write_all(info_line.as_bytes())
        .await
        .map_err(|e| format!("cannot send leafnode INFO: {}", e))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("cannot flush leafnode INFO: {}", e))?;
    hub_handshake(
        &server,
        stream,
        leaf_id,
        peer,
        &advertise_url,
        nonce,
        start,
        true,
    )
    .await
}

/// Hub side after INFO#1: the spoke either sends CONNECT (no compression)
/// or — when both sides asked for compression — a plaintext INFO#2 with
/// its announced mode. The hub then sends its OWN INFO#2 through the s2
/// writer (Go parity: the accept side creates the compression writer
/// before queueing INFO, so its INFO#2 travels compressed) and everything
/// afterwards is framed.
#[allow(clippy::too_many_arguments)]
async fn hub_handshake<S>(
    server: &Server,
    mut stream: S,
    leaf_id: u64,
    peer: std::net::SocketAddr,
    advertise_url: &str,
    nonce: Option<String>,
    start: Instant,
    over_ws: bool,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Peek the first line with a SCOPED BufReader (&mut stream) so the
    // plain no-compression path can hand the intact stream to steady_leaf.
    let (line, buf_leftover) = {
        let mut br = tokio::io::BufReader::new(&mut stream);
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(10), br.read_line(&mut line))
            .await
            .map_err(|_| "timed out waiting for leaf CONNECT".to_string())?
            .map_err(|e| format!("cannot read leaf CONNECT: {}", e))?;
        let leftover = br.buffer().to_vec();
        (line, leftover)
    };
    if line.is_empty() {
        return Err("leafnode closed before CONNECT".into());
    }
    if !line.starts_with("INFO ") {
        // Normal path: put the line back into the leftover so the steady
        // state parser sees the CONNECT.
        let mut leftover = line.into_bytes();
        leftover.extend_from_slice(&buf_leftover);
        return steady_leaf(
            server,
            stream,
            leaf_id,
            peer,
            None,
            leftover,
            SpokeAuth::None,
            nonce,
            None,
            over_ws,
        )
        .await;
    }
    // Spoke proposed compression with its INFO#2.
    let Some(mode) = server.opts.leaf_compression.as_deref() else {
        return Err("spoke sent INFO but leaf compression is not configured".into());
    };
    let info: serde_json::Value = serde_json::from_str(line["INFO ".len()..].trim())
        .map_err(|_| "bad spoke INFO json".to_string())?;
    let rcm = info
        .get("compression")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let selected = select_compression_mode(mode, rcm)?;
    let Some(sel) = selected.filter(|_| needs_compression(mode)) else {
        // Negotiated off: the accept side ignores the INFO (Go parity) and
        // keeps waiting for CONNECT on the plain stream.
        return steady_leaf(
            server,
            stream,
            leaf_id,
            peer,
            None,
            buf_leftover,
            SpokeAuth::None,
            nonce,
            None,
            over_ws,
        )
        .await;
    };
    let resolved = resolve_auto(&sel, start.elapsed());
    let (rd, wr) = tokio::io::split(stream);
    // The hub's INFO#2 travels COMPRESSED (Go parity: the accept side
    // creates the s2 writer before queueing the INFO).
    let mut cw = S2Writer::new(wr, level_for(&resolved));
    let info2 = format!(
        "INFO {}\r\n",
        leaf_info_json(
            server,
            leaf_id,
            advertise_url,
            nonce.as_deref(),
            Some(&announce_mode(mode, &resolved))
        )
    );
    cw.write_all(info2.as_bytes())
        .await
        .map_err(|e| format!("cannot send compressed INFO: {}", e))?;
    cw.flush()
        .await
        .map_err(|e| format!("cannot flush compressed INFO: {}", e))?;
    let cs = CompressedStream {
        rd: S2Reader::with_leftover(rd, buf_leftover),
        wr: cw,
    };
    tracing::info!(mode = %resolved, "leafnode compression enabled (hub)");
    steady_leaf(
        server,
        cs,
        leaf_id,
        peer,
        None,
        Vec::new(),
        SpokeAuth::None,
        nonce,
        Some(resolved),
        over_ws,
    )
    .await
}

/// Spoke side: read the hub's plaintext INFO, upgrade to TLS when it says
/// `tls_required`, then send CONNECT (inside the tunnel when upgraded).
async fn handle_leaf_dial(
    server: Arc<Server>,
    stream: TcpStream,
    addr: &str,
    auth: SpokeAuth,
) -> Result<(), String> {
    let peer = stream
        .peer_addr()
        .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap());
    handle_leaf_dial_generic(server, stream, peer, addr, auth, false, false).await
}

/// Transport-agnostic spoke side (B35: also used for ws leaf remotes,
/// where the stream is a WsStream). ws conns never do the in-frame
/// `tls_required` upgrade — Go: "In case of websocket, the TLS handshake
/// has been already done" (the ws/wss listener is the encryption
/// boundary). `ws_compress` says permessage-deflate was negotiated on
/// the ws layer; Go then never layers s2 compression on top.
#[allow(clippy::too_many_arguments)]
async fn handle_leaf_dial_generic<S>(
    server: Arc<Server>,
    stream: S,
    peer: std::net::SocketAddr,
    addr: &str,
    auth: SpokeAuth,
    over_ws: bool,
    ws_compress: bool,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let start = Instant::now();
    let leaf_id = server.next_leaf_id();
    let (rd, wr) = tokio::io::split(stream);
    let mut br = tokio::io::BufReader::new(rd);
    let mut info_line = String::new();
    tokio::time::timeout(Duration::from_secs(10), br.read_line(&mut info_line))
        .await
        .map_err(|_| "timed out waiting for hub INFO".to_string())?
        .map_err(|e| format!("cannot read hub INFO: {}", e))?;
    if !info_line.starts_with("INFO ") {
        return Err(format!("expected hub INFO, got: {}", info_line.trim()));
    }
    let info: serde_json::Value = serde_json::from_str(info_line["INFO ".len()..].trim())
        .map_err(|_| "bad hub INFO json".to_string())?;
    let leftover = br.buffer().to_vec();
    let rd = br.into_inner();
    let plain = rd.unsplit(wr);
    if !over_ws && info.get("tls_required").and_then(|t| t.as_bool()) == Some(true) {
        let conn = server
            .leaf_tls_connector
            .as_ref()
            .ok_or("hub requires leafnode TLS but --leaf-tls-cert/key are not configured")?;
        let host = addr.split(':').next().unwrap_or("localhost");
        let name = rustls::pki_types::ServerName::try_from(host.to_string())
            .or_else(|_| rustls::pki_types::ServerName::try_from("localhost".to_string()))
            .expect("localhost is a valid server name");
        match conn.connect(name, plain).await {
            Ok(tls) => {
                spoke_handshake(
                    &server,
                    tls,
                    leaf_id,
                    peer,
                    info,
                    leftover,
                    auth,
                    addr,
                    start,
                    ws_compress,
                    over_ws,
                )
                .await
            }
            Err(e) => Err(format!("leafnode TLS handshake failed: {}", e)),
        }
    } else {
        spoke_handshake(
            &server,
            plain,
            leaf_id,
            peer,
            info,
            leftover,
            auth,
            addr,
            start,
            ws_compress,
            over_ws,
        )
        .await
    }
}

/// Spoke side after the hub's INFO#1: when both sides want compression,
/// send our plaintext INFO#2 first (Go parity: the soliciting side
/// enqueues INFO BEFORE switching its writer), flush it, then switch both
/// directions to s2 framing and wait for the hub's compressed INFO#2 —
/// which becomes the hub_info the steady state uses (it re-carries the
/// auth nonce, exactly like Go's second INFO).
#[allow(clippy::too_many_arguments)]
async fn spoke_handshake<S>(
    server: &Server,
    stream: S,
    leaf_id: u64,
    peer: std::net::SocketAddr,
    info: serde_json::Value,
    leftover: Vec<u8>,
    auth: SpokeAuth,
    addr: &str,
    start: Instant,
    ws_compress: bool,
    over_ws: bool,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let configured = server.opts.leaf_compression.as_deref().unwrap_or("");
    // Go parity (negotiateLeafCompression): "If WebSocket compression is
    // already negotiated on this connection then we shouldn't layer S2
    // compression on top of it" — the mode is forced off for selection.
    let mode = if ws_compress { "" } else { configured };
    let rcm = info
        .get("compression")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let selected = if needs_compression(mode) {
        select_compression_mode(mode, rcm)?
    } else {
        None
    };
    let Some(sel) = selected else {
        // Go parity (processLeafnodeInfo), its exact state machine:
        // - CONFIGURED spoke (needsCompression): negotiateLeafCompression
        //   leaves c.leaf.compression empty when no s2 mode was selected
        //   → CONNECT OMITS compress_mode; the ws-deflate early-out is
        //   the exception, setting "off" ("we shouldn't layer S2 on top
        //   of it").
        // - UNCONFIGURED / off / not-supported spoke (Go's else branch):
        //   the claim mirrors the hub's INFO#1 — "not supported" when the
        //   field was absent, "off" when the hub advertised some mode.
        let cm = if needs_compression(configured) {
            if ws_compress {
                Some("off".to_string())
            } else {
                None
            }
        } else if rcm.is_empty() || configured == "not supported" {
            Some("not supported".to_string())
        } else {
            Some("off".to_string())
        };
        return steady_leaf(
            server,
            stream,
            leaf_id,
            peer,
            Some(info),
            leftover,
            auth,
            None,
            cm,
            over_ws,
        )
        .await;
    };
    let resolved = resolve_auto(&sel, start.elapsed());
    let (rd, mut wr) = tokio::io::split(stream);
    let info2 = format!(
        "INFO {}\r\n",
        leaf_info_json(
            server,
            leaf_id,
            addr,
            None,
            Some(&announce_mode(mode, &resolved))
        )
    );
    wr.write_all(info2.as_bytes())
        .await
        .map_err(|e| format!("cannot send INFO#2: {}", e))?;
    wr.flush()
        .await
        .map_err(|e| format!("cannot flush INFO#2: {}", e))?;
    let cw = S2Writer::new(wr, level_for(&resolved));
    let mut br = tokio::io::BufReader::new(S2Reader::with_leftover(rd, leftover));
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(10), br.read_line(&mut line))
        .await
        .map_err(|_| "timed out waiting for hub INFO#2".to_string())?
        .map_err(|e| format!("cannot read hub INFO#2: {}", e))?;
    if !line.starts_with("INFO ") {
        return Err(format!(
            "expected compressed hub INFO, got: {}",
            line.trim()
        ));
    }
    let hub2: serde_json::Value = serde_json::from_str(line["INFO ".len()..].trim())
        .map_err(|_| "bad hub INFO#2 json".to_string())?;
    let leftover2 = br.buffer().to_vec();
    let cr = br.into_inner();
    tracing::info!(mode = %resolved, "leafnode compression enabled (spoke)");
    steady_leaf(
        server,
        CompressedStream { rd: cr, wr: cw },
        leaf_id,
        peer,
        Some(hub2),
        leftover2,
        auth,
        None,
        Some(resolved),
        over_ws,
    )
    .await
}

/// Steady state of one leafnode connection. `hub_info` is Some on the
/// soliciting side (already read during the handshake): the leaf is
/// registered from it and CONNECT is sent first. On the accept side the
/// leaf registers when the spoke's CONNECT arrives; `hub_nonce` is the
/// challenge this hub sent in its INFO (None when no auth is configured).
#[allow(clippy::too_many_arguments)]
async fn steady_leaf<S>(
    server: &Server,
    stream: S,
    leaf_id: u64,
    peer: std::net::SocketAddr,
    hub_info: Option<serde_json::Value>,
    leftover: Vec<u8>,
    spoke_auth: SpokeAuth,
    hub_nonce: Option<String>,
    // Negotiated compression mode (Go's CONNECT `compress_mode`): Some
    // when this link runs inside s2 framing — the spoke echoes it in
    // CONNECT and the hub cross-checks the peer's claim against it.
    compress_mode: Option<String>,
    // The link runs over websocket (Go: /leafz `websocket` marker).
    over_ws: bool,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let did_solicit = hub_info.is_some();
    let (rd, wr) = tokio::io::split(stream);
    let mut reader = tokio::io::BufReader::new(rd);
    let (tx, rx) = mpsc::channel::<Bytes>(OUT_QUEUE);
    let writer = tokio::spawn(leaf_writer(wr, rx));
    // Wakes the heartbeat task on teardown so it drops its channel clone;
    // without this the writer (and the cleanup await) would hang until the
    // next 30s tick — and the connection would never close.
    let shutdown = Arc::new(Notify::new());

    let mut parser = LeafParser::default();
    let mut buf = vec![0u8; 64 * 1024];
    let mut leaf: Option<Arc<Leaf>> = None;
    let heartbeat_tx = tx.clone();

    // Soliciting side: speak CONNECT first — Go hubs reject any LS+ that
    // arrives before CONNECT ("Authorization Violation", leafnode.go) —
    // then register, which sends our LS+ snapshot.
    if let Some(v) = &hub_info {
        let hub_nonce = v.get("nonce").and_then(|n| n.as_str());
        let connect = format!(
            "CONNECT {}\r\n",
            leaf_connect_json(server, &spoke_auth, hub_nonce, compress_mode.as_deref())?
        );
        if tx.send(Bytes::from(connect)).await.is_err() {
            return Err("leafnode closed during handshake".into());
        }
        let name = v["server_name"]
            .as_str()
            .or_else(|| v["server_id"].as_str())
            .unwrap_or("hub")
            .to_string();
        leaf = Some(register_leaf(
            server,
            leaf_id,
            name,
            v["headers"].as_bool().unwrap_or(false),
            GLOBAL_ACCOUNT.to_string(),
            peer,
            true, // we dialed the hub (Go: isSpokeLeafNode)
            over_ws,
            compress_mode.clone(),
            &tx,
            &heartbeat_tx,
            Arc::clone(&shutdown),
        ));
    }

    // Bytes the handshake reader buffered past the INFO line.
    let mut initial: Vec<LeafCommand> = if leftover.is_empty() {
        Vec::new()
    } else {
        parser
            .parse(&leftover)
            .map_err(|e| format!("leafnode protocol error: {}", e))?
    };

    let result: Result<(), String> = async {
        loop {
            let cmds: Vec<LeafCommand> = if !initial.is_empty() {
                std::mem::take(&mut initial)
            } else {
                let n = match reader.read(&mut buf).await {
                    Ok(0) => return Err("leafnode EOF".into()),
                    Ok(n) => n,
                    Err(e) => return Err(format!("leafnode read error: {}", e)),
                };
                parser
                    .parse(&buf[..n])
                    .map_err(|e| format!("leafnode protocol error: {}", e))?
            };
            for cmd in cmds {
                match cmd {
                    LeafCommand::Info(_json) => {
                        // Soliciting side already registered from the INFO
                        // read during the handshake; later INFOs (hub async
                        // updates) are ignored in v0.
                        continue;
                    }
                    LeafCommand::Connect(json) => {
                        if leaf.is_some() || did_solicit {
                            continue; // later CONNECTs ignored (like Go)
                        }
                        let v: serde_json::Value = serde_json::from_str(&json)
                            .map_err(|_| "bad leafnode CONNECT json".to_string())?;
                        // Go rejects clients that hit the leafnode port by
                        // looking for "lang" (clients always send it).
                        if v.get("lang").is_some() {
                            send_err(&tx, "Client connected to leafnode port");
                            return Err("client connected to leafnode port".into());
                        }
                        if let Some(gw) = v.get("gateway").and_then(|g| g.as_str()) {
                            if !gw.is_empty() {
                                send_err(&tx, "Rejecting gateway connection on leafnode port");
                                return Err(format!("gateway {} on leafnode port", gw));
                            }
                        }
                        // Cluster name collision (Go: LeafNode Has Same Cluster Name).
                        if let Some(c) = v.get("cluster").and_then(|c| c.as_str()) {
                            if !c.is_empty() && c == server.opts.cluster_name {
                                send_err(&tx, "LeafNode Has Same Cluster Name");
                                return Err("leafnode has same cluster name".into());
                            }
                        }
                        // Go carries the negotiated mode in CONNECT's
                        // `compress_mode` (informational there). Cross-check
                        // it against this link's actual framing: a peer
                        // claiming compression on a plain link (or silence
                        // on a compressed one) is protocol confusion.
                        let peer_cm = v
                            .get("compress_mode")
                            .and_then(|c| c.as_str())
                            .unwrap_or("");
                        let peer_wants =
                            !peer_cm.is_empty() && peer_cm != "off" && peer_cm != "not supported";
                        if peer_wants != compress_mode.is_some() {
                            send_err(&tx, "Leafnode compression not supported");
                            return Err("leafnode compress_mode mismatch".into());
                        }
                        // Credential checks (token / user-pass / nkey+sig /
                        // jwt+sig over this connection's nonce), Go parity.
                        if let Err(e) = authenticate_leaf_connect(server, &v, hub_nonce.as_deref())
                        {
                            tracing::debug!(leaf = leaf_id, error = %e, "leafnode auth failed");
                            send_err(&tx, "Authorization Violation");
                            return Err(format!("leafnode authorization violation: {}", e));
                        }
                        let account = v
                            .get("remote_account")
                            .and_then(|a| a.as_str())
                            .filter(|a| !a.is_empty())
                            .unwrap_or(GLOBAL_ACCOUNT)
                            .to_string();
                        let name = v["name"]
                            .as_str()
                            .or_else(|| v["server_id"].as_str())
                            .unwrap_or("leaf")
                            .to_string();
                        // Go parity (processLeafConnect): the hub adopts
                        // the PEER's claimed mode — empty normalizes to
                        // "not supported" — not its own negotiated one
                        // (after a successful handshake they agree; a
                        // ws-deflate link whose spoke configured s2
                        // claims "off" per negotiateLeafCompression's
                        // early-out).
                        let leaf_cm = Some(if peer_cm.is_empty() {
                            "not supported".to_string()
                        } else {
                            peer_cm.to_string()
                        });
                        leaf = Some(register_leaf(
                            server,
                            leaf_id,
                            name,
                            v["headers"].as_bool().unwrap_or(false),
                            account,
                            peer,
                            false, // accepted conn: the spoke dialed US
                            over_ws,
                            leaf_cm,
                            &tx,
                            &heartbeat_tx,
                            Arc::clone(&shutdown),
                        ));
                    }
                    LeafCommand::LsPlus {
                        subject,
                        queue,
                        weight,
                    } => {
                        // Go parity: LS+ arriving before CONNECT is a
                        // protocol violation ("Authorization Violation").
                        let Some(l) = leaf.as_ref() else {
                            send_err(&tx, "Authorization Violation");
                            return Err("LS+ before leafnode handshake".into());
                        };
                        if subject == l.lds {
                            return Err("leafnode loop detected".into());
                        }
                        let delta = l.apply_ls_plus(subject.clone(), queue.clone(), weight);
                        if delta != 0 {
                            server.update_cluster_interest(
                                &l.account,
                                &subject,
                                queue.as_deref(),
                                delta,
                                Some(l.id),
                            );
                        }
                    }
                    LeafCommand::LsMinus { subject, queue } => {
                        let Some(l) = leaf.as_ref() else {
                            send_err(&tx, "Authorization Violation");
                            return Err("LS- before leafnode handshake".into());
                        };
                        let removed = l.apply_ls_minus(&subject, queue.as_deref());
                        if removed > 0 {
                            server.update_cluster_interest(
                                &l.account,
                                &subject,
                                queue.as_deref(),
                                -(removed as i64),
                                Some(l.id),
                            );
                        }
                    }
                    LeafCommand::Lmsg {
                        subject,
                        reply,
                        queues,
                        payload,
                    } => {
                        let l = leaf.as_ref().ok_or("LMSG before leafnode handshake")?;
                        l.note_in(payload.len() as u64);
                        server.leaf_publish(
                            l.id,
                            &l.account,
                            &subject,
                            reply.as_deref(),
                            None,
                            &payload,
                            &queues,
                        );
                    }
                    LeafCommand::Hmsg {
                        subject,
                        reply,
                        queues,
                        headers,
                        payload,
                    } => {
                        let l = leaf.as_ref().ok_or("HMSG before leafnode handshake")?;
                        l.note_in(headers.len() as u64 + payload.len() as u64);
                        server.leaf_publish(
                            l.id,
                            &l.account,
                            &subject,
                            reply.as_deref(),
                            Some(&headers),
                            &payload,
                            &queues,
                        );
                    }
                    LeafCommand::Ping => {
                        let _ = tx.try_send(Bytes::from_static(b"PONG\r\n"));
                    }
                    LeafCommand::Pong | LeafCommand::Ok => {}
                    LeafCommand::Err(msg) => {
                        return Err(format!("leafnode peer sent -ERR {}", msg));
                    }
                }
            }
        }
    }
    .await;

    // Cleanup: drop EVERY channel sender (the local Leaf Arc and the
    // heartbeat task both hold clones) so the writer drains and exits and
    // the socket halves are released. unregister_leaf also withdraws the
    // leaf's advertised interest from the shared counter.
    drop(leaf);
    server.unregister_leaf(leaf_id);
    shutdown.notify_one();
    drop(heartbeat_tx);
    drop(tx);
    let _ = writer.await;
    result
}

fn send_err(tx: &mpsc::Sender<Bytes>, msg: &str) {
    let _ = tx.try_send(Bytes::from(format!("-ERR '{}'\r\n", msg)));
}

/// Register the leaf and send our full interest snapshot (Go:
/// initLeafNodeSmapAndSendSubs) plus the loop-detection subject.
#[allow(clippy::too_many_arguments)]
fn register_leaf(
    server: &Server,
    leaf_id: u64,
    remote_name: String,
    peer_headers: bool,
    account: String,
    peer: std::net::SocketAddr,
    is_spoke: bool,
    is_ws: bool,
    compression: Option<String>,
    tx: &mpsc::Sender<Bytes>,
    heartbeat_tx: &mpsc::Sender<Bytes>,
    shutdown: Arc<Notify>,
) -> Arc<Leaf> {
    // Unique-ish loop detection subject (Go uses $LDS.<nuid>).
    let lds = format!(
        "{}{:X}-{:X}",
        LDS_PREFIX,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
        leaf_id
    );
    let l = Arc::new(Leaf::new(
        leaf_id,
        remote_name,
        peer_headers,
        account.clone(),
        lds.clone(),
        peer,
        is_spoke,
        is_ws,
        // Go: LeafInfo.Compression is `omitempty` — an UNCONFIGURED
        // spoke leaves c.leaf.compression at "" and /leafz omits the
        // field entirely. Configured spokes pass their explicit claim
        // ("not supported"/"off"/the s2 mode) and hubs pass the peer's
        // CONNECT claim (normalized above), so None only happens for
        // the unconfigured-spoke case → "".
        compression.unwrap_or_default(),
        tx.clone(),
    ));
    server.register_leaf(Arc::clone(&l));
    // Snapshot of everything this server (and its routes) is interested in,
    // scoped to the leaf's bound account.
    let mut batch = String::new();
    for (acc, subject, queue, weight) in server.route_interest_snapshot() {
        if acc != account {
            continue;
        }
        batch.push_str(&ls_plus_frame(&subject, queue.as_deref(), weight));
    }
    batch.push_str(&ls_plus_frame(&lds, None, 1));
    if !batch.is_empty() {
        l.send(Bytes::from(batch));
    }
    // Periodic heartbeat; exits on teardown signal or when the writer
    // channel closes.
    let hb_tx = heartbeat_tx.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(PING_INTERVAL);
        t.tick().await;
        loop {
            tokio::select! {
                _ = t.tick() => {
                    if hb_tx.send(Bytes::from_static(b"PING\r\n")).await.is_err() {
                        break;
                    }
                }
                _ = shutdown.notified() => break,
            }
        }
    });
    tracing::info!(leaf = leaf_id, remote = %l.remote_name, %account, "leafnode established");
    l
}

async fn leaf_writer<S>(mut wr: tokio::io::WriteHalf<S>, mut rx: mpsc::Receiver<Bytes>)
where
    S: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // Burst coalescing, same as the route/client writers.
    let mut buf = BytesMut::with_capacity(64 * 1024);
    loop {
        match rx.recv().await {
            Some(data) => buf.extend_from_slice(&data),
            None => break,
        }
        while buf.len() < MAX_LEAF_WRITE_BATCH {
            match rx.try_recv() {
                Ok(data) => buf.extend_from_slice(&data),
                Err(_) => break,
            }
        }
        if wr.write_all(&buf).await.is_err() {
            break;
        }
        // Flush matters when the write half is an S2Writer (compression
        // buffers plaintext until flush); it is a no-op on plain streams.
        if wr.flush().await.is_err() {
            break;
        }
        buf.clear();
    }
    let _ = wr.shutdown().await;
}

// ---------------------------------------------------------------------------
// Frame builders
// ---------------------------------------------------------------------------

pub fn ls_plus_frame(subject: &str, queue: Option<&str>, weight: u64) -> String {
    match queue {
        Some(q) => format!("LS+ {} {} {}\r\n", subject, q, weight.min(MAX_QUEUE_WEIGHT)),
        None => format!("LS+ {}\r\n", subject),
    }
}

pub fn ls_minus_frame(subject: &str, queue: Option<&str>) -> String {
    match queue {
        Some(q) => format!("LS- {} {}\r\n", subject, q),
        None => format!("LS- {}\r\n", subject),
    }
}

/// Message frame for a leaf: `HMSG` when headers are present and the peer
/// supports them, otherwise `LMSG` with headers stripped (Go truncates the
/// size and drops the header block for header-less peers). Queue guidance
/// uses the same `+`/`|` indicators as routes.
pub fn lmsg_frame(
    subject: &str,
    reply: Option<&str>,
    headers: Option<&[u8]>,
    payload: &[u8],
    queues: &[String],
    peer_headers: bool,
) -> Bytes {
    use std::io::Write;
    let hdrs = headers.filter(|h| !h.is_empty() && peer_headers);
    let op = if hdrs.is_some() { "HMSG" } else { "LMSG" };
    let mut frame = Vec::with_capacity(subject.len() + payload.len() + 48);
    let _ = write!(frame, "{} {}", op, subject);
    if queues.is_empty() {
        if let Some(r) = reply {
            let _ = write!(frame, " {}", r);
        }
    } else if let Some(r) = reply {
        let _ = write!(frame, " + {}", r);
        for q in queues {
            let _ = write!(frame, " {}", q);
        }
    } else {
        frame.extend_from_slice(b" |");
        for q in queues {
            let _ = write!(frame, " {}", q);
        }
    }
    match hdrs {
        Some(h) => {
            let _ = writeln!(frame, " {} {}\r", h.len(), h.len() + payload.len());
            frame.extend_from_slice(h);
        }
        None => {
            let _ = writeln!(frame, " {}\r", payload.len());
        }
    }
    frame.extend_from_slice(payload);
    frame.extend_from_slice(b"\r\n");
    Bytes::from(frame)
}

/// INFO a hub sends immediately on accepting a leafnode connection. Go
/// leaves require a non-zero `client_id` AND a `leafnode_urls` array (or
/// `info_on_connect`), else they close with "attempted to connect to wrong
/// port" (leafnode.go processLeafnodeInfo). `nonce` is the per-connection
/// auth challenge, present exactly when any credential check is configured.
fn leaf_info_json(
    server: &Server,
    leaf_id: u64,
    advertise_url: &str,
    nonce: Option<&str>,
    compression: Option<&str>,
) -> String {
    let mut v = serde_json::json!({
        "server_id": server.server_id,
        "server_name": server.opts.server_name,
        "version": env!("CARGO_PKG_VERSION"),
        "go": "rust",
        "host": server.opts.host,
        "port": server.opts.leaf_listen.unwrap_or(0),
        "headers": true,
        "auth_required": nonce.is_some(),
        "tls_required": server.leaf_tls_acceptor.is_some(),
        "max_payload": server.opts.max_payload,
        "client_id": leaf_id,
        "cluster": server.opts.cluster_name,
        "leafnode_urls": [advertise_url],
        "proto": 1,
    });
    if let Some(n) = nonce {
        v["nonce"] = serde_json::Value::String(n.to_string());
    }
    // Go announces the configured mode as-is in INFO#1 (including "off"),
    // and the announced/selected mode in the compression INFO#2.
    if let Some(c) = compression {
        v["compression"] = serde_json::Value::String(c.to_string());
    }
    v.to_string()
}

/// CONNECT a soliciting leaf sends after reading the hub's INFO. Must NOT
/// contain "lang" (Go treats that as a client on the wrong port). The
/// cluster name must differ from the hub's or Go closes the link.
/// Credentials (user/pass, or nkey/jwt + signature over the hub nonce) are
/// attached per the resolved spoke auth.
fn leaf_connect_json(
    server: &Server,
    auth: &SpokeAuth,
    hub_nonce: Option<&str>,
    compress_mode: Option<&str>,
) -> Result<String, String> {
    let mut v = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "server_id": server.server_id,
        "name": server.opts.server_name,
        "cluster": server.opts.cluster_name,
        "headers": true,
        "remote_account": GLOBAL_ACCOUNT,
        "jetstream": server.js.is_some(),
        "protocol": 1,
    });
    // Go's leafConnectInfo: `compress_mode,omitempty` carries the negotiated
    // mode when the link runs compressed.
    if let Some(cm) = compress_mode {
        v["compress_mode"] = serde_json::Value::String(cm.to_string());
    }
    match auth {
        SpokeAuth::None => {}
        SpokeAuth::UserPass(user, pass) => {
            v["user"] = serde_json::Value::String(user.clone());
            v["pass"] = serde_json::Value::String(pass.clone());
        }
        SpokeAuth::Nkey { pubkey, seed } => {
            let sig = crate::nkeys::sign_nonce(seed, nonce_bytes(hub_nonce)?)?;
            v["nkey"] = serde_json::Value::String(pubkey.clone());
            v["sig"] = serde_json::Value::String(sig);
        }
        SpokeAuth::Creds { jwt, seed } => {
            let sig = crate::nkeys::sign_nonce(seed, nonce_bytes(hub_nonce)?)?;
            v["jwt"] = serde_json::Value::String(jwt.clone());
            v["sig"] = serde_json::Value::String(sig);
        }
    }
    Ok(v.to_string())
}

fn nonce_bytes(nonce: Option<&str>) -> Result<&[u8], String> {
    Ok(match nonce {
        Some(n) if !n.is_empty() => n.as_bytes(),
        _ => return Err("hub requires authentication but sent no nonce".into()),
    })
}

/// Does this hub enforce any leafnode credential check? (token, user/pass,
/// the global nkey list, or JWT operators — the latter two are shared with
/// client auth, matching Go where leafnode users resolve the same way.)
fn hub_auth_active(opts: &crate::opts::Options) -> bool {
    opts.leaf_auth_token.is_some()
        || opts.leaf_auth_user.is_some()
        || !opts.nkeys.is_empty()
        || !opts.trusted_operators.is_empty()
}

/// Validate a spoke's CONNECT credentials against this hub's config.
/// Order mirrors Go's leafnode auth: jwt+sig, then nkey+sig, then
/// user/pass, then token; with auth configured but no matching credential
/// the connection is rejected.
fn authenticate_leaf_connect(
    server: &Server,
    v: &serde_json::Value,
    nonce: Option<&str>,
) -> Result<(), String> {
    let opts = &server.opts;
    if !hub_auth_active(opts) {
        return Ok(());
    }
    // 1) User JWT + nonce signature (decentralized auth; the account chain
    //    is verified exactly like client JWT auth).
    if let Some(jwt) = v.get("jwt").and_then(|j| j.as_str()) {
        if opts.trusted_operators.is_empty() {
            return Err("JWT presented but no trusted operators configured".into());
        }
        return crate::client::authenticate_jwt(server, jwt, Some(v), nonce).map(|_| ());
    }
    // 2) NKey + nonce signature (allowed keys: the global nkey list).
    if let Some(nk) = v.get("nkey").and_then(|n| n.as_str()) {
        if !opts.nkeys.iter().any(|k| k == nk) {
            return Err("nkey not authorized".into());
        }
        let (_, pk) = crate::nkeys::decode_pubkey_any(nk)
            .map_err(|_| "Authorization Violation: bad nkey".to_string())?;
        let sig = crate::nkeys::decode_sig(v.get("sig").and_then(|s| s.as_str()).unwrap_or(""))
            .map_err(|_| "Authorization Violation: bad signature encoding".to_string())?;
        if crate::nkeys::verify_sig(&pk, nonce.unwrap_or("").as_bytes(), &sig) {
            return Ok(());
        }
        return Err("nonce signature verification failed".into());
    }
    // 3) user/pass.
    if let (Some(u), Some(p)) = (&opts.leaf_auth_user, &opts.leaf_auth_pass) {
        let cu = v.get("user").and_then(|x| x.as_str()).unwrap_or("");
        let cp = v.get("pass").and_then(|x| x.as_str()).unwrap_or("");
        if crate::client::ct_eq(cu, u) && crate::client::ct_eq(cp, p) {
            return Ok(());
        }
        return Err("user/pass mismatch".into());
    }
    // 4) token.
    if let Some(t) = &opts.leaf_auth_token {
        let ct = v.get("auth_token").and_then(|x| x.as_str()).unwrap_or("");
        if crate::client::ct_eq(ct, t) {
            return Ok(());
        }
        return Err("token mismatch".into());
    }
    Err("Authorization Violation".into())
}

// ---------------------------------------------------------------------------
// Leaf protocol parser (same fragmentation-safe design as the route parser)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeafCommand {
    Info(String),
    Connect(String),
    LsPlus {
        subject: String,
        queue: Option<String>,
        weight: u64,
    },
    LsMinus {
        subject: String,
        queue: Option<String>,
    },
    Lmsg {
        subject: String,
        reply: Option<String>,
        /// Queue groups the receiver should deliver to (directed guidance
        /// from the sender's weighted pick). Empty = plain delivery only.
        queues: Vec<String>,
        payload: Vec<u8>,
    },
    Hmsg {
        subject: String,
        reply: Option<String>,
        queues: Vec<String>,
        headers: Vec<u8>,
        payload: Vec<u8>,
    },
    Ping,
    Pong,
    Ok,
    Err(String),
}

#[derive(Debug, Default)]
enum LState {
    #[default]
    Op,
    Payload {
        subject: String,
        reply: Option<String>,
        queues: Vec<String>,
        /// Some(hdr_len) for HMSG; None for LMSG.
        hdr: Option<usize>,
        total: usize,
    },
    Trailer {
        consumed: u8,
    },
}

enum LLineAction {
    None,
    Cmd(LeafCommand),
    Payload {
        subject: String,
        reply: Option<String>,
        queues: Vec<String>,
        hdr: Option<usize>,
        total: usize,
    },
}

#[derive(Debug, Default)]
pub struct LeafParser {
    state: LState,
    line: Vec<u8>,
    payload: Vec<u8>,
}

impl LeafParser {
    pub fn parse(&mut self, data: &[u8]) -> Result<Vec<LeafCommand>, String> {
        let mut out = Vec::new();
        let mut i = 0;
        loop {
            // Emit an already-complete payload without consuming input
            // (zero-byte LMSG at the end of a chunk).
            if let LState::Payload { total, .. } = &self.state {
                if self.payload.len() >= *total {
                    let st = std::mem::take(&mut self.state);
                    if let LState::Payload {
                        subject,
                        reply,
                        queues,
                        hdr,
                        ..
                    } = st
                    {
                        let buf = std::mem::take(&mut self.payload);
                        out.push(match hdr {
                            Some(h) => LeafCommand::Hmsg {
                                subject,
                                reply,
                                queues,
                                headers: buf[..h].to_vec(),
                                payload: buf[h..].to_vec(),
                            },
                            None => LeafCommand::Lmsg {
                                subject,
                                reply,
                                queues,
                                payload: buf,
                            },
                        });
                        self.state = LState::Trailer { consumed: 0 };
                        continue;
                    }
                }
            }
            if i >= data.len() {
                break;
            }
            let state = std::mem::take(&mut self.state);
            self.state = match state {
                LState::Op => match data[i..].iter().position(|&b| b == b'\n') {
                    Some(pos) => {
                        self.line.extend_from_slice(&data[i..i + pos]);
                        i += pos + 1;
                        let raw = std::mem::take(&mut self.line);
                        match process_line(&raw)? {
                            LLineAction::None => LState::Op,
                            LLineAction::Cmd(c) => {
                                out.push(c);
                                LState::Op
                            }
                            LLineAction::Payload {
                                subject,
                                reply,
                                queues,
                                hdr,
                                total,
                            } => {
                                self.payload.reserve(total);
                                LState::Payload {
                                    subject,
                                    reply,
                                    queues,
                                    hdr,
                                    total,
                                }
                            }
                        }
                    }
                    None => {
                        self.line.extend_from_slice(&data[i..]);
                        if self.line.len() > MAX_LEAF_LINE {
                            return Err("leafnode protocol line too long".into());
                        }
                        i = data.len();
                        LState::Op
                    }
                },
                LState::Payload {
                    subject,
                    reply,
                    queues,
                    hdr,
                    total,
                } => {
                    let need = total - self.payload.len();
                    let avail = data.len() - i;
                    let take = need.min(avail);
                    self.payload.extend_from_slice(&data[i..i + take]);
                    i += take;
                    LState::Payload {
                        subject,
                        reply,
                        queues,
                        hdr,
                        total,
                    }
                }
                LState::Trailer { consumed } => {
                    let b = data[i];
                    if b == b'\n' {
                        i += 1;
                        LState::Op
                    } else if b == b'\r' && consumed == 0 {
                        i += 1;
                        LState::Trailer { consumed: 1 }
                    } else {
                        return Err("expected CRLF after leafnode payload".into());
                    }
                }
            };
        }
        Ok(out)
    }
}

fn process_line(raw: &[u8]) -> Result<LLineAction, String> {
    let text = String::from_utf8_lossy(raw);
    let text = text.trim_end_matches('\r').trim();
    if text.is_empty() {
        return Ok(LLineAction::None);
    }
    let mut it = text.split_whitespace();
    let op = it.next().unwrap();
    let action = match op.to_ascii_uppercase().as_str() {
        "PING" => LLineAction::Cmd(LeafCommand::Ping),
        "PONG" => LLineAction::Cmd(LeafCommand::Pong),
        "+OK" => LLineAction::Cmd(LeafCommand::Ok),
        "-ERR" => LLineAction::Cmd(LeafCommand::Err(text[op.len()..].trim().to_string())),
        "INFO" => LLineAction::Cmd(LeafCommand::Info(text[op.len()..].trim().to_string())),
        "CONNECT" => LLineAction::Cmd(LeafCommand::Connect(text[op.len()..].trim().to_string())),
        "LS+" => {
            let args: Vec<&str> = it.collect();
            match args.len() {
                1 => LLineAction::Cmd(LeafCommand::LsPlus {
                    subject: args[0].to_string(),
                    queue: None,
                    weight: 1,
                }),
                3 => LLineAction::Cmd(LeafCommand::LsPlus {
                    subject: args[0].to_string(),
                    queue: Some(args[1].to_string()),
                    weight: args[2].parse().unwrap_or(1),
                }),
                _ => return Err("LS+ takes subject [queue weight]".into()),
            }
        }
        "LS-" => {
            let args: Vec<&str> = it.collect();
            match args.len() {
                1 => LLineAction::Cmd(LeafCommand::LsMinus {
                    subject: args[0].to_string(),
                    queue: None,
                }),
                2 => LLineAction::Cmd(LeafCommand::LsMinus {
                    subject: args[0].to_string(),
                    queue: Some(args[1].to_string()),
                }),
                _ => return Err("LS- takes subject [queue]".into()),
            }
        }
        // LMSG <subject> [reply] <size> — no account, no sid (Go:
        // processLeafMsgArgs). Extended forms use '+' (reply + queues) or
        // '|' (queues only) as the reply indicator.
        "LMSG" => {
            let args: Vec<&str> = it.collect();
            if args.len() < 2 {
                return Err("LMSG takes subject [reply] bytes".into());
            }
            let subject = args[0].to_string();
            let (reply, queues, nbytes) = if args.len() == 2 {
                (None, Vec::new(), args[1])
            } else if args.len() == 3 {
                (Some(args[1].to_string()), Vec::new(), args[2])
            } else {
                match args[1] {
                    "+" => (
                        Some(args[2].to_string()),
                        args[3..args.len() - 1]
                            .iter()
                            .map(|s| s.to_string())
                            .collect(),
                        args[args.len() - 1],
                    ),
                    "|" => (
                        None,
                        args[2..args.len() - 1]
                            .iter()
                            .map(|s| s.to_string())
                            .collect(),
                        args[args.len() - 1],
                    ),
                    other => return Err(format!("bad LMSG reply indicator: {}", other)),
                }
            };
            let total: usize = nbytes
                .parse()
                .map_err(|_| "LMSG byte count must be a number".to_string())?;
            LLineAction::Payload {
                subject,
                reply,
                queues,
                hdr: None,
                total,
            }
        }
        // HMSG mirrors LMSG with two trailing sizes: <hdr_len> <total_len>
        // (Go: processLeafHeaderMsgArgs).
        "HMSG" => {
            let args: Vec<&str> = it.collect();
            if args.len() < 3 {
                return Err("HMSG takes subject [reply] hdr total".into());
            }
            let subject = args[0].to_string();
            let (reply, queues, hdr, total) = if args.len() == 3 {
                (None, Vec::new(), args[1], args[2])
            } else if args.len() == 4 {
                (Some(args[1].to_string()), Vec::new(), args[2], args[3])
            } else {
                match args[1] {
                    "+" => (
                        Some(args[2].to_string()),
                        args[3..args.len() - 2]
                            .iter()
                            .map(|s| s.to_string())
                            .collect(),
                        args[args.len() - 2],
                        args[args.len() - 1],
                    ),
                    "|" => (
                        None,
                        args[2..args.len() - 2]
                            .iter()
                            .map(|s| s.to_string())
                            .collect(),
                        args[args.len() - 2],
                        args[args.len() - 1],
                    ),
                    other => return Err(format!("bad HMSG reply indicator: {}", other)),
                }
            };
            let hdr: usize = hdr
                .parse()
                .map_err(|_| "HMSG header count must be a number".to_string())?;
            let total: usize = total
                .parse()
                .map_err(|_| "HMSG byte count must be a number".to_string())?;
            if hdr > total {
                return Err("HMSG header size larger than total size".into());
            }
            LLineAction::Payload {
                subject,
                reply,
                queues,
                hdr: Some(hdr),
                total,
            }
        }
        other => return Err(format!("unknown leafnode op: {}", other)),
    };
    Ok(action)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_all(input: &[u8]) -> Vec<LeafCommand> {
        let mut p = LeafParser::default();
        p.parse(input).unwrap()
    }

    #[test]
    fn ls_plus_forms() {
        let cmds = parse_all(b"LS+ foo\r\nLS+ bar q1 3\r\n");
        assert_eq!(cmds.len(), 2);
        assert_eq!(
            cmds[0],
            LeafCommand::LsPlus {
                subject: "foo".into(),
                queue: None,
                weight: 1
            }
        );
        assert_eq!(
            cmds[1],
            LeafCommand::LsPlus {
                subject: "bar".into(),
                queue: Some("q1".into()),
                weight: 3
            }
        );
    }

    #[test]
    fn ls_minus_forms() {
        let cmds = parse_all(b"LS- foo\r\nLS- bar q1\r\n");
        assert_eq!(cmds.len(), 2);
        assert_eq!(
            cmds[0],
            LeafCommand::LsMinus {
                subject: "foo".into(),
                queue: None
            }
        );
        assert_eq!(
            cmds[1],
            LeafCommand::LsMinus {
                subject: "bar".into(),
                queue: Some("q1".into())
            }
        );
    }

    #[test]
    fn lmsg_forms() {
        let cmds = parse_all(
            b"LMSG foo 5\r\nhello\r\n\
              LMSG bar reply.inbox 2\r\nhi\r\n\
              LMSG baz + reply.inbox q1 q2 3\r\nabc\r\n\
              LMSG qux | q1 1\r\nx\r\n",
        );
        assert_eq!(cmds.len(), 4);
        assert_eq!(
            cmds[0],
            LeafCommand::Lmsg {
                subject: "foo".into(),
                reply: None,
                queues: vec![],
                payload: b"hello".to_vec()
            }
        );
        assert_eq!(
            cmds[1],
            LeafCommand::Lmsg {
                subject: "bar".into(),
                reply: Some("reply.inbox".into()),
                queues: vec![],
                payload: b"hi".to_vec()
            }
        );
        assert_eq!(
            cmds[2],
            LeafCommand::Lmsg {
                subject: "baz".into(),
                reply: Some("reply.inbox".into()),
                queues: vec!["q1".into(), "q2".into()],
                payload: b"abc".to_vec()
            }
        );
        assert_eq!(
            cmds[3],
            LeafCommand::Lmsg {
                subject: "qux".into(),
                reply: None,
                queues: vec!["q1".into()],
                payload: b"x".to_vec()
            }
        );
    }

    #[test]
    fn hmsg_forms() {
        let hdr = b"NATS/1.0\r\nA: b\r\n\r\n";
        let mut wire = format!("HMSG foo {} {}\r\n", hdr.len(), hdr.len() + 3).into_bytes();
        wire.extend_from_slice(hdr);
        wire.extend_from_slice(b"pay\r\n");
        let mut p = LeafParser::default();
        let cmds = p.parse(&wire).unwrap();
        assert_eq!(cmds.len(), 1);
        match &cmds[0] {
            LeafCommand::Hmsg {
                subject,
                reply,
                queues,
                headers,
                payload,
            } => {
                assert_eq!(subject, "foo");
                assert!(reply.is_none());
                assert!(queues.is_empty());
                assert_eq!(headers, hdr);
                assert_eq!(payload, b"pay");
            }
            other => panic!("expected Hmsg, got {:?}", other),
        }
        // hdr > total is rejected (Go parity).
        assert!(p.parse(b"HMSG foo 10 5\r\n").is_err());
    }

    #[test]
    fn lmsg_fragmented_with_binary_payload() {
        // Payload containing CRLF must survive byte-at-a-time feeding.
        let payload: Vec<u8> = vec![1, 2, b'\r', b'\n', 3, b'\r', b'\n', 4];
        let mut wire = format!("LMSG bin {}\r\n", payload.len()).into_bytes();
        wire.extend_from_slice(&payload);
        wire.extend_from_slice(b"\r\nPING\r\n");
        let mut p = LeafParser::default();
        let mut all = Vec::new();
        for chunk in wire.chunks(3) {
            all.extend(p.parse(chunk).unwrap());
        }
        assert_eq!(all.len(), 2);
        assert_eq!(
            all[0],
            LeafCommand::Lmsg {
                subject: "bin".into(),
                reply: None,
                queues: vec![],
                payload: payload.clone()
            }
        );
        assert_eq!(all[1], LeafCommand::Ping);
    }

    #[test]
    fn zero_len_payload_at_chunk_end() {
        let mut p = LeafParser::default();
        let cmds = p.parse(b"LMSG empty 0\r\n").unwrap();
        assert_eq!(cmds.len(), 1);
        assert_eq!(
            cmds[0],
            LeafCommand::Lmsg {
                subject: "empty".into(),
                reply: None,
                queues: vec![],
                payload: vec![]
            }
        );
    }

    #[test]
    fn frames_match_go_format() {
        assert_eq!(ls_plus_frame("foo", None, 1), "LS+ foo\r\n");
        assert_eq!(ls_plus_frame("foo", Some("q"), 7), "LS+ foo q 7\r\n");
        assert_eq!(ls_minus_frame("foo", Some("q")), "LS- foo q\r\n");
        // Go msgHeaderForRouteOrLeaf: LMSG subj [reply] size / queues via +|.
        let f = lmsg_frame("foo", None, None, b"hi", &[], true);
        assert_eq!(&f[..], b"LMSG foo 2\r\nhi\r\n");
        let f = lmsg_frame("foo", Some("r"), None, b"hi", &[], true);
        assert_eq!(&f[..], b"LMSG foo r 2\r\nhi\r\n");
        let f = lmsg_frame(
            "foo",
            Some("r"),
            None,
            b"hi",
            &["q1".to_string(), "q2".to_string()],
            true,
        );
        assert_eq!(&f[..], b"LMSG foo + r q1 q2 2\r\nhi\r\n");
        let f = lmsg_frame("foo", None, None, b"hi", &["q1".to_string()], true);
        assert_eq!(&f[..], b"LMSG foo | q1 2\r\nhi\r\n");
        // Headers + capable peer -> HMSG with hdr/total sizes.
        let h = b"NATS/1.0\r\nK: v\r\n\r\n";
        let f = lmsg_frame("foo", None, Some(h.as_slice()), b"pay", &[], true);
        let mut want = format!("HMSG foo {} {}\r\n", h.len(), h.len() + 3).into_bytes();
        want.extend_from_slice(h);
        want.extend_from_slice(b"pay\r\n");
        assert_eq!(&f[..], &want[..]);
        // Headers + incapable peer -> LMSG with headers stripped.
        let f = lmsg_frame("foo", None, Some(h.as_slice()), b"pay", &[], false);
        assert_eq!(&f[..], b"LMSG foo 3\r\npay\r\n");
    }

    #[test]
    fn weight_saturates_at_go_max() {
        let f = ls_plus_frame("foo", Some("q"), u64::MAX);
        assert_eq!(f, format!("LS+ foo q {}\r\n", MAX_QUEUE_WEIGHT));
    }

    #[test]
    fn connect_json_has_no_lang() {
        let server = Server::new(crate::opts::Options::default());
        let j = leaf_connect_json(&server, &SpokeAuth::None, None, None).unwrap();
        assert!(!j.contains("lang"), "{}", j);
        assert!(j.contains("\"headers\":true"));
        assert!(j.contains("\"remote_account\":\"$G\""));
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert!(v.get("lang").is_none());
        assert!(v.get("compress_mode").is_none());
        // Negotiated compression rides along as compress_mode (Go parity).
        let j = leaf_connect_json(&server, &SpokeAuth::None, None, Some("s2_fast")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v["compress_mode"].as_str(), Some("s2_fast"));
    }

    #[test]
    fn connect_json_carries_user_pass() {
        let server = Server::new(crate::opts::Options::default());
        let auth = SpokeAuth::UserPass("leafu".into(), "leafp".into());
        let v: serde_json::Value =
            serde_json::from_str(&leaf_connect_json(&server, &auth, None, None).unwrap()).unwrap();
        assert_eq!(v["user"].as_str(), Some("leafu"));
        assert_eq!(v["pass"].as_str(), Some("leafp"));
    }

    #[test]
    fn connect_json_signs_nonce_with_nkey() {
        let server = Server::new(crate::opts::Options::default());
        // alice.seed: real Go-generated fixture (see jwt-fixtures README).
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/compat/jwt-fixtures");
        let seed_str = std::fs::read_to_string(dir.join("alice.seed")).unwrap();
        let seed = crate::nkeys::decode_seed(seed_str.trim()).unwrap();
        let pubkey = crate::nkeys::pubkey_from_seed(&seed).unwrap();
        let auth = SpokeAuth::Nkey {
            pubkey: pubkey.clone(),
            seed,
        };
        let nonce = crate::nkeys::generate_nonce();
        let v: serde_json::Value =
            serde_json::from_str(&leaf_connect_json(&server, &auth, Some(&nonce), None).unwrap())
                .unwrap();
        assert_eq!(v["nkey"].as_str(), Some(pubkey.as_str()));
        let sig = crate::nkeys::decode_sig(v["sig"].as_str().unwrap()).unwrap();
        let pk = crate::nkeys::decode_user_pubkey(&pubkey).unwrap();
        assert!(crate::nkeys::verify_sig(&pk, nonce.as_bytes(), &sig));
        // Missing nonce with signed auth is an error, not a silent skip.
        assert!(leaf_connect_json(&server, &auth, None, None).is_err());
    }

    #[test]
    fn info_json_satisfies_go_leaf_checks() {
        let server = Server::new(crate::opts::Options {
            leaf_listen: Some(7422),
            ..Default::default()
        });
        let j = leaf_info_json(&server, 9, "nats-leaf://127.0.0.1:7422", None, None);
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        // Go: info.CID != 0 && (LeafNodeURLs != nil || InfoOnConnect)
        assert_ne!(v["client_id"].as_u64(), Some(0));
        assert!(v["leafnode_urls"].is_array());
        assert_eq!(v["headers"].as_bool(), Some(true));
        assert_eq!(v["auth_required"].as_bool(), Some(false));
        assert!(v.get("compression").is_none(), "off by default");
        // With a nonce, auth_required flips and the challenge rides along.
        let j = leaf_info_json(
            &server,
            9,
            "nats-leaf://127.0.0.1:7422",
            Some("abc123"),
            Some("s2_auto"),
        );
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v["auth_required"].as_bool(), Some(true));
        assert_eq!(v["nonce"].as_str(), Some("abc123"));
        assert_eq!(v["compression"].as_str(), Some("s2_auto"));
    }

    #[test]
    fn url_normalization() {
        assert_eq!(
            normalize_leaf_url("nats-leaf://h:7422").as_deref(),
            Some("h:7422")
        );
        assert_eq!(
            normalize_leaf_url("leaf://h:7422").as_deref(),
            Some("h:7422")
        );
        assert_eq!(
            normalize_leaf_url("nats://h:7422").as_deref(),
            Some("h:7422")
        );
        assert_eq!(normalize_leaf_url("h:7422").as_deref(), Some("h:7422"));
        assert_eq!(normalize_leaf_url("nats-leaf://"), None);
    }

    #[test]
    fn url_credentials_split() {
        let (addr, creds) = split_leaf_url("nats-leaf://leafu:leafp@h:7422").unwrap();
        assert_eq!(addr, "h:7422");
        assert_eq!(creds, Some(("leafu".to_string(), "leafp".to_string())));
        // No userinfo -> no creds; port is mandatory.
        let (addr, creds) = split_leaf_url("nats-leaf://h:7422").unwrap();
        assert_eq!(addr, "h:7422");
        assert!(creds.is_none());
        assert!(split_leaf_url("nats-leaf://user@h:7422").is_none());
        // Portless remotes get Go's DEFAULT_LEAFNODE_PORT (opts.go
        // "Set baseline connect port for remotes").
        let (addr, _) = split_leaf_url("nats-leaf://h").unwrap();
        assert_eq!(addr, "h:7422");
    }

    /// B35: ws:// / wss:// leaf remote parsing — Go's path joining
    /// (`path.Join(userPath, "leafnode")`), wss forcing TLS, userinfo
    /// creds, and the strict scheme/port rules.
    #[test]
    fn ws_leaf_url_parsing() {
        let t = parse_ws_leaf_url("ws://h:7522").unwrap();
        assert_eq!(t.addr, "h:7522");
        assert_eq!(t.path, "/leafnode");
        assert!(!t.tls);
        assert!(t.creds.is_none());

        let t = parse_ws_leaf_url("wss://leafu:leafp@h:7522/foo").unwrap();
        assert_eq!(t.addr, "h:7522");
        assert_eq!(t.path, "/foo/leafnode");
        assert!(t.tls);
        assert_eq!(t.creds, Some(("leafu".to_string(), "leafp".to_string())));

        // Trailing slashes, multi-segment paths, query stripped.
        assert_eq!(
            parse_ws_leaf_url("ws://h:1/a/b/").unwrap().path,
            "/a/b/leafnode"
        );
        assert_eq!(
            parse_ws_leaf_url("ws://h:1/p?jwt=x").unwrap().path,
            "/p/leafnode"
        );
        assert_eq!(parse_ws_leaf_url("ws://h:1?x=1").unwrap().path, "/leafnode");

        // Portless ws hosts get the 7422 default too (Go applies the
        // baseline remote port to every leaf remote URL).
        let t = parse_ws_leaf_url("ws://h").unwrap();
        assert_eq!(t.addr, "h:7422");
        assert_eq!(t.path, "/leafnode");

        // Rejected: wrong scheme (Go's prefix check is case-sensitive),
        // empty host, userinfo without a password, empty user.
        assert!(parse_ws_leaf_url("nats-leaf://h:7422").is_none());
        assert!(parse_ws_leaf_url("WS://h:7522").is_none());
        assert!(parse_ws_leaf_url("ws://:7522").is_none());
        assert!(parse_ws_leaf_url("ws://user@h:7522").is_none());
        assert!(parse_ws_leaf_url("ws://:p@h:7522").is_none());
    }

    /// Go selectCompressionMode semantics, case by case.
    #[test]
    fn compression_negotiation_matrix() {
        // Remote silent / unsupported / off -> no compression.
        assert_eq!(select_compression_mode("s2_auto", "").unwrap(), None);
        assert_eq!(
            select_compression_mode("s2_auto", "not supported").unwrap(),
            None
        );
        assert_eq!(select_compression_mode("s2_fast", "off").unwrap(), None);
        // accept+accept -> off (nobody initiates).
        assert_eq!(select_compression_mode("accept", "accept").unwrap(), None);
        // accept defers to the other side's concrete mode.
        assert_eq!(
            select_compression_mode("s2_fast", "accept")
                .unwrap()
                .as_deref(),
            Some("s2_fast")
        );
        assert_eq!(
            select_compression_mode("accept", "s2_fast")
                .unwrap()
                .as_deref(),
            Some("s2_fast")
        );
        // accept vs auto -> fast (Go's documented fallback).
        assert_eq!(
            select_compression_mode("accept", "s2_auto")
                .unwrap()
                .as_deref(),
            Some("s2_fast")
        );
        // Otherwise OUR mode wins (levels are per-direction).
        assert_eq!(
            select_compression_mode("s2_auto", "s2_fast")
                .unwrap()
                .as_deref(),
            Some("s2_auto")
        );
        assert_eq!(
            select_compression_mode("s2_best", "s2_fast")
                .unwrap()
                .as_deref(),
            Some("s2_best")
        );
        // Unknown remote mode is an error (Go closes the connection).
        assert!(select_compression_mode("s2_fast", "zstd").is_err());
    }

    /// Go selectS2AutoModeBasedOnRTT default thresholds + computeRTT
    /// (connection age) behavior.
    #[test]
    fn auto_mode_rtt_thresholds() {
        assert_eq!(
            resolve_auto("s2_auto", Duration::from_millis(5)),
            "s2_uncompressed"
        );
        assert_eq!(
            resolve_auto("s2_auto", Duration::from_millis(10)),
            "s2_uncompressed"
        );
        assert_eq!(
            resolve_auto("s2_auto", Duration::from_millis(30)),
            "s2_fast"
        );
        assert_eq!(
            resolve_auto("s2_auto", Duration::from_millis(80)),
            "s2_better"
        );
        assert_eq!(
            resolve_auto("s2_auto", Duration::from_millis(300)),
            "s2_best"
        );
        // Non-auto modes pass through.
        assert_eq!(resolve_auto("s2_best", Duration::from_millis(1)), "s2_best");
    }

    #[test]
    fn announce_mode_rules() {
        assert_eq!(announce_mode("s2_auto", "s2_fast"), "s2_auto");
        assert_eq!(announce_mode("s2_best", "s2_best"), "s2_best");
        assert_eq!(announce_mode("accept", "s2_fast"), "s2_fast");
    }

    #[test]
    fn level_mapping() {
        use crate::s2frame::Level;
        assert_eq!(level_for("s2_uncompressed"), Level::Uncompressed);
        assert_eq!(level_for("s2_fast"), Level::Fast);
        assert_eq!(level_for("s2_best"), Level::Fast);
    }

    #[test]
    fn needs_compression_modes() {
        assert!(!needs_compression(""));
        assert!(!needs_compression("off"));
        assert!(!needs_compression("not supported"));
        assert!(needs_compression("accept"));
        assert!(needs_compression("s2_auto"));
    }
}
