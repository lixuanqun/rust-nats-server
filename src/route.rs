//! Route clustering, wire-compatible with the Go `nats-server` route
//! protocol (classic no-pool mode).
//!
//! Wire format (reverse-engineered from nats-server `server/route.go`):
//! - Handshake: the soliciting side sends `CONNECT {json}` then `INFO {json}`;
//!   the accepting side sends `INFO {json}` immediately. Modern Go servers
//!   delay their solicited INFO until they receive ours — both orders work.
//! - `RS+ $G <subject> [<queue> <weight>]` — aggregated interest: one entry
//!   per (subject, queue) pair, weight = number of local queue members.
//!   Re-sent on weight changes; the receiver replaces the previous entry.
//! - `RS- $G <subject> [<queue>]` — interest withdrawn (count reached zero).
//! - `RMSG $G <subject> [reply] <#bytes>\r\n<payload>\r\n` — forwarded
//!   message. When queue groups on the receiving side should get the
//!   message, the extended forms carry directed guidance (same as Go):
//!   `RMSG $G <subject> + <reply> <q1> <q2> <#bytes>` or
//!   `RMSG $G <subject> | <q1> <#bytes>`. A receiver delivers to plain
//!   subscribers always, but to queue groups ONLY if named in the header.
//! - `HMSG $G <subject> [reply|+reply q...| q...] <hdr_len> <total_len>` —
//!   header-bearing forward (Go's `processRoutedHeaderMsgArgs`); the body is
//!   headers immediately followed by payload. Sent only to peers whose INFO
//!   advertised `headers: true`; others get RMSG with headers stripped.
//! - `PING` / `PONG` — heartbeat.
//!
//! Our INFO omits `route_pool_size`, so a modern Go server treats us as a
//! pre-pooling ("old") server and accepts a single unrouted connection —
//! the official compatibility path. We advertise `headers: true` and no
//! `lnoc`/`ln` capabilities, so peers send us `HMSG` for header messages
//! but never leafnode-origin `LMSG`/`LS+`/`LS-`.
//!
//! Forwarding rules (v0.1, full mesh only):
//! - A client `PUB` is delivered to local plain subscribers, then each
//!   queue group (local members + per-route advertised weights) is
//!   resolved with ONE weighted pick across the whole cluster — exactly
//!   like the Go server. Routes whose plain interest matches, or that won
//!   a queue-group pick, receive a single `RMSG` copy. Messages received
//!   from a route are never re-forwarded to other routes.
//!
//! On (re)connect a route resynchronizes the full aggregated interest set,
//! so dial retries after an outage converge without client involvement.

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Unix-epoch milliseconds (monitoring timestamps).
pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify};

use crate::s2frame::{
    announce_mode, level_for, needs_compression, resolve_auto, select_compression_mode, S2Reader,
    S2Writer,
};
use crate::server::{Server, OUT_QUEUE};
use crate::sublist::{subject_is_valid, Sublist, Subscription};

/// Heartbeat interval for route connections.
const PING_INTERVAL: Duration = Duration::from_secs(30);
/// Delay between outbound route (re)connect attempts.
const REDIAL_DELAY: Duration = Duration::from_secs(2);
/// Upper bound for one coalesced route-writer flush (4 MiB).
const MAX_ROUTE_WRITE_BATCH: usize = 4 * 1024 * 1024;

/// Connection-level metadata for /routez (Go's RouteInfo fields), frozen
/// at registration time.
pub struct RouteMeta {
    /// True on the connection WE dialed (Go: c.route.didSolicit).
    pub did_solicit: bool,
    /// The dial address is one of the configured `--route` URLs (Go:
    /// is_configured; accepted conns are never "configured").
    pub is_configured: bool,
    /// Dialed from a flooded route INFO (Go: routeType == Implicit).
    pub implicit: bool,
    /// The `gossip_mode` of the INFO that triggered this implicit dial
    /// (Go: c.route.gossipMode; decides re-forwarding: only override
    /// propagates further). 0 on non-implicit conns.
    pub gossip_mode: u8,
    /// Peer's `server_name` from its INFO.
    pub remote_name: String,
    /// Negotiated compression mode, "off" when plain (Go reports the
    /// resolved mode on every route).
    pub compression: String,
    /// Peer TCP address (dialer: the remote's listen addr; acceptor: the
    /// remote's ephemeral addr — exactly what Go's routez shows).
    pub peer_ip: String,
    pub peer_port: u16,
}

/// One established route to a peer server.
pub struct Route {
    pub id: u64,
    pub remote_server_id: String,
    pub meta: RouteMeta,
    /// Peer advertised `headers: true` in its route INFO — it accepts HMSG
    /// frames, so we forward header-bearing messages with headers intact.
    pub peer_headers: bool,
    /// Position in the per-remote pool (Go's route_pool_idx): account
    /// interest and frames for account A ride the conn at
    /// `FNV32a(A) % pool_size`. Always 0 for legacy/no-pool conns.
    pub pool_idx: u16,
    /// The peer advertised no `route_pool_size` (pre-2.10 server or
    /// pooling disabled): this conn carries ALL accounts (Go's noPool).
    pub no_pool: bool,
    /// Go's per-account dedicated route (`route_account` in the peer's
    /// INFO, e.g. its pinned $SYS): carries only that account's traffic
    /// and never counts toward the pool.
    pub dedicated_account: Option<String>,
    /// B25: the client `connect_urls` this conn's INFO contributed to the
    /// cluster-wide discovery set — kept per-conn so its death withdraws
    /// exactly what it added (Go's refcounted removal). Empty on
    /// dedicated conns (their registration never adds any, Go parity).
    pub connect_urls: Vec<String>,
    /// B29: the `ws_connect_urls` this conn's INFO contributed (Go's
    /// route.wsConnURLs — withdrawn together with connect_urls on
    /// route death).
    pub ws_connect_urls: Vec<String>,
    /// Monitoring counters (Go's per-route in/out stats).
    pub start: std::time::Instant,
    pub start_wall: std::time::SystemTime,
    pub last_activity_ms: AtomicU64,
    pub in_msgs: AtomicU64,
    pub out_msgs: AtomicU64,
    pub in_bytes: AtomicU64,
    pub out_bytes: AtomicU64,
    /// Bytes queued in the writer channel, shared with the writer task
    /// (it decrements after each flush).
    pub pending_bytes: Arc<AtomicI64>,
    tx: mpsc::Sender<Bytes>,
    /// Interest advertised by the peer, per account.
    interest: RwLock<HashMap<String, Sublist>>,
    /// Interest key (account-scoped) -> subscription, so `RS-`/re-`RS+`
    /// can find what to replace or remove.
    remote_subs: RwLock<HashMap<String, Subscription>>,
}

impl Route {
    #[allow(clippy::too_many_arguments)]
    fn new(
        id: u64,
        remote_server_id: String,
        meta: RouteMeta,
        peer_headers: bool,
        pool_idx: u16,
        no_pool: bool,
        dedicated_account: Option<String>,
        connect_urls: Vec<String>,
        ws_connect_urls: Vec<String>,
        pending_bytes: Arc<AtomicI64>,
        tx: mpsc::Sender<Bytes>,
    ) -> Self {
        Self {
            id,
            remote_server_id,
            meta,
            peer_headers,
            pool_idx,
            no_pool,
            dedicated_account,
            connect_urls,
            ws_connect_urls,
            start: std::time::Instant::now(),
            start_wall: std::time::SystemTime::now(),
            last_activity_ms: AtomicU64::new(now_ms()),
            in_msgs: AtomicU64::new(0),
            out_msgs: AtomicU64::new(0),
            in_bytes: AtomicU64::new(0),
            out_bytes: AtomicU64::new(0),
            pending_bytes,
            tx,
            interest: RwLock::new(HashMap::new()),
            remote_subs: RwLock::new(HashMap::new()),
        }
    }

    /// Mark activity now (called per received frame batch).
    pub fn touch(&self) {
        self.last_activity_ms.store(now_ms(), Ordering::Relaxed);
    }

    /// Count a received routed message (Go's per-route in_msgs/in_bytes).
    pub fn note_in(&self, bytes: u64) {
        self.in_msgs.fetch_add(1, Ordering::Relaxed);
        self.in_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.touch();
    }

    /// Count a sent routed message (Go's per-route out_msgs/out_bytes).
    pub fn note_out(&self, bytes: u64) {
        self.out_msgs.fetch_add(1, Ordering::Relaxed);
        self.out_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Number of interest keys the peer advertised on this conn.
    pub fn sub_count(&self) -> usize {
        self.remote_subs.read().unwrap().len()
    }

    /// Does the peer have any subscription matching this concrete subject
    /// in the given account?
    pub fn has_interest(&self, account: &str, subject: &str) -> bool {
        match self.interest.read().unwrap().get(account) {
            Some(sl) => !sl.match_subject(subject).is_empty(),
            None => false,
        }
    }

    /// Advertised-interest subjects of the peer (in `account`) matching a
    /// wildcard pattern — used to enumerate cluster-wide sentinels such as
    /// `$RNS.RAFT.NODE.*` (JS node discovery for raft groups).
    pub fn interest_subjects(&self, account: &str, pattern: &str) -> Vec<String> {
        let interest = self.interest.read().unwrap();
        let Some(sl) = interest.get(account) else {
            return Vec::new();
        };
        let m = sl.match_subject(pattern);
        let mut out: Vec<String> = m.plain.iter().map(|s| s.subject.clone()).collect();
        for subs in m.queues.values() {
            for s in subs {
                out.push(s.subject.clone());
            }
        }
        out
    }

    /// Detailed interest for weighted queue selection: does the peer have
    /// plain subscribers in this account, and which queue groups (with
    /// total weights)?
    pub fn match_interest(&self, account: &str, subject: &str) -> RouteInterest {
        let interest = self.interest.read().unwrap();
        let Some(sl) = interest.get(account) else {
            return RouteInterest::default();
        };
        let m = sl.match_subject(subject);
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

    /// Queue a frame for the peer. Returns false on a slow/dead route.
    pub fn send(&self, frame: Bytes) -> bool {
        let n = frame.len() as i64;
        match self.tx.try_send(frame) {
            Ok(()) => {
                self.pending_bytes.fetch_add(n, Ordering::Relaxed);
                true
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::warn!(route = self.id, "slow route, dropping frame");
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    /// Record advertised interest. Re-advertisement (weight update) of the
    /// same (account, subject, queue) replaces the previous entry.
    /// Record interest advertised by the peer; returns the NET delta
    /// (new weight - old weight) so the caller can propagate the change
    /// toward gateways (Go re-advertises route-received subs there:
    /// maybeSendSubOrUnsubToGateways fires for route-origin subs too).
    pub fn apply_rs_plus(
        &self,
        account: String,
        subject: String,
        queue: Option<String>,
        weight: u64,
    ) -> i64 {
        if !subject_is_valid(&subject) || account.is_empty() {
            return 0;
        }
        let w = weight.max(1);
        let key = interest_key(&account, &subject, queue.as_deref());
        // Lock order: remote_subs -> interest (never the reverse).
        let mut remote = self.remote_subs.write().unwrap();
        let old = remote.remove(&key);
        if let Some(old) = &old {
            if let Some(sl) = self.interest.write().unwrap().get_mut(&account) {
                sl.remove(&old.subject, 0, &key);
            }
        }
        let mut sub = Subscription::new(0, key.clone(), subject, queue);
        sub.weight = w;
        let mut interest = self.interest.write().unwrap();
        if interest
            .entry(account)
            .or_default()
            .insert(sub.clone())
            .is_ok()
        {
            remote.insert(key, sub);
        }
        w as i64 - old.map(|o| o.weight as i64).unwrap_or(0)
    }

    /// Remove advertised interest; returns the removed weight (0 when the
    /// key was unknown).
    pub fn apply_rs_minus(&self, account: &str, subject: &str, queue: Option<&str>) -> u64 {
        let key = interest_key(account, subject, queue);
        let old = self.remote_subs.write().unwrap().remove(&key);
        if let Some(old) = old {
            if let Some(sl) = self.interest.write().unwrap().get_mut(account) {
                sl.remove(&old.subject, 0, &key);
            }
            old.weight
        } else {
            0
        }
    }

    /// Snapshot of advertised interest for disconnect cleanup (the account
    /// is the key's first segment, like Gateway::advertised).
    pub fn advertised(&self) -> Vec<(String, String, Option<String>, u64)> {
        self.remote_subs
            .read()
            .unwrap()
            .values()
            .map(|s| {
                let account = s
                    .sid
                    .split('\u{0}')
                    .next()
                    .unwrap_or(crate::opts::GLOBAL_ACCOUNT)
                    .to_string();
                (account, s.subject.clone(), s.queue.clone(), s.weight)
            })
            .collect()
    }

    pub fn num_interest(&self) -> u64 {
        self.interest
            .read()
            .unwrap()
            .values()
            .map(|sl| sl.num_subs())
            .sum()
    }
}

fn interest_key(account: &str, subject: &str, queue: Option<&str>) -> String {
    match queue {
        Some(q) => format!("{}\u{0}{}\u{0}{}", account, subject, q),
        None => format!("{}\u{0}{}", account, subject),
    }
}

/// What a route advertised for a concrete subject.
#[derive(Debug, Default)]
pub struct RouteInterest {
    pub has_plain: bool,
    /// (queue name, total advertised weight) pairs.
    pub queues: Vec<(String, u64)>,
}

/// Start the clustering subsystem: accept inbound routes (if a cluster
/// port is configured) and dial every configured route URL.
pub async fn start(server: Arc<Server>) -> std::io::Result<()> {
    if let Some(cport) = server.opts.cluster_port {
        let addr = format!("{}:{}", server.opts.host, cport);
        let listener = TcpListener::bind(&addr).await?;
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            let _ = accept_routes(srv, listener).await;
        });
        tracing::info!(%addr, cluster = %server.opts.cluster_name, "cluster route listener started");
    }
    for url in &server.opts.routes {
        let addr = match normalize_url(url) {
            Some(a) => a,
            None => {
                tracing::error!(route = %url, "invalid route URL, skipping");
                continue;
            }
        };
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            dial_loop(srv, addr).await;
        });
    }
    // Dedicated per-account dials (Go's solicitRoutes second pass): one
    // extra conn per configured route × pinned account, each carrying only
    // that account's traffic in the omitted-account wire form.
    for acc in &server.opts.cluster_pinned_accounts {
        for url in &server.opts.routes {
            let Some(addr) = normalize_url(url) else {
                continue;
            };
            let srv = Arc::clone(&server);
            let acc = acc.clone();
            tokio::spawn(async move {
                dial_loop_account(srv, addr, acc).await;
            });
        }
    }
    Ok(())
}

/// Strip a nats://-style scheme from a route URL. Also handles Go's
/// flooded-INFO `ip` field format (`nats-route://host:port/`).
pub fn normalize_url(url: &str) -> Option<String> {
    let u = url.trim();
    let u = u
        .strip_prefix("nats-route://")
        .or_else(|| u.strip_prefix("nats://"))
        .or_else(|| u.strip_prefix("route://"))
        .unwrap_or(u);
    let u = u.trim_end_matches('/');
    if u.is_empty() || !u.contains(':') {
        return None;
    }
    Some(u.to_string())
}

/// Split `user:pass@host:port` into the dial address and per-URL route
/// credentials (Go: sendRouteConnect reads c.route.url.User; configured
/// URLs may carry userinfo, and it wins over the global cluster pair).
fn split_route_addr(addr: &str) -> (String, Option<(String, String)>) {
    match addr.rsplit_once('@') {
        Some((userinfo, hostport)) if userinfo.contains(':') => {
            let (u, p) = userinfo.split_once(':').expect("checked above");
            (hostport.to_string(), Some((u.to_string(), p.to_string())))
        }
        _ => (addr.to_string(), None),
    }
}

/// The credentials a dialer sends in CONNECT: the route URL's own
/// userinfo when present, else the global --cluster-user/--cluster-pass
/// pair (Go injects the global pair into configured URLs at config-parse
/// time and attaches it to implicit dials toward `auth_required`
/// remotes — same resolution, different plumbing).
fn dial_creds(server: &Server, url_creds: Option<(String, String)>) -> Option<(String, String)> {
    url_creds.or_else(
        || match (&server.opts.cluster_user, &server.opts.cluster_pass) {
            (Some(u), Some(p)) => Some((u.clone(), p.clone())),
            _ => None,
        },
    )
}

/// Spawn a CHAINED pool dial loop (pool slot beyond the first). A plain
/// (non-async) wrapper so the Send inference of steady_route's future
/// does not recurse through route_dial → handle_route → steady_route
/// (chained dials are spawned from inside the steady loop). `implicit`:
/// chained conns of an implicit route inherit its type + gossip mode (Go:
/// startNewRoute keeps rtype/gossipMode in routeInfo).
fn spawn_route_dial(server: Arc<Server>, addr: String, implicit: Option<u8>) {
    tokio::spawn(async move {
        route_dial(server, addr, true, None, implicit).await;
    });
}

/// Outbound route for a CONFIGURED remote: connect, serve until the
/// connection drops, redial FOREVER. A configured loop must never exit:
/// when both nodes dial each other, dedup can transiently leave the pair
/// with only the inbound conn — and if that conn dies right after this
/// loop's capacity check saw it, an exited loop would strand the pair
/// with no dialer at all (observed on CI as a stuck [1,1,0] mesh). A
/// full pool just means "probe again later".
pub async fn dial_loop(server: Arc<Server>, addr: String) {
    route_dial(server, addr, false, None, None).await;
}

/// Dedicated per-account dial loop for a pinned account (Go's
/// solicitRoutes second pass + reConnectToRoute with accName): same
/// never-exit rules as dial_loop; the conn carries ONLY this account's
/// traffic in the account-omitted wire form.
pub async fn dial_loop_account(server: Arc<Server>, addr: String, acc: String) {
    route_dial(server, addr, false, Some(acc), None).await;
}

/// Implicit route dial (Go: connectToRoute(rURL, Implicit, ...) after
/// processImplicitRoute). Go RETRIES implicit routes (client.go:
/// retryImplicit = didSolicit && routeType == Implicit), so this loop
/// follows the same never-exit rules as a configured remote. `mode` is
/// the gossip_mode of the triggering INFO — recorded on the conn so the
/// registration-time re-forward decision matches Go's.
pub fn spawn_implicit_dial(server: Arc<Server>, addr: String, acc: Option<String>, mode: u8) {
    tokio::spawn(async move {
        route_dial(server, addr, false, acc, Some(mode)).await;
    });
}

/// Shared dial loop. `chained` dials (extra pool slots) exit when the
/// remote's pool is already full — a racing chained dial or the peer's
/// own conn holds the slot, and that conn's supervisor redials on death.
/// `acc`: dedicated per-account conn marker (pinned-account dials).
/// `implicit`: Some(gossip_mode) marks a gossip-triggered dial.
async fn route_dial(
    server: Arc<Server>,
    addr: String,
    chained: bool,
    acc: Option<String>,
    implicit: Option<u8>,
) {
    // Route URL userinfo (per-URL creds) is stripped before connecting
    // and wins over the global cluster pair (Go: sendRouteConnect reads
    // c.route.url.User).
    let (dial_addr, url_creds) = split_route_addr(&addr);
    let creds = dial_creds(&server, url_creds);
    // Redial attempt counter — feeds the decorrelated jitter below.
    let mut attempt: u64 = 0;
    loop {
        match TcpStream::connect(&dial_addr).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                let peer = stream
                    .peer_addr()
                    .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap());
                tracing::info!(%addr, "route connected (outbound)");
                // Cluster TLS: the handshake precedes ALL protocol bytes
                // (same as Go — INFO/CONNECT travel inside the tunnel).
                let result = match &server.route_tls_connector {
                    Some(conn) => {
                        let host = dial_addr.split(':').next().unwrap_or("localhost");
                        let name = rustls::pki_types::ServerName::try_from(host.to_string())
                            .or_else(|_| {
                                rustls::pki_types::ServerName::try_from("localhost".to_string())
                            })
                            .expect("localhost is a valid server name");
                        match conn.connect(name, stream).await {
                            Ok(tls) => {
                                // Go's doTLSHandshake enforces the pinned
                                // set on the solicit side too. Subject
                                // auth runs only where CONNECT is received
                                // (the acceptor), so no candidates here.
                                let der = crate::gateway::tls_peer_cert_der(
                                    tls.get_ref().1.peer_certificates(),
                                );
                                if !crate::gateway::pinned_set_ok(
                                    &server.opts.cluster_tls_pinned_certs,
                                    der.as_deref(),
                                    "route",
                                ) {
                                    Err("route peer certificate not pinned".to_string())
                                } else {
                                    handle_route(
                                        Arc::clone(&server),
                                        tls,
                                        true,
                                        Some(addr.clone()),
                                        peer,
                                        acc.clone(),
                                        implicit,
                                        creds.clone(),
                                        Vec::new(),
                                    )
                                    .await
                                }
                            }
                            Err(e) => Err(format!("route TLS handshake failed: {}", e)),
                        }
                    }
                    None => {
                        handle_route(
                            Arc::clone(&server),
                            stream,
                            true,
                            Some(addr.clone()),
                            peer,
                            acc.clone(),
                            implicit,
                            creds.clone(),
                            Vec::new(),
                        )
                        .await
                    }
                };
                match result {
                    // The remote's pool is full — this dialer is surplus
                    // (a racing chained dial or an inbound conn already
                    // occupies every slot). Chained dials exit; a
                    // configured remote keeps probing (see dial_loop).
                    Ok(false) => {
                        if chained {
                            break;
                        }
                    }
                    Ok(true) => {}
                    // A racing chained pool dial can lose the free-slot
                    // claim and get duplicate-rejected; retry quickly so
                    // the pool completes fast — interest for accounts
                    // hashing to the missing slot is on hold until then
                    // (the peer drops RS± for a conn that isn't there yet
                    // and resyncs at registration, Go parity).
                    Err(e) if e.contains("duplicate route") => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                    Err(e) => tracing::warn!(%addr, error = %e, "route closed"),
                }
            }
            Err(e) => {
                tracing::debug!(%addr, error = %e, "route dial failed, retrying");
            }
        }
        // Jittered redial — see redial_jitter_ms for why the jitter must
        // be decorrelated per node (Go randomizes its reconnect delays
        // for the same anti-phase-lock reason).
        attempt = attempt.wrapping_add(1);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64)
            .unwrap_or(0);
        let jitter = redial_jitter_ms(&server.server_id, attempt, nanos);
        tokio::time::sleep(REDIAL_DELAY + Duration::from_millis(jitter)).await;
    }
}

/// Redial jitter in 0..1500ms. A pure wall-clock jitter does NOT
/// decorrelate two nodes: a mutual-dial annihilation closes both dials
/// at the SAME instant, so both loops sample (nearly) the same subsec
/// value, pick the same jitter, wake together and re-collide — observed
/// on CI as mesh waits timing out (the B14 livelock fix mitigated but
/// did not break the symmetry). Mixing in a per-server constant
/// (server_id hash) and the attempt counter spreads the wake phases
/// over the whole window by construction (Go mixes in rand.Int63n).
fn redial_jitter_ms(server_id: &str, attempt: u64, nanos: u64) -> u64 {
    let seed = (fnv32a(server_id.as_bytes()) as u64).rotate_left(16);
    let mix = nanos ^ seed ^ attempt.wrapping_mul(0x9E3779B97F4A7C15);
    (mix >> 21) % 1500
}

pub async fn accept_routes(server: Arc<Server>, listener: TcpListener) -> std::io::Result<()> {
    let local = listener.local_addr()?;
    tracing::info!(%local, "listening for route connections");
    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let srv = Arc::clone(&server);
        tracing::debug!(%peer, "inbound route connection");
        tokio::spawn(async move {
            // Cluster TLS: handshake first, route protocol inside the tunnel.
            let result = match &srv.route_tls_acceptor {
                Some(acc) => match acc.accept(stream).await {
                    Ok(tls) => {
                        // Go's doTLSHandshake enforces Cluster.TLSPinnedCerts
                        // on the accept side too, and the cert-subject auth
                        // (isRouterAuthorized) needs the leaf's candidates
                        // at CONNECT time — extract both from the handshake
                        // state while it is at hand (gateway B15/B17
                        // pattern).
                        let der =
                            crate::gateway::tls_peer_cert_der(tls.get_ref().1.peer_certificates());
                        if !crate::gateway::pinned_set_ok(
                            &srv.opts.cluster_tls_pinned_certs,
                            der.as_deref(),
                            "route",
                        ) {
                            Err("route peer certificate not pinned".to_string())
                        } else {
                            let candidates = der
                                .as_deref()
                                .and_then(crate::x509lite::tls_map_candidates)
                                .unwrap_or_default();
                            handle_route(srv, tls, false, None, peer, None, None, None, candidates)
                                .await
                        }
                    }
                    Err(e) => Err(format!("route TLS handshake failed: {}", e)),
                },
                None => {
                    handle_route(srv, stream, false, None, peer, None, None, None, Vec::new()).await
                }
            };
            if let Err(e) = result {
                tracing::debug!(%peer, error = %e, "route closed");
            }
        });
    }
}

/// Drive one route connection through handshake and steady state. The
/// stream is plain TCP or an established TLS tunnel (cluster TLS).
/// `chain_addr`: solicitor redial address — the next pool connection is
/// spawned from the first PONG (Go's startNewRoute chaining).
/// Returns Ok(false) when the remote's pool is already full and the
/// dialer must NOT retry; Ok(true)/Err follow the normal redial rules.
#[allow(clippy::too_many_arguments)]
async fn handle_route<S>(
    server: Arc<Server>,
    stream: S,
    did_solicit: bool,
    chain_addr: Option<String>,
    peer: std::net::SocketAddr,
    acc: Option<String>,
    implicit: Option<u8>,
    creds: Option<(String, String)>,
    tls_candidates: Vec<(String, bool)>,
) -> Result<bool, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let start = Instant::now();
    let route_id = server.next_route_id();
    let cfg_mode = server.opts.cluster_compression.as_deref().unwrap_or("");
    let want = needs_compression(cfg_mode);
    // Go's solicitor sends its plaintext CONNECT the instant the
    // connection is up (createRoute, before any negotiation), and Go's
    // parser rejects INFO-before-CONNECT on ROUTER connections with an
    // Authorization Violation. With pooling enabled (PoolSize >= 1 — Go's
    // routeShouldDelayInfo) the solicitor's own INFO is DELAYED until the
    // peer's INFO#1 has been read, so it can carry the assigned
    // route_pool_idx and the peer's size can shape the effective pool.
    // Dedicated per-account conns are the exception (Go:
    // routeShouldDelayInfo = accName == "" && PoolSize >= 1): without
    // compression they batch CONNECT+INFO immediately; compression still
    // forces the delayed negotiation flow (Go: delayInfo =
    // didSolicit && (compressionConfigured || routeShouldDelayInfo)).
    let pool_on = server.opts.cluster_pool_size >= 1;
    let delay_info = want || (pool_on && acc.is_none());
    // Go: is_configured = the dial address is one of the configured
    // routes (accepted conns are never "configured").
    let is_configured = did_solicit
        && chain_addr
            .as_ref()
            .map(|a| {
                server
                    .opts
                    .routes
                    .iter()
                    .any(|r| normalize_url(r).as_deref() == Some(a.as_str()))
            })
            .unwrap_or(false);
    let (rd, mut wr) = tokio::io::split(stream);

    if did_solicit {
        if delay_info {
            let connect = format!(
                "CONNECT {}\r\n",
                route_connect_json(&server, creds.as_ref())
            );
            wr.write_all(connect.as_bytes())
                .await
                .map_err(|e| format!("cannot send route CONNECT: {}", e))?;
            wr.flush()
                .await
                .map_err(|e| format!("cannot flush route CONNECT: {}", e))?;
            let (rd, line1, lo0) = peek_line(rd, "route INFO").await?;
            // Pool bookkeeping from the peer's INFO#1: bail when the pool
            // is already full (racing chained dials), else claim the
            // lowest free index for our delayed INFO. Dedicated conns sit
            // outside the pool (no idx claim, no capacity check here —
            // their duplicate guard runs at registration).
            let mut my_idx: Option<u16> = None;
            if pool_on && acc.is_none() {
                if let Some((remote_id, peer_size)) = parse_route_info_id_size(&line1) {
                    let eff = effective_pool(server.opts.cluster_pool_size, peer_size);
                    if server.route_count_for(&remote_id) >= eff as usize {
                        return Ok(false);
                    }
                    match server.route_free_idx(&remote_id, eff) {
                        Some(i) => my_idx = Some(i),
                        None => return Ok(false),
                    }
                }
            }
            if want {
                // Negotiate on the acceptor's INFO#1: send our plaintext
                // INFO#2, flush, switch to s2 framing, and read the
                // acceptor's COMPRESSED INFO#2 (Go parity:
                // negotiateRouteCompression).
                let rcm = info_compression(&line1)
                    .ok_or_else(|| format!("expected route INFO, got: {}", line1.trim()))?;
                if let Some(sel) = select_compression_mode(cfg_mode, &rcm)? {
                    let resolved = resolve_auto(&sel, start.elapsed());
                    let info2 = format!(
                        "INFO {}\r\n",
                        route_info_json(
                            &server,
                            Some(&announce_mode(cfg_mode, &resolved)),
                            my_idx,
                            acc.as_deref()
                        )
                    );
                    wr.write_all(info2.as_bytes())
                        .await
                        .map_err(|e| format!("cannot send route INFO#2: {}", e))?;
                    wr.flush()
                        .await
                        .map_err(|e| format!("cannot flush route INFO#2: {}", e))?;
                    let cw = S2Writer::new(wr, level_for(&resolved));
                    let cr = S2Reader::with_leftover(rd, lo0);
                    let (cr, line2, lo1) = peek_line(cr, "compressed route INFO").await?;
                    if !line2.starts_with("INFO ") {
                        return Err(format!(
                            "expected compressed route INFO, got: {}",
                            line2.trim()
                        ));
                    }
                    // Feed both INFOs back to the steady-state parser (the
                    // first registers the route; the second is ignored).
                    let mut initial = line1.into_bytes();
                    initial.extend_from_slice(line2.as_bytes());
                    initial.extend_from_slice(&lo1);
                    tracing::info!(mode = %resolved, "route compression enabled (solicit)");
                    // Go parity (addRoute's sendDelayedInfo): after
                    // consuming the acceptor's compressed INFO#2, the
                    // solicitor sends its delayed initial INFO AGAIN — now
                    // through the s2 writer, carrying route_pool_idx. The
                    // Go acceptor only completes route registration when
                    // this second INFO arrives.
                    let handshake = format!(
                        "INFO {}\r\n",
                        route_info_json(
                            &server,
                            Some(&announce_mode(cfg_mode, &resolved)),
                            my_idx,
                            acc.as_deref()
                        )
                    );
                    return steady_route(
                        Arc::clone(&server),
                        route_id,
                        cr,
                        cw,
                        initial,
                        handshake,
                        RouteCtx {
                            did_solicit: true,
                            my_idx,
                            chain: chain_addr,
                            // Dedicated dialer: arm the omitted-account
                            // parser from byte zero — the peer registers
                            // from our INFO and can pipeline its resync
                            // RS± right behind its own INFO lines.
                            initial_dedicated: acc.clone(),
                            acc_name: acc,
                            implicit_mode: implicit,
                            tls_candidates: Vec::new(),
                            peer,
                            is_configured,
                            compression: resolved.to_string(),
                        },
                    )
                    .await
                    .map(|_| true);
                }
                // Negotiated off (peer silent/off/accept-vs-accept): plain
                // flow; CONNECT is already out, so only our delayed INFO
                // remains.
                let mut initial = line1.into_bytes();
                initial.extend_from_slice(&lo0);
                let handshake = format!(
                    "INFO {}\r\n",
                    route_info_json(&server, Some(cfg_mode), my_idx, acc.as_deref())
                );
                return steady_route(
                    Arc::clone(&server),
                    route_id,
                    rd,
                    wr,
                    initial,
                    handshake,
                    RouteCtx {
                        did_solicit: true,
                        my_idx,
                        chain: chain_addr,
                        initial_dedicated: acc.clone(),
                        acc_name: acc,
                        implicit_mode: implicit,
                        tls_candidates: Vec::new(),
                        peer,
                        is_configured,
                        compression: "off".to_string(),
                    },
                )
                .await
                .map(|_| true);
            }
            // Plain pool mode: our delayed INFO (carrying the assigned
            // route_pool_idx) goes out now that the peer's INFO#1 has been
            // read — Go's exact non-compressed pooled-solicitor shape.
            let info = format!(
                "INFO {}\r\n",
                route_info_json(&server, None, my_idx, acc.as_deref())
            );
            wr.write_all(info.as_bytes())
                .await
                .map_err(|e| format!("cannot send route INFO: {}", e))?;
            wr.flush()
                .await
                .map_err(|e| format!("cannot flush route INFO: {}", e))?;
            let mut initial = line1.into_bytes();
            initial.extend_from_slice(&lo0);
            return steady_route(
                Arc::clone(&server),
                route_id,
                rd,
                wr,
                initial,
                String::new(),
                RouteCtx {
                    did_solicit: true,
                    my_idx,
                    chain: chain_addr,
                    initial_dedicated: acc.clone(),
                    acc_name: acc,
                    implicit_mode: implicit,
                    tls_candidates: Vec::new(),
                    peer,
                    is_configured,
                    compression: "off".to_string(),
                },
            )
            .await
            .map(|_| true);
        }
        // Legacy (pooling disabled, no compression) or dedicated
        // per-account conn without compression: speak immediately
        // (CONNECT+INFO batched, Go order — routeShouldDelayInfo is false
        // for both shapes).
        let handshake = format!(
            "CONNECT {}\r\nINFO {}\r\n",
            route_connect_json(&server, creds.as_ref()),
            route_info_json(&server, None, None, acc.as_deref())
        );
        return steady_route(
            Arc::clone(&server),
            route_id,
            rd,
            wr,
            Vec::new(),
            handshake,
            RouteCtx {
                did_solicit: true,
                my_idx: None,
                chain: chain_addr,
                // Arm the omitted-account parser before any peer byte is
                // parsed: the acceptor registers from our INFO and can
                // pipeline its resync RS± behind its INFO#1 (Go does).
                initial_dedicated: acc.clone(),
                acc_name: acc,
                implicit_mode: implicit,
                tls_candidates: Vec::new(),
                peer,
                is_configured,
                compression: "off".to_string(),
            },
        )
        .await
        .map(|_| true);
    }

    // Acceptor: INFO#1 goes out first, always plaintext. The compression
    // field announces our configured mode (Go announces it whenever the
    // mode is not "not supported", including "off"); route_pool_size is
    // advertised when pooling is enabled — but never a route_pool_idx
    // (Go: the acceptor's initial INFO must not carry one).
    let info1 = format!(
        "INFO {}\r\n",
        route_info_json(
            &server,
            server.opts.cluster_compression.as_deref(),
            None,
            None
        )
    );
    wr.write_all(info1.as_bytes())
        .await
        .map_err(|e| format!("cannot send route INFO: {}", e))?;
    wr.flush()
        .await
        .map_err(|e| format!("cannot flush route INFO: {}", e))?;
    // Consume the peer's opening lines: CONNECT arrives first (Go order),
    // and when compression is in play the solicitor's plaintext INFO#2
    // follows it — both must be read BEFORE any s2 bytes appear. ONE
    // BufReader spans both lines: each peek_line call would strand the
    // previous buffer's bytes outside the returned reader.
    let mut br = tokio::io::BufReader::new(rd);
    let mut prefix: Vec<u8> = Vec::new();
    // The negotiated-compression branch registers from the peer's DELAYED
    // INFO#3 (Go parity: its INFO#2 only feeds the negotiation, while the
    // pool idx rides INFO#3) — so it must not see the INFO lines in its
    // initial parse; keep a CONNECT-only prefix variant for it.
    let mut prefix_no_info: Vec<u8> = Vec::new();
    let mut line1 = String::new();
    tokio::time::timeout(Duration::from_secs(10), br.read_line(&mut line1))
        .await
        .map_err(|_| "timed out waiting for route CONNECT".to_string())?
        .map_err(|e| format!("route read error: {}", e))?;
    if line1.is_empty() {
        return Err("route closed before CONNECT".into());
    }
    prefix.extend_from_slice(line1.as_bytes());
    let mut info_line: Option<String> = None;
    if line1.starts_with("INFO ") {
        info_line = Some(line1);
    } else {
        prefix_no_info.extend_from_slice(prefix.as_slice());
        if line1.starts_with("CONNECT ") {
            // The peer's registration INFO follows its CONNECT — the
            // compression-negotiation INFO#2 or the plain delayed pool
            // INFO. Read it HERE (not inside steady_route) so a
            // dedicated conn's account is known before ANY frame is
            // parsed: Go pipelines CONNECT+INFO+RS± into one segment and
            // the omitted-account RS± form is a parse error without the
            // conn's route_account context.
            let mut line2 = String::new();
            tokio::time::timeout(Duration::from_secs(10), br.read_line(&mut line2))
                .await
                .map_err(|_| "timed out waiting for route INFO#2".to_string())?
                .map_err(|e| format!("route read error: {}", e))?;
            if line2.is_empty() {
                return Err("route closed before INFO#2".into());
            }
            prefix.extend_from_slice(line2.as_bytes());
            if line2.starts_with("INFO ") {
                info_line = Some(line2);
            } else {
                prefix_no_info.extend_from_slice(line2.as_bytes());
            }
        }
    }
    let leftover = br.buffer().to_vec();
    let rd = br.into_inner();
    // Go's dedicated per-account conn (route_account, e.g. pinned $SYS):
    // its frames omit the account token — arm the parser before any byte
    // is parsed (see steady_route's set_dedicated note).
    let initial_dedicated = info_line
        .as_ref()
        .and_then(|l| parse_route_info_dedicated(l));
    if want {
        if let Some(il) = &info_line {
            // Solicitor proposed compression with its plaintext INFO#2.
            let rcm = info_compression(il).unwrap_or_default();
            if let Some(sel) = select_compression_mode(cfg_mode, &rcm)? {
                let resolved = resolve_auto(&sel, start.elapsed());
                // The acceptor creates the s2 writer FIRST: its own INFO#2
                // travels compressed (Go parity).
                let mut cw = S2Writer::new(wr, level_for(&resolved));
                let info2 = format!(
                    "INFO {}\r\n",
                    route_info_json(
                        &server,
                        Some(&announce_mode(cfg_mode, &resolved)),
                        None,
                        None
                    )
                );
                cw.write_all(info2.as_bytes())
                    .await
                    .map_err(|e| format!("cannot send compressed route INFO: {}", e))?;
                cw.flush()
                    .await
                    .map_err(|e| format!("cannot flush compressed route INFO: {}", e))?;
                let cr = S2Reader::with_leftover(rd, leftover);
                tracing::info!(mode = %resolved, "route compression enabled (accept)");
                // Registration waits for the peer's delayed INFO#3 on the
                // compressed stream (it carries route_pool_idx and, on a
                // dedicated conn, route_account). Peek it HERE so the
                // parser is armed before any pipelined RS± is decoded —
                // the same race the plaintext prelude closes.
                let (cr, line3, lo3) = peek_line(cr, "compressed route INFO#3").await?;
                if !line3.starts_with("INFO ") {
                    return Err(format!(
                        "expected compressed route INFO#3, got: {}",
                        line3.trim()
                    ));
                }
                let ded3 = parse_route_info_dedicated(&line3);
                let mut initial = prefix_no_info;
                initial.extend_from_slice(line3.as_bytes());
                initial.extend_from_slice(&lo3);
                return steady_route(
                    Arc::clone(&server),
                    route_id,
                    cr,
                    cw,
                    initial,
                    String::new(),
                    RouteCtx {
                        did_solicit: false,
                        my_idx: None,
                        chain: None,
                        initial_dedicated: initial_dedicated.or(ded3),
                        acc_name: None,
                        implicit_mode: None,
                        tls_candidates,
                        peer,
                        is_configured: false,
                        compression: resolved.to_string(),
                    },
                )
                .await
                .map(|_| true);
            }
        }
    }
    // Plain acceptor: the consumed lines go back through the parser (the
    // peer's INFO here is its delayed pool INFO or the legacy immediate
    // one — either way it carries the registration data).
    prefix.extend_from_slice(&leftover);
    steady_route(
        Arc::clone(&server),
        route_id,
        rd,
        wr,
        prefix,
        String::new(),
        RouteCtx {
            did_solicit: false,
            my_idx: None,
            chain: None,
            initial_dedicated,
            acc_name: None,
            implicit_mode: None,
            tls_candidates,
            peer,
            is_configured: false,
            compression: "off".to_string(),
        },
    )
    .await
    .map(|_| true)
}

/// Read one line (with timeout) and return the reader, the line, and any
/// pipelined bytes behind it.
async fn peek_line<R: AsyncRead + Unpin>(
    rd: R,
    what: &str,
) -> Result<(R, String, Vec<u8>), String> {
    let mut br = tokio::io::BufReader::new(rd);
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(10), br.read_line(&mut line))
        .await
        .map_err(|_| format!("timed out waiting for {}", what))?
        .map_err(|e| format!("route read error: {}", e))?;
    if line.is_empty() {
        return Err(format!("route closed before {}", what));
    }
    let leftover = br.buffer().to_vec();
    Ok((br.into_inner(), line, leftover))
}

/// The `compression` field of an INFO line ("" when absent; None when the
/// line is not a parseable INFO).
fn info_compression(line: &str) -> Option<String> {
    let json = line.strip_prefix("INFO ")?.trim();
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    Some(
        v.get("compression")
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .to_string(),
    )
}

/// Per-connection context steady_route needs beyond the streams and the
/// initial bytes (bundled to keep the signature sane).
struct RouteCtx {
    did_solicit: bool,
    /// The solicitor's own pool index for this conn (assigned in
    /// handle_route before our delayed INFO went out); the acceptor uses
    /// None and takes the idx from the peer's INFO.
    my_idx: Option<u16>,
    /// Solicitor redial address — drives the chained pool dials.
    chain: Option<String>,
    /// The peer's `route_account` when its registration INFO was already
    /// consumed by the acceptor prelude (parser pre-arming).
    initial_dedicated: Option<String>,
    /// OUR dedicated per-account marker when soliciting a pinned-account
    /// conn (Go: connectToRoute's accName); None for pool/legacy dials
    /// and on the acceptor side (there the peer's INFO carries it).
    acc_name: Option<String>,
    /// Some(gossip_mode) when this conn was dialed from a flooded route
    /// INFO (Go: routeType Implicit + c.route.gossipMode); drives the
    /// re-forward decision at registration.
    implicit_mode: Option<u8>,
    /// Cert-subject username candidates from the peer leaf cert (Go's
    /// checkClientTLSCertSubject chain), extracted at the TLS handshake
    /// on the ACCEPTOR side — consumed by the CONNECT-time auth check
    /// when cluster tls map / check-known-urls is configured. Empty for
    /// plain conns and on the dialer side (Go authorizes only where the
    /// CONNECT is received).
    tls_candidates: Vec<(String, bool)>,
    /// Peer TCP address for /routez.
    peer: std::net::SocketAddr,
    /// The dial address is a configured `--route` URL (Go: is_configured).
    is_configured: bool,
    /// Negotiated compression mode for /routez ("off" when plain).
    compression: String,
}

/// Steady state of one route connection: `initial` is parsed before the
/// first socket read (handshake lines already consumed by negotiation),
/// `handshake` is queued to the writer on start (empty = nothing to send).
async fn steady_route<R, W>(
    server: Arc<Server>,
    route_id: u64,
    rd: R,
    wr: W,
    initial: Vec<u8>,
    handshake: String,
    ctx: RouteCtx,
) -> Result<(), String>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut reader = tokio::io::BufReader::new(rd);
    let (tx, rx) = mpsc::channel::<Bytes>(OUT_QUEUE);
    let pending_bytes = Arc::new(AtomicI64::new(0));
    let writer = tokio::spawn(route_writer(wr, rx, Arc::clone(&pending_bytes)));
    if !handshake.is_empty() && tx.send(Bytes::from(handshake)).await.is_err() {
        return Err("route closed during handshake".into());
    }

    let mut parser = RouteParser::default();
    // Frames on a dedicated per-account conn omit the account token; the
    // injection MUST be configured before parsing ANY byte: Go pipelines
    // CONNECT+INFO+RS± into one TCP segment, and parse() resolves whole
    // chunks — setting this at registration time (mid-chunk) is too late.
    parser.set_dedicated(ctx.initial_dedicated.clone());
    let mut buf = vec![0u8; 64 * 1024];
    let mut route: Option<Arc<Route>> = None;
    // The soliciting side never receives a CONNECT (acceptors don't send
    // one), so don't wait for it there.
    let mut got_connect = ctx.did_solicit;
    let mut pending_info: Option<serde_json::Value> = None;
    let heartbeat_tx = tx.clone();
    // Wakes the heartbeat task on teardown so it drops its channel clone;
    // without this the writer (and the cleanup await) would hang until the
    // next 30s tick — the route task would never exit and dial_loop would
    // never redial a dropped outbound route.
    let shutdown = Arc::new(Notify::new());

    let result: Result<(), String> = async {
        let mut pending = initial;
        loop {
            let cmds = if !pending.is_empty() {
                let p = std::mem::take(&mut pending);
                parser
                    .parse(&p)
                    .map_err(|e| format!("route protocol error: {}", e))?
            } else {
                let n = match reader.read(&mut buf).await {
                    Ok(0) => return Err("route EOF".into()),
                    Ok(n) => n,
                    Err(e) => return Err(format!("route read error: {}", e)),
                };
                if let Some(r) = &route {
                    r.touch(); // /routez idle = now - last received batch
                }
                parser
                    .parse(&buf[..n])
                    .map_err(|e| format!("route protocol error: {}", e))?
            };
            for cmd in cmds {
                match cmd {
                    RouteCommand::Info(json) => {
                        let v: serde_json::Value = match serde_json::from_str(&json) {
                            Ok(v) => v,
                            Err(_) => continue,
                        };
                        // Gossip about a gateway (Go: route INFOs with a
                        // non-empty `gateway` field dispatch to
                        // processGatewayInfoFromRoute → cmd 1 →
                        // processImplicitGateway): ensure we have our own
                        // outbound connection to that gateway.
                        if v.get("gateway_cmd").and_then(|c| c.as_u64())
                            == Some(crate::gateway::CMD_GOSSIP)
                        {
                            if let Some(name) = v.get("gateway").and_then(|g| g.as_str()) {
                                crate::gateway::process_implicit_gateway(
                                    &server,
                                    name,
                                    &crate::gateway::info_urls(&v),
                                );
                            }
                            continue;
                        }
                        if route.is_some() || pending_info.is_some() {
                            // B19: an INFO arriving asynchronously after
                            // registration is a flooded route INFO about
                            // ANOTHER remote (Go: processRouteInfo →
                            // processImplicitRoute); one from the
                            // registered remote itself is a URL update —
                            // ignored like Go's non-transition path.
                            if let (Some(r), Some(id)) =
                                (route.as_ref(), v.get("server_id").and_then(|i| i.as_str()))
                            {
                                if id != r.remote_server_id {
                                    process_implicit_route(&server, &v);
                                }
                            }
                            continue;
                        }
                        pending_info = Some(v);
                        if got_connect {
                            let r = register_route(
                                &server,
                                route_id,
                                &pending_info,
                                &ctx,
                                Arc::clone(&pending_bytes),
                                &tx,
                                &heartbeat_tx,
                                Arc::clone(&shutdown),
                            )?;
                            if let Some(acc) = &r.dedicated_account {
                                // Go: frames on a dedicated conn omit the
                                // account token; the parser injects the
                                // conn's account (c.route.accName).
                                parser.set_dedicated(Some(acc.clone()));
                            }
                            arm_pool_chain(&server, &r, ctx.did_solicit, &ctx.chain);
                            route = Some(r);
                        }
                    }
                    RouteCommand::Connect(json) => {
                        got_connect = true;
                        // B21/B22: Go's isRouterAuthorized order — when
                        // cluster tls map / check-known-urls is set, auth
                        // runs through the peer cert's username candidates
                        // and the CONNECT user/pass is NOT consulted;
                        // otherwise the user/pass pair (Go: processConnect
                        // runs checkAuthentication BEFORE
                        // processRouteConnect — the auth violation precedes
                        // the cluster-name check); nothing configured =
                        // open (Go: Cluster.Username == "" authorizes
                        // everyone).
                        if server.opts.cluster_tls_map || server.opts.cluster_tls_check_known_urls {
                            let mut ok = false;
                            for (cand, is_dns) in &ctx.tls_candidates {
                                if cand.is_empty() {
                                    continue;
                                }
                                if server.opts.cluster_tls_check_known_urls
                                    && *is_dns
                                    && route_dns_matches(cand, &server.opts.routes)
                                {
                                    ok = true;
                                    break;
                                }
                                if server.opts.cluster_tls_map {
                                    if let Some(u) = &server.opts.cluster_user {
                                        if crate::client::ct_eq(cand, u) {
                                            ok = true;
                                            break;
                                        }
                                    }
                                }
                            }
                            if !ok {
                                send_err(&tx, "Authorization Violation");
                                return Err("route authorization violation (cert subject)".into());
                            }
                        } else if let Some(want_user) = &server.opts.cluster_user {
                            let want_pass = server.opts.cluster_pass.as_deref().unwrap_or("");
                            let (got_user, got_pass) =
                                serde_json::from_str::<serde_json::Value>(&json)
                                    .ok()
                                    .map(|v| {
                                        (
                                            v.get("user")
                                                .and_then(|u| u.as_str())
                                                .unwrap_or("")
                                                .to_string(),
                                            v.get("pass")
                                                .and_then(|p| p.as_str())
                                                .unwrap_or("")
                                                .to_string(),
                                        )
                                    })
                                    .unwrap_or_default();
                            if !crate::client::ct_eq(&got_user, want_user)
                                || !crate::client::ct_eq(&got_pass, want_pass)
                            {
                                send_err(&tx, "Authorization Violation");
                                return Err("route authorization violation".into());
                            }
                        }
                        // Validate the cluster name early, like the Go server.
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&json) {
                            if let Some(c) = v.get("cluster").and_then(|c| c.as_str()) {
                                if !c.is_empty() && c != server.opts.cluster_name {
                                    return Err(format!(
                                        "cluster name mismatch in CONNECT: '{}' vs '{}'",
                                        c, server.opts.cluster_name
                                    ));
                                }
                            }
                        }
                        if let Some(info) = &pending_info {
                            if route.is_none() {
                                let r = register_route(
                                    &server,
                                    route_id,
                                    &Some(info.clone()),
                                    &ctx,
                                    Arc::clone(&pending_bytes),
                                    &tx,
                                    &heartbeat_tx,
                                    Arc::clone(&shutdown),
                                )?;
                                if let Some(acc) = &r.dedicated_account {
                                    parser.set_dedicated(Some(acc.clone()));
                                }
                                arm_pool_chain(&server, &r, ctx.did_solicit, &ctx.chain);
                                route = Some(r);
                            }
                        }
                    }
                    RouteCommand::RsPlus {
                        account,
                        subject,
                        queue,
                        weight,
                    } => {
                        let r = route.as_ref().ok_or("RS+ before route handshake")?;
                        let delta = r.apply_rs_plus(
                            account.clone(),
                            subject.clone(),
                            queue.clone(),
                            weight,
                        );
                        if delta != 0 {
                            // Go: route-received subs are re-advertised to
                            // gateways (the remote cluster's single outbound
                            // conn must see the whole cluster's interest).
                            server.update_route_gw_interest(
                                &account,
                                &subject,
                                queue.as_deref(),
                                delta,
                            );
                        }
                    }
                    RouteCommand::RsMinus {
                        account,
                        subject,
                        queue,
                    } => {
                        let r = route.as_ref().ok_or("RS- before route handshake")?;
                        let removed = r.apply_rs_minus(&account, &subject, queue.as_deref());
                        if removed > 0 {
                            server.update_route_gw_interest(
                                &account,
                                &subject,
                                queue.as_deref(),
                                -(removed as i64),
                            );
                        }
                    }
                    RouteCommand::APlus { .. } | RouteCommand::AMinus { .. } => {
                        // Unreachable: the route parser rejects A± unless
                        // allow_a is set (gateway connections only).
                        return Err("account interest op on route connection".into());
                    }
                    RouteCommand::Rmsg {
                        account,
                        subject,
                        reply,
                        queues,
                        payload,
                    } => {
                        let r = route.as_ref().ok_or("RMSG before route handshake")?;
                        r.note_in(payload.len() as u64);
                        server.route_publish(
                            route_id,
                            &account,
                            &subject,
                            reply.as_deref(),
                            None,
                            &payload,
                            &queues,
                        );
                    }
                    RouteCommand::Hmsg {
                        account,
                        subject,
                        reply,
                        queues,
                        headers,
                        payload,
                    } => {
                        let r = route.as_ref().ok_or("HMSG before route handshake")?;
                        r.note_in(headers.len() as u64 + payload.len() as u64);
                        server.route_publish(
                            route_id,
                            &account,
                            &subject,
                            reply.as_deref(),
                            Some(&headers),
                            &payload,
                            &queues,
                        );
                    }
                    RouteCommand::Ping => {
                        let _ = tx.try_send(Bytes::from_static(b"PONG\r\n"));
                    }
                    RouteCommand::Pong | RouteCommand::Ok => {}
                    RouteCommand::Err(msg) => {
                        return Err(format!("peer sent -ERR {}", msg));
                    }
                    RouteCommand::Kick => {
                        return Ok(()); // peer asked us to close; do so cleanly
                    }
                }
            }
        }
    }
    .await;

    // Cleanup: drop EVERY channel sender (the local Route Arc and the
    // heartbeat task both hold clones) so the writer drains and exits and
    // the socket halves are released — otherwise this task (and an
    // outbound dial_loop awaiting it) hangs until the next 30s tick.
    drop(route);
    server.unregister_route(route_id);
    shutdown.notify_one();
    drop(heartbeat_tx);
    drop(tx);
    let _ = writer.await;
    result
}

/// Pool chaining (Go: addRoute's `if pool && didSolicit && sz !=
/// effectivePoolSize` → startNewRoute + PING, dial on PONG). Go gates
/// each next dial on the PONG to prove authentication succeeded; we
/// have no route auth, so the next dial starts right after
/// registration — but strictly ONE at a time: spawning all missing
/// slots at once made the parallel dialers race for the SAME free idx
/// (they all read the peer's INFO#1 before any registration landed),
/// the losers got duplicate-rejected BY THE PEER (locally just an EOF)
/// and fell into the seconds-long jitter retry — delaying pool
/// completion past the data-check windows (observed as CI/compat
/// flakes). Sequential arming claims slots in order; each registration
/// arms exactly one more dial.
fn arm_pool_chain(server: &Arc<Server>, r: &Route, did_solicit: bool, chain: &Option<String>) {
    if !did_solicit || r.no_pool || r.dedicated_account.is_some() {
        return;
    }
    let Some(addr) = chain else { return };
    let eff = server.route_effective_pool(&r.remote_server_id) as usize;
    let have = server.route_count_for(&r.remote_server_id);
    if have < eff {
        // Chained conns inherit the parent's implicit type + gossip mode
        // (Go: startNewRoute keeps rtype/gossipMode in routeInfo).
        spawn_route_dial(
            Arc::clone(server),
            addr.clone(),
            r.meta.implicit.then_some(r.meta.gossip_mode),
        );
    }
}

/// Go's processImplicitRoute: a flooded route INFO names a remote we are
/// not connected to — dial it (Implicit type, carrying the INFO's
/// gossip_mode; Go RETRIES implicit routes on death, so the dial loop
/// follows the configured never-exit rules). A dedicated (route_account)
/// INFO dials only when WE pin the same account (Go: accRoutes
/// membership) and pooling is not disabled; the dial address is the
/// flooded `ip` field (Go uses info.IP, not info.URL).
fn process_implicit_route(server: &Arc<Server>, v: &serde_json::Value) {
    let Some(id) = v.get("server_id").and_then(|i| i.as_str()) else {
        return;
    };
    if id == server.server_id {
        return;
    }
    // Cluster mismatch: Go dials anyway and lets registration close the
    // conn; the INFO already carries the cluster name, so filter here
    // instead of spinning a futile redial loop.
    let cluster = v.get("cluster").and_then(|c| c.as_str()).unwrap_or("");
    if !cluster.is_empty() && cluster != server.opts.cluster_name {
        return;
    }
    // Go reuses the cluster user/pass for implicit dials when the INFO
    // says auth_required (processImplicitRoute: r.User =
    // UserPassword(opts.Cluster.Username, opts.Cluster.Password)); we
    // can only dial when we have that global pair configured — URL
    // userinfo cannot exist on a gossiped `ip` address.
    if v.get("auth_required")
        .and_then(|a| a.as_bool())
        .unwrap_or(false)
        && server.opts.cluster_user.is_none()
    {
        return;
    }
    let acc = v
        .get("route_account")
        .and_then(|a| a.as_str())
        .filter(|a| !a.is_empty())
        .map(String::from);
    if let Some(a) = &acc {
        // Go: bail when pooling is disabled; accRoutes membership means
        // the account is pinned locally ($SYS included on Go's side — we
        // do not auto-pin $SYS, so Go's flooded $SYS INFOs are skipped
        // here; its own dedicated conn still reaches us directly).
        if server.opts.cluster_pool_size < 1 {
            return;
        }
        if !server.opts.cluster_pinned_accounts.iter().any(|p| p == a) {
            return;
        }
        if server.route_dedicated_exists(id, a) {
            return;
        }
    } else if server.route_remote_known(id) {
        return;
    }
    if server.has_this_route_configured(v) {
        return;
    }
    let Some(ip) = v
        .get("ip")
        .and_then(|i| i.as_str())
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    let Some(addr) = normalize_url(ip) else {
        return;
    };
    let mode = v.get("gossip_mode").and_then(|m| m.as_u64()).unwrap_or(0) as u8;
    tracing::info!(remote = %id, %addr, "implicit route discovered via gossip");
    spawn_implicit_dial(Arc::clone(server), addr, acc, mode);
}

/// Validate the peer INFO and register + resynchronize the route.
/// `my_idx`: the solicitor's own pool index for this conn (assigned in
/// handle_route before our delayed INFO went out); the acceptor passes
/// None and takes the idx from the peer's INFO (Go: addRoute places
/// non-solicited conns at info.RoutePoolIdx).
#[allow(clippy::too_many_arguments)]
fn register_route(
    server: &Server,
    route_id: u64,
    info: &Option<serde_json::Value>,
    ctx: &RouteCtx,
    pending_bytes: Arc<AtomicI64>,
    tx: &mpsc::Sender<Bytes>,
    heartbeat_tx: &mpsc::Sender<Bytes>,
    shutdown: Arc<Notify>,
) -> Result<Arc<Route>, String> {
    let v = info.as_ref().ok_or("no peer INFO received")?;
    let remote_id = v["server_id"]
        .as_str()
        .ok_or("route INFO missing server_id")?
        .to_string();
    let cluster = v["cluster"].as_str().unwrap_or("");
    if cluster != server.opts.cluster_name {
        return Err(format!(
            "cluster name mismatch: '{}' vs '{}'",
            cluster, server.opts.cluster_name
        ));
    }
    if remote_id == server.server_id {
        return Err("route to self detected".into());
    }
    // NOTE: the INFO `compression` field is the peer's CONFIGURED-mode
    // announcement, not a claim about the live framing (Go negotiates via
    // the double-INFO exchange and never rejects on this field), so it is
    // intentionally not validated here.
    // Pool identity (Go: route_account marks a dedicated per-account conn;
    // a missing route_pool_size marks a legacy/no-pool peer; the idx comes
    // from our own assignment when soliciting, else from the peer's INFO).
    // On a solicited dedicated conn the peer's INFO carries no
    // route_account — OUR ctx.acc_name is the marker.
    let dedicated = ctx.acc_name.clone().or_else(|| {
        v.get("route_account")
            .and_then(|a| a.as_str())
            .filter(|a| !a.is_empty())
            .map(String::from)
    });
    // Dedicated duplicate guard for the dialer: another conn (our earlier
    // dial or the peer's) already carries this account. Deliberately NOT a
    // "duplicate route" error — that string triggers the pool's 100ms
    // fast-retry, which would hot-loop here; the healthy conn is not going
    // anywhere, so the normal jittered backoff applies.
    if ctx.acc_name.is_some() {
        if let Some(acc) = &dedicated {
            if server.route_dedicated_exists(&remote_id, acc) {
                return Err(format!("dedicated route for {} already present", acc));
            }
        }
    }
    let peer_size = v
        .get("route_pool_size")
        .and_then(|s| s.as_i64())
        .unwrap_or(0)
        .max(0) as u16;
    let no_pool = peer_size == 0;
    let pool_idx = match (&ctx.my_idx, &dedicated) {
        (_, Some(_)) => 0, // dedicated conns sit outside the pool
        (Some(i), None) => *i,
        (None, None) => v
            .get("route_pool_idx")
            .and_then(|i| i.as_u64())
            .unwrap_or(0) as u16,
    };
    let meta = RouteMeta {
        did_solicit: ctx.did_solicit,
        is_configured: ctx.is_configured,
        implicit: ctx.implicit_mode.is_some(),
        gossip_mode: ctx.implicit_mode.unwrap_or(0),
        remote_name: v
            .get("server_name")
            .and_then(|n| n.as_str())
            .unwrap_or("")
            .to_string(),
        compression: ctx.compression.clone(),
        peer_ip: ctx.peer.ip().to_string(),
        peer_port: ctx.peer.port(),
    };
    // B25: the client URLs this INFO contributes to cluster discovery
    // (Go: info.ClientConnectURLs; dedicated conns contribute none —
    // Go's dedicated addRoute branch never runs the URL doOnce).
    let connect_urls: Vec<String> = if dedicated.is_some() {
        Vec::new()
    } else {
        v.get("connect_urls")
            .and_then(|u| u.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|u| u.as_str())
                    .filter(|u| !u.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default()
    };
    // B29: the peer's contributed ws URLs (Go: c.route.wsConnURLs =
    // info.WSConnectURLs); dedicated conns contribute none, as above.
    let ws_connect_urls: Vec<String> = if dedicated.is_some() {
        Vec::new()
    } else {
        v.get("ws_connect_urls")
            .and_then(|u| u.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|u| u.as_str())
                    .filter(|u| !u.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default()
    };
    let r = Arc::new(Route::new(
        route_id,
        remote_id.clone(),
        meta,
        v["headers"].as_bool().unwrap_or(false),
        pool_idx,
        no_pool,
        dedicated.clone(),
        connect_urls,
        ws_connect_urls,
        pending_bytes,
        tx.clone(),
    ));
    server
        .register_route(Arc::clone(&r))
        .map_err(|e| format!("duplicate route: {}", e))?;
    server.set_remote_pool_size(&remote_id, peer_size);
    if let Some(acc) = &dedicated {
        // Go invariant: a pinned account's interest lives ONLY on its
        // dedicated conn (Go: acc.routePoolIdx < 0 from account creation
        // + removeRemoteSubsForAcc on transitions). Until this conn
        // registered, our updates for the account may have ridden the
        // pool/no-pool conns to the same remote — withdraw them so the
        // peer never holds the interest on two conn classes (that would
        // double-deliver messages for the account). Unknown RS- are
        // ignored by both implementations.
        server.retract_account_from_pool_conns(&remote_id, acc);
    }
    resync_interest(server, &r);
    // Cluster-wide side effects run ONCE per remote on its first pool
    // conn (Go's addRoute doOnce block): gateway configs and JetStream
    // metadata sync ride the idx-0 (or no-pool) connection only.
    if dedicated.is_none() && pool_idx == 0 {
        // B25: merge the peer's contributed client URLs into the
        // cluster-wide discovery set and push async INFOs to our clients
        // when the set changed (Go: addRoute doOnce →
        // addConnectURLsAndSendINFOToClients unless no_advertise).
        // B29: the peer's ws URLs merge in the same call (Go handles
        // both sets in one updateServerINFOAndSendINFOToClients).
        server.add_route_urls(&r.connect_urls, &r.ws_connect_urls);
        // Go: sendGatewayConfigsToRoute — a freshly joined cluster peer
        // must learn every gateway we have an actual outbound connection
        // to, so it can dial them itself (the super-cluster mesh spans
        // the whole local cluster).
        for (name, urls) in server.gw_urls_snapshot() {
            if server.has_outbound_gateway(&name) {
                r.send(Bytes::from(crate::gateway::gossip_info_frame(
                    server, &name, &urls, true,
                )));
            }
        }
        // Full JetStream metadata sync, sent directly on the fresh route
        // (not interest-matched: the peer's CTL advertisement may not have
        // arrived yet). Both ends do this on registration; application is
        // idempotent.
        if let Some(js) = &server.js {
            for frame in js.cluster_sync_frames(server) {
                r.send(frame);
            }
        }
    }
    // B19: flood the peer's INFO to every OTHER remote (Go's
    // forwardNewRouteInfoToKnownServers) so they can dial it implicitly.
    // Pool/no-pool conns flood once per remote (the doOnce conn); a
    // dedicated conn floods on every registration (Go's accRoutes
    // len > 1 branch carries the route_account INFO).
    if dedicated.is_some() || pool_idx == 0 {
        server.forward_new_route_info(&r, v);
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
    tracing::info!(
        route = route_id,
        remote = %r.remote_server_id,
        "route established"
    );
    Ok(r)
}

async fn route_writer<W>(mut wr: W, mut rx: mpsc::Receiver<Bytes>, pending: Arc<AtomicI64>)
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    // Burst coalescing, same as the client writer: drain the queued burst
    // into one contiguous buffer, single write syscall per batch.
    let mut buf = BytesMut::with_capacity(64 * 1024);
    loop {
        match rx.recv().await {
            Some(data) => buf.extend_from_slice(&data),
            None => break,
        }
        while buf.len() < MAX_ROUTE_WRITE_BATCH {
            match rx.try_recv() {
                Ok(data) => buf.extend_from_slice(&data),
                Err(_) => break,
            }
        }
        if wr.write_all(&buf).await.is_err() {
            break;
        }
        // Flush matters when the writer is an S2Writer (compression
        // buffers plaintext until flush); a no-op on plain streams.
        if wr.flush().await.is_err() {
            break;
        }
        pending.fetch_sub(buf.len() as i64, Ordering::Relaxed);
        buf.clear();
    }
    let _ = wr.shutdown().await;
}

/// Advertise all aggregated local interest (plus interest received from
/// remote gateways) to a freshly registered route.
/// Resync aggregated interest onto a freshly registered route, filtered
/// by the conn's pool role (Go: sendSubsToRoute(c, idx) sends only the
/// accounts whose routePoolIdx matches; a dedicated conn gets only its
/// account, in the omitted-account form — sendSubsToRoute(c, -1, accName);
/// a no-pool conn gets everything). Pinned accounts never ride pool conns
/// (Go: their routePoolIdx is negative), and accounts that already have a
/// dedicated conn to this remote stay on it.
fn resync_interest(server: &Server, route: &Route) {
    let size = server.opts.cluster_pool_size;
    if let Some(dacc) = &route.dedicated_account {
        for (account, subject, queue, weight) in server.route_interest_snapshot() {
            if &account == dacc {
                route.send(Bytes::from(rs_plus_frame_ded(
                    &subject,
                    queue.as_deref(),
                    weight,
                )));
            }
        }
        for (account, subject, queue, weight) in server.gw_interest_snapshot() {
            if &account == dacc {
                route.send(Bytes::from(rs_plus_frame_ded(
                    &subject,
                    queue.as_deref(),
                    weight,
                )));
            }
        }
        return;
    }
    let wanted = |account: &str| -> bool {
        // Pinned accounts travel only on their dedicated conn (when this
        // remote is a no-pool legacy peer it cannot have one — Go still
        // sends pinned-account interest to noPool remotes).
        if !route.no_pool
            && server
                .opts
                .cluster_pinned_accounts
                .iter()
                .any(|p| p == account)
        {
            return false;
        }
        // The account already has a dedicated conn to this remote (e.g.
        // the peer pinned it and dialed us): its interest belongs there.
        if server.route_dedicated_exists(&route.remote_server_id, account) {
            return false;
        }
        route.no_pool || route_pool_idx(account, size) == route.pool_idx
    };
    for (account, subject, queue, weight) in server.route_interest_snapshot() {
        if wanted(&account) {
            route.send(Bytes::from(rs_plus_frame(
                &account,
                &subject,
                queue.as_deref(),
                weight,
            )));
        }
    }
    for (account, subject, queue, weight) in server.gw_interest_snapshot() {
        if wanted(&account) {
            route.send(Bytes::from(rs_plus_frame(
                &account,
                &subject,
                queue.as_deref(),
                weight,
            )));
        }
    }
}

/// Globally unique id for a client subscription on this server.
pub fn sub_key(cid: u64, sid: &str) -> String {
    format!("{}:{}", cid, sid)
}

/// Queue a `-ERR '<msg>'` frame (Go's sendErr shape).
fn send_err(tx: &mpsc::Sender<Bytes>, msg: &str) {
    let _ = tx.try_send(Bytes::from(format!("-ERR '{}'\r\n", msg)));
}

/// Go's dnsAltNameMatches over OUR configured route URLs (cluster tls
/// `verify_cert_and_check_known_urls`): scheme, userinfo and port are
/// stripped like url.Hostname(), then RFC 6125 label matching
/// (leftmost-only single-label wildcard, case-insensitive).
fn route_dns_matches(dns: &str, routes: &[String]) -> bool {
    routes.iter().filter_map(|u| normalize_url(u)).any(|hp| {
        let hostport = hp.rsplit_once('@').map(|(_, h)| h).unwrap_or(&hp);
        let host = hostport
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(hostport);
        crate::x509lite::dns_labels_match(dns, host)
    })
}

pub fn rs_plus_frame(account: &str, subject: &str, queue: Option<&str>, weight: u64) -> String {
    match queue {
        Some(q) => format!("RS+ {} {} {} {}\r\n", account, subject, q, weight),
        None => format!("RS+ {} {}\r\n", account, subject),
    }
}

pub fn rs_minus_frame(account: &str, subject: &str, queue: Option<&str>) -> String {
    match queue {
        Some(q) => format!("RS- {} {} {}\r\n", account, subject, q),
        None => format!("RS- {} {}\r\n", account, subject),
    }
}

/// Dedicated per-account conn form (Go's pinned accounts): the account
/// token is OMITTED — the conn's `route_account` implies it (Go:
/// addRouteSubOrUnsubProtoToBuf appends accName only when
/// `len(c.route.accName) == 0`).
pub fn rs_plus_frame_ded(subject: &str, queue: Option<&str>, weight: u64) -> String {
    match queue {
        Some(q) => format!("RS+ {} {} {}\r\n", subject, q, weight),
        None => format!("RS+ {}\r\n", subject),
    }
}

/// Dedicated-conn RS- (account token omitted; see rs_plus_frame_ded).
pub fn rs_minus_frame_ded(subject: &str, queue: Option<&str>) -> String {
    match queue {
        Some(q) => format!("RS- {} {}\r\n", subject, q),
        None => format!("RS- {}\r\n", subject),
    }
}

pub fn rmsg_frame(
    account: &str,
    subject: &str,
    reply: Option<&str>,
    payload: &[u8],
    queues: &[String],
) -> Bytes {
    rmsg_inner(Some(account), subject, reply, payload, queues)
}

/// Dedicated-conn RMSG (account token omitted; see rs_plus_frame_ded —
/// Go's processMsgResults appends acc.Name only when the target route's
/// accName is empty).
pub fn rmsg_frame_ded(
    subject: &str,
    reply: Option<&str>,
    payload: &[u8],
    queues: &[String],
) -> Bytes {
    rmsg_inner(None, subject, reply, payload, queues)
}

fn rmsg_inner(
    account: Option<&str>,
    subject: &str,
    reply: Option<&str>,
    payload: &[u8],
    queues: &[String],
) -> Bytes {
    // Build directly into the final buffer — no intermediate header String.
    use std::io::Write;
    let mut frame =
        Vec::with_capacity(account.map_or(0, |a| a.len()) + subject.len() + payload.len() + 32);
    let _ = write!(frame, "RMSG");
    if let Some(a) = account {
        let _ = write!(frame, " {}", a);
    }
    let _ = write!(frame, " {}", subject);
    if queues.is_empty() {
        if let Some(r) = reply {
            let _ = write!(frame, " {}", r);
        }
    } else if let Some(r) = reply {
        // '+' indicator: reply followed by the queue-group guidance list.
        let _ = write!(frame, " + {}", r);
        for q in queues {
            let _ = write!(frame, " {}", q);
        }
    } else {
        // '|' indicator: no reply, queue-group guidance list only.
        frame.extend_from_slice(b" |");
        for q in queues {
            let _ = write!(frame, " {}", q);
        }
    }
    let _ = writeln!(frame, " {}\r", payload.len());
    frame.extend_from_slice(payload);
    frame.extend_from_slice(b"\r\n");
    Bytes::from(frame)
}

/// Routed message with headers (HMSG). Same argument layout as RMSG but with
/// two trailing sizes `<hdr_len> <total_len>`; the body is `headers` (hdr_len
/// bytes) immediately followed by `payload`, and total_len = hdr_len + payload.
pub fn hmsg_frame(
    account: &str,
    subject: &str,
    reply: Option<&str>,
    headers: &[u8],
    payload: &[u8],
    queues: &[String],
) -> Bytes {
    hmsg_inner(Some(account), subject, reply, headers, payload, queues)
}

/// Dedicated-conn HMSG (account token omitted; see rs_plus_frame_ded).
pub fn hmsg_frame_ded(
    subject: &str,
    reply: Option<&str>,
    headers: &[u8],
    payload: &[u8],
    queues: &[String],
) -> Bytes {
    hmsg_inner(None, subject, reply, headers, payload, queues)
}

fn hmsg_inner(
    account: Option<&str>,
    subject: &str,
    reply: Option<&str>,
    headers: &[u8],
    payload: &[u8],
    queues: &[String],
) -> Bytes {
    use std::io::Write;
    let hdr_len = headers.len();
    let total_len = hdr_len + payload.len();
    let mut frame =
        Vec::with_capacity(account.map_or(0, |a| a.len()) + subject.len() + total_len + 48);
    let _ = write!(frame, "HMSG");
    if let Some(a) = account {
        let _ = write!(frame, " {}", a);
    }
    let _ = write!(frame, " {}", subject);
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
    let _ = writeln!(frame, " {} {}\r", hdr_len, total_len);
    frame.extend_from_slice(headers);
    frame.extend_from_slice(payload);
    frame.extend_from_slice(b"\r\n");
    Bytes::from(frame)
}

/// FNV-32a (Go's computeRoutePoolIdx hash): identical results on both
/// implementations keep account→pool-index mapping consistent in mixed
/// clusters.
pub(crate) fn fnv32a(data: &[u8]) -> u32 {
    let mut h: u32 = 2166136261;
    for b in data {
        h ^= *b as u32;
        h = h.wrapping_mul(16777619);
    }
    h
}

/// Go's computeRoutePoolIdx: the pool connection index that carries an
/// account's interest and messages. Always 0 when pooling is off/one.
pub(crate) fn route_pool_idx(account: &str, pool_size: i32) -> u16 {
    if pool_size <= 1 {
        return 0;
    }
    (fnv32a(account.as_bytes()) % pool_size as u32) as u16
}

/// Go's effectivePoolSize: `max(ours, theirs)` — but pooling only engages
/// when BOTH sides advertise it (own size >= 1 and the peer's INFO
/// carried route_pool_size > 0); otherwise the pair stays on one legacy
/// connection.
pub(crate) fn effective_pool(own: i32, peer: u16) -> u16 {
    if own < 1 || peer == 0 {
        1
    } else {
        (own as u16).max(peer)
    }
}

/// The peer's `route_account` from an INFO line, when set (Go's dedicated
/// per-account conn, e.g. its pinned $SYS route).
fn parse_route_info_dedicated(line: &str) -> Option<String> {
    let json = line.strip_prefix("INFO ")?;
    let v: serde_json::Value = serde_json::from_str(json.trim()).ok()?;
    v.get("route_account")
        .and_then(|a| a.as_str())
        .filter(|a| !a.is_empty())
        .map(String::from)
}

/// The peer's (server_id, advertised route_pool_size) from an INFO line;
/// size 0 when the field is absent (legacy peer).
fn parse_route_info_id_size(line: &str) -> Option<(String, u16)> {
    let json = line.strip_prefix("INFO ")?;
    let v: serde_json::Value = serde_json::from_str(json.trim()).ok()?;
    let id = v.get("server_id")?.as_str()?.to_string();
    let size = v
        .get("route_pool_size")
        .and_then(|s| s.as_i64())
        .unwrap_or(0)
        .max(0) as u16;
    Some((id, size))
}

/// `pool_idx`: the sender's assigned pool index for this INFO (dialer's
/// delayed INFO); `None` omits the field (Go: route_pool_idx omitempty —
/// idx 0 travels absent). `route_pool_size` is advertised whenever
/// pooling is enabled (Go: `if ps := opts.Cluster.PoolSize; ps > 0`).
/// `acc_name`: the dedicated per-account conn marker (Go's route_account,
/// omitempty) — set on solicited dedicated conns only; the acceptor's own
/// INFO never carries one.
fn route_info_json(
    server: &Server,
    compression: Option<&str>,
    pool_idx: Option<u16>,
    acc_name: Option<&str>,
) -> String {
    let mut v = serde_json::json!({
        "server_id": server.server_id,
        "server_name": server.opts.server_name,
        "version": env!("CARGO_PKG_VERSION"),
        "proto": 1,
        "host": server.opts.host,
        "port": server.opts.cluster_port.unwrap_or(0),
        "headers": true,
        // Go: info.AuthRequired = opts.Cluster.Username != "" — the route
        // INFO advertises OUR OWN auth requirement; dialers answer with
        // credentials in CONNECT.
        "auth_required": server.opts.cluster_user.is_some(),
        "tls_required": server.route_tls_acceptor.is_some(),
        "max_payload": server.opts.max_payload,
        "cluster": server.opts.cluster_name,
    });
    // Go announces the configured mode whenever it is not "not supported"
    // (including "off"); the INFO#2 of a negotiated link carries the
    // announced/selected mode instead.
    if let Some(c) = compression {
        v["compression"] = serde_json::Value::String(c.to_string());
    }
    if server.opts.cluster_pool_size >= 1 {
        v["route_pool_size"] = serde_json::json!(server.opts.cluster_pool_size);
    }
    if let Some(idx) = pool_idx.filter(|i| *i > 0) {
        v["route_pool_idx"] = serde_json::json!(idx);
    }
    if let Some(a) = acc_name.filter(|a| !a.is_empty()) {
        v["route_account"] = serde_json::json!(a);
    }
    // B25: cluster discovery — our full client-URL set (own + learned)
    // rides every route INFO unless suppressed (Go: generateRouteInfo
    // includes ClientConnectURLs unless Cluster.NoAdvertise), which is
    // how URLs propagate transitively across the mesh.
    if !server.opts.cluster_no_advertise {
        let urls = server.all_client_urls();
        if !urls.is_empty() {
            v["connect_urls"] = serde_json::json!(urls);
        }
        // B29: the ws URL set rides route INFOs the same way (Go:
        // generateRouteInfo includes WSConnectURLs unless
        // Cluster.NoAdvertise) — this is how ws clients discover the
        // whole cluster's ws endpoints.
        let ws_urls = server.all_ws_urls();
        if !ws_urls.is_empty() {
            v["ws_connect_urls"] = serde_json::json!(ws_urls);
        }
    }
    v.to_string()
}

/// Build the route CONNECT. `creds`: user/pass for route authentication
/// (Go's sendRouteConnect takes them from the route URL's userinfo — the
/// global cluster authorization pair rides configured URLs there, and
/// implicit dials to `auth_required` remotes get it attached; both
/// omitted from the JSON when absent, Go's omitempty).
fn route_connect_json(server: &Server, creds: Option<&(String, String)>) -> String {
    // Must NOT contain "lang" (Go uses that to detect clients hitting the
    // route port) and must not advertise lnoc/ln (leafnode origin support).
    let mut v = serde_json::json!({
        "echo": true,
        "verbose": false,
        "pedantic": false,
        "tls_required": server.route_tls_acceptor.is_some(),
        "headers": true,
        "name": server.server_id,
        "cluster": server.opts.cluster_name,
    });
    if let Some((u, p)) = creds {
        v["user"] = serde_json::json!(u);
        v["pass"] = serde_json::json!(p);
    }
    v.to_string()
}

// ---------------------------------------------------------------------------
// Route protocol parser (same fragmentation-safe design as the client parser)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteCommand {
    Info(String),
    Connect(String),
    RsPlus {
        account: String,
        subject: String,
        queue: Option<String>,
        weight: u64,
    },
    RsMinus {
        account: String,
        subject: String,
        queue: Option<String>,
    },
    /// Gateway-only: the remote cluster has interest in the whole account
    /// (re-enables sending after an `A-`). Never produced when the parser's
    /// `allow_a` is false (plain route connections).
    APlus {
        account: String,
    },
    /// Gateway-only: the remote cluster has NO interest in the account.
    AMinus {
        account: String,
    },
    Rmsg {
        account: String,
        subject: String,
        reply: Option<String>,
        /// Queue groups the receiver should deliver to (directed guidance
        /// from the sender's weighted pick). Empty = plain delivery only.
        queues: Vec<String>,
        payload: Vec<u8>,
    },
    Hmsg {
        account: String,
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
    Kick,
}

#[derive(Debug, Default)]
enum RState {
    #[default]
    Op,
    Payload {
        account: String,
        subject: String,
        reply: Option<String>,
        queues: Vec<String>,
        /// Some(hdr_len) for HMSG; None for RMSG.
        hdr: Option<usize>,
        total: usize,
    },
    Trailer {
        consumed: u8,
    },
}

enum RLineAction {
    None,
    Cmd(RouteCommand),
    Payload {
        account: String,
        subject: String,
        reply: Option<String>,
        queues: Vec<String>,
        hdr: Option<usize>,
        total: usize,
    },
}

const MAX_ROUTE_LINE: usize = 32 * 1024;

#[derive(Debug, Default)]
pub struct RouteParser {
    state: RState,
    line: Vec<u8>,
    payload: Vec<u8>,
    /// Gateway connections also speak `A+`/`A-` (account interest); plain
    /// route connections must reject them (Go parser: 'A' is a parse error
    /// for ROUTER kind). Set true for gateway parsing.
    pub allow_a: bool,
    /// Dedicated per-account route conn (Go's route_account, e.g. the
    /// pinned $SYS conn): on such conns Go OMITS the account token from
    /// RS±/RMSG frames and the receiver injects the conn's account before
    /// parsing (c.route.accName prepend). Set once the peer's INFO
    /// registers the conn as dedicated.
    dedicated: Option<String>,
}

impl RouteParser {
    /// Parser for gateway connections: identical grammar plus the
    /// account-level `A+`/`A-` interest ops.
    pub fn gateway() -> Self {
        Self {
            allow_a: true,
            ..Default::default()
        }
    }

    /// Bind the parser to a dedicated per-account conn: account tokens
    /// are implicit on those frames from now on.
    pub fn set_dedicated(&mut self, account: Option<String>) {
        self.dedicated = account;
    }

    pub fn parse(&mut self, data: &[u8]) -> Result<Vec<RouteCommand>, String> {
        let mut out = Vec::new();
        let mut i = 0;
        loop {
            // Emit an already-complete payload without consuming input
            // (zero-byte RMSG at the end of a chunk).
            if let RState::Payload { total, .. } = &self.state {
                if self.payload.len() >= *total {
                    let st = std::mem::take(&mut self.state);
                    if let RState::Payload {
                        account,
                        subject,
                        reply,
                        queues,
                        hdr,
                        ..
                    } = st
                    {
                        let buf = std::mem::take(&mut self.payload);
                        out.push(match hdr {
                            Some(h) => RouteCommand::Hmsg {
                                account,
                                subject,
                                reply,
                                queues,
                                headers: buf[..h].to_vec(),
                                payload: buf[h..].to_vec(),
                            },
                            None => RouteCommand::Rmsg {
                                account,
                                subject,
                                reply,
                                queues,
                                payload: buf,
                            },
                        });
                        self.state = RState::Trailer { consumed: 0 };
                        continue;
                    }
                }
            }
            if i >= data.len() {
                break;
            }
            let state = std::mem::take(&mut self.state);
            self.state = match state {
                RState::Op => match data[i..].iter().position(|&b| b == b'\n') {
                    Some(pos) => {
                        self.line.extend_from_slice(&data[i..i + pos]);
                        i += pos + 1;
                        let raw = std::mem::take(&mut self.line);
                        match process_line(&raw, self.allow_a, self.dedicated.as_deref())? {
                            RLineAction::None => RState::Op,
                            RLineAction::Cmd(c) => {
                                out.push(c);
                                RState::Op
                            }
                            RLineAction::Payload {
                                account,
                                subject,
                                reply,
                                queues,
                                hdr,
                                total,
                            } => {
                                self.payload.reserve(total);
                                RState::Payload {
                                    account,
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
                        if self.line.len() > MAX_ROUTE_LINE {
                            return Err("route protocol line too long".into());
                        }
                        i = data.len();
                        RState::Op
                    }
                },
                RState::Payload {
                    account,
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
                    RState::Payload {
                        account,
                        subject,
                        reply,
                        queues,
                        hdr,
                        total,
                    }
                }
                RState::Trailer { consumed } => {
                    let b = data[i];
                    if b == b'\n' {
                        i += 1;
                        RState::Op
                    } else if b == b'\r' && consumed == 0 {
                        i += 1;
                        RState::Trailer { consumed: 1 }
                    } else {
                        return Err("expected CRLF after route payload".into());
                    }
                }
            };
        }
        Ok(out)
    }
}

fn process_line(raw: &[u8], allow_a: bool, dedicated: Option<&str>) -> Result<RLineAction, String> {
    let text = String::from_utf8_lossy(raw);
    let text = text.trim_end_matches('\r').trim();
    if text.is_empty() {
        return Ok(RLineAction::None);
    }
    let mut it = text.split_whitespace();
    let op = it.next().unwrap();
    let action = match op.to_ascii_uppercase().as_str() {
        "PING" => RLineAction::Cmd(RouteCommand::Ping),
        "PONG" => RLineAction::Cmd(RouteCommand::Pong),
        "+OK" => RLineAction::Cmd(RouteCommand::Ok),
        "-ERR" => RLineAction::Cmd(RouteCommand::Err(text[op.len()..].trim().to_string())),
        "KICK" => RLineAction::Cmd(RouteCommand::Kick),
        "INFO" => RLineAction::Cmd(RouteCommand::Info(text[op.len()..].trim().to_string())),
        "CONNECT" => RLineAction::Cmd(RouteCommand::Connect(text[op.len()..].trim().to_string())),
        // Leafnode-origin interest ops: we never advertise support, but
        // tolerate and ignore them instead of dropping the route.
        "LS+" | "LS-" => RLineAction::None,
        // Gateway account-level interest ops (Go: only valid on GATEWAY
        // connections; a route receiving them is a parse error).
        "A+" | "A-" => {
            if !allow_a {
                return Err(format!("{} is not valid on a route connection", op));
            }
            let args: Vec<&str> = it.collect();
            if args.len() != 1 {
                return Err("A+/A- takes exactly one account".into());
            }
            if op.ends_with('+') {
                RLineAction::Cmd(RouteCommand::APlus {
                    account: args[0].to_string(),
                })
            } else {
                RLineAction::Cmd(RouteCommand::AMinus {
                    account: args[0].to_string(),
                })
            }
        }
        "RS+" => {
            let mut args: Vec<&str> = it.collect();
            if let Some(acc) = dedicated {
                // Dedicated per-account conn: the account token is
                // implicit in every frame (Go prepends c.route.accName
                // before parsing the args).
                args.insert(0, acc);
            }
            match args.len() {
                2 => RLineAction::Cmd(RouteCommand::RsPlus {
                    account: args[0].to_string(),
                    subject: args[1].to_string(),
                    queue: None,
                    weight: 1,
                }),
                4 => RLineAction::Cmd(RouteCommand::RsPlus {
                    account: args[0].to_string(),
                    subject: args[1].to_string(),
                    queue: Some(args[2].to_string()),
                    weight: args[3].parse().unwrap_or(1),
                }),
                _ => return Err("RS+ takes account subject [queue weight]".into()),
            }
        }
        "RS-" => {
            let mut args: Vec<&str> = it.collect();
            if let Some(acc) = dedicated {
                args.insert(0, acc);
            }
            match args.len() {
                2 => RLineAction::Cmd(RouteCommand::RsMinus {
                    account: args[0].to_string(),
                    subject: args[1].to_string(),
                    queue: None,
                }),
                3 => RLineAction::Cmd(RouteCommand::RsMinus {
                    account: args[0].to_string(),
                    subject: args[1].to_string(),
                    queue: Some(args[2].to_string()),
                }),
                _ => return Err("RS- takes account subject [queue]".into()),
            }
        }
        "RMSG" => {
            let mut args: Vec<&str> = it.collect();
            if let Some(acc) = dedicated {
                args.insert(0, acc);
            }
            if args.len() < 3 {
                return Err("RMSG takes account subject [reply] bytes".into());
            }
            let (account, subject) = (args[0].to_string(), args[1].to_string());
            let (reply, queues, nbytes) = if args.len() == 3 {
                (None, Vec::new(), args[2])
            } else if args.len() == 4 {
                (Some(args[2].to_string()), Vec::new(), args[3])
            } else {
                // Extended form: args[2] is a reply indicator ('+' or '|'),
                // followed by an optional reply, queue names, and the size.
                // The queue list is directed guidance: the sender already
                // picked this route for those queue groups.
                match args[2] {
                    "+" => (
                        Some(args[3].to_string()),
                        args[4..args.len() - 1]
                            .iter()
                            .map(|s| s.to_string())
                            .collect(),
                        args[args.len() - 1],
                    ),
                    "|" => (
                        None,
                        args[3..args.len() - 1]
                            .iter()
                            .map(|s| s.to_string())
                            .collect(),
                        args[args.len() - 1],
                    ),
                    other => {
                        return Err(format!("bad RMSG reply indicator: {}", other));
                    }
                }
            };
            let total: usize = nbytes
                .parse()
                .map_err(|_| "RMSG byte count must be a number".to_string())?;
            RLineAction::Payload {
                account,
                subject,
                reply,
                queues,
                hdr: None,
                total,
            }
        }
        // HMSG mirrors RMSG with two trailing sizes: <hdr_len> <total_len>.
        // Go: processRoutedHeaderMsgArgs (server/route.go).
        "HMSG" => {
            let mut args: Vec<&str> = it.collect();
            if let Some(acc) = dedicated {
                args.insert(0, acc);
            }
            if args.len() < 4 {
                return Err("HMSG takes account subject [reply] hdr total".into());
            }
            let (account, subject) = (args[0].to_string(), args[1].to_string());
            let (reply, queues, hdr_s, total_s) = if args.len() == 4 {
                (None, Vec::new(), args[2], args[3])
            } else if args.len() == 5 {
                (Some(args[2].to_string()), Vec::new(), args[3], args[4])
            } else {
                match args[2] {
                    "+" => (
                        Some(args[3].to_string()),
                        args[4..args.len() - 2]
                            .iter()
                            .map(|s| s.to_string())
                            .collect(),
                        args[args.len() - 2],
                        args[args.len() - 1],
                    ),
                    "|" => (
                        None,
                        args[3..args.len() - 2]
                            .iter()
                            .map(|s| s.to_string())
                            .collect(),
                        args[args.len() - 2],
                        args[args.len() - 1],
                    ),
                    other => {
                        return Err(format!("bad HMSG reply indicator: {}", other));
                    }
                }
            };
            let hdr: usize = hdr_s
                .parse()
                .map_err(|_| "HMSG header size must be a number".to_string())?;
            let total: usize = total_s
                .parse()
                .map_err(|_| "HMSG total size must be a number".to_string())?;
            if hdr > total {
                return Err("HMSG header size larger than total size".into());
            }
            RLineAction::Payload {
                account,
                subject,
                reply,
                queues,
                hdr: Some(hdr),
                total,
            }
        }
        // Leafnode origin-cluster frames: we never advertise lnoc support.
        "LMSG" => return Err("leafnode origin LMSG not supported".into()),
        other => return Err(format!("unknown route operation: {}", other)),
    };
    Ok(action)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv32a_known_vectors() {
        // Standard FNV-1a 32-bit test vectors — Go's computeRoutePoolIdx
        // hashes account names with exactly this.
        assert_eq!(fnv32a(b""), 0x811c9dc5);
        assert_eq!(fnv32a(b"a"), 0xe40c292c);
        assert_eq!(fnv32a(b"foobar"), 0xbf9cf968);
    }

    #[test]
    fn redial_jitter_decorrelates_nodes() {
        // Two nodes hitting the redial point at the SAME instant (same
        // nanos, same attempt) must pick DIFFERENT jitters — the whole
        // point of mixing in the per-server seed (CI livelock: identical
        // wall-clock jitter re-collided mutual dials forever).
        let a = redial_jitter_ms("NRSA0000000000000A", 1, 123_456_789);
        let b = redial_jitter_ms("NRSB0000000000000B", 1, 123_456_789);
        assert_ne!(a, b, "same-instant jitter must differ per node");
        // Successive attempts on one node also spread out.
        let js: Vec<u64> = (1..=32)
            .map(|n| redial_jitter_ms("NRSA0000000000000A", n, 999))
            .collect();
        let distinct: std::collections::HashSet<u64> = js.iter().copied().collect();
        assert!(distinct.len() >= 24, "attempt spread too small: {:?}", js);
        // Always inside the documented window.
        assert!(js.iter().all(|j| *j < 1500) && a < 1500 && b < 1500);
    }

    #[test]
    fn pool_idx_semantics() {
        // Pooling off / size 1: everything on conn 0.
        assert_eq!(route_pool_idx("$G", -1), 0);
        assert_eq!(route_pool_idx("ACC1", 1), 0);
        // Size N: in range, deterministic, and Go-identical (FNV % N).
        for size in [2i32, 3, 5, 8] {
            for acc in ["$G", "ACC1", "ACC2", "$SYS", "some.long.account.name"] {
                let idx = route_pool_idx(acc, size);
                assert!((idx as i32) < size);
                assert_eq!(idx, (fnv32a(acc.as_bytes()) % size as u32) as u16);
            }
        }
        // Golden vectors from the REAL Go computeRoutePoolIdx (fnv.New32a
        // over the account name, mod pool size):
        //   $G: 3→2 5→3 | ACC1: 3→2 5→2 | ACC2: 3→2 5→0
        //   $SYS: 3→0 5→0 | some.long.account.name: 3→0 5→2
        assert_eq!(route_pool_idx("$G", 3), 2);
        assert_eq!(route_pool_idx("$G", 5), 3);
        assert_eq!(route_pool_idx("ACC1", 3), 2);
        assert_eq!(route_pool_idx("ACC1", 5), 2);
        assert_eq!(route_pool_idx("ACC2", 3), 2);
        assert_eq!(route_pool_idx("ACC2", 5), 0);
        assert_eq!(route_pool_idx("$SYS", 3), 0);
        assert_eq!(route_pool_idx("$SYS", 5), 0);
        assert_eq!(route_pool_idx("some.long.account.name", 3), 0);
        assert_eq!(route_pool_idx("some.long.account.name", 5), 2);
    }

    #[test]
    fn effective_pool_rules() {
        // Either side not pooling → single legacy conn.
        assert_eq!(effective_pool(-1, 3), 1);
        assert_eq!(effective_pool(3, 0), 1);
        // Both pooling → max (Go's rolling-upgrade semantics).
        assert_eq!(effective_pool(1, 3), 3);
        assert_eq!(effective_pool(3, 1), 3);
        assert_eq!(effective_pool(3, 3), 3);
    }

    #[test]
    fn dedicated_conn_injects_account() {
        // Go: on a route_account conn every RS±/RMSG frame omits the
        // account token; the receiver prepends the conn's account
        // (c.route.accName) before parsing.
        let mut p = RouteParser::default();
        p.set_dedicated(Some("$SYS".to_string()));
        let cmds = p.parse(b"RS+ $SYS.REQ.ACCOUNT.*.LEAFZ\r\n").unwrap();
        assert!(
            matches!(&cmds[0], RouteCommand::RsPlus { account, subject, .. }
                if account == "$SYS" && subject == "$SYS.REQ.ACCOUNT.*.LEAFZ"),
            "{:?}",
            cmds
        );
        let cmds = p.parse(b"RS- $SYS.REQ.X\r\n").unwrap();
        assert!(
            matches!(&cmds[0], RouteCommand::RsMinus { account, subject, queue }
                if account == "$SYS" && subject == "$SYS.REQ.X" && queue.is_none()),
            "{:?}",
            cmds
        );
        // The omitted-form RS- 2-token case that is ambiguous by count
        // alone: on a dedicated conn it is (subject queue)...
        let cmds = p.parse(b"RS- $SYS.REQ.Y qq\r\n").unwrap();
        assert!(
            matches!(&cmds[0], RouteCommand::RsMinus { account, subject, queue }
                if account == "$SYS" && subject == "$SYS.REQ.Y" && queue.as_deref() == Some("qq")),
            "{:?}",
            cmds
        );
        // ...while on a normal conn the same line is (account subject).
        let mut n = RouteParser::default();
        let cmds = n.parse(b"RS- $SYS.REQ.Y qq\r\n").unwrap();
        assert!(
            matches!(&cmds[0], RouteCommand::RsMinus { account, subject, queue }
                if account == "$SYS.REQ.Y" && subject == "qq" && queue.is_none()),
            "{:?}",
            cmds
        );
        // RMSG on a dedicated conn: account omitted, payload intact.
        let cmds = p.parse(b"RMSG $SYS.REQ.SERVER.PING 2\r\nhi").unwrap();
        assert!(
            matches!(&cmds[0], RouteCommand::Rmsg { account, subject, payload, .. }
                if account == "$SYS" && subject == "$SYS.REQ.SERVER.PING" && payload == b"hi"),
            "{:?}",
            cmds
        );
    }

    #[test]
    fn dedicated_frame_builders_omit_account() {
        // Exact wire shapes of the omitted-account (dedicated conn) form:
        // the full form minus the account token (Go:
        // addRouteSubOrUnsubProtoToBuf / processMsgResults append accName
        // only when len(c.route.accName) == 0).
        assert_eq!(rs_plus_frame_ded("sub.j", None, 1), "RS+ sub.j\r\n");
        assert_eq!(
            rs_plus_frame_ded("sub.j", Some("q"), 3),
            "RS+ sub.j q 3\r\n"
        );
        assert_eq!(rs_minus_frame_ded("sub.j", None), "RS- sub.j\r\n");
        assert_eq!(rs_minus_frame_ded("sub.j", Some("q")), "RS- sub.j q\r\n");
        assert_eq!(
            &rmsg_frame_ded("sub.j", None, b"hi", &[])[..],
            &b"RMSG sub.j 2\r\nhi\r\n"[..]
        );
        assert_eq!(
            &rmsg_frame_ded(
                "sub.j",
                Some("_INBOX.1"),
                b"hi",
                &["q1".to_string(), "q2".to_string()]
            )[..],
            &b"RMSG sub.j + _INBOX.1 q1 q2 2\r\nhi\r\n"[..]
        );
        assert_eq!(
            &hmsg_frame_ded("sub.j", None, b"H\r\n", b"hi", &[])[..],
            &b"HMSG sub.j 3 5\r\nH\r\nhi\r\n"[..]
        );
        // Round trip: a dedicated-armed parser re-injects the conn's
        // account into every builder shape.
        let mut p = RouteParser::default();
        p.set_dedicated(Some("ACC1".to_string()));
        let wire = format!(
            "{}{}{}",
            rs_plus_frame_ded("sub.j", Some("q"), 2),
            String::from_utf8_lossy(&rmsg_frame_ded("sub.j", Some("r.1"), b"pay", &[])),
            String::from_utf8_lossy(&hmsg_frame_ded("sub.h", None, b"H\r\n", b"body", &[])),
        );
        let cmds = p.parse(wire.as_bytes()).unwrap();
        assert!(
            matches!(&cmds[0], RouteCommand::RsPlus { account, subject, queue, weight }
                if account == "ACC1" && subject == "sub.j" && queue.as_deref() == Some("q") && *weight == 2),
            "{:?}",
            cmds
        );
        assert!(
            matches!(&cmds[1], RouteCommand::Rmsg { account, subject, reply, payload, .. }
                if account == "ACC1" && subject == "sub.j" && reply.as_deref() == Some("r.1") && payload == b"pay"),
            "{:?}",
            cmds
        );
        assert!(
            matches!(&cmds[2], RouteCommand::Hmsg { account, subject, headers, payload, .. }
                if account == "ACC1" && subject == "sub.h" && headers == b"H\r\n" && payload == b"body"),
            "{:?}",
            cmds
        );
        // The full forms are unchanged by the refactor.
        assert_eq!(
            rs_plus_frame("ACC1", "sub.j", Some("q"), 3),
            "RS+ ACC1 sub.j q 3\r\n"
        );
        assert_eq!(
            &rmsg_frame("ACC1", "sub.j", None, b"hi", &[])[..],
            &b"RMSG ACC1 sub.j 2\r\nhi\r\n"[..]
        );
        assert_eq!(
            &hmsg_frame("ACC1", "sub.j", None, b"H\r\n", b"hi", &[])[..],
            &b"HMSG ACC1 sub.j 3 5\r\nH\r\nhi\r\n"[..]
        );
    }

    #[test]
    fn normalize_urls() {
        assert_eq!(
            normalize_url("nats://127.0.0.1:6222").as_deref(),
            Some("127.0.0.1:6222")
        );
        assert_eq!(normalize_url("route://h:1").as_deref(), Some("h:1"));
        assert_eq!(normalize_url("h:6222").as_deref(), Some("h:6222"));
        assert_eq!(normalize_url("bogus"), None);
        assert_eq!(normalize_url(""), None);
    }

    #[test]
    fn frame_builders_match_go_format() {
        assert_eq!(rs_plus_frame("$G", "foo.*", None, 1), "RS+ $G foo.*\r\n");
        assert_eq!(
            rs_plus_frame("$G", "foo", Some("q1"), 3),
            "RS+ $G foo q1 3\r\n"
        );
        // Account names travel verbatim on the wire.
        assert_eq!(rs_plus_frame("ACCT1", "foo", None, 1), "RS+ ACCT1 foo\r\n");
        assert_eq!(rs_minus_frame("$G", "foo.*", None), "RS- $G foo.*\r\n");
        assert_eq!(rs_minus_frame("$G", "foo", Some("q1")), "RS- $G foo q1\r\n");
        // Simple and reply forms.
        let f = rmsg_frame("$G", "foo", None, b"hi", &[]);
        assert_eq!(&f[..], b"RMSG $G foo 2\r\nhi\r\n");
        let f = rmsg_frame("$G", "foo", Some("_INBOX.1"), b"hi", &[]);
        assert_eq!(&f[..], b"RMSG $G foo _INBOX.1 2\r\nhi\r\n");
        // Directed queue guidance forms.
        let q = vec!["q1".to_string(), "q2".to_string()];
        let f = rmsg_frame("$G", "foo", None, b"x", &q);
        assert_eq!(&f[..], b"RMSG $G foo | q1 q2 1\r\nx\r\n");
        let f = rmsg_frame("$G", "foo", Some("_I.1"), b"x", &q);
        assert_eq!(&f[..], b"RMSG $G foo + _I.1 q1 q2 1\r\nx\r\n");
    }

    #[test]
    fn parse_route_ops() {
        let mut p = RouteParser::default();
        let cmds = p
            .parse(b"INFO {\"server_id\":\"X\"}\r\nRS+ $G foo.* q1 3\r\nRS- $G foo.* q1\r\nPING\r\n+OK\r\n")
            .unwrap();
        assert_eq!(cmds.len(), 5);
        assert!(matches!(&cmds[0], RouteCommand::Info(j) if j.contains("\"server_id\"")));
        assert_eq!(
            cmds[1],
            RouteCommand::RsPlus {
                account: "$G".into(),
                subject: "foo.*".into(),
                queue: Some("q1".into()),
                weight: 3
            }
        );
        assert_eq!(
            cmds[2],
            RouteCommand::RsMinus {
                account: "$G".into(),
                subject: "foo.*".into(),
                queue: Some("q1".into())
            }
        );
        assert_eq!(cmds[3], RouteCommand::Ping);
        assert_eq!(cmds[4], RouteCommand::Ok);
    }

    #[test]
    fn parse_rmsg_forms() {
        let mut p = RouteParser::default();
        let mut all = Vec::new();
        for chunk in [
            // simple, with reply, extended '+' with queues, extended '|'
            &b"RMSG $G foo 2\r\nhi\r\n"[..],
            &b"RMSG $G bar _INBOX.1 0\r\n\r\n"[..],
            &b"RMSG $G baz + _INBOX.2 q1 q2 1\r\nx\r\n"[..],
            &b"RMSG $G qux | q1 1\r\ny\r\n"[..],
        ] {
            all.extend(p.parse(chunk).unwrap());
        }
        assert_eq!(all.len(), 4);
        assert_eq!(
            all[0],
            RouteCommand::Rmsg {
                account: "$G".into(),
                subject: "foo".into(),
                reply: None,
                queues: vec![],
                payload: b"hi".to_vec()
            }
        );
        assert_eq!(
            all[1],
            RouteCommand::Rmsg {
                account: "$G".into(),
                subject: "bar".into(),
                reply: Some("_INBOX.1".into()),
                queues: vec![],
                payload: vec![]
            }
        );
        match &all[2] {
            RouteCommand::Rmsg {
                subject,
                reply,
                queues,
                payload,
                ..
            } => {
                assert_eq!(subject, "baz");
                assert_eq!(reply.as_deref(), Some("_INBOX.2"));
                assert_eq!(queues, &["q1".to_string(), "q2".to_string()]);
                assert_eq!(payload, b"x");
            }
            other => panic!("unexpected: {:?}", other),
        }
        match &all[3] {
            RouteCommand::Rmsg {
                subject,
                reply,
                queues,
                payload,
                ..
            } => {
                assert_eq!(subject, "qux");
                assert_eq!(*reply, None);
                assert_eq!(queues, &["q1".to_string()]);
                assert_eq!(payload, b"y");
            }
            other => panic!("unexpected: {:?}", other),
        }
    }

    #[test]
    fn parse_rmsg_fragmented_with_crlf_payload() {
        let mut p = RouteParser::default();
        let mut all = Vec::new();
        for chunk in [&b"RMSG $G foo 4\r\n"[..], &b"a\r"[..], &b"\nb\r\n"[..]] {
            all.extend(p.parse(chunk).unwrap());
        }
        assert_eq!(all.len(), 1);
        assert_eq!(
            all[0],
            RouteCommand::Rmsg {
                account: "$G".into(),
                subject: "foo".into(),
                reply: None,
                queues: vec![],
                payload: b"a\r\nb".to_vec()
            }
        );
    }

    #[test]
    fn lmsg_rejected_and_client_ops_rejected() {
        let mut p = RouteParser::default();
        assert!(p.parse(b"LMSG $G foo 0 2\r\nhi\r\n".as_slice()).is_err());
        assert!(p.parse(b"SUB foo 1\r\n".as_slice()).is_err());
    }

    #[test]
    fn hmsg_frame_matches_go_format() {
        // hdr "H\r\n" (3 bytes) + payload "hi" (2 bytes) -> total 5.
        let h = b"H\r\n";
        let f = hmsg_frame("$G", "foo", None, h, b"hi", &[]);
        assert_eq!(&f[..], b"HMSG $G foo 3 5\r\nH\r\nhi\r\n");
        let f = hmsg_frame("$G", "foo", Some("_I.1"), h, b"hi", &[]);
        assert_eq!(&f[..], b"HMSG $G foo _I.1 3 5\r\nH\r\nhi\r\n");
        let q = vec!["q1".to_string(), "q2".to_string()];
        let f = hmsg_frame("$G", "foo", None, h, b"x", &q);
        assert_eq!(&f[..], b"HMSG $G foo | q1 q2 3 4\r\nH\r\nx\r\n");
        let f = hmsg_frame("$G", "foo", Some("_I.2"), h, b"x", &q);
        assert_eq!(&f[..], b"HMSG $G foo + _I.2 q1 q2 3 4\r\nH\r\nx\r\n");
    }

    #[test]
    fn parse_hmsg_forms() {
        let mut p = RouteParser::default();
        let mut all = Vec::new();
        for chunk in [
            // simple, with reply, extended '+' with queues, extended '|'
            &b"HMSG $G foo 3 5\r\nH\r\nhi\r\n"[..],
            &b"HMSG $G bar _INBOX.1 2 2\r\nHD\r\n"[..],
            &b"HMSG $G baz + _INBOX.2 q1 q2 1 2\r\nHy\r\n"[..],
            &b"HMSG $G qux | q1 1 2\r\nQz\r\n"[..],
        ] {
            all.extend(p.parse(chunk).unwrap());
        }
        assert_eq!(all.len(), 4);
        assert_eq!(
            all[0],
            RouteCommand::Hmsg {
                account: "$G".into(),
                subject: "foo".into(),
                reply: None,
                queues: vec![],
                headers: b"H\r\n".to_vec(),
                payload: b"hi".to_vec(),
            }
        );
        match &all[1] {
            RouteCommand::Hmsg {
                subject,
                reply,
                headers,
                payload,
                ..
            } => {
                assert_eq!(subject, "bar");
                assert_eq!(reply.as_deref(), Some("_INBOX.1"));
                assert_eq!(headers, b"HD");
                assert!(payload.is_empty());
            }
            other => panic!("unexpected: {:?}", other),
        }
        match &all[2] {
            RouteCommand::Hmsg {
                subject,
                reply,
                queues,
                headers,
                payload,
                ..
            } => {
                assert_eq!(subject, "baz");
                assert_eq!(reply.as_deref(), Some("_INBOX.2"));
                assert_eq!(queues, &["q1".to_string(), "q2".to_string()]);
                assert_eq!(headers, b"H");
                assert_eq!(payload, b"y");
            }
            other => panic!("unexpected: {:?}", other),
        }
        match &all[3] {
            RouteCommand::Hmsg {
                subject,
                reply,
                queues,
                headers,
                payload,
                ..
            } => {
                assert_eq!(subject, "qux");
                assert_eq!(*reply, None);
                assert_eq!(queues, &["q1".to_string()]);
                assert_eq!(headers, b"Q");
                assert_eq!(payload, b"z");
            }
            other => panic!("unexpected: {:?}", other),
        }
        // Malformed: hdr > total must be rejected.
        let mut p2 = RouteParser::default();
        assert!(p2
            .parse(b"HMSG $G foo 9 5\r\nxxxxx\r\n".as_slice())
            .is_err());
    }

    #[test]
    fn parse_hmsg_fragmented_with_crlf_payload() {
        // Header "NATS/1.0\r\nK: V\r\n\r\n" (18 bytes) + body "a\r\nb" (4).
        let hdrs = b"NATS/1.0\r\nK: V\r\n\r\n";
        let frame = format!("HMSG $G foo {} {}\r\n", hdrs.len(), hdrs.len() + 4);
        let mut p = RouteParser::default();
        let mut all = Vec::new();
        all.extend(p.parse(frame.as_bytes()).unwrap());
        all.extend(p.parse(&hdrs[..7]).unwrap());
        all.extend(p.parse(&hdrs[7..]).unwrap());
        all.extend(p.parse(b"a\r").unwrap());
        all.extend(p.parse(b"\nb\r\n").unwrap());
        assert_eq!(all.len(), 1);
        assert_eq!(
            all[0],
            RouteCommand::Hmsg {
                account: "$G".into(),
                subject: "foo".into(),
                reply: None,
                queues: vec![],
                headers: hdrs.to_vec(),
                payload: b"a\r\nb".to_vec(),
            }
        );
    }

    #[test]
    fn route_interest_roundtrip() {
        let (tx, _rx) = mpsc::channel(16);
        let r = Route::new(
            1,
            "peer".into(),
            RouteMeta {
                did_solicit: false,
                is_configured: false,
                implicit: false,
                gossip_mode: 0,
                remote_name: String::new(),
                compression: "off".into(),
                peer_ip: "127.0.0.1".into(),
                peer_port: 6222,
            },
            true,
            0,
            true,
            None,
            Vec::new(),
            Vec::new(),
            Arc::new(std::sync::atomic::AtomicI64::new(0)),
            tx,
        );
        assert!(!r.has_interest("$G", "foo.bar"));
        r.apply_rs_plus("$G".into(), "foo.*".to_string(), None, 1);
        assert!(r.has_interest("$G", "foo.bar"));
        assert!(!r.has_interest("$G", "foo.bar.baz"));
        // Interest is account-isolated.
        assert!(!r.has_interest("OTHER", "foo.bar"));
        r.apply_rs_plus("$G".into(), "foo.>".to_string(), Some("q".to_string()), 3);
        assert!(r.has_interest("$G", "foo.bar.baz"));
        // Weighted queue interest is aggregated per queue name.
        let ri = r.match_interest("$G", "foo.bar.baz");
        assert!(!ri.has_plain);
        assert_eq!(ri.queues.len(), 1);
        assert_eq!(ri.queues[0], ("q".to_string(), 3));
        let ri = r.match_interest("$G", "foo.bar");
        assert!(ri.has_plain);
        // "foo.>" also matches "foo.bar", so the queue interest shows up too.
        assert_eq!(ri.queues.len(), 1);
        assert_eq!(ri.queues[0], ("q".to_string(), 3));
        r.apply_rs_minus("$G", "foo.>", Some("q"));
        assert!(!r.has_interest("$G", "foo.bar.baz"));
        assert!(r.has_interest("$G", "foo.bar"));
        // Re-advertisement replaces instead of duplicating.
        r.apply_rs_plus("$G".into(), "foo.*".to_string(), None, 1);
        assert_eq!(r.num_interest(), 1);
        // Same subject in another account is a separate entry.
        r.apply_rs_plus("A2".into(), "foo.*".to_string(), None, 1);
        assert_eq!(r.num_interest(), 2);
        assert!(r.has_interest("A2", "foo.bar"));
        r.apply_rs_minus("A2", "foo.*", None);
        assert!(!r.has_interest("A2", "foo.bar"));
        assert!(r.has_interest("$G", "foo.bar"));
    }
}
