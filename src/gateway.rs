//! Super-cluster gateways: connect two NATS clusters by NAME. Each pair of
//! clusters uses two unidirectional TCP connections — an outbound one (we
//! send messages through it, matched against the remote's advertised
//! interest) and an inbound one (the remote sends through it; we advertise
//! our interest on it). Accepting an inbound connection triggers an
//! implicit outbound dial back (Go: processImplicitGateway), so traffic
//! flows both ways even when only one side is configured.
//!
//! Wire protocol (verified against Go nats-server sources, gateway.go):
//!
//! * TLS (when configured) is a route-style tunnel: handshake BEFORE any
//!   protocol byte.
//! * Inbound sends `INFO {...}` immediately: standard fields plus
//!   `gateway` (name), `gateway_urls`, `gateway_nrp: true`,
//!   `gateway_iom: true` (InterestOnly), `headers`.
//! * Outbound reads that INFO, then sends `CONNECT {...}` (connectInfo with
//!   a `gateway` field — a CONNECT without it means a client/route hit the
//!   wrong port and is rejected) followed by its own `INFO`.
//! * Interest flows inbound→outbound as `RS+ <acc> <subj> [queue weight]` /
//!   `RS- <acc> <subj> [queue]` and account-level `A+ <acc>` / `A- <acc>`.
//!   The full graph is bracketed by INFO commands:
//!   `{"gateway_cmd":2,"gateway_cmd_payload":"<acc>"}` … RS+ batch …
//!   `{"gateway_cmd":3,...}` (AllSubsStart/Complete).
//! * Since Go 2.9 servers force InterestOnly mode (`gateway_iom`): the
//!   outbound only sends messages whose subject matches the received
//!   interest — the legacy optimistic/bounce behavior is gone. This module
//!   implements InterestOnly only.
//! * Messages use the exact route frames: `RMSG <acc> <subj> ...` / `HMSG`
//!   with `+`/`|` queue guidance. Messages are received on inbound
//!   connections only (RMSG on an outbound conn is a protocol violation,
//!   and vice versa for RS±).
//! * Request/reply across gateways: replies are prefixed with
//!   `_GR_.<6:sha256(gw name)>.<6:sha256(server id)>.` so the response
//!   finds the origin server, which strips the prefix and delivers.
//! * Queue groups deliver once PER CLUSTER (unlike routes/leaves which are
//!   once cluster-wide): groups already delivered locally are excluded
//!   from the gateway frame's guidance list.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify};

use crate::opts::GLOBAL_ACCOUNT;
use crate::route::{RouteCommand, RouteInterest, RouteParser};
use crate::server::{Server, OUT_QUEUE};
use crate::sublist::{subject_is_valid, Sublist, Subscription};

/// Delay between outbound gateway (re)connect attempts.
const REDIAL_DELAY: Duration = Duration::from_secs(2);
/// Keepalive interval for gateway connections.
const PING_INTERVAL: Duration = Duration::from_secs(30);
/// Upper bound for one coalesced gateway-writer flush (4 MiB).
const MAX_GW_WRITE_BATCH: usize = 4 * 1024 * 1024;
/// INFO gateway_cmd values (Go: gatewayCmdGossip/AllSubsStart/Complete).
pub(crate) const CMD_GOSSIP: u64 = 1;
const CMD_ALL_SUBS_START: u64 = 2;
const CMD_ALL_SUBS_COMPLETE: u64 = 3;
/// Go's digits table for name/server hashes (accounts.go).
const HASH_DIGITS: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
/// Go's gwHashLen.
const GW_HASH_LEN: usize = 6;
/// Modern mapped-reply prefix (Go: gwReplyPrefix, "nrp" mode).
pub const GW_REPLY_PREFIX: &str = "_GR_.";

/// Go's getGWHash: first 6 bytes of sha256(name), each mapped through the
/// base62 digit table (events.go getHashSize).
pub fn gw_hash(name: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, name.as_bytes());
    d.as_ref()
        .iter()
        .take(GW_HASH_LEN)
        .map(|b| HASH_DIGITS[(*b % 62) as usize] as char)
        .collect()
}

/// Split a mapped gateway reply subject `_GR_.<cluster>.<server>.<rest>`
/// into its three parts. None when the subject is not a mapped reply.
pub fn split_gw_reply(subject: &str) -> Option<(&str, &str, &str)> {
    let body = subject.strip_prefix(GW_REPLY_PREFIX)?;
    let (chash, tail) = body.split_once('.')?;
    let (shash, rest) = tail.split_once('.')?;
    if chash.len() != GW_HASH_LEN || shash.len() != GW_HASH_LEN || rest.is_empty() {
        return None;
    }
    Some((chash, shash, rest))
}

/// One established gateway connection (either direction).
/// Connection-level metadata for /gatewayz (Go's gateway ConnInfo
/// fields), frozen at registration time.
pub struct GatewayMeta {
    /// The remote is one of the configured `--gateway-remote` names.
    pub is_configured: bool,
    /// Peer TCP address (dialer: the remote's gateway listen addr;
    /// acceptor: the remote's ephemeral addr).
    pub peer_ip: String,
    pub peer_port: u16,
    /// Peer's `server_name` from its INFO.
    pub remote_name: String,
}

pub struct Gateway {
    pub id: u64,
    /// Remote gateway (cluster) name.
    pub name: String,
    /// True on the connection WE dialed: we send messages through it and
    /// receive the remote's interest (RS±/A±) on it.
    pub outbound: bool,
    /// Peer advertised `headers: true` in its INFO — it accepts HMSG.
    pub peer_headers: bool,
    pub remote_server_id: String,
    pub meta: GatewayMeta,
    /// Monitoring counters (Go's per-connection gateway stats).
    pub start: std::time::Instant,
    pub start_wall: std::time::SystemTime,
    pub last_activity_ms: AtomicU64,
    pub in_msgs: AtomicU64,
    pub out_msgs: AtomicU64,
    pub in_bytes: AtomicU64,
    pub out_bytes: AtomicU64,
    /// Bytes queued in the writer channel, shared with the writer task.
    pub pending_bytes: Arc<AtomicI64>,
    tx: mpsc::Sender<Bytes>,
    /// Interest advertised by the remote (outbound conns only), per account.
    interest: RwLock<HashMap<String, Sublist>>,
    /// Advertised-interest bookkeeping keyed `acct\x00subj[\x00queue]`, so
    /// RS-/disconnect cleanup can withdraw exactly what was added.
    remote_subs: RwLock<HashMap<String, Subscription>>,
    /// Accounts the remote marked with A- (no interest at all).
    no_interest: RwLock<HashSet<String>>,
    /// Accounts already introduced to the peer with cmd(2)/cmd(3)
    /// AllSubsStart/Complete brackets. Go's interest-only mode silently
    /// DROPS a plain RS+ for an account that never got brackets, so the
    /// first RS+ per account per connection must travel wrapped.
    bracketed: RwLock<HashSet<String>>,
}

impl Gateway {
    #[allow(clippy::too_many_arguments)]
    fn new(
        id: u64,
        name: String,
        outbound: bool,
        peer_headers: bool,
        remote_server_id: String,
        meta: GatewayMeta,
        pending_bytes: Arc<AtomicI64>,
        tx: mpsc::Sender<Bytes>,
    ) -> Self {
        Self {
            id,
            name,
            outbound,
            peer_headers,
            remote_server_id,
            meta,
            start: std::time::Instant::now(),
            start_wall: std::time::SystemTime::now(),
            last_activity_ms: AtomicU64::new(crate::route::now_ms()),
            in_msgs: AtomicU64::new(0),
            out_msgs: AtomicU64::new(0),
            in_bytes: AtomicU64::new(0),
            out_bytes: AtomicU64::new(0),
            pending_bytes,
            tx,
            interest: RwLock::new(HashMap::new()),
            remote_subs: RwLock::new(HashMap::new()),
            no_interest: RwLock::new(HashSet::new()),
            bracketed: RwLock::new(HashSet::new()),
        }
    }

    /// Mark activity now (called per received frame batch).
    pub fn touch(&self) {
        self.last_activity_ms
            .store(crate::route::now_ms(), Ordering::Relaxed);
    }

    /// Count a message received from the remote cluster.
    pub fn note_in(&self, bytes: u64) {
        self.in_msgs.fetch_add(1, Ordering::Relaxed);
        self.in_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.touch();
    }

    /// Count a message sent toward the remote cluster.
    pub fn note_out(&self, bytes: u64) {
        self.out_msgs.fetch_add(1, Ordering::Relaxed);
        self.out_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Number of interest keys the remote advertised on this conn.
    pub fn sub_count(&self) -> usize {
        self.remote_subs.read().unwrap().len()
    }

    /// Record the account as bracket-introduced on this connection.
    /// Returns true when this is the FIRST time (caller must wrap the
    /// pending RS+ in cmd(2)/cmd(3) AllSubs brackets).
    pub fn mark_bracketed(&self, account: &str) -> bool {
        self.bracketed.write().unwrap().insert(account.to_string())
    }

    /// Detailed interest for a concrete subject, empty when the account is
    /// A--marked.
    pub fn match_interest(&self, account: &str, subject: &str) -> RouteInterest {
        if self.no_interest.read().unwrap().contains(account) {
            return RouteInterest::default();
        }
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

    /// Queue a frame for the peer. Returns false on a slow/dead gateway.
    pub fn send(&self, frame: Bytes) -> bool {
        let n = frame.len() as i64;
        match self.tx.try_send(frame) {
            Ok(()) => {
                self.pending_bytes.fetch_add(n, Ordering::Relaxed);
                true
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::warn!(gateway = %self.name, "slow gateway, dropping frame");
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    /// Record advertised interest; returns the NET delta (new - old weight)
    /// so the caller can propagate the change toward routes/leaves.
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
        // A fresh RS+ means the remote DOES have interest: clear any
        // stale A- marker (self-healing against mode-mixing peers).
        self.no_interest.write().unwrap().remove(&account);
        let w = weight.max(1);
        let key = gw_sub_key(&account, &subject, queue.as_deref());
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
    /// key was unknown — Go ignores unmatched RS-).
    pub fn apply_rs_minus(&self, account: &str, subject: &str, queue: Option<&str>) -> u64 {
        let key = gw_sub_key(account, subject, queue);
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

    /// A-: the remote cluster has no interest in the whole account.
    pub fn set_account_no_interest(&self, account: &str) {
        self.no_interest
            .write()
            .unwrap()
            .insert(account.to_string());
    }

    /// A+: clear a previous A- marker for the account.
    pub fn clear_account_no_interest(&self, account: &str) {
        self.no_interest.write().unwrap().remove(account);
    }

    /// Snapshot of advertised interest for disconnect cleanup.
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
                    .unwrap_or(GLOBAL_ACCOUNT)
                    .to_string();
                (account, s.subject.clone(), s.queue.clone(), s.weight)
            })
            .collect()
    }
}

fn gw_sub_key(account: &str, subject: &str, queue: Option<&str>) -> String {
    match queue {
        Some(q) => format!("{}\u{0}{}\u{0}{}", account, subject, q),
        None => format!("{}\u{0}{}", account, subject),
    }
}

/// Start the gateway subsystem: accept inbound connections (when a listen
/// port is configured) and dial every explicit remote.
pub async fn start(server: Arc<Server>) -> std::io::Result<()> {
    let gw_name = match &server.opts.gateway_name {
        Some(n) if !n.is_empty() => n.clone(),
        _ => return Ok(()),
    };
    if let Some(port) = server.opts.gateway_listen {
        let addr = format!("{}:{}", server.opts.host, port);
        let listener = TcpListener::bind(&addr).await?;
        let local = listener.local_addr()?;
        let adv_host = match local.ip() {
            std::net::IpAddr::V4(ip) if ip.is_unspecified() => "127.0.0.1".to_string(),
            std::net::IpAddr::V6(ip) if ip.is_unspecified() => "[::1]".to_string(),
            ip => ip.to_string(),
        };
        let adv = format!("{}:{}", adv_host, local.port());
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            let _ = accept_gateways(srv, listener, adv).await;
        });
        tracing::info!(%addr, gateway = %gw_name, "gateway listener started");
    }
    for (name, addr) in &server.opts.gateway_remotes {
        let srv = Arc::clone(&server);
        let name = name.clone();
        let addr = addr.clone();
        tokio::spawn(async move {
            dial_loop(srv, name, addr).await;
        });
    }
    Ok(())
}

/// Outbound gateway: connect, serve until the connection drops, retry.
pub async fn dial_loop(server: Arc<Server>, gw_name: String, addr: String) {
    // The remote address may carry userinfo (`user:pass@host:port`, Go's
    // remote-URL credentials): split once — userinfo feeds the CONNECT,
    // the bare host:port is the dial target and the only advertisable form.
    let (creds, hostport) = split_gw_addr(&addr);
    loop {
        match TcpStream::connect(&hostport).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                let peer = stream
                    .peer_addr()
                    .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap());
                tracing::info!(gateway = %gw_name, addr = %hostport, "gateway connected (outbound)");
                // Gateway TLS is route-style: the tunnel precedes ALL
                // protocol bytes when configured on our side.
                let result = match &server.gw_tls_connector {
                    Some(conn) => {
                        let host = hostport.split(':').next().unwrap_or("localhost");
                        let name = rustls::pki_types::ServerName::try_from(host.to_string())
                            .or_else(|_| {
                                rustls::pki_types::ServerName::try_from("localhost".to_string())
                            })
                            .expect("localhost is a valid server name");
                        match conn.connect(name, stream).await {
                            Ok(tls) => {
                                // Pinned certs bind the dialer side too (Go
                                // passes the same set to doTLSHandshake when
                                // soliciting).
                                let der = tls_peer_cert_der(tls.get_ref().1.peer_certificates());
                                if !pinned_certs_ok(&server, der.as_deref()) {
                                    Err("gateway peer certificate not pinned".to_string())
                                } else {
                                    handle_gw_outbound(
                                        Arc::clone(&server),
                                        tls,
                                        &gw_name,
                                        creds.clone(),
                                        peer,
                                    )
                                    .await
                                }
                            }
                            Err(e) => Err(format!("gateway TLS handshake failed: {}", e)),
                        }
                    }
                    None => {
                        handle_gw_outbound(
                            Arc::clone(&server),
                            stream,
                            &gw_name,
                            creds.clone(),
                            peer,
                        )
                        .await
                    }
                };
                if let Err(e) = result {
                    tracing::warn!(gateway = %gw_name, error = %e, "gateway closed");
                }
            }
            Err(e) => {
                tracing::debug!(gateway = %gw_name, error = %e, "gateway dial failed, retrying");
            }
        }
        tokio::time::sleep(REDIAL_DELAY).await;
    }
}

/// Split `user:pass@host:port` into credentials + dial target; a bare
/// `host:port` returns (None, addr). Go: url.User on a remote gateway URL
/// wins over the global gateway username/password in sendGatewayConnect.
fn split_gw_addr(addr: &str) -> (Option<(String, String)>, String) {
    match addr.rsplit_once('@') {
        Some((userinfo, hostport)) => {
            let (u, p) = match userinfo.split_once(':') {
                Some((u, p)) => (u.to_string(), p.to_string()),
                None => (userinfo.to_string(), String::new()),
            };
            (Some((u, p)), hostport.to_string())
        }
        None => (None, addr.to_string()),
    }
}

pub async fn accept_gateways(
    server: Arc<Server>,
    listener: TcpListener,
    advertise: String,
) -> std::io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let srv = Arc::clone(&server);
        let adv = advertise.clone();
        tracing::debug!(%peer, "inbound gateway connection");
        tokio::spawn(async move {
            // Route-style TLS: handshake first, protocol inside the tunnel.
            let result = match &srv.gw_tls_acceptor {
                Some(acc) => match acc.accept(stream).await {
                    Ok(tls) => {
                        // Pinned certs are enforced at handshake time (Go:
                        // doTLSHandshake → matchesPinnedCert →
                        // ErrCertNotPinned → close; no protocol bytes).
                        let der = tls_peer_cert_der(tls.get_ref().1.peer_certificates());
                        if !pinned_certs_ok(&srv, der.as_deref()) {
                            Err("gateway peer certificate not pinned".to_string())
                        } else {
                            // TLSMap / check-known-urls auth needs the
                            // cert's username candidates later, at
                            // CONNECT time — extract them now while the
                            // handshake state is at hand.
                            let candidates = der
                                .as_deref()
                                .and_then(crate::x509lite::tls_map_candidates)
                                .unwrap_or_default();
                            handle_gw_inbound(srv, tls, adv, candidates, peer).await
                        }
                    }
                    Err(e) => Err(format!("gateway TLS handshake failed: {}", e)),
                },
                None => handle_gw_inbound(srv, stream, adv, Vec::new(), peer).await,
            };
            if let Err(e) = result {
                tracing::debug!(%peer, error = %e, "gateway closed");
            }
        });
    }
}

/// The peer's leaf certificate DER from the handshake state's peer
/// certificate chain (Go: tlsState.PeerCertificates[0].Raw).
fn tls_peer_cert_der(
    certs: Option<&[rustls::pki_types::CertificateDer<'static>]>,
) -> Option<Vec<u8>> {
    certs.and_then(|cs| cs.first()).map(|c| c.to_vec())
}

/// Go: dnsAltNameMatches + dnsAltNameLabels — RFC 6125 §6.4.3: same
/// label count, case-insensitive, `*` matches exactly one label and only
/// in the leftmost position. The URLs are the configured gateway
/// remotes (any userinfo and the port are stripped, like Go's
/// url.Hostname()).
fn dns_alt_name_matches(dns: &str, remotes: &[(String, String)]) -> bool {
    let labels: Vec<String> = dns.to_lowercase().split('.').map(String::from).collect();
    remotes.iter().any(|(_, addr)| {
        let hostport = addr.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(addr);
        let host = hostport
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(hostport);
        let hl: Vec<String> = host.to_lowercase().split('.').map(String::from).collect();
        if hl.len() != labels.len() {
            return false;
        }
        let start = usize::from(labels[0] == "*");
        labels[start..] == hl[start..]
    })
}

/// Go: matchesPinnedCert — enforced on BOTH sides of the gateway TLS
/// handshake (createGateway passes opts.Gateway.TLSPinnedCerts to
/// doTLSHandshake for solicited and accepted conns). The fingerprint is
/// the lower-hex sha256 of the peer leaf's DER SubjectPublicKeyInfo; an
/// empty set disables the check, a missing/unparseable cert fails closed.
fn pinned_certs_ok(server: &Server, peer_der: Option<&[u8]>) -> bool {
    if server.opts.gw_tls_pinned_certs.is_empty() {
        return true;
    }
    let Some(der) = peer_der else {
        tracing::warn!("gateway pinned-cert check failed: peer provided no certificate");
        return false;
    };
    match crate::x509lite::spki_sha256_hex(der) {
        Some(fp) => {
            let ok = server.opts.gw_tls_pinned_certs.contains(&fp);
            if !ok {
                tracing::warn!(fingerprint = %fp, "gateway pinned-cert check failed: key id not pinned");
            }
            ok
        }
        None => {
            tracing::warn!("gateway pinned-cert check failed: unparseable peer certificate");
            false
        }
    }
}

/// Outbound side: read the remote's INFO, validate it, then speak
/// CONNECT + our INFO (Go: sendGatewayConnect + enqueued infoJSON).
/// `creds`: remote-URL userinfo credentials for the CONNECT.
async fn handle_gw_outbound<S>(
    server: Arc<Server>,
    stream: S,
    gw_name: &str,
    creds: Option<(String, String)>,
    peer: std::net::SocketAddr,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let gw_id = server.next_gateway_id();
    let (rd, wr) = tokio::io::split(stream);
    let mut br = BufReader::new(rd);
    let mut info_line = String::new();
    tokio::time::timeout(Duration::from_secs(10), br.read_line(&mut info_line))
        .await
        .map_err(|_| "timed out waiting for gateway INFO".to_string())?
        .map_err(|e| format!("cannot read gateway INFO: {}", e))?;
    if !info_line.starts_with("INFO ") {
        return Err(format!("expected gateway INFO, got: {}", info_line.trim()));
    }
    let info: serde_json::Value = serde_json::from_str(info_line["INFO ".len()..].trim())
        .map_err(|_| "bad gateway INFO json".to_string())?;
    let leftover = br.buffer().to_vec();
    let rd = br.into_inner();

    // Validation (Go: processGatewayInfo outbound path).
    let remote_name = info
        .get("gateway")
        .and_then(|g| g.as_str())
        .unwrap_or("")
        .to_string();
    if remote_name.is_empty() {
        return Err(format!(
            "attempt to connect to gateway {:?} using wrong port",
            gw_name
        ));
    }
    if remote_name != gw_name {
        return Err(format!(
            "gateway name mismatch: expected {}, INFO says {}",
            gw_name, remote_name
        ));
    }
    if remote_name == server.opts.gateway_name.as_deref().unwrap_or("") {
        return Err("tried to connect to ourselves".into());
    }

    // Send CONNECT then INFO (Go order), and run the steady state.
    let handshake = format!(
        "CONNECT {}\r\nINFO {}\r\n",
        gw_connect_json(&server, creds.as_ref()),
        gw_info_json(&server, gw_id, "")
    );
    steady_gw(
        server,
        rd,
        wr,
        gw_id,
        true,
        gw_name.to_string(),
        Some(info),
        leftover,
        Some(handshake),
        Vec::new(), // cert-subject auth applies where CONNECT is received (inbound)
        peer,
    )
    .await
}

/// Inbound side: send INFO immediately (inside the TLS tunnel when
/// configured), then wait for CONNECT + the peer's INFO.
async fn handle_gw_inbound<S>(
    server: Arc<Server>,
    stream: S,
    advertise: String,
    tls_candidates: Vec<(String, bool)>,
    peer: std::net::SocketAddr,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let gw_id = server.next_gateway_id();
    let (rd, wr) = tokio::io::split(stream);
    let info_line = format!("INFO {}\r\n", gw_info_json(&server, gw_id, &advertise));
    steady_gw(
        server,
        rd,
        wr,
        gw_id,
        false,
        String::new(),
        None,
        Vec::new(),
        Some(info_line),
        tls_candidates,
        peer,
    )
    .await
}

/// Shared steady state for both directions. `first_send` is the handshake
/// line written before anything is read (outbound: CONNECT+INFO; inbound:
/// INFO). Registration completes once the peer's CONNECT (inbound) or the
/// pre-read INFO (outbound) is in hand. `tls_candidates`: the peer cert's
/// username candidates in Go's trial order, each flagged is-DNS-altname
/// (feeds `--gw-tls-map` / `--gw-tls-check-known-urls` auth on the
/// inbound side; empty for plaintext conns).
#[allow(clippy::too_many_arguments)]
async fn steady_gw<R, W>(
    server: Arc<Server>,
    rd: R,
    wr: W,
    gw_id: u64,
    outbound: bool,
    gw_name: String,
    pre_info: Option<serde_json::Value>,
    leftover: Vec<u8>,
    first_send: Option<String>,
    tls_candidates: Vec<(String, bool)>,
    peer: std::net::SocketAddr,
) -> Result<(), String>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut reader = BufReader::new(rd);
    let (tx, rx) = mpsc::channel::<Bytes>(OUT_QUEUE);
    let pending_bytes = Arc::new(AtomicI64::new(0));
    let writer = tokio::spawn(gw_writer(wr, rx, Arc::clone(&pending_bytes)));
    let shutdown = Arc::new(Notify::new());

    if let Some(line) = first_send {
        if tx.send(Bytes::from(line)).await.is_err() {
            return Err("gateway closed during handshake".into());
        }
    }

    let mut parser = RouteParser::gateway();
    let mut buf = vec![0u8; 64 * 1024];
    let mut gw: Option<Arc<Gateway>> = None;
    let mut got_connect = outbound; // the outbound side never receives CONNECT
    let mut pending_info: Option<serde_json::Value> = pre_info;
    let heartbeat_tx = tx.clone();

    // Outbound registrations happen right away (the peer INFO was already
    // read during the handshake).
    if outbound {
        if let Some(info) = &pending_info {
            gw = Some(register_outbound(
                &server,
                gw_id,
                &gw_name,
                info,
                peer,
                Arc::clone(&pending_bytes),
                &tx,
                &heartbeat_tx,
                Arc::clone(&shutdown),
            )?);
        }
    }

    let mut initial: Vec<RouteCommand> = if leftover.is_empty() {
        Vec::new()
    } else {
        parser
            .parse(&leftover)
            .map_err(|e| format!("gateway protocol error: {}", e))?
    };

    let result: Result<(), String> = async {
        loop {
            let cmds: Vec<RouteCommand> = if !initial.is_empty() {
                std::mem::take(&mut initial)
            } else {
                let n = match reader.read(&mut buf).await {
                    Ok(0) => return Err("gateway EOF".into()),
                    Ok(n) => n,
                    Err(e) => return Err(format!("gateway read error: {}", e)),
                };
                if let Some(g) = &gw {
                    g.touch(); // /gatewayz idle = now - last received batch
                }
                parser
                    .parse(&buf[..n])
                    .map_err(|e| format!("gateway protocol error: {}", e))?
            };
            for cmd in cmds {
                match cmd {
                    RouteCommand::Info(json) => {
                        let v: serde_json::Value = match serde_json::from_str(&json) {
                            Ok(v) => v,
                            Err(_) => continue,
                        };
                        // Command INFOs drive the InterestOnly handshake; we
                        // are InterestOnly from the start, so they are only
                        // worth a log line. Gossip is ignored in v0.
                        if let Some(cmd) = v.get("gateway_cmd").and_then(|c| c.as_u64()) {
                            match cmd {
                                CMD_ALL_SUBS_START | CMD_ALL_SUBS_COMPLETE => {
                                    tracing::debug!(
                                        gateway = gw_id,
                                        cmd,
                                        account = %decode_cmd_payload(&v),
                                        "gateway interest-mode command"
                                    );
                                }
                                CMD_GOSSIP => {
                                    // Go processes gossip only on OUTBOUND
                                    // connections (an inbound conn's
                                    // post-first INFOs are ignored), and
                                    // under reject_unknown_cluster ignores
                                    // gossip about gateways not in its
                                    // remotes (configured or implicit).
                                    if outbound {
                                        let name =
                                            v.get("gateway").and_then(|g| g.as_str()).unwrap_or("");
                                        if !server.opts.gateway_reject_unknown
                                            || server.gw_known_remote(name)
                                        {
                                            process_implicit_gateway(&server, name, &info_urls(&v));
                                        }
                                    }
                                }
                                _ => {}
                            }
                            continue;
                        }
                        if outbound || pending_info.is_some() {
                            continue; // post-handshake INFO updates: ignored
                        }
                        pending_info = Some(v);
                        if got_connect && gw.is_none() {
                            let info = pending_info.clone().unwrap();
                            let name = info
                                .get("gateway")
                                .and_then(|g| g.as_str())
                                .unwrap_or("")
                                .to_string();
                            gw = Some(register_inbound(
                                &server,
                                gw_id,
                                &name,
                                &info,
                                peer,
                                Arc::clone(&pending_bytes),
                                &tx,
                                &heartbeat_tx,
                                Arc::clone(&shutdown),
                            )?);
                        }
                    }
                    RouteCommand::Connect(json) => {
                        if outbound || got_connect {
                            continue;
                        }
                        got_connect = true;
                        let v: serde_json::Value = serde_json::from_str(&json)
                            .map_err(|_| "bad gateway CONNECT json".to_string())?;
                        // Auth runs FIRST (Go: processConnect's
                        // checkAuthentication precedes
                        // processGatewayConnect). With TLSMap or
                        // TLSCheckKnownURLs, auth goes through the cert's
                        // username candidates in Go's trial order (email
                        // SANs, DNS SANs, URIs, rdn+DCs, rdn): a DNS
                        // candidate matching a configured remote host
                        // authorizes under check-known-urls (RFC 6125
                        // label rules), and any candidate equal to the
                        // configured gateway user authorizes under map —
                        // CONNECT user/pass are not consulted. Failure is
                        // -ERR 'Authorization Violation' + close.
                        if server.opts.gw_tls_map || server.opts.gw_tls_check_known_urls {
                            let mut ok = false;
                            for (cand, is_dns) in &tls_candidates {
                                if cand.is_empty() {
                                    continue;
                                }
                                if server.opts.gw_tls_check_known_urls
                                    && *is_dns
                                    && dns_alt_name_matches(cand, &server.opts.gateway_remotes)
                                {
                                    ok = true;
                                    break;
                                }
                                if server.opts.gw_tls_map {
                                    if let Some(u) = server
                                        .opts
                                        .gateway_user
                                        .as_deref()
                                        .filter(|u| !u.is_empty())
                                    {
                                        if crate::client::ct_eq(cand, u) {
                                            ok = true;
                                            break;
                                        }
                                    }
                                }
                            }
                            if !ok {
                                send_err(&tx, "Authorization Violation");
                                return Err("gateway cert-subject authorization violation".into());
                            }
                        } else if let Some(want_user) = server
                            .opts
                            .gateway_user
                            .as_deref()
                            .filter(|u| !u.is_empty())
                        {
                            let got_user = v.get("user").and_then(|u| u.as_str()).unwrap_or("");
                            let got_pass = v.get("pass").and_then(|p| p.as_str()).unwrap_or("");
                            let want_pass = server.opts.gateway_pass.as_deref().unwrap_or("");
                            if !crate::client::ct_eq(got_user, want_user)
                                || !crate::client::ct_eq(got_pass, want_pass)
                            {
                                send_err(&tx, "Authorization Violation");
                                return Err("gateway authorization violation".into());
                            }
                        }
                        // A CONNECT without "gateway" is a client or route
                        // on the wrong port (Go parity).
                        let name = match v.get("gateway").and_then(|g| g.as_str()) {
                            Some(n) if !n.is_empty() => n,
                            _ => {
                                send_err(&tx, "Client or route connected to gateway port");
                                return Err("client or route connected to gateway port".into());
                            }
                        };
                        let own = server.opts.gateway_name.as_deref().unwrap_or("");
                        if name == own {
                            send_err(&tx, "Rejected connection from same gateway name");
                            return Err("remote gateway has our own name (self connect)".into());
                        }
                        // reject_unknown_cluster (Go: processGatewayConnect):
                        // names not in the configured remotes are refused
                        // with the server's own name in the error.
                        if server.opts.gateway_reject_unknown
                            && !server.opts.gateway_remotes.iter().any(|(n, _)| n == name)
                        {
                            send_err(&tx, &format!("Connection to gateway \"{}\" rejected", own));
                            return Err(format!(
                                "rejecting connection from unknown gateway {}",
                                name
                            ));
                        }
                        if let Some(info) = &pending_info {
                            if gw.is_none() {
                                gw = Some(register_inbound(
                                    &server,
                                    gw_id,
                                    name,
                                    info,
                                    peer,
                                    Arc::clone(&pending_bytes),
                                    &tx,
                                    &heartbeat_tx,
                                    Arc::clone(&shutdown),
                                )?);
                            }
                        }
                    }
                    RouteCommand::RsPlus {
                        account,
                        subject,
                        queue,
                        weight,
                    } => {
                        // Interest arrives on OUTBOUND connections only.
                        let g = match gw.as_ref() {
                            Some(g) if g.outbound => g,
                            _ => {
                                return Err(format!(
                                    "RS+ on {} gateway connection",
                                    if outbound { "unregistered" } else { "inbound" }
                                ))
                            }
                        };
                        let delta = g.apply_rs_plus(
                            account.clone(),
                            subject.clone(),
                            queue.clone(),
                            weight,
                        );
                        if delta != 0 {
                            server.update_gw_interest(&account, &subject, queue.as_deref(), delta);
                        }
                    }
                    RouteCommand::RsMinus {
                        account,
                        subject,
                        queue,
                    } => {
                        let g = match gw.as_ref() {
                            Some(g) if g.outbound => g,
                            _ => return Err("RS- on non-outbound gateway connection".into()),
                        };
                        let removed = g.apply_rs_minus(&account, &subject, queue.as_deref());
                        if removed > 0 {
                            server.update_gw_interest(
                                &account,
                                &subject,
                                queue.as_deref(),
                                -(removed as i64),
                            );
                        }
                    }
                    RouteCommand::APlus { account } => {
                        let g = match gw.as_ref() {
                            Some(g) if g.outbound => g,
                            _ => return Err("A+ on non-outbound gateway connection".into()),
                        };
                        g.clear_account_no_interest(&account);
                    }
                    RouteCommand::AMinus { account } => {
                        let g = match gw.as_ref() {
                            Some(g) if g.outbound => g,
                            _ => return Err("A- on non-outbound gateway connection".into()),
                        };
                        g.set_account_no_interest(&account);
                    }
                    RouteCommand::Rmsg {
                        account,
                        subject,
                        reply,
                        queues,
                        payload,
                    } => {
                        // Messages arrive on INBOUND connections only.
                        let g = match gw.as_ref() {
                            Some(g) if !g.outbound => g,
                            _ => return Err("RMSG on outbound gateway connection".into()),
                        };
                        g.note_in(payload.len() as u64);
                        server.gw_publish(
                            g.id,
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
                        let g = match gw.as_ref() {
                            Some(g) if !g.outbound => g,
                            _ => return Err("HMSG on outbound gateway connection".into()),
                        };
                        g.note_in(headers.len() as u64 + payload.len() as u64);
                        server.gw_publish(
                            g.id,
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
                        return Err(format!("gateway peer sent -ERR {}", msg));
                    }
                    RouteCommand::Kick => return Ok(()),
                }
            }
        }
    }
    .await;

    // Cleanup: unregister (an outbound conn withdraws the remote interest
    // it advertised toward routes/leaves) and let the writer drain.
    if outbound {
        server.unregister_gateway_out(gw_id, &gw_name);
    } else {
        server.unregister_gateway_in(gw_id);
    }
    shutdown.notify_one();
    drop(gw);
    drop(heartbeat_tx);
    drop(tx);
    let _ = writer.await;
    result
}

fn send_err(tx: &mpsc::Sender<Bytes>, msg: &str) {
    let _ = tx.try_send(Bytes::from(format!("-ERR '{}'\r\n", msg)));
}

/// Register an outbound gateway: the remote's interest will flow in on
/// this connection; duplicate names are rejected (Go keeps the first).
#[allow(clippy::too_many_arguments)]
fn register_outbound(
    server: &Server,
    gw_id: u64,
    gw_name: &str,
    info: &serde_json::Value,
    peer: std::net::SocketAddr,
    pending_bytes: Arc<AtomicI64>,
    tx: &mpsc::Sender<Bytes>,
    heartbeat_tx: &mpsc::Sender<Bytes>,
    shutdown: Arc<Notify>,
) -> Result<Arc<Gateway>, String> {
    let meta = GatewayMeta {
        is_configured: server
            .opts
            .gateway_remotes
            .iter()
            .any(|(n, _)| n == gw_name),
        peer_ip: peer.ip().to_string(),
        peer_port: peer.port(),
        remote_name: info["server_name"].as_str().unwrap_or("").to_string(),
    };
    let g = Arc::new(Gateway::new(
        gw_id,
        gw_name.to_string(),
        true,
        info["headers"].as_bool().unwrap_or(false),
        info["server_id"].as_str().unwrap_or("").to_string(),
        meta,
        pending_bytes,
        tx.clone(),
    ));
    if !server.register_gateway_out(Arc::clone(&g)) {
        return Err(format!("outbound gateway {} already exists", gw_name));
    }
    // Go: cfg.updateURLs(info.GatewayURLs) on the first INFO, then
    // forwardNewGatewayToLocalCluster — flood the local cluster's routes
    // with a gossip INFO so every clustered server ensures it has its
    // own outbound connection to this gateway.
    let urls = info_urls(info);
    server.gw_merge_urls(gw_name, &urls);
    if !urls.is_empty() {
        server.broadcast_route_frame(None, gossip_info_frame(server, gw_name, &urls, true), None);
    }
    spawn_gw_heartbeat(heartbeat_tx, shutdown);
    tracing::info!(gateway = %gw_name, id = gw_id, remote_server = %g.remote_server_id, "outbound gateway registered");
    Ok(g)
}

/// Register an inbound gateway, then send our full interest graph for $G
/// (bracketed by the AllSubsStart/Complete INFO commands, Go parity) and
/// dial the remote back if we have no outbound to it yet.
#[allow(clippy::too_many_arguments)]
fn register_inbound(
    server: &Arc<Server>,
    gw_id: u64,
    remote_name: &str,
    info: &serde_json::Value,
    peer: std::net::SocketAddr,
    pending_bytes: Arc<AtomicI64>,
    tx: &mpsc::Sender<Bytes>,
    heartbeat_tx: &mpsc::Sender<Bytes>,
    shutdown: Arc<Notify>,
) -> Result<Arc<Gateway>, String> {
    let meta = GatewayMeta {
        is_configured: false, // accepted conns are never "configured"
        peer_ip: peer.ip().to_string(),
        peer_port: peer.port(),
        remote_name: info["server_name"].as_str().unwrap_or("").to_string(),
    };
    let g = Arc::new(Gateway::new(
        gw_id,
        remote_name.to_string(),
        false,
        info["headers"].as_bool().unwrap_or(false),
        info["server_id"].as_str().unwrap_or("").to_string(),
        meta,
        pending_bytes,
        tx.clone(),
    ));
    server.register_gateway_in(Arc::clone(&g));
    spawn_gw_heartbeat(heartbeat_tx, shutdown);
    tracing::info!(gateway = %remote_name, id = gw_id, "inbound gateway registered");

    // Implicit dial-back (Go: processImplicitGateway) so messages flow both
    // ways even when only the remote configured the gateway. Falls back to
    // the INFO's host/port when the peer advertises no gateway_urls.
    let mut urls = info_urls(info);
    if urls.is_empty() {
        match (
            info.get("host").and_then(|h| h.as_str()),
            info.get("port").and_then(|p| p.as_u64()),
        ) {
            (Some(h), Some(p)) if !h.is_empty() => urls.push(format!("{}:{}", h, p)),
            _ => {}
        }
    }
    process_implicit_gateway(server, remote_name, &urls);

    // Full interest batch, one bracketed section per account: cmd(2) →
    // RS+ lines → cmd(3) (Go's ALL_SUBS_START/COMPLETE carries the
    // account name as the base64 cmd payload). Only local, leaf and
    // stream interest is included (route_interest); other remote
    // clusters' interest is NOT relayed (Go keeps gateways
    // non-transitive). $G always gets a section, even when empty, and
    // every configured account gets one too (Go brackets all known
    // accounts at connect time) — a bracketed account is what lets a
    // later plain RS+ be honored under interest-only mode.
    let own = server.opts.gateway_name.clone().unwrap_or_default();
    // Go: sendSubsToGateway iterates the account's FULL subscription map —
    // local/leaf interest (route_interest) PLUS interest received from
    // route peers (route_gw_interest), merged per key so queue weights
    // sum like Go's per-account nsubs tallying.
    let mut merged: HashMap<(String, String, Option<String>), u64> = HashMap::new();
    for (a, s, q, w) in server
        .route_interest_snapshot()
        .into_iter()
        .chain(server.route_gw_interest_snapshot())
    {
        *merged.entry((a, s, q)).or_insert(0) += w;
    }
    let snap: Vec<(String, String, Option<String>, u64)> = merged
        .into_iter()
        .map(|((a, s, q), w)| (a, s, q, w))
        .collect();
    let mut accounts: Vec<String> = vec![GLOBAL_ACCOUNT.to_string()];
    for (acc, _, _, _) in &snap {
        if acc != GLOBAL_ACCOUNT && !accounts.iter().any(|a| a == acc) {
            accounts.push(acc.clone());
        }
    }
    for u in &server.opts.users {
        if !accounts.contains(&u.account) {
            accounts.push(u.account.clone());
        }
    }
    let mut batch = String::new();
    for acc in &accounts {
        batch.push_str(&gw_cmd_info(&own, CMD_ALL_SUBS_START, acc));
        for (a, subject, queue, weight) in &snap {
            if a == acc {
                batch.push_str(&crate::route::rs_plus_frame(
                    a,
                    subject,
                    queue.as_deref(),
                    *weight,
                ));
            }
        }
        batch.push_str(&gw_cmd_info(&own, CMD_ALL_SUBS_COMPLETE, acc));
        g.mark_bracketed(acc);
    }
    // Gossip every OTHER known gateway to the new inbound connection
    // (Go: gossipGatewaysToInboundGateway) — this is what completes the
    // full mesh when not every cluster pair is configured explicitly.
    for (name, gurls) in server.gw_urls_snapshot() {
        if name != remote_name {
            batch.push_str(&gossip_info_frame(server, &name, &gurls, false));
        }
    }
    g.send(Bytes::from(batch));
    Ok(g)
}

fn spawn_gw_heartbeat(heartbeat_tx: &mpsc::Sender<Bytes>, shutdown: Arc<Notify>) {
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
}

async fn gw_writer<W>(mut wr: W, mut rx: mpsc::Receiver<Bytes>, pending: Arc<AtomicI64>)
where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut buf = BytesMut::with_capacity(64 * 1024);
    loop {
        match rx.recv().await {
            Some(data) => buf.extend_from_slice(&data),
            None => break,
        }
        while buf.len() < MAX_GW_WRITE_BATCH {
            match rx.try_recv() {
                Ok(data) => buf.extend_from_slice(&data),
                Err(_) => break,
            }
        }
        if wr.write_all(&buf).await.is_err() {
            break;
        }
        pending.fetch_sub(buf.len() as i64, Ordering::Relaxed);
        buf.clear();
    }
    let _ = wr.shutdown().await;
}

// ---------------------------------------------------------------------------
// Frame builders
// ---------------------------------------------------------------------------

/// Bare INFO carrying only a gateway command (Go: sendCmd in
/// gatewaySwitchAccountToSendAllSubs — an INFO protocol line whose JSON
/// holds just the gateway name, command code and account payload).
/// The payload is Go's `[]byte` JSON encoding: standard base64 ("$G" is
/// sent as "JEc=" — a plain string makes Go fail with "illegal base64
/// data" and close the connection).
fn gw_cmd_info(own_name: &str, cmd: u64, account: &str) -> String {
    use base64::Engine;
    format!(
        "INFO {}\r\n",
        serde_json::json!({
            "gateway": own_name,
            "gateway_cmd": cmd,
            "gateway_cmd_payload":
                base64::engine::general_purpose::STANDARD.encode(account.as_bytes()),
        })
    )
}

/// Wrap one RS+ frame in cmd(2)/cmd(3) AllSubs brackets for `account`.
/// Go's processGatewayRSub drops plain RS+ frames for accounts it has no
/// outsim entry for, and under interest-only mode only the bracket
/// commands create one — so every account's first RS+ must be wrapped.
pub(crate) fn bracketed_batch(own_name: &str, account: &str, frame: &str) -> String {
    let mut b = gw_cmd_info(own_name, CMD_ALL_SUBS_START, account);
    b.push_str(frame);
    b.push_str(&gw_cmd_info(own_name, CMD_ALL_SUBS_COMPLETE, account));
    b
}

/// Extract the `gateway_urls` array from an INFO json value (scheme-less
/// "host:port" strings — Go's getURLsAsStrings format).
pub(crate) fn info_urls(info: &serde_json::Value) -> Vec<String> {
    info.get("gateway_urls")
        .and_then(|u| u.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|u| u.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// Gossip INFO (Go's gatewayCmdGossip): announces a known gateway so the
/// receiver can ensure it has an outbound to it (processImplicitGateway).
/// On gateway connections Go sends `{server_id, gateway_cmd: 1, gateway,
/// gateway_urls}` (gossipGatewaysToInboundGateway); on route connections
/// the id is prefixed "GW" and the server name is included (Go's
/// forwardNewGatewayToLocalCluster / sendGatewayConfigsToRoute — the
/// route reader dispatches any INFO with a non-empty `gateway` field to
/// the gateway code).
pub(crate) fn gossip_info_frame(
    server: &Server,
    name: &str,
    urls: &[String],
    via_route: bool,
) -> String {
    let id = if via_route {
        format!("GW{}", server.server_id)
    } else {
        server.server_id.clone()
    };
    let mut j = serde_json::json!({
        "server_id": id,
        "gateway_cmd": CMD_GOSSIP,
        "gateway": name,
        "gateway_urls": urls,
    });
    if via_route {
        j["server_name"] = serde_json::json!(server.opts.server_name);
    }
    format!("INFO {}\r\n", j)
}

/// Go: processImplicitGateway — learn about a gateway from gossip or an
/// inbound connection's INFO. Merges the advertised URLs; dials only when
/// the name is not our own, not an explicitly configured remote, and not
/// already connected or being dialed (the claim set mirrors the dedup Go
/// gets from registering the implicit remote cfg under the gateway lock).
/// Note: Go augments an implicit remote's URL set from later gossips and
/// cycles URLs on redial; we pin the dial loop to the first address seen.
pub(crate) fn process_implicit_gateway(server: &Arc<Server>, name: &str, urls: &[String]) {
    // Gateways not enabled on this server: Go logs an error and ignores
    // the INFO (route reader: `!s.gateway.enabled`).
    match server.opts.gateway_name.as_deref() {
        Some(n) if !n.is_empty() => {
            if n == name {
                return; // our own name
            }
        }
        _ => return,
    }
    if name.is_empty() || urls.is_empty() {
        return;
    }
    server.gw_merge_urls(name, urls);
    if server.opts.gateway_remotes.iter().any(|(n, _)| n == name)
        || server.has_outbound_gateway(name)
    {
        return; // explicitly configured or already connected: URLs merged
    }
    if !server.gw_claim_implicit(name) {
        return; // implicit dial loop already spawned
    }
    tracing::info!(gateway = %name, url = %urls[0], "implicit gateway from gossip");
    let srv = Arc::clone(server);
    let name = name.to_string();
    let url = urls[0].clone();
    tokio::spawn(async move {
        dial_loop(srv, name, url).await;
    });
}

/// Decode a gateway_cmd_payload (base64, Go []byte JSON encoding).
fn decode_cmd_payload(v: &serde_json::Value) -> String {
    use base64::Engine;
    v.get("gateway_cmd_payload")
        .and_then(|p| p.as_str())
        .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
        .map(|b| String::from_utf8_lossy(&b).to_string())
        .unwrap_or_default()
}

/// Full handshake INFO for gateway connections. `advertise` is our
/// reachable host:port; when empty (outbound side) we fall back to our own
/// gateway listener address, or advertise NO urls when we don't listen —
/// Go skips the implicit dial-back entirely without a usable URL
/// (processImplicitGateway: `if len(cfg.urls) == 0 { return }`).
fn gw_info_json(server: &Server, gw_id: u64, advertise: &str) -> String {
    let adv = if !advertise.is_empty() {
        advertise.to_string()
    } else if let Some(port) = server.opts.gateway_listen {
        let host = if server.opts.host == "0.0.0.0" || server.opts.host == "::" {
            "127.0.0.1"
        } else {
            server.opts.host.as_str()
        };
        format!("{}:{}", host, port)
    } else {
        String::new()
    };
    let urls: serde_json::Value = if adv.is_empty() {
        serde_json::json!([])
    } else {
        serde_json::json!([adv])
    };
    let mut j = serde_json::json!({
        "server_id": server.server_id,
        "server_name": server.opts.server_name,
        "version": env!("CARGO_PKG_VERSION"),
        "go": "rust",
        "host": server.opts.host,
        "port": server.opts.gateway_listen.unwrap_or(0),
        "headers": true,
        "max_payload": server.opts.max_payload,
        "client_id": gw_id,
        "gateway": server.opts.gateway_name.clone().unwrap_or_default(),
        "gateway_urls": urls,
        // Mapped replies (_GR_) and forced InterestOnly — both standard
        // since Go 2.9/2.10; declaring them keeps modern Go happy.
        "gateway_nrp": true,
        "gateway_iom": true,
        "tls_required": server.gw_tls_acceptor.is_some(),
        "proto": 1,
    });
    // Go: AuthRequired is set iff the gateway block configures a username
    // (json omitempty — absent when false).
    if server
        .opts
        .gateway_user
        .as_deref()
        .is_some_and(|u| !u.is_empty())
    {
        j["auth_required"] = serde_json::json!(true);
    }
    j.to_string()
}

/// CONNECT for an outbound gateway (Go: sendGatewayConnect builds a
/// connectInfo with the gateway name; no "lang" — clients send that).
/// `creds` are the remote-URL userinfo credentials; without them the
/// global gateway user/pass is the default (Go: url.User wins over
/// opts.Gateway.Username, both omitempty in connectInfo).
fn gw_connect_json(server: &Server, creds: Option<&(String, String)>) -> String {
    let (user, pass) = match creds {
        Some((u, p)) => (u.as_str(), p.as_str()),
        None => (
            server.opts.gateway_user.as_deref().unwrap_or(""),
            server.opts.gateway_pass.as_deref().unwrap_or(""),
        ),
    };
    let mut j = serde_json::json!({
        "verbose": false,
        "pedantic": false,
        "name": server.server_id,
        "gateway": server.opts.gateway_name.clone().unwrap_or_default(),
        "tls_required": server.gw_tls_connector.is_some(),
    });
    if !user.is_empty() {
        j["user"] = serde_json::json!(user);
    }
    if !pass.is_empty() {
        j["pass"] = serde_json::json!(pass);
    }
    j.to_string()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gw_hash_is_six_base62_chars() {
        let h = gw_hash("clusterA");
        assert_eq!(h.len(), 6);
        assert!(h.chars().all(|c| c.is_ascii_alphanumeric()));
        // Deterministic.
        assert_eq!(h, gw_hash("clusterA"));
        assert_ne!(h, gw_hash("clusterB"));
    }

    #[test]
    fn split_gw_reply_parses_mapped_subjects() {
        let subj = format!("{}_GR_.abcdef.012345._INBOX.x.y", "");
        let (c, s, rest) = split_gw_reply(&subj).unwrap();
        assert_eq!(c, "abcdef");
        assert_eq!(s, "012345");
        assert_eq!(rest, "_INBOX.x.y");
        // Non-mapped subjects and malformed hashes are rejected.
        assert!(split_gw_reply("foo.bar").is_none());
        assert!(split_gw_reply("_GR_.short.012345.rest").is_none());
        assert!(split_gw_reply("_GR_.abcdef.012345.").is_none());
    }

    #[test]
    fn info_json_declares_modern_gateway_fields() {
        let server = Server::new(crate::opts::Options {
            gateway_name: Some("rustA".into()),
            gateway_listen: Some(7522),
            ..Default::default()
        });
        let j = gw_info_json(&server, 3, "127.0.0.1:7522");
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v["gateway"].as_str(), Some("rustA"));
        assert_eq!(v["gateway_iom"].as_bool(), Some(true));
        assert_eq!(v["gateway_nrp"].as_bool(), Some(true));
        assert_eq!(v["headers"].as_bool(), Some(true));
        assert_ne!(v["client_id"].as_u64(), Some(0));
        assert_eq!(v["gateway_urls"][0].as_str(), Some("127.0.0.1:7522"));
    }

    #[test]
    fn connect_json_carries_gateway_name_without_lang() {
        let server = Server::new(crate::opts::Options {
            gateway_name: Some("rustA".into()),
            ..Default::default()
        });
        let j = gw_connect_json(&server, None);
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v["gateway"].as_str(), Some("rustA"));
        assert!(v.get("lang").is_none());
        assert_eq!(v["verbose"].as_bool(), Some(false));
        // No credentials configured: user/pass absent (Go omitempty).
        assert!(v.get("user").is_none());
        assert!(v.get("pass").is_none());
    }

    #[test]
    fn connect_json_credentials_url_userinfo_wins() {
        // Global gateway user/pass is the default credential...
        let server = Server::new(crate::opts::Options {
            gateway_name: Some("rustA".into()),
            gateway_user: Some("globalU".into()),
            gateway_pass: Some("globalP".into()),
            ..Default::default()
        });
        let v: serde_json::Value = serde_json::from_str(&gw_connect_json(&server, None)).unwrap();
        assert_eq!(v["user"].as_str(), Some("globalU"));
        assert_eq!(v["pass"].as_str(), Some("globalP"));
        // ...but per-remote URL userinfo takes precedence (Go:
        // sendGatewayConnect prefers url.User over opts.Gateway).
        let creds = ("urlU".to_string(), "urlP".to_string());
        let v: serde_json::Value =
            serde_json::from_str(&gw_connect_json(&server, Some(&creds))).unwrap();
        assert_eq!(v["user"].as_str(), Some("urlU"));
        assert_eq!(v["pass"].as_str(), Some("urlP"));
    }

    #[test]
    fn dns_alt_name_matching_follows_rfc6125() {
        let remotes = |v: &[&str]| -> Vec<(String, String)> {
            v.iter()
                .map(|a| ("gw".to_string(), a.to_string()))
                .collect()
        };
        // Exact host match, case-insensitive, port stripped.
        assert!(dns_alt_name_matches(
            "GW.Example.COM",
            &remotes(&["gw.example.com:7522"])
        ));
        // Userinfo stripped before the host compare.
        assert!(dns_alt_name_matches(
            "gw.example.com",
            &remotes(&["u:p@gw.example.com:7522"])
        ));
        // Leftmost wildcard matches exactly one label...
        assert!(dns_alt_name_matches(
            "*.example.com",
            &remotes(&["gw.example.com:1"])
        ));
        // ...never multiple labels, never a deeper position.
        assert!(!dns_alt_name_matches(
            "*.example.com",
            &remotes(&["a.b.example.com:1"])
        ));
        assert!(!dns_alt_name_matches(
            "gw.*.com",
            &remotes(&["gw.example.com:1"])
        ));
        // Label count must match; different hosts do not.
        assert!(!dns_alt_name_matches(
            "example.com",
            &remotes(&["gw.example.com:1"])
        ));
        assert!(!dns_alt_name_matches(
            "other.example.com",
            &remotes(&["gw.example.com:1"])
        ));
        // Any configured remote may match.
        assert!(dns_alt_name_matches(
            "second.example.org",
            &remotes(&["gw.example.com:1", "second.example.org:2"])
        ));
    }

    #[test]
    fn split_gw_addr_extracts_userinfo() {
        let (creds, host) = split_gw_addr("127.0.0.1:7522");
        assert!(creds.is_none());
        assert_eq!(host, "127.0.0.1:7522");
        let (creds, host) = split_gw_addr("gwU:gwP@127.0.0.1:7522");
        assert_eq!(creds, Some(("gwU".to_string(), "gwP".to_string())));
        assert_eq!(host, "127.0.0.1:7522");
        // User without password.
        let (creds, host) = split_gw_addr("gwU@host:1");
        assert_eq!(creds, Some(("gwU".to_string(), String::new())));
        assert_eq!(host, "host:1");
    }

    #[test]
    fn info_json_auth_required_flag() {
        let plain = Server::new(crate::opts::Options {
            gateway_name: Some("rustA".into()),
            gateway_listen: Some(7522),
            ..Default::default()
        });
        let v: serde_json::Value = serde_json::from_str(&gw_info_json(&plain, 1, "")).unwrap();
        assert!(v.get("auth_required").is_none()); // Go: omitempty
        let authed = Server::new(crate::opts::Options {
            gateway_name: Some("rustA".into()),
            gateway_listen: Some(7522),
            gateway_user: Some("gwU".into()),
            gateway_pass: Some("gwP".into()),
            ..Default::default()
        });
        let v: serde_json::Value = serde_json::from_str(&gw_info_json(&authed, 1, "")).unwrap();
        assert_eq!(v["auth_required"].as_bool(), Some(true));
    }

    #[test]
    fn cmd_info_shape() {
        let line = gw_cmd_info("rustA", CMD_ALL_SUBS_START, "$G");
        assert!(line.starts_with("INFO "));
        assert!(line.ends_with("\r\n"));
        let v: serde_json::Value =
            serde_json::from_str(line.trim_start_matches("INFO ").trim()).unwrap();
        assert_eq!(v["gateway_cmd"].as_u64(), Some(2));
        assert_eq!(v["gateway"].as_str(), Some("rustA"));
        // Go encodes []byte as standard base64: "$G" -> "JEc=".
        assert_eq!(v["gateway_cmd_payload"].as_str(), Some("JEc="));
        assert_eq!(decode_cmd_payload(&v), "$G");
    }

    #[tokio::test]
    async fn interest_bookkeeping_roundtrip() {
        let (tx, _rx) = mpsc::channel(16);
        let g = Gateway::new(
            1,
            "remote".into(),
            true,
            true,
            "RSID".into(),
            GatewayMeta {
                is_configured: false,
                peer_ip: "127.0.0.1".into(),
                peer_port: 7522,
                remote_name: String::new(),
            },
            Arc::new(std::sync::atomic::AtomicI64::new(0)),
            tx,
        );
        // Plain interest.
        assert_eq!(g.apply_rs_plus("$G".into(), "foo.>".into(), None, 1), 1);
        let gi = g.match_interest("$G", "foo.bar");
        assert!(gi.has_plain);
        // Re-advertisement replaces (delta 0).
        assert_eq!(g.apply_rs_plus("$G".into(), "foo.>".into(), None, 1), 0);
        // Queue interest with weight.
        assert_eq!(
            g.apply_rs_plus("$G".into(), "q.sub".into(), Some("wg".into()), 3),
            3
        );
        let gi = g.match_interest("$G", "q.sub");
        assert_eq!(gi.queues, vec![("wg".to_string(), 3)]);
        // Account A- suppresses everything; A+ restores.
        g.set_account_no_interest("$G");
        assert!(!g.match_interest("$G", "foo.bar").has_plain);
        g.clear_account_no_interest("$G");
        assert!(g.match_interest("$G", "foo.bar").has_plain);
        // Removals.
        assert_eq!(g.apply_rs_minus("$G", "foo.>", None), 1);
        assert!(!g.match_interest("$G", "foo.bar").has_plain);
        assert_eq!(g.apply_rs_minus("$G", "q.sub", Some("wg")), 3);
        assert!(g.match_interest("$G", "q.sub").queues.is_empty());
        // Unknown key removal is a no-op.
        assert_eq!(g.apply_rs_minus("$G", "nope", None), 0);
        // Cleanup snapshot: two entries added above are both removed now.
        assert!(g.advertised().is_empty());
    }

    #[test]
    fn advertised_snapshot_keeps_account() {
        let (tx, _rx) = mpsc::channel(16);
        let g = Gateway::new(
            1,
            "remote".into(),
            true,
            true,
            "RSID".into(),
            GatewayMeta {
                is_configured: false,
                peer_ip: "127.0.0.1".into(),
                peer_port: 7522,
                remote_name: String::new(),
            },
            Arc::new(std::sync::atomic::AtomicI64::new(0)),
            tx,
        );
        g.apply_rs_plus("$G".into(), "a.b".into(), None, 1);
        g.apply_rs_plus("$G".into(), "q.s".into(), Some("wg".into()), 2);
        let mut adv = g.advertised();
        adv.sort_by(|a, b| a.1.cmp(&b.1));
        assert_eq!(adv.len(), 2);
        assert_eq!(adv[0].0, "$G");
        assert_eq!(adv[0].1, "a.b");
        assert_eq!(adv[1].1, "q.s");
        assert_eq!(adv[1].2.as_deref(), Some("wg"));
        assert_eq!(adv[1].3, 2);
    }
}
