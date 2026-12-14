//! Route clustering: full-mesh server-to-server connections.
//!
//! Wire protocol (modeled on the NATS route protocol, text-based):
//! - `INFO {json}`    — handshake, carries `server_id` and `cluster` name
//! - `RS+ <rsid> <subject> [queue]` — remote subscription interest
//! - `RS- <rsid>`     — interest withdrawn
//! - `RMSG <subject> [reply] <#bytes>\r\n<payload>\r\n` — forwarded message
//! - `PING` / `PONG`  — heartbeat
//!
//! Forwarding rules (v0.1, full mesh only):
//! - A client `PUB` is delivered locally, then one `RMSG` copy is sent to
//!   each route whose interest tree matches the subject. The receiving
//!   server fans it out to its own local subscribers — messages received
//!   from a route are never re-forwarded to other routes.
//! - Queue-group selection always happens on the server whose clients
//!   subscribed, so a queue group spanning two servers still receives
//!   exactly one copy per message.
//!
//! On (re)connect a route resynchronizes the full local subscription set,
//! so dial retries after an outage converge without client involvement.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use crate::server::{Server, OUT_QUEUE};
use crate::sublist::{subject_is_valid, Sublist, Subscription};

/// Heartbeat interval for route connections.
const PING_INTERVAL: Duration = Duration::from_secs(30);
/// Delay between outbound route (re)connect attempts.
const REDIAL_DELAY: Duration = Duration::from_secs(2);

/// One established route to a peer server.
pub struct Route {
    pub id: u64,
    pub remote_server_id: String,
    tx: mpsc::Sender<Bytes>,
    /// Interest advertised by the peer (its local subscriptions).
    interest: RwLock<Sublist>,
    /// rsid -> subscription, so `RS-` can find what to remove.
    remote_subs: RwLock<HashMap<String, Subscription>>,
}

impl Route {
    fn new(id: u64, remote_server_id: String, tx: mpsc::Sender<Bytes>) -> Self {
        Self {
            id,
            remote_server_id,
            tx,
            interest: RwLock::new(Sublist::new()),
            remote_subs: RwLock::new(HashMap::new()),
        }
    }

    /// Does the peer have any subscription matching this concrete subject?
    pub fn has_interest(&self, subject: &str) -> bool {
        !self
            .interest
            .read()
            .unwrap()
            .match_subject(subject)
            .is_empty()
    }

    /// Queue a frame for the peer. Returns false on a slow/dead route.
    pub fn send(&self, frame: Bytes) -> bool {
        match self.tx.try_send(frame) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::warn!(route = self.id, "slow route, dropping frame");
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    pub fn apply_rs_plus(&self, rsid: &str, subject: String, queue: Option<String>) {
        if !subject_is_valid(&subject) {
            return;
        }
        // Lock order: remote_subs -> interest (never the reverse).
        let mut remote = self.remote_subs.write().unwrap();
        if let Some(old) = remote.remove(rsid) {
            self.interest.write().unwrap().remove(&old.subject, 0, rsid);
        }
        let sub = Subscription::new(0, rsid.to_string(), subject, queue);
        if self.interest.write().unwrap().insert(sub.clone()).is_ok() {
            remote.insert(rsid.to_string(), sub);
        }
    }

    pub fn apply_rs_minus(&self, rsid: &str) {
        let old = self.remote_subs.write().unwrap().remove(rsid);
        if let Some(old) = old {
            self.interest.write().unwrap().remove(&old.subject, 0, rsid);
        }
    }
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
    Ok(())
}

/// Strip a nats://-style scheme from a route URL.
pub fn normalize_url(url: &str) -> Option<String> {
    let u = url.trim();
    let u = u
        .strip_prefix("nats://")
        .or_else(|| u.strip_prefix("route://"))
        .unwrap_or(u);
    if u.is_empty() || !u.contains(':') {
        return None;
    }
    Some(u.to_string())
}

/// Outbound route: connect, serve until the connection drops, retry forever.
pub async fn dial_loop(server: Arc<Server>, addr: String) {
    loop {
        match TcpStream::connect(&addr).await {
            Ok(stream) => {
                tracing::info!(%addr, "route connected (outbound)");
                if let Err(e) = handle_route(Arc::clone(&server), stream).await {
                    tracing::warn!(%addr, error = %e, "route closed");
                }
            }
            Err(e) => {
                tracing::debug!(%addr, error = %e, "route dial failed, retrying");
            }
        }
        tokio::time::sleep(REDIAL_DELAY).await;
    }
}

pub async fn accept_routes(server: Arc<Server>, listener: TcpListener) -> std::io::Result<()> {
    let local = listener.local_addr()?;
    tracing::info!(%local, "listening for route connections");
    loop {
        let (stream, peer) = listener.accept().await?;
        let srv = Arc::clone(&server);
        tracing::debug!(%peer, "inbound route connection");
        tokio::spawn(async move {
            if let Err(e) = handle_route(srv, stream).await {
                tracing::warn!(%peer, error = %e, "route closed");
            }
        });
    }
}

/// Drive one route connection through handshake and steady state.
async fn handle_route(server: Arc<Server>, stream: TcpStream) -> Result<(), String> {
    let _ = stream.set_nodelay(true);
    let route_id = server.next_route_id();
    let (rd, wr) = stream.into_split();
    let mut reader = tokio::io::BufReader::new(rd);
    let (tx, rx) = mpsc::channel::<Bytes>(OUT_QUEUE);
    let writer = tokio::spawn(route_writer(wr, rx));

    // Send our route INFO immediately; the peer does the same.
    let info = format!(
        "INFO {}\r\n",
        serde_json::json!({
            "server_id": server.server_id,
            "cluster": server.opts.cluster_name,
            "version": env!("CARGO_PKG_VERSION"),
            "port": server.opts.cluster_port,
        })
    );
    if tx.send(Bytes::from(info)).await.is_err() {
        return Err("route closed during handshake".into());
    }

    let mut parser = RouteParser::default();
    let mut buf = vec![0u8; 64 * 1024];
    let mut route: Option<Arc<Route>> = None;
    let heartbeat_tx = tx.clone();

    let result: Result<(), String> = async {
        loop {
            let n = match reader.read(&mut buf).await {
                Ok(0) => return Err("route EOF".into()),
                Ok(n) => n,
                Err(e) => return Err(format!("route read error: {}", e)),
            };
            let cmds = parser
                .parse(&buf[..n])
                .map_err(|e| format!("route protocol error: {}", e))?;
            for cmd in cmds {
                match cmd {
                    RouteCommand::Info(json) => {
                        if route.is_some() {
                            continue; // later INFO updates: ignored in v0.1
                        }
                        let v: serde_json::Value = serde_json::from_str(&json)
                            .map_err(|_| "bad route INFO json".to_string())?;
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
                        let r = Arc::new(Route::new(route_id, remote_id, tx.clone()));
                        server
                            .register_route(Arc::clone(&r))
                            .map_err(|e| format!("duplicate route: {}", e))?;
                        resync_subs(&server, &r);
                        // Periodic heartbeat; ends when the writer channel closes.
                        let hb_tx = heartbeat_tx.clone();
                        tokio::spawn(async move {
                            let mut t = tokio::time::interval(PING_INTERVAL);
                            t.tick().await;
                            loop {
                                t.tick().await;
                                if hb_tx.send(Bytes::from_static(b"PING\r\n")).await.is_err() {
                                    break;
                                }
                            }
                        });
                        route = Some(r);
                    }
                    RouteCommand::Connect(_) => {} // accepted implicitly in v0.1
                    RouteCommand::RsPlus {
                        rsid,
                        subject,
                        queue,
                    } => {
                        let r = route.as_ref().ok_or("RS+ before INFO handshake")?;
                        r.apply_rs_plus(&rsid, subject, queue);
                    }
                    RouteCommand::RsMinus { rsid } => {
                        let r = route.as_ref().ok_or("RS- before INFO handshake")?;
                        r.apply_rs_minus(&rsid);
                    }
                    RouteCommand::Rmsg {
                        subject,
                        reply,
                        payload,
                    } => {
                        if route.is_none() {
                            return Err("RMSG before INFO handshake".into());
                        }
                        server.route_publish(route_id, &subject, reply.as_deref(), &payload);
                    }
                    RouteCommand::Ping => {
                        let _ = tx.try_send(Bytes::from_static(b"PONG\r\n"));
                    }
                    RouteCommand::Pong => {}
                }
            }
        }
    }
    .await;

    // Cleanup: unregister and let the writer drain and exit.
    server.unregister_route(route_id);
    drop(heartbeat_tx);
    drop(tx);
    let _ = writer.await;
    result
}

async fn route_writer(mut wr: tokio::net::tcp::OwnedWriteHalf, mut rx: mpsc::Receiver<Bytes>) {
    while let Some(data) = rx.recv().await {
        if wr.write_all(&data).await.is_err() {
            break;
        }
    }
    let _ = wr.shutdown().await;
}

/// Advertise every local subscription to a freshly registered route.
fn resync_subs(server: &Server, route: &Route) {
    for sub in server.local_subs_snapshot() {
        let frame = rs_plus_frame(
            &sub_key(sub.client_id, &sub.sid),
            &sub.subject,
            sub.queue.as_deref(),
        );
        route.send(Bytes::from(frame));
    }
}

/// Globally unique id for a client subscription on this server.
pub fn sub_key(cid: u64, sid: &str) -> String {
    format!("{}:{}", cid, sid)
}

pub fn rs_plus_frame(rsid: &str, subject: &str, queue: Option<&str>) -> String {
    match queue {
        Some(q) => format!("RS+ {} {} {}\r\n", rsid, subject, q),
        None => format!("RS+ {} {}\r\n", rsid, subject),
    }
}

pub fn rs_minus_frame(rsid: &str) -> String {
    format!("RS- {}\r\n", rsid)
}

pub fn rmsg_frame(subject: &str, reply: Option<&str>, payload: &[u8]) -> Bytes {
    let mut head = format!("RMSG {}", subject);
    if let Some(r) = reply {
        head.push(' ');
        head.push_str(r);
    }
    head.push_str(&format!(" {}\r\n", payload.len()));
    let mut frame = Vec::with_capacity(head.len() + payload.len() + 2);
    frame.extend_from_slice(head.as_bytes());
    frame.extend_from_slice(payload);
    frame.extend_from_slice(b"\r\n");
    Bytes::from(frame)
}

// ---------------------------------------------------------------------------
// Route protocol parser (same fragmentation-safe design as the client parser)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteCommand {
    Info(String),
    Connect(String),
    RsPlus {
        rsid: String,
        subject: String,
        queue: Option<String>,
    },
    RsMinus {
        rsid: String,
    },
    Rmsg {
        subject: String,
        reply: Option<String>,
        payload: Vec<u8>,
    },
    Ping,
    Pong,
}

#[derive(Debug, Default)]
enum RState {
    #[default]
    Op,
    Payload {
        subject: String,
        reply: Option<String>,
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
        subject: String,
        reply: Option<String>,
        total: usize,
    },
}

const MAX_ROUTE_LINE: usize = 32 * 1024;

#[derive(Debug, Default)]
pub struct RouteParser {
    state: RState,
    line: Vec<u8>,
    payload: Vec<u8>,
}

impl RouteParser {
    pub fn parse(&mut self, data: &[u8]) -> Result<Vec<RouteCommand>, String> {
        let mut out = Vec::new();
        let mut i = 0;
        loop {
            // Emit an already-complete payload without consuming input
            // (zero-byte RMSG at the end of a chunk).
            if let RState::Payload { total, .. } = &self.state {
                if self.payload.len() >= *total {
                    let st = std::mem::take(&mut self.state);
                    if let RState::Payload { subject, reply, .. } = st {
                        let payload = std::mem::take(&mut self.payload);
                        out.push(RouteCommand::Rmsg {
                            subject,
                            reply,
                            payload,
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
                        match self.process_line(&raw)? {
                            RLineAction::None => RState::Op,
                            RLineAction::Cmd(c) => {
                                out.push(c);
                                RState::Op
                            }
                            RLineAction::Payload {
                                subject,
                                reply,
                                total,
                            } => {
                                self.payload.reserve(total);
                                RState::Payload {
                                    subject,
                                    reply,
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
                    subject,
                    reply,
                    total,
                } => {
                    let need = total - self.payload.len();
                    let avail = data.len() - i;
                    let take = need.min(avail);
                    self.payload.extend_from_slice(&data[i..i + take]);
                    i += take;
                    RState::Payload {
                        subject,
                        reply,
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

    fn process_line(&mut self, raw: &[u8]) -> Result<RLineAction, String> {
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
            "INFO" => RLineAction::Cmd(RouteCommand::Info(text[op.len()..].trim().to_string())),
            "CONNECT" => {
                RLineAction::Cmd(RouteCommand::Connect(text[op.len()..].trim().to_string()))
            }
            "RS+" => {
                let args: Vec<&str> = it.collect();
                match args.len() {
                    2 => RLineAction::Cmd(RouteCommand::RsPlus {
                        rsid: args[0].to_string(),
                        subject: args[1].to_string(),
                        queue: None,
                    }),
                    3 => RLineAction::Cmd(RouteCommand::RsPlus {
                        rsid: args[0].to_string(),
                        subject: args[1].to_string(),
                        queue: Some(args[2].to_string()),
                    }),
                    _ => return Err("RS+ takes rsid subject [queue]".into()),
                }
            }
            "RS-" => {
                let args: Vec<&str> = it.collect();
                if args.len() != 1 {
                    return Err("RS- takes exactly one rsid".into());
                }
                RLineAction::Cmd(RouteCommand::RsMinus {
                    rsid: args[0].to_string(),
                })
            }
            "RMSG" => {
                let args: Vec<&str> = it.collect();
                let (subject, reply, nbytes) = match args.len() {
                    2 => (args[0], None, args[1]),
                    3 => (args[0], Some(args[1]), args[2]),
                    _ => return Err("RMSG takes subject [reply] bytes".into()),
                };
                let total: usize = nbytes
                    .parse()
                    .map_err(|_| "RMSG byte count must be a number".to_string())?;
                RLineAction::Payload {
                    subject: subject.to_string(),
                    reply: reply.map(|s| s.to_string()),
                    total,
                }
            }
            other => return Err(format!("unknown route operation: {}", other)),
        };
        Ok(action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn parse_route_ops() {
        let mut p = RouteParser::default();
        let cmds = p
            .parse(b"INFO {\"server_id\":\"X\"}\r\nRS+ 1:2 foo.* q1\r\nRS- 1:2\r\nPING\r\n")
            .unwrap();
        assert_eq!(cmds.len(), 4);
        assert!(matches!(&cmds[0], RouteCommand::Info(j) if j.contains("\"server_id\"")));
        assert_eq!(
            cmds[1],
            RouteCommand::RsPlus {
                rsid: "1:2".into(),
                subject: "foo.*".into(),
                queue: Some("q1".into())
            }
        );
        assert_eq!(cmds[2], RouteCommand::RsMinus { rsid: "1:2".into() });
        assert_eq!(cmds[3], RouteCommand::Ping);
    }

    #[test]
    fn parse_rmsg_fragmented_with_crlf_payload() {
        let mut p = RouteParser::default();
        let mut all = Vec::new();
        for chunk in [
            &b"RMSG foo 4\r\n"[..],
            &b"a\r"[..],
            &b"\nb\r\n"[..],
            &b"RMSG bar rep 0\r\n\r\n"[..],
        ] {
            all.extend(p.parse(chunk).unwrap());
        }
        assert_eq!(all.len(), 2);
        assert_eq!(
            all[0],
            RouteCommand::Rmsg {
                subject: "foo".into(),
                reply: None,
                payload: b"a\r\nb".to_vec()
            }
        );
        assert_eq!(
            all[1],
            RouteCommand::Rmsg {
                subject: "bar".into(),
                reply: Some("rep".into()),
                payload: vec![]
            }
        );
    }

    #[test]
    fn unknown_route_op_errors() {
        let mut p = RouteParser::default();
        assert!(p.parse(b"SUB foo 1\r\n".as_slice()).is_err());
    }

    #[test]
    fn route_interest_roundtrip() {
        let (tx, _rx) = mpsc::channel(16);
        let r = Route::new(1, "peer".into(), tx);
        assert!(!r.has_interest("foo.bar"));
        r.apply_rs_plus("1:1", "foo.*".to_string(), None);
        assert!(r.has_interest("foo.bar"));
        assert!(!r.has_interest("foo.bar.baz"));
        r.apply_rs_plus("1:2", "foo.>".to_string(), Some("q".into()));
        assert!(r.has_interest("foo.bar.baz"));
        r.apply_rs_minus("1:2");
        assert!(!r.has_interest("foo.bar.baz"));
        assert!(r.has_interest("foo.bar"));
        // Idempotent re-advertisement replaces instead of duplicating.
        r.apply_rs_plus("1:1", "foo.*".to_string(), None);
        assert_eq!(r.remote_subs.read().unwrap().len(), 1);
    }
}
