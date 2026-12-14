use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use crate::client;
use crate::opts::Options;
use crate::route::{rmsg_frame, rs_minus_frame, rs_plus_frame, sub_key, Route};
use crate::sublist::{Match, Sublist, Subscription};

/// Size of the per-connection outbound queue. Clients that cannot keep up
/// are treated as slow consumers (messages are dropped, matching Core NATS
/// at-most-once semantics).
pub const OUT_QUEUE: usize = 64 * 1024;

/// Per-connection state and counters, shared between the client task,
/// the routing core and the HTTP monitor.
pub struct ClientState {
    pub cid: u64,
    pub addr: SocketAddr,
    pub start: Instant,
    pub tx: mpsc::Sender<Bytes>,
    pub in_msgs: AtomicU64,
    pub out_msgs: AtomicU64,
    pub in_bytes: AtomicU64,
    pub out_bytes: AtomicU64,
    pub num_subs: AtomicU64,
    pub slow_consumers: AtomicU64,
}

pub struct Server {
    pub opts: Options,
    pub server_id: String,
    pub start: Instant,
    /// Unix seconds at which the server started.
    pub started_at: i64,
    subs: RwLock<Sublist>,
    clients: RwLock<HashMap<u64, Arc<ClientState>>>,
    /// Every client subscription on this server, keyed by `cid:sid`.
    /// Used to resynchronize routes after (re)connect and to broadcast
    /// interest changes.
    local_subs: RwLock<HashMap<String, Subscription>>,
    /// Established routes by route id.
    routes: RwLock<HashMap<u64, Arc<Route>>>,
    next_client_id: AtomicU64,
    next_route_id: AtomicU64,
    /// Global round-robin counter used to pick queue-group members.
    rr: AtomicU64,
    pub total_connections: AtomicU64,
    pub in_msgs: AtomicU64,
    pub out_msgs: AtomicU64,
    pub in_bytes: AtomicU64,
    pub out_bytes: AtomicU64,
    pub slow_consumers: AtomicU64,
}

impl Server {
    pub fn new(opts: Options) -> Arc<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Arc::new(Self {
            opts,
            server_id: format!("NR{:X}", nanos),
            start: Instant::now(),
            started_at: (nanos / 1_000_000_000) as i64,
            subs: RwLock::new(Sublist::new()),
            clients: RwLock::new(HashMap::new()),
            local_subs: RwLock::new(HashMap::new()),
            routes: RwLock::new(HashMap::new()),
            next_client_id: AtomicU64::new(1),
            next_route_id: AtomicU64::new(1),
            rr: AtomicU64::new(0),
            total_connections: AtomicU64::new(0),
            in_msgs: AtomicU64::new(0),
            out_msgs: AtomicU64::new(0),
            in_bytes: AtomicU64::new(0),
            out_bytes: AtomicU64::new(0),
            slow_consumers: AtomicU64::new(0),
        })
    }

    pub fn next_client_id(&self) -> u64 {
        self.next_client_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn next_route_id(&self) -> u64 {
        self.next_route_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn info_json(&self, cid: u64) -> String {
        serde_json::json!({
            "server_id": self.server_id,
            "server_name": self.opts.server_name,
            "version": env!("CARGO_PKG_VERSION"),
            "proto": 1,
            "host": self.opts.host,
            "port": self.opts.port,
            "max_payload": self.opts.max_payload,
            "client_id": cid,
            "auth_required": self.opts.auth_token.is_some(),
            "headers": false,
        })
        .to_string()
    }

    pub fn num_subs(&self) -> u64 {
        self.subs.read().unwrap().num_subs()
    }

    pub fn num_clients(&self) -> usize {
        self.clients.read().unwrap().len()
    }

    pub fn num_routes(&self) -> usize {
        self.routes.read().unwrap().len()
    }

    /// Register a new connection and return its shared state.
    pub fn register_client(
        &self,
        cid: u64,
        addr: SocketAddr,
        tx: mpsc::Sender<Bytes>,
    ) -> Arc<ClientState> {
        let cs = Arc::new(ClientState {
            cid,
            addr,
            start: Instant::now(),
            tx,
            in_msgs: AtomicU64::new(0),
            out_msgs: AtomicU64::new(0),
            in_bytes: AtomicU64::new(0),
            out_bytes: AtomicU64::new(0),
            num_subs: AtomicU64::new(0),
            slow_consumers: AtomicU64::new(0),
        });
        self.clients.write().unwrap().insert(cid, Arc::clone(&cs));
        self.total_connections.fetch_add(1, Ordering::Relaxed);
        cs
    }

    pub fn unregister_client(&self, cid: u64) {
        self.clients.write().unwrap().remove(&cid);
    }

    // ---- routes ----

    /// Register a route, rejecting duplicates by remote server id.
    pub fn register_route(&self, route: Arc<Route>) -> Result<(), String> {
        let mut routes = self.routes.write().unwrap();
        if routes
            .values()
            .any(|r| r.remote_server_id == route.remote_server_id)
        {
            return Err(route.remote_server_id.clone());
        }
        routes.insert(route.id, route);
        Ok(())
    }

    pub fn unregister_route(&self, route_id: u64) {
        self.routes.write().unwrap().remove(&route_id);
    }

    /// Snapshot of every local client subscription (for route resync).
    pub fn local_subs_snapshot(&self) -> Vec<Subscription> {
        self.local_subs.read().unwrap().values().cloned().collect()
    }

    fn broadcast_route_frame(&self, frame: String) {
        let routes = self.routes.read().unwrap();
        if routes.is_empty() {
            return;
        }
        let b = Bytes::from(frame);
        for r in routes.values() {
            r.send(b.clone());
        }
    }

    // ---- subscriptions ----

    pub fn subscribe(&self, sub: Subscription) -> Result<(), String> {
        self.subs.write().unwrap().insert(sub.clone())?;
        let key = sub_key(sub.client_id, &sub.sid);
        let frame = rs_plus_frame(&key, &sub.subject, sub.queue.as_deref());
        self.local_subs.write().unwrap().insert(key, sub);
        self.broadcast_route_frame(frame);
        Ok(())
    }

    pub fn unsubscribe(&self, subject: &str, cid: u64, sid: &str) -> bool {
        let removed = self.subs.write().unwrap().remove(subject, cid, sid);
        if removed {
            let key = sub_key(cid, sid);
            self.local_subs.write().unwrap().remove(&key);
            self.broadcast_route_frame(rs_minus_frame(&key));
        }
        removed
    }

    // ---- publishing ----

    /// Route a client-published message to local subscribers and forward a
    /// single copy to every interested route. Returns local deliveries.
    pub fn publish(&self, from: u64, subject: &str, reply: Option<&str>, payload: &[u8]) -> u64 {
        self.in_msgs.fetch_add(1, Ordering::Relaxed);
        self.in_bytes
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        if let Some(sender) = self.clients.read().unwrap().get(&from) {
            sender.in_msgs.fetch_add(1, Ordering::Relaxed);
            sender
                .in_bytes
                .fetch_add(payload.len() as u64, Ordering::Relaxed);
        }

        let delivered = self.deliver_local(subject, reply, payload);
        self.forward_to_routes(subject, reply, payload);
        delivered
    }

    /// Handle a message received from a route: local delivery only.
    /// Full-mesh v0.1 never re-forwards to other routes.
    pub fn route_publish(
        &self,
        _route_id: u64,
        subject: &str,
        reply: Option<&str>,
        payload: &[u8],
    ) {
        self.in_msgs.fetch_add(1, Ordering::Relaxed);
        self.in_bytes
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        self.deliver_local(subject, reply, payload);
    }

    fn deliver_local(&self, subject: &str, reply: Option<&str>, payload: &[u8]) -> u64 {
        let m: Match = self.subs.read().unwrap().match_subject(subject);
        if m.is_empty() {
            return 0;
        }
        let clients = self.clients.read().unwrap();
        let rr = self.rr.fetch_add(1, Ordering::Relaxed) as usize;
        let mut delivered = 0u64;
        let mut out_bytes = 0u64;
        // One delivery per queue group, round-robin across members.
        for (qi, members) in m.queues.values().enumerate() {
            if members.is_empty() {
                continue;
            }
            let pick = &members[(rr + qi) % members.len()];
            let n = deliver(&clients, pick, subject, reply, payload);
            delivered += (n > 0) as u64;
            out_bytes += n;
        }
        for s in &m.plain {
            let n = deliver(&clients, s, subject, reply, payload);
            delivered += (n > 0) as u64;
            out_bytes += n;
        }
        self.out_msgs.fetch_add(delivered, Ordering::Relaxed);
        self.out_bytes.fetch_add(out_bytes, Ordering::Relaxed);
        delivered
    }

    fn forward_to_routes(&self, subject: &str, reply: Option<&str>, payload: &[u8]) {
        let routes = self.routes.read().unwrap();
        if routes.is_empty() {
            return;
        }
        let mut frame: Option<Bytes> = None;
        for r in routes.values() {
            if r.has_interest(subject) {
                let f = frame.get_or_insert_with(|| rmsg_frame(subject, reply, payload));
                r.send(f.clone());
            }
        }
    }

    pub async fn run(self: Arc<Self>) -> std::io::Result<()> {
        let addr = format!("{}:{}", self.opts.host, self.opts.port);
        let listener = TcpListener::bind(&addr).await?;
        self.serve(listener).await
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        let local = listener.local_addr()?;
        tracing::info!(
            version = env!("CARGO_PKG_VERSION"),
            server_id = %self.server_id,
            "Starting rust-nats-server"
        );
        tracing::info!(%local, "Listening for client connections");
        loop {
            let (stream, peer) = listener.accept().await?;
            let cid = self.next_client_id();
            let srv = Arc::clone(&self);
            tracing::debug!(%peer, cid, "client connected");
            tokio::spawn(async move {
                client::handle(srv, stream, cid).await;
            });
        }
    }

    // ---- monitoring (HTTP/JSON, mirrors the Go server's endpoints) ----

    pub fn varz_json(&self) -> String {
        serde_json::json!({
            "server_id": self.server_id,
            "server_name": self.opts.server_name,
            "version": env!("CARGO_PKG_VERSION"),
            "proto": 1,
            "host": self.opts.host,
            "port": self.opts.port,
            "http_port": self.opts.monitor_port,
            "cluster": self.opts.cluster_name,
            "max_payload": self.opts.max_payload,
            "start": self.started_at,
            "uptime": fmt_uptime(self.start.elapsed()),
            "connections": self.num_clients(),
            "total_connections": self.total_connections.load(Ordering::Relaxed),
            "routes": self.num_routes(),
            "subscriptions": self.num_subs(),
            "slow_consumers": self.slow_consumers.load(Ordering::Relaxed),
            "in_msgs": self.in_msgs.load(Ordering::Relaxed),
            "out_msgs": self.out_msgs.load(Ordering::Relaxed),
            "in_bytes": self.in_bytes.load(Ordering::Relaxed),
            "out_bytes": self.out_bytes.load(Ordering::Relaxed),
        })
        .to_string()
    }

    pub fn connz_json(&self) -> String {
        let clients = self.clients.read().unwrap();
        let conns: Vec<serde_json::Value> = clients
            .values()
            .map(|c| {
                serde_json::json!({
                    "cid": c.cid,
                    "address": c.addr.to_string(),
                    "uptime": fmt_uptime(c.start.elapsed()),
                    "in_msgs": c.in_msgs.load(Ordering::Relaxed),
                    "out_msgs": c.out_msgs.load(Ordering::Relaxed),
                    "in_bytes": c.in_bytes.load(Ordering::Relaxed),
                    "out_bytes": c.out_bytes.load(Ordering::Relaxed),
                    "subscriptions": c.num_subs.load(Ordering::Relaxed),
                    "slow_consumers": c.slow_consumers.load(Ordering::Relaxed),
                })
            })
            .collect();
        serde_json::json!({
            "num_connections": conns.len(),
            "total": self.total_connections.load(Ordering::Relaxed),
            "connections": conns,
        })
        .to_string()
    }

    pub fn subsz_json(&self) -> String {
        serde_json::json!({
            "num_subscriptions": self.num_subs(),
            "num_clients": self.num_clients(),
            "num_cache": 0,
        })
        .to_string()
    }
}

/// Deliver one message frame. Returns the number of bytes written to the
/// outbound queue (0 if not delivered).
fn deliver(
    clients: &HashMap<u64, Arc<ClientState>>,
    sub: &Subscription,
    subject: &str,
    reply: Option<&str>,
    payload: &[u8],
) -> u64 {
    if let Some(max) = sub.max_msgs {
        if sub.delivered.load(Ordering::Relaxed) >= max {
            return 0;
        }
    }
    let mut head = format!("MSG {} {}", subject, sub.sid);
    if let Some(r) = reply {
        head.push(' ');
        head.push_str(r);
    }
    head.push_str(&format!(" {}\r\n", payload.len()));

    let mut frame = Vec::with_capacity(head.len() + payload.len() + 2);
    frame.extend_from_slice(head.as_bytes());
    frame.extend_from_slice(payload);
    frame.extend_from_slice(b"\r\n");
    let n = frame.len() as u64;

    match clients.get(&sub.client_id) {
        Some(cs) => match cs.tx.try_send(Bytes::from(frame)) {
            Ok(()) => {
                cs.out_msgs.fetch_add(1, Ordering::Relaxed);
                cs.out_bytes.fetch_add(n, Ordering::Relaxed);
                if sub.max_msgs.is_some() {
                    sub.delivered.fetch_add(1, Ordering::Relaxed);
                }
                n
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                cs.slow_consumers.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(cid = sub.client_id, "slow consumer, dropping message");
                0
            }
            Err(mpsc::error::TrySendError::Closed(_)) => 0,
        },
        None => 0,
    }
}

/// NATS-style human uptime, e.g. "1h2m3s".
fn fmt_uptime(d: Duration) -> String {
    let s = d.as_secs();
    let (h, m, sec) = (s / 3600, (s % 3600) / 60, s % 60);
    if h > 0 {
        format!("{}h{}m{}s", h, m, sec)
    } else if m > 0 {
        format!("{}m{}s", m, sec)
    } else {
        format!("{}s", sec)
    }
}
