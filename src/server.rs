use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use crate::client;
use crate::opts::Options;
use crate::sublist::{Match, Sublist, Subscription};

/// Size of the per-connection outbound queue. Clients that cannot keep up
/// are treated as slow consumers (messages are dropped, matching Core NATS
/// at-most-once semantics).
pub const OUT_QUEUE: usize = 64 * 1024;

pub struct Server {
    pub opts: Options,
    pub server_id: String,
    subs: RwLock<Sublist>,
    clients: RwLock<HashMap<u64, mpsc::Sender<Bytes>>>,
    next_client_id: AtomicU64,
    /// Global round-robin counter used to pick queue-group members.
    rr: AtomicU64,
    pub in_msgs: AtomicU64,
    pub out_msgs: AtomicU64,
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
            subs: RwLock::new(Sublist::new()),
            clients: RwLock::new(HashMap::new()),
            next_client_id: AtomicU64::new(1),
            rr: AtomicU64::new(0),
            in_msgs: AtomicU64::new(0),
            out_msgs: AtomicU64::new(0),
        })
    }

    pub fn next_client_id(&self) -> u64 {
        self.next_client_id.fetch_add(1, Ordering::Relaxed)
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
            "auth_required": false,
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

    pub fn register_client(&self, cid: u64, tx: mpsc::Sender<Bytes>) {
        self.clients.write().unwrap().insert(cid, tx);
    }

    pub fn unregister_client(&self, cid: u64) {
        self.clients.write().unwrap().remove(&cid);
    }

    pub fn subscribe(&self, sub: Subscription) -> Result<(), String> {
        self.subs.write().unwrap().insert(sub)
    }

    pub fn unsubscribe(&self, subject: &str, cid: u64, sid: &str) -> bool {
        self.subs.write().unwrap().remove(subject, cid, sid)
    }

    /// Route a published message to all matching subscriptions.
    /// Returns the number of deliveries made.
    pub fn publish(&self, subject: &str, reply: Option<&str>, payload: &[u8]) -> u64 {
        self.in_msgs.fetch_add(1, Ordering::Relaxed);
        let m: Match = self.subs.read().unwrap().match_subject(subject);
        if m.is_empty() {
            return 0;
        }
        let clients = self.clients.read().unwrap();
        let rr = self.rr.fetch_add(1, Ordering::Relaxed) as usize;
        let mut delivered = 0;
        // One delivery per queue group, round-robin across members.
        for (qi, members) in m.queues.values().enumerate() {
            if members.is_empty() {
                continue;
            }
            let pick = &members[(rr + qi) % members.len()];
            if deliver(&clients, pick, subject, reply, payload) {
                delivered += 1;
            }
        }
        for s in &m.plain {
            if deliver(&clients, s, subject, reply, payload) {
                delivered += 1;
            }
        }
        self.out_msgs.fetch_add(delivered, Ordering::Relaxed);
        delivered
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
}

fn deliver(
    clients: &HashMap<u64, mpsc::Sender<Bytes>>,
    sub: &Subscription,
    subject: &str,
    reply: Option<&str>,
    payload: &[u8],
) -> bool {
    if let Some(max) = sub.max_msgs {
        if sub.delivered.load(Ordering::Relaxed) >= max {
            return false;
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

    match clients.get(&sub.client_id) {
        Some(tx) => match tx.try_send(Bytes::from(frame)) {
            Ok(()) => {
                if sub.max_msgs.is_some() {
                    sub.delivered.fetch_add(1, Ordering::Relaxed);
                }
                true
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::warn!(cid = sub.client_id, "slow consumer, dropping message");
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        },
        None => false,
    }
}
