//! JetStream: persistent streams and pull consumers, exposed through the
//! standard `$JS.API.*` request/reply surface.
//!
//! v0 scope (documented limits):
//! - Clustered METADATA sync: stream configs propagate to every cluster
//!   peer (and leafnode) via the internal `$RNS.JS.CTL` subject, and each
//!   node independently captures matching publishes — so streams are
//!   cluster-visible and API-consistent, but message replicas are async
//!   copies without a consensus guarantee. Raft-replicated streams
//!   (num_replicas > 1 with majority acks) are Phase B work.
//! - Consumers are node-local: durable configs are NOT yet synced, so
//!   consumer API calls must hit the node that owns the consumer.
//! - Push consumers deliver proactively (idle heartbeats, queue-group
//!   fan-out via deliver_group, flow-control pacing).
//! - Retention "limits" with max_msgs/max_bytes/max_age eviction;
//!   workqueue and interest retention rejected.
//! - Capture covers local, routed, leafnode- and gateway-origin publishes
//!   (stream subjects are advertised as cluster interest so peers forward
//!   matching messages).
//!
//! Redelivery is fully implemented: ack_wait expiry, NAK (with optional
//! delay), +WPI deadline extension, max_deliver attempt caps, and
//! max_ack_pending flow control.
//!
//! The API surface mirrors the Go server's JSON shapes closely enough for
//! official clients (verified with nats-py): stream CRUD, consumer CRUD,
//! MSG.NEXT pull fetches with expires/no_wait/idle_heartbeat, V1 `$JS.ACK`
//! reply subjects, metadata headers, and 404/408/409/100 status frames.

pub mod consumer;
pub mod raft;
pub mod store;
pub mod stream;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::jetstream::consumer::Consumer;
use crate::jetstream::raft::{
    init_membership, register_raft_node, spawn_leader_watcher, spawn_raft_node,
    spawn_raft_node_persistent, ApplyHook, JsRequest, JsResponse, RaftGroupHandle,
};
use crate::jetstream::stream::{JsError, Stream};
use crate::server::Server;
use crate::sublist::{Sublist, Subscription};

pub struct JetStream {
    pub store_dir: PathBuf,
    pub streams: RwLock<HashMap<String, Arc<Stream>>>,
    /// Subject pattern -> stream name (in Subscription.sid) for capture.
    capture_index: RwLock<Sublist>,
    eph_counter: AtomicU64,
    /// Raft groups of replicated streams (num_replicas > 1), keyed by
    /// stream name (= raft group name).
    groups: RwLock<HashMap<String, Arc<RaftGroupHandle>>>,
    /// Streams with a group-creation task in flight (dedupe guard).
    creating: Mutex<HashSet<String>>,
    /// Peer JS node ids learned via `node.hello` CTL ops (sent on every
    /// route registration, both directions). Used to pick raft group
    /// membership deterministically.
    cluster_nodes: RwLock<std::collections::BTreeSet<u64>>,
    /// R>1 streams restored from disk whose raft groups must be respawned
    /// once `attach` wires the engine to a server (name, raft_members
    /// from the persisted config).
    pending_groups: Mutex<Vec<(String, Vec<u64>)>>,
    /// Set once by Server::new (the engine is built before the Arc exists).
    server_w: RwLock<Option<Weak<Server>>>,
    self_w: RwLock<Option<Weak<JetStream>>>,
}

/// Internal cluster-control subject for JetStream metadata sync. Every
/// JS-enabled node advertises it as cluster interest; all ingress paths
/// intercept it (never delivered to clients, never re-broadcast, never
/// routed across gateways).
pub const CTL_SUBJECT: &str = "$RNS.JS.CTL";

/// Internal subject prefix carrying replicated consumer lifecycle ops
/// (B4): `$RNS.JS.CAPI.<stream>`. Any member may receive a
/// CONSUMER.CREATE/DELETE API request for an R>1 stream; it publishes the
/// op here (interest-routed to every member), the group LEADER proposes it
/// to raft, all replicas apply it, and the leader replies to the original
/// inbox — the exact PubAck pattern (reply interest routes the response
/// home). Unlike CTL, these publishes DO forward to routes.
pub const CAPI_PREFIX: &str = "$RNS.JS.CAPI.";

/// First-stream capture outcome for a PubAck: stream name plus either
/// (seq, is_duplicate) or the rejection error.
type CaptureAck = (String, Result<(u64, bool), JsError>);

/// Parsed CONSUMER.CREATE / CONSUMER.DURABLE.CREATE subject tokens.
struct CreateTarget<'a> {
    stream: &'a str,
    path_name: Option<&'a str>,
    path_filter: Option<&'a str>,
    legacy_durable: Option<String>,
}

/// `t` starts at the op token (`CREATE`/`DURABLE`). None = malformed (the
/// API layer renders the appropriate 400).
fn parse_create_target<'a>(op: &str, t: &[&'a str]) -> Option<CreateTarget<'a>> {
    if op == "DURABLE" {
        // DURABLE.CREATE.<stream>.<durable>
        if t.get(1).copied() != Some("CREATE") {
            return None;
        }
        Some(CreateTarget {
            stream: t.get(2).copied()?,
            path_name: t.get(3).copied(),
            path_filter: None,
            legacy_durable: t.get(3).copied().map(String::from),
        })
    } else {
        // CREATE.<stream>[.<name>[.<filter>]]
        Some(CreateTarget {
            stream: t.get(1).copied()?,
            path_name: t.get(2).copied(),
            path_filter: t.get(3).copied(),
            legacy_durable: None,
        })
    }
}

/// Wire form of a `$RNS.JS.CAPI.<stream>` consumer lifecycle op.
#[derive(serde::Deserialize)]
struct CapiEnvelope {
    op: String,
    /// Client inbox to answer (create/delete); empty for acks.
    #[serde(default)]
    reply: String,
    /// Consumer name (all ops).
    #[serde(default)]
    name: String,
    #[serde(default)]
    path_filter: Option<String>,
    #[serde(default)]
    legacy_durable: Option<String>,
    /// Raw CONSUMER.CREATE payload (JSON array of bytes on the wire).
    #[serde(default)]
    body: Vec<u8>,
    /// Settled-ack stream sequence (op "ack" only).
    #[serde(default)]
    sseq: u64,
}

impl JetStream {
    /// Create the store directory tree and replay persisted streams and
    /// durable consumers.
    pub fn new(store_dir: PathBuf) -> Result<Arc<Self>, JsError> {
        std::fs::create_dir_all(store_dir.join("streams")).map_err(|e| {
            JsError::internal(format!(
                "cannot create store dir {}: {}",
                store_dir.display(),
                e
            ))
        })?;
        let js = Arc::new(Self {
            store_dir,
            streams: RwLock::new(HashMap::new()),
            capture_index: RwLock::new(Sublist::new()),
            eph_counter: AtomicU64::new(0),
            groups: RwLock::new(HashMap::new()),
            creating: Mutex::new(HashSet::new()),
            cluster_nodes: RwLock::new(std::collections::BTreeSet::new()),
            pending_groups: Mutex::new(Vec::new()),
            server_w: RwLock::new(None),
            self_w: RwLock::new(None),
        });

        let root = js.store_dir.join("streams");
        if let Ok(entries) = std::fs::read_dir(&root) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                match Stream::load(name, &path) {
                    Ok(s) => {
                        // Restore durable consumers.
                        if let Some(dir) = &s.dir {
                            if let Ok(cons) = std::fs::read_dir(dir.join("consumers")) {
                                for c in cons.flatten() {
                                    let cpath = c.path();
                                    let Some(cname) = cpath.file_name().and_then(|n| n.to_str())
                                    else {
                                        continue;
                                    };
                                    match Consumer::load(&s, cname, &cpath) {
                                        Ok(c) => {
                                            s.consumers
                                                .write()
                                                .unwrap()
                                                .insert(cname.to_string(), c);
                                        }
                                        Err(e) => tracing::error!(
                                            consumer = cname,
                                            error = %e.description,
                                            "failed to load consumer"
                                        ),
                                    }
                                }
                            }
                        }
                        tracing::info!(stream = name, "restored JetStream stream");
                        // R>1 stream: queue its raft group for respawn once
                        // the engine is attached to a server (members come
                        // from the persisted config's raft_members).
                        if s.num_replicas > 1 {
                            if let Some(arr) =
                                s.config.get("raft_members").and_then(|v| v.as_array())
                            {
                                let members: Vec<u64> =
                                    arr.iter().filter_map(|v| v.as_u64()).collect();
                                if !members.is_empty() {
                                    js.pending_groups
                                        .lock()
                                        .unwrap()
                                        .push((name.to_string(), members));
                                }
                            }
                        }
                        js.register_stream(s, None);
                    }
                    Err(e) => {
                        tracing::error!(stream = name, error = %e.description, "failed to load stream");
                    }
                }
            }
        }
        Ok(js)
    }

    /// Register a stream for capture. `server` is None only during startup
    /// replay (Server::new advertises the restored streams' route interest
    /// itself once it exists).
    fn register_stream(&self, s: Arc<Stream>, server: Option<&Server>) {
        let mut idx = self.capture_index.write().unwrap();
        for subj in &s.subjects {
            let _ = idx.insert(Subscription::new(0, s.name.clone(), subj.clone(), None));
        }
        drop(idx);
        if let Some(srv) = server {
            for subj in &s.subjects {
                srv.add_stream_interest(subj);
            }
        }
        self.streams.write().unwrap().insert(s.name.clone(), s);
    }

    fn unregister_stream(&self, name: &str, subjects: &[String], server: Option<&Server>) {
        {
            let mut idx = self.capture_index.write().unwrap();
            for subj in subjects {
                idx.remove(subj, 0, name);
            }
        }
        self.streams.write().unwrap().remove(name);
        if let Some(srv) = server {
            for subj in subjects {
                srv.remove_stream_interest(subj);
            }
        }
    }

    // ------------------------------------------------------------------
    // Cluster metadata sync (Phase A)
    //
    // Stream configs propagate over the internal $RNS.JS.CTL subject,
    // which every JS-enabled node advertises as cluster interest. Every
    // ingress (client/route/leaf) intercepts the subject and applies the
    // op idempotently WITHOUT re-broadcasting — that is the loop guard.
    // CTL never crosses gateways (independent clusters keep independent
    // stream namespaces). Consumers are node-local until Phase B.
    // ------------------------------------------------------------------

    /// Broadcast one cluster-control op to all peers (routes + leaves).
    fn broadcast_ctl(&self, server: &Server, op: serde_json::Value) {
        if let Ok(bytes) = serde_json::to_vec(&op) {
            server.deliver_internal(crate::opts::GLOBAL_ACCOUNT, CTL_SUBJECT, None, None, &bytes);
        }
    }

    /// Apply a peer's cluster-control op. Idempotent; never re-broadcasts.
    pub fn handle_cluster_ctl(&self, server: &Server, payload: &[u8]) {
        let Ok(op) = serde_json::from_slice::<serde_json::Value>(payload) else {
            return;
        };
        match op.get("op").and_then(|v| v.as_str()) {
            Some("node.hello") => {
                if let Some(id) = op.get("node_id").and_then(|v| v.as_u64()) {
                    self.cluster_nodes.write().unwrap().insert(id);
                }
            }
            Some("stream.create") => {
                let Some(cfg) = op.get("config") else {
                    return;
                };
                let Some(name) = cfg.get("name").and_then(|n| n.as_str()) else {
                    return;
                };
                if self.streams.read().unwrap().contains_key(name) {
                    return; // idempotent: already have it
                }
                let created_ns = op.get("created_ns").and_then(|v| v.as_u64()).unwrap_or(0);
                let raft_members: Vec<u64> = op
                    .get("raft_members")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|v| v.as_u64()).collect())
                    .unwrap_or_default();
                match Stream::create_synced(name, cfg.clone(), created_ns, &self.store_dir) {
                    Ok(s) => {
                        tracing::info!(stream = name, "stream synced from cluster peer");
                        let replicated = s.num_replicas > 1 && !raft_members.is_empty();
                        self.register_stream(s, Some(server));
                        // Join the stream's raft group if this node is a member.
                        if replicated {
                            self.ensure_raft_group(name, raft_members);
                        }
                    }
                    Err(e) => tracing::warn!(
                        stream = name,
                        error = %e.description,
                        "cannot apply synced stream config"
                    ),
                }
            }
            Some("stream.delete") => {
                let Some(name) = op.get("name").and_then(|n| n.as_str()) else {
                    return;
                };
                let removed = self.streams.read().unwrap().get(name).cloned();
                if let Some(s) = removed {
                    self.shutdown_group(server, name);
                    self.unregister_stream(name, &s.subjects, Some(server));
                    s.destroy_files();
                    tracing::info!(stream = name, "stream deleted by cluster peer");
                }
            }
            Some("stream.purge") => {
                let Some(name) = op.get("name").and_then(|n| n.as_str()) else {
                    return;
                };
                let streams = self.streams.read().unwrap();
                let Some(s) = streams.get(name) else {
                    return;
                };
                let filter = op
                    .get("filter")
                    .and_then(|v| v.as_str())
                    .filter(|f| !f.is_empty());
                let keep = op.get("keep").and_then(|v| v.as_u64()).unwrap_or(0);
                let up_to = op.get("seq").and_then(|v| v.as_u64()).filter(|n| *n > 0);
                if filter.is_none() && keep == 0 && up_to.is_none() {
                    let _ = s.store.lock().unwrap().purge();
                } else {
                    s.purge_filtered(filter, keep, up_to);
                }
            }
            _ => {}
        }
    }

    /// Build the full metadata-sync frames (one CTL RMSG per stream) for
    /// direct send on a freshly registered route. Sent straight to the new
    /// peer's writer — NOT through interest matching, because the peer's
    /// RS+ advertisement for the CTL subject may not have arrived yet
    /// (both ends do this on registration, so the exchange converges).
    /// Foreign implementations (e.g. a real Go peer) silently drop the
    /// unknown internal subject.
    pub fn cluster_sync_frames(&self, server: &Server) -> Vec<bytes::Bytes> {
        let streams = self.streams.read().unwrap();
        let mut frames = Vec::with_capacity(streams.len() + 1);
        // Node identity hello: lets the peer enumerate JS-capable nodes
        // for raft group membership (interest-sublist scans can't do this:
        // wildcards don't enumerate stored concrete subjects).
        let hello = serde_json::json!({ "op": "node.hello", "node_id": server.raft_node_id });
        if let Ok(bytes) = serde_json::to_vec(&hello) {
            frames.push(crate::route::rmsg_frame(
                crate::opts::GLOBAL_ACCOUNT,
                CTL_SUBJECT,
                None,
                &bytes,
                &[],
            ));
        }
        for s in streams.values() {
            let op = serde_json::json!({
                "op": "stream.create",
                "config": s.config,
                "created_ns": s.created_ns,
                // Groups of synced replicated streams keep their original
                // member list (stored with the config when created).
                "raft_members": s
                    .config
                    .get("raft_members")
                    .cloned()
                    .unwrap_or(serde_json::json!([])),
            });
            if let Ok(bytes) = serde_json::to_vec(&op) {
                frames.push(crate::route::rmsg_frame(
                    crate::opts::GLOBAL_ACCOUNT,
                    CTL_SUBJECT,
                    None,
                    &bytes,
                    &[],
                ));
            }
        }
        frames
    }

    /// JS-capable cluster nodes: self + peers learned via node.hello.
    /// Sorted, so every node derives the same raft membership for a given
    /// num_replicas (first N ids).
    pub fn known_raft_nodes(&self, server: &Server) -> Vec<u64> {
        let mut ids = self.cluster_nodes.read().unwrap().clone();
        ids.insert(server.raft_node_id);
        ids.into_iter().collect()
    }

    // ------------------------------------------------------------------
    // Replicated streams (num_replicas > 1): raft groups over the NATS
    // fabric. The leader validates + proposes; every member's state
    // machine appends to its local FileStore in commit order, so stores
    // converge with identical sequences. Followers (and non-members that
    // receive the publish via cluster interest) forward to the leader.
    // ------------------------------------------------------------------

    /// Wire the engine to its server (called from Server::new once the
    /// Arc exists).
    pub fn attach(&self, server: Weak<Server>, this: Weak<JetStream>) {
        *self.server_w.write().unwrap() = Some(server);
        *self.self_w.write().unwrap() = Some(this);
        // Restart recovery: respawn raft groups for restored R>1 streams.
        // The durable journals carry votes/logs, so recovered nodes rejoin
        // the existing group instead of re-initializing it.
        let pending = std::mem::take(&mut *self.pending_groups.lock().unwrap());
        for (name, members) in pending {
            self.ensure_raft_group(&name, members);
        }
    }

    /// Ensure the internal MQTT streams exist: `$MQTT_rmsgs` (retained
    /// messages) and `$MQTT_sess` (persistent sessions) — Go parity: both
    /// live in JetStream, one record per subject. Registered like any
    /// stream, so cluster metadata sync replicates them to peers and the
    /// routed record publishes are captured on every node.
    pub fn ensure_mqtt_stream(&self, server: &Server) {
        use crate::mqtt::{
            MQTT_RMSG_PATTERN, MQTT_RMSG_STREAM, MQTT_SESS_PATTERN, MQTT_SESS_STREAM,
        };
        for (name, pattern) in [
            (MQTT_RMSG_STREAM, MQTT_RMSG_PATTERN),
            (MQTT_SESS_STREAM, MQTT_SESS_PATTERN),
        ] {
            if self.streams.read().unwrap().contains_key(name) {
                continue;
            }
            let cfg = serde_json::json!({
                "name": name,
                "subjects": [pattern],
                "max_msgs_per_subject": 1,
                "storage": "file",
            });
            match Stream::create(name, cfg, &self.store_dir) {
                Ok(s) => {
                    let (created_ns, config) = (s.created_ns, s.config.clone());
                    self.register_stream(s, Some(server));
                    self.broadcast_ctl(
                        server,
                        serde_json::json!({
                            "op": "stream.create",
                            "config": config,
                            "created_ns": created_ns,
                            "raft_members": [],
                        }),
                    );
                    tracing::info!("MQTT internal store {} ready", name);
                }
                Err(e) => {
                    tracing::error!(error = %e.description, "cannot create {} stream", name)
                }
            }
        }
    }

    fn server_arc(&self) -> Option<Arc<Server>> {
        self.server_w.read().unwrap().as_ref()?.upgrade()
    }

    /// Production raft timing (faster than openraft defaults so small
    /// clusters converge quickly, far slower than the test config).
    fn group_config() -> openraft::Config {
        openraft::Config {
            heartbeat_interval: 250,
            election_timeout_min: 800,
            election_timeout_max: 1500,
            enable_pre_vote: Some(true),
            ..Default::default()
        }
    }

    /// Ensure this node participates in the stream's raft group (spawns
    /// the raft node, installs the store-apply hook, registers transport
    /// endpoints; the lowest-id member initializes the membership).
    /// Idempotent; no-op when this node is not a member.
    pub fn ensure_raft_group(&self, stream_name: &str, members: Vec<u64>) {
        if members.is_empty() || self.groups.read().unwrap().contains_key(stream_name) {
            return;
        }
        let Some(server) = self.server_arc() else {
            return;
        };
        let my_id = server.raft_node_id;
        if !members.contains(&my_id) {
            return;
        }
        if !self
            .creating
            .lock()
            .unwrap()
            .insert(stream_name.to_string())
        {
            return; // creation already in flight
        }
        let stream = self.streams.read().unwrap().get(stream_name).cloned();
        let js_w = self.self_w.read().unwrap().clone();
        let group = stream_name.to_string();
        // Durable raft state per group per node: journal + sm.json +
        // snapshot.json under <store>/raft/<group>/node-<id>.
        let raft_dir = self
            .store_dir
            .join("raft")
            .join(&group)
            .join(format!("node-{}", my_id));
        tokio::spawn(async move {
            let (node, recovered) = match spawn_raft_node_persistent(
                Arc::clone(&server),
                group.clone(),
                my_id,
                Self::group_config(),
                raft_dir.clone(),
            )
            .await
            {
                Ok(v) => v,
                Err(e) => {
                    tracing::error!(group = %group, error = %e,
                        "durable raft log unavailable; falling back to in-memory");
                    let node = spawn_raft_node(
                        Arc::clone(&server),
                        group.clone(),
                        my_id,
                        Self::group_config(),
                    )
                    .await;
                    (node, false)
                }
            };
            // Apply hook: fold committed ops into this replica — appends
            // (de-duplicated by the raft log index so crash replay cannot
            // append twice) and consumer lifecycle ops (idempotent). Pull
            // waiters are node-local so every replica fulfills its own;
            // PUSH consumers deliver only from the group leader, otherwise
            // each replica would route its own copy to the deliver
            // subject (duplicate deliveries).
            if let Some(stream) = stream {
                let sv = Arc::downgrade(&server);
                let jsw = js_w.clone();
                node.sm
                    .set_apply_hook(ApplyHook::new(
                        move |index: u64, req: &JsRequest| -> JsResponse {
                            match req {
                                JsRequest::AppendMsg {
                                    subject,
                                    hdrs,
                                    body,
                                    ts_ns,
                                    ..
                                } => {
                                    let seq =
                                        stream.apply_raft_entry(index, subject, hdrs, body, *ts_ns);
                                    if let Some(srv) = sv.upgrade() {
                                        let is_leader = jsw
                                            .as_ref()
                                            .and_then(|w| w.upgrade())
                                            .and_then(|js| {
                                                js.groups.read().unwrap().get(&stream.name).cloned()
                                            })
                                            .map(|g| g.is_leader())
                                            .unwrap_or(false);
                                        let consumers: Vec<Arc<Consumer>> = stream
                                            .consumers
                                            .read()
                                            .unwrap()
                                            .values()
                                            .cloned()
                                            .collect();
                                        for c in consumers {
                                            if c.is_push() {
                                                if is_leader {
                                                    c.push_pump(&srv, &stream);
                                                }
                                            } else {
                                                c.fulfill_waiting(&srv, &stream);
                                            }
                                        }
                                    }
                                    JsResponse { seq, err: None }
                                }
                                JsRequest::CreateConsumer {
                                    name,
                                    path_filter,
                                    legacy_durable,
                                    body,
                                    ..
                                } => {
                                    // Idempotent: replay or a duplicate
                                    // apply finds the consumer already
                                    // there and succeeds silently.
                                    if stream.consumers.read().unwrap().contains_key(name) {
                                        return JsResponse::default();
                                    }
                                    match Consumer::create(
                                        &stream,
                                        Some(name.clone()),
                                        path_filter.clone(),
                                        legacy_durable.clone(),
                                        body,
                                    ) {
                                        Ok(c) => {
                                            if let Some(srv) = sv.upgrade() {
                                                if c.flow_control {
                                                    srv.add_stream_interest(&c.fc_subject());
                                                }
                                            }
                                            stream
                                                .consumers
                                                .write()
                                                .unwrap()
                                                .insert(c.name.clone(), c);
                                            JsResponse::default()
                                        }
                                        Err(e) => JsResponse {
                                            seq: 0,
                                            err: Some(e.json().to_string()),
                                        },
                                    }
                                }
                                JsRequest::DeleteConsumer { name, .. } => {
                                    match stream.consumers.write().unwrap().remove(name) {
                                        Some(c) => {
                                            if let Some(srv) = sv.upgrade() {
                                                if c.flow_control {
                                                    srv.remove_stream_interest(&c.fc_subject());
                                                }
                                            }
                                            c.destroy_files();
                                            JsResponse::default()
                                        }
                                        // Missing on a live delete -> 404
                                        // to the client; on replay after a
                                        // committed delete nobody consumes
                                        // the response, so the error is
                                        // harmless there.
                                        None => JsResponse {
                                            seq: 0,
                                            err: Some(
                                                JsError::not_found(10014, "consumer not found")
                                                    .json()
                                                    .to_string(),
                                            ),
                                        },
                                    }
                                }
                                JsRequest::ConsumerAck { consumer, sseq, .. } => {
                                    // Clear the in-flight entry on THIS
                                    // replica (idempotent: false when the
                                    // ack landed here and was already
                                    // applied, or the seq was never
                                    // delivered from here).
                                    if let Some(c) =
                                        stream.consumers.read().unwrap().get(consumer).cloned()
                                    {
                                        if c.apply_replicated_ack(*sseq) && c.is_push() {
                                            // A freed max_ack_pending slot
                                            // may unblock push delivery —
                                            // only the leader pumps.
                                            let is_leader = jsw
                                                .as_ref()
                                                .and_then(|w| w.upgrade())
                                                .and_then(|js| {
                                                    js.groups
                                                        .read()
                                                        .unwrap()
                                                        .get(&stream.name)
                                                        .cloned()
                                                })
                                                .map(|g| g.is_leader())
                                                .unwrap_or(false);
                                            if is_leader {
                                                if let Some(srv) = sv.upgrade() {
                                                    c.push_pump(&srv, &stream);
                                                }
                                            }
                                        }
                                    }
                                    JsResponse::default()
                                }
                            }
                        },
                    ))
                    .await;
            }
            register_raft_node(&server, &group, my_id, node.raft.clone());
            // Advertise interest for replicated consumer ops so every
            // member (and the leader especially) receives them.
            server.add_stream_interest(&format!("{}{}", CAPI_PREFIX, group));
            let handle = Arc::new(RaftGroupHandle {
                group: group.clone(),
                node_id: my_id,
                members: members.clone(),
                raft: node.raft.clone(),
                sm: node.sm.clone(),
                leader: std::sync::atomic::AtomicU64::new(0),
            });
            spawn_leader_watcher(&handle);
            if let Some(js) = js_w.and_then(|w| w.upgrade()) {
                js.groups
                    .write()
                    .unwrap()
                    .insert(group.clone(), Arc::clone(&handle));
                js.creating.lock().unwrap().remove(&group);
            }
            // Deterministic bootstrap: the lowest-id member initializes —
            // but never on restart (the durable log already carries the
            // membership; re-initializing would fork the group).
            if !recovered && members.iter().min().copied() == Some(my_id) {
                let set: std::collections::BTreeSet<u64> = members.into_iter().collect();
                if let Err(e) = init_membership(&node.raft, set).await {
                    tracing::debug!(group = %group, error = %e, "group initialize skipped");
                }
            }
            tracing::info!(group = %group, node = my_id, recovered, "raft group member started");
        });
    }

    /// Shut a stream's raft group down (stream deleted here or on a peer)
    /// and remove its durable state so a later stream with the same name
    /// starts a fresh group instead of "recovering" a stale one.
    pub fn shutdown_group(&self, server: &Server, stream_name: &str) {
        if let Some(g) = self.groups.write().unwrap().remove(stream_name) {
            server.unregister_raft_endpoint(stream_name, g.node_id);
            server.remove_stream_interest(&format!("{}{}", CAPI_PREFIX, stream_name));
            let raft = g.raft.clone();
            let dir = self.store_dir.join("raft").join(stream_name);
            tokio::spawn(async move {
                raft.shutdown().await.ok();
                // The journal file handle dies with the raft core task;
                // retry briefly (Windows keeps files locked until then).
                for _ in 0..20 {
                    match std::fs::remove_dir_all(&dir) {
                        Ok(()) => break,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                        Err(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
                    }
                }
            });
        }
        self.creating.lock().unwrap().remove(stream_name);
    }

    /// Capture path for replicated streams: propose on the leader,
    /// forward to it otherwise. `reply` is only passed by the PubAck
    /// owner (the first matching stream), which then gets the
    /// commit-confirmed ack.
    #[allow(clippy::too_many_arguments)]
    fn capture_raft(
        &self,
        server: &Server,
        stream: &Arc<Stream>,
        subject: &str,
        headers: &[u8],
        payload: &[u8],
        reply: Option<&str>,
        ts_ns: u64,
    ) {
        let Some(group) = self.groups.read().unwrap().get(&stream.name).cloned() else {
            // Group not (yet) hosted here: non-member nodes always skip
            // silently; members during formation drop (election window).
            // The PubAck is owned by whichever member leads the group.
            return;
        };
        let my_id = server.raft_node_id;
        if !group.members.contains(&my_id) {
            return;
        }
        // Exactly-once proposal: EVERY member sees each publish exactly
        // once (originator via local capture, the others via the routed
        // copy — full-mesh interest guarantees the leader is among them),
        // and only the leader proposes. The commit-confirmed PubAck then
        // routes back to the publisher's reply inbox from the leader.
        if group.is_leader() {
            self.propose_on_leader(
                server, stream, &group, subject, headers, payload, reply, ts_ns,
            );
        }
    }

    /// Leader path: validate against the local store (dedup/conditional
    /// gates run once, pre-propose), then replicate; the PubAck goes out
    /// only after the entry COMMITS (majority-acked).
    #[allow(clippy::too_many_arguments)]
    fn propose_on_leader(
        &self,
        server: &Server,
        stream: &Arc<Stream>,
        group: &Arc<RaftGroupHandle>,
        subject: &str,
        headers: &[u8],
        payload: &[u8],
        reply: Option<&str>,
        ts_ns: u64,
    ) {
        match stream.validate_capture(subject, headers, payload, ts_ns) {
            Err(e) => {
                if let Some(r) = reply {
                    let ack = serde_json::json!({
                        "stream": stream.name,
                        "error": {
                            "code": e.code,
                            "err_code": e.err_code,
                            "description": e.description,
                        }
                    });
                    if let Ok(b) = serde_json::to_vec(&ack) {
                        server.deliver_internal(crate::opts::GLOBAL_ACCOUNT, r, None, None, &b);
                    }
                }
                return;
            }
            Ok(Some((seq, dup))) => {
                if let Some(r) = reply {
                    let mut ack = serde_json::json!({ "stream": stream.name, "seq": seq });
                    if dup {
                        ack["duplicate"] = serde_json::json!(true);
                    }
                    if let Ok(b) = serde_json::to_vec(&ack) {
                        server.deliver_internal(crate::opts::GLOBAL_ACCOUNT, r, None, None, &b);
                    }
                }
                return;
            }
            Ok(None) => {}
        }
        let Some(srv) = self.server_arc() else {
            return;
        };
        let req = JsRequest::AppendMsg {
            stream: stream.name.clone(),
            subject: subject.to_string(),
            hdrs: headers.to_vec(),
            body: payload.to_vec(),
            ts_ns,
        };
        let raft = group.raft.clone();
        let sname = stream.name.clone();
        let reply = reply.map(|r| r.to_string());
        tokio::spawn(async move {
            match raft.client_write(req).await {
                Ok(resp) => {
                    if let Some(r) = reply {
                        let ack = serde_json::json!({ "stream": sname, "seq": resp.data.seq });
                        if let Ok(b) = serde_json::to_vec(&ack) {
                            srv.deliver_internal(crate::opts::GLOBAL_ACCOUNT, &r, None, None, &b);
                        }
                    }
                }
                Err(e) => {
                    tracing::debug!(stream = %sname, error = %e, "raft propose failed");
                    if let Some(r) = reply {
                        let ack = serde_json::json!({
                            "stream": sname,
                            "error": {
                                "code": 503,
                                "err_code": 10061,
                                "description": "replication failed: leader or quorum lost",
                            }
                        });
                        if let Ok(b) = serde_json::to_vec(&ack) {
                            srv.deliver_internal(crate::opts::GLOBAL_ACCOUNT, &r, None, None, &b);
                        }
                    }
                }
            }
        });
    }

    // ------------------------------------------------------------------
    // API surface
    // ------------------------------------------------------------------

    /// Handle a `$JS.API.*` request. MSG.NEXT streams messages to the
    /// reply inbox; everything else gets a single JSON response.
    /// v0: JetStream lives only in the global account ($G).
    pub fn handle_api(
        &self,
        server: &Server,
        account: &str,
        subject: &str,
        reply: Option<&str>,
        payload: &[u8],
    ) {
        if account != crate::opts::GLOBAL_ACCOUNT {
            if let Some(reply) = reply {
                let resp = JsError {
                    code: 503,
                    err_code: 10061,
                    description: "JetStream is only available in the global account ($G) in v0"
                        .into(),
                }
                .json();
                if let Ok(body) = serde_json::to_vec(&resp) {
                    server.deliver_internal(account, reply, None, None, &body);
                }
            }
            return;
        }
        let tokens: Vec<&str> = subject.split('.').collect();
        // $JS.API.CONSUMER.MSG.NEXT.<stream>.<consumer>
        if tokens.len() == 7 && tokens[2] == "CONSUMER" && tokens[3] == "MSG" && tokens[4] == "NEXT"
        {
            let Some(reply) = reply else { return };
            let (stream, consumer) = {
                let streams = self.streams.read().unwrap();
                let Some(stream) = streams.get(tokens[5]).cloned() else {
                    return;
                };
                let c = {
                    let consumers = stream.consumers.read().unwrap();
                    consumers.get(tokens[6]).cloned()
                };
                let Some(c) = c else {
                    // Unknown consumer: answer with an error so the client
                    // doesn't just time out.
                    let resp = JsError::not_found(10014, "consumer not found").json();
                    if let Ok(body) = serde_json::to_vec(&resp) {
                        server.deliver_internal(account, reply, None, None, &body);
                    }
                    return;
                };
                (stream, c)
            };
            if consumer.is_push() {
                // Go: status frame, empty body.
                consumer::send_status(server, reply, 409, "Consumer is push based", None);
                return;
            }
            consumer.pull(server, &stream, payload, reply);
            return;
        }

        // $JS.API.DIRECT.GET.<stream>[.<subject>] — consumer-less store read
        // (KV get / get_msg). The subject suffix may itself contain dots.
        if tokens.len() >= 5 && tokens[2] == "DIRECT" && tokens[3] == "GET" {
            let Some(reply) = reply else { return };
            let stream = self.streams.read().unwrap().get(tokens[4]).cloned();
            let Some(stream) = stream else {
                consumer::send_status(server, reply, 404, "Stream Not Found", None);
                return;
            };
            let path_subject = if tokens.len() > 5 {
                Some(tokens[5..].join("."))
            } else {
                None
            };
            stream.direct_get(server, reply, path_subject.as_deref(), payload);
            return;
        }

        let Some(reply) = reply else { return };
        // Replicated consumer lifecycle (R>1 streams): taken over here —
        // either answered immediately (idempotent create / missing delete
        // / group not ready) or forwarded through the raft group with the
        // leader replying to `reply` asynchronously.
        if tokens.len() >= 4 && tokens[2] == "CONSUMER" {
            match self.consumer_raft_intercept(server, &tokens[3..], payload, reply) {
                Some(Some(resp)) => {
                    if let Ok(body) = serde_json::to_vec(&resp) {
                        server.deliver_internal(account, reply, None, None, &body);
                    }
                    return;
                }
                Some(None) => return,
                None => {}
            }
        }
        let resp = self.dispatch(server, &tokens, payload);
        if let Ok(body) = serde_json::to_vec(&resp) {
            server.deliver_internal(account, reply, None, None, &body);
        }
    }

    fn dispatch(&self, server: &Server, tokens: &[&str], payload: &[u8]) -> serde_json::Value {
        match tokens.get(2).copied() {
            Some("INFO") if tokens.len() == 3 => self.account_info(),
            Some("STREAM") => self.stream_api(server, &tokens[3..], payload),
            Some("CONSUMER") => self.consumer_api(server, &tokens[3..], payload),
            _ => JsError::not_found(10000, "unknown JetStream API subject").json(),
        }
    }

    fn account_info(&self) -> serde_json::Value {
        let streams = self.streams.read().unwrap();
        let mut storage = 0u64;
        let mut consumers = 0usize;
        // System streams ($MQTT_rmsgs) don't count toward user quotas.
        let visible: Vec<&Arc<Stream>> = streams
            .iter()
            .filter(|(name, _)| !name.starts_with('$'))
            .map(|(_, s)| s)
            .collect();
        for s in &visible {
            storage += s.store.lock().unwrap().bytes();
            consumers += s.consumers.read().unwrap().len();
        }
        serde_json::json!({
            "type": "io.nats.jetstream.api.v1.account_info_response",
            "memory": 0,
            "storage": storage,
            "streams": visible.len(),
            "consumers": consumers,
            "limits": { "max_memory": -1, "max_storage": -1 },
            "reserved_memory": 0,
            "reserved_storage": 0,
            "domain": "",
            "tier": "R1",
        })
    }

    fn stream_api(&self, server: &Server, t: &[&str], payload: &[u8]) -> serde_json::Value {
        let op = match t.first().copied() {
            Some(op) => op,
            None => return JsError::not_found(10000, "malformed stream API subject").json(),
        };
        // Internal system streams ($MQTT_rmsgs — MQTT retained storage,
        // Go parity) are invisible to the client API: creates reject the
        // '$' prefix, everything else answers "stream not found".
        if t.get(1).map(|n| n.starts_with('$')).unwrap_or(false) {
            return if op == "CREATE" {
                JsError::bad_request(10027, "invalid stream name").json()
            } else {
                JsError::not_found(10059, "stream not found").json()
            };
        }
        match op {
            "CREATE" => {
                let Some(name) = t.get(1).copied() else {
                    return JsError::bad_request(10027, "stream name required").json();
                };
                let cfg: serde_json::Value = if payload.is_empty() {
                    serde_json::json!({})
                } else {
                    match serde_json::from_slice(payload) {
                        Ok(v) => v,
                        Err(e) => {
                            return JsError::bad_request(10003, &format!("bad json: {}", e)).json()
                        }
                    }
                };
                // Idempotent create (official clients call add_stream freely).
                if let Some(existing) = self.streams.read().unwrap().get(name) {
                    let new_subjects: Vec<String> = cfg
                        .get("subjects")
                        .and_then(|s| s.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default();
                    if new_subjects.is_empty() || new_subjects == existing.subjects {
                        return existing.info_json(
                            "io.nats.jetstream.api.v1.stream_create_response",
                            Some(false),
                        );
                    }
                    return JsError {
                        code: 400,
                        err_code: 10058,
                        description: "stream name already in use with different subjects".into(),
                    }
                    .json();
                }
                // Subject overlap with other streams is rejected.
                let new_subjects: Vec<String> = cfg
                    .get("subjects")
                    .and_then(|s| s.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                {
                    let streams = self.streams.read().unwrap();
                    for other in streams.values() {
                        for a in &other.subjects {
                            for b in &new_subjects {
                                if subjects_overlap(a, b) {
                                    return JsError {
                                        code: 400,
                                        err_code: 10065,
                                        description: format!(
                                            "stream subject overlaps with stream {}",
                                            other.name
                                        ),
                                    }
                                    .json();
                                }
                            }
                        }
                    }
                }
                // Replicated streams: raft group members are the first N
                // known JS nodes sorted by id — computed ONCE here and
                // embedded in the config, so persistence, CTL sync and
                // route-registration full syncs all carry the same list.
                let raft_members: Vec<u64> = {
                    let want = cfg
                        .get("num_replicas")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(1);
                    if want > 1 {
                        self.known_raft_nodes(server)
                            .into_iter()
                            .take(want as usize)
                            .collect()
                    } else {
                        Vec::new()
                    }
                };
                let mut cfg = cfg;
                if !raft_members.is_empty() {
                    cfg["raft_members"] = serde_json::json!(raft_members);
                }
                match Stream::create(name, cfg, &self.store_dir) {
                    Ok(s) => {
                        // Register FIRST: ensure_raft_group looks the stream
                        // up to install its store-apply hook.
                        self.register_stream(Arc::clone(&s), Some(server));
                        if s.num_replicas > 1 {
                            self.ensure_raft_group(&s.name, raft_members.clone());
                        }
                        // Cluster metadata sync: peers apply idempotently.
                        self.broadcast_ctl(
                            server,
                            serde_json::json!({
                                "op": "stream.create",
                                "config": s.config,
                                "created_ns": s.created_ns,
                                "raft_members": raft_members,
                            }),
                        );
                        s.info_json(
                            "io.nats.jetstream.api.v1.stream_create_response",
                            Some(true),
                        )
                    }
                    Err(e) => e.json(),
                }
            }
            "UPDATE" => JsError {
                code: 501,
                err_code: 10057,
                description: "stream update not supported in v0".into(),
            }
            .json(),
            "INFO" => {
                let Some(name) = t.get(1).copied() else {
                    return JsError::bad_request(10027, "stream name required").json();
                };
                match self.streams.read().unwrap().get(name) {
                    Some(s) => {
                        let mut v =
                            s.info_json("io.nats.jetstream.api.v1.stream_info_response", None);
                        // Replicated streams report their raft group state
                        // (Go exposes a "cluster" section on R>1 streams).
                        if s.num_replicas > 1 {
                            if let Some(g) = self.groups.read().unwrap().get(name) {
                                v["cluster"] = serde_json::json!({
                                    "name": server.opts.cluster_name,
                                    "raft_group": name,
                                    "leader": g.leader_id(),
                                    "replicas": g.members,
                                });
                            }
                        }
                        v
                    }
                    None => JsError::not_found(10059, "stream not found").json(),
                }
            }
            "DELETE" => {
                let Some(name) = t.get(1).copied() else {
                    return JsError::bad_request(10027, "stream name required").json();
                };
                let removed = self.streams.read().unwrap().get(name).cloned();
                match removed {
                    Some(s) => {
                        self.shutdown_group(server, name);
                        self.unregister_stream(name, &s.subjects, Some(server));
                        s.destroy_files();
                        self.broadcast_ctl(
                            server,
                            serde_json::json!({ "op": "stream.delete", "name": name }),
                        );
                        serde_json::json!({
                            "type": "io.nats.jetstream.api.v1.stream_delete_response",
                            "success": true
                        })
                    }
                    None => JsError::not_found(10059, "stream not found").json(),
                }
            }
            "PURGE" => {
                let Some(name) = t.get(1).copied() else {
                    return JsError::bad_request(10027, "stream name required").json();
                };
                let streams = self.streams.read().unwrap();
                let Some(s) = streams.get(name) else {
                    return JsError::not_found(10059, "stream not found").json();
                };
                // Purge request body (Go's JSApiStreamPurgeRequest):
                // filter (subject), keep (newest N), seq (exclusive upper
                // bound). Empty body = full purge. KV's purge_deletes sends
                // {filter, keep} and must NOT wipe the whole bucket.
                let req: serde_json::Value = if payload.is_empty() {
                    serde_json::json!({})
                } else {
                    serde_json::from_slice(payload).unwrap_or(serde_json::json!({}))
                };
                let filter = req
                    .get("filter")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty());
                let keep = req.get("keep").and_then(|v| v.as_u64()).unwrap_or(0);
                let up_to = req.get("seq").and_then(|v| v.as_u64()).filter(|n| *n > 0);
                let purged = if filter.is_none() && keep == 0 && up_to.is_none() {
                    let count = s.store.lock().unwrap().count();
                    let _ = s.store.lock().unwrap().purge();
                    count
                } else {
                    s.purge_filtered(filter, keep, up_to)
                };
                drop(streams);
                // Peers apply the same purge to their replica copies.
                self.broadcast_ctl(
                    server,
                    serde_json::json!({
                        "op": "stream.purge",
                        "name": name,
                        "filter": filter.unwrap_or(""),
                        "keep": keep,
                        "seq": up_to.unwrap_or(0),
                    }),
                );
                serde_json::json!({
                    "type": "io.nats.jetstream.api.v1.stream_purge_response",
                    "success": true,
                    "purged": purged
                })
            }
            "NAMES" => {
                let streams = self.streams.read().unwrap();
                // Official clients filter by subject ({"subject": "..."}).
                let filter: Option<String> = serde_json::from_slice::<serde_json::Value>(payload)
                    .ok()
                    .and_then(|v| v.get("subject").and_then(|s| s.as_str()).map(String::from));
                let mut names: Vec<&String> = streams
                    .iter()
                    .filter(|(name, _)| !name.starts_with('$')) // system streams are invisible
                    .filter(|(_, s)| match &filter {
                        Some(subj) => s.subjects.iter().any(|pat| subjects_overlap(pat, subj)),
                        None => true,
                    })
                    .map(|(name, _)| name)
                    .collect();
                names.sort();
                serde_json::json!({
                    "type": "io.nats.jetstream.api.v1.stream_names_response",
                    "streams": names,
                    "total": names.len(),
                    "offset": 0,
                    "limit": 1024
                })
            }
            "LIST" => {
                let streams = self.streams.read().unwrap();
                let infos: Vec<serde_json::Value> = streams
                    .iter()
                    .filter(|(name, _)| !name.starts_with('$')) // system streams are invisible
                    .map(|(_, s)| {
                        s.info_json("io.nats.jetstream.api.v1.stream_info_response", None)
                    })
                    .collect();
                serde_json::json!({
                    "type": "io.nats.jetstream.api.v1.stream_list_response",
                    "streams": infos,
                    "total": infos.len(),
                    "offset": 0,
                    "limit": 1024
                })
            }
            // STREAM.MSG.GET.<stream> — JSON get (seq / last_by_subj /
            // next_by_subj). The non-direct form nats-py's KV uses when the
            // bucket stream has allow_direct off.
            "MSG" if t.get(1).copied() == Some("GET") => {
                let Some(name) = t.get(2).copied() else {
                    return JsError::bad_request(10027, "stream name required").json();
                };
                match self.streams.read().unwrap().get(name) {
                    Some(s) => s.get_msg_json(payload),
                    None => JsError::not_found(10059, "stream not found").json(),
                }
            }
            _ => JsError::not_found(10000, "unknown stream API").json(),
        }
    }

    /// Take over CONSUMER.CREATE / CONSUMER.DELETE for R>1 streams (B4).
    /// Returns: `None` = not a replicated consumer op (normal dispatch
    /// continues); `Some(None)` = taken, the group leader will answer the
    /// client asynchronously after commit; `Some(Some(resp))` = taken,
    /// answer with `resp` right now (idempotent create, missing delete,
    /// or the group is still starting).
    fn consumer_raft_intercept(
        &self,
        server: &Server,
        t: &[&str],
        payload: &[u8],
        reply: &str,
    ) -> Option<Option<serde_json::Value>> {
        let op = *t.first()?;
        let (stream_name, create, delete_name) = match op {
            "CREATE" | "DURABLE" => {
                let ct = parse_create_target(op, t)?;
                (ct.stream, Some(ct), None)
            }
            "DELETE" => (*t.get(1)?, None, Some(*t.get(2)?)),
            _ => return None,
        };
        let stream = self.streams.read().unwrap().get(stream_name).cloned()?;
        if stream.num_replicas <= 1 {
            return None; // R1: local (node-scoped) path unchanged
        }
        // A node outside the member set (cluster larger than num_replicas)
        // cannot answer from local state, but it can still FORWARD: the
        // CAPI publish interest-routes to the members and the leader's
        // reply routes home by reply interest. Members whose group is
        // still starting answer a retryable 503 instead.
        let my_id = server.raft_node_id;
        let i_am_member = stream
            .config
            .get("raft_members")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().any(|m| m.as_u64() == Some(my_id)))
            .unwrap_or(false);
        if i_am_member && !self.groups.read().unwrap().contains_key(stream_name) {
            // Group still starting up: retryable, like a lost PubAck.
            return Some(Some(
                JsError {
                    code: 503,
                    err_code: 10061,
                    description: "consumer replication unavailable (group starting)".into(),
                }
                .json(),
            ));
        }
        let env = match create {
            Some(ct) => {
                let name = self.effective_consumer_name(&ct, payload);
                // Idempotent create: every MEMBER replica holds the full
                // consumer set, so a local hit is the authoritative
                // answer. Non-members forward and let the leader's
                // idempotent apply answer instead.
                if i_am_member {
                    if let Some(existing) = stream.consumers.read().unwrap().get(&name) {
                        let mut resp = existing.info_json(&stream);
                        resp["type"] =
                            serde_json::json!("io.nats.jetstream.api.v1.consumer_create_response");
                        return Some(Some(resp));
                    }
                }
                serde_json::json!({
                    "op": "create",
                    "reply": reply,
                    "name": name,
                    "path_filter": ct.path_filter,
                    "legacy_durable": ct.legacy_durable,
                    "body": payload,
                })
            }
            None => {
                let name = delete_name?;
                // Members answer a missing delete locally; non-members
                // forward (their local set is empty by definition).
                if i_am_member && !stream.consumers.read().unwrap().contains_key(name) {
                    return Some(Some(JsError::not_found(10014, "consumer not found").json()));
                }
                serde_json::json!({ "op": "delete", "reply": reply, "name": name })
            }
        };
        let body = serde_json::to_vec(&env).ok()?;
        // Routed like a normal publish: the origin intercepts locally
        // (proposes if it IS the leader) and route interest carries it to
        // the other members — exactly one proposal, by the leader.
        server.publish(
            None,
            crate::opts::GLOBAL_ACCOUNT,
            &format!("{}{}", CAPI_PREFIX, stream_name),
            None,
            None,
            &body,
        );
        Some(None)
    }

    /// Handle one `$RNS.JS.CAPI.<stream>` op. Every member sees it (local
    /// publish on the originator, route publish on peers); ONLY the group
    /// leader acts: propose to raft, then answer the original client's
    /// reply inbox after commit (reply interest routes it home — the
    /// PubAck pattern).
    pub fn handle_capi(&self, subject: &str, payload: &[u8]) {
        let Some(stream_name) = subject.strip_prefix(CAPI_PREFIX) else {
            return;
        };
        let Some(group) = self.groups.read().unwrap().get(stream_name).cloned() else {
            return;
        };
        if !group.is_leader() {
            return;
        }
        let Some(stream) = self.streams.read().unwrap().get(stream_name).cloned() else {
            return;
        };
        let Ok(env) = serde_json::from_slice::<CapiEnvelope>(payload) else {
            return;
        };
        let req = match env.op.as_str() {
            "create" => JsRequest::CreateConsumer {
                stream: stream_name.to_string(),
                name: env.name.clone(),
                path_filter: env.path_filter,
                legacy_durable: env.legacy_durable,
                body: env.body,
            },
            "delete" => JsRequest::DeleteConsumer {
                stream: stream_name.to_string(),
                name: env.name.clone(),
            },
            // Settled ack (B5): replicated so every member clears the
            // in-flight entry; fire-and-forget (no client reply).
            "ack" => JsRequest::ConsumerAck {
                stream: stream_name.to_string(),
                consumer: env.name.clone(),
                sseq: env.sseq,
            },
            _ => return,
        };
        let wants_reply = !matches!(req, JsRequest::ConsumerAck { .. });
        let is_create = matches!(req, JsRequest::CreateConsumer { .. });
        let name = env.name.clone();
        let raft = group.raft.clone();
        let Some(server) = self.server_arc() else {
            return;
        };
        tokio::spawn(async move {
            let resp = match raft.client_write(req).await {
                Ok(r) => match r.data.err {
                    // The applied op failed on every replica (e.g. invalid
                    // consumer config): relay the rendered JsError verbatim.
                    Some(err_json) => serde_json::from_str::<serde_json::Value>(&err_json)
                        .unwrap_or_else(|_| JsError::internal(err_json).json()),
                    None if is_create => match stream.consumers.read().unwrap().get(&name) {
                        Some(c) => {
                            let mut v = c.info_json(&stream);
                            v["type"] = serde_json::json!(
                                "io.nats.jetstream.api.v1.consumer_create_response"
                            );
                            v
                        }
                        None => {
                            JsError::internal("consumer missing after commit".to_string()).json()
                        }
                    },
                    None => serde_json::json!({
                        "type": "io.nats.jetstream.api.v1.consumer_delete_response",
                        "success": true
                    }),
                },
                Err(_) => JsError {
                    code: 503,
                    err_code: 10061,
                    description: "consumer replication failed: leader or quorum lost".into(),
                }
                .json(),
            };
            if wants_reply {
                if let Ok(body) = serde_json::to_vec(&resp) {
                    server.deliver_internal(
                        crate::opts::GLOBAL_ACCOUNT,
                        &env.reply,
                        None,
                        None,
                        &body,
                    );
                }
            }
        });
    }

    /// Effective consumer name: path token first, then legacy durable,
    /// then the config body; an ephemeral name is generated when none is
    /// given anywhere — generated ONCE, on the node that takes the
    /// request, so every raft replica shares the same name.
    fn effective_consumer_name(&self, ct: &CreateTarget<'_>, payload: &[u8]) -> String {
        let body_cfg: serde_json::Value = serde_json::from_slice(payload)
            .ok()
            .and_then(|req: serde_json::Value| req.get("config").cloned().or(Some(req)))
            .unwrap_or(serde_json::json!({}));
        let cfg_name = body_cfg
            .get("durable_name")
            .and_then(|v| v.as_str())
            .or_else(|| body_cfg.get("name").and_then(|v| v.as_str()))
            .map(String::from);
        ct.path_name
            .map(String::from)
            .or_else(|| ct.legacy_durable.clone())
            .or(cfg_name)
            .unwrap_or_else(|| {
                format!(
                    "eph_{:x}{:x}",
                    now_ns(),
                    self.eph_counter.fetch_add(1, Ordering::Relaxed)
                )
            })
    }

    fn consumer_api(&self, server: &Server, t: &[&str], payload: &[u8]) -> serde_json::Value {
        let op = match t.first().copied() {
            Some(op) => op,
            None => return JsError::not_found(10000, "malformed consumer API subject").json(),
        };
        match op {
            // CONSUMER.CREATE.<stream>[.<name>[.<filter>]]
            // CONSUMER.DURABLE.CREATE.<stream>.<durable>
            "CREATE" | "DURABLE" => {
                let Some(ct) = parse_create_target(op, t) else {
                    return if op == "DURABLE" {
                        JsError::bad_request(10003, "malformed durable create subject").json()
                    } else {
                        JsError::bad_request(10027, "stream name required").json()
                    };
                };
                let streams = self.streams.read().unwrap();
                let Some(stream) = streams.get(ct.stream).cloned() else {
                    return JsError::not_found(10059, "stream not found").json();
                };
                drop(streams);

                // Resolve the effective consumer name: path token first,
                // then legacy durable, then the config body; generate an
                // ephemeral name only when none is given anywhere.
                let name = self.effective_consumer_name(&ct, payload);

                // Idempotent create: return the existing consumer's info.
                if let Some(existing) = stream.consumers.read().unwrap().get(&name) {
                    let mut resp = existing.info_json(&stream);
                    resp["type"] =
                        serde_json::json!("io.nats.jetstream.api.v1.consumer_create_response");
                    return resp;
                }

                match Consumer::create(
                    &stream,
                    Some(name),
                    ct.path_filter.map(String::from),
                    ct.legacy_durable,
                    payload,
                ) {
                    Ok(c) => {
                        // Flow-controlled push consumers receive client FC
                        // replies on $JS.FC.<stream>.<consumer>.* — advertise
                        // the interest so routed replies come back (Go keeps
                        // an equivalent internal subscription).
                        if c.flow_control {
                            server.add_stream_interest(&c.fc_subject());
                        }
                        let mut resp = c.info_json(&stream);
                        resp["type"] =
                            serde_json::json!("io.nats.jetstream.api.v1.consumer_create_response");
                        stream.consumers.write().unwrap().insert(c.name.clone(), c);
                        resp
                    }
                    Err(e) => e.json(),
                }
            }
            "INFO" => {
                let (Some(sname), Some(cname)) = (t.get(1).copied(), t.get(2).copied()) else {
                    return JsError::bad_request(10027, "stream and consumer required").json();
                };
                match self.lookup_consumer(sname, cname) {
                    Some((stream, c)) => c.info_json(&stream),
                    None => self.consumer_missing(sname, cname),
                }
            }
            "DELETE" => {
                let (Some(sname), Some(cname)) = (t.get(1).copied(), t.get(2).copied()) else {
                    return JsError::bad_request(10027, "stream and consumer required").json();
                };
                let streams = self.streams.read().unwrap();
                let Some(stream) = streams.get(sname).cloned() else {
                    return JsError::not_found(10059, "stream not found").json();
                };
                drop(streams);
                let removed = stream.consumers.write().unwrap().remove(cname);
                match removed {
                    Some(c) => {
                        if c.flow_control {
                            server.remove_stream_interest(&c.fc_subject());
                        }
                        c.destroy_files();
                        serde_json::json!({
                            "type": "io.nats.jetstream.api.v1.consumer_delete_response",
                            "success": true
                        })
                    }
                    None => JsError::not_found(10014, "consumer not found").json(),
                }
            }
            "NAMES" => {
                let Some(sname) = t.get(1).copied() else {
                    return JsError::bad_request(10027, "stream required").json();
                };
                let streams = self.streams.read().unwrap();
                let Some(stream) = streams.get(sname) else {
                    return JsError::not_found(10059, "stream not found").json();
                };
                let mut names: Vec<String> =
                    stream.consumers.read().unwrap().keys().cloned().collect();
                names.sort();
                serde_json::json!({
                    "type": "io.nats.jetstream.api.v1.consumer_names_response",
                    "consumers": names,
                    "total": names.len(),
                    "offset": 0,
                    "limit": 1024
                })
            }
            "LIST" => {
                let Some(sname) = t.get(1).copied() else {
                    return JsError::bad_request(10027, "stream required").json();
                };
                let streams = self.streams.read().unwrap();
                let Some(stream) = streams.get(sname) else {
                    return JsError::not_found(10059, "stream not found").json();
                };
                let infos: Vec<serde_json::Value> = stream
                    .consumers
                    .read()
                    .unwrap()
                    .values()
                    .map(|c| c.info_json(stream))
                    .collect();
                serde_json::json!({
                    "type": "io.nats.jetstream.api.v1.consumer_list_response",
                    "consumers": infos,
                    "total": infos.len(),
                    "offset": 0,
                    "limit": 1024
                })
            }
            _ => JsError::not_found(10000, "unknown consumer API").json(),
        }
    }

    fn lookup_consumer(&self, sname: &str, cname: &str) -> Option<(Arc<Stream>, Arc<Consumer>)> {
        let streams = self.streams.read().unwrap();
        let stream = streams.get(sname)?.clone();
        drop(streams);
        let c = stream.consumers.read().unwrap().get(cname)?.clone();
        Some((stream, c))
    }

    fn consumer_missing(&self, sname: &str, _cname: &str) -> serde_json::Value {
        if self.streams.read().unwrap().contains_key(sname) {
            JsError::not_found(10014, "consumer not found").json()
        } else {
            JsError::not_found(10059, "stream not found").json()
        }
    }

    // ------------------------------------------------------------------
    // Publish-path hooks
    // ------------------------------------------------------------------

    /// Handle a publish to `$JS.ACK.*` (ack/nak of a delivered message).
    /// v0: JetStream lives only in the global account.
    pub fn handle_ack(&self, server: &Server, account: &str, subject: &str, payload: &[u8]) {
        if account != crate::opts::GLOBAL_ACCOUNT {
            return;
        }
        let tokens: Vec<&str> = subject.split('.').collect();
        // V1 (9 tokens): $JS.ACK.<stream>.<consumer>.<ndeliv>.<sseq>.<cseq>.<ts>.<pending>
        // V2 (11+):      $JS.ACK.<domain>.<acchash>.<stream>.<consumer>...
        let (si, ci, qi) = if tokens.len() >= 11 {
            (4usize, 5usize, 7usize)
        } else {
            (2usize, 3usize, 5usize)
        };
        let (Some(sname), Some(cname), Some(sseq_s)) = (
            tokens.get(si).copied(),
            tokens.get(ci).copied(),
            tokens.get(qi).copied(),
        ) else {
            return;
        };
        let Ok(sseq) = sseq_s.parse::<u64>() else {
            return;
        };
        let Some((stream, c)) = self.lookup_consumer(sname, cname) else {
            return;
        };
        // B5: settled acks (+ACK/+TERM/empty) on R>1 consumers replicate
        // through the stream's raft group so EVERY member clears its
        // in-flight entry — a message delivered by node A and acked on
        // node B must not be redelivered by A when its ack_wait expires.
        // NAK/WPI only affect redelivery timing on the delivering member
        // and stay node-local.
        let settling = payload.is_empty()
            || payload.starts_with(b"+ACK")
            || payload.starts_with(b"ACK")
            || payload.starts_with(b"+TERM");
        if settling && stream.num_replicas > 1 && !c.ack_none {
            if let Ok(body) =
                serde_json::to_vec(&serde_json::json!({ "op": "ack", "name": cname, "sseq": sseq }))
            {
                server.publish(
                    None,
                    crate::opts::GLOBAL_ACCOUNT,
                    &format!("{}{}", CAPI_PREFIX, sname),
                    None,
                    None,
                    &body,
                );
            }
        }
        c.process_ack(server, &stream, sseq, payload);
    }

    /// Handle a flow-control reply published to
    /// `$JS.FC.<stream>.<consumer>.<id>` (push consumers with flow_control).
    pub fn handle_fc_reply(&self, server: &Server, account: &str, subject: &str) {
        if account != crate::opts::GLOBAL_ACCOUNT {
            return;
        }
        let tokens: Vec<&str> = subject.split('.').collect();
        // $JS.FC.<stream>.<consumer>.<id>
        if tokens.len() < 5 {
            return;
        }
        if let Some((stream, c)) = self.lookup_consumer(tokens[2], tokens[3]) {
            c.process_fc_reply(server, &stream, subject);
        }
    }

    /// Capture a client publish into every stream whose subjects match,
    /// feed waiting pull requests, and PubAck the reply subject if set.
    /// v0: only publishers in the global account are captured.
    pub fn capture(
        &self,
        server: &Server,
        account: &str,
        subject: &str,
        headers: Option<&[u8]>,
        payload: &[u8],
        reply: Option<&str>,
    ) {
        if account != crate::opts::GLOBAL_ACCOUNT {
            return;
        }
        let names: Vec<String> = {
            let idx = self.capture_index.read().unwrap();
            let m = idx.match_subject(subject);
            let mut v: Vec<String> = Vec::new();
            for s in &m.plain {
                if !v.contains(&s.sid) {
                    v.push(s.sid.clone());
                }
            }
            v
        };
        if names.is_empty() {
            return;
        }
        let ts = now_ns();
        let mut first_ack: Option<CaptureAck> = None;
        // A replicated stream acks asynchronously (after commit) — once
        // the raft path owns the reply, the synchronous ack below is off.
        let mut ack_taken_by_raft = false;
        for name in &names {
            let stream = {
                let streams = self.streams.read().unwrap();
                streams.get(name).cloned()
            };
            let Some(stream) = stream else { continue };
            if stream.num_replicas > 1 {
                let owns_ack = !ack_taken_by_raft && first_ack.is_none();
                if owns_ack {
                    ack_taken_by_raft = true;
                }
                self.capture_raft(
                    server,
                    &stream,
                    subject,
                    headers.unwrap_or(&[]),
                    payload,
                    if owns_ack { reply } else { None },
                    ts,
                );
                continue;
            }
            match stream.capture(subject, headers.unwrap_or(&[]), payload, ts) {
                Ok((seq, duplicate)) => {
                    if first_ack.is_none() && !ack_taken_by_raft {
                        first_ack = Some((name.clone(), Ok((seq, duplicate))));
                    }
                    // Duplicates are not re-stored, so consumers see nothing.
                    if !duplicate {
                        // MQTT internal stores: the capture keeps the
                        // in-memory indexes (retained messages, saved
                        // sessions) in sync on EVERY node that stores a
                        // copy (origin and routed peers).
                        if stream.name == crate::mqtt::MQTT_RMSG_STREAM {
                            crate::mqtt::apply_retained_record(server, subject, payload);
                        } else if stream.name == crate::mqtt::MQTT_SESS_STREAM {
                            crate::mqtt::apply_session_record(server, subject, payload);
                        }
                        let consumers: Vec<Arc<Consumer>> =
                            stream.consumers.read().unwrap().values().cloned().collect();
                        for c in consumers {
                            if c.is_push() {
                                c.push_pump(server, &stream);
                            } else {
                                c.fulfill_waiting(server, &stream);
                            }
                        }
                    }
                }
                Err(e) => {
                    tracing::debug!(stream = %name, error = %e.description, "capture rejected");
                    if first_ack.is_none() && !ack_taken_by_raft {
                        first_ack = Some((name.clone(), Err(e)));
                    }
                }
            }
        }
        // PubAck the publisher (Go answers rejections the same way: a
        // PubAck carrying the error envelope, so clients surface it
        // instead of timing out — e.g. KV create -> KeyWrongLastSequence).
        if let (Some(reply), Some((name, result))) = (reply, first_ack) {
            let ack = match result {
                Ok((seq, false)) => serde_json::json!({ "stream": name, "seq": seq }),
                Ok((seq, true)) => {
                    serde_json::json!({ "stream": name, "seq": seq, "duplicate": true })
                }
                Err(e) => serde_json::json!({
                    "stream": name,
                    "error": {
                        "code": e.code,
                        "err_code": e.err_code,
                        "description": e.description,
                    }
                }),
            };
            if let Ok(body) = serde_json::to_vec(&ack) {
                server.deliver_internal(account, reply, None, None, &body);
            }
        }
    }

    /// Called from the server timer: sweep age-expired messages, delete
    /// inactive ephemeral consumers, redeliver ack_wait-expired messages
    /// to parked pulls / push subjects, expire stale pull requests and
    /// send idle heartbeats.
    pub fn timer_tick(&self, server: &Server) {
        let now = now_ns();
        let streams: Vec<Arc<Stream>> = self.streams.read().unwrap().values().cloned().collect();
        for s in streams {
            s.sweep_expired(now);
            let consumers: Vec<Arc<Consumer>> =
                s.consumers.read().unwrap().values().cloned().collect();
            // R>1 streams replicate their consumers to every member, so
            // maintenance is gated: push heartbeats/pumping run on the
            // group LEADER only (otherwise every replica would emit its
            // own heartbeats and its own copy of the delivery stream),
            // and inactivity cleanup is skipped entirely — activity is
            // node-local (a client may pull from any member), so the
            // leader cannot tell an idle consumer from one that is active
            // elsewhere. PULL request expiry still runs everywhere: the
            // waiting queues are node-local.
            let replicated = s.num_replicas > 1;
            let is_leader = !replicated
                || self
                    .groups
                    .read()
                    .unwrap()
                    .get(&s.name)
                    .map(|g| g.is_leader())
                    .unwrap_or(false);
            // Ephemeral consumers idle beyond inactivity_threshold are
            // deleted (nats-py KV watch relies on this for cleanup).
            let expired: Vec<String> = if replicated {
                Vec::new()
            } else {
                consumers
                    .iter()
                    .filter(|c| c.is_inactive(now))
                    .map(|c| c.name.clone())
                    .collect()
            };
            if !expired.is_empty() {
                let mut map = s.consumers.write().unwrap();
                for name in &expired {
                    map.remove(name);
                    tracing::debug!(
                        stream = %s.name,
                        consumer = %name,
                        "removed inactive ephemeral consumer"
                    );
                }
            }
            for c in consumers {
                if expired.contains(&c.name) {
                    continue;
                }
                if replicated && !is_leader && c.is_push() {
                    continue; // no heartbeats / push pumping on followers
                }
                c.tick(server, &s, now);
            }
        }
    }
}

/// Do two subject patterns (possibly containing * and >) intersect?
pub fn subjects_overlap(a: &str, b: &str) -> bool {
    let at: Vec<&str> = a.split('.').collect();
    let bt: Vec<&str> = b.split('.').collect();
    let n = at.len().max(bt.len());
    for i in 0..n {
        match (at.get(i), bt.get(i)) {
            (Some(&">"), _) | (_, Some(&">")) => return true,
            (Some(x), Some(y)) => {
                if *x == "*" || *y == "*" || x == y {
                    continue;
                }
                return false;
            }
            _ => return false,
        }
    }
    true
}

/// Current time as unix nanoseconds.
pub fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// RFC 3339 with nanosecond fraction (Go's default time format);
/// 0 renders as Go's zero time.
pub fn rfc3339_nanos(ns: u64) -> String {
    if ns == 0 {
        return "0001-01-01T00:00:00Z".to_string();
    }
    let secs = (ns / 1_000_000_000) as i64;
    let frac = ns % 1_000_000_000;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (y, mo, d) = civil_from_days(days);
    if frac == 0 {
        format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, mo, d, h, m, s)
    } else {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
            y, mo, d, h, m, s, frac
        )
    }
}

/// Howard Hinnant's days -> (year, month, day) civil calendar algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlap_detection() {
        assert!(subjects_overlap("foo.bar", "foo.bar"));
        assert!(subjects_overlap("foo.*", "foo.bar"));
        assert!(subjects_overlap("foo.>", "foo.bar.baz"));
        assert!(subjects_overlap(">", "anything"));
        assert!(!subjects_overlap("foo.bar", "foo.baz"));
        assert!(!subjects_overlap("foo.*", "foo.bar.baz"));
        assert!(!subjects_overlap("foo.bar", "foo"));
        assert!(subjects_overlap("*", "foo"));
    }

    #[test]
    fn rfc3339_formats() {
        assert_eq!(rfc3339_nanos(0), "0001-01-01T00:00:00Z");
        // 2021-03-04T05:06:07Z = 1614834367 s
        assert_eq!(
            rfc3339_nanos(1_614_834_367_000_000_000),
            "2021-03-04T05:06:07Z"
        );
        assert_eq!(
            rfc3339_nanos(1_614_834_367_123_456_789),
            "2021-03-04T05:06:07.123456789Z"
        );
        // Unix epoch
        assert_eq!(rfc3339_nanos(1_000_000_000), "1970-01-01T00:00:01Z");
    }
}
