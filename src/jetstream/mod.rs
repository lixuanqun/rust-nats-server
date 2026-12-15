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

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::jetstream::consumer::Consumer;
use crate::jetstream::stream::{JsError, Stream};
use crate::server::Server;
use crate::sublist::{Sublist, Subscription};

pub struct JetStream {
    pub store_dir: PathBuf,
    pub streams: RwLock<HashMap<String, Arc<Stream>>>,
    /// Subject pattern -> stream name (in Subscription.sid) for capture.
    capture_index: RwLock<Sublist>,
    eph_counter: AtomicU64,
}

/// Internal cluster-control subject for JetStream metadata sync. Every
/// JS-enabled node advertises it as cluster interest; all ingress paths
/// intercept it (never delivered to clients, never re-broadcast, never
/// routed across gateways).
pub const CTL_SUBJECT: &str = "$RNS.JS.CTL";

/// First-stream capture outcome for a PubAck: stream name plus either
/// (seq, is_duplicate) or the rejection error.
type CaptureAck = (String, Result<(u64, bool), JsError>);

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
                match Stream::create_synced(name, cfg.clone(), created_ns, &self.store_dir) {
                    Ok(s) => {
                        tracing::info!(stream = name, "stream synced from cluster peer");
                        self.register_stream(s, Some(server));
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
    pub fn cluster_sync_frames(&self) -> Vec<bytes::Bytes> {
        let streams = self.streams.read().unwrap();
        let mut frames = Vec::with_capacity(streams.len());
        for s in streams.values() {
            let op = serde_json::json!({
                "op": "stream.create",
                "config": s.config,
                "created_ns": s.created_ns,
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
        for s in streams.values() {
            storage += s.store.lock().unwrap().bytes();
            consumers += s.consumers.read().unwrap().len();
        }
        serde_json::json!({
            "type": "io.nats.jetstream.api.v1.account_info_response",
            "memory": 0,
            "storage": storage,
            "streams": streams.len(),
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
                match Stream::create(name, cfg, &self.store_dir) {
                    Ok(s) => {
                        // Cluster metadata sync: peers apply idempotently.
                        self.broadcast_ctl(
                            server,
                            serde_json::json!({
                                "op": "stream.create",
                                "config": s.config,
                                "created_ns": s.created_ns,
                            }),
                        );
                        self.register_stream(Arc::clone(&s), Some(server));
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
                    Some(s) => s.info_json("io.nats.jetstream.api.v1.stream_info_response", None),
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
                    .filter(|(name, s)| match &filter {
                        Some(subj) => s.subjects.iter().any(|pat| subjects_overlap(pat, subj)),
                        None => {
                            let _ = name;
                            true
                        }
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
                    .values()
                    .map(|s| s.info_json("io.nats.jetstream.api.v1.stream_info_response", None))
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

    fn consumer_api(&self, server: &Server, t: &[&str], payload: &[u8]) -> serde_json::Value {
        let op = match t.first().copied() {
            Some(op) => op,
            None => return JsError::not_found(10000, "malformed consumer API subject").json(),
        };
        match op {
            // CONSUMER.CREATE.<stream>[.<name>[.<filter>]]
            // CONSUMER.DURABLE.CREATE.<stream>.<durable>
            "CREATE" | "DURABLE" => {
                let (stream_name, path_name, path_filter, legacy_durable) = if op == "DURABLE" {
                    // DURABLE.CREATE.<stream>.<durable>
                    if t.get(1).copied() != Some("CREATE") {
                        return JsError::bad_request(10003, "malformed durable create subject")
                            .json();
                    }
                    (
                        t.get(2).copied(),
                        t.get(3).copied(),
                        None,
                        t.get(3).copied().map(String::from),
                    )
                } else {
                    (
                        t.get(1).copied(),
                        t.get(2).copied(),
                        t.get(3).copied(),
                        None,
                    )
                };
                let Some(stream_name) = stream_name else {
                    return JsError::bad_request(10027, "stream name required").json();
                };
                let streams = self.streams.read().unwrap();
                let Some(stream) = streams.get(stream_name).cloned() else {
                    return JsError::not_found(10059, "stream not found").json();
                };
                drop(streams);

                // Resolve the effective consumer name: path token first,
                // then legacy durable, then the config body; generate an
                // ephemeral name only when none is given anywhere.
                let body_cfg: serde_json::Value = serde_json::from_slice(payload)
                    .ok()
                    .and_then(|req: serde_json::Value| req.get("config").cloned().or(Some(req)))
                    .unwrap_or(serde_json::json!({}));
                let cfg_name = body_cfg
                    .get("durable_name")
                    .and_then(|v| v.as_str())
                    .or_else(|| body_cfg.get("name").and_then(|v| v.as_str()))
                    .map(String::from);
                let effective_name = path_name
                    .map(String::from)
                    .or(legacy_durable.clone())
                    .or(cfg_name);

                // Idempotent create: return the existing consumer's info.
                if let Some(nm) = &effective_name {
                    if let Some(existing) = stream.consumers.read().unwrap().get(nm) {
                        let mut resp = existing.info_json(&stream);
                        resp["type"] =
                            serde_json::json!("io.nats.jetstream.api.v1.consumer_create_response");
                        return resp;
                    }
                }

                let name_hint = Some(effective_name.unwrap_or_else(|| {
                    format!(
                        "eph_{:x}{:x}",
                        now_ns(),
                        self.eph_counter.fetch_add(1, Ordering::Relaxed)
                    )
                }));
                match Consumer::create(
                    &stream,
                    name_hint,
                    path_filter.map(String::from),
                    legacy_durable,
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
        for name in &names {
            let stream = {
                let streams = self.streams.read().unwrap();
                streams.get(name).cloned()
            };
            let Some(stream) = stream else { continue };
            match stream.capture(subject, headers.unwrap_or(&[]), payload, ts) {
                Ok((seq, duplicate)) => {
                    if first_ack.is_none() {
                        first_ack = Some((name.clone(), Ok((seq, duplicate))));
                    }
                    // Duplicates are not re-stored, so consumers see nothing.
                    if !duplicate {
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
                    if first_ack.is_none() {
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
            // Ephemeral consumers idle beyond inactivity_threshold are
            // deleted (nats-py KV watch relies on this for cleanup).
            let expired: Vec<String> = consumers
                .iter()
                .filter(|c| c.is_inactive(now))
                .map(|c| c.name.clone())
                .collect();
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
                if !expired.contains(&c.name) {
                    c.tick(server, &s, now);
                }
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
