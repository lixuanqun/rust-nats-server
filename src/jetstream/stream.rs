//! JetStream streams: configuration, capture, retention and state.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use crate::jetstream::consumer::Consumer;
use crate::jetstream::rfc3339_nanos;
use crate::jetstream::store::{FileStore, MemStore, MsgStore};
use crate::server::Server;

pub struct Stream {
    pub name: String,
    /// Unix nanoseconds of stream creation (persisted across restarts).
    pub created_ns: u64,
    /// Canonical config JSON (request merged with defaults) — echoed
    /// verbatim in API responses.
    pub config: serde_json::Value,
    pub subjects: Vec<String>,
    pub max_msgs: i64,
    pub max_bytes: i64,
    pub max_msg_size: i64,
    /// Per-subject message cap (KV history depth); -1 = unlimited.
    pub max_msgs_per_subject: i64,
    /// Accept `Nats-Rollup` compaction headers (KV buckets set this).
    pub allow_rollup: bool,
    /// Message TTL in ns; 0 disables age-based eviction.
    pub max_age_ns: u64,
    /// De-duplication window in ns (0 = disabled). Publishes carrying a
    /// `Nats-Msg-Id` header seen again within the window are acked with
    /// `duplicate: true` and not re-stored (Go's duplicate_window).
    pub duplicate_window_ns: u64,
    /// Replica count: 1 = local capture only; >1 = a raft group of this
    /// many cluster nodes replicates every append (majority-acked).
    pub num_replicas: u64,
    /// msgId -> (seq, capture-time ns) for de-duplication, pruned lazily.
    dedup: Mutex<HashMap<String, (u64, u64)>>,
    pub store: Mutex<Box<dyn MsgStore>>,
    pub consumers: RwLock<HashMap<String, Arc<Consumer>>>,
    /// Stream directory (file storage only); holds config.json, msgs.log
    /// and consumers/<name>/config.json.
    pub dir: Option<PathBuf>,
    /// Highest raft log index already applied to this store (R>1 only).
    /// Persisted in `<dir>/raft-index` so crash-recovery replay of the
    /// raft journal cannot append the same message twice: the marker is
    /// written after each applied entry, and entries with
    /// `index <= last_raft_index` are skipped on replay.
    pub last_raft_index: AtomicU64,
}

/// JetStream API error, rendered as the Go-compatible error envelope.
#[derive(Debug)]
pub struct JsError {
    pub code: u16,
    pub err_code: u16,
    pub description: String,
}

impl JsError {
    pub fn bad_request(err_code: u16, description: &str) -> Self {
        Self {
            code: 400,
            err_code,
            description: description.to_string(),
        }
    }
    pub fn not_found(err_code: u16, description: &str) -> Self {
        Self {
            code: 404,
            err_code,
            description: description.to_string(),
        }
    }
    pub fn internal(description: String) -> Self {
        Self {
            code: 500,
            err_code: 10048,
            description,
        }
    }
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "io.nats.jetstream.api.v1.error",
            "error": {
                "code": self.code,
                "err_code": self.err_code,
                "description": self.description,
            }
        })
    }
}

impl Stream {
    /// Create a stream for STREAM.CREATE. Validates + applies defaults,
    /// opens (or replays) storage and persists config.json.
    pub fn create(
        name: &str,
        config: serde_json::Value,
        store_root: &Path,
    ) -> Result<Arc<Stream>, JsError> {
        let dir = Some(store_root.join("streams").join(name));
        let (config, created_ns) = Self::validate_and_default(name, config, true)?;
        let s = Self::build(name, config, dir, created_ns)?;
        s.persist_meta();
        Ok(s)
    }

    /// Create from a peer-synced config (cluster metadata sync): same as
    /// `create` but preserves the ORIGINAL creation timestamp and treats
    /// the config as already canonical (is_new=false defaults merge).
    pub fn create_synced(
        name: &str,
        config: serde_json::Value,
        created_ns: u64,
        store_root: &Path,
    ) -> Result<Arc<Stream>, JsError> {
        let dir = Some(store_root.join("streams").join(name));
        let (config, _) = Self::validate_and_default(name, config, false)?;
        let created = if created_ns > 0 {
            created_ns
        } else {
            crate::jetstream::now_ns()
        };
        let s = Self::build(name, config, dir, created)?;
        s.persist_meta();
        Ok(s)
    }

    /// Load a persisted stream at startup: `<dir>/config.json` + msgs.log.
    pub fn load(name: &str, dir: &Path) -> Result<Arc<Stream>, JsError> {
        let raw = std::fs::read(dir.join("config.json"))
            .map_err(|e| JsError::internal(format!("read config.json: {}", e)))?;
        let meta: serde_json::Value = serde_json::from_slice(&raw)
            .map_err(|e| JsError::internal(format!("parse config.json: {}", e)))?;
        let config = meta.get("config").cloned().unwrap_or(serde_json::json!({}));
        let created_ns = meta.get("created_ns").and_then(|v| v.as_u64()).unwrap_or(0);
        let (config, _) = Self::validate_and_default(name, config, false)?;
        let created = if created_ns > 0 {
            created_ns
        } else {
            crate::jetstream::now_ns()
        };
        Self::build(name, config, Some(dir.to_path_buf()), created)
    }

    /// Validate the client config and merge Go-server defaults.
    /// Returns (canonical config, created_ns for new streams).
    fn validate_and_default(
        name: &str,
        mut config: serde_json::Value,
        is_new: bool,
    ) -> Result<(serde_json::Value, u64), JsError> {
        // No dots allowed: stream names appear as single tokens in $JS.API
        // No dots: stream names appear as single tokens in $JS.API
        // subjects. Internal system streams ($MQTT_rmsgs — MQTT retained
        // messages, Go parity) are server-created; the client API rejects
        // '$'-prefixed names at the door (stream_api), so allowing the
        // prefix here only lets create_synced/load round-trip them.
        let system = name.starts_with("$MQTT_");
        if !system
            && (!name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                || name.is_empty())
        {
            return Err(JsError::bad_request(10027, "invalid stream name"));
        }
        let obj = config
            .as_object_mut()
            .ok_or_else(|| JsError::bad_request(10003, "stream config must be a JSON object"))?;
        obj.insert("name".into(), serde_json::json!(name));

        let subjects: Vec<String> = obj
            .get("subjects")
            .and_then(|s| s.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        if subjects.is_empty() {
            return Err(JsError::bad_request(
                10030,
                "stream needs at least one subject",
            ));
        }
        for s in &subjects {
            if !crate::sublist::subject_is_valid(s) {
                return Err(JsError::bad_request(10032, "invalid stream subject"));
            }
        }

        let storage = obj
            .get("storage")
            .and_then(|s| s.as_str())
            .unwrap_or("file")
            .to_string();
        if storage != "file" && storage != "memory" {
            return Err(JsError::bad_request(10036, "unsupported storage type"));
        }
        let retention = obj
            .get("retention")
            .and_then(|s| s.as_str())
            .unwrap_or("limits");
        if retention != "limits" {
            return Err(JsError {
                code: 501,
                err_code: 10034,
                description: format!("retention policy '{}' not supported in v0", retention),
            });
        }
        let replicas = obj
            .get("num_replicas")
            .and_then(|v| v.as_i64())
            .unwrap_or(1);
        // v0: R>1 runs a raft group per stream across the cluster's JS
        // nodes; membership is clamped to the nodes currently known.
        if !(1..=8).contains(&replicas) {
            return Err(JsError {
                code: 400,
                err_code: 10037,
                description: "num_replicas must be between 1 and 8".into(),
            });
        }

        // Fill Go-compatible defaults so responses round-trip through
        // official clients.
        let defaults = [
            ("retention", serde_json::json!("limits")),
            ("max_consumers", serde_json::json!(-1)),
            ("max_msgs", serde_json::json!(-1)),
            ("max_msgs_per_subject", serde_json::json!(-1)),
            ("max_bytes", serde_json::json!(-1)),
            ("max_age", serde_json::json!(0)),
            ("max_msg_size", serde_json::json!(-1)),
            ("storage", serde_json::json!(storage)),
            ("discard", serde_json::json!("old")),
            ("num_replicas", serde_json::json!(1)),
            ("duplicate_window", serde_json::json!(0)),
            ("sealed", serde_json::json!(false)),
            ("deny_delete", serde_json::json!(false)),
            ("deny_purge", serde_json::json!(false)),
            ("allow_rollup_hdrs", serde_json::json!(false)),
        ];
        for (k, v) in defaults {
            if !obj.contains_key(k) {
                obj.insert(k.into(), v);
            }
        }
        let created_ns = if is_new {
            crate::jetstream::now_ns()
        } else {
            0
        };
        Ok((config, created_ns))
    }

    /// Build the in-memory Stream object and open its store.
    fn build(
        name: &str,
        config: serde_json::Value,
        dir: Option<PathBuf>,
        created_ns: u64,
    ) -> Result<Arc<Stream>, JsError> {
        let get_i64 = |k: &str, dflt: i64| config.get(k).and_then(|v| v.as_i64()).unwrap_or(dflt);
        let max_msgs = get_i64("max_msgs", -1);
        let max_bytes = get_i64("max_bytes", -1);
        let max_msg_size = get_i64("max_msg_size", -1);
        let max_msgs_per_subject = get_i64("max_msgs_per_subject", -1);
        let allow_rollup = config
            .get("allow_rollup_hdrs")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let max_age_ns = config.get("max_age").and_then(|v| v.as_u64()).unwrap_or(0);
        let duplicate_window_ns = config
            .get("duplicate_window")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let num_replicas = config
            .get("num_replicas")
            .and_then(|v| v.as_u64())
            .unwrap_or(1)
            .max(1);
        let subjects: Vec<String> = config
            .get("subjects")
            .and_then(|s| s.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        let storage = config
            .get("storage")
            .and_then(|s| s.as_str())
            .unwrap_or("file");
        let store: Box<dyn MsgStore> = match (storage, &dir) {
            ("file", Some(d)) => Box::new(
                FileStore::open(d).map_err(|e| JsError::internal(format!("store open: {}", e)))?,
            ),
            _ => Box::new(MemStore::new()),
        };

        // Raft apply marker (R>1 replicas): the highest log index already
        // folded into the store, used to skip crash-recovery replays.
        let last_raft_index = dir
            .as_ref()
            .and_then(|d| std::fs::read(d.join("raft-index")).ok())
            .and_then(|b| b.try_into().ok())
            .map(u64::from_le_bytes)
            .unwrap_or(0);

        Ok(Arc::new(Stream {
            name: name.to_string(),
            created_ns,
            config,
            subjects,
            max_msgs,
            max_bytes,
            max_msg_size,
            max_msgs_per_subject,
            allow_rollup,
            max_age_ns,
            duplicate_window_ns,
            num_replicas,
            dedup: Mutex::new(HashMap::new()),
            store: Mutex::new(store),
            consumers: RwLock::new(HashMap::new()),
            dir,
            last_raft_index: AtomicU64::new(last_raft_index),
        }))
    }

    fn persist_meta(&self) {
        if let Some(d) = &self.dir {
            let _ = std::fs::create_dir_all(d);
            let meta = serde_json::json!({ "config": self.config, "created_ns": self.created_ns });
            if let Ok(bytes) = serde_json::to_vec_pretty(&meta) {
                let _ = std::fs::write(d.join("config.json"), bytes);
            }
        }
    }

    /// Capture one published message; returns (assigned stream sequence,
    /// is_duplicate). A `Nats-Msg-Id` seen again within `duplicate_window`
    /// yields the original seq with is_duplicate=true and is NOT re-stored
    /// (Go's de-duplication; the PubAck carries "duplicate": true).
    pub fn capture(
        &self,
        subject: &str,
        headers: &[u8],
        body: &[u8],
        ts_ns: u64,
    ) -> Result<(u64, bool), JsError> {
        if let Some(dup) = self.validate_capture(subject, headers, body, ts_ns)? {
            return Ok(dup);
        }
        Ok((self.append_committed(subject, headers, body, ts_ns), false))
    }

    /// Pre-append validation, shared by the R1 path and the raft LEADER
    /// before proposing: size cap, de-dup window hit (returns the original
    /// seq with duplicate=true), and conditional-publish gates.
    /// `Ok(None)` means "clear to append".
    pub fn validate_capture(
        &self,
        subject: &str,
        headers: &[u8],
        body: &[u8],
        ts_ns: u64,
    ) -> Result<Option<(u64, bool)>, JsError> {
        if self.max_msg_size > 0 && body.len() as i64 > self.max_msg_size {
            return Err(JsError {
                code: 400,
                err_code: 10054,
                description: "message size exceeds max_msg_size".into(),
            });
        }
        let msg_id = if self.duplicate_window_ns > 0 {
            header_value(headers, "Nats-Msg-Id")
        } else {
            None
        };
        let mut store = self.store.lock().unwrap();
        // De-dup check first: lock order is always store -> dedup.
        if let Some(id) = &msg_id {
            let mut dedup = self.dedup.lock().unwrap();
            let cutoff = ts_ns.saturating_sub(self.duplicate_window_ns);
            dedup.retain(|_, (_, t)| *t >= cutoff);
            if let Some((seq, _)) = dedup.get(id) {
                return Ok(Some((*seq, true)));
            }
        }
        // Conditional publishes (Go parity, KV create/update semantics):
        // expected-sequence headers must match current store state or the
        // publish is rejected with 10071 "wrong last sequence: <current>".
        if let Some(v) = header_value(headers, "Nats-Expected-Last-Sequence") {
            let expected: u64 = v.parse().unwrap_or(u64::MAX);
            let current = store.last_seq();
            if expected != current {
                return Err(wrong_last_seq(current));
            }
        }
        if let Some(v) = header_value(headers, "Nats-Expected-Last-Subject-Sequence") {
            let check_subj = header_value(headers, "Nats-Expected-Last-Subject-Sequence-Subject")
                .unwrap_or_else(|| subject.to_string());
            let expected: u64 = v.parse().unwrap_or(u64::MAX);
            let current = store
                .last_for_subject(&check_subj)
                .map(|m| m.seq)
                .unwrap_or(0);
            if expected != current {
                return Err(wrong_last_seq(current));
            }
        }
        Ok(None)
    }

    /// Append an already-validated message and run retention. This is the
    /// deterministic apply step: R1 calls it after validate_capture, and
    /// every raft replica calls it from the state machine in commit order
    /// (so all stores converge with identical sequences).
    pub fn append_committed(&self, subject: &str, headers: &[u8], body: &[u8], ts_ns: u64) -> u64 {
        let msg_id = if self.duplicate_window_ns > 0 {
            header_value(headers, "Nats-Msg-Id")
        } else {
            None
        };
        let mut store = self.store.lock().unwrap();
        let seq = store.append(subject, headers, body, ts_ns);
        // Retention: evict oldest beyond limits (soft delete).
        while self.max_msgs > 0 && store.count() as i64 > self.max_msgs {
            store.drop_first();
        }
        while self.max_bytes > 0 && store.bytes() as i64 > self.max_bytes {
            store.drop_first();
        }
        // Age retention: evict messages older than max_age relative to now.
        if self.max_age_ns > 0 {
            let cutoff = ts_ns.saturating_sub(self.max_age_ns);
            while store.count() > 0 && store.first_ts() < cutoff {
                store.drop_first();
            }
        }
        // Per-subject retention (KV history): keep only the newest N per
        // subject by dropping this subject's oldest beyond the cap.
        if self.max_msgs_per_subject > 0 {
            while store.count_for_subject(subject) as i64 > self.max_msgs_per_subject {
                if !store.drop_oldest_for_subject(subject) {
                    break;
                }
            }
        }
        // Rollup compaction (KV delete/purge tombstones): "sub" keeps only
        // this newest message per subject, "all" keeps only this message.
        // Requires allow_rollup_hdrs (KV buckets set it); otherwise the
        // header is ignored and the message is stored as-is.
        if self.allow_rollup {
            match rollup_scope(headers).as_deref() {
                Some("all") => {
                    while store.count() > 1 {
                        store.drop_first();
                    }
                }
                Some(_) => {
                    while store.count_for_subject(subject) > 1 {
                        if !store.drop_oldest_for_subject(subject) {
                            break;
                        }
                    }
                }
                None => {}
            }
        }
        // Record the msgId for future de-duplication within the window.
        if let Some(id) = msg_id {
            self.dedup.lock().unwrap().insert(id, (seq, ts_ns));
        }
        seq
    }

    /// Apply one raft-committed append (R>1 replicas). Exactly-once even
    /// across crash recovery: entries whose log index is already covered
    /// by the persisted `raft-index` marker are skipped (their store
    /// append happened before the crash), otherwise the message is
    /// appended and the marker advances.
    pub fn apply_raft_entry(
        &self,
        index: u64,
        subject: &str,
        headers: &[u8],
        body: &[u8],
        ts_ns: u64,
    ) -> u64 {
        if index <= self.last_raft_index.load(Ordering::Relaxed) {
            return self.store.lock().unwrap().last_seq();
        }
        let seq = self.append_committed(subject, headers, body, ts_ns);
        self.last_raft_index.store(index, Ordering::Relaxed);
        if let Some(d) = &self.dir {
            let _ = std::fs::write(d.join("raft-index"), index.to_le_bytes());
        }
        seq
    }

    /// Evict messages older than `max_age` (periodic sweep from the server
    /// timer, so idle streams also age out). Returns the number dropped.
    pub fn sweep_expired(&self, now_ns: u64) -> u64 {
        if self.max_age_ns == 0 {
            return 0;
        }
        let cutoff = now_ns.saturating_sub(self.max_age_ns);
        let mut store = self.store.lock().unwrap();
        let mut dropped = 0;
        while store.count() > 0 && store.first_ts() < cutoff {
            store.drop_first();
            dropped += 1;
        }
        dropped
    }

    /// Filtered purge (Go's STREAM.PURGE request body): drop messages
    /// matching `filter` (wildcard-aware; None = all subjects) with
    /// seq < `up_to` (None = no bound), keeping the newest `keep` matches.
    /// Returns the number purged. KV's purge_deletes relies on this —
    /// without filter support it would wipe entire buckets.
    pub fn purge_filtered(&self, filter: Option<&str>, keep: u64, up_to: Option<u64>) -> u64 {
        use crate::sublist::subject_matches;
        let mut store = self.store.lock().unwrap();
        // Collect matching live sequences ascending (bounded by up_to).
        let mut matching: Vec<u64> = Vec::new();
        let _ = store.for_each_from(1, &mut |m| {
            if let Some(up) = up_to {
                if m.seq >= up {
                    return false;
                }
            }
            let matches = filter
                .map(|p| subject_matches(p, &m.subject))
                .unwrap_or(true);
            if matches {
                matching.push(m.seq);
            }
            true
        });
        // Keep the newest `keep` matches; drop the rest.
        let n = matching.len();
        let to_drop = n.saturating_sub(keep as usize);
        let mut purged = 0u64;
        for &s in matching.iter().take(to_drop) {
            if store.drop_seq(s) {
                purged += 1;
            }
        }
        purged
    }

    /// Resolve a get selector: `seq` (exact), `next_by_subj` (oldest live
    /// match at/after seq), or `last_by_subj` (newest for a subject).
    fn resolve_get(
        &self,
        seq: u64,
        last_for: Option<&str>,
        next_for: Option<&str>,
    ) -> Option<crate::jetstream::store::StoredMsg> {
        use crate::jetstream::store::StoredMsg;
        let mut store = self.store.lock().unwrap();
        if let Some(nf) = next_for {
            let start = if seq > 0 { seq } else { store.first_seq() };
            let mut hit: Option<StoredMsg> = None;
            let _ = store.for_each_from(start, &mut |m| {
                if m.subject == nf {
                    hit = Some(m);
                    false
                } else {
                    true
                }
            });
            hit
        } else if seq > 0 {
            store.get(seq)
        } else if let Some(lf) = last_for {
            store.last_for_subject(lf)
        } else {
            None
        }
    }

    /// JSON envelope for `$JS.API.STREAM.MSG.GET.<stream>` (Go's
    /// stream_msg_get_response): base64 data/hdrs, 404/10037 on a miss.
    /// This is the non-direct form nats-py uses when allow_direct is off.
    pub fn get_msg_json(&self, payload: &[u8]) -> serde_json::Value {
        use base64::Engine;
        let req: serde_json::Value = if payload.is_empty() {
            serde_json::json!({})
        } else {
            match serde_json::from_slice(payload) {
                Ok(v) => v,
                Err(e) => {
                    return JsError::bad_request(10003, &format!("bad request json: {}", e)).json()
                }
            }
        };
        let seq = req.get("seq").and_then(|v| v.as_u64()).unwrap_or(0);
        let last_for = req.get("last_by_subj").and_then(|v| v.as_str());
        let next_for = req.get("next_by_subj").and_then(|v| v.as_str());
        let Some(m) = self.resolve_get(seq, last_for, next_for) else {
            return JsError {
                code: 404,
                err_code: 10037,
                description: "no message found".into(),
            }
            .json();
        };
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut message = serde_json::json!({
            "subject": m.subject,
            "seq": m.seq,
            "time": crate::jetstream::rfc3339_nanos(m.ts_ns),
        });
        if !m.headers.is_empty() {
            message["hdrs"] = serde_json::json!(b64.encode(&m.headers));
        }
        if !m.body.is_empty() {
            message["data"] = serde_json::json!(b64.encode(&m.body));
        }
        serde_json::json!({
            "type": "io.nats.jetstream.api.v1.stream_msg_get_response",
            "message": message,
        })
    }

    /// Handle `$JS.API.DIRECT.GET.<stream>[.<subject>]`: fetch a single
    /// stored message straight from the store (no consumer), replying with
    /// the message plus `Nats-Stream/Subject/Sequence/Time-Stamp` headers
    /// (Go's direct-get `dg` format). Selectors: `seq` (exact),
    /// `last_by_subj` (newest for a subject, also from the API path
    /// suffix), `next_by_subj` (oldest live match at/after `seq`). A miss
    /// yields a `404 Message Not Found` status frame — the exact shape
    /// nats-py's KV turns into KeyNotFoundError.
    pub fn direct_get(
        &self,
        server: &Server,
        reply: &str,
        path_subject: Option<&str>,
        payload: &[u8],
    ) {
        let req: serde_json::Value = if payload.is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_slice(payload).unwrap_or(serde_json::json!({}))
        };
        let seq = req.get("seq").and_then(|v| v.as_u64()).unwrap_or(0);
        let last_for = req
            .get("last_by_subj")
            .and_then(|v| v.as_str())
            .or(path_subject);
        let next_for = req.get("next_by_subj").and_then(|v| v.as_str());

        let Some(m) = self.resolve_get(seq, last_for, next_for) else {
            crate::jetstream::consumer::send_status(server, reply, 404, "Message Not Found", None);
            return;
        };

        // Merge any stored headers with the direct-get metadata (Go keeps
        // the message's own headers and appends Nats-* fields).
        let stored = String::from_utf8_lossy(&m.headers);
        let after_status = stored
            .strip_prefix("NATS/1.0")
            .and_then(|s| s.find("\r\n").map(|i| &s[i + 2..]))
            .unwrap_or("");
        let stored_fields = after_status.trim_end_matches("\r\n");
        let mut hdrs = String::from("NATS/1.0\r\n");
        if !stored_fields.is_empty() {
            hdrs.push_str(stored_fields);
            hdrs.push_str("\r\n");
        }
        hdrs.push_str(&format!("Nats-Stream: {}\r\n", self.name));
        hdrs.push_str(&format!("Nats-Subject: {}\r\n", m.subject));
        hdrs.push_str(&format!("Nats-Sequence: {}\r\n", m.seq));
        hdrs.push_str(&format!("Nats-Time-Stamp: {}\r\n", rfc3339_nanos(m.ts_ns)));
        hdrs.push_str("\r\n");

        server.deliver_internal(
            crate::opts::GLOBAL_ACCOUNT,
            reply,
            None,
            Some(hdrs.as_bytes()),
            &m.body,
        );
    }

    pub fn state_json(&self) -> serde_json::Value {
        let store = self.store.lock().unwrap();
        serde_json::json!({
            "messages": store.count(),
            "bytes": store.bytes(),
            "first_seq": store.first_seq(),
            "first_ts": crate::jetstream::rfc3339_nanos(store.first_ts()),
            "last_seq": store.last_seq(),
            "last_ts": crate::jetstream::rfc3339_nanos(store.last_ts()),
            "consumer_count": self.consumers.read().unwrap().len(),
            "num_deleted": 0,
        })
    }

    /// StreamInfo envelope; `did_create` is set for create responses.
    pub fn info_json(&self, resp_type: &str, did_create: Option<bool>) -> serde_json::Value {
        let mut v = serde_json::json!({
            "type": resp_type,
            "config": self.config,
            "state": self.state_json(),
            "created": crate::jetstream::rfc3339_nanos(self.created_ns),
            "ts": crate::jetstream::rfc3339_nanos(crate::jetstream::now_ns()),
        });
        if let Some(dc) = did_create {
            v["did_create"] = serde_json::json!(dc);
        }
        v
    }

    /// Delete the stream's on-disk directory (file storage).
    pub fn destroy_files(&self) {
        if let Some(d) = &self.dir {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

/// First value of a header field (case-insensitive name, exact match).
fn header_value(headers: &[u8], name: &str) -> Option<String> {
    if headers.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(headers);
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

/// Extract the `Nats-Rollup` header value ("sub" or "all"), if present.
fn rollup_scope(headers: &[u8]) -> Option<String> {
    let v = header_value(headers, "Nats-Rollup")?.to_ascii_lowercase();
    (v == "sub" || v == "all").then_some(v)
}

/// Go's JSStreamWrongLastSequenceErrF (400 / 10071).
fn wrong_last_seq(current: u64) -> JsError {
    JsError {
        code: 400,
        err_code: 10071,
        description: format!("wrong last sequence: {}", current),
    }
}
