//! JetStream consumers: pull fetch (MSG.NEXT), push delivery, ack
//! processing, waiting pull requests with expiry/heartbeats, and
//! ConsumerInfo reporting.
//!
//! v0 scope: explicit or none ack policy, deliver policies
//! all/last/new/by_start_sequence/last_per_subject. Push consumers deliver
//! proactively to `deliver_subject` with `idle_heartbeat` status frames,
//! queue-group fan-out via the client's SUB, and optional `flow_control`
//! byte-window pacing (Go's FC protocol: `NATS/1.0 100 FlowControl
//! Request` frames with `$JS.FC.*` reply subjects, 2 MiB slow-start
//! window doubling up to 32 MiB).
//! Redelivery: in-flight messages expire after `ack_wait` and are offered
//! again (to parked pull requests / push subjects via the timer, or on the
//! next fetch); `-NAK` makes a message immediately eligible (optionally
//! postponed by `-NAK {"delay": <ns>}`), `+WPI` extends the deadline, and
//! attempts are capped by `max_deliver` (exceeded messages are dropped,
//! floor advances).

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::jetstream::store::StoredMsg;
use crate::jetstream::stream::{JsError, Stream};
use crate::jetstream::{now_ns, rfc3339_nanos};
use crate::opts::GLOBAL_ACCOUNT;
use crate::server::Server;
use crate::sublist::{subject_is_valid, subject_matches};

/// One outstanding pull request (MSG.NEXT with batch/expires).
#[derive(Debug)]
pub struct Pull {
    pub remaining: u64,
    pub deliver: String,
    /// Unix ns deadline from the request's `expires`; None = server default.
    pub deadline_ns: Option<u64>,
    pub no_wait: bool,
    /// Idle heartbeat interval (ns), if requested.
    pub hb_ns: Option<u64>,
    pub next_hb_ns: Option<u64>,
    pub delivered_any: bool,
}

#[derive(Debug)]
pub struct CState {
    /// Next stream sequence to consider for delivery.
    pub next_seq: u64,
    /// Total deliveries made (consumer sequence).
    pub consumer_seq: u64,
    /// Stream-sequence ack floor.
    pub ack_floor: u64,
    /// stream_seq -> in-flight delivery state, awaiting ack.
    pub pending: HashMap<u64, Pending>,
    /// Stream sequence of the most recent delivery (incl. redeliveries);
    /// reported as ConsumerInfo "delivered".
    pub delivered_sseq: u64,
    /// `last_per_subject` initial backfill: newest-per-subject sequences
    /// to deliver (stream order) before continuing from `next_seq`.
    pub initial_seqs: VecDeque<u64>,
    /// Push mode: when the next idle heartbeat is due (Unix ns).
    pub push_hb_due_ns: Option<u64>,
    /// Flow control (push consumers): delivered bytes not yet released by
    /// an FC reply, current window, and the outstanding FC reply subject
    /// with its pbytes snapshot (Go: pbytes / maxpb / fcid / fcsz).
    pub pbytes: u64,
    pub fc_max_pb: u64,
    pub fc_id: Option<String>,
    pub fc_sz: u64,
    /// Last delivery activity (Unix ns) — drives inactivity_threshold.
    pub last_active_ns: u64,
    pub waiting: VecDeque<Pull>,
}

/// In-flight state for a single delivered message awaiting its ack.
#[derive(Debug, Clone, Copy)]
pub struct Pending {
    /// Delivery attempt count (1 on first delivery).
    pub ndeliv: u64,
    /// Unix ns at/after which the message is eligible for redelivery
    /// (delivery time + ack_wait; a NAK resets it to now + delay).
    pub due_ns: u64,
}

pub struct Consumer {
    pub stream_name: String,
    pub name: String,
    pub durable: bool,
    pub created_ns: u64,
    /// Canonical config JSON, echoed in responses.
    pub config: serde_json::Value,
    pub filter: Option<String>,
    pub ack_none: bool,
    /// Acknowledgement window: an in-flight message not acked within this
    /// many ns becomes eligible for redelivery.
    pub ack_wait_ns: u64,
    /// Delivery-attempt cap; None = unlimited (config max_deliver <= 0).
    pub max_deliver: Option<u64>,
    /// Maximum simultaneous unacked (in-flight) messages.
    pub max_ack_pending: usize,
    /// Push mode: proactive delivery destination; None = pull consumer.
    pub deliver_subject: Option<String>,
    /// Queue group name for push delivery (fan-out happens through the
    /// clients' queue SUBs on the deliver subject; stored for reporting).
    pub deliver_group: Option<String>,
    /// Push idle-heartbeat interval (ns), when configured.
    pub hb_ns: Option<u64>,
    /// Push flow control: pace delivery by outstanding bytes and require
    /// the client to answer `NATS/1.0 100 FlowControl Request` frames.
    pub flow_control: bool,
    /// Ephemeral auto-cleanup: deleted after this many ns without any
    /// delivery activity (0 = never). nats-py's KV watch sets 5 minutes;
    /// without it every watcher leaks an ephemeral consumer forever.
    pub inactivity_ns: u64,
    pub state: Mutex<CState>,
    /// `<stream dir>/consumers/<name>` for durables; None for ephemerals.
    pub dir: Option<PathBuf>,
}

impl Consumer {
    /// Push consumers deliver proactively; pull consumers answer MSG.NEXT.
    pub fn is_push(&self) -> bool {
        self.deliver_subject.is_some()
    }

    /// True when an ephemeral consumer has seen no delivery activity for
    /// `inactivity_threshold` (Go deletes it; durables never expire).
    pub fn is_inactive(&self, now_ns: u64) -> bool {
        if self.durable || self.inactivity_ns == 0 {
            return false;
        }
        let st = self.state.lock().unwrap();
        now_ns.saturating_sub(st.last_active_ns) >= self.inactivity_ns
    }

    /// Wildcard subject receiving this consumer's flow-control replies
    /// (Go's internal `$JS.FC.<stream>.<consumer>.*` subscription).
    pub fn fc_subject(&self) -> String {
        format!("$JS.FC.{}.{}.*", self.stream_name, self.name)
    }
}

/// Go's JsFlowControlMaxPending: hard cap on un-released delivered bytes.
const FC_MAX_PENDING_BYTES: u64 = 32 * 1024 * 1024;
/// Go starts the window at limit/16 and doubles it per FC reply.
const FC_WINDOW_START: u64 = FC_MAX_PENDING_BYTES / 16;

/// Resolve the redelivery knobs from a canonicalized consumer config.
fn config_knobs(config: &serde_json::Value) -> (u64, Option<u64>, usize) {
    let ack_wait_ns = config
        .get("ack_wait")
        .and_then(|v| v.as_u64())
        .filter(|n| *n > 0)
        .unwrap_or(30_000_000_000);
    let max_deliver = config
        .get("max_deliver")
        .and_then(|v| v.as_i64())
        .filter(|n| *n > 0)
        .map(|n| n as u64);
    let max_ack_pending = config
        .get("max_ack_pending")
        .and_then(|v| v.as_u64())
        .filter(|n| *n > 0)
        .unwrap_or(1000) as usize;
    (ack_wait_ns, max_deliver, max_ack_pending)
}

/// Default lingering-request lifetime when MSG.NEXT carries no expires.
const DEFAULT_PULL_EXPIRES_NS: u64 = 30_000_000_000;

impl Consumer {
    /// Create a consumer. `path_name`/`path_filter` come from the API
    /// subject tokens (CONSUMER.CREATE.<stream>.<name>.<filter>).
    pub fn create(
        stream: &Stream,
        path_name: Option<String>,
        path_filter: Option<String>,
        durable_from_legacy: Option<String>,
        body: &[u8],
    ) -> Result<Arc<Consumer>, JsError> {
        let req: serde_json::Value = if body.is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_slice(body)
                .map_err(|e| JsError::bad_request(10003, &format!("bad request json: {}", e)))?
        };
        // nats-py sends {"stream_name": ..., "config": {...}}; also accept
        // a bare config object.
        let mut config = req.get("config").cloned().unwrap_or_else(|| req.clone());
        if !config.is_object() {
            config = serde_json::json!({});
        }

        let durable_name = durable_from_legacy.clone().or_else(|| {
            config
                .get("durable_name")
                .and_then(|v| v.as_str())
                .map(String::from)
        });
        let name = path_name
            .or_else(|| {
                config
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(String::from)
            })
            .or_else(|| durable_name.clone())
            .ok_or_else(|| JsError::bad_request(10013, "consumer name required"))?;
        // No dots: consumer names appear as single tokens in $JS.API and
        // $JS.ACK subjects.
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(JsError::bad_request(10013, "invalid consumer name"));
        }

        // Push mode: deliver_subject present (empty string = pull).
        let deliver_subject = config
            .get("deliver_subject")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from);
        if let Some(ds) = &deliver_subject {
            // Go: subjectIsLiteral -> 10079, IsValidSubject/reserved -> 10112.
            if ds.contains('*') || ds.contains('>') {
                return Err(JsError {
                    code: 400,
                    err_code: 10079,
                    description: "consumer deliver subject has wildcards".into(),
                });
            }
            if !subject_is_valid(ds) || ds.starts_with("$JS.") {
                return Err(JsError {
                    code: 400,
                    err_code: 10112,
                    description: "invalid push consumer deliver subject".into(),
                });
            }
        }
        let deliver_group = config
            .get("deliver_group")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from);
        let hb_ns = config
            .get("idle_heartbeat")
            .and_then(|v| v.as_u64())
            .filter(|n| *n > 0);

        // Path filter wins, then config filter_subject / filter_subjects[0].
        let filter = path_filter.or_else(|| {
            config
                .get("filter_subject")
                .and_then(|v| v.as_str())
                .map(String::from)
                .or_else(|| {
                    config
                        .get("filter_subjects")
                        .and_then(|v| v.as_array())
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                        .map(String::from)
                })
        });

        {
            let obj = config.as_object_mut().unwrap();
            obj.insert("name".into(), serde_json::json!(name));
            if let Some(d) = &durable_name {
                obj.insert("durable_name".into(), serde_json::json!(d));
            }
            if let Some(f) = &filter {
                obj.insert("filter_subject".into(), serde_json::json!(f));
            }
            let defaults = [
                ("deliver_policy", serde_json::json!("all")),
                ("ack_policy", serde_json::json!("explicit")),
                ("replay_policy", serde_json::json!("instant")),
                ("max_deliver", serde_json::json!(-1)),
                ("ack_wait", serde_json::json!(30_000_000_000i64)),
                ("max_ack_pending", serde_json::json!(1000)),
                ("num_replicas", serde_json::json!(1)),
            ];
            for (k, v) in defaults {
                if !obj.contains_key(k) {
                    obj.insert(k.into(), v);
                }
            }
        }

        let deliver_policy = config
            .get("deliver_policy")
            .and_then(|v| v.as_str())
            .unwrap_or("all")
            .to_string();
        let opt_start_seq = config.get("opt_start_seq").and_then(|v| v.as_u64());
        let ack_policy = config
            .get("ack_policy")
            .and_then(|v| v.as_str())
            .unwrap_or("explicit")
            .to_string();

        // Resolve the starting stream sequence. `last_per_subject` also
        // computes its initial backfill set: the newest message of every
        // filter-matching subject, delivered before the consumer continues
        // from last_seq + 1 (Go's DeliverLastPerSubjectPolicy).
        let (next_seq, initial_seqs) = {
            let mut store = stream.store.lock().unwrap();
            let (first, last, count) = (store.first_seq(), store.last_seq(), store.count());
            match deliver_policy.as_str() {
                "all" => (if count > 0 { first } else { last + 1 }, VecDeque::new()),
                "last" => (if count > 0 { last } else { last + 1 }, VecDeque::new()),
                "new" => (last + 1, VecDeque::new()),
                "by_start_sequence" => (opt_start_seq.unwrap_or(1).max(1), VecDeque::new()),
                "last_per_subject" => {
                    let mut last_per: HashMap<String, u64> = HashMap::new();
                    if count > 0 {
                        let f = filter.clone();
                        let _ = store.for_each_from(first, &mut |m| {
                            let matches = f
                                .as_ref()
                                .map(|pat| subject_matches(pat, &m.subject))
                                .unwrap_or(true);
                            if matches {
                                let e = last_per.entry(m.subject).or_insert(0);
                                if m.seq > *e {
                                    *e = m.seq;
                                }
                            }
                            true
                        });
                    }
                    let mut seqs: Vec<u64> = last_per.into_values().collect();
                    seqs.sort_unstable();
                    (last + 1, VecDeque::from(seqs))
                }
                other => {
                    return Err(JsError {
                        code: 501,
                        err_code: 10021,
                        description: format!("deliver policy '{}' not supported in v0", other),
                    })
                }
            }
        };

        let durable = durable_name.is_some();
        let dir = match (&stream.dir, durable) {
            (Some(d), true) => Some(d.join("consumers").join(&name)),
            _ => None,
        };
        let (ack_wait_ns, max_deliver, max_ack_pending) = config_knobs(&config);
        // Flow control only applies to push consumers (Go rejects the
        // combination on pull; we simply ignore the flag there).
        let flow_control = deliver_subject.is_some()
            && config
                .get("flow_control")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        let inactivity_ns = config
            .get("inactivity_threshold")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let created_ns = now_ns();
        let c = Arc::new(Consumer {
            stream_name: stream.name.clone(),
            name,
            durable,
            created_ns,
            config,
            filter,
            ack_none: ack_policy == "none",
            ack_wait_ns,
            max_deliver,
            max_ack_pending,
            deliver_subject,
            deliver_group,
            hb_ns,
            flow_control,
            inactivity_ns,
            state: Mutex::new(CState {
                next_seq,
                consumer_seq: 0,
                ack_floor: next_seq.saturating_sub(1),
                pending: HashMap::new(),
                delivered_sseq: next_seq.saturating_sub(1),
                initial_seqs,
                push_hb_due_ns: None,
                pbytes: 0,
                fc_max_pb: if flow_control { FC_WINDOW_START } else { 0 },
                fc_id: None,
                fc_sz: 0,
                last_active_ns: created_ns,
                waiting: VecDeque::new(),
            }),
            dir,
        });
        c.persist(&c.state.lock().unwrap());
        Ok(c)
    }

    /// Load a persisted durable consumer (startup replay).
    pub fn load(stream: &Stream, name: &str, dir: &Path) -> Result<Arc<Consumer>, JsError> {
        let raw = std::fs::read(dir.join("config.json"))
            .map_err(|e| JsError::internal(format!("read consumer config: {}", e)))?;
        let meta: serde_json::Value = serde_json::from_slice(&raw)
            .map_err(|e| JsError::internal(format!("parse consumer config: {}", e)))?;
        let config = meta.get("config").cloned().unwrap_or(serde_json::json!({}));
        let created_ns = meta.get("created_ns").and_then(|v| v.as_u64()).unwrap_or(0);
        let filter = config
            .get("filter_subject")
            .and_then(|v| v.as_str())
            .map(String::from);
        let ack_none = config
            .get("ack_policy")
            .and_then(|v| v.as_str())
            .unwrap_or("explicit")
            == "none";
        let (ack_wait_ns, max_deliver, max_ack_pending) = config_knobs(&config);
        let deliver_subject = config
            .get("deliver_subject")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from);
        let deliver_group = config
            .get("deliver_group")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from);
        let hb_ns = config
            .get("idle_heartbeat")
            .and_then(|v| v.as_u64())
            .filter(|n| *n > 0);
        let flow_control = deliver_subject.is_some()
            && config
                .get("flow_control")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        let inactivity_ns = config
            .get("inactivity_threshold")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let st = meta.get("state").cloned().unwrap_or(serde_json::json!({}));
        let next_seq = st.get("next_seq").and_then(|v| v.as_u64()).unwrap_or(1);
        let consumer_seq = st.get("consumer_seq").and_then(|v| v.as_u64()).unwrap_or(0);
        let ack_floor = st
            .get("ack_floor")
            .and_then(|v| v.as_u64())
            .unwrap_or(next_seq.saturating_sub(1));
        let delivered_sseq = st
            .get("delivered_sseq")
            .and_then(|v| v.as_u64())
            .unwrap_or(next_seq.saturating_sub(1));
        let initial_seqs: VecDeque<u64> = st
            .get("initial_seqs")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_u64()).collect())
            .unwrap_or_default();
        // Restore in-flight deliveries: {"<sseq>": [ndeliv, due_ns], ...}.
        // Entries whose deadline passed while the server was down become
        // eligible for redelivery immediately, like the Go server.
        let mut pending = HashMap::new();
        if let Some(obj) = st.get("pending").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                let (Ok(sseq), Some(arr)) = (k.parse::<u64>(), v.as_array()) else {
                    continue;
                };
                if arr.len() == 2 {
                    pending.insert(
                        sseq,
                        Pending {
                            ndeliv: arr[0].as_u64().unwrap_or(1).max(1),
                            due_ns: arr[1].as_u64().unwrap_or(0),
                        },
                    );
                }
            }
        }
        let _ = stream;
        Ok(Arc::new(Consumer {
            stream_name: stream.name.clone(),
            name: name.to_string(),
            durable: true,
            created_ns,
            config,
            filter,
            ack_none,
            ack_wait_ns,
            max_deliver,
            max_ack_pending,
            deliver_subject,
            deliver_group,
            hb_ns,
            flow_control,
            inactivity_ns,
            state: Mutex::new(CState {
                next_seq,
                consumer_seq,
                ack_floor,
                pending,
                delivered_sseq,
                initial_seqs,
                push_hb_due_ns: None,
                // Flow-control state is transient: reset on restart (the
                // window slow-starts again), matching Go's in-memory pbytes.
                pbytes: 0,
                fc_max_pb: if flow_control { FC_WINDOW_START } else { 0 },
                fc_id: None,
                fc_sz: 0,
                last_active_ns: now_ns(),
                waiting: VecDeque::new(),
            }),
            dir: Some(dir.to_path_buf()),
        }))
    }

    fn persist(&self, st: &CState) {
        if let Some(dir) = &self.dir {
            let _ = std::fs::create_dir_all(dir);
            let pending: serde_json::Map<String, serde_json::Value> = st
                .pending
                .iter()
                .map(|(k, p)| (k.to_string(), serde_json::json!([p.ndeliv, p.due_ns])))
                .collect();
            let meta = serde_json::json!({
                "config": self.config,
                "created_ns": self.created_ns,
                "state": {
                    "next_seq": st.next_seq,
                    "consumer_seq": st.consumer_seq,
                    "ack_floor": st.ack_floor,
                    "delivered_sseq": st.delivered_sseq,
                    "initial_seqs": st.initial_seqs,
                    "pending": pending,
                }
            });
            if let Ok(bytes) = serde_json::to_vec(&meta) {
                let _ = std::fs::write(dir.join("config.json"), bytes);
            }
        }
    }

    /// Handle CONSUMER.MSG.NEXT: serve what's available now, then either
    /// finish (no_wait) or park the request (expires / heartbeats).
    pub fn pull(&self, server: &Server, stream: &Stream, payload: &[u8], reply: &str) {
        let req: serde_json::Value =
            serde_json::from_slice(payload).unwrap_or(serde_json::json!({}));
        let batch = req
            .get("batch")
            .and_then(|v| v.as_u64())
            .unwrap_or(1)
            .max(1);
        let no_wait = req
            .get("no_wait")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let expires_ns = req.get("expires").and_then(|v| v.as_u64());
        let hb_ns = req.get("idle_heartbeat").and_then(|v| v.as_u64());
        let now = now_ns();
        let mut pull = Pull {
            remaining: batch,
            deliver: reply.to_string(),
            deadline_ns: Some(now + expires_ns.unwrap_or(DEFAULT_PULL_EXPIRES_NS)),
            no_wait,
            hb_ns,
            next_hb_ns: hb_ns.map(|h| now + h),
            delivered_any: false,
        };

        let mut st = self.state.lock().unwrap();
        Self::fulfill(server, stream, &mut st, &mut pull, self);
        if pull.remaining == 0 {
            self.persist(&st);
            return;
        }
        if pull.no_wait {
            // Nothing (more) available right now.
            let delivered_any = pull.delivered_any;
            drop(st);
            if delivered_any {
                // End-of-batch marker so clients return immediately.
                send_status(
                    server,
                    reply,
                    409,
                    "",
                    Some(("Nats-Request-Completed", "eob")),
                );
            } else {
                send_status(server, reply, 404, "No Messages", None);
            }
            return;
        }
        st.waiting.push_back(pull);
    }

    /// Deliver messages into a pull request: expired redeliveries first
    /// (in stream order), then new messages. Caller holds the state lock.
    /// Lock order: consumer state -> stream store -> server.
    fn fulfill(server: &Server, stream: &Stream, st: &mut CState, pull: &mut Pull, c: &Consumer) {
        // Approximate pending count for the Nats-Num-Pending header.
        let mut available = {
            let mut store = stream.store.lock().unwrap();
            let filter = c.filter.clone();
            store
                .count_from(st.next_seq, &mut |s| {
                    filter
                        .as_ref()
                        .map(|f| subject_matches(f, s))
                        .unwrap_or(true)
                })
                .unwrap_or(0)
        };

        // Phase 1: redeliver in-flight messages whose ack deadline passed
        // (ack_wait expiry or NAK), oldest sequence first.
        let now = now_ns();
        let mut due: Vec<u64> = st
            .pending
            .iter()
            .filter(|(_, p)| now >= p.due_ns)
            .map(|(seq, _)| *seq)
            .collect();
        due.sort_unstable();
        for seq in due {
            if pull.remaining == 0 || Self::fc_paused(c, st) {
                break;
            }
            let Some(p) = st.pending.get(&seq).copied() else {
                continue;
            };
            // Attempt budget exhausted: drop the message and let the ack
            // floor move past it (Go sends a max-deliver-exceeded advisory;
            // v0 drops silently).
            if c.max_deliver.is_some_and(|max| p.ndeliv >= max) {
                st.pending.remove(&seq);
                Self::advance_floor(st);
                continue;
            }
            let Some(m) = stream.store.lock().unwrap().get(seq) else {
                // Purged from the stream while in flight: forget it.
                st.pending.remove(&seq);
                Self::advance_floor(st);
                continue;
            };
            let ndeliv = p.ndeliv + 1;
            st.consumer_seq += 1;
            let cseq = st.consumer_seq;
            if !Self::send_delivery(server, stream, c, pull, &m, (ndeliv, cseq, available)) {
                // Inbox is gone (client disconnected): rewind and abandon;
                // the stale due entry stays pending for the next pull.
                st.consumer_seq -= 1;
                Self::fc_reset(st);
                return;
            }
            Self::fc_account(server, c, st, (m.headers.len() + m.body.len()) as u64);
            st.pending.insert(
                seq,
                Pending {
                    ndeliv,
                    due_ns: now + c.ack_wait_ns,
                },
            );
            st.delivered_sseq = seq;
            st.last_active_ns = now;
            pull.remaining -= 1;
            pull.delivered_any = true;
        }

        // Phase 1.5: last_per_subject initial backfill (stream order).
        while pull.remaining > 0 && !Self::fc_paused(c, st) {
            let Some(seq) = st.initial_seqs.pop_front() else {
                break;
            };
            // Backfill entries can age out (max_age/rollup) before delivery.
            let Some(m) = stream.store.lock().unwrap().get(seq) else {
                continue;
            };
            st.consumer_seq += 1;
            let cseq = st.consumer_seq;
            // Num-Pending during backfill: remaining initial messages plus
            // everything after the cursor (matches Go's init accounting,
            // which ObjectStore.watch relies on to detect end-of-init).
            let pending_after = st.initial_seqs.len() as u64 + available;
            if !Self::send_delivery(server, stream, c, pull, &m, (1, cseq, pending_after)) {
                st.consumer_seq -= 1;
                st.initial_seqs.push_front(seq);
                Self::fc_reset(st);
                return;
            }
            Self::fc_account(server, c, st, (m.headers.len() + m.body.len()) as u64);
            if !c.ack_none {
                st.pending.insert(
                    seq,
                    Pending {
                        ndeliv: 1,
                        due_ns: now + c.ack_wait_ns,
                    },
                );
            }
            st.delivered_sseq = seq;
            st.last_active_ns = now;
            pull.remaining -= 1;
            pull.delivered_any = true;
        }

        // Phase 2: new messages from the stream.
        while pull.remaining > 0 && !Self::fc_paused(c, st) {
            if st.pending.len() >= c.max_ack_pending {
                break;
            }
            let m = { stream.store.lock().unwrap().next_from(st.next_seq) };
            let Some(m) = m else { break };
            let matches = c
                .filter
                .as_ref()
                .map(|f| subject_matches(f, &m.subject))
                .unwrap_or(true);
            if !matches {
                st.next_seq = m.seq + 1;
                continue;
            }
            st.consumer_seq += 1;
            let cseq = st.consumer_seq;
            available = available.saturating_sub(1);
            if !Self::send_delivery(server, stream, c, pull, &m, (1, cseq, available)) {
                // Inbox is gone (client disconnected): rewind and abandon.
                st.consumer_seq -= 1;
                Self::fc_reset(st);
                return;
            }
            Self::fc_account(server, c, st, (m.headers.len() + m.body.len()) as u64);
            if !c.ack_none {
                st.pending.insert(
                    m.seq,
                    Pending {
                        ndeliv: 1,
                        due_ns: now + c.ack_wait_ns,
                    },
                );
            }
            st.delivered_sseq = m.seq;
            st.last_active_ns = now;
            st.next_seq = m.seq + 1;
            pull.remaining -= 1;
            pull.delivered_any = true;
        }
    }

    /// Send one (re)delivery to the pull's inbox. `meta` carries
    /// (ndeliv, consumer_seq, num_pending) for the ack reply. Returns
    /// false when the inbox is gone (client disconnected).
    ///
    /// Go delivers the STORED message's headers verbatim (metadata travels
    /// in the ack reply tokens); messages stored without headers go out as
    /// plain MSG frames. KV relies on this: tombstone KV-Operation headers
    /// must reach watchers untouched.
    fn send_delivery(
        server: &Server,
        stream: &Stream,
        c: &Consumer,
        pull: &Pull,
        m: &StoredMsg,
        meta: (u64, u64, u64),
    ) -> bool {
        let (ndeliv, cseq, available) = meta;
        // V1 ack reply: $JS.ACK.<stream>.<consumer>.<ndeliv>.<sseq>.<cseq>.<ts>.<pending>
        let ack_reply = format!(
            "$JS.ACK.{}.{}.{}.{}.{}.{}.{}",
            stream.name, c.name, ndeliv, m.seq, cseq, m.ts_ns, available
        );
        let headers = if m.headers.is_empty() {
            None
        } else {
            Some(m.headers.as_slice())
        };
        // Route to the deliver subject/inbox but SHOW the stored message's
        // subject in the frame (Go parity — KV watchers parse the key from
        // msg.subject).
        server.deliver_internal_as(
            GLOBAL_ACCOUNT,
            &pull.deliver,
            &m.subject,
            Some(&ack_reply),
            headers,
            &m.body,
        ) > 0
    }

    /// Advance the ack floor past contiguous non-pending sequences.
    fn advance_floor(st: &mut CState) {
        while st.ack_floor + 1 < st.next_seq && !st.pending.contains_key(&(st.ack_floor + 1)) {
            st.ack_floor += 1;
        }
    }

    /// True while the flow-control window is exhausted (Go pauses push
    /// delivery while `pbytes > maxpb`, resuming on the FC reply).
    fn fc_paused(c: &Consumer, st: &CState) -> bool {
        c.flow_control && st.pbytes > st.fc_max_pb
    }

    /// Flow-control accounting after one push delivery (Go's
    /// needFlowControl + sendFlowControl around the delivery loop): send
    /// an FC once past half the window, expand the outstanding snapshot
    /// while a full extra window piles up behind it.
    fn fc_account(server: &Server, c: &Consumer, st: &mut CState, size: u64) {
        if !c.flow_control {
            return;
        }
        st.pbytes += size;
        if st.fc_id.is_none() {
            if st.pbytes > st.fc_max_pb / 2 {
                let id = format!(
                    "$JS.FC.{}.{}.{:04}",
                    c.stream_name,
                    c.name,
                    now_ns() % 10_000
                );
                st.fc_sz = st.pbytes;
                st.fc_id = Some(id.clone());
                let ds = c.deliver_subject.clone().unwrap_or_default();
                server.deliver_internal(
                    GLOBAL_ACCOUNT,
                    &ds,
                    Some(&id),
                    Some(b"NATS/1.0 100 FlowControl Request\r\n\r\n"),
                    b"",
                );
            }
        } else if st.pbytes.saturating_sub(st.fc_sz) >= st.fc_max_pb {
            st.fc_sz += size;
        }
    }

    /// A delivery found no subscriber (client gone): drop flow-control
    /// state so a reconnecting client is not wedged by a stale pause.
    fn fc_reset(st: &mut CState) {
        st.pbytes = 0;
        st.fc_id = None;
        st.fc_sz = 0;
    }

    /// Handle a client's flow-control reply published to
    /// `$JS.FC.<stream>.<consumer>.<id>`: release the snapshotted bytes,
    /// slow-start double the window (Go: maxpb *= 2 up to the 32 MiB
    /// limit) and resume delivery.
    pub fn process_fc_reply(&self, server: &Server, stream: &Stream, subject: &str) {
        {
            let mut st = self.state.lock().unwrap();
            if st.fc_id.as_deref() != Some(subject) {
                return; // stale or duplicate FC reply: ignore, like Go
            }
            st.fc_id = None;
            st.pbytes = st.pbytes.saturating_sub(st.fc_sz);
            st.fc_sz = 0;
            st.fc_max_pb = (st.fc_max_pb * 2).min(FC_MAX_PENDING_BYTES);
        }
        self.push_pump(server, stream);
    }

    /// New messages were captured on the stream: feed waiting pulls.
    pub fn fulfill_waiting(&self, server: &Server, stream: &Stream) {
        let mut st = self.state.lock().unwrap();
        if st.waiting.is_empty() {
            return;
        }
        // Take the queue out first: fulfill() needs &mut st.
        let pulls = std::mem::take(&mut st.waiting);
        let mut keep = VecDeque::new();
        for mut pull in pulls {
            Self::fulfill(server, stream, &mut st, &mut pull, self);
            if pull.remaining > 0 {
                keep.push_back(pull);
            }
        }
        st.waiting = keep;
        self.persist(&st);
    }

    /// Push mode: proactively deliver everything allowed right now —
    /// expired redeliveries first, then new messages up to
    /// max_ack_pending. Delivery goes through normal subject matching on
    /// the deliver subject, so queue-group fan-out (deliver_group) and
    /// route forwarding come for free. When nobody is subscribed,
    /// deliveries fail without consuming state and are retried later.
    pub fn push_pump(&self, server: &Server, stream: &Stream) {
        let Some(deliver) = self.deliver_subject.clone() else {
            return;
        };
        let mut st = self.state.lock().unwrap();
        // O(1) guard: nothing due for redelivery, no pending backfill, and
        // no new messages.
        let now = now_ns();
        let due = st.pending.values().any(|p| now >= p.due_ns);
        if !due
            && st.initial_seqs.is_empty()
            && st.next_seq > stream.store.lock().unwrap().last_seq()
        {
            return;
        }
        let mut pull = Pull {
            remaining: u64::MAX,
            deliver,
            deadline_ns: None,
            no_wait: false,
            hb_ns: None,
            next_hb_ns: None,
            delivered_any: false,
        };
        Self::fulfill(server, stream, &mut st, &mut pull, self);
        self.persist(&st);
    }

    /// Apply a raft-replicated settled ack on this replica (B5): drop the
    /// in-flight entry and advance the ack floor. Idempotent — returns
    /// false when this replica was not tracking the sequence (the ack
    /// landed here and was already applied locally, or the entry never
    /// existed on this member).
    pub fn apply_replicated_ack(&self, sseq: u64) -> bool {
        if self.ack_none {
            return false;
        }
        let mut st = self.state.lock().unwrap();
        if st.pending.remove(&sseq).is_none() {
            return false;
        }
        Self::advance_floor(&mut st);
        self.persist(&st);
        true
    }

    /// Process an ack/nak published to the message's $JS.ACK reply subject.
    ///
    /// - empty / `+ACK` / `+TERM`: settle the message, advance the floor.
    /// - `-NAK` (optionally `-NAK {"delay": <ns>}`): make the message
    ///   eligible for redelivery immediately (or after the delay), unless
    ///   the attempt budget (`max_deliver`) is exhausted — then drop it.
    /// - `+WPI`: work-in-progress, extends the ack deadline by ack_wait.
    pub fn process_ack(&self, server: &Server, stream: &Stream, sseq: u64, payload: &[u8]) {
        if self.ack_none {
            return;
        }
        let now = now_ns();
        let (redeliver, settled) = {
            let mut st = self.state.lock().unwrap();
            if payload.starts_with(b"-NAK") {
                // Optional delay: `-NAK {"delay": <ns>}` postpones the retry.
                let delay_ns = payload
                    .get(4..)
                    .and_then(|rest| serde_json::from_slice::<serde_json::Value>(rest).ok())
                    .and_then(|v| v.get("delay").and_then(|d| d.as_u64()))
                    .unwrap_or(0);
                let Some(p) = st.pending.get_mut(&sseq) else {
                    return; // duplicate or unknown nak
                };
                if self.max_deliver.is_some_and(|max| p.ndeliv >= max) {
                    // Last attempt already made: drop and advance the floor.
                    st.pending.remove(&sseq);
                    Self::advance_floor(&mut st);
                    self.persist(&st);
                    (false, true)
                } else {
                    p.due_ns = now + delay_ns;
                    self.persist(&st);
                    (true, false)
                }
            } else if payload.starts_with(b"+WPI") {
                if let Some(p) = st.pending.get_mut(&sseq) {
                    p.due_ns = now + self.ack_wait_ns;
                    self.persist(&st);
                }
                (false, false)
            } else {
                let is_ack = payload.is_empty()
                    || payload.starts_with(b"+ACK")
                    || payload.starts_with(b"ACK")
                    || payload.starts_with(b"+TERM");
                if !is_ack {
                    return; // unknown payload: no state change
                }
                if st.pending.remove(&sseq).is_none() {
                    return; // duplicate or unknown ack
                }
                Self::advance_floor(&mut st);
                self.persist(&st);
                (false, true)
            }
        };
        if self.is_push() {
            // Acks free a max_ack_pending slot; NAKs queue a redelivery.
            if redeliver || settled {
                self.push_pump(server, stream);
            }
        } else if redeliver {
            self.fulfill_waiting(server, stream);
        }
    }

    /// Timer hook: drop in-flight messages whose attempt budget is spent,
    /// then per mode — push consumers send idle heartbeats and continue
    /// delivery (backlog + expired redeliveries); pull consumers expire
    /// stale requests (408), send heartbeats (100) and offer expired
    /// messages to parked pulls.
    pub fn tick(&self, server: &Server, stream: &Stream, now: u64) {
        // Push-mode heartbeat scheduling: Some((last consumer seq, last
        // stream seq)) when a heartbeat is due this tick.
        let push_hb = {
            let mut st = self.state.lock().unwrap();
            // Drop exhausted messages even when nobody is waiting, so the
            // ack floor keeps advancing and ConsumerInfo stays accurate.
            if let Some(max) = self.max_deliver {
                let before = st.pending.len();
                st.pending
                    .retain(|_, p| !(now >= p.due_ns && p.ndeliv >= max));
                if st.pending.len() != before {
                    Self::advance_floor(&mut st);
                    self.persist(&st);
                }
            }
            if self.is_push() {
                match (self.hb_ns, &mut st.push_hb_due_ns) {
                    (Some(hb), slot) => {
                        let due = slot.get_or_insert(now + hb);
                        if now >= *due {
                            *due = now + hb;
                            Some((st.consumer_seq, st.next_seq.saturating_sub(1)))
                        } else {
                            None
                        }
                    }
                    (None, _) => None,
                }
            } else {
                None
            }
        };
        if self.is_push() {
            if let Some((dseq, sseq)) = push_hb {
                let ds = self.deliver_subject.clone().unwrap_or_default();
                send_idle_heartbeat(server, &ds, dseq, sseq);
            }
            self.push_pump(server, stream);
            return;
        }
        {
            let mut st = self.state.lock().unwrap();
            if st.waiting.is_empty() {
                return;
            }
            // Snapshot for heartbeat sequence reporting (can't borrow st
            // while draining st.waiting below).
            let hb_cseq = st.consumer_seq;
            let hb_sseq = st.next_seq.saturating_sub(1);
            let mut keep = VecDeque::new();
            for mut pull in st.waiting.drain(..) {
                if let (Some(hb), Some(due)) = (pull.hb_ns, pull.next_hb_ns) {
                    if now >= due {
                        send_idle_heartbeat(server, &pull.deliver, hb_cseq, hb_sseq);
                        pull.next_hb_ns = Some(now + hb);
                    }
                }
                if let Some(dl) = pull.deadline_ns {
                    if now >= dl {
                        send_status(server, &pull.deliver, 408, "Request Timeout", None);
                        continue; // drop the request
                    }
                }
                keep.push_back(pull);
            }
            st.waiting = keep;
        }
        // Expired in-flight messages: offer them to parked pull requests.
        // (Fetches redeliver them on demand via fulfill phase 1 regardless.)
        let has_due = {
            let st = self.state.lock().unwrap();
            !st.waiting.is_empty() && st.pending.values().any(|p| now >= p.due_ns)
        };
        if has_due {
            self.fulfill_waiting(server, stream);
        }
    }

    pub fn info_json(&self, stream: &Stream) -> serde_json::Value {
        let st = self.state.lock().unwrap();
        let available = {
            let mut store = stream.store.lock().unwrap();
            let filter = self.filter.clone();
            store
                .count_from(st.next_seq, &mut |s| {
                    filter
                        .as_ref()
                        .map(|f| subject_matches(f, s))
                        .unwrap_or(true)
                })
                .unwrap_or(0)
        };
        let num_redelivered = st.pending.values().filter(|p| p.ndeliv > 1).count();
        // Undelivered last_per_subject backfill counts as pending too, so a
        // fresh watcher sees num_pending>0 before the entries arrive (nats-py
        // watch fires its end marker on num_pending==0 && received==0).
        let num_pending = available + st.initial_seqs.len() as u64;
        serde_json::json!({
            "type": "io.nats.jetstream.api.v1.consumer_info_response",
            "stream_name": self.stream_name,
            "name": self.name,
            "created": rfc3339_nanos(self.created_ns),
            "config": self.config,
            "delivered": {
                "consumer_seq": st.consumer_seq,
                "stream_seq": st.delivered_sseq,
            },
            "ack_floor": {
                "consumer_seq": st.consumer_seq.saturating_sub(st.pending.len() as u64),
                "stream_seq": st.ack_floor,
            },
            "num_ack_pending": st.pending.len(),
            "num_redelivered": num_redelivered,
            "num_waiting": st.waiting.len(),
            "num_pending": num_pending,
            "ts": rfc3339_nanos(now_ns()),
        })
    }

    pub fn destroy_files(&self) {
        if let Some(d) = &self.dir {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

/// Deliver a NATS status message (empty body, status encoded in headers).
pub(crate) fn send_status(
    server: &Server,
    deliver: &str,
    code: u16,
    desc: &str,
    extra: Option<(&str, &str)>,
) {
    let mut h = format!("NATS/1.0 {}", code);
    if !desc.is_empty() {
        h.push(' ');
        h.push_str(desc);
    }
    h.push_str("\r\n");
    if let Some((k, v)) = extra {
        h.push_str(k);
        h.push_str(": ");
        h.push_str(v);
        h.push_str("\r\n");
    }
    h.push_str("\r\n");
    server.deliver_internal(GLOBAL_ACCOUNT, deliver, None, Some(h.as_bytes()), b"");
}

/// Go-format idle heartbeat: status 100 plus the last delivered consumer
/// and stream sequences (ordered clients use them for gap detection).
fn send_idle_heartbeat(
    server: &Server,
    deliver: &str,
    last_consumer_seq: u64,
    last_stream_seq: u64,
) {
    let h = format!(
        "NATS/1.0 100 Idle Heartbeat\r\nNats-Last-Consumer: {}\r\nNats-Last-Stream: {}\r\n\r\n",
        last_consumer_seq, last_stream_seq
    );
    server.deliver_internal(GLOBAL_ACCOUNT, deliver, None, Some(h.as_bytes()), b"");
}
