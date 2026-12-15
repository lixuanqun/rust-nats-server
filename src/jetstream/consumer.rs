//! JetStream pull consumers: fetch (MSG.NEXT), ack processing, waiting
//! pull requests with expiry/heartbeats, and ConsumerInfo reporting.
//!
//! v0 scope: pull-based consumers only (push consumers rejected), explicit
//! or none ack policy, deliver policies all/last/new/by_start_sequence.
//! Redelivery timers (ack_wait expiry) are not implemented — a NAK
//! rewinds the position for immediate redelivery on the next fetch.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::jetstream::stream::{JsError, Stream};
use crate::jetstream::{now_ns, rfc3339_nanos};
use crate::opts::GLOBAL_ACCOUNT;
use crate::server::Server;
use crate::sublist::subject_matches;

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
    /// stream_seq -> delivery count, awaiting ack.
    pub pending: HashMap<u64, u64>,
    pub waiting: VecDeque<Pull>,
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
    pub state: Mutex<CState>,
    /// `<stream dir>/consumers/<name>` for durables; None for ephemerals.
    pub dir: Option<PathBuf>,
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

        if config
            .get("deliver_subject")
            .and_then(|v| v.as_str())
            .is_some()
        {
            return Err(JsError {
                code: 501,
                err_code: 10020,
                description: "push consumers not supported in v0; use pull".into(),
            });
        }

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

        // Resolve the starting stream sequence.
        let next_seq = {
            let store = stream.store.lock().unwrap();
            let (first, last, count) = (store.first_seq(), store.last_seq(), store.count());
            match deliver_policy.as_str() {
                "all" => {
                    if count > 0 {
                        first
                    } else {
                        last + 1
                    }
                }
                "last" => {
                    if count > 0 {
                        last
                    } else {
                        last + 1
                    }
                }
                "new" => last + 1,
                "by_start_sequence" => opt_start_seq.unwrap_or(1).max(1),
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
        let c = Arc::new(Consumer {
            stream_name: stream.name.clone(),
            name,
            durable,
            created_ns: now_ns(),
            config,
            filter,
            ack_none: ack_policy == "none",
            state: Mutex::new(CState {
                next_seq,
                consumer_seq: 0,
                ack_floor: next_seq.saturating_sub(1),
                pending: HashMap::new(),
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
        let st = meta.get("state").cloned().unwrap_or(serde_json::json!({}));
        let next_seq = st.get("next_seq").and_then(|v| v.as_u64()).unwrap_or(1);
        let consumer_seq = st.get("consumer_seq").and_then(|v| v.as_u64()).unwrap_or(0);
        let ack_floor = st
            .get("ack_floor")
            .and_then(|v| v.as_u64())
            .unwrap_or(next_seq.saturating_sub(1));
        let _ = stream;
        Ok(Arc::new(Consumer {
            stream_name: stream.name.clone(),
            name: name.to_string(),
            durable: true,
            created_ns,
            config,
            filter,
            ack_none,
            state: Mutex::new(CState {
                next_seq,
                consumer_seq,
                ack_floor,
                pending: HashMap::new(),
                waiting: VecDeque::new(),
            }),
            dir: Some(dir.to_path_buf()),
        }))
    }

    fn persist(&self, st: &CState) {
        if let Some(dir) = &self.dir {
            let _ = std::fs::create_dir_all(dir);
            let meta = serde_json::json!({
                "config": self.config,
                "created_ns": self.created_ns,
                "state": {
                    "next_seq": st.next_seq,
                    "consumer_seq": st.consumer_seq,
                    "ack_floor": st.ack_floor,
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

    /// Deliver available messages into a pull request. Caller holds the
    /// state lock. Lock order: consumer state -> stream store -> server.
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
        while pull.remaining > 0 {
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
            // V1 ack reply: $JS.ACK.<stream>.<consumer>.<ndeliv>.<sseq>.<cseq>.<ts>.<pending>
            let ack_reply = format!(
                "$JS.ACK.{}.{}.1.{}.{}.{}.{}",
                stream.name, c.name, m.seq, cseq, m.ts_ns, available
            );
            let hdrs = format!(
                "NATS/1.0\r\nNats-Stream: {}\r\nNats-Sequence: {}\r\nNats-Time-Stamp: {}\r\nNats-Num-Pending: {}\r\nNats-Last-Consumer: {}\r\nNats-Last-Stream: {}\r\n\r\n",
                stream.name,
                cseq,
                rfc3339_nanos(m.ts_ns),
                available,
                cseq,
                m.seq
            );
            let delivered = server.deliver_internal(
                GLOBAL_ACCOUNT,
                &pull.deliver,
                Some(&ack_reply),
                Some(hdrs.as_bytes()),
                &m.body,
            );
            if delivered == 0 {
                // Inbox is gone (client disconnected): rewind and abandon.
                st.consumer_seq -= 1;
                return;
            }
            if !c.ack_none {
                st.pending.insert(m.seq, 1);
            }
            st.next_seq = m.seq + 1;
            pull.remaining -= 1;
            pull.delivered_any = true;
        }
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

    /// Process an ack/nak published to the message's $JS.ACK reply subject.
    pub fn process_ack(&self, server: &Server, stream: &Stream, sseq: u64, payload: &[u8]) {
        if self.ack_none {
            return;
        }
        let is_nak = payload.starts_with(b"-NAK");
        let is_ack = payload.is_empty()
            || payload.starts_with(b"+ACK")
            || payload.starts_with(b"ACK")
            || payload.starts_with(b"+TERM");
        if !is_nak && !is_ack {
            return; // +WPI and unknown payloads: no state change in v0
        }
        let redeliver = {
            let mut st = self.state.lock().unwrap();
            if st.pending.remove(&sseq).is_none() {
                return; // duplicate or unknown ack
            }
            if is_nak {
                st.next_seq = st.next_seq.min(sseq);
            } else {
                while st.ack_floor + 1 < st.next_seq
                    && !st.pending.contains_key(&(st.ack_floor + 1))
                {
                    st.ack_floor += 1;
                }
            }
            self.persist(&st);
            is_nak
        };
        if redeliver {
            self.fulfill_waiting(server, stream);
        }
    }

    /// Timer hook: expire stale pull requests (408) and send heartbeats (100).
    pub fn tick(&self, server: &Server, now: u64) {
        let mut st = self.state.lock().unwrap();
        if st.waiting.is_empty() {
            return;
        }
        let mut keep = VecDeque::new();
        for mut pull in st.waiting.drain(..) {
            if let (Some(hb), Some(due)) = (pull.hb_ns, pull.next_hb_ns) {
                if now >= due {
                    send_status(server, &pull.deliver, 100, "Idle Heartbeat", None);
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
        serde_json::json!({
            "type": "io.nats.jetstream.api.v1.consumer_info_response",
            "stream_name": self.stream_name,
            "name": self.name,
            "created": rfc3339_nanos(self.created_ns),
            "config": self.config,
            "delivered": {
                "consumer_seq": st.consumer_seq,
                "stream_seq": st.next_seq.saturating_sub(1),
            },
            "ack_floor": {
                "consumer_seq": st.consumer_seq.saturating_sub(st.pending.len() as u64),
                "stream_seq": st.ack_floor,
            },
            "num_ack_pending": st.pending.len(),
            "num_redelivered": 0,
            "num_waiting": st.waiting.len(),
            "num_pending": available,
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
fn send_status(server: &Server, deliver: &str, code: u16, desc: &str, extra: Option<(&str, &str)>) {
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
