//! MQTT 3.1.1 adapter — bridges MQTT clients into the NATS fabric.
//!
//! Design (v0):
//! - MQTT topics map into the NATS subject namespace with the EXACT Go
//!   conversion rules (mqtt.go `mqttToNATSSubjectConversion`): '/' -> '.',
//!   '.' -> "//", leading '/' -> "/.", trailing/doubled '/' -> "./",
//!   '+'/'#' -> '*'/'>' (filters only). MQTT publishes therefore land on
//!   plain NATS subjects ($G account) and are visible to NATS clients,
//!   routes, leafnodes, gateways and JetStream capture alike.
//! - MQTT subscribers live in a server-local `Sublist` (plain subs only);
//!   every ingress path fans out to them (`Server::fanout_to_mqtt`).
//! - Filter "a/#" also subscribes to the parent "a" (Go parity: sid +
//!   " fwc"), because MQTT '#' matches the parent level but NATS "a.>"
//!   does not.
//! - Retained messages and wills are in-memory, server-local (Go persists
//!   them in the JetStream stream `$MQTT_rmsgs`; documented v0 limit).
//! - QoS 0/1 in both directions; inbound QoS 2 via PUBREC/PUBREL/PUBCOMP;
//!   outbound QoS 2 subscriptions are granted QoS 1 (spec-legal SUBACK).
//! - Sessions are always clean: no persistent session state, session
//!   present is always 0. Same-client-id reconnect takes over (old
//!   connection is closed and its will suppressed).
//! - Subscriptions/publishes to `$MQTT.` internal subjects are rejected
//!   (Go parity).
//! - Keepalive: the server disconnects after 1.5x the advertised interval
//!   without a packet ([MQTT-3.1.2-22]); keepalive 0 = no timeout.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::sync::Notify;

use crate::opts::GLOBAL_ACCOUNT;
use crate::server::Server;
use crate::sublist::Subscription;

// ---------------------------------------------------------------------------
// Packet types (MQTT 3.1.1, section 2.2)
// ---------------------------------------------------------------------------
pub const PKT_CONNECT: u8 = 1;
pub const PKT_CONNACK: u8 = 2;
pub const PKT_PUBLISH: u8 = 3;
pub const PKT_PUBACK: u8 = 4;
pub const PKT_PUBREC: u8 = 5;
pub const PKT_PUBREL: u8 = 6;
pub const PKT_PUBCOMP: u8 = 7;
pub const PKT_SUBSCRIBE: u8 = 8;
pub const PKT_SUBACK: u8 = 9;
pub const PKT_UNSUBSCRIBE: u8 = 10;
pub const PKT_UNSUBACK: u8 = 11;
pub const PKT_PINGREQ: u8 = 12;
pub const PKT_PINGRESP: u8 = 13;
pub const PKT_DISCONNECT: u8 = 14;

// CONNACK return codes.
pub const RC_ACCEPTED: u8 = 0;
pub const RC_BAD_PROTOCOL: u8 = 1;
pub const RC_ID_REJECTED: u8 = 2;
pub const RC_BAD_CREDENTIALS: u8 = 4;
pub const RC_NOT_AUTHORIZED: u8 = 5;

/// Internal subject prefix reserved by the broker (Go: mqttPrefix).
pub const MQTT_PREFIX: &str = "$MQTT.";
/// Internal JetStream stream persisting retained messages (Go parity:
/// the Go server stores them in a stream of the same name).
pub const MQTT_RMSG_STREAM: &str = "$MQTT_rmsgs";
/// Subject pattern of the retained store; one record per retained topic,
/// keyed `$MQTT.rmsgs.<converted subject>` with max_msgs_per_subject=1.
pub const MQTT_RMSG_PATTERN: &str = "$MQTT.rmsgs.>";
/// Prefix of a retained record's subject.
pub const MQTT_RMSG_PREFIX: &str = "$MQTT.rmsgs.";
/// Internal JetStream stream persisting MQTT sessions (clean_session=0;
/// Go stores sessions in JetStream too).
pub const MQTT_SESS_STREAM: &str = "$MQTT_sess";
/// Subject pattern of the session store; one record per client id, keyed
/// `$MQTT.sess.<sha256(client_id)[..16] hex>`.
pub const MQTT_SESS_PATTERN: &str = "$MQTT.sess.>";
/// Prefix of a session record's subject.
pub const MQTT_SESS_PREFIX: &str = "$MQTT.sess.";
/// Go: mqttMultiLevelSidSuffix — sid of the level-up subscription that
/// makes "a/#" also match the parent level "a".
const FWC_SID_SUFFIX: &str = " fwc";
/// Deadline for the initial CONNECT packet.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounded writer queue per session (slow consumers are disconnected).
const SESSION_QUEUE: usize = 1024;

// ---------------------------------------------------------------------------
// Topic <-> subject conversion (byte-exact Go parity, mqtt.go:6626/6714)
// ---------------------------------------------------------------------------

/// MQTT topic name or filter -> NATS subject.
///
/// Rules (Go `mqttToNATSSubjectConversion`):
/// - '/' -> '.', EXCEPT: at position 0 or right after an emitted '.' it
///   becomes "/." ; at the end or before another '/' it becomes "./"
///   (so "foo//bar" -> "foo./.bar").
/// - '.' -> "//".
/// - '+' -> '*' and '#' -> '>' only when `wc_ok` (SUBSCRIBE filters);
///   wildcards in a PUBLISH topic are rejected [MQTT-3.3.2-2].
/// - whitespace and 0x7f are rejected.
/// - a result ending in '.' gets '/' appended.
pub fn mqtt_to_subject(topic: &str, wc_ok: bool) -> Result<String, String> {
    let mt = topic.as_bytes();
    let mut res: Vec<u8> = Vec::with_capacity(mt.len() + 2);
    let end = mt.len().saturating_sub(1);
    for i in 0..mt.len() {
        match mt[i] {
            b'/' => {
                if i == 0 || res.last() == Some(&b'.') {
                    res.extend_from_slice(b"/.");
                } else if i == end || mt[i + 1] == b'/' {
                    res.extend_from_slice(b"./");
                } else {
                    res.push(b'.');
                }
            }
            b' ' | b'\t' | b'\n' | b'\r' | b'\x0c' | b'\x7f' => {
                return Err("unsupported characters in MQTT topic/filter".into());
            }
            b'.' => res.extend_from_slice(b"//"),
            b'+' | b'#' => {
                if !wc_ok {
                    return Err("wildcards not allowed in publish's topic".into());
                }
                res.push(if mt[i] == b'+' { b'*' } else { b'>' });
            }
            c => res.push(c),
        }
    }
    if res.last() == Some(&b'.') {
        res.push(b'/');
    }
    // Conversion only ever inserts ASCII; input was valid UTF-8.
    String::from_utf8(res).map_err(|_| "invalid topic encoding".to_string())
}

/// NATS subject -> MQTT topic (Go `natsSubjectToMQTTTopic`, publish
/// direction only): "/." -> '/', "//" -> '.', lone '.' -> '/', a lone '/'
/// (not followed by '.' or '/') is dropped.
pub fn subject_to_mqtt_topic(subject: &str) -> String {
    let s = subject.as_bytes();
    let end = s.len().saturating_sub(1);
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'/' => {
                if i < end {
                    match s[i + 1] {
                        b'.' => {
                            out.push(b'/');
                            i += 1;
                        }
                        b'/' => {
                            out.push(b'.');
                            i += 1;
                        }
                        _ => {}
                    }
                }
            }
            b'.' => out.push(b'/'),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Go `mqttNeedSubForLevelUp`: subject ends with ".>" (len >= 3).
pub fn need_level_up(subject: &str) -> bool {
    subject.len() >= 3 && subject.ends_with(".>")
}

// ---------------------------------------------------------------------------
// Codec: variable-length framing, builders, incremental decoder
// ---------------------------------------------------------------------------

fn put_varint(out: &mut Vec<u8>, mut n: usize) {
    loop {
        let mut b = (n & 0x7f) as u8;
        n >>= 7;
        if n > 0 {
            b |= 0x80;
        }
        out.push(b);
        if n == 0 {
            break;
        }
    }
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_data(out: &mut Vec<u8>, d: &[u8]) {
    put_u16(out, d.len() as u16);
    out.extend_from_slice(d);
}

/// Fixed header + remaining length + body.
fn frame(header: u8, body: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(body.len() + 5);
    out.push(header);
    put_varint(&mut out, body.len());
    out.extend_from_slice(body);
    out.into()
}

pub fn connack(session_present: bool, rc: u8) -> Bytes {
    frame(PKT_CONNACK << 4, &[session_present as u8, rc])
}

pub fn publish_frame(
    topic: &[u8],
    payload: &[u8],
    qos: u8,
    retain: bool,
    pid: Option<u16>,
) -> Bytes {
    let mut body = Vec::with_capacity(topic.len() + payload.len() + 4);
    put_data(&mut body, topic);
    if qos > 0 {
        put_u16(&mut body, pid.unwrap_or(0));
    }
    body.extend_from_slice(payload);
    let flags = ((qos & 3) << 1) | retain as u8;
    frame((PKT_PUBLISH << 4) | flags, &body)
}

/// PUBACK / PUBREC / PUBCOMP (flags 0) and PUBREL (flags 0x02).
fn ack_frame(ptype: u8, pid: u16) -> Bytes {
    let flags = if ptype == PKT_PUBREL { 0x02 } else { 0 };
    frame((ptype << 4) | flags, &pid.to_be_bytes())
}

fn simple_ack(ptype: u8, pid: u16, codes: &[u8]) -> Bytes {
    let mut body = Vec::with_capacity(2 + codes.len());
    put_u16(&mut body, pid);
    body.extend_from_slice(codes);
    frame(ptype << 4, &body)
}

/// A fully decoded MQTT packet.
#[derive(Debug, Clone)]
pub struct Packet {
    pub ptype: u8,
    pub flags: u8,
    pub body: Vec<u8>,
}

/// Incremental decode from the front of `buf`. Returns the packet and its
/// total wire length; `Ok(None)` = need more bytes; `Err` = malformed or
/// oversized (caller must close the connection).
pub fn try_decode(buf: &[u8], max_body: usize) -> Result<Option<(Packet, usize)>, String> {
    if buf.is_empty() {
        return Ok(None);
    }
    let b0 = buf[0];
    let mut len: usize = 0;
    let mut mult: usize = 1;
    let mut i = 1usize;
    loop {
        if i >= buf.len() {
            return Ok(None);
        }
        if i > 4 {
            return Err("malformed remaining length".into());
        }
        let b = buf[i];
        i += 1;
        len += (b & 0x7f) as usize * mult;
        if b & 0x80 == 0 {
            break;
        }
        mult *= 128;
    }
    if len > max_body {
        return Err("packet exceeds maximum size".into());
    }
    if buf.len() < i + len {
        return Ok(None);
    }
    Ok(Some((
        Packet {
            ptype: b0 >> 4,
            flags: b0 & 0x0f,
            body: buf[i..i + len].to_vec(),
        },
        i + len,
    )))
}

/// Length-prefixed field reader over a packet body.
struct Cursor<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Cursor<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, i: 0 }
    }
    fn u8(&mut self) -> Result<u8, ()> {
        if self.i + 1 > self.b.len() {
            return Err(());
        }
        let v = self.b[self.i];
        self.i += 1;
        Ok(v)
    }
    fn u16(&mut self) -> Result<u16, ()> {
        if self.i + 2 > self.b.len() {
            return Err(());
        }
        let v = u16::from_be_bytes([self.b[self.i], self.b[self.i + 1]]);
        self.i += 2;
        Ok(v)
    }
    fn data(&mut self) -> Result<&'a [u8], ()> {
        let n = self.u16()? as usize;
        if self.i + n > self.b.len() {
            return Err(());
        }
        let v = &self.b[self.i..self.i + n];
        self.i += n;
        Ok(v)
    }
    fn text(&mut self) -> Result<&'a str, ()> {
        std::str::from_utf8(self.data()?).map_err(|_| ())
    }
    fn rest(&self) -> &'a [u8] {
        &self.b[self.i.min(self.b.len())..]
    }
    fn done(&self) -> bool {
        self.i >= self.b.len()
    }
}

// ---------------------------------------------------------------------------
// CONNECT parsing
// ---------------------------------------------------------------------------

struct Will {
    subject: String,
    qos: u8,
    retain: bool,
    payload: Vec<u8>,
}

struct ConnectInfo {
    client_id: String,
    keepalive: u16,
    /// clean_session flag: false = persistent session (subscriptions are
    /// saved and restored across reconnects, session_present in CONNACK).
    clean_session: bool,
    will: Option<Will>,
    username: Option<String>,
    password: Option<Vec<u8>>,
}

/// `Err(Some(rc))` = send CONNACK with that code then close;
/// `Err(None)` = malformed, close silently.
fn parse_connect(body: &[u8]) -> Result<ConnectInfo, Option<u8>> {
    let mut c = Cursor::new(body);
    let name = c.data().map_err(|_| None)?;
    let level = c.u8().map_err(|_| None)?;
    // Protocol check runs before payload parsing so that an MQTT 5 CONNECT
    // (whose properties would trip the 3.1.1 parser) still gets CONNACK
    // return code 1, like the Go server.
    if !((name == b"MQTT" && level == 4) || (name == b"MQIsdp" && level == 3)) {
        return Err(Some(RC_BAD_PROTOCOL));
    }
    let flags = c.u8().map_err(|_| None)?;
    let keepalive = c.u16().map_err(|_| None)?;
    if flags & 0x01 != 0 {
        // Reserved bit MUST be 0 [MQTT-3.1.2-3].
        return Err(None);
    }
    let client_id = c.text().map_err(|_| None)?.to_string();
    if client_id.is_empty() {
        return Err(Some(RC_ID_REJECTED));
    }
    let will = if flags & 0x04 != 0 {
        let topic = c.text().map_err(|_| None)?;
        let payload = c.data().map_err(|_| None)?.to_vec();
        let subject = mqtt_to_subject(topic, false).map_err(|_| None)?;
        Some(Will {
            subject,
            qos: (flags >> 3) & 0x03,
            retain: flags & 0x20 != 0,
            payload,
        })
    } else {
        None
    };
    let username = if flags & 0x80 != 0 {
        Some(c.text().map_err(|_| None)?.to_string())
    } else {
        None
    };
    let password = if flags & 0x40 != 0 {
        Some(c.data().map_err(|_| None)?.to_vec())
    } else {
        None
    };
    Ok(ConnectInfo {
        client_id,
        keepalive,
        clean_session: flags & 0x02 != 0,
        will,
        username,
        password,
    })
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Maps MQTT username/password onto the configured NATS users of the
/// global account. No users configured = open access.
fn authenticate(server: &Server, info: &ConnectInfo) -> u8 {
    let global_users: Vec<_> = server
        .opts
        .users
        .iter()
        .filter(|u| u.account == GLOBAL_ACCOUNT)
        .collect();
    if global_users.is_empty() {
        return RC_ACCEPTED;
    }
    let (Some(user), Some(pass)) = (&info.username, &info.password) else {
        return RC_NOT_AUTHORIZED;
    };
    for cred in global_users {
        if crate::client::ct_eq(&cred.user, user) {
            return if ct_eq_bytes(cred.pass.as_bytes(), pass) {
                RC_ACCEPTED
            } else {
                RC_BAD_CREDENTIALS
            };
        }
    }
    RC_BAD_CREDENTIALS
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

/// One live MQTT connection. Registered in `Server::mqtt_sessions`; the
/// server's fanout path pushes framed PUBLISH packets through `tx`.
pub struct MqttSession {
    pub id: u64,
    pub client_id: String,
    tx: mpsc::Sender<Bytes>,
    /// Signalled on takeover: the owning handler must exit without will.
    shutdown: Arc<Notify>,
    /// Set when this session was replaced by a same-client-id reconnect.
    taken_over: AtomicBool,
    next_pid: AtomicU16,
    /// sid -> (converted subject, granted QoS), for sublist cleanup and
    /// QoS-aware fanout.
    subs: RwLock<HashMap<String, (String, u8)>>,
    /// clean_session=0: the session (its filter set) is saved to disk and
    /// restored on reconnect (Go persists sessions via JetStream; here a
    /// per-client JSON file under the store dir — documented v1 scope:
    /// subscriptions only, no in-flight QoS redelivery across restarts).
    pub persistent: bool,
    /// Original MQTT filters with requested QoS, in subscribe order —
    /// the persisted form of a session.
    filters: RwLock<Vec<(String, u8)>>,
}

impl MqttSession {
    /// Packet identifiers are 1..=65535, wrapping.
    pub(crate) fn next_packet_id(&self) -> u16 {
        self.next_pid.fetch_add(1, Ordering::Relaxed) % 65535 + 1
    }
    pub(crate) fn send(&self, data: Bytes) {
        match self.tx.try_send(data) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                // Slow consumer: disconnect (NATS slow-consumer semantics).
                self.shutdown.notify_one();
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }
    fn shutdown_session(&self) {
        self.taken_over.store(true, Ordering::Relaxed);
        self.shutdown.notify_one();
    }
    pub fn was_taken_over(&self) -> bool {
        self.taken_over.load(Ordering::Relaxed)
    }
    fn track_sub(&self, sid: String, subject: String, qos: u8) {
        self.subs.write().unwrap().insert(sid, (subject, qos));
    }
    fn untrack_sub(&self, sid: &str) -> Option<String> {
        self.subs.write().unwrap().remove(sid).map(|(s, _)| s)
    }
    /// Granted QoS for a live subscription sid (fanout path).
    pub(crate) fn granted_qos(&self, sid: &str) -> u8 {
        self.subs
            .read()
            .unwrap()
            .get(sid)
            .map(|(_, q)| *q)
            .unwrap_or(0)
    }
    pub fn sub_snapshot(&self) -> Vec<(String, String)> {
        self.subs
            .read()
            .unwrap()
            .iter()
            .map(|(k, (s, _))| (k.clone(), s.clone()))
            .collect()
    }
    /// Record the original filter for persistent-session storage
    /// (re-subscribe replaces the requested QoS).
    fn record_filter(&self, filter: &str, qos: u8) {
        let mut fs = self.filters.write().unwrap();
        if let Some(slot) = fs.iter_mut().find(|(f, _)| f == filter) {
            slot.1 = qos;
        } else {
            fs.push((filter.to_string(), qos));
        }
    }
    fn forget_filter(&self, filter: &str) {
        self.filters.write().unwrap().retain(|(f, _)| f != filter);
    }
    pub fn filter_snapshot(&self) -> Vec<(String, u8)> {
        self.filters.read().unwrap().clone()
    }
}

// ---------------------------------------------------------------------------
// Persistent sessions (clean_session=0) — B10: records live in the internal
// `$MQTT_sess` JetStream stream (Go stores sessions in JetStream too), so
// they survive restarts AND interest-route to every node's capture: a
// session created on one node is honored cluster-wide. The in-memory index
// (Server::mqtt_saved_sessions) is the serving copy, updated by the capture
// hook and rebuilt at startup. Without JS the index itself is the store
// (in-memory, server-local).
// ---------------------------------------------------------------------------

fn sess_store_ready(server: &Server) -> bool {
    server
        .js
        .as_ref()
        .map(|js| js.streams.read().unwrap().contains_key(MQTT_SESS_STREAM))
        .unwrap_or(false)
}

/// Record subject key: first 16 bytes of sha256(client_id), hex — client
/// ids may contain subject-hostile characters; the record itself stores
/// the id.
fn session_key(client_id: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, client_id.as_bytes());
    digest.as_ref()[..16]
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

#[derive(serde::Serialize, serde::Deserialize)]
struct SessionRecord {
    client_id: String,
    /// Original MQTT filters with requested QoS.
    subs: Vec<(String, u8)>,
    /// Tombstone: a clean_session=1 connect discards the session.
    #[serde(default)]
    del: bool,
}

fn save_session(server: &Server, client_id: &str, subs: &[(String, u8)]) {
    if sess_store_ready(server) {
        let rec = SessionRecord {
            client_id: client_id.to_string(),
            subs: subs.to_vec(),
            del: false,
        };
        if let Ok(body) = serde_json::to_vec(&rec) {
            server.publish(
                None,
                GLOBAL_ACCOUNT,
                &format!("{}{}", MQTT_SESS_PREFIX, session_key(client_id)),
                None,
                None,
                &body,
            );
        }
        return;
    }
    server.mqtt_set_saved_session(client_id.to_string(), subs.to_vec());
}

fn delete_session(server: &Server, client_id: &str) {
    // Nothing known locally -> (barring async-copy lag) nothing stored;
    // skip the tombstone so ordinary clean connects don't write records.
    if server.mqtt_get_saved_session(client_id).is_none() {
        return;
    }
    if sess_store_ready(server) {
        let rec = SessionRecord {
            client_id: client_id.to_string(),
            subs: Vec::new(),
            del: true,
        };
        if let Ok(body) = serde_json::to_vec(&rec) {
            server.publish(
                None,
                GLOBAL_ACCOUNT,
                &format!("{}{}", MQTT_SESS_PREFIX, session_key(client_id)),
                None,
                None,
                &body,
            );
        }
        return;
    }
    server.mqtt_remove_saved_session(client_id);
}

/// Apply one `$MQTT.sess.<key>` record to the in-memory index. Runs on
/// EVERY node that stores the record (origin via the publish path, peers
/// via routed capture) and during startup rebuild.
pub fn apply_session_record(server: &Server, record_subject: &str, body: &[u8]) {
    if !record_subject.starts_with(MQTT_SESS_PREFIX) {
        return;
    }
    let Ok(rec) = serde_json::from_slice::<SessionRecord>(body) else {
        return;
    };
    if rec.del {
        server.mqtt_remove_saved_session(&rec.client_id);
    } else {
        server.mqtt_set_saved_session(rec.client_id, rec.subs);
    }
}

/// Startup: rebuild the session index from the `$MQTT_sess` store
/// (max_msgs_per_subject=1 keeps only the newest record per client).
pub fn rebuild_sessions_from_stream(server: &Server) {
    let Some(js) = &server.js else { return };
    let stream = js.streams.read().unwrap().get(MQTT_SESS_STREAM).cloned();
    let Some(stream) = stream else { return };
    let mut store = stream.store.lock().unwrap();
    let (first, last) = (store.first_seq(), store.last_seq());
    let mut count = 0u64;
    for seq in first..=last {
        let Some(m) = store.get(seq) else { continue };
        apply_session_record(server, &m.subject, &m.body);
        count += 1;
    }
    if count > 0 {
        tracing::info!(records = count, "MQTT sessions restored");
    }
}

/// Register a SUBSCRIBE filter for the session: main subject plus the
/// level-up parent when the filter ends in '#' (Go parity). Returns the
/// converted subject and granted QoS (requested capped at 1: outbound
/// QoS 2 is unsupported), or Err for the SUBACK failure code.
fn session_subscribe(
    server: &Server,
    sess: &MqttSession,
    filter: &str,
    qos: u8,
) -> Result<(String, u8), ()> {
    let subject = match mqtt_to_subject(filter, true) {
        Ok(s) if !s.starts_with(MQTT_PREFIX) => s,
        _ => return Err(()), // failure [MQTT-3.9.3-2]; internal subjects blocked
    };
    let granted = qos.min(1);

    let mut sl = server.mqtt_subs_write();
    // Re-subscribe replaces the previous entry with the same sid.
    let sid = subject.clone();
    if let Some(old) = sess.untrack_sub(&sid) {
        sl.remove(&old, sess.id, &sid);
    }
    sl.insert(Subscription::new(
        sess.id,
        sid.clone(),
        subject.clone(),
        None,
    ))
    .ok();
    sess.track_sub(sid, subject.clone(), granted);

    if need_level_up(&subject) {
        let parent = subject[..subject.len() - 2].to_string();
        let fwcsid = format!("{}{}", parent, FWC_SID_SUFFIX);
        if let Some(old) = sess.untrack_sub(&fwcsid) {
            sl.remove(&old, sess.id, &fwcsid);
        }
        sl.insert(Subscription::new(
            sess.id,
            fwcsid.clone(),
            parent.clone(),
            None,
        ))
        .ok();
        sess.track_sub(fwcsid, parent, granted);
    }
    Ok((subject, granted))
}

/// Deliver retained messages matching a freshly subscribed subject (and
/// its level-up parent). Runs AFTER the SUBACK is written, matching the
/// Go server's ordering ("queued for outbound after ... SUBACK is sent").
fn deliver_retained_for(server: &Server, sess: &MqttSession, subject: &str, granted: u8) {
    let mut patterns = vec![subject.to_string()];
    if need_level_up(subject) {
        patterns.push(subject[..subject.len() - 2].to_string());
    }
    for pattern in patterns {
        for (key, rqos, payload) in server.mqtt_retained_matching(&pattern) {
            let q = granted.min(rqos);
            let pid = (q > 0).then(|| sess.next_packet_id());
            sess.send(publish_frame(
                subject_to_mqtt_topic(&key).as_bytes(),
                &payload,
                q,
                true,
                pid,
            ));
        }
    }
}

fn session_unsubscribe(server: &Server, sess: &MqttSession, filter: &str) {
    let Ok(subject) = mqtt_to_subject(filter, true) else {
        return;
    };
    let mut sl = server.mqtt_subs_write();
    if let Some(old) = sess.untrack_sub(&subject) {
        sl.remove(&old, sess.id, &subject);
    }
    if need_level_up(&subject) {
        let parent = subject[..subject.len() - 2].to_string();
        let fwcsid = format!("{}{}", parent, FWC_SID_SUFFIX);
        if let Some(old) = sess.untrack_sub(&fwcsid) {
            sl.remove(&old, sess.id, &fwcsid);
        }
    }
}

// ---------------------------------------------------------------------------
// Listener + connection handler
// ---------------------------------------------------------------------------

/// Bind the MQTT listener (`opts.mqtt_listen`) and accept clients until
/// the server exits. Mirrors `leaf::start` / `gateway::start`.
pub async fn start(server: Arc<Server>) -> std::io::Result<()> {
    let Some(port) = server.opts.mqtt_listen else {
        return Ok(());
    };
    let addr = format!("{}:{}", server.opts.host, port);
    let listener = TcpListener::bind(&addr).await?;
    tracing::info!("mqtt: listening on {}", addr);
    tokio::spawn(accept_mqtt(server, listener));
    Ok(())
}

/// Accept MQTT clients on an already-bound listener (tests pre-bind to
/// avoid port races, like `gateway::accept_gateways`).
pub async fn accept_mqtt(server: Arc<Server>, listener: TcpListener) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => continue,
        };
        stream.set_nodelay(true).ok();
        let srv = server.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(srv, stream).await {
                tracing::debug!("mqtt: {} closed: {}", peer, e);
            }
        });
    }
}

/// Run one MQTT session over any duplex byte stream — a plain TCP conn
/// or a websocket frame adapter (B34: Go's createMQTTClient runs the
/// same session code over its ws wrapper).
pub(crate) async fn handle_conn<S>(server: Arc<Server>, stream: S) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, wr) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<Bytes>(SESSION_QUEUE);
    let writer = tokio::spawn(async move {
        let mut wr = wr;
        while let Some(b) = rx.recv().await {
            if wr.write_all(&b).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });
    // The session's sender (used by the server fanout path) is a clone;
    // the handler's own `send` closure owns the original, so dropping the
    // closure + session closes the channel and ends the writer.
    let sess_tx = tx.clone();
    let send = move |b: Bytes| {
        let _ = tx.try_send(b);
    };

    let max_body = server.opts.max_payload + 8 * 1024;

    // --- CONNECT handshake -------------------------------------------------
    let mut buf: Vec<u8> = Vec::new();
    let pkt = read_packet(&mut rd, &mut buf, max_body, Some(CONNECT_TIMEOUT))
        .await
        .map_err(|_| "connect timeout/read error".to_string())?;
    if pkt.ptype != PKT_CONNECT {
        return Err("first packet is not CONNECT".into());
    }
    let info = match parse_connect(&pkt.body) {
        Ok(i) => i,
        Err(rc) => {
            if let Some(rc) = rc {
                send(connack(false, rc));
                // Let the writer flush before dropping.
                drop(send);
                let _ = writer.await;
            }
            return Err("bad CONNECT".into());
        }
    };
    let rc = authenticate(&server, &info);
    if rc != RC_ACCEPTED {
        send(connack(false, rc));
        drop(send);
        let _ = writer.await;
        return Err("authentication failure".into());
    }

    let id = server.next_mqtt_id();
    let persistent = !info.clean_session;
    // Persistent-session bookkeeping (B10): records live in the internal
    // `$MQTT_sess` stream when JetStream is enabled — they survive
    // restarts and sync cluster-wide; the in-memory index is the serving
    // copy. A session exists from the moment a clean_session=0 CONNECT is
    // accepted, so session_present follows the record's existence.
    let saved = if persistent {
        server.mqtt_get_saved_session(&info.client_id)
    } else {
        // clean_session=1 discards any stored session [MQTT-3.1.2-4].
        delete_session(&server, &info.client_id);
        None
    };
    let session_present = saved.is_some();
    let saved_subs = saved.unwrap_or_default();
    let sess = Arc::new(MqttSession {
        id,
        client_id: info.client_id.clone(),
        tx: sess_tx,
        shutdown: Arc::new(Notify::new()),
        taken_over: AtomicBool::new(false),
        next_pid: AtomicU16::new(1),
        subs: RwLock::new(HashMap::new()),
        persistent,
        filters: RwLock::new(saved_subs.clone()),
    });
    // Register BEFORE the CONNACK so the session (and its takeover of any
    // previous same-id connection) is fully visible once the client
    // observes the acceptance.
    if let Some(old) = server.register_mqtt_session(sess.clone()) {
        old.shutdown_session();
    }
    send(connack(session_present, RC_ACCEPTED));
    // A persistent session exists from the moment it is accepted (even
    // with zero subscriptions yet), and restored subscriptions are
    // silently re-established — retained messages redeliver per filter.
    if persistent {
        save_session(&server, &info.client_id, &saved_subs);
    }
    for (filter, qos) in &saved_subs {
        if let Ok((subject, granted)) = session_subscribe(&server, &sess, filter, *qos) {
            deliver_retained_for(&server, &sess, &subject, granted);
        }
    }

    // --- Steady state ------------------------------------------------------
    let ka = if info.keepalive > 0 {
        Some(Duration::from_millis(info.keepalive as u64 * 1500))
    } else {
        None
    };
    let mut qos2_pending: HashMap<u16, (String, Vec<u8>, bool)> = HashMap::new();
    let mut clean_disconnect = false;

    loop {
        let pkt = tokio::select! {
            r = read_packet(&mut rd, &mut buf, max_body, ka) => match r {
                Ok(p) => p,
                Err(_) => break,
            },
            _ = sess.shutdown.notified() => break,
        };
        match pkt.ptype {
            PKT_PUBLISH => {
                if !handle_publish(&server, &pkt, &mut qos2_pending, &send) {
                    break;
                }
            }
            PKT_PUBREL => {
                // Complete inbound QoS 2: publish now, reply PUBCOMP.
                if pkt.body.len() >= 2 {
                    let pid = u16::from_be_bytes([pkt.body[0], pkt.body[1]]);
                    if let Some((subject, payload, retain)) = qos2_pending.remove(&pid) {
                        apply_retained(&server, &subject, 2, &payload, retain);
                        server.publish(None, GLOBAL_ACCOUNT, &subject, None, None, &payload);
                    }
                    send(ack_frame(PKT_PUBCOMP, pid));
                }
            }
            PKT_PUBACK | PKT_PUBREC | PKT_PUBCOMP => {} // outbound acks: no v0 retry state
            PKT_SUBSCRIBE => {
                if pkt.flags != 0x02 || pkt.body.len() < 2 {
                    break;
                }
                let mut c = Cursor::new(&pkt.body);
                let Ok(pid) = c.u16() else { break };
                let mut codes = Vec::new();
                let mut granted_subs: Vec<(String, u8)> = Vec::new();
                let mut ok = true;
                while !c.done() {
                    let (Ok(filter), Ok(qos)) = (c.text(), c.u8()) else {
                        ok = false;
                        break;
                    };
                    match session_subscribe(&server, &sess, filter, qos) {
                        Ok((subject, granted)) => {
                            codes.push(granted);
                            granted_subs.push((subject, granted));
                            sess.record_filter(filter, qos);
                        }
                        Err(()) => codes.push(0x80),
                    }
                }
                if !ok {
                    break;
                }
                if sess.persistent {
                    save_session(&server, &sess.client_id, &sess.filter_snapshot());
                }
                send(simple_ack(PKT_SUBACK, pid, &codes));
                // Retained delivery follows the SUBACK (Go ordering).
                for (subject, granted) in granted_subs {
                    deliver_retained_for(&server, &sess, &subject, granted);
                }
            }
            PKT_UNSUBSCRIBE => {
                if pkt.flags != 0x02 || pkt.body.len() < 2 {
                    break;
                }
                let mut c = Cursor::new(&pkt.body);
                let Ok(pid) = c.u16() else { break };
                let mut ok = true;
                while !c.done() {
                    let Ok(filter) = c.text() else {
                        ok = false;
                        break;
                    };
                    session_unsubscribe(&server, &sess, filter);
                    sess.forget_filter(filter);
                }
                if !ok {
                    break;
                }
                if sess.persistent {
                    save_session(&server, &sess.client_id, &sess.filter_snapshot());
                }
                send(simple_ack(PKT_UNSUBACK, pid, &[]));
            }
            PKT_PINGREQ => send(frame(PKT_PINGRESP << 4, &[])),
            PKT_DISCONNECT => {
                clean_disconnect = true;
                break;
            }
            _ => break, // unknown packet type: protocol error
        }
    }

    // --- Teardown ----------------------------------------------------------
    server.unregister_mqtt_session(&sess);
    if !clean_disconnect && !sess.was_taken_over() {
        if let Some(will) = info.will {
            apply_retained(&server, &will.subject, will.qos, &will.payload, will.retain);
            server.publish(
                None,
                GLOBAL_ACCOUNT,
                &will.subject,
                None,
                None,
                &will.payload,
            );
        }
    }
    drop(send);
    drop(sess);
    let _ = writer.await;
    Ok(())
}

/// Store/remove a retained message when `retain` is set on a publish.
///
/// With JetStream enabled the record goes through the internal
/// `$MQTT_rmsgs` stream (Go parity): the publish is captured locally AND
/// interest-routes to peers' copies, and the capture hook keeps the
/// in-memory map in sync on every node — so retained survives restarts
/// and propagates across the cluster. Without JS (or if the stream is
/// missing) the map is the store: in-memory, server-local.
fn apply_retained(server: &Server, subject: &str, qos: u8, payload: &[u8], retain: bool) {
    if !retain {
        return;
    }
    let js_ready = server
        .js
        .as_ref()
        .map(|js| js.streams.read().unwrap().contains_key(MQTT_RMSG_STREAM))
        .unwrap_or(false);
    if js_ready {
        let rec = serde_json::json!({
            "q": qos,
            "p": payload,
            "del": payload.is_empty(),
        });
        if let Ok(body) = serde_json::to_vec(&rec) {
            server.publish(
                None,
                GLOBAL_ACCOUNT,
                &format!("{}{}", MQTT_RMSG_PREFIX, subject),
                None,
                None,
                &body,
            );
        }
        return;
    }
    if payload.is_empty() {
        server.mqtt_remove_retained(subject);
    } else {
        server.mqtt_set_retained(subject.to_string(), qos, payload.to_vec());
    }
}

/// Apply one `$MQTT.rmsgs.<subject>` record to the in-memory retained
/// map. Runs on EVERY node that captures the record (origin via the
/// publish path, peers via routed capture) and during startup rebuild.
pub fn apply_retained_record(server: &Server, record_subject: &str, body: &[u8]) {
    let Some(key) = record_subject.strip_prefix(MQTT_RMSG_PREFIX) else {
        return;
    };
    #[derive(serde::Deserialize)]
    struct Rec {
        q: u8,
        p: Vec<u8>,
        #[serde(default)]
        del: bool,
    }
    let Ok(rec) = serde_json::from_slice::<Rec>(body) else {
        return;
    };
    if rec.del || rec.p.is_empty() {
        server.mqtt_remove_retained(key);
    } else {
        server.mqtt_set_retained(key.to_string(), rec.q, rec.p);
    }
}

/// Startup: rebuild the in-memory retained map from the persisted
/// `$MQTT_rmsgs` stream (max_msgs_per_subject=1 keeps only the newest
/// record per topic, so a sequential replay yields the live set).
pub fn rebuild_retained_from_stream(server: &Server) {
    let Some(js) = &server.js else { return };
    let stream = js.streams.read().unwrap().get(MQTT_RMSG_STREAM).cloned();
    let Some(stream) = stream else { return };
    let mut store = stream.store.lock().unwrap();
    let (first, last) = (store.first_seq(), store.last_seq());
    let mut count = 0u64;
    for seq in first..=last {
        let Some(m) = store.get(seq) else { continue };
        apply_retained_record(server, &m.subject, &m.body);
        count += 1;
    }
    if count > 0 {
        tracing::info!(records = count, "MQTT retained messages restored");
    }
}

/// Returns false when the connection must be closed (protocol error).
fn handle_publish<F: Fn(Bytes)>(
    server: &Server,
    pkt: &Packet,
    qos2_pending: &mut HashMap<u16, (String, Vec<u8>, bool)>,
    send: &F,
) -> bool {
    let mut c = Cursor::new(&pkt.body);
    let Ok(topic) = c.text() else {
        return false;
    };
    let qos = (pkt.flags >> 1) & 0x03;
    if qos == 3 || topic.is_empty() {
        return false;
    }
    let pid = if qos > 0 {
        match c.u16() {
            Ok(p) => p,
            Err(_) => return false,
        }
    } else {
        0
    };
    let payload = c.rest();
    if payload.len() > server.opts.max_payload {
        return false;
    }
    let Ok(subject) = mqtt_to_subject(topic, false) else {
        return false;
    };
    if subject.starts_with(MQTT_PREFIX) {
        return false; // internal subject (Go parity)
    }
    let retain = pkt.flags & 0x01 != 0;
    match qos {
        0 => {
            apply_retained(server, &subject, 0, payload, retain);
            server.publish(None, GLOBAL_ACCOUNT, &subject, None, None, payload);
        }
        1 => {
            apply_retained(server, &subject, 1, payload, retain);
            server.publish(None, GLOBAL_ACCOUNT, &subject, None, None, payload);
            send(ack_frame(PKT_PUBACK, pid));
        }
        _ => {
            // QoS 2: hold until PUBREL, then publish exactly once.
            qos2_pending.insert(pid, (subject, payload.to_vec(), retain));
            send(ack_frame(PKT_PUBREC, pid));
        }
    }
    true
}

/// Read bytes until one full packet can be decoded, applying `timeout` to
/// each individual socket read (keepalive enforcement).
async fn read_packet<R>(
    rd: &mut R,
    buf: &mut Vec<u8>,
    max_body: usize,
    timeout: Option<Duration>,
) -> Result<Packet, ()>
where
    R: AsyncReadExt + Unpin,
{
    let mut tmp = [0u8; 8192];
    loop {
        match try_decode(buf, max_body) {
            Ok(Some((pkt, n))) => {
                buf.drain(..n);
                return Ok(pkt);
            }
            Ok(None) => {}
            Err(_) => return Err(()),
        }
        let n = match timeout {
            Some(d) => match tokio::time::timeout(d, rd.read(&mut tmp)).await {
                Ok(r) => r.map_err(|_| ())?,
                Err(_) => return Err(()),
            },
            None => rd.read(&mut tmp).await.map_err(|_| ())?,
        };
        if n == 0 {
            return Err(());
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn s(r: Result<String, String>) -> String {
        r.unwrap()
    }

    #[test]
    fn conversion_plain_topics() {
        assert_eq!(s(mqtt_to_subject("foo/bar", false)), "foo.bar");
        assert_eq!(s(mqtt_to_subject("foo", false)), "foo");
        assert_eq!(s(mqtt_to_subject("a/b/c", false)), "a.b.c");
    }

    #[test]
    fn conversion_escaping() {
        // Go doc vectors.
        assert_eq!(s(mqtt_to_subject("/foo", false)), "/.foo");
        assert_eq!(s(mqtt_to_subject("foo/", false)), "foo./");
        assert_eq!(s(mqtt_to_subject("foo//bar", false)), "foo./.bar");
        assert_eq!(s(mqtt_to_subject("foo.bar", false)), "foo//bar");
        assert_eq!(s(mqtt_to_subject("a./b", false)), "a//.b");
        // Trailing '.' after conversion gets '/' appended.
        assert_eq!(s(mqtt_to_subject("/", false)), "/./");
        assert_eq!(s(mqtt_to_subject(".", false)), "//");
        assert_eq!(subject_to_mqtt_topic("/./"), "/");
        // Doubled leading slashes.
        assert_eq!(s(mqtt_to_subject("//a", false)), "/./.a");
    }

    #[test]
    fn conversion_wildcards() {
        assert_eq!(s(mqtt_to_subject("a/+/b", true)), "a.*.b");
        assert_eq!(s(mqtt_to_subject("a/#", true)), "a.>");
        assert_eq!(s(mqtt_to_subject("#", true)), ">");
        assert_eq!(s(mqtt_to_subject("+", true)), "*");
        // Wildcards rejected in publish topics [MQTT-3.3.2-2].
        assert!(mqtt_to_subject("a/+", false).is_err());
        assert!(mqtt_to_subject("a/#", false).is_err());
    }

    #[test]
    fn conversion_rejects_bad_chars() {
        for t in ["a b", "a\tb", "a\nb", "a\rb", "a\x0cb", "a\x7fb"] {
            assert!(mqtt_to_subject(t, true).is_err(), "{:?}", t);
        }
    }

    #[test]
    fn conversion_roundtrip() {
        // Every valid non-wildcard topic must survive topic -> subject ->
        // topic (the reverse map is publish-direction only, like Go's).
        for t in [
            "foo/bar",
            "/foo",
            "foo/",
            "foo//bar",
            "foo.bar",
            "a.b/c.d",
            "/a/b/",
            "a/",
            "//a",
            "a./b",
            "/",
            "sports/tennis/player1/ranking",
        ] {
            let subj = s(mqtt_to_subject(t, false));
            assert_eq!(
                subject_to_mqtt_topic(&subj),
                t,
                "topic {:?} subj {:?}",
                t,
                subj
            );
        }
    }

    #[test]
    fn subject_to_topic_vectors() {
        assert_eq!(subject_to_mqtt_topic("foo.bar"), "foo/bar");
        assert_eq!(subject_to_mqtt_topic("/.foo"), "/foo");
        assert_eq!(subject_to_mqtt_topic("foo./"), "foo/");
        assert_eq!(subject_to_mqtt_topic("foo//bar"), "foo.bar");
        assert_eq!(subject_to_mqtt_topic("foo./.bar"), "foo//bar");
        assert_eq!(subject_to_mqtt_topic("//"), ".");
    }

    #[test]
    fn level_up_detection() {
        assert!(need_level_up("a.>"));
        assert!(need_level_up("/.>"));
        assert!(!need_level_up(">"));
        assert!(!need_level_up("a.*"));
        assert!(!need_level_up("a.b"));
    }

    #[test]
    fn varint_roundtrip() {
        for n in [0usize, 1, 127, 128, 16383, 16384, 2097151, 268435455] {
            let mut v = Vec::new();
            put_varint(&mut v, n);
            // Decode via try_decode with a body of n zeros is too big for
            // large n; decode the varint manually.
            let mut len = 0usize;
            let mut mult = 1usize;
            for b in &v {
                len += (b & 0x7f) as usize * mult;
                mult *= 128;
            }
            assert_eq!(len, n);
        }
    }

    #[test]
    fn decode_fragmented_packet() {
        let p = publish_frame(b"a/b", b"hello", 1, false, Some(7));
        // Feed one byte at a time.
        let mut buf = Vec::new();
        for (i, b) in p.iter().enumerate() {
            buf.push(*b);
            let r = try_decode(&buf, 1024).unwrap();
            if i + 1 == p.len() {
                let (pkt, n) = r.expect("complete packet");
                assert_eq!(n, p.len());
                assert_eq!(pkt.ptype, PKT_PUBLISH);
                assert_eq!(pkt.flags, 0x02);
                let mut c = Cursor::new(&pkt.body);
                assert_eq!(c.text().unwrap(), "a/b");
                assert_eq!(c.u16().unwrap(), 7);
                assert_eq!(c.rest(), b"hello");
            } else {
                assert!(r.is_none(), "decoded too early at {}", i);
            }
        }
    }

    #[test]
    fn decode_two_packets_in_one_read() {
        let a = frame(PKT_PINGREQ << 4, &[]);
        let b = connack(false, 0);
        let mut buf = Vec::new();
        buf.extend_from_slice(&a);
        buf.extend_from_slice(&b);
        let (p1, n1) = try_decode(&buf, 1024).unwrap().unwrap();
        assert_eq!(p1.ptype, PKT_PINGREQ);
        buf.drain(..n1);
        let (p2, _) = try_decode(&buf, 1024).unwrap().unwrap();
        assert_eq!(p2.ptype, PKT_CONNACK);
        assert_eq!(p2.body, vec![0, 0]);
    }

    #[test]
    fn decode_rejects_oversize() {
        let mut buf = vec![PKT_PUBLISH << 4, 0x80, 0x80, 0x04]; // 65536
        buf.resize(20, 0);
        assert!(try_decode(&buf, 1024).is_err());
    }

    #[test]
    fn parse_connect_minimal() {
        let mut body = Vec::new();
        put_data(&mut body, b"MQTT");
        body.push(4); // level
        body.push(0x02); // clean session
        put_u16(&mut body, 60); // keepalive
        put_data(&mut body, b"client-1");
        let info = parse_connect(&body).unwrap();
        assert_eq!(info.client_id, "client-1");
        assert_eq!(info.keepalive, 60);
        assert!(info.will.is_none());
    }

    #[test]
    fn parse_connect_full() {
        let mut body = Vec::new();
        put_data(&mut body, b"MQTT");
        body.push(4);
        // username|password|will retain|will qos1|will flag|clean
        body.push(0x80 | 0x40 | 0x20 | 0x08 | 0x04 | 0x02);
        put_u16(&mut body, 30);
        put_data(&mut body, b"cid");
        put_data(&mut body, b"will/topic");
        put_data(&mut body, b"bye");
        put_data(&mut body, b"alice");
        put_data(&mut body, b"s3cret");
        let info = parse_connect(&body).unwrap();
        assert_eq!(info.client_id, "cid");
        let w = info.will.unwrap();
        assert_eq!(w.subject, "will.topic");
        assert_eq!(w.qos, 1);
        assert!(w.retain);
        assert_eq!(w.payload, b"bye");
        assert_eq!(info.username.as_deref(), Some("alice"));
        assert_eq!(info.password.as_deref(), Some(&b"s3cret"[..]));
    }

    #[test]
    fn parse_connect_rejects() {
        // Bad protocol level -> CONNACK rc 1.
        let mut body = Vec::new();
        put_data(&mut body, b"MQTT");
        body.push(5);
        body.push(0x02);
        put_u16(&mut body, 30);
        put_data(&mut body, b"cid");
        assert!(matches!(parse_connect(&body), Err(Some(RC_BAD_PROTOCOL))));
        // Empty client id -> rc 2.
        let mut body = Vec::new();
        put_data(&mut body, b"MQTT");
        body.push(4);
        body.push(0x02);
        put_u16(&mut body, 30);
        put_data(&mut body, b"");
        assert!(matches!(parse_connect(&body), Err(Some(RC_ID_REJECTED))));
        // Reserved bit set -> silent close.
        let mut body = Vec::new();
        put_data(&mut body, b"MQTT");
        body.push(4);
        body.push(0x03);
        put_u16(&mut body, 30);
        put_data(&mut body, b"cid");
        assert!(matches!(parse_connect(&body), Err(None)));
    }

    #[test]
    fn parse_connect_mqisdp() {
        let mut body = Vec::new();
        put_data(&mut body, b"MQIsdp");
        body.push(3);
        body.push(0x02);
        put_u16(&mut body, 45);
        put_data(&mut body, b"old-client");
        let info = parse_connect(&body).unwrap();
        assert_eq!(info.client_id, "old-client");
        assert_eq!(info.keepalive, 45);
    }
}
