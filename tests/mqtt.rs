//! Integration tests for the MQTT 3.1.1 adapter: handshake + CONNACK codes,
//! QoS 0/1/2 publishes, wildcard subscriptions (including the Go-parity
//! '#' level-up), retained messages, wills, takeover, keepalive, and
//! MQTT<->NATS cross-protocol delivery through the shared subject space.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rust_nats_server::mqtt::{
    try_decode, Packet, PKT_CONNACK, PKT_CONNECT, PKT_DISCONNECT, PKT_PINGREQ, PKT_PINGRESP,
    PKT_PUBACK, PKT_PUBCOMP, PKT_PUBLISH, PKT_PUBREC, PKT_PUBREL, PKT_SUBACK, PKT_SUBSCRIBE,
    PKT_UNSUBACK, PKT_UNSUBSCRIBE, RC_ACCEPTED, RC_BAD_CREDENTIALS, RC_BAD_PROTOCOL,
    RC_ID_REJECTED, RC_NOT_AUTHORIZED,
};
use rust_nats_server::opts::UserCred;
use rust_nats_server::route::{accept_routes, dial_loop, normalize_url};
use rust_nats_server::server::Server;
use rust_nats_server::Options;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

// ---------------------------------------------------------------------------
// Frame builders (client side)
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

fn frame(header: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![header];
    put_varint(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

struct ConnOpts<'a> {
    cid: &'a str,
    user: Option<&'a str>,
    pass: Option<&'a str>,
    will: Option<(&'a str, &'a [u8], bool, u8)>, // topic, payload, retain, qos
    name: &'a [u8],
    level: u8,
    keepalive: u16,
    /// clean_session flag (true = discard any stored session).
    clean: bool,
}

impl<'a> Default for ConnOpts<'a> {
    fn default() -> Self {
        Self {
            cid: "test-client",
            user: None,
            pass: None,
            will: None,
            name: b"MQTT",
            level: 4,
            keepalive: 30,
            clean: true,
        }
    }
}

fn connect_pkt(o: &ConnOpts) -> Vec<u8> {
    let mut flags = if o.clean { 0x02u8 } else { 0 };
    if let Some((_, _, retain, qos)) = o.will {
        flags |= 0x04 | ((qos & 3) << 3);
        if retain {
            flags |= 0x20;
        }
    }
    if o.pass.is_some() {
        flags |= 0x40;
    }
    if o.user.is_some() {
        flags |= 0x80;
    }
    let mut body = Vec::new();
    put_data(&mut body, o.name);
    body.push(o.level);
    body.push(flags);
    put_u16(&mut body, o.keepalive);
    put_data(&mut body, o.cid.as_bytes());
    if let Some((t, p, _, _)) = o.will {
        put_data(&mut body, t.as_bytes());
        put_data(&mut body, p);
    }
    if let Some(u) = o.user {
        put_data(&mut body, u.as_bytes());
    }
    if let Some(p) = o.pass {
        put_data(&mut body, p.as_bytes());
    }
    frame(PKT_CONNECT << 4, &body)
}

fn subscribe_pkt(pid: u16, filters: &[(&str, u8)]) -> Vec<u8> {
    let mut body = Vec::new();
    put_u16(&mut body, pid);
    for (f, q) in filters {
        put_data(&mut body, f.as_bytes());
        body.push(*q);
    }
    frame((PKT_SUBSCRIBE << 4) | 0x02, &body)
}

fn unsubscribe_pkt(pid: u16, filters: &[&str]) -> Vec<u8> {
    let mut body = Vec::new();
    put_u16(&mut body, pid);
    for f in filters {
        put_data(&mut body, f.as_bytes());
    }
    frame((PKT_UNSUBSCRIBE << 4) | 0x02, &body)
}

fn publish_pkt(topic: &str, payload: &[u8], qos: u8, retain: bool, pid: u16) -> Vec<u8> {
    let mut body = Vec::new();
    put_data(&mut body, topic.as_bytes());
    if qos > 0 {
        put_u16(&mut body, pid);
    }
    body.extend_from_slice(payload);
    frame((PKT_PUBLISH << 4) | ((qos & 3) << 1) | retain as u8, &body)
}

fn ack_pkt(ptype: u8, pid: u16) -> Vec<u8> {
    let flags = if ptype == PKT_PUBREL { 0x02 } else { 0 };
    frame((ptype << 4) | flags, &pid.to_be_bytes())
}

#[derive(Debug)]
struct Pub {
    topic: String,
    payload: Vec<u8>,
    qos: u8,
    retain: bool,
    pid: u16,
}

fn parse_publish(pkt: &Packet) -> Pub {
    let b = &pkt.body;
    let tl = u16::from_be_bytes([b[0], b[1]]) as usize;
    let topic = String::from_utf8(b[2..2 + tl].to_vec()).unwrap();
    let qos = (pkt.flags >> 1) & 3;
    let mut i = 2 + tl;
    let mut pid = 0;
    if qos > 0 {
        pid = u16::from_be_bytes([b[i], b[i + 1]]);
        i += 2;
    }
    Pub {
        topic,
        payload: b[i..].to_vec(),
        qos,
        retain: pkt.flags & 1 == 1,
        pid,
    }
}

// ---------------------------------------------------------------------------
// Raw MQTT client
// ---------------------------------------------------------------------------

struct MqttC {
    r: tokio::net::tcp::OwnedReadHalf,
    w: tokio::net::tcp::OwnedWriteHalf,
    buf: Vec<u8>,
}

async fn dial(port: u16) -> TcpStream {
    for _ in 0..100 {
        if let Ok(st) = TcpStream::connect(("127.0.0.1", port)).await {
            st.set_nodelay(true).unwrap();
            return st;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("mqtt port {} never came up", port);
}

impl MqttC {
    /// CONNECT with defaults; asserts CONNACK rc 0.
    async fn connect(port: u16, cid: &str) -> Self {
        let (c, rc) = Self::connect_opts(
            port,
            ConnOpts {
                cid,
                ..Default::default()
            },
        )
        .await;
        assert_eq!(rc, RC_ACCEPTED, "expected accepted CONNACK");
        c
    }

    /// Full control over the CONNECT; returns the CONNACK return code.
    async fn connect_opts(port: u16, o: ConnOpts<'_>) -> (Self, u8) {
        let (c, rc, _sp) = Self::connect_full(port, o).await;
        (c, rc)
    }

    /// Like `connect_opts` but also surfaces the session-present flag
    /// (persistent-session tests).
    async fn connect_full(port: u16, o: ConnOpts<'_>) -> (Self, u8, bool) {
        let (r, mut w) = dial(port).await.into_split();
        w.write_all(&connect_pkt(&o)).await.unwrap();
        w.flush().await.unwrap();
        let mut c = Self {
            r,
            w,
            buf: Vec::new(),
        };
        let pkt = c.next_pkt(Duration::from_secs(5)).await.expect("CONNACK");
        assert_eq!(pkt.ptype, PKT_CONNACK, "expected CONNACK first");
        let sp = pkt.body[0] & 0x01 == 1;
        (c, pkt.body[1], sp)
    }

    async fn send(&mut self, data: &[u8]) {
        self.w.write_all(data).await.unwrap();
        self.w.flush().await.unwrap();
    }

    /// Next complete packet within `d`; None on timeout or clean EOF.
    async fn try_next_pkt(&mut self, d: Duration) -> Option<Packet> {
        let mut tmp = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + d;
        loop {
            if let Ok(Some((pkt, n))) = try_decode(&self.buf, 1024 * 1024) {
                self.buf.drain(..n);
                return Some(pkt);
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return None;
            }
            match tokio::time::timeout(deadline - now, self.r.read(&mut tmp)).await {
                Ok(Ok(0)) => return None, // EOF: server closed
                Ok(Ok(n)) => self.buf.extend_from_slice(&tmp[..n]),
                _ => return None,
            }
        }
    }

    async fn next_pkt(&mut self, d: Duration) -> Option<Packet> {
        let p = self.try_next_pkt(d).await;
        assert!(p.is_some(), "timed out waiting for packet");
        p
    }

    async fn expect_publish(&mut self) -> Pub {
        let pkt = self.next_pkt(Duration::from_secs(5)).await.unwrap();
        assert_eq!(pkt.ptype, PKT_PUBLISH, "expected PUBLISH, got {:?}", pkt);
        parse_publish(&pkt)
    }

    async fn subscribe(&mut self, pid: u16, filters: &[(&str, u8)]) -> Vec<u8> {
        self.send(&subscribe_pkt(pid, filters)).await;
        let pkt = self.next_pkt(Duration::from_secs(5)).await.unwrap();
        assert_eq!(pkt.ptype, PKT_SUBACK);
        assert_eq!(u16::from_be_bytes([pkt.body[0], pkt.body[1]]), pid);
        pkt.body[2..].to_vec()
    }

    async fn unsubscribe(&mut self, pid: u16, filters: &[&str]) {
        self.send(&unsubscribe_pkt(pid, filters)).await;
        let pkt = self.next_pkt(Duration::from_secs(5)).await.unwrap();
        assert_eq!(pkt.ptype, PKT_UNSUBACK);
        assert_eq!(u16::from_be_bytes([pkt.body[0], pkt.body[1]]), pid);
    }

    /// Abrupt close (no DISCONNECT): the will must fire.
    fn abort(self) {
        drop(self);
    }
}

// ---------------------------------------------------------------------------
// Minimal raw NATS client for cross-protocol checks
// ---------------------------------------------------------------------------

struct Raw {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
}

impl Raw {
    async fn connect(port: u16) -> Self {
        let mut st = None;
        for _ in 0..100 {
            if let Ok(s) = TcpStream::connect(("127.0.0.1", port)).await {
                st = Some(s);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let s = st.expect("nats port never came up");
        s.set_nodelay(true).unwrap();
        let (r, mut w) = s.into_split();
        let mut r = BufReader::new(r);
        let mut info = String::new();
        r.read_line(&mut info).await.unwrap();
        assert!(info.starts_with("INFO "));
        w.write_all(b"CONNECT {\"verbose\":false}\r\n")
            .await
            .unwrap();
        w.flush().await.unwrap();
        Self { r, w }
    }

    async fn send(&mut self, data: &str) {
        self.w.write_all(data.as_bytes()).await.unwrap();
        self.w.flush().await.unwrap();
    }

    async fn send_pub(&mut self, subject: &str, payload: &[u8]) {
        let head = format!("PUB {} {}\r\n", subject, payload.len());
        self.w.write_all(head.as_bytes()).await.unwrap();
        self.w.write_all(payload).await.unwrap();
        self.w.write_all(b"\r\n").await.unwrap();
        self.w.flush().await.unwrap();
    }

    /// Next MSG (subject, payload); skips PONG/+OK noise.
    async fn next_msg(&mut self) -> (String, Vec<u8>) {
        loop {
            let mut line = String::new();
            tokio::time::timeout(Duration::from_secs(5), self.r.read_line(&mut line))
                .await
                .expect("nats read timed out")
                .unwrap();
            if line.is_empty() {
                panic!("nats connection closed");
            }
            if let Some(rest) = line.strip_prefix("MSG ") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                let (subject, len) = match parts.len() {
                    3 => (parts[0], parts[2]),
                    4 => (parts[0], parts[3]),
                    _ => panic!("bad MSG line: {}", line),
                };
                let n: usize = len.parse().unwrap();
                let mut payload = vec![0u8; n];
                self.r.read_exact(&mut payload).await.unwrap();
                let mut crlf = [0u8; 2];
                self.r.read_exact(&mut crlf).await.unwrap();
                return (subject.to_string(), payload);
            }
        }
    }

    /// Request/reply against the JS API; returns the parsed JSON reply.
    async fn request(&mut self, subject: &str, payload: &[u8]) -> serde_json::Value {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let inbox = format!("_INBOX.mq.{}", n);
        self.send(&format!("SUB {} rq{}\r\n", inbox, n)).await;
        let head = format!("PUB {} {} {}\r\n", subject, inbox, payload.len());
        self.w.write_all(head.as_bytes()).await.unwrap();
        self.w.write_all(payload).await.unwrap();
        self.w.write_all(b"\r\n").await.unwrap();
        self.w.flush().await.unwrap();
        loop {
            let mut line = String::new();
            tokio::time::timeout(Duration::from_secs(10), self.r.read_line(&mut line))
                .await
                .expect("request timed out")
                .unwrap();
            if line.is_empty() {
                panic!("nats connection closed during request");
            }
            if let Some(rest) = line.strip_prefix("MSG ") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                let len = parts.last().unwrap();
                let n: usize = len.parse().unwrap();
                let mut body = vec![0u8; n];
                self.r.read_exact(&mut body).await.unwrap();
                let mut crlf = [0u8; 2];
                self.r.read_exact(&mut crlf).await.unwrap();
                return serde_json::from_slice(&body).unwrap_or(serde_json::Value::String(
                    String::from_utf8_lossy(&body).into_owned(),
                ));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Node fixture
// ---------------------------------------------------------------------------

struct Node {
    server: Arc<Server>,
    nats_port: u16,
    mqtt_port: u16,
}

async fn spawn_node(mut opts: Options) -> Node {
    let cl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nats_port = cl.local_addr().unwrap().port();
    let ml = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mqtt_port = ml.local_addr().unwrap().port();
    opts.mqtt_listen = Some(mqtt_port);
    let server = Server::new(opts);
    let s = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = s.serve(cl).await;
    });
    let s = Arc::clone(&server);
    tokio::spawn(async move {
        rust_nats_server::mqtt::accept_mqtt(s, ml).await;
    });
    Node {
        server,
        nats_port,
        mqtt_port,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn connect_ping_disconnect() {
    let n = spawn_node(Options::default()).await;
    let mut c = MqttC::connect(n.mqtt_port, "c-ping").await;
    assert_eq!(n.server.num_mqtt_clients(), 1);

    c.send(&frame(PKT_PINGREQ << 4, &[])).await;
    let pkt = c.next_pkt(Duration::from_secs(5)).await.unwrap();
    assert_eq!(pkt.ptype, PKT_PINGRESP);

    c.send(&frame(PKT_DISCONNECT << 4, &[])).await;
    // Clean disconnect: server closes the socket.
    assert!(c.try_next_pkt(Duration::from_secs(3)).await.is_none());
    for _ in 0..100 {
        if n.server.num_mqtt_clients() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("session was not unregistered");
}

#[tokio::test]
async fn connack_return_codes() {
    let n = spawn_node(Options::default()).await;

    // MQTT 5 protocol level -> unacceptable protocol version, then close.
    let (mut c, rc) = MqttC::connect_opts(
        n.mqtt_port,
        ConnOpts {
            cid: "c-v5",
            level: 5,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(rc, RC_BAD_PROTOCOL);
    assert!(c.try_next_pkt(Duration::from_secs(2)).await.is_none());

    // Empty client id -> identifier rejected.
    let (_c, rc) = MqttC::connect_opts(
        n.mqtt_port,
        ConnOpts {
            cid: "",
            ..Default::default()
        },
    )
    .await;
    assert_eq!(rc, RC_ID_REJECTED);

    // MQTT 3.1 (MQIsdp level 3) is accepted.
    let (_c, rc) = MqttC::connect_opts(
        n.mqtt_port,
        ConnOpts {
            cid: "c-31",
            name: b"MQIsdp",
            level: 3,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(rc, RC_ACCEPTED);
}

#[tokio::test]
async fn pubsub_qos0_between_mqtt_clients() {
    let n = spawn_node(Options::default()).await;
    let mut sub = MqttC::connect(n.mqtt_port, "sub0").await;
    let mut pubr = MqttC::connect(n.mqtt_port, "pub0").await;

    let codes = sub.subscribe(1, &[("a/b", 0)]).await;
    assert_eq!(codes, vec![0]);

    pubr.send(&publish_pkt("a/b", b"hello", 0, false, 0)).await;
    let m = sub.expect_publish().await;
    assert_eq!(m.topic, "a/b");
    assert_eq!(m.payload, b"hello");
    assert_eq!(m.qos, 0);
    assert!(!m.retain);
}

#[tokio::test]
async fn qos1_puback_and_qos1_delivery() {
    let n = spawn_node(Options::default()).await;
    let mut sub = MqttC::connect(n.mqtt_port, "sub1").await;
    let mut pubr = MqttC::connect(n.mqtt_port, "pub1").await;

    let codes = sub.subscribe(1, &[("q1/topic", 1)]).await;
    assert_eq!(codes, vec![1], "QoS 1 must be granted as requested");

    pubr.send(&publish_pkt("q1/topic", b"payload", 1, false, 42))
        .await;
    let pkt = pubr.next_pkt(Duration::from_secs(5)).await.unwrap();
    assert_eq!(pkt.ptype, PKT_PUBACK);
    assert_eq!(u16::from_be_bytes([pkt.body[0], pkt.body[1]]), 42);

    let m = sub.expect_publish().await;
    assert_eq!(m.topic, "q1/topic");
    assert_eq!(m.payload, b"payload");
    assert_eq!(m.qos, 1);
    assert!(m.pid > 0, "QoS1 delivery needs a packet id");
}

#[tokio::test]
async fn qos2_pubrec_pubrel_pubcomp() {
    let n = spawn_node(Options::default()).await;
    let mut nats = Raw::connect(n.nats_port).await;
    nats.send("SUB q2.test s1\r\n").await;

    let mut pubr = MqttC::connect(n.mqtt_port, "pub2").await;
    pubr.send(&publish_pkt("q2/test", b"exactly-once", 2, false, 9))
        .await;
    let pkt = pubr.next_pkt(Duration::from_secs(5)).await.unwrap();
    assert_eq!(pkt.ptype, PKT_PUBREC);
    assert_eq!(u16::from_be_bytes([pkt.body[0], pkt.body[1]]), 9);

    // Nothing may reach NATS before PUBREL.
    pubr.send(&ack_pkt(PKT_PUBREL, 9)).await;
    let pkt = pubr.next_pkt(Duration::from_secs(5)).await.unwrap();
    assert_eq!(pkt.ptype, PKT_PUBCOMP);
    assert_eq!(u16::from_be_bytes([pkt.body[0], pkt.body[1]]), 9);

    let (subject, payload) = nats.next_msg().await;
    assert_eq!(subject, "q2.test");
    assert_eq!(payload, b"exactly-once");
}

#[tokio::test]
async fn wildcards_plus_and_hash_level_up() {
    let n = spawn_node(Options::default()).await;
    let mut sub = MqttC::connect(n.mqtt_port, "subw").await;
    let mut pubr = MqttC::connect(n.mqtt_port, "pubw").await;

    let codes = sub.subscribe(1, &[("a/+/c", 0), ("x/#", 0)]).await;
    assert_eq!(codes, vec![0, 0]);

    pubr.send(&publish_pkt("a/b/c", b"pm", 0, false, 0)).await;
    let m = sub.expect_publish().await;
    assert_eq!(m.topic, "a/b/c");
    assert_eq!(m.payload, b"pm");

    pubr.send(&publish_pkt("x/y/z", b"deep", 0, false, 0)).await;
    let m = sub.expect_publish().await;
    assert_eq!(m.topic, "x/y/z");
    assert_eq!(m.payload, b"deep");

    // '#' matches the parent level too (Go: level-up sub on "x").
    pubr.send(&publish_pkt("x", b"parent", 0, false, 0)).await;
    let m = sub.expect_publish().await;
    assert_eq!(m.topic, "x");
    assert_eq!(m.payload, b"parent");

    // Non-matching topic: nothing arrives.
    pubr.send(&publish_pkt("a/b/d", b"no", 0, false, 0)).await;
    if let Some(pkt) = sub.try_next_pkt(Duration::from_millis(400)).await {
        let detail = (pkt.ptype == PKT_PUBLISH).then(|| parse_publish(&pkt));
        panic!(
            "unexpected packet: type={} flags={} {:?}",
            pkt.ptype, pkt.flags, detail
        );
    }
}

#[tokio::test]
async fn mqtt_publish_reaches_nats_subscriber() {
    let n = spawn_node(Options::default()).await;
    let mut nats = Raw::connect(n.nats_port).await;
    nats.send("SUB foo.bar s1\r\n").await;
    nats.send("SUB foo.> s2\r\n").await;

    let mut pubr = MqttC::connect(n.mqtt_port, "pubx").await;
    pubr.send(&publish_pkt("foo/bar", b"cross", 0, false, 0))
        .await;

    let (s1, p1) = nats.next_msg().await;
    let (s2, p2) = nats.next_msg().await;
    let got: Vec<(String, Vec<u8>)> = vec![(s1, p1), (s2, p2)];
    assert!(got.iter().all(|(_, p)| p == b"cross"));
    assert!(got.iter().any(|(s, _)| s == "foo.bar"));
}

#[tokio::test]
async fn nats_publish_reaches_mqtt_subscriber() {
    let n = spawn_node(Options::default()).await;
    let mut sub = MqttC::connect(n.mqtt_port, "subn").await;
    let codes = sub.subscribe(1, &[("foo/+", 0)]).await;
    assert_eq!(codes, vec![0]);

    let mut nats = Raw::connect(n.nats_port).await;
    nats.send_pub("foo.baz", b"from-nats").await;

    let m = sub.expect_publish().await;
    assert_eq!(m.topic, "foo/baz", "subject must convert back to a topic");
    assert_eq!(m.payload, b"from-nats");
}

#[tokio::test]
async fn nats_escaped_subjects_roundtrip_to_mqtt_topics() {
    let n = spawn_node(Options::default()).await;
    let mut sub = MqttC::connect(n.mqtt_port, "sube").await;
    // Escaping vectors from the Go conversion rules.
    let codes = sub
        .subscribe(
            1,
            &[("/lead", 0), ("trail/", 0), ("doub//le", 0), ("dot.ted", 0)],
        )
        .await;
    assert_eq!(codes, vec![0, 0, 0, 0]);

    let mut nats = Raw::connect(n.nats_port).await;
    for (subj, expect) in [
        ("/.lead", "/lead"),
        ("trail./", "trail/"),
        ("doub./.le", "doub//le"),
        ("dot//ted", "dot.ted"),
    ] {
        nats.send_pub(subj, b"x").await;
        let m = sub.expect_publish().await;
        assert_eq!(m.topic, expect, "subject {} back-conversion", subj);
    }
}

#[tokio::test]
async fn retained_messages() {
    let n = spawn_node(Options::default()).await;
    let mut pubr = MqttC::connect(n.mqtt_port, "pubr").await;
    pubr.send(&publish_pkt("ret/ained", b"R", 0, true, 0)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Exact-topic subscribe receives the retained copy (retain flag set).
    let mut s1 = MqttC::connect(n.mqtt_port, "rets1").await;
    let codes = s1.subscribe(1, &[("ret/ained", 1)]).await;
    assert_eq!(codes, vec![1]);
    let m = s1.expect_publish().await;
    assert_eq!(m.topic, "ret/ained");
    assert_eq!(m.payload, b"R");
    assert!(m.retain);

    // Wildcard subscribe also receives it.
    let mut s2 = MqttC::connect(n.mqtt_port, "rets2").await;
    s2.subscribe(2, &[("ret/#", 0)]).await;
    let m = s2.expect_publish().await;
    assert_eq!(m.topic, "ret/ained");
    assert!(m.retain);

    // Empty retained payload removes the entry.
    pubr.send(&publish_pkt("ret/ained", b"", 0, true, 0)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut s3 = MqttC::connect(n.mqtt_port, "rets3").await;
    s3.subscribe(3, &[("ret/ained", 0)]).await;
    assert!(s3.try_next_pkt(Duration::from_millis(400)).await.is_none());
}

#[tokio::test]
async fn will_fires_on_abrupt_close_only() {
    let n = spawn_node(Options::default()).await;
    let mut sub = MqttC::connect(n.mqtt_port, "subw2").await;
    sub.subscribe(1, &[("will/topic", 0)]).await;

    // Abrupt close: will published.
    let c1 = MqttC::connect_opts(
        n.mqtt_port,
        ConnOpts {
            cid: "willer",
            will: Some(("will/topic", b"bye", false, 0)),
            ..Default::default()
        },
    )
    .await
    .0;
    tokio::time::sleep(Duration::from_millis(100)).await;
    c1.abort();
    let m = sub.expect_publish().await;
    assert_eq!(m.topic, "will/topic");
    assert_eq!(m.payload, b"bye");

    // Clean DISCONNECT: will suppressed.
    let mut c2 = MqttC::connect_opts(
        n.mqtt_port,
        ConnOpts {
            cid: "willer2",
            will: Some(("will/topic", b"never", false, 0)),
            ..Default::default()
        },
    )
    .await
    .0;
    c2.send(&frame(PKT_DISCONNECT << 4, &[])).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(sub.try_next_pkt(Duration::from_millis(400)).await.is_none());
}

#[tokio::test]
async fn unsubscribe_stops_delivery() {
    let n = spawn_node(Options::default()).await;
    let mut sub = MqttC::connect(n.mqtt_port, "subu").await;
    let mut pubr = MqttC::connect(n.mqtt_port, "pubu").await;
    sub.subscribe(1, &[("u/test", 0)]).await;

    pubr.send(&publish_pkt("u/test", b"one", 0, false, 0)).await;
    assert_eq!(sub.expect_publish().await.payload, b"one");

    sub.unsubscribe(2, &["u/test"]).await;
    pubr.send(&publish_pkt("u/test", b"two", 0, false, 0)).await;
    assert!(sub.try_next_pkt(Duration::from_millis(400)).await.is_none());
}

#[tokio::test]
async fn takeover_closes_previous_connection() {
    let n = spawn_node(Options::default()).await;
    let mut c1 = MqttC::connect(n.mqtt_port, "dup").await;
    let _c2 = MqttC::connect(n.mqtt_port, "dup").await;

    // The displaced connection is closed without a will firing.
    assert!(c1.try_next_pkt(Duration::from_secs(3)).await.is_none());
    for _ in 0..100 {
        if n.server.num_mqtt_clients() == 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("takeover left {} sessions", n.server.num_mqtt_clients());
}

#[tokio::test]
async fn keepalive_timeout_disconnects() {
    let n = spawn_node(Options::default()).await;
    let mut c = MqttC::connect_opts(
        n.mqtt_port,
        ConnOpts {
            cid: "sleepy",
            keepalive: 1,
            ..Default::default()
        },
    )
    .await
    .0;
    // 1.5s server-side timeout: EOF within ~3s without any packet.
    assert!(c.try_next_pkt(Duration::from_secs(4)).await.is_none());
}

#[tokio::test]
async fn auth_maps_to_nats_users() {
    let opts = Options {
        users: vec![UserCred {
            account: "$G".to_string(),
            user: "alice".to_string(),
            pass: "s3cret".to_string(),
        }],
        ..Default::default()
    };
    let n = spawn_node(opts).await;

    // No credentials -> not authorized.
    let (_c, rc) = MqttC::connect_opts(
        n.mqtt_port,
        ConnOpts {
            cid: "a1",
            ..Default::default()
        },
    )
    .await;
    assert_eq!(rc, RC_NOT_AUTHORIZED);

    // Wrong password -> bad credentials.
    let (_c, rc) = MqttC::connect_opts(
        n.mqtt_port,
        ConnOpts {
            cid: "a2",
            user: Some("alice"),
            pass: Some("wrong"),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(rc, RC_BAD_CREDENTIALS);

    // Unknown user -> bad credentials.
    let (_c, rc) = MqttC::connect_opts(
        n.mqtt_port,
        ConnOpts {
            cid: "a3",
            user: Some("bob"),
            pass: Some("s3cret"),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(rc, RC_BAD_CREDENTIALS);

    // Correct -> accepted, and pub/sub works.
    let (mut c, rc) = MqttC::connect_opts(
        n.mqtt_port,
        ConnOpts {
            cid: "a4",
            user: Some("alice"),
            pass: Some("s3cret"),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(rc, RC_ACCEPTED);
    let codes = c.subscribe(1, &[("auth/ok", 0)]).await;
    assert_eq!(codes, vec![0]);
}

#[tokio::test]
async fn internal_and_invalid_topics_rejected() {
    let n = spawn_node(Options::default()).await;
    let mut c = MqttC::connect(n.mqtt_port, "subi").await;

    // $MQTT. internal subjects: SUBACK failure code.
    let codes = c.subscribe(1, &[("$MQTT/x", 0)]).await;
    assert_eq!(codes, vec![0x80]);

    // Wildcards in a PUBLISH topic close the connection [MQTT-3.3.2-2].
    let mut p = MqttC::connect(n.mqtt_port, "pubi").await;
    p.send(&publish_pkt("a/+", b"x", 0, false, 0)).await;
    assert!(p.try_next_pkt(Duration::from_secs(3)).await.is_none());

    // Whitespace in a topic closes the connection.
    let mut w = MqttC::connect(n.mqtt_port, "pubw2").await;
    w.send(&publish_pkt("a b", b"x", 0, false, 0)).await;
    assert!(w.try_next_pkt(Duration::from_secs(3)).await.is_none());
}

#[tokio::test]
async fn qos2_subscription_downgraded_to_qos1() {
    let n = spawn_node(Options::default()).await;
    let mut sub = MqttC::connect(n.mqtt_port, "subd").await;
    let mut pubr = MqttC::connect(n.mqtt_port, "pubd").await;

    // Requested QoS 2 is granted as 1 (spec-legal SUBACK downgrade).
    let codes = sub.subscribe(1, &[("d/topic", 2)]).await;
    assert_eq!(codes, vec![1]);

    pubr.send(&publish_pkt("d/topic", b"dg", 0, false, 0)).await;
    let m = sub.expect_publish().await;
    assert_eq!(m.qos, 1);
    assert!(m.pid > 0);
}

// ---------------------------------------------------------------------------
// B6: retained persistence via JetStream ($MQTT_rmsgs, Go parity)
// ---------------------------------------------------------------------------

fn mqtt_tmpdir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "rns-mqttjs-{}-{}-{}",
        tag,
        std::process::id(),
        nanos
    ))
}

struct JsMqttNode {
    server: Arc<Server>,
    nats_port: u16,
    mqtt_port: u16,
}

/// JS + MQTT node with a pre-bound cluster listener (route mesh wiring).
async fn spawn_js_mqtt_node(
    cluster_listener: TcpListener,
    routes: Vec<String>,
    dir: PathBuf,
) -> JsMqttNode {
    let cl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nats_port = cl.local_addr().unwrap().port();
    let ml = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mqtt_port = ml.local_addr().unwrap().port();
    let cport = cluster_listener.local_addr().unwrap().port();
    let opts = Options {
        jetstream: true,
        store_dir: dir.to_string_lossy().to_string(),
        mqtt_listen: Some(mqtt_port),
        cluster_port: Some(cport),
        cluster_name: "mqtt-js-cluster".to_string(),
        routes,
        ..Default::default()
    };
    let server = Server::new(opts); // provisions $MQTT_rmsgs + rebuild
    let s = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = s.serve(cl).await;
    });
    let s = Arc::clone(&server);
    tokio::spawn(async move {
        rust_nats_server::mqtt::accept_mqtt(s, ml).await;
    });
    let s = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = accept_routes(s, cluster_listener).await;
    });
    for url in &server.opts.routes {
        let addr = normalize_url(url).unwrap();
        let s = Arc::clone(&server);
        tokio::spawn(async move {
            dial_loop(s, addr).await;
        });
    }
    JsMqttNode {
        server,
        nats_port,
        mqtt_port,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retained_persists_via_jetstream_and_propagates() {
    let la = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lb = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let aa = format!("127.0.0.1:{}", la.local_addr().unwrap().port());
    let ba = format!("127.0.0.1:{}", lb.local_addr().unwrap().port());
    let dira = mqtt_tmpdir("a");
    let dirb = mqtt_tmpdir("b");
    let a = spawn_js_mqtt_node(la, vec![ba], dira.clone()).await;
    let b = spawn_js_mqtt_node(lb, vec![aa], dirb.clone()).await;
    for _ in 0..200 {
        if a.server.num_routes() == 1 && b.server.num_routes() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        a.server.num_routes() == 1 && b.server.num_routes() == 1,
        "mesh not formed"
    );
    // Let the cluster metadata sync settle ($MQTT_rmsgs + interests).
    tokio::time::sleep(Duration::from_millis(800)).await;

    // The internal stream is invisible to the client API (Go parity).
    let mut nb = Raw::connect(b.nats_port).await;
    let v = nb.request("$JS.API.STREAM.NAMES", b"").await;
    let names: Vec<String> = v["streams"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|n| n.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    assert!(
        !names.iter().any(|n| n.starts_with('$')),
        "leaked: {:?}",
        names
    );
    let v = nb.request("$JS.API.STREAM.CREATE.$MQTT_evil", b"{}").await;
    assert_eq!(v["error"]["err_code"].as_u64(), Some(10027), "{:?}", v);
    let v = nb.request("$JS.API.STREAM.INFO.$MQTT_rmsgs", b"").await;
    assert_eq!(v["error"]["err_code"].as_u64(), Some(10059), "{:?}", v);

    // Retained publish on node A ...
    let mut pa = MqttC::connect(a.mqtt_port, "reta").await;
    pa.send(&publish_pkt("js/retained", b"JP", 0, true, 0))
        .await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    // ... is served by node B's own retained map (routed capture sync).
    let mut sb = MqttC::connect(b.mqtt_port, "retb").await;
    let codes = sb.subscribe(1, &[("js/retained", 1)]).await;
    assert_eq!(codes, vec![1]);
    let m = sb.expect_publish().await;
    assert_eq!(m.topic, "js/retained");
    assert_eq!(m.payload, b"JP");
    assert!(m.retain);

    // The record actually lives in A's stream store.
    {
        let js = a.server.js.as_ref().unwrap();
        let s = js
            .streams
            .read()
            .unwrap()
            .get("$MQTT_rmsgs")
            .cloned()
            .unwrap();
        let st = s.store.lock().unwrap();
        assert_eq!(st.last_seq(), 1, "retained record not stored");
    }

    // Deletion propagates too (tombstone record).
    pa.send(&publish_pkt("js/retained", b"", 0, true, 0)).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    let mut sb2 = MqttC::connect(b.mqtt_port, "retb2").await;
    sb2.subscribe(2, &[("js/retained", 0)]).await;
    assert!(sb2.try_next_pkt(Duration::from_millis(500)).await.is_none());

    std::fs::remove_dir_all(&dira).ok();
    std::fs::remove_dir_all(&dirb).ok();
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

/// Real-process restart: retained messages must survive a kill because
/// they live in the $MQTT_rmsgs stream, and tombstones must survive too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retained_survives_process_restart() {
    use std::process::{Command, Stdio};
    let dir = mqtt_tmpdir("restart");
    let nats_port = free_port();
    let mqtt_port = free_port();
    let spawn = || -> std::process::Child {
        let log = std::fs::File::create(dir.join("server.log")).unwrap();
        let err = log.try_clone().unwrap();
        Command::new(env!("CARGO_BIN_EXE_rust-nats-server"))
            .arg("--port")
            .arg(nats_port.to_string())
            .arg("--mqtt-listen")
            .arg(mqtt_port.to_string())
            .arg("-J")
            .arg("--store-dir")
            .arg(dir.to_str().unwrap())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(err))
            .spawn()
            .expect("spawn server")
    };
    std::fs::create_dir_all(&dir).unwrap();

    let mut p = spawn();
    let mut c = MqttC::connect(mqtt_port, "rs1").await;
    c.send(&publish_pkt("p/ersist", b"R", 0, true, 0)).await;
    c.send(&publish_pkt("p/gone", b"G", 0, true, 0)).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    // Delete one of them before the crash.
    c.send(&publish_pkt("p/gone", b"", 0, true, 0)).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let _ = c; // dropped: abrupt close (no will involved)
    p.kill().unwrap();
    p.wait().unwrap();

    // Restart on the same store dir: retained state is rebuilt from the
    // $MQTT_rmsgs stream during Server::new.
    let mut p2 = spawn();
    let mut s = MqttC::connect(mqtt_port, "rs2").await;
    s.subscribe(1, &[("p/ersist", 0), ("p/gone", 0)]).await;
    let m = s.expect_publish().await;
    assert_eq!(m.topic, "p/ersist");
    assert_eq!(m.payload, b"R");
    assert!(m.retain);
    // The tombstoned one must stay gone.
    assert!(s.try_next_pkt(Duration::from_millis(500)).await.is_none());

    p2.kill().unwrap();
    p2.wait().unwrap();
    std::fs::remove_dir_all(&dir).ok();
}

/// B7: persistent sessions (clean_session=0) survive a restart: the
/// subscription set is restored (session_present=1) and messages flow
/// without re-subscribing; a clean_session=1 connect discards the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_session_survives_restart() {
    use std::process::{Command, Stdio};
    let dir = mqtt_tmpdir("sess");
    let nats_port = free_port();
    let mqtt_port = free_port();
    let spawn = || -> std::process::Child {
        let log = std::fs::File::create(dir.join("server.log")).unwrap();
        let err = log.try_clone().unwrap();
        Command::new(env!("CARGO_BIN_EXE_rust-nats-server"))
            .arg("--port")
            .arg(nats_port.to_string())
            .arg("--mqtt-listen")
            .arg(mqtt_port.to_string())
            .arg("-J")
            .arg("--store-dir")
            .arg(dir.to_str().unwrap())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(err))
            .spawn()
            .expect("spawn server")
    };
    std::fs::create_dir_all(&dir).unwrap();

    // Session established, subscription added, clean DISCONNECT.
    let mut p1 = spawn();
    {
        let (mut c, rc, sp) = MqttC::connect_full(
            mqtt_port,
            ConnOpts {
                cid: "pers",
                clean: false,
                ..Default::default()
            },
        )
        .await;
        assert_eq!(rc, RC_ACCEPTED);
        assert!(!sp, "first connect must report session_present=0");
        let codes = c.subscribe(1, &[("sess/ion", 1)]).await;
        assert_eq!(codes, vec![1]);
        c.send(&frame(PKT_DISCONNECT << 4, &[])).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    p1.kill().unwrap();
    p1.wait().unwrap();

    // Restart: the session (and its subscription) must come back.
    let mut p2 = spawn();
    let (mut c2, rc, sp) = MqttC::connect_full(
        mqtt_port,
        ConnOpts {
            cid: "pers",
            clean: false,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(rc, RC_ACCEPTED);
    assert!(sp, "session_present must be 1 after restart");

    // The restored subscription receives without a new SUBSCRIBE.
    let mut pubr = MqttC::connect(mqtt_port, "pub-sess").await;
    pubr.send(&publish_pkt("sess/ion", b"restored", 1, false, 9))
        .await;
    let pkt = pubr.next_pkt(Duration::from_secs(5)).await.unwrap();
    assert_eq!(pkt.ptype, PKT_PUBACK);
    let m = c2.expect_publish().await;
    assert_eq!(m.topic, "sess/ion");
    assert_eq!(m.payload, b"restored");
    assert_eq!(m.qos, 1);
    drop(c2);

    // clean_session=1 discards the stored session [MQTT-3.1.2-4].
    let (mut c3, rc, sp) = MqttC::connect_full(
        mqtt_port,
        ConnOpts {
            cid: "pers",
            clean: true,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(rc, RC_ACCEPTED);
    assert!(!sp, "clean connect must report session_present=0");
    pubr.send(&publish_pkt("sess/ion", b"nope", 0, false, 0))
        .await;
    assert!(c3.try_next_pkt(Duration::from_millis(400)).await.is_none());

    // And the discard is durable: a later persistent connect finds nothing.
    drop(c3);
    let (_c4, rc, sp) = MqttC::connect_full(
        mqtt_port,
        ConnOpts {
            cid: "pers",
            clean: false,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(rc, RC_ACCEPTED);
    assert!(!sp, "discarded session must not come back");

    p2.kill().unwrap();
    p2.wait().unwrap();
    std::fs::remove_dir_all(&dir).ok();
}

/// B10: persistent sessions cluster through the $MQTT_sess stream — a
/// session created on node A is honored on node B (session_present=1 and
/// the restored subscription delivers), and a clean connect tombstones
/// it cluster-wide.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_session_propagates_across_cluster() {
    let la = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lb = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let aa = format!("127.0.0.1:{}", la.local_addr().unwrap().port());
    let ba = format!("127.0.0.1:{}", lb.local_addr().unwrap().port());
    let dira = mqtt_tmpdir("sessa");
    let dirb = mqtt_tmpdir("sessb");
    let a = spawn_js_mqtt_node(la, vec![ba], dira.clone()).await;
    let b = spawn_js_mqtt_node(lb, vec![aa], dirb.clone()).await;
    for _ in 0..200 {
        if a.server.num_routes() == 1 && b.server.num_routes() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        a.server.num_routes() == 1 && b.server.num_routes() == 1,
        "mesh not formed"
    );
    // Let the cluster metadata sync settle (both internal streams).
    tokio::time::sleep(Duration::from_millis(800)).await;

    // Session established on NODE A.
    let (mut c1, rc, sp) = MqttC::connect_full(
        a.mqtt_port,
        ConnOpts {
            cid: "cl-sess",
            clean: false,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(rc, RC_ACCEPTED);
    assert!(!sp, "brand-new session must report session_present=0");
    let codes = c1.subscribe(1, &[("cl/topic", 0)]).await;
    assert_eq!(codes, vec![0]);
    c1.send(&frame(PKT_DISCONNECT << 4, &[])).await;
    drop(c1);

    // The session record propagates A -> B (poll B's serving index).
    for _ in 0..100 {
        if b.server.mqtt_get_saved_session("cl-sess").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        b.server.mqtt_get_saved_session("cl-sess").is_some(),
        "session record never reached node B"
    );

    // Reconnect on NODE B: honored from B's own synced index.
    let (mut c2, rc, sp) = MqttC::connect_full(
        b.mqtt_port,
        ConnOpts {
            cid: "cl-sess",
            clean: false,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(rc, RC_ACCEPTED);
    assert!(sp, "node B must see the session created on node A");
    let mut pubr = MqttC::connect(b.mqtt_port, "cl-pub").await;
    pubr.send(&publish_pkt("cl/topic", b"clustered", 0, false, 0))
        .await;
    let m = c2.expect_publish().await;
    assert_eq!(m.topic, "cl/topic");
    assert_eq!(m.payload, b"clustered");
    c2.send(&frame(PKT_DISCONNECT << 4, &[])).await;
    drop(c2);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // A clean connect on node B discards the session cluster-wide.
    let (_c3, rc, sp) = MqttC::connect_full(
        b.mqtt_port,
        ConnOpts {
            cid: "cl-sess",
            clean: true,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(rc, RC_ACCEPTED);
    assert!(!sp, "clean connect reports session_present=0");
    for _ in 0..100 {
        if a.server.mqtt_get_saved_session("cl-sess").is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        a.server.mqtt_get_saved_session("cl-sess").is_none(),
        "tombstone never reached node A"
    );
    let (_c4, rc, sp) = MqttC::connect_full(
        a.mqtt_port,
        ConnOpts {
            cid: "cl-sess",
            clean: false,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(rc, RC_ACCEPTED);
    assert!(!sp, "discarded session must not come back on node A");

    std::fs::remove_dir_all(&dira).ok();
    std::fs::remove_dir_all(&dirb).ok();
}
