//! Integration tests for JetStream v0: stream lifecycle, PubAck, pull
//! consumers (fetch/ack/status frames), waiting pulls and restart replay.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rust_nats_server::route::{accept_routes, dial_loop, normalize_url};
use rust_nats_server::server::Server;
use rust_nats_server::Options;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug)]
#[allow(dead_code)] // fields kept for debuggability
enum Frame {
    Msg {
        subject: String,
        reply: Option<String>,
        payload: Vec<u8>,
    },
    Hmsg {
        subject: String,
        reply: Option<String>,
        headers: Vec<u8>,
        body: Vec<u8>,
    },
}

impl Frame {
    /// Body bytes regardless of frame type.
    fn data(&self) -> &[u8] {
        match self {
            Frame::Msg { payload, .. } => payload,
            Frame::Hmsg { body, .. } => body,
        }
    }
    fn reply(&self) -> Option<&str> {
        match self {
            Frame::Msg { reply, .. } | Frame::Hmsg { reply, .. } => reply.as_deref(),
        }
    }
    fn json(&self) -> serde_json::Value {
        serde_json::from_slice(self.data()).expect("response must be json")
    }
    /// For HMSG: the status code if this is a status frame (NATS/1.0 <code>).
    fn status(&self) -> Option<u16> {
        match self {
            Frame::Hmsg { headers, .. } => {
                let head = String::from_utf8_lossy(headers);
                let mut it = head.split_whitespace();
                if it.next() == Some("NATS/1.0") {
                    it.next().and_then(|c| c.parse().ok())
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}

struct Raw {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
    inbox_n: u64,
}

async fn spawn_js(dir: PathBuf) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let opts = Options {
        jetstream: true,
        store_dir: dir.to_string_lossy().to_string(),
        ..Default::default()
    };
    let server = Server::new(opts);
    let srv = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = srv.serve(listener).await;
    });
    // Pull-request expiry / heartbeat timer.
    let srv = Arc::clone(&server);
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_millis(100));
        loop {
            t.tick().await;
            if let Some(js) = &srv.js {
                js.timer_tick(&srv);
            }
        }
    });
    port
}

fn tmpdir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("rns-js-{}-{}-{}", tag, std::process::id(), nanos))
}

impl Raw {
    async fn connect(port: u16) -> Self {
        let mut s = None;
        for _ in 0..50 {
            if let Ok(st) = TcpStream::connect(("127.0.0.1", port)).await {
                s = Some(st);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let st = s.expect("server did not come up");
        st.set_nodelay(true).unwrap();
        let (r, mut w) = st.into_split();
        let mut r = BufReader::new(r);
        let mut info = String::new();
        r.read_line(&mut info).await.unwrap();
        assert!(info.starts_with("INFO "), "expected INFO, got {}", info);
        w.write_all(b"CONNECT {\"verbose\":false}\r\n")
            .await
            .unwrap();
        w.flush().await.unwrap();
        Self { r, w, inbox_n: 0 }
    }

    async fn send(&mut self, data: &str) {
        self.w.write_all(data.as_bytes()).await.unwrap();
        self.w.flush().await.unwrap();
    }

    async fn send_pub(&mut self, subject: &str, reply: Option<&str>, payload: &[u8]) {
        let head = match reply {
            Some(r) => format!("PUB {} {} {}\r\n", subject, r, payload.len()),
            None => format!("PUB {} {}\r\n", subject, payload.len()),
        };
        self.w.write_all(head.as_bytes()).await.unwrap();
        self.w.write_all(payload).await.unwrap();
        self.w.write_all(b"\r\n").await.unwrap();
        self.w.flush().await.unwrap();
    }

    async fn read_line(&mut self) -> String {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(5), self.r.read_line(&mut line))
            .await
            .expect("read timed out")
            .unwrap();
        line.trim_end().to_string()
    }

    /// Next MSG/HMSG frame, skipping anything else.
    async fn next_frame(&mut self) -> Frame {
        loop {
            let line = self.read_line().await;
            let parts: Vec<&str> = line.split_whitespace().collect();
            match parts.first().copied() {
                Some("MSG") => {
                    let (subject, reply, nbytes) = match parts.len() {
                        4 => (parts[1], None, parts[3]),
                        5 => (parts[1], Some(parts[3]), parts[4]),
                        _ => panic!("bad MSG: {}", line),
                    };
                    let n: usize = nbytes.parse().unwrap();
                    let mut payload = vec![0u8; n + 2];
                    self.r.read_exact(&mut payload).await.unwrap();
                    assert_eq!(&payload[n..], b"\r\n");
                    payload.truncate(n);
                    return Frame::Msg {
                        subject: subject.to_string(),
                        reply: reply.map(String::from),
                        payload,
                    };
                }
                Some("HMSG") => {
                    let (subject, reply, hdrlen, totallen) = match parts.len() {
                        5 => (parts[1], None, parts[3], parts[4]),
                        6 => (parts[1], Some(parts[3]), parts[4], parts[5]),
                        _ => panic!("bad HMSG: {}", line),
                    };
                    let h: usize = hdrlen.parse().unwrap();
                    let t: usize = totallen.parse().unwrap();
                    let mut buf = vec![0u8; t + 2];
                    self.r.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf[t..], b"\r\n");
                    return Frame::Hmsg {
                        subject: subject.to_string(),
                        reply: reply.map(String::from),
                        headers: buf[..h].to_vec(),
                        body: buf[h..t].to_vec(),
                    };
                }
                // Skip unexpected lines (read_line has its own timeout).
                _ => continue,
            }
        }
    }

    /// Request/reply over the raw protocol; returns the response frame.
    async fn request(&mut self, subject: &str, payload: &[u8]) -> Frame {
        self.inbox_n += 1;
        let inbox = format!("_INBOX.js.{}", self.inbox_n);
        let sid = format!("ib{}", self.inbox_n);
        self.send(&format!("SUB {} {}\r\n", inbox, sid)).await;
        self.send_pub(subject, Some(&inbox), payload).await;
        let f = self.next_frame().await;
        self.send(&format!("UNSUB {}\r\n", sid)).await;
        f
    }

    /// next_frame with an outer timeout. Only use when silence is expected
    /// (cancelling mid-read could drop a partially read line).
    async fn next_frame_timeout(&mut self, d: Duration) -> Option<Frame> {
        tokio::time::timeout(d, self.next_frame()).await.ok()
    }

    /// PING/PONG barrier: ensures previously sent commands were processed.
    async fn flush_bar(&mut self) {
        self.send("PING\r\n").await;
        loop {
            let line = self.read_line().await;
            if line == "PONG" {
                break;
            }
        }
    }

    /// HPUB with headers and no reply.
    async fn send_hpub(&mut self, subject: &str, headers: &[u8], payload: &[u8]) {
        let total = headers.len() + payload.len();
        let head = format!("HPUB {} {} {}\r\n", subject, headers.len(), total);
        self.w.write_all(head.as_bytes()).await.unwrap();
        self.w.write_all(headers).await.unwrap();
        self.w.write_all(payload).await.unwrap();
        self.w.write_all(b"\r\n").await.unwrap();
        self.w.flush().await.unwrap();
    }

    /// HPUB with headers and a reply subject (for PubAck inspection).
    async fn send_hpub_reply(
        &mut self,
        subject: &str,
        reply: &str,
        headers: &[u8],
        payload: &[u8],
    ) {
        let total = headers.len() + payload.len();
        let head = format!("HPUB {} {} {} {}\r\n", subject, reply, headers.len(), total);
        self.w.write_all(head.as_bytes()).await.unwrap();
        self.w.write_all(headers).await.unwrap();
        self.w.write_all(payload).await.unwrap();
        self.w.write_all(b"\r\n").await.unwrap();
        self.w.flush().await.unwrap();
    }
}

#[tokio::test]
async fn stream_lifecycle_and_puback() {
    let dir = tmpdir("lc");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;

    // CREATE
    let v = c
        .request(
            "$JS.API.STREAM.CREATE.s1",
            br#"{"name":"s1","subjects":["js.test.>"]}"#,
        )
        .await
        .json();
    assert_eq!(v["type"], "io.nats.jetstream.api.v1.stream_create_response");
    assert_eq!(v["config"]["name"], "s1");
    assert_eq!(v["did_create"], true);

    // Idempotent re-create with same subjects
    let v = c
        .request(
            "$JS.API.STREAM.CREATE.s1",
            br#"{"name":"s1","subjects":["js.test.>"]}"#,
        )
        .await
        .json();
    assert_eq!(v["did_create"], false);

    // Publish captured -> PubAck on the reply
    let v = c.request("js.test.a", b"m1").await.json();
    assert_eq!(v["stream"], "s1");
    assert_eq!(v["seq"], 1);
    let v = c.request("js.test.b", b"m2").await.json();
    assert_eq!(v["seq"], 2);

    // Publish outside the stream subjects -> no PubAck responder, request
    // would hang; instead verify INFO state.
    let v = c.request("$JS.API.STREAM.INFO.s1", b"{}").await.json();
    assert_eq!(v["type"], "io.nats.jetstream.api.v1.stream_info_response");
    assert_eq!(v["state"]["messages"], 2);
    assert_eq!(v["state"]["last_seq"], 2);

    // Overlapping subjects rejected
    let v = c
        .request(
            "$JS.API.STREAM.CREATE.sX",
            br#"{"name":"sX","subjects":["js.test.a"]}"#,
        )
        .await
        .json();
    assert_eq!(v["error"]["err_code"], 10065);

    // DELETE then INFO -> 404
    let v = c.request("$JS.API.STREAM.DELETE.s1", b"").await.json();
    assert_eq!(v["success"], true);
    let v = c.request("$JS.API.STREAM.INFO.s1", b"").await.json();
    assert_eq!(v["error"]["code"], 404);
    assert_eq!(v["error"]["err_code"], 10059);

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn pull_fetch_ack_flow() {
    let dir = tmpdir("pull");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;

    c.request(
        "$JS.API.STREAM.CREATE.s2",
        br#"{"name":"s2","subjects":["js2.>"]}"#,
    )
    .await
    .json();
    for i in 0..3 {
        let v = c
            .request("js2.x", format!("m{}", i).as_bytes())
            .await
            .json();
        assert_eq!(v["seq"], i + 1);
    }

    // Create a durable consumer via the legacy path nats-py uses.
    let v = c
        .request(
            "$JS.API.CONSUMER.DURABLE.CREATE.s2.c1",
            br#"{"stream_name":"s2","config":{"durable_name":"c1","filter_subject":"js2.>"}}"#,
        )
        .await
        .json();
    assert_eq!(
        v["type"],
        "io.nats.jetstream.api.v1.consumer_create_response"
    );
    assert_eq!(v["name"], "c1");
    assert_eq!(v["stream_name"], "s2");
    assert_eq!(v["num_pending"], 3);

    // Fetch batch=2, no_wait: exactly satisfied -> two HMSGs, no status
    // (EOB/409 is only sent when the batch is NOT fully satisfied).
    c.send("SUB _INBOX.f 1\r\n").await;
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s2.c1",
        Some("_INBOX.f"),
        br#"{"batch":2,"no_wait":true}"#,
    )
    .await;

    let f1 = c.next_frame().await;
    let f2 = c.next_frame().await;
    assert_eq!(f1.data(), b"m0");
    assert_eq!(f2.data(), b"m1");

    // Go delivers stored messages verbatim: the frame shows the STORED
    // subject (routed to the fetch inbox), no stored headers -> plain MSG,
    // and all metadata travels in the $JS.ACK reply tokens.
    match &f1 {
        Frame::Msg { subject, reply, .. } => {
            assert_eq!(subject, "js2.x");
            let reply = reply.as_ref().unwrap();
            let t: Vec<&str> = reply.split('.').collect();
            assert_eq!(t[0..2], ["$JS", "ACK"]);
            assert_eq!(t[2], "s2");
            assert_eq!(t[3], "c1");
            assert_eq!(t[4], "1", "ndeliv token");
            assert_eq!(t[5], "1", "stream seq token");
            assert_eq!(t[6], "1", "consumer seq token");
            // After delivering m0, two messages (m1, m2) remain pending.
            assert_eq!(t[8], "2", "num-pending token");
        }
        other => panic!("expected MSG, got {:?}", other),
    }

    // Ack both via their reply subjects (empty payload = ack).
    c.send_pub(f1.reply().unwrap(), None, b"").await;
    c.send_pub(f2.reply().unwrap(), None, b"").await;
    // Fetch with an oversized batch: the last message plus a 409 EOB.
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s2.c1",
        Some("_INBOX.f"),
        br#"{"batch":5,"no_wait":true}"#,
    )
    .await;
    let f4 = c.next_frame().await;
    assert_eq!(f4.data(), b"m2");
    let eob = c.next_frame().await;
    assert_eq!(eob.status(), Some(409), "expected EOB, got {:?}", eob);
    c.send_pub(f4.reply().unwrap(), None, b"").await;
    // Give the acks a moment, then verify consumer state.
    tokio::time::sleep(Duration::from_millis(100)).await;

    let v = c.request("$JS.API.CONSUMER.INFO.s2.c1", b"").await.json();
    assert_eq!(v["num_ack_pending"], 0);
    assert_eq!(v["ack_floor"]["stream_seq"], 3);
    assert_eq!(v["delivered"]["consumer_seq"], 3);
    assert_eq!(v["num_pending"], 0);

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn fetch_no_wait_404_when_empty() {
    let dir = tmpdir("404");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.s3",
        br#"{"name":"s3","subjects":["js3.>"]}"#,
    )
    .await
    .json();
    c.request(
        "$JS.API.CONSUMER.DURABLE.CREATE.s3.c1",
        br#"{"stream_name":"s3","config":{"durable_name":"c1"}}"#,
    )
    .await
    .json();

    c.send("SUB _INBOX.e 1\r\n").await;
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s3.c1",
        Some("_INBOX.e"),
        br#"{"batch":1,"no_wait":true}"#,
    )
    .await;
    let f = c.next_frame().await;
    assert_eq!(f.status(), Some(404));
    assert!(f.data().is_empty());
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn waiting_pull_receives_new_message() {
    let dir = tmpdir("wait");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.s4",
        br#"{"name":"s4","subjects":["js4.>"]}"#,
    )
    .await
    .json();
    c.request(
        "$JS.API.CONSUMER.DURABLE.CREATE.s4.c1",
        br#"{"stream_name":"s4","config":{"durable_name":"c1"}}"#,
    )
    .await
    .json();

    c.send("SUB _INBOX.w 1\r\n").await;
    // Lingering request with a 3s expiry.
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s4.c1",
        Some("_INBOX.w"),
        br#"{"batch":1,"expires":3000000000}"#,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Publish while the pull is waiting — must be delivered immediately.
    c.send_pub("js4.late", None, b"arrived").await;

    let t0 = std::time::Instant::now();
    let f = c.next_frame().await;
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "delivery was not prompt"
    );
    assert_eq!(f.data(), b"arrived");
    assert!(
        matches!(f, Frame::Msg { .. }),
        "header-less stored messages deliver as plain MSG (Go parity)"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn expires_timeout_sends_408() {
    let dir = tmpdir("408");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.s5",
        br#"{"name":"s5","subjects":["js5.>"]}"#,
    )
    .await
    .json();
    c.request(
        "$JS.API.CONSUMER.DURABLE.CREATE.s5.c1",
        br#"{"stream_name":"s5","config":{"durable_name":"c1"}}"#,
    )
    .await
    .json();
    c.send("SUB _INBOX.t 1\r\n").await;
    // 500ms expiry, nothing published -> timer must emit 408.
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s5.c1",
        Some("_INBOX.t"),
        br#"{"batch":1,"expires":500000000}"#,
    )
    .await;
    let f = c.next_frame().await;
    assert_eq!(f.status(), Some(408));
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn nak_redelivers() {
    let dir = tmpdir("nak");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.s6",
        br#"{"name":"s6","subjects":["js6.>"]}"#,
    )
    .await
    .json();
    c.request("js6.a", b"redeliver-me").await.json();
    c.request(
        "$JS.API.CONSUMER.DURABLE.CREATE.s6.c1",
        br#"{"stream_name":"s6","config":{"durable_name":"c1"}}"#,
    )
    .await
    .json();

    c.send("SUB _INBOX.n 1\r\n").await;
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s6.c1",
        Some("_INBOX.n"),
        br#"{"batch":1,"no_wait":true}"#,
    )
    .await;
    let f1 = c.next_frame().await;
    assert_eq!(f1.data(), b"redeliver-me");
    // Batch exactly satisfied -> no status frame follows. NAK it.
    c.send_pub(f1.reply().unwrap(), None, b"-NAK").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Fetch again: same message must come back.
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s6.c1",
        Some("_INBOX.n"),
        br#"{"batch":1,"no_wait":true}"#,
    )
    .await;
    let f2 = c.next_frame().await;
    assert_eq!(f2.data(), b"redeliver-me");
    assert_eq!(ack_meta(f2.reply().unwrap()).0, 2, "NAK -> ndeliv=2");
    // This time ack it.
    c.send_pub(f2.reply().unwrap(), None, b"").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let v = c.request("$JS.API.CONSUMER.INFO.s6.c1", b"").await.json();
    assert_eq!(v["num_ack_pending"], 0);
    assert_eq!(v["ack_floor"]["stream_seq"], 1);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn persistence_across_restart() {
    let dir = tmpdir("persist");
    let port1 = spawn_js(dir.clone()).await;
    {
        let mut c = Raw::connect(port1).await;
        c.request(
            "$JS.API.STREAM.CREATE.sp",
            br#"{"name":"sp","subjects":["p.>"]}"#,
        )
        .await
        .json();
        for i in 0..2 {
            let v = c.request("p.a", format!("m{}", i).as_bytes()).await.json();
            assert_eq!(v["seq"], i + 1);
        }
        c.request(
            "$JS.API.CONSUMER.DURABLE.CREATE.sp.cd",
            br#"{"stream_name":"sp","config":{"durable_name":"cd"}}"#,
        )
        .await
        .json();
    }

    // Second server instance on the same store dir replays the log.
    let port2 = spawn_js(dir.clone()).await;
    let mut c2 = Raw::connect(port2).await;
    let v = c2.request("$JS.API.STREAM.INFO.sp", b"").await.json();
    assert_eq!(v["state"]["messages"], 2);
    assert_eq!(v["state"]["last_seq"], 2);
    let v = c2.request("$JS.API.CONSUMER.INFO.sp.cd", b"").await.json();
    assert_eq!(v["name"], "cd", "durable consumer must survive restart");

    // And a fresh consumer replays from the beginning.
    let v = c2
        .request(
            "$JS.API.CONSUMER.DURABLE.CREATE.sp.fresh",
            br#"{"stream_name":"sp","config":{"durable_name":"fresh"}}"#,
        )
        .await
        .json();
    assert_eq!(v["num_pending"], 2);

    std::fs::remove_dir_all(&dir).ok();
}

/// Parse a V1 ack reply:
/// `$JS.ACK.<stream>.<consumer>.<ndeliv>.<sseq>.<cseq>.<ts>.<pending>`
fn ack_meta(reply: &str) -> (u64, u64, u64) {
    let t: Vec<&str> = reply.split('.').collect();
    assert_eq!(&t[0..2], &["$JS", "ACK"], "not an ack reply: {}", reply);
    (
        t[4].parse().unwrap(),
        t[5].parse().unwrap(),
        t[6].parse().unwrap(),
    )
}

#[tokio::test]
async fn ack_wait_redelivers_expired() {
    let dir = tmpdir("aw");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.s7",
        br#"{"name":"s7","subjects":["js7.>"]}"#,
    )
    .await
    .json();
    c.request("js7.a", b"tick-tock").await.json();
    // 400ms ack window.
    c.request(
        "$JS.API.CONSUMER.DURABLE.CREATE.s7.c1",
        br#"{"stream_name":"s7","config":{"durable_name":"c1","ack_wait":1200000000}}"#,
    )
    .await
    .json();

    c.send("SUB _INBOX.a 1\r\n").await;
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s7.c1",
        Some("_INBOX.a"),
        br#"{"batch":1,"no_wait":true}"#,
    )
    .await;
    let f1 = c.next_frame().await;
    assert_eq!(f1.data(), b"tick-tock");
    assert_eq!(ack_meta(f1.reply().unwrap()), (1, 1, 1));

    // Before the deadline: nothing eligible. (Generous margins: the full
    // suite runs in parallel and sleeps can stretch under load.)
    tokio::time::sleep(Duration::from_millis(400)).await;
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s7.c1",
        Some("_INBOX.a"),
        br#"{"batch":1,"no_wait":true}"#,
    )
    .await;
    let f = c.next_frame().await;
    assert_eq!(f.status(), Some(404), "must not redeliver before ack_wait");

    // After the deadline: same message, second attempt, new consumer seq.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s7.c1",
        Some("_INBOX.a"),
        br#"{"batch":1,"no_wait":true}"#,
    )
    .await;
    let f2 = c.next_frame().await;
    assert_eq!(f2.data(), b"tick-tock");
    assert_eq!(
        ack_meta(f2.reply().unwrap()),
        (2, 1, 2),
        "redelivery must carry ndeliv=2 and a fresh consumer seq"
    );

    // ConsumerInfo reflects the in-flight redelivery.
    let v = c.request("$JS.API.CONSUMER.INFO.s7.c1", b"").await.json();
    assert_eq!(v["num_ack_pending"], 1);
    assert_eq!(v["num_redelivered"], 1);
    assert_eq!(v["delivered"]["stream_seq"], 1);

    // Ack the redelivery: floor advances, nothing pending.
    c.send_pub(f2.reply().unwrap(), None, b"").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let v = c.request("$JS.API.CONSUMER.INFO.s7.c1", b"").await.json();
    assert_eq!(v["num_ack_pending"], 0);
    assert_eq!(v["ack_floor"]["stream_seq"], 1);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn nak_with_delay_postpones_redelivery() {
    let dir = tmpdir("nakd");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.s8",
        br#"{"name":"s8","subjects":["js8.>"]}"#,
    )
    .await
    .json();
    c.request("js8.a", b"later").await.json();
    c.request(
        "$JS.API.CONSUMER.DURABLE.CREATE.s8.c1",
        br#"{"stream_name":"s8","config":{"durable_name":"c1"}}"#,
    )
    .await
    .json();

    c.send("SUB _INBOX.d 1\r\n").await;
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s8.c1",
        Some("_INBOX.d"),
        br#"{"batch":1,"no_wait":true}"#,
    )
    .await;
    let f1 = c.next_frame().await;
    // NAK with a 1.2s delay (default ack_wait is 30s, so only the delay
    // drives the redelivery timing here).
    c.send_pub(f1.reply().unwrap(), None, br#"-NAK {"delay": 1200000000}"#)
        .await;

    // Immediately: not eligible yet.
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s8.c1",
        Some("_INBOX.d"),
        br#"{"batch":1,"no_wait":true}"#,
    )
    .await;
    let f = c.next_frame().await;
    assert_eq!(
        f.status(),
        Some(404),
        "delayed NAK must not redeliver at once"
    );

    // After the delay: redelivered with ndeliv=2.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s8.c1",
        Some("_INBOX.d"),
        br#"{"batch":1,"no_wait":true}"#,
    )
    .await;
    let f2 = c.next_frame().await;
    assert_eq!(f2.data(), b"later");
    assert_eq!(ack_meta(f2.reply().unwrap()).0, 2);
    c.send_pub(f2.reply().unwrap(), None, b"").await;
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn max_deliver_caps_redelivery() {
    let dir = tmpdir("maxd");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.s9",
        br#"{"name":"s9","subjects":["js9.>"]}"#,
    )
    .await
    .json();
    c.request("js9.a", b"two-tries").await.json();
    c.request(
        "$JS.API.CONSUMER.DURABLE.CREATE.s9.c1",
        br#"{"stream_name":"s9","config":{"durable_name":"c1","max_deliver":2,"ack_wait":300000000}}"#,
    )
    .await
    .json();

    c.send("SUB _INBOX.m 1\r\n").await;
    // Attempt 1.
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s9.c1",
        Some("_INBOX.m"),
        br#"{"batch":1,"no_wait":true}"#,
    )
    .await;
    let f1 = c.next_frame().await;
    assert_eq!(ack_meta(f1.reply().unwrap()).0, 1);
    // Attempt 2 after the ack window expires.
    tokio::time::sleep(Duration::from_millis(450)).await;
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s9.c1",
        Some("_INBOX.m"),
        br#"{"batch":1,"no_wait":true}"#,
    )
    .await;
    let f2 = c.next_frame().await;
    assert_eq!(f2.data(), b"two-tries");
    assert_eq!(ack_meta(f2.reply().unwrap()).0, 2);
    // Budget spent: after another expiry the message is dropped.
    tokio::time::sleep(Duration::from_millis(450)).await;
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s9.c1",
        Some("_INBOX.m"),
        br#"{"batch":1,"no_wait":true}"#,
    )
    .await;
    let f = c.next_frame().await;
    assert_eq!(f.status(), Some(404), "no delivery beyond max_deliver");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let v = c.request("$JS.API.CONSUMER.INFO.s9.c1", b"").await.json();
    assert_eq!(v["num_ack_pending"], 0);
    assert_eq!(
        v["ack_floor"]["stream_seq"], 1,
        "floor must advance past the dropped message"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn wpi_extends_ack_deadline() {
    let dir = tmpdir("wpi");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.s10",
        br#"{"name":"s10","subjects":["js10.>"]}"#,
    )
    .await
    .json();
    c.request("js10.a", b"working").await.json();
    c.request(
        "$JS.API.CONSUMER.DURABLE.CREATE.s10.c1",
        br#"{"stream_name":"s10","config":{"durable_name":"c1","ack_wait":1200000000}}"#,
    )
    .await
    .json();

    c.send("SUB _INBOX.p 1\r\n").await;
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s10.c1",
        Some("_INBOX.p"),
        br#"{"batch":1,"no_wait":true}"#,
    )
    .await;
    let f1 = c.next_frame().await;
    // At T+500ms (before the 1200ms deadline) signal work-in-progress.
    tokio::time::sleep(Duration::from_millis(500)).await;
    c.send_pub(f1.reply().unwrap(), None, b"+WPI").await;
    // T+1100ms: still inside the WPI-extended deadline (~T+1700ms).
    tokio::time::sleep(Duration::from_millis(600)).await;
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s10.c1",
        Some("_INBOX.p"),
        br#"{"batch":1,"no_wait":true}"#,
    )
    .await;
    let f = c.next_frame().await;
    assert_eq!(f.status(), Some(404), "+WPI must extend the ack deadline");
    // Past the extended deadline: redelivered with ndeliv=2.
    tokio::time::sleep(Duration::from_millis(900)).await;
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s10.c1",
        Some("_INBOX.p"),
        br#"{"batch":1,"no_wait":true}"#,
    )
    .await;
    let f2 = c.next_frame().await;
    assert_eq!(f2.data(), b"working");
    assert_eq!(ack_meta(f2.reply().unwrap()).0, 2);
    c.send_pub(f2.reply().unwrap(), None, b"").await;
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn waiting_pull_receives_redelivery() {
    let dir = tmpdir("waitred");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.s11",
        br#"{"name":"s11","subjects":["js11.>"]}"#,
    )
    .await
    .json();
    c.request("js11.a", b"parked").await.json();
    c.request(
        "$JS.API.CONSUMER.DURABLE.CREATE.s11.c1",
        br#"{"stream_name":"s11","config":{"durable_name":"c1","ack_wait":300000000}}"#,
    )
    .await
    .json();

    c.send("SUB _INBOX.r 1\r\n").await;
    // Deliver once (attempt 1), never ack.
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s11.c1",
        Some("_INBOX.r"),
        br#"{"batch":1,"no_wait":true}"#,
    )
    .await;
    let f1 = c.next_frame().await;
    assert_eq!(ack_meta(f1.reply().unwrap()).0, 1);
    // Park a 5s pull; the server timer must push the expired message in.
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s11.c1",
        Some("_INBOX.r"),
        br#"{"batch":1,"expires":5000000000}"#,
    )
    .await;
    let t0 = std::time::Instant::now();
    let f2 = c.next_frame().await;
    assert_eq!(f2.data(), b"parked");
    assert_eq!(ack_meta(f2.reply().unwrap()).0, 2);
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "timer redelivery was not prompt"
    );
    c.send_pub(f2.reply().unwrap(), None, b"").await;
    std::fs::remove_dir_all(&dir).ok();
}

// ---- push consumers ----

#[tokio::test]
async fn push_consumer_delivers_spontaneously() {
    let dir = tmpdir("push1");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.s12",
        br#"{"name":"s12","subjects":["js12.>"]}"#,
    )
    .await
    .json();

    // Subscribe to the deliver subject, then create the push consumer.
    c.send("SUB _PUSH1 p1\r\n").await;
    let v = c
        .request(
            "$JS.API.CONSUMER.CREATE.s12.push1",
            br#"{"stream_name":"s12","config":{"durable_name":"push1","deliver_subject":"_PUSH1","filter_subject":"js12.>"}}"#,
        )
        .await
        .json();
    assert_eq!(
        v["type"],
        "io.nats.jetstream.api.v1.consumer_create_response"
    );
    assert_eq!(v["config"]["deliver_subject"], "_PUSH1");

    // Publish: the message must arrive on _PUSH1 with NO MSG.NEXT request.
    c.send_pub("js12.a", None, b"pushed").await;
    let f = c.next_frame().await;
    match &f {
        Frame::Msg {
            subject,
            reply,
            payload,
        } => {
            // Frame shows the STORED subject, routed to _PUSH1.
            assert_eq!(subject, "js12.a");
            assert_eq!(payload, b"pushed");
            assert_eq!(ack_meta(reply.as_ref().unwrap()), (1, 1, 1));
        }
        other => panic!("expected MSG, got {:?}", other),
    }

    // Ack: consumer state settles.
    c.send_pub(f.reply().unwrap(), None, b"").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let v = c
        .request("$JS.API.CONSUMER.INFO.s12.push1", b"")
        .await
        .json();
    assert_eq!(v["num_ack_pending"], 0);
    assert_eq!(v["ack_floor"]["stream_seq"], 1);
    assert_eq!(v["delivered"]["stream_seq"], 1);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn push_backlog_delivered_via_timer() {
    let dir = tmpdir("push2");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.s13",
        br#"{"name":"s13","subjects":["js13.>"]}"#,
    )
    .await
    .json();
    for i in 0..2 {
        c.request("js13.a", format!("b{}", i).as_bytes())
            .await
            .json();
    }
    c.send("SUB _PUSH2 p2\r\n").await;
    c.request(
        "$JS.API.CONSUMER.CREATE.s13.push2",
        br#"{"stream_name":"s13","config":{"durable_name":"push2","deliver_subject":"_PUSH2"}}"#,
    )
    .await
    .json();
    // The tick timer pumps the backlog without any client request.
    let f1 = c.next_frame().await;
    let f2 = c.next_frame().await;
    assert_eq!(f1.data(), b"b0");
    assert_eq!(f2.data(), b"b1");
    c.send_pub(f1.reply().unwrap(), None, b"").await;
    c.send_pub(f2.reply().unwrap(), None, b"").await;
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn push_queue_group_single_delivery() {
    let dir = tmpdir("push3");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    let mut q1 = Raw::connect(port).await;
    let mut q2 = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.s14",
        br#"{"name":"s14","subjects":["js14.>"]}"#,
    )
    .await
    .json();

    // Two members of the same queue group on the deliver subject.
    q1.send("SUB _PQ workers w1\r\n").await;
    q2.send("SUB _PQ workers w2\r\n").await;
    q1.flush_bar().await;
    q2.flush_bar().await;
    c.request(
        "$JS.API.CONSUMER.CREATE.s14.pushq",
        br#"{"stream_name":"s14","config":{"durable_name":"pushq","deliver_subject":"_PQ","deliver_group":"workers"}}"#,
    )
    .await
    .json();

    for i in 0..4 {
        c.send_pub("js14.q", None, format!("q{}", i).as_bytes())
            .await;
    }
    // Exactly one delivery per message across the group.
    let mut got = Vec::new();
    while got.len() < 4 {
        if let Some(f) = q1.next_frame_timeout(Duration::from_millis(700)).await {
            got.push(String::from_utf8_lossy(f.data()).to_string());
            if let Some(r) = f.reply() {
                q1.send_pub(r, None, b"").await;
            }
            continue;
        }
        if let Some(f) = q2.next_frame_timeout(Duration::from_millis(700)).await {
            got.push(String::from_utf8_lossy(f.data()).to_string());
            if let Some(r) = f.reply() {
                q2.send_pub(r, None, b"").await;
            }
            continue;
        }
        break;
    }
    got.sort();
    assert_eq!(
        got,
        vec!["q0".to_string(), "q1".into(), "q2".into(), "q3".into()],
        "each message must be delivered exactly once across the queue group"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn push_msg_next_rejected_409() {
    let dir = tmpdir("push4");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.s15",
        br#"{"name":"s15","subjects":["js15.>"]}"#,
    )
    .await
    .json();
    c.request(
        "$JS.API.CONSUMER.CREATE.s15.push5",
        br#"{"stream_name":"s15","config":{"durable_name":"push5","deliver_subject":"_PUSH5"}}"#,
    )
    .await
    .json();
    // Go: MSG.NEXT on a push consumer -> NATS/1.0 409 Consumer is push based
    let f = c
        .request("$JS.API.CONSUMER.MSG.NEXT.s15.push5", br#"{"batch":1}"#)
        .await;
    assert_eq!(f.status(), Some(409));
    match &f {
        Frame::Hmsg { headers, body, .. } => {
            assert!(body.is_empty());
            let h = String::from_utf8_lossy(headers);
            assert!(h.contains("Consumer is push based"), "{}", h);
        }
        other => panic!("expected status HMSG, got {:?}", other),
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn push_ack_wait_redelivers_spontaneously() {
    let dir = tmpdir("push5");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.s16",
        br#"{"name":"s16","subjects":["js16.>"]}"#,
    )
    .await
    .json();
    c.send("SUB _PUSH6 p6\r\n").await;
    c.request(
        "$JS.API.CONSUMER.CREATE.s16.push6",
        br#"{"stream_name":"s16","config":{"durable_name":"push6","deliver_subject":"_PUSH6","ack_wait":300000000}}"#,
    )
    .await
    .json();
    c.send_pub("js16.a", None, b"again").await;
    let f1 = c.next_frame().await;
    assert_eq!(f1.data(), b"again");
    assert_eq!(ack_meta(f1.reply().unwrap()).0, 1);
    // No ack: the timer must redeliver spontaneously after ack_wait.
    let f2 = c.next_frame().await;
    assert_eq!(f2.data(), b"again");
    assert_eq!(ack_meta(f2.reply().unwrap()).0, 2);
    c.send_pub(f2.reply().unwrap(), None, b"").await;
    // Acked: nothing more may arrive.
    assert!(
        c.next_frame_timeout(Duration::from_millis(600))
            .await
            .is_none(),
        "no further delivery after ack"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn push_idle_heartbeats() {
    let dir = tmpdir("push6");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.s17",
        br#"{"name":"s17","subjects":["js17.>"]}"#,
    )
    .await
    .json();
    c.send("SUB _PUSH7 p7\r\n").await;
    c.request(
        "$JS.API.CONSUMER.CREATE.s17.push7",
        br#"{"stream_name":"s17","config":{"durable_name":"push7","deliver_subject":"_PUSH7","idle_heartbeat":200000000}}"#,
    )
    .await
    .json();
    // No messages published: expect periodic 100 Idle Heartbeat frames.
    for expected in 0..2 {
        let f = c.next_frame().await;
        assert_eq!(f.status(), Some(100), "heartbeat #{}", expected);
        match &f {
            Frame::Hmsg { headers, body, .. } => {
                assert!(body.is_empty());
                assert!(
                    String::from_utf8_lossy(headers).contains("Idle Heartbeat"),
                    "{:?}",
                    headers
                );
            }
            other => panic!("expected HMSG, got {:?}", other),
        }
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn push_deliver_subject_validation() {
    let dir = tmpdir("push7");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.s18",
        br#"{"name":"s18","subjects":["js18.>"]}"#,
    )
    .await
    .json();
    // Wildcards -> Go err_code 10079.
    let v = c
        .request(
            "$JS.API.CONSUMER.CREATE.s18.bad",
            br#"{"stream_name":"s18","config":{"durable_name":"bad","deliver_subject":"_PB.*"}}"#,
        )
        .await
        .json();
    assert_eq!(v["error"]["code"], 400);
    assert_eq!(v["error"]["err_code"], 10079);
    // Reserved ($JS.*) destination -> Go err_code 10112.
    let v = c
        .request(
            "$JS.API.CONSUMER.CREATE.s18.bad2",
            br#"{"stream_name":"s18","config":{"durable_name":"bad2","deliver_subject":"$JS.FOO"}}"#,
        )
        .await
        .json();
    assert_eq!(v["error"]["code"], 400);
    assert_eq!(v["error"]["err_code"], 10112);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn push_max_ack_pending_gates_delivery() {
    let dir = tmpdir("push8");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.s19",
        br#"{"name":"s19","subjects":["js19.>"]}"#,
    )
    .await
    .json();
    for i in 0..3 {
        c.request("js19.a", format!("g{}", i).as_bytes())
            .await
            .json();
    }
    c.send("SUB _PUSH8 p8\r\n").await;
    c.request(
        "$JS.API.CONSUMER.CREATE.s19.push8",
        br#"{"stream_name":"s19","config":{"durable_name":"push8","deliver_subject":"_PUSH8","max_ack_pending":1}}"#,
    )
    .await
    .json();
    // One in-flight message at a time.
    let f1 = c.next_frame().await;
    assert_eq!(f1.data(), b"g0");
    assert!(
        c.next_frame_timeout(Duration::from_millis(400))
            .await
            .is_none(),
        "max_ack_pending=1 must gate delivery"
    );
    // Ack frees the slot: the next message flows immediately.
    c.send_pub(f1.reply().unwrap(), None, b"").await;
    let f2 = c.next_frame().await;
    assert_eq!(f2.data(), b"g1");
    c.send_pub(f2.reply().unwrap(), None, b"").await;
    let f3 = c.next_frame().await;
    assert_eq!(f3.data(), b"g2");
    c.send_pub(f3.reply().unwrap(), None, b"").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let v = c
        .request("$JS.API.CONSUMER.INFO.s19.push8", b"")
        .await
        .json();
    assert_eq!(v["num_ack_pending"], 0);
    assert_eq!(v["ack_floor"]["stream_seq"], 3);
    std::fs::remove_dir_all(&dir).ok();
}

// ---- max_age retention ----

#[tokio::test]
async fn max_age_evicts_expired_messages() {
    let dir = tmpdir("age");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    // max_age = 400ms (nanoseconds on the wire).
    c.request(
        "$JS.API.STREAM.CREATE.s20",
        br#"{"name":"s20","subjects":["js20.>"],"max_age":400000000}"#,
    )
    .await
    .json();
    // A consumer created up-front must skip the evicted messages later.
    c.request(
        "$JS.API.CONSUMER.DURABLE.CREATE.s20.cage",
        br#"{"stream_name":"s20","config":{"durable_name":"cage"}}"#,
    )
    .await
    .json();
    c.request("js20.a", b"expire-me").await.json();
    c.request("js20.b", b"expire-me-too").await.json();

    let v = c.request("$JS.API.STREAM.INFO.s20", b"").await.json();
    assert_eq!(v["state"]["messages"], 2);
    assert_eq!(v["config"]["max_age"], 400000000u64);
    assert!(
        v["state"]["first_ts"].as_str().unwrap().starts_with('2'),
        "first_ts must be a real timestamp, got {}",
        v["state"]["first_ts"]
    );

    // The timer sweep (100ms interval in tests) evicts both after ~400ms.
    let mut evicted = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let v = c.request("$JS.API.STREAM.INFO.s20", b"").await.json();
        if v["state"]["messages"].as_u64() == Some(0) {
            evicted = true;
            break;
        }
    }
    assert!(evicted, "max_age must evict expired messages");

    // Sequences keep advancing; the consumer fetches only the survivor.
    let v = c.request("js20.c", b"fresh").await.json();
    assert_eq!(v["seq"], 3);
    c.send("SUB _INBOX.age 1\r\n").await;
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.s20.cage",
        Some("_INBOX.age"),
        br#"{"batch":1,"no_wait":true}"#,
    )
    .await;
    let f = c.next_frame().await;
    assert_eq!(f.data(), b"fresh");
    assert_eq!(ack_meta(f.reply().unwrap()).1, 3, "sseq must be 3");
    c.send_pub(f.reply().unwrap(), None, b"").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let v = c
        .request("$JS.API.CONSUMER.INFO.s20.cage", b"")
        .await
        .json();
    assert_eq!(v["ack_floor"]["stream_seq"], 3);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn max_age_keeps_fresh_messages() {
    let dir = tmpdir("age2");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    // Generous max_age (5s): messages must survive a short wait.
    c.request(
        "$JS.API.STREAM.CREATE.s21",
        br#"{"name":"s21","subjects":["js21.>"],"max_age":5000000000}"#,
    )
    .await
    .json();
    c.request("js21.a", b"keep-me").await.json();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let v = c.request("$JS.API.STREAM.INFO.s21", b"").await.json();
    assert_eq!(
        v["state"]["messages"], 1,
        "fresh message must not be evicted"
    );
    std::fs::remove_dir_all(&dir).ok();
}

// ---- routed capture (two-node cluster) ----

struct CNode {
    server: Arc<Server>,
    client_port: u16,
    cluster_port: Option<u16>,
}

/// Spawn a cluster node; `js_dir: Some(dir)` enables JetStream (with the
/// 100ms timer), `None` keeps it a plain core-NATS node.
async fn spawn_js_node(
    cluster_name: &str,
    want_cluster: bool,
    routes: Vec<String>,
    js_dir: Option<PathBuf>,
) -> CNode {
    let cl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_port = cl.local_addr().unwrap().port();
    let (cluster_listener, cport) = if want_cluster {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = l.local_addr().unwrap().port();
        (Some(l), Some(p))
    } else {
        (None, None)
    };
    let opts = Options {
        jetstream: js_dir.is_some(),
        store_dir: js_dir
            .as_ref()
            .map(|d| d.to_string_lossy().to_string())
            .unwrap_or_default(),
        cluster_port: cport,
        cluster_name: cluster_name.to_string(),
        routes,
        ..Default::default()
    };
    let server = Server::new(opts);
    let s = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = s.serve(cl).await;
    });
    if let Some(l) = cluster_listener {
        let s = Arc::clone(&server);
        tokio::spawn(async move {
            let _ = accept_routes(s, l).await;
        });
    }
    for url in &server.opts.routes {
        let addr = normalize_url(url).unwrap();
        let s = Arc::clone(&server);
        tokio::spawn(async move {
            dial_loop(s, addr).await;
        });
    }
    if js_dir.is_some() {
        let s = Arc::clone(&server);
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_millis(100));
            loop {
                t.tick().await;
                if let Some(js) = &s.js {
                    js.timer_tick(&s);
                }
            }
        });
    }
    CNode {
        server,
        client_port,
        cluster_port: cport,
    }
}

#[tokio::test]
async fn routed_publish_captured_by_stream() {
    let dir = tmpdir("rcap");
    // Node A runs JetStream; node B is plain and dials A.
    let a = spawn_js_node("js-cluster", true, vec![], Some(dir.clone())).await;
    let b = spawn_js_node(
        "js-cluster",
        false,
        vec![format!("127.0.0.1:{}", a.cluster_port.unwrap())],
        None,
    )
    .await;
    for _ in 0..100 {
        if a.server.num_routes() == 1 && b.server.num_routes() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(a.server.num_routes(), 1);
    assert_eq!(b.server.num_routes(), 1);

    // Create the stream on A; its subjects are advertised as RS+ interest.
    let mut ca = Raw::connect(a.client_port).await;
    ca.request(
        "$JS.API.STREAM.CREATE.rc",
        br#"{"name":"rc","subjects":["rc.>"]}"#,
    )
    .await
    .json();
    // Let the interest frame propagate to B.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Publish from B with a reply: the message routes to A (stream
    // interest), is captured, and the PubAck routes back to B.
    let mut cb = Raw::connect(b.client_port).await;
    cb.send("SUB _INBOX.rcack 1\r\n").await;
    cb.send_pub("rc.via.route", Some("_INBOX.rcack"), b"routed-msg")
        .await;
    let ack = cb.next_frame().await;
    let v = match &ack {
        Frame::Msg {
            subject, payload, ..
        } => {
            assert_eq!(subject, "_INBOX.rcack");
            serde_json::from_slice::<serde_json::Value>(payload).unwrap()
        }
        other => panic!("expected PubAck MSG, got {:?}", other),
    };
    assert_eq!(v["stream"], "rc");
    assert_eq!(v["seq"], 1);

    // The stream on A holds the routed message.
    let v = ca.request("$JS.API.STREAM.INFO.rc", b"").await.json();
    assert_eq!(v["state"]["messages"], 1);

    // And a consumer on A can fetch it.
    ca.request(
        "$JS.API.CONSUMER.DURABLE.CREATE.rc.c1",
        br#"{"stream_name":"rc","config":{"durable_name":"c1"}}"#,
    )
    .await
    .json();
    ca.send("SUB _INBOX.rcf 2\r\n").await;
    ca.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.rc.c1",
        Some("_INBOX.rcf"),
        br#"{"batch":1,"no_wait":true}"#,
    )
    .await;
    let f = ca.next_frame().await;
    assert_eq!(f.data(), b"routed-msg");
    std::fs::remove_dir_all(&dir).ok();
}

// ---- max_msgs_per_subject (KV history depth) ----

#[tokio::test]
async fn max_msgs_per_subject_keeps_latest_per_key() {
    let dir = tmpdir("mmps");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    // Keep at most 2 messages per subject (KV history=2 style).
    c.request(
        "$JS.API.STREAM.CREATE.kv",
        br#"{"name":"kv","subjects":["kv.>"],"max_msgs_per_subject":2}"#,
    )
    .await
    .json();
    // key "a" gets 3 values, key "b" gets 1.
    c.request("kv.a", b"a1").await.json();
    c.request("kv.a", b"a2").await.json();
    c.request("kv.a", b"a3").await.json();
    c.request("kv.b", b"b1").await.json();

    let v = c.request("$JS.API.STREAM.INFO.kv", b"").await.json();
    // "a" trimmed to its newest 2 (a2,a3) + "b" (b1) = 3 total.
    assert_eq!(v["state"]["messages"], 3, "{}", v["state"]);

    // A fresh consumer must see only the retained messages.
    c.request(
        "$JS.API.CONSUMER.DURABLE.CREATE.kv.c1",
        br#"{"stream_name":"kv","config":{"durable_name":"c1"}}"#,
    )
    .await
    .json();
    c.send("SUB _INBOX.kvf 1\r\n").await;
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.kv.c1",
        Some("_INBOX.kvf"),
        br#"{"batch":10,"no_wait":true}"#,
    )
    .await;
    let mut got = Vec::new();
    loop {
        let f = c.next_frame().await;
        if f.status().is_some() {
            break;
        }
        got.push(f.data().to_vec());
    }
    got.sort();
    assert_eq!(
        got,
        vec![b"a2".to_vec(), b"a3".to_vec(), b"b1".to_vec()],
        "only the newest 2 per subject survive"
    );
    std::fs::remove_dir_all(&dir).ok();
}

// ---- DIRECT.GET (consumer-less reads, KV foundation) ----

/// Pull a `Name: value` field out of an HMSG header block.
fn header_field(f: &Frame, name: &str) -> Option<String> {
    match f {
        Frame::Hmsg { headers, .. } => {
            let h = String::from_utf8_lossy(headers);
            h.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                (k.trim().eq_ignore_ascii_case(name)).then(|| v.trim().to_string())
            })
        }
        _ => None,
    }
}

#[tokio::test]
async fn direct_get_last_by_subject_and_seq() {
    let dir = tmpdir("dget");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.dg",
        br#"{"name":"dg","subjects":["dg.>"],"allow_direct":true}"#,
    )
    .await
    .json();
    // Three messages across two subjects.
    let a1 = c.request("dg.a", b"a1").await.json();
    assert_eq!(a1["seq"], 1);
    c.request("dg.b", b"b1").await.json();
    c.request("dg.a", b"a2").await.json(); // seq 3, newest for dg.a

    // last_by_subj via the API path suffix: newest dg.a is seq 3.
    let f = c.request("$JS.API.DIRECT.GET.dg.dg.a", b"").await;
    assert_eq!(f.data(), b"a2");
    assert_eq!(header_field(&f, "Nats-Subject").as_deref(), Some("dg.a"));
    assert_eq!(header_field(&f, "Nats-Sequence").as_deref(), Some("3"));
    assert_eq!(header_field(&f, "Nats-Stream").as_deref(), Some("dg"));
    assert!(header_field(&f, "Nats-Time-Stamp").is_some());

    // last_by_subj via the request body.
    let f = c
        .request("$JS.API.DIRECT.GET.dg", br#"{"last_by_subj":"dg.b"}"#)
        .await;
    assert_eq!(f.data(), b"b1");
    assert_eq!(header_field(&f, "Nats-Sequence").as_deref(), Some("2"));

    // Exact sequence lookup.
    let f = c.request("$JS.API.DIRECT.GET.dg", br#"{"seq":1}"#).await;
    assert_eq!(f.data(), b"a1");
    assert_eq!(header_field(&f, "Nats-Subject").as_deref(), Some("dg.a"));

    // Miss -> 404 status frame (nats-py maps this to KeyNotFoundError).
    let f = c.request("$JS.API.DIRECT.GET.dg", br#"{"seq":999}"#).await;
    assert_eq!(f.status(), Some(404));
    let f = c.request("$JS.API.DIRECT.GET.dg.dg.nope", b"").await;
    assert_eq!(f.status(), Some(404));
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn direct_get_next_by_subject() {
    let dir = tmpdir("dnext");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.dn",
        br#"{"name":"dn","subjects":["dn.>"],"allow_direct":true}"#,
    )
    .await
    .json();
    c.request("dn.x", b"m1").await.json(); // seq 1
    c.request("dn.y", b"m2").await.json(); // seq 2
    c.request("dn.x", b"m3").await.json(); // seq 3
    c.request("dn.x", b"m4").await.json(); // seq 4

    // next_by_subj for dn.x starting at seq 1 -> seq 1 (m1).
    let f = c
        .request(
            "$JS.API.DIRECT.GET.dn",
            br#"{"seq":1,"next_by_subj":"dn.x"}"#,
        )
        .await;
    assert_eq!(f.data(), b"m1");
    assert_eq!(header_field(&f, "Nats-Sequence").as_deref(), Some("1"));

    // next_by_subj for dn.x starting at seq 2 -> seq 3 (m3), skipping dn.y.
    let f = c
        .request(
            "$JS.API.DIRECT.GET.dn",
            br#"{"seq":2,"next_by_subj":"dn.x"}"#,
        )
        .await;
    assert_eq!(f.data(), b"m3");
    assert_eq!(header_field(&f, "Nats-Sequence").as_deref(), Some("3"));
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn direct_get_preserves_stored_headers() {
    let dir = tmpdir("dhdr");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.dh",
        br#"{"name":"dh","subjects":["dh.>"],"allow_direct":true}"#,
    )
    .await
    .json();
    // Publish a message WITH headers (KV delete markers carry KV-Operation).
    c.send_hpub("dh.k", b"NATS/1.0\r\nKV-Operation: DEL\r\n\r\n", b"")
        .await;
    c.flush_bar().await;

    let f = c.request("$JS.API.DIRECT.GET.dh.dh.k", b"").await;
    // The stored KV-Operation header must survive alongside Nats-* metadata.
    assert_eq!(header_field(&f, "KV-Operation").as_deref(), Some("DEL"));
    assert_eq!(header_field(&f, "Nats-Subject").as_deref(), Some("dh.k"));
    assert_eq!(header_field(&f, "Nats-Sequence").as_deref(), Some("1"));
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn rollup_sub_compacts_subject() {
    let dir = tmpdir("rollup");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.ru",
        br#"{"name":"ru","subjects":["ru.>"],"allow_rollup_hdrs":true}"#,
    )
    .await
    .json();
    // Two subjects, several messages each.
    c.request("ru.a", b"a1").await.json();
    c.request("ru.a", b"a2").await.json();
    c.request("ru.b", b"b1").await.json();

    // Rollup "sub" on ru.a with a tombstone-like message: prior ru.a
    // messages are compacted away, ru.b is untouched.
    c.send_hpub("ru.a", b"NATS/1.0\r\nNats-Rollup: sub\r\n\r\n", b"del")
        .await;
    c.flush_bar().await;

    let v = c.request("$JS.API.STREAM.INFO.ru", b"").await.json();
    // ru.a now has just the rollup msg + ru.b's 1 = 2 total.
    assert_eq!(v["state"]["messages"], 2, "{}", v["state"]);
    // Newest ru.a is the rollup message ("del").
    let f = c.request("$JS.API.DIRECT.GET.ru.ru.a", b"").await;
    assert_eq!(f.data(), b"del");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn rollup_all_compacts_stream() {
    let dir = tmpdir("rollupall");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.ra",
        br#"{"name":"ra","subjects":["ra.>"],"allow_rollup_hdrs":true}"#,
    )
    .await
    .json();
    c.request("ra.a", b"a1").await.json();
    c.request("ra.b", b"b1").await.json();
    c.request("ra.c", b"c1").await.json();

    // Rollup "all": every prior message is compacted, leaving only this one.
    c.send_hpub("ra.c", b"NATS/1.0\r\nNats-Rollup: all\r\n\r\n", b"final")
        .await;
    c.flush_bar().await;

    let v = c.request("$JS.API.STREAM.INFO.ra", b"").await.json();
    assert_eq!(v["state"]["messages"], 1, "{}", v["state"]);
    let f = c.request("$JS.API.DIRECT.GET.ra.ra.c", b"").await;
    assert_eq!(f.data(), b"final");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn rollup_ignored_without_allow_flag() {
    let dir = tmpdir("norollup");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    // No allow_rollup_hdrs: the header is inert, messages are kept.
    c.request(
        "$JS.API.STREAM.CREATE.nr",
        br#"{"name":"nr","subjects":["nr.>"]}"#,
    )
    .await
    .json();
    c.request("nr.a", b"a1").await.json();
    c.send_hpub("nr.a", b"NATS/1.0\r\nNats-Rollup: sub\r\n\r\n", b"a2")
        .await;
    c.flush_bar().await;
    let v = c.request("$JS.API.STREAM.INFO.nr", b"").await.json();
    assert_eq!(v["state"]["messages"], 2, "rollup must be ignored");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn deliver_policy_last_per_subject() {
    let dir = tmpdir("lps");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.lp",
        br#"{"name":"lp","subjects":["lp.>"]}"#,
    )
    .await
    .json();
    // Two keys, multiple revisions each.
    c.request("lp.a", b"a1").await.json();
    c.request("lp.b", b"b1").await.json();
    c.request("lp.a", b"a2").await.json(); // newest for lp.a
    c.request("lp.b", b"b2").await.json(); // newest for lp.b

    // last_per_subject consumer: gets only the newest of each subject.
    c.request(
        "$JS.API.CONSUMER.DURABLE.CREATE.lp.cl",
        br#"{"stream_name":"lp","config":{"durable_name":"cl","deliver_policy":"last_per_subject"}}"#,
    )
    .await
    .json();
    c.send("SUB _INBOX.lp 1\r\n").await;
    c.send_pub(
        "$JS.API.CONSUMER.MSG.NEXT.lp.cl",
        Some("_INBOX.lp"),
        br#"{"batch":10,"no_wait":true}"#,
    )
    .await;
    let mut got = Vec::new();
    loop {
        let f = c.next_frame().await;
        if f.status().is_some() {
            break;
        }
        got.push(f.data().to_vec());
    }
    got.sort();
    assert_eq!(
        got,
        vec![b"a2".to_vec(), b"b2".to_vec()],
        "last_per_subject delivers only the newest per subject"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn stream_msg_get_non_direct() {
    // STREAM.MSG.GET.<stream> returns a JSON envelope with base64 data —
    // the non-direct path nats-py KV uses when allow_direct is off.
    let dir = tmpdir("mget");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.mg",
        br#"{"name":"mg","subjects":["mg.>"]}"#,
    )
    .await
    .json();
    c.request("mg.k", b"payload").await.json(); // seq 1

    // By seq.
    let v = c
        .request("$JS.API.STREAM.MSG.GET.mg", br#"{"seq":1}"#)
        .await
        .json();
    assert_eq!(
        v["type"],
        "io.nats.jetstream.api.v1.stream_msg_get_response"
    );
    assert_eq!(v["message"]["subject"], "mg.k");
    assert_eq!(v["message"]["seq"], 1);
    // base64("payload") — the JSON envelope carries standard base64.
    assert_eq!(v["message"]["data"], "cGF5bG9hZA==");

    // last_by_subj miss -> 404 error envelope.
    let v = c
        .request(
            "$JS.API.STREAM.MSG.GET.mg",
            br#"{"last_by_subj":"mg.nope"}"#,
        )
        .await
        .json();
    assert_eq!(v["error"]["code"], 404);
    assert_eq!(v["error"]["err_code"], 10037);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn direct_get_wildcard_last_by_subject() {
    // ObjectStore.watch queries last_by_subj with a wildcard ("$O.b.M.>").
    let dir = tmpdir("dwild");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.dw",
        br#"{"name":"dw","subjects":["dw.>"],"allow_direct":true}"#,
    )
    .await
    .json();
    c.request("dw.a", b"a1").await.json();
    c.request("dw.b", b"b1").await.json();
    c.request("dw.a", b"a2").await.json(); // seq 3, newest overall

    // Wildcard last_by_subj returns the newest matching message.
    let f = c
        .request("$JS.API.DIRECT.GET.dw", br#"{"last_by_subj":"dw.*"}"#)
        .await;
    assert_eq!(f.data(), b"a2");
    assert_eq!(header_field(&f, "Nats-Sequence").as_deref(), Some("3"));

    // Exact subject still returns that subject's newest.
    let f = c
        .request("$JS.API.DIRECT.GET.dw", br#"{"last_by_subj":"dw.b"}"#)
        .await;
    assert_eq!(f.data(), b"b1");
    std::fs::remove_dir_all(&dir).ok();
}

// ---- conditional publish (expected-sequence headers, KV create/update) ----

#[tokio::test]
async fn expected_last_subject_sequence_gates_publish() {
    let dir = tmpdir("cond");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.cs",
        br#"{"name":"cs","subjects":["cs.>"]}"#,
    )
    .await
    .json();
    // Seed key cs.k at seq 1.
    c.request("cs.k", b"v1").await.json();

    // create()-style: expected last-subject-seq 0 must FAIL (key exists)
    // with 10071, and the message must NOT be stored.
    c.send("SUB _INBOX.cond 1\r\n").await;
    c.send_hpub_reply(
        "cs.k",
        "_INBOX.cond",
        b"NATS/1.0\r\nNats-Expected-Last-Subject-Sequence: 0\r\n\r\n",
        b"v2",
    )
    .await;
    let f = c.next_frame().await;
    let v: serde_json::Value = serde_json::from_slice(f.data()).unwrap();
    assert_eq!(v["error"]["err_code"], 10071, "{}", v);

    // Correct expected seq (1) succeeds -> seq 2.
    c.send_hpub_reply(
        "cs.k",
        "_INBOX.cond",
        b"NATS/1.0\r\nNats-Expected-Last-Subject-Sequence: 1\r\n\r\n",
        b"v2",
    )
    .await;
    let f = c.next_frame().await;
    let v: serde_json::Value = serde_json::from_slice(f.data()).unwrap();
    assert_eq!(v["seq"], 2, "{}", v);

    // Stream-wide expected last sequence: current last_seq is 2.
    c.send_hpub_reply(
        "cs.k",
        "_INBOX.cond",
        b"NATS/1.0\r\nNats-Expected-Last-Sequence: 99\r\n\r\n",
        b"v3",
    )
    .await;
    let f = c.next_frame().await;
    let v: serde_json::Value = serde_json::from_slice(f.data()).unwrap();
    assert_eq!(v["error"]["err_code"], 10071, "{}", v);

    c.send_hpub_reply(
        "cs.k",
        "_INBOX.cond",
        b"NATS/1.0\r\nNats-Expected-Last-Sequence: 2\r\n\r\n",
        b"v3",
    )
    .await;
    let f = c.next_frame().await;
    let v: serde_json::Value = serde_json::from_slice(f.data()).unwrap();
    assert_eq!(v["seq"], 3, "{}", v);

    // Rejected publishes must not have been stored: only 3 messages total.
    let v = c.request("$JS.API.STREAM.INFO.cs", b"").await.json();
    assert_eq!(v["state"]["messages"], 3, "{}", v["state"]);
    std::fs::remove_dir_all(&dir).ok();
}

// ---- push consumer flow control ----

#[tokio::test]
async fn push_flow_control_pacing() {
    let dir = tmpdir("fc");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.fcs",
        br#"{"name":"fcs","subjects":["fcs.>"]}"#,
    )
    .await
    .json();

    // 60 x 64 KiB = 3.75 MiB, above the 2 MiB initial FC window.
    let payload = vec![b'x'; 64 * 1024];
    for _ in 0..60 {
        c.send_pub("fcs.d", None, &payload).await;
    }
    c.flush_bar().await; // all 60 captured before the PONG

    // Subscriber on the deliver subject BEFORE creating the consumer.
    let mut sub = Raw::connect(port).await;
    sub.send("SUB _FCDELIV 1\r\n").await;
    sub.flush_bar().await;

    c.request(
        "$JS.API.CONSUMER.CREATE.fcs.fcp",
        br#"{"stream_name":"fcs","config":{"name":"fcp","durable_name":"fcp","deliver_subject":"_FCDELIV","flow_control":true,"idle_heartbeat":1000000000,"ack_policy":"none"}}"#,
    )
    .await
    .json();

    // Read frames: answer every FlowControl Request with an empty PUB to
    // its reply subject; count data deliveries until all 60 arrive.
    let mut data_msgs = 0u32;
    let mut fc_frames = 0u32;
    while data_msgs < 60 {
        let f = sub.next_frame().await;
        if f.status() == Some(100) {
            if let Frame::Hmsg {
                headers,
                reply: Some(fc_reply),
                ..
            } = &f
            {
                let h = String::from_utf8_lossy(headers);
                if h.contains("FlowControl") {
                    fc_frames += 1;
                    sub.send_pub(fc_reply, None, b"").await;
                }
            }
            continue;
        }
        data_msgs += 1;
    }
    assert_eq!(data_msgs, 60);
    assert!(
        fc_frames >= 1,
        "flow control must engage for a 3.75 MiB burst"
    );
    std::fs::remove_dir_all(&dir).ok();
}

// ---- duplicate_window de-duplication ----

#[tokio::test]
async fn duplicate_window_dedupes_by_msg_id() {
    let dir = tmpdir("dedup");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    // 60s de-dup window (nanoseconds on the wire).
    c.request(
        "$JS.API.STREAM.CREATE.dd",
        br#"{"name":"dd","subjects":["dd.>"],"duplicate_window":60000000000}"#,
    )
    .await
    .json();
    c.send("SUB _INBOX.dd 1\r\n").await;

    let hdr = b"NATS/1.0\r\nNats-Msg-Id: m1\r\n\r\n";
    // First publish -> seq 1, not a duplicate.
    c.send_hpub_reply("dd.a", "_INBOX.dd", hdr, b"v1").await;
    let f = c.next_frame().await;
    let v: serde_json::Value = serde_json::from_slice(f.data()).unwrap();
    assert_eq!(v["seq"], 1);
    assert!(
        v.get("duplicate").is_none(),
        "first publish must not be duplicate: {}",
        v
    );

    // Same msg id within the window -> duplicate:true, original seq.
    c.send_hpub_reply("dd.a", "_INBOX.dd", hdr, b"v1-again")
        .await;
    let f = c.next_frame().await;
    let v: serde_json::Value = serde_json::from_slice(f.data()).unwrap();
    assert_eq!(v["seq"], 1, "duplicate returns original seq: {}", v);
    assert_eq!(v["duplicate"], true, "duplicate flag set: {}", v);

    // Only one message was stored.
    let v = c.request("$JS.API.STREAM.INFO.dd", b"").await.json();
    assert_eq!(
        v["state"]["messages"], 1,
        "duplicate must not be stored: {}",
        v["state"]
    );

    // A different msg id -> new seq 2.
    let hdr2 = b"NATS/1.0\r\nNats-Msg-Id: m2\r\n\r\n";
    c.send_hpub_reply("dd.a", "_INBOX.dd", hdr2, b"v2").await;
    let f = c.next_frame().await;
    let v: serde_json::Value = serde_json::from_slice(f.data()).unwrap();
    assert_eq!(v["seq"], 2, "{}", v);
    std::fs::remove_dir_all(&dir).ok();
}

// ---- filtered stream purge (KV purge_deletes relies on this) ----

#[tokio::test]
async fn stream_purge_with_filter_keep_and_seq() {
    let dir = tmpdir("purge");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.pg",
        br#"{"name":"pg","subjects":["pg.>"]}"#,
    )
    .await
    .json();
    c.request("pg.a", b"a1").await.json(); // seq 1
    c.request("pg.a", b"a2").await.json(); // seq 2
    c.request("pg.b", b"b1").await.json(); // seq 3
    c.request("pg.a", b"a3").await.json(); // seq 4

    // Subject filter: purge only pg.a (3 messages).
    let v = c
        .request("$JS.API.STREAM.PURGE.pg", br#"{"filter":"pg.a"}"#)
        .await
        .json();
    assert_eq!(v["success"], true);
    assert_eq!(v["purged"], 3, "{}", v);
    let v = c.request("$JS.API.STREAM.INFO.pg", b"").await.json();
    assert_eq!(v["state"]["messages"], 1, "only pg.b/b1 must remain");

    // Filter + keep: retain the newest pg.b only.
    c.request("pg.b", b"b2").await.json(); // seq 5
    c.request("pg.b", b"b3").await.json(); // seq 6
    let v = c
        .request("$JS.API.STREAM.PURGE.pg", br#"{"filter":"pg.b","keep":1}"#)
        .await
        .json();
    assert_eq!(v["purged"], 2, "{}", v);

    // seq bound: purge everything below seq 8 (b3@6 and c1@7).
    c.request("pg.c", b"c1").await.json(); // seq 7
    c.request("pg.c", b"c2").await.json(); // seq 8
    let v = c
        .request("$JS.API.STREAM.PURGE.pg", br#"{"seq":8}"#)
        .await
        .json();
    assert_eq!(v["purged"], 2, "{}", v);
    let v = c.request("$JS.API.STREAM.INFO.pg", b"").await.json();
    assert_eq!(v["state"]["messages"], 1);

    // The survivor is c2 at seq 8.
    let f = c
        .request("$JS.API.DIRECT.GET.pg", br#"{"last_by_subj":"pg.c"}"#)
        .await;
    assert_eq!(f.data(), b"c2");
    assert_eq!(header_field(&f, "Nats-Sequence").as_deref(), Some("8"));
    std::fs::remove_dir_all(&dir).ok();
}

// ---- ephemeral inactivity cleanup + CONSUMER.LIST ----

#[tokio::test]
async fn ephemeral_inactivity_threshold_deletes_consumer() {
    let dir = tmpdir("inact");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.ia",
        br#"{"name":"ia","subjects":["ia.>"]}"#,
    )
    .await
    .json();
    // Ephemeral push consumer (no durable_name) with a 300ms threshold.
    let v = c
        .request(
            "$JS.API.CONSUMER.CREATE.ia.eph1",
            br#"{"stream_name":"ia","config":{"name":"eph1","deliver_subject":"_INACT","inactivity_threshold":300000000}}"#,
        )
        .await
        .json();
    assert_eq!(v["name"], "eph1");
    let v = c.request("$JS.API.CONSUMER.INFO.ia.eph1", b"").await.json();
    assert_eq!(v["name"], "eph1");
    // The timer removes it once idle past the threshold.
    tokio::time::sleep(Duration::from_millis(700)).await;
    let v = c.request("$JS.API.CONSUMER.INFO.ia.eph1", b"").await.json();
    assert_eq!(
        v["error"]["err_code"], 10014,
        "inactive ephemeral must be deleted: {}",
        v
    );

    // Durables never expire, even with a threshold set.
    c.request(
        "$JS.API.CONSUMER.DURABLE.CREATE.ia.dur1",
        br#"{"stream_name":"ia","config":{"durable_name":"dur1","inactivity_threshold":300000000}}"#,
    )
    .await
    .json();
    tokio::time::sleep(Duration::from_millis(700)).await;
    let v = c.request("$JS.API.CONSUMER.INFO.ia.dur1", b"").await.json();
    assert_eq!(v["name"], "dur1", "durables must survive inactivity");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn consumer_list_returns_infos() {
    let dir = tmpdir("clist");
    let port = spawn_js(dir.clone()).await;
    let mut c = Raw::connect(port).await;
    c.request(
        "$JS.API.STREAM.CREATE.cl",
        br#"{"name":"cl","subjects":["cl.>"]}"#,
    )
    .await
    .json();
    c.request(
        "$JS.API.CONSUMER.DURABLE.CREATE.cl.c1",
        br#"{"stream_name":"cl","config":{"durable_name":"c1"}}"#,
    )
    .await
    .json();
    c.request(
        "$JS.API.CONSUMER.DURABLE.CREATE.cl.c2",
        br#"{"stream_name":"cl","config":{"durable_name":"c2"}}"#,
    )
    .await
    .json();
    let v = c.request("$JS.API.CONSUMER.LIST.cl", b"").await.json();
    assert_eq!(v["type"], "io.nats.jetstream.api.v1.consumer_list_response");
    assert_eq!(v["total"], 2);
    let mut names: Vec<String> = v["consumers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap().to_string())
        .collect();
    names.sort();
    assert_eq!(names, vec!["c1".to_string(), "c2".into()]);
    // Unknown stream -> 404.
    let v = c.request("$JS.API.CONSUMER.LIST.nope", b"").await.json();
    assert_eq!(v["error"]["err_code"], 10059);
    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// Cluster metadata sync (Phase A): stream configs propagate over $RNS.JS.CTL
// ---------------------------------------------------------------------------

async fn wait_cluster_routes(a: &Server, b: &Server) {
    for _ in 0..100 {
        if a.num_routes() == 1 && b.num_routes() == 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("cluster route never established");
}

/// Poll STREAM.INFO on a connection until it succeeds (sync is async);
/// returns the info JSON. Panics after ~5s.
async fn wait_stream_info(c: &mut Raw, name: &str) -> serde_json::Value {
    let subj = format!("$JS.API.STREAM.INFO.{}", name);
    for _ in 0..50 {
        let v = c.request(&subj, b"").await.json();
        if v.get("error").is_none() {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("stream {} never appeared via cluster sync", name);
}

/// Poll STREAM.INFO until the message count reaches `want`.
async fn wait_msg_count(c: &mut Raw, name: &str, want: u64) {
    let subj = format!("$JS.API.STREAM.INFO.{}", name);
    for _ in 0..50 {
        let v = c.request(&subj, b"").await.json();
        if v["state"]["messages"].as_u64() == Some(want) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let v = c.request(&subj, b"").await.json();
    panic!(
        "stream {} message count never reached {}: {:?}",
        name, want, v["state"]
    );
}

#[tokio::test]
async fn stream_metadata_syncs_across_cluster() {
    let dir_a = tmpdir("synca");
    let dir_b = tmpdir("syncb");
    let a = spawn_js_node("js-sync", true, vec![], Some(dir_a.clone())).await;
    let b = spawn_js_node(
        "js-sync",
        false,
        vec![format!("127.0.0.1:{}", a.cluster_port.unwrap())],
        Some(dir_b.clone()),
    )
    .await;
    wait_cluster_routes(&a.server, &b.server).await;

    // Create the stream on A.
    let mut ca = Raw::connect(a.client_port).await;
    let v = ca
        .request(
            "$JS.API.STREAM.CREATE.sync1",
            br#"{"name":"sync1","subjects":["sync1.>"]}"#,
        )
        .await
        .json();
    assert_eq!(v["config"]["name"], "sync1");

    // B sees it via $RNS.JS.CTL sync.
    let mut cb = Raw::connect(b.client_port).await;
    let info_b = wait_stream_info(&mut cb, "sync1").await;
    assert_eq!(info_b["config"]["subjects"][0], "sync1.>");

    // Publish on B: both nodes capture their own copy (B locally, A via
    // the routed stream interest).
    cb.send_pub("sync1.x", None, b"hello").await;
    wait_msg_count(&mut cb, "sync1", 1).await;
    wait_msg_count(&mut ca, "sync1", 1).await;

    // Delete on A propagates to B (INFO turns 404).
    let v = ca.request("$JS.API.STREAM.DELETE.sync1", b"").await.json();
    assert_eq!(v["success"], true);
    for _ in 0..50 {
        let v = cb.request("$JS.API.STREAM.INFO.sync1", b"").await.json();
        if v["error"]["err_code"] == 10059 {
            std::fs::remove_dir_all(&dir_a).ok();
            std::fs::remove_dir_all(&dir_b).ok();
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("stream delete never synced to peer");
}

#[tokio::test]
async fn late_joiner_receives_full_sync() {
    // A stream created BEFORE the cluster forms must reach the joiner via
    // the register_route full sync.
    let dir_a = tmpdir("latea");
    let dir_b = tmpdir("lateb");
    let a = spawn_js_node("js-late", true, vec![], Some(dir_a.clone())).await;
    let mut ca = Raw::connect(a.client_port).await;
    let v = ca
        .request(
            "$JS.API.STREAM.CREATE.late1",
            br#"{"name":"late1","subjects":["late1.>"]}"#,
        )
        .await
        .json();
    assert_eq!(v["config"]["name"], "late1");

    // B joins afterwards.
    let b = spawn_js_node(
        "js-late",
        false,
        vec![format!("127.0.0.1:{}", a.cluster_port.unwrap())],
        Some(dir_b.clone()),
    )
    .await;
    wait_cluster_routes(&a.server, &b.server).await;
    let mut cb = Raw::connect(b.client_port).await;
    let info_b = wait_stream_info(&mut cb, "late1").await;
    assert_eq!(info_b["config"]["name"], "late1");

    std::fs::remove_dir_all(&dir_a).ok();
    std::fs::remove_dir_all(&dir_b).ok();
}

#[tokio::test]
async fn purge_syncs_across_cluster() {
    let dir_a = tmpdir("purga");
    let dir_b = tmpdir("purgeb");
    let a = spawn_js_node("js-purge", true, vec![], Some(dir_a.clone())).await;
    let b = spawn_js_node(
        "js-purge",
        false,
        vec![format!("127.0.0.1:{}", a.cluster_port.unwrap())],
        Some(dir_b.clone()),
    )
    .await;
    wait_cluster_routes(&a.server, &b.server).await;

    let mut ca = Raw::connect(a.client_port).await;
    ca.request(
        "$JS.API.STREAM.CREATE.p1",
        br#"{"name":"p1","subjects":["p1.>"]}"#,
    )
    .await
    .json();
    let mut cb = Raw::connect(b.client_port).await;
    wait_stream_info(&mut cb, "p1").await;

    // Three messages, captured on both nodes.
    for i in 0..3 {
        ca.send_pub("p1.x", None, format!("m{}", i).as_bytes())
            .await;
    }
    wait_msg_count(&mut ca, "p1", 3).await;
    wait_msg_count(&mut cb, "p1", 3).await;

    // Purge on B empties BOTH replicas.
    let v = cb.request("$JS.API.STREAM.PURGE.p1", b"").await.json();
    assert_eq!(v["success"], true);
    wait_msg_count(&mut cb, "p1", 0).await;
    wait_msg_count(&mut ca, "p1", 0).await;

    std::fs::remove_dir_all(&dir_a).ok();
    std::fs::remove_dir_all(&dir_b).ok();
}
