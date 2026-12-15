//! End-to-end tests speaking the raw NATS protocol over TCP.

use std::time::Duration;

use rust_nats_server::{start, Options};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug)]
struct Msg {
    subject: String,
    sid: String,
    reply: Option<String>,
    payload: Vec<u8>,
}

struct TestClient {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
}

async fn spawn_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = start(Options::default(), listener).await;
    });
    port
}

impl TestClient {
    async fn connect(port: u16) -> Self {
        let mut stream = None;
        for _ in 0..50 {
            if let Ok(s) = TcpStream::connect(("127.0.0.1", port)).await {
                stream = Some(s);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let s = stream.expect("server did not come up");
        s.set_nodelay(true).unwrap();
        let (r, w) = s.into_split();
        let mut c = Self {
            r: BufReader::new(r),
            w,
        };
        // First line must be INFO.
        let info = c.read_line().await;
        assert!(info.starts_with("INFO "), "expected INFO, got: {}", info);
        let v: serde_json::Value = serde_json::from_str(&info["INFO ".len()..]).unwrap();
        assert_eq!(v["max_payload"], 1024 * 1024);
        c.send("CONNECT {\"verbose\":false,\"pedantic\":false}\r\n")
            .await;
        c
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

    /// Synchronization barrier: the server processes commands per connection
    /// in order, so a PONG proves all previously sent commands (e.g. SUB)
    /// have been applied server-side.
    async fn flush(&mut self) {
        self.send("PING\r\n").await;
        loop {
            if self.read_line().await == "PONG" {
                break;
            }
        }
    }

    async fn read_line(&mut self) -> String {
        let mut v = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), self.r.read_until(b'\n', &mut v))
            .await
            .expect("read timed out")
            .unwrap();
        String::from_utf8_lossy(&v).trim_end().to_string()
    }

    /// Read the next MSG, skipping control lines.
    async fn next_msg(&mut self) -> Msg {
        loop {
            let line = self.read_line().await;
            if line.is_empty() {
                continue;
            }
            assert!(
                !line.starts_with("-ERR"),
                "unexpected server error: {}",
                line
            );
            if !line.starts_with("MSG ") {
                continue; // +OK etc.
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            let (subject, sid, reply, nbytes) = match parts.len() {
                4 => (
                    parts[1].to_string(),
                    parts[2].to_string(),
                    None,
                    parts[3].parse::<usize>().unwrap(),
                ),
                5 => (
                    parts[1].to_string(),
                    parts[2].to_string(),
                    Some(parts[3].to_string()),
                    parts[4].parse::<usize>().unwrap(),
                ),
                _ => panic!("malformed MSG line: {}", line),
            };
            let mut payload = vec![0u8; nbytes + 2];
            tokio::io::AsyncReadExt::read_exact(&mut self.r, &mut payload)
                .await
                .unwrap();
            assert_eq!(&payload[nbytes..], b"\r\n");
            payload.truncate(nbytes);
            return Msg {
                subject,
                sid,
                reply,
                payload,
            };
        }
    }

    async fn next_msg_timeout(&mut self, d: Duration) -> Option<Msg> {
        tokio::time::timeout(d, self.next_msg()).await.ok()
    }
}

#[tokio::test]
async fn ping_pong() {
    let port = spawn_server().await;
    let mut c = TestClient::connect(port).await;
    c.send("PING\r\n").await;
    assert_eq!(c.read_line().await, "PONG");
}

#[tokio::test]
async fn basic_pubsub() {
    let port = spawn_server().await;
    let mut sub = TestClient::connect(port).await;
    let mut pubr = TestClient::connect(port).await;

    sub.send("SUB foo.bar 1\r\n").await;
    sub.flush().await;
    pubr.send_pub("foo.bar", None, b"hello").await;

    let m = sub.next_msg().await;
    assert_eq!(m.subject, "foo.bar");
    assert_eq!(m.sid, "1");
    assert_eq!(m.reply, None);
    assert_eq!(m.payload, b"hello");
}

#[tokio::test]
async fn self_delivery() {
    // NATS delivers messages to the publishing client if it is subscribed.
    let port = spawn_server().await;
    let mut c = TestClient::connect(port).await;
    c.send("SUB foo 1\r\n").await;
    c.send_pub("foo", None, b"echo").await;
    let m = c.next_msg().await;
    assert_eq!(m.payload, b"echo");
}

#[tokio::test]
async fn wildcards() {
    let port = spawn_server().await;
    let mut c = TestClient::connect(port).await;
    c.send("SUB a.*.c 1\r\n").await;
    c.send("SUB b.> 2\r\n").await;

    c.send_pub("a.x.c", None, b"1").await;
    c.send_pub("b.x.y.z", None, b"2").await;
    c.send_pub("a.x.y", None, b"no").await; // no match
    c.send_pub("c.any", None, b"no").await; // no match

    let m1 = c.next_msg().await;
    assert_eq!(m1.sid, "1");
    assert_eq!(m1.subject, "a.x.c");
    let m2 = c.next_msg().await;
    assert_eq!(m2.sid, "2");
    assert_eq!(m2.subject, "b.x.y.z");
    assert!(
        c.next_msg_timeout(Duration::from_millis(200))
            .await
            .is_none(),
        "unexpected extra message"
    );
}

#[tokio::test]
async fn queue_group_single_delivery() {
    let port = spawn_server().await;
    let mut a = TestClient::connect(port).await;
    let mut b = TestClient::connect(port).await;
    let mut pubr = TestClient::connect(port).await;

    a.send("SUB work q1 1\r\n").await;
    b.send("SUB work q1 2\r\n").await;
    a.flush().await;
    b.flush().await;

    const N: usize = 10;
    for i in 0..N {
        pubr.send_pub("work", None, format!("{}", i).as_bytes())
            .await;
    }

    let mut got_a = 0;
    let mut got_b = 0;
    let t = Duration::from_millis(100);
    while let Some(_m) = a.next_msg_timeout(t).await {
        got_a += 1;
    }
    while let Some(_m) = b.next_msg_timeout(t).await {
        got_b += 1;
    }
    assert_eq!(got_a + got_b, N, "each queue group gets exactly one copy");
    assert!(
        got_a > 0 && got_b > 0,
        "load should be spread: a={} b={}",
        got_a,
        got_b
    );
}

#[tokio::test]
async fn request_reply() {
    let port = spawn_server().await;
    let mut requester = TestClient::connect(port).await;
    let mut responder = TestClient::connect(port).await;

    responder.send("SUB svc.echo 1\r\n").await;
    responder.flush().await;
    requester.send("SUB _INBOX.42 9\r\n").await;
    requester.flush().await;

    requester
        .send_pub("svc.echo", Some("_INBOX.42"), b"ping-payload")
        .await;

    let req = responder.next_msg().await;
    assert_eq!(req.subject, "svc.echo");
    assert_eq!(req.reply.as_deref(), Some("_INBOX.42"));
    assert_eq!(req.payload, b"ping-payload");

    // Responder replies to the inbox.
    responder.send_pub("_INBOX.42", None, b"pong-payload").await;
    let rep = requester.next_msg().await;
    assert_eq!(rep.subject, "_INBOX.42");
    assert_eq!(rep.payload, b"pong-payload");
}

#[tokio::test]
async fn unsub_max_msgs() {
    let port = spawn_server().await;
    let mut sub = TestClient::connect(port).await;
    let mut pubr = TestClient::connect(port).await;

    sub.send("SUB foo 1\r\n").await;
    sub.send("UNSUB 1 1\r\n").await; // receive at most 1 more message
    sub.flush().await;

    pubr.send_pub("foo", None, b"first").await;
    pubr.send_pub("foo", None, b"second").await;

    let m = sub.next_msg().await;
    assert_eq!(m.payload, b"first");
    assert!(
        sub.next_msg_timeout(Duration::from_millis(300))
            .await
            .is_none(),
        "should not receive more than max_msgs"
    );
}

#[tokio::test]
async fn unsub_stops_delivery() {
    let port = spawn_server().await;
    let mut sub = TestClient::connect(port).await;
    let mut pubr = TestClient::connect(port).await;

    sub.send("SUB foo 1\r\n").await;
    sub.send("UNSUB 1\r\n").await;
    sub.flush().await;
    pubr.send_pub("foo", None, b"x").await;

    assert!(
        sub.next_msg_timeout(Duration::from_millis(300))
            .await
            .is_none(),
        "no delivery after UNSUB"
    );
}

#[tokio::test]
async fn invalid_subject_error() {
    let port = spawn_server().await;
    let mut c = TestClient::connect(port).await;
    // verbose is off, so read the -ERR directly.
    c.send("SUB foo..bar 1\r\n").await;
    assert_eq!(c.read_line().await, "-ERR 'Invalid Subject'");
}

#[tokio::test]
async fn unknown_op_errors() {
    let port = spawn_server().await;
    let mut c = TestClient::connect(port).await;
    c.send("BOGUS op\r\n").await;
    let line = c.read_line().await;
    assert!(line.starts_with("-ERR"), "expected -ERR, got {}", line);
}

#[tokio::test]
async fn binary_payload_with_crlf() {
    let port = spawn_server().await;
    let mut sub = TestClient::connect(port).await;
    let mut pubr = TestClient::connect(port).await;

    sub.send("SUB bin 1\r\n").await;
    sub.flush().await;
    let payload: Vec<u8> = (0u8..=255).collect(); // includes \r\n sequences
    pubr.send_pub("bin", None, &payload).await;

    let m = sub.next_msg().await;
    assert_eq!(m.payload, payload);
}

#[tokio::test]
async fn fragmented_protocol_stream() {
    // Send the protocol one byte at a time to exercise the incremental parser.
    let port = spawn_server().await;
    let mut sub = TestClient::connect(port).await;
    let mut pubr = TestClient::connect(port).await;
    sub.send("SUB frag 1\r\n").await;
    sub.flush().await;

    let full = "PUB frag 5\r\nhello\r\n";
    for b in full.as_bytes() {
        pubr.w.write_all(&[*b]).await.unwrap();
        pubr.w.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let m = sub.next_msg().await;
    assert_eq!(m.payload, b"hello");
}

#[tokio::test]
async fn disconnect_removes_subscriptions() {
    let port = spawn_server().await;
    let sub = TestClient::connect(port).await;
    let mut pubr = TestClient::connect(port).await;

    let mut sub = sub;
    sub.send("SUB gone 1\r\n").await;
    sub.flush().await;
    pubr.send_pub("gone", None, b"before").await;
    let m = sub.next_msg().await;
    assert_eq!(m.payload, b"before");

    // Drop the subscriber connection.
    drop(sub);
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Publishing must not panic or hang; message is simply dropped.
    pubr.send_pub("gone", None, b"after").await;
    pubr.send("PING\r\n").await;
    assert_eq!(pubr.read_line().await, "PONG");
}

#[tokio::test]
async fn hpub_delivered_as_hmsg() {
    let port = spawn_server().await;
    let mut sub = TestClient::connect(port).await;
    let mut pubr = TestClient::connect(port).await;
    sub.send("SUB hdr.test 1\r\n").await;
    sub.flush().await;

    let hdr = b"NATS/1.0\r\nX-Test: yes\r\nAnother: v2\r\n\r\n";
    let body = b"payload-body";
    let head = format!("HPUB hdr.test {} {}\r\n", hdr.len(), hdr.len() + body.len());
    pubr.w.write_all(head.as_bytes()).await.unwrap();
    pubr.w.write_all(hdr).await.unwrap();
    pubr.w.write_all(body).await.unwrap();
    pubr.w.write_all(b"\r\n").await.unwrap();
    pubr.w.flush().await.unwrap();

    // Expect an HMSG frame: HMSG <subject> <sid> <hdrLen> <totalLen>
    let line = sub.read_line().await;
    let parts: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(parts[0], "HMSG", "expected HMSG, got: {}", line);
    assert_eq!(parts[1], "hdr.test");
    assert_eq!(parts[2], "1");
    let hlen: usize = parts[3].parse().unwrap();
    let total: usize = parts[4].parse().unwrap();
    assert_eq!(hlen, hdr.len());
    assert_eq!(total, hdr.len() + body.len());

    let mut buf = vec![0u8; total + 2];
    tokio::io::AsyncReadExt::read_exact(&mut sub.r, &mut buf)
        .await
        .unwrap();
    assert_eq!(&buf[..hlen], hdr);
    assert_eq!(&buf[hlen..total], body);
    assert_eq!(&buf[total..], b"\r\n");
}

#[tokio::test]
async fn hpub_with_reply_and_empty_body() {
    let port = spawn_server().await;
    let mut sub = TestClient::connect(port).await;
    let mut pubr = TestClient::connect(port).await;
    sub.send("SUB svc.h 1\r\n").await;
    sub.flush().await;

    let hdr = b"NATS/1.0\r\nK: v\r\n\r\n";
    let head = format!("HPUB svc.h _INBOX.9 {} {}\r\n", hdr.len(), hdr.len());
    pubr.w.write_all(head.as_bytes()).await.unwrap();
    pubr.w.write_all(hdr).await.unwrap();
    pubr.w.write_all(b"\r\n").await.unwrap();
    pubr.w.flush().await.unwrap();

    let line = sub.read_line().await;
    let parts: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(parts[0], "HMSG");
    assert_eq!(parts[3], "_INBOX.9");
    let hlen: usize = parts[4].parse().unwrap();
    let total: usize = parts[5].parse().unwrap();
    assert_eq!(total, hlen);
    let mut buf = vec![0u8; total + 2];
    tokio::io::AsyncReadExt::read_exact(&mut sub.r, &mut buf)
        .await
        .unwrap();
    assert_eq!(&buf[..hlen], hdr);
}
