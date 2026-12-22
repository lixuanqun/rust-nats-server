//! B29 websocket integration tests: a minimal RFC 6455 client (raw TCP,
//! masked frames) speaking the NATS protocol to our ws listener — the
//! same shape the Go compat script uses against the real server.

use std::sync::Arc;
use std::time::Duration;

use rust_nats_server::opts::{Options, UserCred};
use rust_nats_server::server::Server;
use rust_nats_server::websocket;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

async fn spawn_server(patch: impl FnOnce(&mut Options)) -> Arc<Server> {
    let mut opts = Options {
        port: free_port(),
        host: "127.0.0.1".to_string(),
        websocket_no_tls: true,
        ..Default::default()
    };
    patch(&mut opts);
    let server = Server::new(opts);
    let listener = TcpListener::bind(("127.0.0.1", server.opts.port))
        .await
        .unwrap();
    let s = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = s.serve(listener).await;
    });
    websocket::start(Arc::clone(&server)).await.unwrap();
    server
}

// ---------------------------------------------------------------------------
// Minimal websocket client
// ---------------------------------------------------------------------------

struct WsClient {
    stream: TcpStream,
    /// Bytes read from the socket but not yet deframed.
    raw: Vec<u8>,
}

impl WsClient {
    /// Connect + handshake with optional extra header lines; returns the
    /// raw response head (up to the blank line).
    async fn connect(port: u16, extra: &[&str]) -> (Self, String) {
        Self::connect_path(port, "/", extra).await
    }

    async fn connect_path(port: u16, path: &str, extra: &[&str]) -> (Self, String) {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut req = format!(
            "GET {} HTTP/1.1\r\n\
             Host: 127.0.0.1:{}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n",
            path, port
        );
        for h in extra {
            req.push_str(h);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..end]).to_string();
                let mut c = WsClient {
                    stream,
                    raw: Vec::new(),
                };
                c.raw = buf[end + 4..].to_vec();
                return (c, head);
            }
            let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp))
                .await
                .expect("handshake response timeout")
                .unwrap();
            assert!(n > 0, "connection closed during handshake");
            buf.extend_from_slice(&tmp[..n]);
            assert!(buf.len() < 64 * 1024, "no handshake response found");
        }
    }

    /// Send one frame; client frames are masked unless `mask` is false.
    async fn send_frame(&mut self, opcode: u8, fin: bool, payload: &[u8], mask: bool) {
        self.send_frame_rsv(opcode, fin, false, payload, mask).await;
    }

    /// Send one frame with explicit RSV1 (compressed-message bit).
    async fn send_frame_rsv(
        &mut self,
        opcode: u8,
        fin: bool,
        rsv1: bool,
        payload: &[u8],
        mask: bool,
    ) {
        let mut f = Vec::new();
        f.push((if fin { 0x80 } else { 0 }) | (if rsv1 { 0x40 } else { 0 }) | opcode);
        let l = payload.len();
        let mut b1 = if l <= 125 {
            l as u8
        } else if l < 65536 {
            126
        } else {
            127
        };
        if mask {
            b1 |= 0x80;
        }
        f.push(b1);
        if l > 125 && l < 65536 {
            f.extend_from_slice(&(l as u16).to_be_bytes());
        } else if l >= 65536 {
            f.extend_from_slice(&(l as u64).to_be_bytes());
        }
        let key = [0x12, 0x34, 0x56, 0x78];
        if mask {
            f.extend_from_slice(&key);
            for (i, b) in payload.iter().enumerate() {
                f.push(b ^ key[i & 3]);
            }
        } else {
            f.extend_from_slice(payload);
        }
        self.stream.write_all(&f).await.unwrap();
    }

    /// NATS protocol text in a masked binary frame.
    async fn send_proto(&mut self, text: &str) {
        self.send_frame(2, true, text.as_bytes(), true).await;
    }

    /// NATS protocol text in a masked COMPRESSED binary frame
    /// (permessage-deflate: raw deflate, sync-flush trailer stripped).
    async fn send_proto_compressed(&mut self, text: &str) {
        let c = deflate_raw(text.as_bytes());
        self.send_frame_rsv(2, true, true, &c, true).await;
    }

    /// Read the next server frame: (fin, opcode, payload).
    async fn next_frame(&mut self) -> (bool, u8, Vec<u8>) {
        let (fin, _rsv1, opcode, payload) = self.next_frame_ex().await;
        (fin, opcode, payload)
    }

    /// Read the next server frame including the RSV1 (compressed) bit.
    async fn next_frame_ex(&mut self) -> (bool, bool, u8, Vec<u8>) {
        while self.raw.len() < 2 {
            self.fill_raw().await;
        }
        let b0 = self.raw[0];
        let b1 = self.raw[1];
        let fin = b0 & 0x80 != 0;
        let rsv1 = b0 & 0x40 != 0;
        let opcode = b0 & 0x0F;
        assert_eq!(b1 & 0x80, 0, "server frames must not be masked");
        let mut len = (b1 & 0x7F) as usize;
        let mut hdr = 2;
        if len == 126 {
            while self.raw.len() < 4 {
                self.fill_raw().await;
            }
            len = u16::from_be_bytes([self.raw[2], self.raw[3]]) as usize;
            hdr = 4;
        } else if len == 127 {
            while self.raw.len() < 10 {
                self.fill_raw().await;
            }
            len = u64::from_be_bytes(self.raw[2..10].try_into().unwrap()) as usize;
            hdr = 10;
        }
        while self.raw.len() < hdr + len {
            self.fill_raw().await;
        }
        let payload = self.raw[hdr..hdr + len].to_vec();
        self.raw.drain(..hdr + len);
        (fin, rsv1, opcode, payload)
    }

    async fn fill_raw(&mut self) {
        let mut tmp = [0u8; 8192];
        let n = tokio::time::timeout(Duration::from_secs(5), self.stream.read(&mut tmp))
            .await
            .expect("server frame timeout")
            .unwrap();
        assert!(n > 0, "connection closed while awaiting frames");
        self.raw.extend_from_slice(&tmp[..n]);
    }

    /// Accumulate NATS bytes from binary frames until `need` appears
    /// (a close frame ends the accumulation). Compressed (RSV1) frames
    /// are inflated; compressed messages fragmented across frames are
    /// reassembled before inflating.
    async fn read_nats_until(&mut self, need: &str) -> String {
        let mut acc = String::new();
        let mut cbuf: Vec<u8> = Vec::new();
        let mut in_compressed = false;
        loop {
            let (fin, rsv1, opcode, payload) = self.next_frame_ex().await;
            match opcode {
                1 | 2 => {
                    if rsv1 {
                        in_compressed = true;
                        cbuf.clear();
                    }
                    if in_compressed {
                        cbuf.extend_from_slice(&payload);
                        if fin {
                            let bytes = inflate_raw(&cbuf);
                            acc.push_str(&String::from_utf8_lossy(&bytes));
                            in_compressed = false;
                        }
                    } else {
                        acc.push_str(&String::from_utf8_lossy(&payload));
                    }
                    if acc.contains(need) {
                        return acc;
                    }
                }
                0 => {
                    // Continuation of a compressed message.
                    cbuf.extend_from_slice(&payload);
                    if fin && in_compressed {
                        let bytes = inflate_raw(&cbuf);
                        acc.push_str(&String::from_utf8_lossy(&bytes));
                        in_compressed = false;
                        if acc.contains(need) {
                            return acc;
                        }
                    }
                }
                8 => return acc,
                _ => {}
            }
        }
    }
}

/// Raw-deflate (permessage-deflate) helpers for the tests: sync-flush
/// with the 4-byte trailer stripped, and inflate with Go's
/// compressLastBlock appended.
fn deflate_raw(data: &[u8]) -> Vec<u8> {
    use flate2::{Compress, Compression, FlushCompress};
    let mut c = Compress::new(Compression::new(1), false);
    let mut out = Vec::with_capacity(data.len() + data.len() / 100 + 128);
    loop {
        let start = c.total_in() as usize;
        let _ = c
            .compress_vec(&data[start..], &mut out, FlushCompress::Sync)
            .unwrap();
        if (c.total_in() as usize) >= data.len() {
            break;
        }
        out.reserve(4096);
    }
    out.truncate(out.len() - 4);
    out
}

fn inflate_raw(data: &[u8]) -> Vec<u8> {
    use std::io::Read;
    let mut buf = data.to_vec();
    buf.extend_from_slice(&[0x00, 0x00, 0xff, 0xff, 0x01, 0x00, 0x00, 0xff, 0xff]);
    let mut d = flate2::bufread::DeflateDecoder::new(&buf[..]);
    let mut out = Vec::new();
    d.read_to_end(&mut out).unwrap();
    out
}

// ---------------------------------------------------------------------------
// Plain NATS client helper (split halves)
// ---------------------------------------------------------------------------

async fn plain_connect(port: u16) -> (String, OwnedReadHalf, OwnedWriteHalf) {
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut r, mut w) = stream.into_split();
    // Drain the initial INFO and return it (tests assert on its shape).
    let mut buf = vec![0u8; 8192];
    let mut acc = String::new();
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), r.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        acc.push_str(&String::from_utf8_lossy(&buf[..n]));
        if acc.contains("INFO ") {
            break;
        }
    }
    let info = acc
        .lines()
        .find(|l| l.starts_with("INFO "))
        .unwrap_or_default()
        .to_string();
    w.write_all(b"CONNECT {\"verbose\":false}\r\n")
        .await
        .unwrap();
    (info, r, w)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_handshake_and_nats_flow() {
    let ws_port = free_port();
    let server = spawn_server(|o| {
        o.websocket_port = ws_port;
        o.websocket_advertise = Some(format!("127.0.0.1:{}", ws_port));
    })
    .await;

    let (mut ws, head) = WsClient::connect(ws_port, &[]).await;
    // RFC 6455 worked-example accept key.
    assert!(
        head.starts_with("HTTP/1.1 101 Switching Protocols"),
        "{}",
        head
    );
    assert!(
        head.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        "{}",
        head
    );
    assert!(head.contains("Upgrade: websocket") && head.contains("Connection: Upgrade"));

    // INFO arrives inside a binary frame, in the ws view: host/port are
    // the ws listener's and the ws_connect_urls field never reaches
    // clients (Go parity). A STANDALONE server advertises no
    // connect_urls at all (Go's updateInfo lifecycle — verified against
    // the real server); the routed case lives in the cluster tests below.
    let info_line = ws.read_nats_until("\r\n").await;
    let v: serde_json::Value =
        serde_json::from_str(info_line.trim().trim_start_matches("INFO ")).unwrap();
    assert_eq!(v["port"].as_u64(), Some(ws_port as u64));
    assert_eq!(v["host"].as_str(), Some("127.0.0.1"));
    assert_eq!(v["tls_required"].as_bool(), Some(false));
    assert!(v.get("ws_connect_urls").is_none());
    assert!(v.get("connect_urls").is_none(), "{}", info_line);
    assert!(v["client_id"].as_u64().unwrap() > 0);

    // CONNECT + SUB + PING in one masked frame → +OKs then PONG.
    ws.send_proto("CONNECT {\"verbose\":true}\r\nSUB ws.test 1\r\nPING\r\n")
        .await;
    let out = ws.read_nats_until("PONG").await;
    assert!(out.contains("PONG"), "{}", out);

    // A plain NATS client publishes; the ws subscriber receives MSG
    // inside binary frames.
    let (_info, _pr, mut pw) = plain_connect(server.opts.port).await;
    pw.write_all(b"PUB ws.test 5\r\nhello\r\n").await.unwrap();
    let out = ws.read_nats_until("hello").await;
    assert!(out.contains("MSG ws.test 1 5\r\nhello"), "{}", out);
}

#[tokio::test]
async fn ws_control_frames_ping_close() {
    let ws_port = free_port();
    spawn_server(|o| o.websocket_port = ws_port).await;
    let (mut ws, _) = WsClient::connect(ws_port, &[]).await;
    let _ = ws.read_nats_until("INFO").await;

    // WS PING → PONG with the same payload.
    ws.send_frame(9, true, b"12345", true).await;
    let (fin, op, payload) = ws.next_frame().await;
    assert_eq!((fin, op), (true, 10));
    assert_eq!(payload, b"12345");

    // WS CLOSE {1000, "bye"} → echoed verbatim, then EOF.
    let mut body = Vec::new();
    body.extend_from_slice(&1000u16.to_be_bytes());
    body.extend_from_slice(b"bye");
    ws.send_frame(8, true, &body, true).await;
    let (_fin, op, payload) = ws.next_frame().await;
    assert_eq!(op, 8);
    assert_eq!(payload, body);
    // The server closes the TCP conn after the echo.
    let mut tmp = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), ws.stream.read(&mut tmp))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0, "expected EOF after close handshake");
}

#[tokio::test]
async fn ws_unmasked_frame_rejected() {
    let ws_port = free_port();
    spawn_server(|o| o.websocket_port = ws_port).await;
    let (mut ws, _) = WsClient::connect(ws_port, &[]).await;
    let _ = ws.read_nats_until("INFO").await;
    // Unmasked binary frame: Go closes with {1002, "mask bit missing"}.
    ws.send_frame(2, true, b"PING\r\n", false).await;
    let (_fin, op, payload) = ws.next_frame().await;
    assert_eq!(op, 8);
    assert_eq!(u16::from_be_bytes([payload[0], payload[1]]), 1002);
    assert_eq!(&payload[2..], b"mask bit missing");
}

#[tokio::test]
async fn ws_no_masking_negotiation() {
    let ws_port = free_port();
    spawn_server(|o| o.websocket_port = ws_port).await;
    let (mut ws, head) = WsClient::connect(ws_port, &["Nats-No-Masking: true"]).await;
    assert!(head.contains("Nats-No-Masking: true"), "{}", head);
    // UNMASKED protocol frames are now accepted.
    ws.send_frame(2, true, b"PING\r\n", false).await;
    let out = ws.read_nats_until("PONG").await;
    assert!(out.contains("PONG"), "{}", out);
}

#[tokio::test]
async fn ws_handshake_error_statuses() {
    let ws_port = free_port();
    spawn_server(|o| o.websocket_port = ws_port).await;

    // Wrong version → 400 with the Sec-Websocket-Version hint.
    let mut stream = TcpStream::connect(("127.0.0.1", ws_port)).await.unwrap();
    stream
        .write_all(
            b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 12\r\n\r\n",
        )
        .await
        .unwrap();
    let head = read_head(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 400"), "{}", head);
    assert!(head.contains("Sec-Websocket-Version: 13"), "{}", head);
    assert!(head.contains("Bad Request"), "{}", head);

    // POST → 405.
    let mut stream = TcpStream::connect(("127.0.0.1", ws_port)).await.unwrap();
    stream
        .write_all(
            b"POST / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
    let head = read_head(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 405"), "{}", head);

    // Pipelined data behind the handshake → SILENT close (Go checks
    // this after Hijack: conn.Close() runs before the 400 is written
    // to the dead ResponseWriter, so nothing reaches the wire).
    let mut stream = TcpStream::connect(("127.0.0.1", ws_port)).await.unwrap();
    stream
        .write_all(
            b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\nPING\r\n",
        )
        .await
        .unwrap();
    let head = read_head(&mut stream).await;
    assert!(!head.starts_with("HTTP/1.1 101"), "{}", head);
    assert!(
        head.is_empty() || head.starts_with("HTTP/1.1 400"),
        "expected silent close (or at most a 400): {}",
        head
    );

    // /mqtt without MQTT enabled → 404.
    let mut stream = TcpStream::connect(("127.0.0.1", ws_port)).await.unwrap();
    stream
        .write_all(
            b"GET /mqtt HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
    let head = read_head(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 404"), "{}", head);
}

async fn read_head(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return String::from_utf8_lossy(&buf[..end]).to_string();
        }
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp))
            .await
            .unwrap();
        match n {
            // A silent close may surface as EOF or as a reset (the
            // server closed with our pipelined bytes still unread).
            Ok(0) | Err(_) => return String::from_utf8_lossy(&buf).to_string(),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
}

#[tokio::test]
async fn ws_browser_fragmentation() {
    let ws_port = free_port();
    let server = spawn_server(|o| o.websocket_port = ws_port).await;
    // Browser UA → server frames capped at 4096 bytes.
    let (mut ws, _) = WsClient::connect(ws_port, &["User-Agent: Mozilla/5.0 (Test)"]).await;
    let _ = ws.read_nats_until("INFO").await;
    ws.send_proto("CONNECT {\"verbose\":false}\r\nSUB big.test 1\r\n")
        .await;
    // Publish a 10KB payload from a plain client.
    let (_info, _pr, mut pw) = plain_connect(server.opts.port).await;
    let payload = vec![b'y'; 10 * 1024];
    let mut frame = format!("PUB big.test {}\r\n", payload.len()).into_bytes();
    frame.extend_from_slice(&payload);
    frame.extend_from_slice(b"\r\n");
    pw.write_all(&frame).await.unwrap();
    // Every binary frame must be <= 4096 bytes and FIN-set (Go's mfs
    // path emits independent complete frames).
    let mut got = 0usize;
    let mut frames = 0;
    while got < payload.len() {
        let (fin, op, p) = ws.next_frame().await;
        if op == 2 {
            assert!(fin, "browser fragments must be complete frames");
            assert!(p.len() <= 4096, "fragment too big: {}", p.len());
            frames += 1;
            got += p.len();
        }
    }
    assert!(frames >= 3, "expected >=3 fragments, got {}", frames);
}

#[tokio::test]
async fn ws_auth_violation_close_status() {
    let ws_port = free_port();
    spawn_server(|o| {
        o.websocket_port = ws_port;
        o.users = vec![UserCred::global("u1", "p1")];
    })
    .await;
    let (mut ws, head) = WsClient::connect(ws_port, &[]).await;
    assert!(head.contains("101"), "{}", head);
    let info = ws.read_nats_until("\r\n").await;
    assert!(info.contains("\"auth_required\":true"), "{}", info);
    // A non-CONNECT op before authenticating → -ERR + close 1008.
    ws.send_proto("PING\r\n").await;
    let mut saw_err = false;
    let mut close: Option<(u16, Vec<u8>)> = None;
    while close.is_none() {
        let (_fin, op, p) = ws.next_frame().await;
        match op {
            2 => {
                let s = String::from_utf8_lossy(&p).to_string();
                if s.contains("Authorization Violation") {
                    saw_err = true;
                }
            }
            8 => {
                close = Some((u16::from_be_bytes([p[0], p[1]]), p[2..].to_vec()));
            }
            _ => {}
        }
    }
    assert!(saw_err);
    let (status, body) = close.unwrap();
    assert_eq!(status, 1008);
    assert_eq!(body, b"Authentication Failure");
}

/// Two routed servers, both with ws listeners: ws URL sets must merge
/// across routes (route INFO carries ws_connect_urls) and reach ws
/// clients as connect_urls — while plain clients keep the plain set.
async fn spawn_routed_pair(cluster_a: u16) -> (Arc<Server>, Arc<Server>, u16, u16, u16, u16) {
    let a_port = free_port();
    let a_ws = free_port();
    let b_port = free_port();
    let b_ws = free_port();

    let a = Server::new(Options {
        port: a_port,
        host: "127.0.0.1".into(),
        cluster_port: Some(cluster_a),
        cluster_name: "wscl".into(),
        websocket_port: a_ws,
        websocket_no_tls: true,
        websocket_advertise: Some(format!("127.0.0.1:{}", a_ws)),
        ..Default::default()
    });
    let b = Server::new(Options {
        port: b_port,
        host: "127.0.0.1".into(),
        cluster_name: "wscl".into(),
        routes: vec![format!("nats://127.0.0.1:{}", cluster_a)],
        websocket_port: b_ws,
        websocket_no_tls: true,
        websocket_advertise: Some(format!("127.0.0.1:{}", b_ws)),
        ..Default::default()
    });
    for s in [&a, &b] {
        let l = TcpListener::bind(("127.0.0.1", s.opts.port)).await.unwrap();
        let sc = Arc::clone(s);
        tokio::spawn(async move {
            let _ = sc.serve(l).await;
        });
        websocket::start(Arc::clone(s)).await.unwrap();
        rust_nats_server::route::start(Arc::clone(s)).await.unwrap();
    }
    (a, b, a_port, a_ws, b_port, b_ws)
}

#[tokio::test]
async fn ws_cluster_url_propagation() {
    let cluster_a = free_port();
    let (a, _b, a_port, a_ws, b_port, b_ws) = spawn_routed_pair(cluster_a).await;

    // Wait for the route.
    for _ in 0..200 {
        if a.num_routes() >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(a.num_routes() >= 1, "route never formed");

    // ws client on A sees BOTH ws URLs (own first).
    let (mut ws, _) = WsClient::connect(a_ws, &[]).await;
    let info = ws.read_nats_until("\r\n").await;
    let v: serde_json::Value =
        serde_json::from_str(info.trim().trim_start_matches("INFO ")).unwrap();
    let urls: Vec<String> = v["connect_urls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u.as_str().unwrap().to_string())
        .collect();
    assert_eq!(urls[0], format!("127.0.0.1:{}", a_ws));
    assert!(
        urls.contains(&format!("127.0.0.1:{}", b_ws)),
        "missing B's ws URL: {:?}",
        urls
    );

    // A PLAIN client on A must NOT see ws URLs in its INFO.
    let (info, _pr, _pw) = plain_connect(a_port).await;
    assert!(
        !info.contains(&format!("127.0.0.1:{}", b_ws)),
        "ws URL leaked into plain INFO: {}",
        info
    );

    // Cross-node messaging through the ws client still works.
    ws.send_proto("CONNECT {\"verbose\":false}\r\nSUB x.y 1\r\nPING\r\n")
        .await;
    let _ = ws.read_nats_until("PONG").await;
    let (_info2, _br, mut bw) = plain_connect(b_port).await;
    bw.write_all(b"PUB x.y 2\r\nhi\r\n").await.unwrap();
    let out = ws.read_nats_until("hi").await;
    assert!(out.contains("MSG x.y 1 2\r\nhi"), "{}", out);
}

#[tokio::test]
async fn ws_async_info_push_on_route_change() {
    // A ws client (proto>=1) connected BEFORE the route forms must
    // receive an async INFO carrying B's ws URL once the route merges
    // the set (Go: sendAsyncInfoToClients on the ws map change).
    let a_port = free_port();
    let a_ws = free_port();
    let a_cluster = free_port();
    let b_port = free_port();
    let b_ws = free_port();

    let a = Server::new(Options {
        port: a_port,
        host: "127.0.0.1".into(),
        cluster_port: Some(a_cluster),
        cluster_name: "wsasync".into(),
        websocket_port: a_ws,
        websocket_no_tls: true,
        websocket_advertise: Some(format!("127.0.0.1:{}", a_ws)),
        ..Default::default()
    });
    let l = TcpListener::bind(("127.0.0.1", a_port)).await.unwrap();
    let sc = Arc::clone(&a);
    tokio::spawn(async move {
        let _ = sc.serve(l).await;
    });
    websocket::start(Arc::clone(&a)).await.unwrap();
    rust_nats_server::route::start(Arc::clone(&a))
        .await
        .unwrap();

    let (mut ws, _) = WsClient::connect(a_ws, &[]).await;
    let _ = ws.read_nats_until("INFO").await;
    ws.send_proto("CONNECT {\"verbose\":false,\"proto\":1}\r\n")
        .await;

    // Now start B and let it dial A.
    let b = Server::new(Options {
        port: b_port,
        host: "127.0.0.1".into(),
        cluster_name: "wsasync".into(),
        routes: vec![format!("nats://127.0.0.1:{}", a_cluster)],
        websocket_port: b_ws,
        websocket_no_tls: true,
        websocket_advertise: Some(format!("127.0.0.1:{}", b_ws)),
        ..Default::default()
    });
    let l = TcpListener::bind(("127.0.0.1", b_port)).await.unwrap();
    let sc = Arc::clone(&b);
    tokio::spawn(async move {
        let _ = sc.serve(l).await;
    });
    websocket::start(Arc::clone(&b)).await.unwrap();
    rust_nats_server::route::start(Arc::clone(&b))
        .await
        .unwrap();

    // The async INFO must arrive unprompted and carry B's ws URL.
    let mut acc = String::new();
    loop {
        let (_fin, op, p) = ws.next_frame().await;
        if op == 2 {
            acc.push_str(&String::from_utf8_lossy(&p));
            if acc.contains(&format!("127.0.0.1:{}", b_ws)) {
                break;
            }
        }
    }
    assert!(acc.contains("INFO "), "{}", acc);
}

#[tokio::test]
async fn ws_fragmented_client_message() {
    // A NATS command split across a non-final binary frame + a
    // continuation frame must reassemble (Go streams both into the
    // parser).
    let ws_port = free_port();
    spawn_server(|o| o.websocket_port = ws_port).await;
    let (mut ws, _) = WsClient::connect(ws_port, &[]).await;
    let _ = ws.read_nats_until("INFO").await;
    ws.send_frame(2, false, b"CONNECT {\"verbose\":true}\r\nPI", true)
        .await;
    ws.send_frame(0, true, b"NG\r\n", true).await;
    let out = ws.read_nats_until("PONG").await;
    assert!(out.contains("+OK"), "{}", out);
    assert!(out.contains("PONG"), "{}", out);
}

// ---------------------------------------------------------------------------
// B31: permessage-deflate
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_compression_negotiation_and_flow() {
    let ws_port = free_port();
    let server = spawn_server(|o| {
        o.websocket_port = ws_port;
        o.websocket_compression = true;
    })
    .await;
    let (mut ws, head) = WsClient::connect(
        ws_port,
        &["Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits"],
    )
    .await;
    // Go's exact extension response line.
    assert!(
        head.contains(
            "Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover; client_no_context_takeover"
        ),
        "{}",
        head
    );

    // INFO arrives COMPRESSED — the INFO batch is well over Go's
    // 64-byte wsCompressThreshold, so a compression-negotiated conn
    // gets it as an RSV1 frame (Go behaves identically).
    let (_fin, rsv1, op, _p) = ws.next_frame_ex().await;
    assert_eq!(op, 2);
    assert!(rsv1, "INFO batch (>64B) must arrive compressed");

    // Client sends a COMPRESSED CONNECT+SUB+PING message.
    ws.send_proto_compressed("CONNECT {\"verbose\":true}\r\nSUB cmp.test 1\r\nPING\r\n")
        .await;
    let out = ws.read_nats_until("PONG").await;
    assert!(out.contains("PONG"), "{}", out);
    assert_eq!(out.matches("+OK").count(), 2, "{}", out);

    // A 1KB plain publish → the delivery batch exceeds the threshold →
    // server frame carries RSV1 and inflates to the MSG.
    let (_info, _pr, mut pw) = plain_connect(server.opts.port).await;
    let payload = vec![b'k'; 1024];
    let mut frame = format!("PUB cmp.test {}\r\n", payload.len()).into_bytes();
    frame.extend_from_slice(&payload);
    frame.extend_from_slice(b"\r\n");
    pw.write_all(&frame).await.unwrap();
    let mut saw_compressed = false;
    let mut acc = String::new();
    while !acc.contains("MSG cmp.test") {
        let (_fin, rsv1, op, p) = ws.next_frame_ex().await;
        if op == 2 && rsv1 {
            saw_compressed = true;
            acc.push_str(&String::from_utf8_lossy(&inflate_raw(&p)));
        } else if op == 2 {
            acc.push_str(&String::from_utf8_lossy(&p));
        }
    }
    assert!(saw_compressed, "1KB delivery must arrive compressed");
    assert!(acc.contains(&format!("MSG cmp.test 1 1024\r\n{}", "k".repeat(1024))));
}

#[tokio::test]
async fn ws_compression_off_by_default() {
    let ws_port = free_port();
    spawn_server(|o| o.websocket_port = ws_port).await;
    // Client offers deflate but the server has it disabled → no
    // extension line in the 101 (Go's default).
    let (mut ws, head) =
        WsClient::connect(ws_port, &["Sec-WebSocket-Extensions: permessage-deflate"]).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{}", head);
    assert!(!head.contains("Sec-WebSocket-Extensions"), "{}", head);
    // An RSV1 frame on the non-negotiated conn → Go's exact close.
    let _ = ws.read_nats_until("INFO").await;
    ws.send_frame_rsv(2, true, true, b"whatever", true).await;
    let (_fin, op, p) = ws.next_frame().await;
    assert_eq!(op, 8);
    assert_eq!(u16::from_be_bytes([p[0], p[1]]), 1002);
    assert_eq!(
        &p[2..],
        b"compressed frame received without negotiated permessage-deflate"
    );
}

#[tokio::test]
async fn ws_compression_decompressed_limit() {
    let ws_port = free_port();
    spawn_server(|o| {
        o.websocket_port = ws_port;
        o.websocket_compression = true;
    })
    .await;
    let (mut ws, _) =
        WsClient::connect(ws_port, &["Sec-WebSocket-Extensions: permessage-deflate"]).await;
    let _ = ws.read_nats_until("INFO").await;
    // 2MB of zeros compresses tiny but exceeds max_payload (1MB)
    // decompressed → Go: ErrMaxPayload → closedStateForErr → ReadError.
    let bomb = deflate_raw(&vec![0u8; 2 * 1024 * 1024]);
    ws.send_frame_rsv(2, true, true, &bomb, true).await;
    let (_fin, op, p) = ws.next_frame().await;
    assert_eq!(op, 8);
    assert_eq!(u16::from_be_bytes([p[0], p[1]]), 1001);
    assert_eq!(&p[2..], b"Read Error");
}

// ---------------------------------------------------------------------------
// B33: origin checks (Go's checkOrigin)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_same_origin_enforced() {
    let ws_port = free_port();
    spawn_server(|o| {
        o.websocket_port = ws_port;
        o.websocket_same_origin = true;
    })
    .await;
    // Matching origin (plain listener → http scheme, request Host is
    // 127.0.0.1:<ws_port>) → 101.
    let origin = format!("Origin: http://127.0.0.1:{}", ws_port);
    let (mut ws, head) = WsClient::connect(ws_port, &[origin.as_str()]).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{}", head);
    let _ = ws.read_nats_until("INFO").await;
    // Missing Origin header → still accepted (Go: non-browser clients).
    let (_ws, head) = WsClient::connect(ws_port, &[]).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{}", head);
    // Wrong port → 403.
    let (_ws, head) = WsClient::connect(ws_port, &["Origin: http://127.0.0.1:1"]).await;
    assert!(head.starts_with("HTTP/1.1 403"), "{}", head);
    // Wrong scheme → 403.
    let bad = format!("Origin: https://127.0.0.1:{}", ws_port);
    let (_ws, head) = WsClient::connect(ws_port, &[bad.as_str()]).await;
    assert!(head.starts_with("HTTP/1.1 403"), "{}", head);
}

#[tokio::test]
async fn ws_allowed_origins_enforced() {
    let ws_port = free_port();
    spawn_server(|o| {
        o.websocket_port = ws_port;
        o.websocket_allowed_origins = vec!["http://friend.example".to_string()];
    })
    .await;
    // Listed origin → 101 (port defaults to 80 for http, both sides).
    let (_ws, head) = WsClient::connect(ws_port, &["Origin: http://friend.example"]).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{}", head);
    // Unlisted origin → 403.
    let (_ws, head) = WsClient::connect(ws_port, &["Origin: http://evil.example"]).await;
    assert!(head.starts_with("HTTP/1.1 403"), "{}", head);
    // No Origin header → accepted even with a non-empty list (Go).
    let (_ws, head) = WsClient::connect(ws_port, &[]).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{}", head);
}

// ---------------------------------------------------------------------------
// B34: MQTT and leafnode over websocket (Go's wsUpgrade kind dispatch)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_mqtt_over_websocket() {
    let ws_port = free_port();
    let mqtt_port = free_port();
    spawn_server(|o| {
        o.websocket_port = ws_port;
        o.mqtt_listen = Some(mqtt_port);
    })
    .await;
    // The /mqtt path upgrades and the 101 carries Go's exact
    // Sec-Websocket-Protocol response line.
    let (mut ws, head) = WsClient::connect_path(ws_port, "/mqtt", &[]).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{}", head);
    assert!(head.contains("Sec-Websocket-Protocol: mqtt"), "{}", head);
    // MQTT 3.1.1 CONNECT (clean session) inside a masked binary frame.
    let mut vh = Vec::new();
    vh.extend_from_slice(&[0, 4]);
    vh.extend_from_slice(b"MQTT");
    vh.push(0x04); // protocol level 3.1.1
    vh.push(0x02); // clean session
    vh.extend_from_slice(&60u16.to_be_bytes()); // keepalive
    vh.extend_from_slice(&7u16.to_be_bytes());
    vh.extend_from_slice(b"ws-mqtt");
    let mut pkt = vec![0x10, vh.len() as u8];
    pkt.extend_from_slice(&vh);
    ws.send_frame(2, true, &pkt, true).await;
    // CONNACK rc=0 inside a server frame.
    let (_fin, op, p) = ws.next_frame().await;
    assert_eq!(op, 2);
    assert_eq!(p[0], 0x20, "expected CONNACK, got {:02x}", p[0]);
    assert_eq!(p[3], 0, "CONNACK rc {}", p[3]);
    // PINGREQ → PINGRESP through the frame adapter.
    ws.send_frame(2, true, &[0xC0, 0x00], true).await;
    let (_fin, _op, p) = ws.next_frame().await;
    assert_eq!(p[0], 0xD0, "expected PINGRESP");
}

#[tokio::test]
async fn ws_leafnode_over_websocket() {
    let ws_port = free_port();
    let server = spawn_server(|o| {
        o.websocket_port = ws_port;
        o.leaf_listen = Some(free_port());
    })
    .await;
    // The /leafnode path upgrades when leafnodes are configured.
    let (mut ws, head) = WsClient::connect_path(ws_port, "/leafnode", &[]).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{}", head);
    // The hub's leaf INFO arrives inside a binary frame.
    let info = ws.read_nats_until("\r\n").await;
    assert!(info.starts_with("INFO "), "{}", info);
    // Spoke CONNECT, then a PING barrier.
    ws.send_proto("CONNECT {\"verbose\":true,\"name\":\"wsleaf\"}\r\nPING\r\n")
        .await;
    let out = ws.read_nats_until("PONG").await;
    assert!(out.contains("PONG"), "{}", out);
    // Advertise interest (LS+), publish from a plain hub client, and
    // expect the LMSG delivery inside ws frames.
    ws.send_proto("LS+ ws.leaf.test\r\nPING\r\n").await;
    let _ = ws.read_nats_until("PONG").await;
    let (_info2, _pr, mut pw) = plain_connect(server.opts.port).await;
    pw.write_all(b"PUB ws.leaf.test 4\r\nleaf\r\n")
        .await
        .unwrap();
    let out = ws.read_nats_until("leaf").await;
    assert!(out.contains("LMSG ws.leaf.test 4\r\nleaf"), "{}", out);
}
