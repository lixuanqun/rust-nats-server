//! Integration tests for leafnode connections: a raw leaf peer against a
//! Rust hub (handshake, LS+/LS-, LMSG/HMSG, queue guidance, rejection
//! rules, loop detection) plus a Rust-leaf -> Rust-hub solicit path with
//! real clients on both in-process servers.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use rust_nats_server::leaf::{
    accept_leaves, dial_loop, dial_loop_ws, parse_ws_leaf_url, resolve_spoke_auth, split_leaf_url,
    LeafCommand, LeafParser,
};
use rust_nats_server::server::Server;
use rust_nats_server::Options;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const CLUSTER: &str = "leaf-test-cluster";

struct Node {
    server: Arc<Server>,
    client_port: u16,
    leaf_port: Option<u16>,
}

/// Spawn a server node. `want_leaf` opens a leafnode accept port;
/// `leaf_remotes` are dialed in the background with automatic retry.
async fn spawn_leaf_node(cluster: &str, want_leaf: bool, leaf_remotes: Vec<String>) -> Node {
    spawn_leaf_node_tls(cluster, want_leaf, leaf_remotes, None).await
}

/// Like `spawn_leaf_node`, with optional (cert, key, ca) PEM paths enabling
/// leafnode TLS on the listener and the dialer. `ca: Some` turns on mutual
/// certificate verification (Go's leafnode ca_file behavior).
async fn spawn_leaf_node_tls(
    cluster: &str,
    want_leaf: bool,
    leaf_remotes: Vec<String>,
    leaf_tls: Option<(String, String, Option<String>)>,
) -> Node {
    spawn_leaf_node_full(cluster, want_leaf, leaf_remotes, leaf_tls, |_| {}).await
}

/// Full-control spawner: `patch` tweaks the Options (auth settings etc.)
/// before the server is built. Remote dialing mirrors production `start()`:
/// URL credentials and --leaf-creds/--leaf-nkey-seed resolve via
/// `resolve_spoke_auth`.
async fn spawn_leaf_node_full(
    cluster: &str,
    want_leaf: bool,
    leaf_remotes: Vec<String>,
    leaf_tls: Option<(String, String, Option<String>)>,
    patch: impl FnOnce(&mut Options),
) -> Node {
    let cl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_port = cl.local_addr().unwrap().port();

    let (leaf_listener, lport) = if want_leaf {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = l.local_addr().unwrap().port();
        (Some(l), Some(p))
    } else {
        (None, None)
    };

    let mut opts = Options {
        cluster_name: cluster.to_string(),
        leaf_listen: lport,
        leaf_remotes,
        leaf_tls_cert: leaf_tls.as_ref().map(|(c, _, _)| c.clone()),
        leaf_tls_key: leaf_tls.as_ref().map(|(_, k, _)| k.clone()),
        leaf_tls_ca: leaf_tls.as_ref().and_then(|(_, _, ca)| ca.clone()),
        ..Default::default()
    };
    patch(&mut opts);
    let server = Server::new(opts);

    let s = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = s.serve(cl).await;
    });
    if let Some(l) = leaf_listener {
        let s = Arc::clone(&server);
        tokio::spawn(async move {
            let _ = accept_leaves(s, l).await;
        });
    }
    // Start the websocket listener when the patch reserved a ws port
    // (hub side of the B35 ws leaf dial tests). Awaited so the port is
    // live before any spoke dial loop is spawned.
    if server.opts.websocket_port != 0 {
        rust_nats_server::websocket::start(Arc::clone(&server))
            .await
            .unwrap();
    }
    for url in &server.opts.leaf_remotes {
        // Websocket remotes (B35) route through the ws dial loop, exactly
        // like production start().
        if let Some(target) = parse_ws_leaf_url(url) {
            let auth = resolve_spoke_auth(&server.opts, target.creds.clone()).unwrap();
            let s = Arc::clone(&server);
            tokio::spawn(async move {
                dial_loop_ws(s, target, auth).await;
            });
            continue;
        }
        let (addr, url_creds) = split_leaf_url(url).unwrap();
        let auth = resolve_spoke_auth(&server.opts, url_creds).unwrap();
        let s = Arc::clone(&server);
        tokio::spawn(async move {
            dial_loop(s, addr, auth).await;
        });
    }
    Node {
        server,
        client_port,
        leaf_port: lport,
    }
}

async fn wait_leaves(server: &Server, n: usize) {
    for _ in 0..100 {
        if server.num_leaves() == n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "leafnode count never reached {}: got {}",
        n,
        server.num_leaves()
    );
}

/// Compact raw NATS client (same shape as the cluster tests).
struct Raw {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
}

#[derive(Debug)]
struct Msg {
    subject: String,
    reply: Option<String>,
    headers: Option<Vec<u8>>,
    payload: Vec<u8>,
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

    async fn send_pub_reply(&mut self, subject: &str, reply: &str, payload: &[u8]) {
        let head = format!("PUB {} {} {}\r\n", subject, reply, payload.len());
        self.w.write_all(head.as_bytes()).await.unwrap();
        self.w.write_all(payload).await.unwrap();
        self.w.write_all(b"\r\n").await.unwrap();
        self.w.flush().await.unwrap();
    }

    async fn send_hpub(&mut self, subject: &str, headers: &[u8], payload: &[u8]) {
        let total = headers.len() + payload.len();
        let head = format!("HPUB {} {} {}\r\n", subject, headers.len(), total);
        self.w.write_all(head.as_bytes()).await.unwrap();
        self.w.write_all(headers).await.unwrap();
        self.w.write_all(payload).await.unwrap();
        self.w.write_all(b"\r\n").await.unwrap();
        self.w.flush().await.unwrap();
    }

    /// PING/PONG barrier: proves all previously sent commands were applied.
    async fn flush(&mut self) {
        self.send("PING\r\n").await;
        let mut line = String::new();
        loop {
            line.clear();
            tokio::time::timeout(Duration::from_secs(5), self.r.read_line(&mut line))
                .await
                .expect("flush timed out")
                .unwrap();
            if line.trim_end() == "PONG" {
                break;
            }
        }
    }

    async fn next_msg(&mut self) -> Msg {
        loop {
            let mut line = String::new();
            tokio::time::timeout(Duration::from_secs(5), self.r.read_line(&mut line))
                .await
                .expect("next_msg timed out")
                .unwrap();
            let line = line.trim_end().to_string();
            let parts: Vec<&str> = line.split_whitespace().collect();
            match parts.first().copied() {
                Some("MSG") => {
                    // MSG <subject> <sid> [reply] <#bytes>
                    let (subject, reply, nbytes) = match parts.len() {
                        4 => (
                            parts[1].to_string(),
                            None,
                            parts[3].parse::<usize>().unwrap(),
                        ),
                        5 => (
                            parts[1].to_string(),
                            Some(parts[3].to_string()),
                            parts[4].parse::<usize>().unwrap(),
                        ),
                        _ => panic!("malformed MSG: {}", line),
                    };
                    let mut payload = vec![0u8; nbytes + 2];
                    self.r.read_exact(&mut payload).await.unwrap();
                    payload.truncate(nbytes);
                    return Msg {
                        subject,
                        reply,
                        headers: None,
                        payload,
                    };
                }
                Some("HMSG") => {
                    // HMSG <subject> <sid> [reply] <hdr_len> <total_len>
                    let (subject, hdrlen, totlen) = match parts.len() {
                        5 => (
                            parts[1].to_string(),
                            parts[3].parse::<usize>().unwrap(),
                            parts[4].parse::<usize>().unwrap(),
                        ),
                        6 => (
                            parts[1].to_string(),
                            parts[4].parse::<usize>().unwrap(),
                            parts[5].parse::<usize>().unwrap(),
                        ),
                        _ => panic!("malformed HMSG: {}", line),
                    };
                    let mut buf = vec![0u8; totlen + 2];
                    self.r.read_exact(&mut buf).await.unwrap();
                    buf.truncate(totlen);
                    return Msg {
                        subject,
                        reply: None,
                        headers: Some(buf[..hdrlen].to_vec()),
                        payload: buf[hdrlen..].to_vec(),
                    };
                }
                _ => continue,
            }
        }
    }
}

/// Raw leafnode peer: speaks the leaf protocol using the library parser
/// (which also exercises it over real socket I/O).
struct RawLeaf {
    r: tokio::net::tcp::OwnedReadHalf,
    w: tokio::net::tcp::OwnedWriteHalf,
    parser: LeafParser,
    pending: VecDeque<LeafCommand>,
    buf: Vec<u8>,
}

impl RawLeaf {
    /// Connect to a hub's leafnode port, read its INFO line, send CONNECT.
    /// Returns (peer, hub INFO json). Does NOT drain the snapshot.
    async fn connect(leaf_port: u16, connect_json: &str) -> (Self, serde_json::Value) {
        Self::connect_inner(leaf_port, Some(connect_json)).await
    }

    /// Connect and read the hub INFO but send NO CONNECT — the test then
    /// crafts it by hand (nonce-signed auth, rejection cases).
    async fn connect_bare(leaf_port: u16) -> (Self, serde_json::Value) {
        Self::connect_inner(leaf_port, None).await
    }

    async fn connect_inner(
        leaf_port: u16,
        connect_json: Option<&str>,
    ) -> (Self, serde_json::Value) {
        let mut s = None;
        for _ in 0..50 {
            if let Ok(st) = TcpStream::connect(("127.0.0.1", leaf_port)).await {
                s = Some(st);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let st = s.expect("leafnode port did not come up");
        st.set_nodelay(true).unwrap();
        let (r, mut w) = st.into_split();
        // The hub must send INFO immediately on accept. Scope the BufReader
        // so the borrow of `r` ends before it moves into the struct; any
        // bytes it buffered past the INFO line are replayed into the parser.
        let mut r = r;
        let mut info = String::new();
        let extra: Vec<u8>;
        {
            let mut br = BufReader::new(&mut r);
            tokio::time::timeout(Duration::from_secs(5), br.read_line(&mut info))
                .await
                .expect("hub INFO timed out")
                .unwrap();
            extra = br.buffer().to_vec();
        }
        assert!(info.starts_with("INFO "), "expected INFO, got {}", info);
        let info: serde_json::Value = serde_json::from_str(info["INFO ".len()..].trim()).unwrap();
        if let Some(cj) = connect_json {
            w.write_all(format!("CONNECT {}\r\n", cj).as_bytes())
                .await
                .unwrap();
            w.flush().await.unwrap();
        }
        let mut peer = Self {
            r,
            w,
            parser: LeafParser::default(),
            pending: VecDeque::new(),
            buf: vec![0u8; 32 * 1024],
        };
        if !extra.is_empty() {
            let cmds = peer.parser.parse(&extra).unwrap();
            peer.pending.extend(cmds);
        }
        (peer, info)
    }

    async fn connect_default(leaf_port: u16) -> (Self, serde_json::Value) {
        Self::connect(
            leaf_port,
            r#"{"version":"0.0.0-test","name":"raw-leaf","headers":true,"remote_account":"$G"}"#,
        )
        .await
    }

    /// Collect every command that arrives within a quiet window (used for
    /// the post-CONNECT LS+ snapshot).
    async fn drain(&mut self, window: Duration) -> Vec<LeafCommand> {
        let mut out = Vec::new();
        loop {
            if let Some(c) = self.pending.pop_front() {
                out.push(c);
                continue;
            }
            match tokio::time::timeout(window, self.r.read(&mut self.buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    let cmds = self.parser.parse(&self.buf[..n]).unwrap();
                    out.extend(cmds);
                }
                _ => break,
            }
        }
        out
    }

    /// Next command, skipping PINGs (heartbeats).
    async fn next(&mut self) -> LeafCommand {
        loop {
            if let Some(c) = self.pending.pop_front() {
                if c != LeafCommand::Ping {
                    return c;
                }
                continue;
            }
            let n = tokio::time::timeout(Duration::from_secs(5), self.r.read(&mut self.buf))
                .await
                .expect("leaf peer read timed out")
                .expect("leaf peer connection closed");
            if n == 0 {
                panic!("leaf peer connection closed unexpectedly");
            }
            let cmds = self.parser.parse(&self.buf[..n]).unwrap();
            self.pending.extend(cmds);
        }
    }

    /// Read until EOF or error; returns true if the hub closed the link.
    async fn closed(&mut self) -> bool {
        loop {
            match tokio::time::timeout(Duration::from_secs(5), self.r.read(&mut self.buf)).await {
                Ok(Ok(0)) => return true,
                Ok(Ok(n)) => {
                    if self.parser.parse(&self.buf[..n]).is_err() {
                        return true;
                    }
                }
                Ok(Err(_)) => return true,
                Err(_) => return false,
            }
        }
    }

    async fn send(&mut self, data: &str) {
        self.w.write_all(data.as_bytes()).await.unwrap();
        self.w.flush().await.unwrap();
    }

    async fn ls_plus(&mut self, subject: &str) {
        self.send(&format!("LS+ {}\r\n", subject)).await;
    }

    async fn ls_plus_queue(&mut self, subject: &str, queue: &str, weight: u64) {
        self.send(&format!("LS+ {} {} {}\r\n", subject, queue, weight))
            .await;
    }

    async fn ls_minus(&mut self, subject: &str) {
        self.send(&format!("LS- {}\r\n", subject)).await;
    }

    async fn send_lmsg(&mut self, subject: &str, payload: &[u8]) {
        let head = format!("LMSG {} {}\r\n", subject, payload.len());
        self.w.write_all(head.as_bytes()).await.unwrap();
        self.w.write_all(payload).await.unwrap();
        self.w.write_all(b"\r\n").await.unwrap();
        self.w.flush().await.unwrap();
    }

    async fn send_lmsg_reply(&mut self, subject: &str, reply: &str, payload: &[u8]) {
        let head = format!("LMSG {} {} {}\r\n", subject, reply, payload.len());
        self.w.write_all(head.as_bytes()).await.unwrap();
        self.w.write_all(payload).await.unwrap();
        self.w.write_all(b"\r\n").await.unwrap();
        self.w.flush().await.unwrap();
    }

    async fn send_hmsg(&mut self, subject: &str, headers: &[u8], payload: &[u8]) {
        let total = headers.len() + payload.len();
        let head = format!("HMSG {} {} {}\r\n", subject, headers.len(), total);
        self.w.write_all(head.as_bytes()).await.unwrap();
        self.w.write_all(headers).await.unwrap();
        self.w.write_all(payload).await.unwrap();
        self.w.write_all(b"\r\n").await.unwrap();
        self.w.flush().await.unwrap();
    }
}

// ---------------------------------------------------------------------------

#[tokio::test]
async fn handshake_info_and_snapshot() {
    let hub = spawn_leaf_node(CLUSTER, true, vec![]).await;
    // A local sub that must appear in the leaf's initial snapshot.
    let mut c = Raw::connect(hub.client_port).await;
    c.send("SUB snap.sub 1\r\n").await;
    c.flush().await;

    let (mut leaf, info) = RawLeaf::connect_default(hub.leaf_port.unwrap()).await;
    // Go leaves require: non-zero client_id + leafnode_urls array + headers.
    assert_ne!(info["client_id"].as_u64(), Some(0));
    assert!(info["leafnode_urls"].is_array());
    assert!(!info["leafnode_urls"].as_array().unwrap().is_empty());
    assert_eq!(info["headers"].as_bool(), Some(true));

    let snap = leaf.drain(Duration::from_millis(400)).await;
    let subjects: Vec<String> = snap
        .iter()
        .filter_map(|c| match c {
            LeafCommand::LsPlus { subject, .. } => Some(subject.clone()),
            _ => None,
        })
        .collect();
    assert!(
        subjects.iter().any(|s| s == "snap.sub"),
        "snapshot missing local sub: {:?}",
        subjects
    );
    assert!(
        subjects.iter().any(|s| s.starts_with("$LDS.")),
        "snapshot missing loop-detection subject: {:?}",
        subjects
    );
    wait_leaves(&hub.server, 1).await;
}

#[tokio::test]
async fn hub_to_leaf_delivery_with_wildcard() {
    let hub = spawn_leaf_node(CLUSTER, true, vec![]).await;
    let (mut leaf, _) = RawLeaf::connect_default(hub.leaf_port.unwrap()).await;
    leaf.drain(Duration::from_millis(200)).await;
    leaf.ls_plus("wild.>").await;

    let mut pubc = Raw::connect(hub.client_port).await;
    pubc.send_pub("wild.a.b", b"down").await;

    match leaf.next().await {
        LeafCommand::Lmsg {
            subject,
            reply,
            queues,
            payload,
        } => {
            assert_eq!(subject, "wild.a.b");
            assert!(reply.is_none());
            assert!(queues.is_empty());
            assert_eq!(payload, b"down");
        }
        other => panic!("expected Lmsg, got {:?}", other),
    }
}

#[tokio::test]
async fn leaf_to_hub_delivery() {
    let hub = spawn_leaf_node(CLUSTER, true, vec![]).await;
    let (mut leaf, _) = RawLeaf::connect_default(hub.leaf_port.unwrap()).await;
    leaf.drain(Duration::from_millis(200)).await;

    let mut sub = Raw::connect(hub.client_port).await;
    sub.send("SUB lt.x 1\r\n").await;
    sub.flush().await;
    // Let the hub process the SUB (PING barrier on the client side).
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Leaf publishes WITH a reply subject (4-arg LMSG form) — the client
    // must see subject, reply and payload intact.
    leaf.send_lmsg_reply("lt.x", "_INBOX.leaf.1", b"up").await;
    let m = sub.next_msg().await;
    assert_eq!(m.subject, "lt.x");
    assert_eq!(m.reply.as_deref(), Some("_INBOX.leaf.1"));
    assert_eq!(m.payload, b"up");
}

#[tokio::test]
async fn interest_propagates_to_leaf() {
    let hub = spawn_leaf_node(CLUSTER, true, vec![]).await;
    let (mut leaf, _) = RawLeaf::connect_default(hub.leaf_port.unwrap()).await;
    leaf.drain(Duration::from_millis(200)).await;

    let mut c = Raw::connect(hub.client_port).await;
    c.send("SUB prop.y 7\r\n").await;
    c.flush().await;
    match leaf.next().await {
        LeafCommand::LsPlus {
            subject,
            queue,
            weight,
        } => {
            assert_eq!(subject, "prop.y");
            assert!(queue.is_none());
            assert_eq!(weight, 1);
        }
        other => panic!("expected LsPlus, got {:?}", other),
    }

    c.send("UNSUB 7\r\n").await;
    c.flush().await;
    match leaf.next().await {
        LeafCommand::LsMinus { subject, queue } => {
            assert_eq!(subject, "prop.y");
            assert!(queue.is_none());
        }
        other => panic!("expected LsMinus, got {:?}", other),
    }
}

#[tokio::test]
async fn queue_guidance_in_lmsg() {
    let hub = spawn_leaf_node(CLUSTER, true, vec![]).await;
    let (mut leaf, _) = RawLeaf::connect_default(hub.leaf_port.unwrap()).await;
    leaf.drain(Duration::from_millis(200)).await;
    leaf.ls_plus_queue("q.sub", "wg", 2).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut pubc = Raw::connect(hub.client_port).await;
    pubc.send_pub("q.sub", b"one").await;
    pubc.send_pub("q.sub", b"two").await;

    for want in [b"one".to_vec(), b"two".to_vec()] {
        match leaf.next().await {
            LeafCommand::Lmsg {
                subject,
                queues,
                payload,
                ..
            } => {
                assert_eq!(subject, "q.sub");
                assert_eq!(queues, vec!["wg".to_string()]);
                assert_eq!(payload, want);
            }
            other => panic!("expected Lmsg, got {:?}", other),
        }
    }
}

#[tokio::test]
async fn request_reply_across_leaf() {
    let hub = spawn_leaf_node(CLUSTER, true, vec![]).await;
    let (mut leaf, _) = RawLeaf::connect_default(hub.leaf_port.unwrap()).await;
    leaf.drain(Duration::from_millis(200)).await;
    leaf.ls_plus("svc.echo").await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut c = Raw::connect(hub.client_port).await;
    c.send("SUB _INBOX.test.1 9\r\n").await;
    c.flush().await;
    c.send_pub_reply("svc.echo", "_INBOX.test.1", b"ping").await;

    // The client's inbox SUB also propagates to the leaf (LS+); skip those.
    loop {
        match leaf.next().await {
            LeafCommand::LsPlus { .. } => continue,
            LeafCommand::Lmsg {
                subject,
                reply,
                payload,
                ..
            } => {
                assert_eq!(subject, "svc.echo");
                assert_eq!(reply.as_deref(), Some("_INBOX.test.1"));
                assert_eq!(payload, b"ping");
                break;
            }
            other => panic!("expected Lmsg, got {:?}", other),
        }
    }
    // The leaf answers on the reply subject; the client receives it.
    leaf.send_lmsg("_INBOX.test.1", b"pong").await;
    let m = c.next_msg().await;
    assert_eq!(m.subject, "_INBOX.test.1");
    assert_eq!(m.payload, b"pong");
}

#[tokio::test]
async fn headers_hub_to_leaf() {
    let hub = spawn_leaf_node(CLUSTER, true, vec![]).await;
    let (mut leaf, _) = RawLeaf::connect_default(hub.leaf_port.unwrap()).await;
    leaf.drain(Duration::from_millis(200)).await;
    leaf.ls_plus("hdr.x").await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut c = Raw::connect(hub.client_port).await;
    let h = b"NATS/1.0\r\nX-T: 1\r\n\r\n";
    c.send_hpub("hdr.x", h, b"body").await;

    match leaf.next().await {
        LeafCommand::Hmsg {
            subject,
            headers,
            payload,
            ..
        } => {
            assert_eq!(subject, "hdr.x");
            assert_eq!(headers, h);
            assert_eq!(payload, b"body");
        }
        other => panic!("expected Hmsg, got {:?}", other),
    }
}

#[tokio::test]
async fn headers_leaf_to_hub() {
    let hub = spawn_leaf_node(CLUSTER, true, vec![]).await;
    let (mut leaf, _) = RawLeaf::connect_default(hub.leaf_port.unwrap()).await;
    leaf.drain(Duration::from_millis(200)).await;

    let mut sub = Raw::connect(hub.client_port).await;
    sub.send("SUB hdr.y 1\r\n").await;
    sub.flush().await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let h = b"NATS/1.0\r\nK: v\r\n\r\n";
    leaf.send_hmsg("hdr.y", h, b"pl").await;
    let m = sub.next_msg().await;
    assert_eq!(m.subject, "hdr.y");
    assert_eq!(m.headers.as_deref(), Some(&h[..]));
    assert_eq!(m.payload, b"pl");
}

#[tokio::test]
async fn rejects_client_connect_with_lang() {
    let hub = spawn_leaf_node(CLUSTER, true, vec![]).await;
    let (mut leaf, _) = RawLeaf::connect(
        hub.leaf_port.unwrap(),
        r#"{"lang":"go","version":"1.0","verbose":false}"#,
    )
    .await;
    match leaf.next().await {
        LeafCommand::Err(msg) => {
            assert!(
                msg.to_lowercase().contains("leafnode port"),
                "unexpected -ERR: {}",
                msg
            );
        }
        other => panic!("expected -ERR, got {:?}", other),
    }
    assert!(leaf.closed().await, "hub must close the connection");
    wait_leaves(&hub.server, 0).await;
}

#[tokio::test]
async fn rejects_same_cluster_name() {
    let hub = spawn_leaf_node(CLUSTER, true, vec![]).await;
    let (mut leaf, _) = RawLeaf::connect(
        hub.leaf_port.unwrap(),
        &format!(r#"{{"name":"bad","cluster":"{}","headers":true}}"#, CLUSTER),
    )
    .await;
    match leaf.next().await {
        LeafCommand::Err(msg) => {
            assert!(
                msg.contains("Same Cluster Name"),
                "unexpected -ERR: {}",
                msg
            );
        }
        other => panic!("expected -ERR, got {:?}", other),
    }
    assert!(leaf.closed().await);
    wait_leaves(&hub.server, 0).await;
}

#[tokio::test]
async fn loop_detection_closes_link() {
    let hub = spawn_leaf_node(CLUSTER, true, vec![]).await;
    let (mut leaf, _) = RawLeaf::connect_default(hub.leaf_port.unwrap()).await;
    let snap = leaf.drain(Duration::from_millis(400)).await;
    let lds = snap
        .iter()
        .find_map(|c| match c {
            LeafCommand::LsPlus { subject, .. } if subject.starts_with("$LDS.") => {
                Some(subject.clone())
            }
            _ => None,
        })
        .expect("snapshot must carry the $LDS loop-detection subject");
    // Echoing our own loop-detection subject back means the topology loops.
    leaf.ls_plus(&lds).await;
    assert!(leaf.closed().await, "loop must close the leaf connection");
    wait_leaves(&hub.server, 0).await;
}

#[tokio::test]
async fn ping_pong() {
    let hub = spawn_leaf_node(CLUSTER, true, vec![]).await;
    let (mut leaf, _) = RawLeaf::connect_default(hub.leaf_port.unwrap()).await;
    leaf.drain(Duration::from_millis(200)).await;
    leaf.send("PING\r\n").await;
    match leaf.next().await {
        LeafCommand::Pong => {}
        other => panic!("expected Pong, got {:?}", other),
    }
}

#[tokio::test]
async fn ls_minus_stops_delivery() {
    let hub = spawn_leaf_node(CLUSTER, true, vec![]).await;
    let (mut leaf, _) = RawLeaf::connect_default(hub.leaf_port.unwrap()).await;
    leaf.drain(Duration::from_millis(200)).await;
    leaf.ls_plus("stop.me").await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut pubc = Raw::connect(hub.client_port).await;
    pubc.send_pub("stop.me", b"first").await;
    match leaf.next().await {
        LeafCommand::Lmsg { payload, .. } => assert_eq!(payload, b"first"),
        other => panic!("expected Lmsg, got {:?}", other),
    }

    leaf.ls_minus("stop.me").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    pubc.send_pub("stop.me", b"second").await;
    // Nothing may arrive; a short quiet window proves interest was removed.
    let quiet = tokio::time::timeout(Duration::from_millis(400), leaf.r.read(&mut leaf.buf)).await;
    match quiet {
        Err(_) => {} // timeout = no data: correct
        Ok(Ok(0)) => panic!("connection closed unexpectedly"),
        Ok(Ok(n)) => {
            let cmds = leaf.parser.parse(&leaf.buf[..n]).unwrap();
            assert!(
                !cmds.iter().any(|c| matches!(c, LeafCommand::Lmsg { .. })),
                "message arrived after LS-: {:?}",
                cmds
            );
        }
        Ok(Err(e)) => panic!("read error: {}", e),
    }
}

#[tokio::test]
async fn cross_leaf_interest_and_disconnect_cleanup() {
    let hub = spawn_leaf_node(CLUSTER, true, vec![]).await;
    let port = hub.leaf_port.unwrap();

    // Leaf 1 advertises interest; it lands in the shared interest table.
    let (mut leaf1, _) = RawLeaf::connect_default(port).await;
    leaf1.drain(Duration::from_millis(200)).await;
    leaf1.ls_plus("shared.sub").await;
    wait_leaves(&hub.server, 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Leaf 2's snapshot must include leaf 1's interest (cross propagation).
    let (mut leaf2, _) = RawLeaf::connect_default(port).await;
    let snap = leaf2.drain(Duration::from_millis(400)).await;
    assert!(
        snap.iter().any(|c| matches!(c,
            LeafCommand::LsPlus { subject, .. } if subject == "shared.sub")),
        "leaf2 snapshot missing leaf1 interest: {:?}",
        snap
    );
    wait_leaves(&hub.server, 2).await;

    // When leaf 1 drops, leaf 2 must hear LS- (withdrawal propagation).
    drop(leaf1);
    let mut saw_minus = false;
    for _ in 0..20 {
        match tokio::time::timeout(Duration::from_millis(250), leaf2.r.read(&mut leaf2.buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                let cmds = leaf2.parser.parse(&leaf2.buf[..n]).unwrap();
                if cmds.iter().any(
                    |c| matches!(c, LeafCommand::LsMinus { subject, .. } if subject == "shared.sub"),
                ) {
                    saw_minus = true;
                    break;
                }
            }
            _ => {}
        }
    }
    assert!(saw_minus, "leaf2 never received LS- for shared.sub");
    wait_leaves(&hub.server, 1).await;
}

#[tokio::test]
async fn solicited_leaf_between_two_servers() {
    // Rust hub + Rust leaf (solicit path), with real clients on both sides.
    let hub = spawn_leaf_node(CLUSTER, true, vec![]).await;
    let spoke = spawn_leaf_node(
        "leaf-test-spoke", // must differ from the hub's cluster name (Go rejects collisions)
        false,
        vec![format!("nats-leaf://127.0.0.1:{}", hub.leaf_port.unwrap())],
    )
    .await;
    wait_leaves(&hub.server, 1).await;

    // Hub client subscribes; spoke client publishes.
    let mut sub_hub = Raw::connect(hub.client_port).await;
    sub_hub.send("SUB sol.x 1\r\n").await;
    sub_hub.flush().await;
    // Wait for the LS+ to cross the link (hub client sub -> spoke -> back
    // is not needed; the hub advertises its own sub to the spoke... the
    // spoke publishes locally and its own route_message fans to the hub
    // leaf entry only after the hub's LS+ reached the spoke).
    let mut deadline = 0;
    loop {
        let mut pub_spoke = Raw::connect(spoke.client_port).await;
        pub_spoke.send_pub("sol.x", b"spoke-to-hub").await;
        match tokio::time::timeout(Duration::from_millis(300), sub_hub.next_msg()).await {
            Ok(m) => {
                assert_eq!(m.subject, "sol.x");
                assert_eq!(m.payload, b"spoke-to-hub");
                break;
            }
            Err(_) => {
                deadline += 1;
                assert!(deadline < 20, "spoke -> hub delivery never arrived");
            }
        }
    }

    // Spoke client subscribes; hub client publishes.
    let mut sub_spoke = Raw::connect(spoke.client_port).await;
    sub_spoke.send("SUB sol.y 1\r\n").await;
    sub_spoke.flush().await;
    let mut pub_hub = Raw::connect(hub.client_port).await;
    let mut deadline = 0;
    loop {
        pub_hub.send_pub("sol.y", b"hub-to-spoke").await;
        match tokio::time::timeout(Duration::from_millis(300), sub_spoke.next_msg()).await {
            Ok(m) => {
                assert_eq!(m.subject, "sol.y");
                assert_eq!(m.payload, b"hub-to-spoke");
                break;
            }
            Err(_) => {
                deadline += 1;
                assert!(deadline < 20, "hub -> spoke delivery never arrived");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Leafnode TLS (client-style upgrade: plaintext INFO first, then handshake)
// ---------------------------------------------------------------------------

static CERT_DIR_N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Self-signed cert with localhost SANs (same generator as the cluster TLS
/// tests); doubles as its own trust anchor for the mutual-verification case.
fn write_leaf_certs() -> (String, String) {
    let n = CERT_DIR_N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "rust-nats-ltls-{}-{}-{}",
        std::process::id(),
        nanos,
        n
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.subject_alt_names = vec![
        rcgen::SanType::DnsName("localhost".try_into().unwrap()),
        rcgen::SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))),
    ];
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key_pair.serialize_pem()).unwrap();
    (
        cert_path.to_string_lossy().to_string(),
        key_path.to_string_lossy().to_string(),
    )
}

#[tokio::test]
async fn leaf_tls_encrypts_link() {
    let (cert, key) = write_leaf_certs();
    let certs = (cert, key, None);
    let hub = spawn_leaf_node_tls(CLUSTER, true, vec![], Some(certs.clone())).await;
    let spoke = spawn_leaf_node_tls(
        "leaf-test-spoke",
        false,
        vec![format!("nats-leaf://127.0.0.1:{}", hub.leaf_port.unwrap())],
        Some(certs),
    )
    .await;
    wait_leaves(&hub.server, 1).await;

    // Pub/sub must work across the encrypted leaf link.
    let mut sub_hub = Raw::connect(hub.client_port).await;
    sub_hub.send("SUB tls.leaf 1\r\n").await;
    sub_hub.flush().await;
    let mut pub_spoke = Raw::connect(spoke.client_port).await;
    let mut deadline = 0;
    loop {
        pub_spoke.send_pub("tls.leaf", b"encrypted").await;
        match tokio::time::timeout(Duration::from_millis(300), sub_hub.next_msg()).await {
            Ok(m) => {
                assert_eq!(m.subject, "tls.leaf");
                assert_eq!(m.payload, b"encrypted");
                break;
            }
            Err(_) => {
                deadline += 1;
                assert!(deadline < 20, "TLS leaf delivery never arrived");
            }
        }
    }
}

#[tokio::test]
async fn leaf_tls_ca_mutual_verification() {
    // Both sides validate peers against the cert as trust anchor: the
    // spoke checks the hub's server cert, the hub requires + verifies the
    // spoke's client cert (Go's leafnode ca_file semantics).
    let (cert, key) = write_leaf_certs();
    let certs = (cert.clone(), key.clone(), Some(cert));
    let hub = spawn_leaf_node_tls(CLUSTER, true, vec![], Some(certs.clone())).await;
    let spoke = spawn_leaf_node_tls(
        "leaf-test-spoke",
        false,
        vec![format!("nats-leaf://127.0.0.1:{}", hub.leaf_port.unwrap())],
        Some(certs),
    )
    .await;
    wait_leaves(&hub.server, 1).await;

    let mut sub_spoke = Raw::connect(spoke.client_port).await;
    sub_spoke.send("SUB mtls.leaf 1\r\n").await;
    sub_spoke.flush().await;
    let mut pub_hub = Raw::connect(hub.client_port).await;
    let mut deadline = 0;
    loop {
        pub_hub.send_pub("mtls.leaf", b"mutual").await;
        match tokio::time::timeout(Duration::from_millis(300), sub_spoke.next_msg()).await {
            Ok(m) => {
                assert_eq!(m.payload, b"mutual");
                break;
            }
            Err(_) => {
                deadline += 1;
                assert!(deadline < 20, "mTLS leaf delivery never arrived");
            }
        }
    }
}

#[tokio::test]
async fn leaf_tls_rejects_plaintext_spoke() {
    // TLS hub; plaintext spoke: the spoke reads tls_required but has no
    // connector configured, so no link may form on either side.
    let (cert, key) = write_leaf_certs();
    let hub = spawn_leaf_node_tls(CLUSTER, true, vec![], Some((cert, key, None))).await;
    let spoke = spawn_leaf_node(
        "leaf-test-spoke",
        false,
        vec![format!("nats-leaf://127.0.0.1:{}", hub.leaf_port.unwrap())],
    )
    .await;
    // The dial loop retries; give it several attempts.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        hub.server.num_leaves(),
        0,
        "TLS hub accepted a plaintext spoke"
    );
    assert_eq!(
        spoke.server.num_leaves(),
        0,
        "plaintext spoke established a TLS link"
    );
}

// ---------------------------------------------------------------------------
// Leafnode auth (hub verifies CONNECT credentials; spoke presents them)
// ---------------------------------------------------------------------------

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/compat/jwt-fixtures")
        .join(name)
}

/// alice's public key = the `sub` of her real Go-issued user JWT.
fn alice_pubkey() -> String {
    let jwt = std::fs::read_to_string(fixture_path("alice.jwt")).unwrap();
    rust_nats_server::jwt::DecodedJwt::decode(jwt.trim())
        .unwrap()
        .sub()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn leaf_auth_user_pass_across_servers() {
    // Hub demands leaf credentials; the spoke URL carries them (Go-style
    // nats-leaf://user:pass@host:port).
    let hub = spawn_leaf_node_full(CLUSTER, true, vec![], None, |o| {
        o.leaf_auth_user = Some("leafu".into());
        o.leaf_auth_pass = Some("leafp".into());
    })
    .await;
    let spoke = spawn_leaf_node_full(
        "leaf-test-spoke",
        false,
        vec![format!(
            "nats-leaf://leafu:leafp@127.0.0.1:{}",
            hub.leaf_port.unwrap()
        )],
        None,
        |_| {},
    )
    .await;
    wait_leaves(&hub.server, 1).await;

    // Link works end to end.
    let mut sub_hub = Raw::connect(hub.client_port).await;
    sub_hub.send("SUB auth.up 1\r\n").await;
    sub_hub.flush().await;
    let mut pub_spoke = Raw::connect(spoke.client_port).await;
    let mut deadline = 0;
    loop {
        pub_spoke.send_pub("auth.up", b"credentialed").await;
        match tokio::time::timeout(Duration::from_millis(300), sub_hub.next_msg()).await {
            Ok(m) => {
                assert_eq!(m.payload, b"credentialed");
                break;
            }
            Err(_) => {
                deadline += 1;
                assert!(deadline < 20, "auth'd leaf delivery never arrived");
            }
        }
    }
}

#[tokio::test]
async fn leaf_auth_rejects_bad_credentials() {
    let hub = spawn_leaf_node_full(CLUSTER, true, vec![], None, |o| {
        o.leaf_auth_user = Some("leafu".into());
        o.leaf_auth_pass = Some("leafp".into());
    })
    .await;
    let port = hub.leaf_port.unwrap();

    // No credentials at all -> -ERR + close.
    let (mut leaf, info) = RawLeaf::connect_bare(port).await;
    assert_eq!(info["auth_required"].as_bool(), Some(true));
    assert!(
        info["nonce"].as_str().is_some(),
        "nonce expected when auth is on"
    );
    leaf.send(r#"CONNECT {"name":"noauth"}"#).await;
    leaf.send("\r\n").await;
    match leaf.next().await {
        LeafCommand::Err(msg) => assert!(msg.contains("Authorization Violation"), "{}", msg),
        other => panic!("expected -ERR, got {:?}", other),
    }
    assert!(leaf.closed().await);

    // Wrong password -> -ERR + close.
    let (mut leaf, _) = RawLeaf::connect_bare(port).await;
    leaf.send(r#"CONNECT {"name":"bad","user":"leafu","pass":"nope"}"#)
        .await;
    leaf.send("\r\n").await;
    match leaf.next().await {
        LeafCommand::Err(msg) => assert!(msg.contains("Authorization Violation"), "{}", msg),
        other => panic!("expected -ERR, got {:?}", other),
    }
    assert!(leaf.closed().await);
    wait_leaves(&hub.server, 0).await;

    // Correct credentials -> link establishes.
    let (mut leaf, _) = RawLeaf::connect_bare(port).await;
    leaf.send(r#"CONNECT {"name":"good","user":"leafu","pass":"leafp","headers":true}"#)
        .await;
    leaf.send("\r\n").await;
    let snap = leaf.drain(Duration::from_millis(400)).await;
    assert!(
        snap.iter().any(
            |c| matches!(c, LeafCommand::LsPlus { subject, .. } if subject.starts_with("$LDS."))
        ),
        "accepted leaf must receive the interest snapshot: {:?}",
        snap
    );
    wait_leaves(&hub.server, 1).await;
}

#[tokio::test]
async fn leaf_auth_token() {
    let hub = spawn_leaf_node_full(CLUSTER, true, vec![], None, |o| {
        o.leaf_auth_token = Some("sekrit".into());
    })
    .await;
    let port = hub.leaf_port.unwrap();

    let (mut leaf, _) = RawLeaf::connect_bare(port).await;
    leaf.send(r#"CONNECT {"name":"t","auth_token":"wrong"}"#)
        .await;
    leaf.send("\r\n").await;
    match leaf.next().await {
        LeafCommand::Err(msg) => assert!(msg.contains("Authorization Violation"), "{}", msg),
        other => panic!("expected -ERR, got {:?}", other),
    }
    assert!(leaf.closed().await);

    let (mut leaf, _) = RawLeaf::connect_bare(port).await;
    leaf.send(r#"CONNECT {"name":"t","auth_token":"sekrit","headers":true}"#)
        .await;
    leaf.send("\r\n").await;
    let snap = leaf.drain(Duration::from_millis(400)).await;
    assert!(
        snap.iter().any(|c| matches!(c, LeafCommand::LsPlus { .. })),
        "token-authenticated leaf must receive the snapshot"
    );
    wait_leaves(&hub.server, 1).await;
}

#[tokio::test]
async fn leaf_auth_nkey_nonce_signature() {
    // Hub authorizes alice's nkey (global list, shared with client auth);
    // the raw leaf must sign the per-connection INFO nonce with her seed.
    let pubkey = alice_pubkey();
    let hub = spawn_leaf_node_full(CLUSTER, true, vec![], None, |o| {
        o.nkeys = vec![pubkey.clone()];
    })
    .await;
    let port = hub.leaf_port.unwrap();
    let seed_str = std::fs::read_to_string(fixture_path("alice.seed")).unwrap();
    let seed = rust_nats_server::nkeys::decode_seed(seed_str.trim()).unwrap();

    // Wrong signature (signs a different nonce) -> rejected.
    let (mut leaf, info) = RawLeaf::connect_bare(port).await;
    let nonce = info["nonce"].as_str().unwrap().to_string();
    let bad_sig = rust_nats_server::nkeys::sign_nonce(&seed, b"not-the-real-nonce").unwrap();
    leaf.send(&format!(
        r#"CONNECT {{"name":"a","nkey":"{}","sig":"{}"}}"#,
        pubkey, bad_sig
    ))
    .await;
    leaf.send("\r\n").await;
    match leaf.next().await {
        LeafCommand::Err(msg) => assert!(msg.contains("Authorization Violation"), "{}", msg),
        other => panic!("expected -ERR, got {:?}", other),
    }
    assert!(leaf.closed().await);

    // Correct signature over THIS connection's fresh nonce -> accepted.
    // (Nonces are per-connection; reusing the first connection's nonce
    // would be rejected, which is exactly the point of the challenge.)
    let (mut leaf, info2) = RawLeaf::connect_bare(port).await;
    let nonce2 = info2["nonce"].as_str().unwrap();
    assert_ne!(nonce2, nonce, "each connection must get a fresh nonce");
    let sig = rust_nats_server::nkeys::sign_nonce(&seed, nonce2.as_bytes()).unwrap();
    leaf.send(&format!(
        r#"CONNECT {{"name":"a","nkey":"{}","sig":"{}","headers":true}}"#,
        pubkey, sig
    ))
    .await;
    leaf.send("\r\n").await;
    let snap = leaf.drain(Duration::from_millis(400)).await;
    assert!(
        snap.iter().any(
            |c| matches!(c, LeafCommand::LsPlus { subject, .. } if subject.starts_with("$LDS."))
        ),
        "nkey-authenticated leaf must receive the snapshot: {:?}",
        snap
    );
    wait_leaves(&hub.server, 1).await;
}

#[tokio::test]
async fn leaf_auth_creds_file_spoke() {
    // Spoke uses alice.creds (JWT + seed); hub trusts the operator that
    // issued it — the full decentralized chain over a leafnode link.
    let operator_pub = std::fs::read_to_string(fixture_path("operator.pub"))
        .unwrap()
        .trim()
        .to_string();
    let hub = spawn_leaf_node_full(CLUSTER, true, vec![], None, |o| {
        o.trusted_operators = vec![operator_pub];
        o.account_jwt_paths = vec![fixture_path("acctone.jwt").to_string_lossy().to_string()];
    })
    .await;
    let spoke = spawn_leaf_node_full(
        "leaf-test-spoke",
        false,
        vec![format!("nats-leaf://127.0.0.1:{}", hub.leaf_port.unwrap())],
        None,
        |o| {
            o.leaf_creds = Some(fixture_path("alice.creds").to_string_lossy().to_string());
        },
    )
    .await;
    wait_leaves(&hub.server, 1).await;
    assert_eq!(spoke.server.num_leaves(), 1);
}

// ---------------------------------------------------------------------------
// JetStream across the leaf link
// ---------------------------------------------------------------------------

/// Request helper over the raw client: subscribe an inbox, publish with
/// reply, return the first MSG (the response).
async fn raw_request(c: &mut Raw, inbox: &str, sid: &str, subject: &str, body: &[u8]) -> Msg {
    c.send(&format!("SUB {} {}\r\n", inbox, sid)).await;
    c.flush().await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    c.send_pub_reply(subject, inbox, body).await;
    let m = c.next_msg().await;
    c.send(&format!("UNSUB {}\r\n", sid)).await;
    c.flush().await;
    m
}

#[tokio::test]
async fn jetstream_captures_leaf_origin_publishes() {
    // Hub runs JetStream; a stream on the hub must capture publishes that
    // arrive over the leaf link, and the PubAck must travel back across
    // the link to the spoke client's reply inbox.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let store = std::env::temp_dir().join(format!(
        "rns-leafjs-{}-{}-{}",
        std::process::id(),
        nanos,
        CERT_DIR_N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let hub = spawn_leaf_node_full(CLUSTER, true, vec![], None, |o| {
        o.jetstream = true;
        o.store_dir = store.to_string_lossy().to_string();
    })
    .await;
    let spoke = spawn_leaf_node(
        "leaf-test-spoke",
        false,
        vec![format!("nats-leaf://127.0.0.1:{}", hub.leaf_port.unwrap())],
    )
    .await;
    wait_leaves(&hub.server, 1).await;

    // Create the stream on the hub (stream interest propagates to the
    // spoke as LS+, so leaf-origin publishes get forwarded up).
    let mut hub_c = Raw::connect(hub.client_port).await;
    let resp = raw_request(
        &mut hub_c,
        "_INBOX.h.create",
        "h1",
        "$JS.API.STREAM.CREATE.leafjs",
        br#"{"name":"leafjs","subjects":["leafjs.>"]}"#,
    )
    .await;
    let v: serde_json::Value = serde_json::from_slice(&resp.payload).unwrap();
    assert_eq!(v["config"]["name"].as_str(), Some("leafjs"));

    // Spoke client publishes; the PubAck must come back across the link.
    let mut spoke_c = Raw::connect(spoke.client_port).await;
    spoke_c.send("SUB _INBOX.s.ack s1\r\n").await;
    spoke_c.flush().await;
    let mut ack: Option<serde_json::Value> = None;
    for attempt in 0..20 {
        spoke_c
            .send_pub_reply(
                "leafjs.a",
                "_INBOX.s.ack",
                format!("m{}", attempt).as_bytes(),
            )
            .await;
        match tokio::time::timeout(Duration::from_millis(300), spoke_c.next_msg()).await {
            Ok(m) => {
                ack = Some(serde_json::from_slice(&m.payload).unwrap());
                break;
            }
            Err(_) => continue, // LS+ for leafjs.> may still be in flight
        }
    }
    let ack = ack.expect("PubAck never crossed the leaf link");
    assert_eq!(ack["stream"].as_str(), Some("leafjs"));
    assert_eq!(ack["seq"].as_u64(), Some(1));

    // The hub's stream state confirms the leaf-origin capture.
    let resp = raw_request(
        &mut hub_c,
        "_INBOX.h.info",
        "h2",
        "$JS.API.STREAM.INFO.leafjs",
        b"",
    )
    .await;
    let v: serde_json::Value = serde_json::from_slice(&resp.payload).unwrap();
    assert_eq!(v["state"]["messages"].as_u64(), Some(1));

    std::fs::remove_dir_all(&store).ok();
}

/// B8: both sides configured with s2_fast — the link negotiates
/// compression (plaintext INFO#2 from the spoke, compressed INFO#2 from
/// the hub) and carries normal traffic in both directions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compression_s2_fast_both_directions() {
    let hub = spawn_leaf_node_full(CLUSTER, true, vec![], None, |o| {
        o.leaf_compression = Some("s2_fast".to_string());
    })
    .await;
    let hub_leaf = hub.leaf_port.unwrap();
    let spoke = spawn_leaf_node_full(
        "leaf-comp-spoke",
        false,
        vec![format!("nats-leaf://127.0.0.1:{}", hub_leaf)],
        None,
        |o| o.leaf_compression = Some("s2_fast".to_string()),
    )
    .await;
    wait_leaves(&hub.server, 1).await;
    // Let the LS+ interest snapshots cross the compressed link.
    tokio::time::sleep(Duration::from_millis(400)).await;

    // Spoke -> hub through the compressed stream.
    let mut hsub = Raw::connect(hub.client_port).await;
    hsub.send("SUB comp.a 1\r\n").await;
    hsub.flush().await;
    let mut spub = Raw::connect(spoke.client_port).await;
    // Interest for comp.a must propagate hub -> spoke first.
    tokio::time::sleep(Duration::from_millis(400)).await;
    spub.send_pub("comp.a", b"upstream").await;
    let m = hsub.next_msg().await;
    assert_eq!(m.subject, "comp.a");
    assert_eq!(m.payload, b"upstream");

    // Hub -> spoke.
    let mut ssub = Raw::connect(spoke.client_port).await;
    ssub.send("SUB comp.b 2\r\n").await;
    ssub.flush().await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    hsub.send_pub("comp.b", b"downstream").await;
    let m = ssub.next_msg().await;
    assert_eq!(m.subject, "comp.b");
    assert_eq!(m.payload, b"downstream");
}

/// Mixed configuration: the hub announces s2_auto but the spoke is not
/// configured — the spoke never sends INFO#2 and the link stays plain,
/// exactly like an old server talking to a compression-ready hub.
#[tokio::test]
async fn compression_mixed_off_stays_plain() {
    let hub = spawn_leaf_node_full(CLUSTER, true, vec![], None, |o| {
        o.leaf_compression = Some("s2_auto".to_string());
    })
    .await;
    let hub_leaf = hub.leaf_port.unwrap();
    let spoke = spawn_leaf_node_full(
        "leaf-plain-spoke",
        false,
        vec![format!("nats-leaf://127.0.0.1:{}", hub_leaf)],
        None,
        |_| {},
    )
    .await;
    wait_leaves(&hub.server, 1).await;
    tokio::time::sleep(Duration::from_millis(400)).await;

    let mut hsub = Raw::connect(hub.client_port).await;
    hsub.send("SUB plain.x 1\r\n").await;
    hsub.flush().await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let mut spub = Raw::connect(spoke.client_port).await;
    spub.send_pub("plain.x", b"still-works").await;
    let m = hsub.next_msg().await;
    assert_eq!(m.subject, "plain.x");
    assert_eq!(m.payload, b"still-works");
}

// ---------------------------------------------------------------------------
// B35: websocket leaf remotes (dial side) — ws:// URLs to a hub's ws
// listener, mirroring Go's leafNodeSolicitWSConnection.
// ---------------------------------------------------------------------------

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

/// A Rust spoke dials a Rust hub over ws://: the upgrade handshake (path
/// /leafnode, masked frames) carries the ordinary leaf session —
/// interest propagates and LMSG delivery works in both directions.
#[tokio::test]
async fn ws_leaf_dial_rust_to_rust() {
    let ws_port = free_port();
    let hub = spawn_leaf_node_full(CLUSTER, true, vec![], None, |o| {
        o.websocket_port = ws_port;
        o.websocket_no_tls = true;
    })
    .await;
    let spoke = spawn_leaf_node_full(
        "ws-spoke-cluster",
        false,
        vec![format!("ws://127.0.0.1:{}", ws_port)],
        None,
        |_| {},
    )
    .await;
    wait_leaves(&hub.server, 1).await;
    wait_leaves(&spoke.server, 1).await;

    // /leafz marks ws links on both sides (Go: LeafInfo `websocket`).
    let lz: serde_json::Value = serde_json::from_str(&hub.server.leafz_json(false, None)).unwrap();
    assert_eq!(lz["leafs"][0]["websocket"].as_bool(), Some(true));
    let lz: serde_json::Value =
        serde_json::from_str(&spoke.server.leafz_json(false, None)).unwrap();
    assert_eq!(lz["leafs"][0]["websocket"].as_bool(), Some(true));
    assert_eq!(lz["leafs"][0]["is_spoke"].as_bool(), Some(true));

    // Hub client subscribes, spoke client publishes -> upstream.
    let mut hsub = Raw::connect(hub.client_port).await;
    hsub.send("SUB wsup.x 1\r\n").await;
    hsub.flush().await;
    // Spoke client subscribes, hub client publishes -> downstream.
    let mut ssub = Raw::connect(spoke.client_port).await;
    ssub.send("SUB wsdown.y 2\r\n").await;
    ssub.flush().await;
    // Let the interest cross the link (LS+ both ways).
    tokio::time::sleep(Duration::from_millis(400)).await;

    let mut spub = Raw::connect(spoke.client_port).await;
    spub.send_pub("wsup.x", b"to-hub").await;
    let m = hsub.next_msg().await;
    assert_eq!(m.subject, "wsup.x");
    assert_eq!(m.payload, b"to-hub");

    let mut hpub = Raw::connect(hub.client_port).await;
    hpub.send_pub_reply("wsdown.y", "_INBOX.ws.1", b"to-spoke")
        .await;
    let m = ssub.next_msg().await;
    assert_eq!(m.subject, "wsdown.y");
    assert_eq!(m.reply.as_deref(), Some("_INBOX.ws.1"));
    assert_eq!(m.payload, b"to-spoke");
}

/// ws leaf dial offering permessage-deflate AND Nats-No-Masking: the hub
/// echoes both, so the link runs compressed with unmasked spoke frames —
/// and s2 is never layered on top even though both sides configure it
/// (Go parity: negotiateLeafCompression bails when c.ws.compress).
/// Delivery still works end to end.
#[tokio::test]
async fn ws_leaf_dial_deflate_no_masking() {
    let ws_port = free_port();
    let hub = spawn_leaf_node_full(CLUSTER, true, vec![], None, |o| {
        o.websocket_port = ws_port;
        o.websocket_no_tls = true;
        o.websocket_compression = true;
        // s2 configured too: with ws deflate negotiated the hub must
        // SUPPRESS `compression` in its leaf INFO (Go: otherwise an old
        // spoke would switch to s2 and wait forever).
        o.leaf_compression = Some("s2_auto".to_string());
    })
    .await;
    let spoke = spawn_leaf_node_full(
        "ws-c-spoke",
        false,
        vec![format!("ws://127.0.0.1:{}", ws_port)],
        None,
        |o| {
            o.leaf_ws_compression = true;
            o.leaf_ws_no_masking = true;
            o.leaf_compression = Some("s2_auto".to_string());
        },
    )
    .await;
    wait_leaves(&hub.server, 1).await;
    wait_leaves(&spoke.server, 1).await;

    // ws deflate short-circuits s2 (Go: negotiateLeafCompression
    // early-out): the configured spoke's CONNECT claims "off" and the
    // hub adopts it (Go: processLeafConnect) — /leafz shows "off" on
    // both sides, and no s2 framing is layered on the ws link.
    let lz: serde_json::Value = serde_json::from_str(&hub.server.leafz_json(false, None)).unwrap();
    assert_eq!(lz["leafs"][0]["compression"].as_str(), Some("off"));
    assert_eq!(lz["leafs"][0]["websocket"].as_bool(), Some(true));
    let lz: serde_json::Value =
        serde_json::from_str(&spoke.server.leafz_json(false, None)).unwrap();
    assert_eq!(lz["leafs"][0]["compression"].as_str(), Some("off"));

    let mut hsub = Raw::connect(hub.client_port).await;
    hsub.send("SUB wsc.x 1\r\n").await;
    hsub.flush().await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let mut spub = Raw::connect(spoke.client_port).await;
    spub.send_pub("wsc.x", b"deflated").await;
    let m = hsub.next_msg().await;
    assert_eq!(m.subject, "wsc.x");
    assert_eq!(m.payload, b"deflated");
}

/// Raw hub capturing the spoke's CONNECT to pin Go's claim state machine
/// (processLeafnodeInfo): a CONFIGURED spoke whose s2 negotiation lands
/// nowhere leaves `compress_mode` omitted (Go keeps c.leaf.compression
/// empty); an UNCONFIGURED spoke's claim mirrors the hub's INFO#1 —
/// "not supported" when the field was absent, "off" when it carried one.
async fn connect_claim_for(hub_info: &str, patch: impl FnOnce(&mut Options)) -> serde_json::Value {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let _spoke = spawn_leaf_node_full(
        "claim-spoke",
        false,
        vec![format!("nats-leaf://127.0.0.1:{}", port)],
        None,
        patch,
    )
    .await;
    let (sock, _) = l.accept().await.unwrap();
    let (rd, mut wr) = sock.into_split();
    wr.write_all(format!("INFO {}\r\n", hub_info).as_bytes())
        .await
        .unwrap();
    let mut br = BufReader::new(rd);
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(10), br.read_line(&mut line))
        .await
        .expect("spoke CONNECT timed out")
        .unwrap();
    assert!(
        line.starts_with("CONNECT "),
        "expected CONNECT, got {:?}",
        line
    );
    serde_json::from_str(line["CONNECT ".len()..].trim()).unwrap()
}

#[tokio::test]
async fn spoke_connect_compression_claims() {
    const BASE: &str =
        r#"{"server_name":"rawhub","client_id":1,"leafnode_urls":["nats-leaf://127.0.0.1:1"]}"#;
    const WITH_OFF: &str = r#"{"compression":"off","server_name":"rawhub","client_id":1,"leafnode_urls":["nats-leaf://127.0.0.1:1"]}"#;
    const WITH_S2: &str = r#"{"compression":"s2_auto","server_name":"rawhub","client_id":1,"leafnode_urls":["nats-leaf://127.0.0.1:1"]}"#;

    // Configured spoke, no s2 selected (hub silent / off): Go leaves
    // c.leaf.compression empty -> CONNECT omits compress_mode.
    let v = connect_claim_for(BASE, |o| {
        o.leaf_compression = Some("s2_auto".to_string());
    })
    .await;
    assert!(v.get("compress_mode").is_none());
    let v = connect_claim_for(WITH_OFF, |o| {
        o.leaf_compression = Some("s2_auto".to_string());
    })
    .await;
    assert!(v.get("compress_mode").is_none());

    // Unconfigured spoke (Go's else branch): the claim mirrors the hub's
    // INFO#1 — "not supported" when the field was absent, "off" when the
    // hub advertised some mode.
    let v = connect_claim_for(BASE, |_| {}).await;
    assert_eq!(v["compress_mode"].as_str(), Some("not supported"));
    let v = connect_claim_for(WITH_S2, |_| {}).await;
    assert_eq!(v["compress_mode"].as_str(), Some("off"));
}
