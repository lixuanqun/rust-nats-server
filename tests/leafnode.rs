//! Integration tests for leafnode connections: a raw leaf peer against a
//! Rust hub (handshake, LS+/LS-, LMSG/HMSG, queue guidance, rejection
//! rules, loop detection) plus a Rust-leaf -> Rust-hub solicit path with
//! real clients on both in-process servers.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use rust_nats_server::leaf::{
    accept_leaves, dial_loop, normalize_leaf_url, LeafCommand, LeafParser,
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
    let cl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_port = cl.local_addr().unwrap().port();

    let (leaf_listener, lport) = if want_leaf {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = l.local_addr().unwrap().port();
        (Some(l), Some(p))
    } else {
        (None, None)
    };

    let opts = Options {
        cluster_name: cluster.to_string(),
        leaf_listen: lport,
        leaf_remotes,
        ..Default::default()
    };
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
    for url in &server.opts.leaf_remotes {
        let addr = normalize_leaf_url(url).unwrap();
        let s = Arc::clone(&server);
        tokio::spawn(async move {
            dial_loop(s, addr).await;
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
        w.write_all(format!("CONNECT {}\r\n", connect_json).as_bytes())
            .await
            .unwrap();
        w.flush().await.unwrap();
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
