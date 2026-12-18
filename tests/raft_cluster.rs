//! Cross-server raft tests: three clustered rust-nats-servers running one
//! raft group over the NATS-subject transport ($RNS.RAFT.* riding the
//! route fabric). Proves election, replication and failover work through
//! real socket routing — not just in-process shortcuts.

use std::sync::Arc;
use std::time::Duration;

use rust_nats_server::jetstream::raft::{
    init_membership, register_raft_node, spawn_raft_node, wait_leader, wait_new_leader, JsRequest,
    RaftNode,
};
use rust_nats_server::route::{accept_routes, dial_loop, normalize_url};
use rust_nats_server::server::Server;
use rust_nats_server::Options;
use std::collections::BTreeSet;
use tokio::net::TcpListener;

const CLUSTER: &str = "raft-test-cluster";
const GROUP: &str = "testgroup";

struct Node {
    server: Arc<Server>,
    #[allow(dead_code)]
    client_port: u16,
}

/// Spawn a node with a PRE-BOUND cluster listener (so the full mesh can be
/// wired before any node starts) and an explicit route list.
async fn spawn_node_with(
    cluster_name: &str,
    cluster_listener: Option<TcpListener>,
    routes: Vec<String>,
) -> Node {
    let cl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_port = cl.local_addr().unwrap().port();
    let cport = cluster_listener
        .as_ref()
        .map(|l| l.local_addr().unwrap().port());
    let opts = Options {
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
    Node {
        server,
        client_port,
    }
}

async fn wait_full_mesh(nodes: &[Node]) {
    for _ in 0..900 {
        if nodes
            .iter()
            .all(|n| n.server.num_routes() == nodes.len() - 1)
        {
            // Give the raft RPC interest (RS+) a moment to propagate.
            tokio::time::sleep(Duration::from_millis(300)).await;
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "route mesh never formed: {:?}",
        nodes
            .iter()
            .map(|n| n.server.num_routes())
            .collect::<Vec<_>>()
    );
}

/// Spawn three servers in a FULL route mesh (raft RPCs are never relayed,
/// so every pair must be directly connected), each hosting raft node
/// `id` of `GROUP`.
async fn spawn_raft_cluster() -> (Vec<Node>, Vec<RaftNode>) {
    // Pre-bind cluster listeners so all three route lists are known upfront.
    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a1 = format!("127.0.0.1:{}", l1.local_addr().unwrap().port());
    let a2 = format!("127.0.0.1:{}", l2.local_addr().unwrap().port());
    let a3 = format!("127.0.0.1:{}", l3.local_addr().unwrap().port());

    let n1 = spawn_node_with(CLUSTER, Some(l1), vec![a2.clone(), a3.clone()]).await;
    let n2 = spawn_node_with(CLUSTER, Some(l2), vec![a1.clone(), a3.clone()]).await;
    let n3 = spawn_node_with(CLUSTER, Some(l3), vec![a1, a2]).await;
    let nodes = vec![n1, n2, n3];
    wait_full_mesh(&nodes).await;

    let mut raft_nodes = Vec::new();
    for (idx, n) in nodes.iter().enumerate() {
        let id = (idx + 1) as u64;
        let rn = spawn_raft_node(
            Arc::clone(&n.server),
            GROUP.to_string(),
            id,
            rust_nats_server::jetstream::raft::test_config(),
        )
        .await;
        register_raft_node(&n.server, GROUP, id, rn.raft.clone());
        raft_nodes.push(rn);
    }
    // Raft RPC interest needs a beat to cross the fresh routes.
    tokio::time::sleep(Duration::from_millis(400)).await;
    (nodes, raft_nodes)
}

fn append_req(body: &[u8]) -> JsRequest {
    JsRequest::AppendMsg {
        stream: "s".to_string(),
        subject: "s.x".to_string(),
        hdrs: Vec::new(),
        body: body.to_vec(),
        ts_ns: 1,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn raft_over_nats_elects_and_replicates() {
    let (_nodes, raft_nodes) = spawn_raft_cluster().await;
    init_membership(&raft_nodes[0].raft, BTreeSet::from([1, 2, 3]))
        .await
        .unwrap();

    let leader_id = wait_leader(&raft_nodes, Duration::from_secs(20))
        .await
        .expect("no leader over NATS transport");
    let leader = raft_nodes.iter().find(|n| n.id == leader_id).unwrap();

    for i in 1..=5u64 {
        let resp = leader
            .raft
            .client_write(append_req(format!("m{}", i).as_bytes()))
            .await
            .expect("client_write over NATS transport");
        assert_eq!(resp.data.seq, i);
    }

    // All three state machines converge — entries crossed real sockets.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let counts: Vec<u64> = futures::future::join_all(
            raft_nodes
                .iter()
                .map(|n| async { n.sm.data().await.applied_count }),
        )
        .await;
        if counts.iter().all(|c| *c == 5) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "raft replicas did not converge over NATS: {:?}",
            counts
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    for n in &raft_nodes {
        n.raft.shutdown().await.ok();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn raft_over_nats_survives_leader_shutdown() {
    let (_nodes, raft_nodes) = spawn_raft_cluster().await;
    init_membership(&raft_nodes[0].raft, BTreeSet::from([1, 2, 3]))
        .await
        .unwrap();
    let l1 = wait_leader(&raft_nodes, Duration::from_secs(20))
        .await
        .expect("no initial leader");
    {
        let leader = raft_nodes.iter().find(|n| n.id == l1).unwrap();
        leader
            .raft
            .client_write(append_req(b"before"))
            .await
            .unwrap();
        leader.raft.shutdown().await.ok();
    }

    let survivors: Vec<&RaftNode> = raft_nodes.iter().filter(|n| n.id != l1).collect();
    let l2 = wait_new_leader(&survivors, l1, Duration::from_secs(25))
        .await
        .expect("no failover leader over NATS transport");
    let leader2 = survivors.iter().find(|n| n.id == l2).unwrap();
    let resp = leader2
        .raft
        .client_write(append_req(b"after"))
        .await
        .expect("write on failover leader");
    assert!(resp.data.seq >= 2, "sequence must not rewind: {:?}", resp);

    for n in &survivors {
        n.raft.shutdown().await.ok();
    }
}

// ---------------------------------------------------------------------------
// Replicated streams end to end (Phase B2b): R3 stream over three JS nodes
// ---------------------------------------------------------------------------

use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

fn js_tmpdir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("rns-r3-{}-{}-{}", tag, std::process::id(), nanos))
}

struct JsNode {
    server: Arc<Server>,
    client_port: u16,
    dir: PathBuf,
}

/// Spawn a JetStream-enabled node with a pre-bound cluster listener.
async fn spawn_js_node_with(
    cluster_name: &str,
    cluster_listener: Option<TcpListener>,
    routes: Vec<String>,
    dir: PathBuf,
) -> JsNode {
    let cl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_port = cl.local_addr().unwrap().port();
    let cport = cluster_listener
        .as_ref()
        .map(|l| l.local_addr().unwrap().port());
    let opts = Options {
        jetstream: true,
        store_dir: dir.to_string_lossy().to_string(),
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
    let s = Arc::clone(&server);
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_millis(200));
        loop {
            t.tick().await;
            if let Some(js) = &s.js {
                js.timer_tick(&s);
            }
        }
    });
    JsNode {
        server,
        client_port,
        dir,
    }
}

/// Minimal raw NATS client with JSON request/reply.
struct Raw {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
    inbox_n: u64,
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

    /// Request with a JSON-ish payload; returns the parsed reply.
    async fn request(&mut self, subject: &str, payload: &[u8]) -> serde_json::Value {
        self.inbox_n += 1;
        let inbox = format!("_INBOX.r3.{}", self.inbox_n);
        let sid = format!("ib{}", self.inbox_n);
        self.send(&format!("SUB {} {}\r\n", inbox, sid)).await;
        let head = format!("PUB {} {} {}\r\n", subject, inbox, payload.len());
        self.w.write_all(head.as_bytes()).await.unwrap();
        self.w.write_all(payload).await.unwrap();
        self.w.write_all(b"\r\n").await.unwrap();
        self.w.flush().await.unwrap();
        // Wait for the MSG frame.
        loop {
            let mut line = String::new();
            tokio::time::timeout(Duration::from_secs(10), self.r.read_line(&mut line))
                .await
                .expect("request timed out")
                .unwrap();
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.first().copied() == Some("MSG") && parts.len() >= 4 {
                let nbytes: usize = parts[parts.len() - 1].parse().unwrap();
                let mut body = vec![0u8; nbytes + 2];
                self.r.read_exact(&mut body).await.unwrap();
                body.truncate(nbytes);
                self.send(&format!("UNSUB {}\r\n", sid)).await;
                return serde_json::from_slice(&body).unwrap_or(serde_json::json!({
                    "raw": String::from_utf8_lossy(&body)
                }));
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_stream_replicates_via_raft() {
    // Three JS-enabled servers in a full route mesh.
    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a1 = format!("127.0.0.1:{}", l1.local_addr().unwrap().port());
    let a2 = format!("127.0.0.1:{}", l2.local_addr().unwrap().port());
    let a3 = format!("127.0.0.1:{}", l3.local_addr().unwrap().port());
    let d1 = js_tmpdir("n1");
    let d2 = js_tmpdir("n2");
    let d3 = js_tmpdir("n3");

    let n1 = spawn_js_node_with(CLUSTER, Some(l1), vec![a2.clone(), a3.clone()], d1.clone()).await;
    let n2 = spawn_js_node_with(CLUSTER, Some(l2), vec![a1.clone(), a3.clone()], d2.clone()).await;
    let n3 = spawn_js_node_with(CLUSTER, Some(l3), vec![a1, a2], d3.clone()).await;
    let nodes = [&n1, &n2, &n3];
    for _ in 0..900 {
        if nodes.iter().all(|n| n.server.num_routes() == 2) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        nodes.iter().all(|n| n.server.num_routes() == 2),
        "mesh not formed"
    );
    // Let $RNS.RAFT.NODE.* sentinels converge so membership picks all 3.
    tokio::time::sleep(Duration::from_millis(800)).await;

    // Create an R3 stream on node 1.
    let mut c1 = Raw::connect(n1.client_port).await;
    let v = c1
        .request(
            "$JS.API.STREAM.CREATE.r3s",
            br#"{"name":"r3s","subjects":["r3s.>"],"num_replicas":3}"#,
        )
        .await;
    assert_eq!(v["config"]["num_replicas"].as_u64(), Some(3), "{:?}", v);

    // Wait for the raft group to elect a leader (visible via INFO cluster).
    let mut leader_seen = false;
    for _ in 0..100 {
        let v = c1.request("$JS.API.STREAM.INFO.r3s", b"").await;
        if !v["cluster"]["leader"].is_null() {
            leader_seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(leader_seen, "R3 group never elected a leader");

    // Publish from node 2 with a PubAck: the write must commit via raft
    // (leader may be any node; the publish is forwarded and acked after
    // majority commit).
    let mut c2 = Raw::connect(n2.client_port).await;
    for i in 1..=3u64 {
        let mut ack = serde_json::json!({});
        for _ in 0..10 {
            c2.send(&format!("SUB _INBOX.pub.{} p{}\r\n", i, i)).await;
            let body = format!("m{}", i);
            c2.send(&format!(
                "PUB r3s.x _INBOX.pub.{} {}\r\n{}\r\n",
                i,
                body.len(),
                body
            ))
            .await;
            // Read frames until the PubAck MSG arrives.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
            loop {
                let mut line = String::new();
                tokio::time::timeout(
                    deadline.saturating_duration_since(tokio::time::Instant::now()),
                    c2.r.read_line(&mut line),
                )
                .await
                .expect("puback timed out")
                .unwrap();
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.first().copied() == Some("MSG") && parts.len() >= 4 {
                    let nbytes: usize = parts[parts.len() - 1].parse().unwrap();
                    let mut buf = vec![0u8; nbytes + 2];
                    c2.r.read_exact(&mut buf).await.unwrap();
                    buf.truncate(nbytes);
                    ack = serde_json::from_slice(&buf).unwrap();
                    break;
                }
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
            }
            if ack.get("seq").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        assert_eq!(ack["stream"].as_str(), Some("r3s"), "puback: {:?}", ack);
        assert_eq!(ack["seq"].as_u64(), Some(i), "puback: {:?}", ack);
    }

    // Every replica's store converged to 3 messages.
    for n in &nodes {
        let mut c = Raw::connect(n.client_port).await;
        let mut count = 0u64;
        for _ in 0..100 {
            let v = c.request("$JS.API.STREAM.INFO.r3s", b"").await;
            count = v["state"]["messages"].as_u64().unwrap_or(0);
            if count == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_eq!(count, 3, "replica {:?} did not converge", n.dir);
    }

    std::fs::remove_dir_all(&d1).ok();
    std::fs::remove_dir_all(&d2).ok();
    std::fs::remove_dir_all(&d3).ok();
}

/// B4: durable consumers of R>1 streams replicate through the stream's
/// raft group — created on one node, visible (and pullable) on ALL
/// members, deletes propagate, and an invalid config's error travels
/// back through the leader's apply hook.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_consumer_replicates_via_raft() {
    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a1 = format!("127.0.0.1:{}", l1.local_addr().unwrap().port());
    let a2 = format!("127.0.0.1:{}", l2.local_addr().unwrap().port());
    let a3 = format!("127.0.0.1:{}", l3.local_addr().unwrap().port());
    let d1 = js_tmpdir("c1");
    let d2 = js_tmpdir("c2");
    let d3 = js_tmpdir("c3");

    let n1 = spawn_js_node_with(CLUSTER, Some(l1), vec![a2.clone(), a3.clone()], d1.clone()).await;
    let n2 = spawn_js_node_with(CLUSTER, Some(l2), vec![a1.clone(), a3.clone()], d2.clone()).await;
    let n3 = spawn_js_node_with(CLUSTER, Some(l3), vec![a1, a2], d3.clone()).await;
    let nodes = [&n1, &n2, &n3];
    for _ in 0..900 {
        if nodes.iter().all(|n| n.server.num_routes() == 2) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        nodes.iter().all(|n| n.server.num_routes() == 2),
        "mesh not formed"
    );
    tokio::time::sleep(Duration::from_millis(800)).await;

    let mut c1 = Raw::connect(n1.client_port).await;
    let v = c1
        .request(
            "$JS.API.STREAM.CREATE.r3c",
            br#"{"name":"r3c","subjects":["r3c.>"],"num_replicas":3}"#,
        )
        .await;
    assert_eq!(v["config"]["num_replicas"].as_u64(), Some(3), "{:?}", v);
    for _ in 0..100 {
        if !c1.request("$JS.API.STREAM.INFO.r3c", b"").await["cluster"]["leader"].is_null() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // Durable pull consumer created through NODE 2 (leader may be any
    // node: the op rides $RNS.JS.CAPI to the leader, commits, and the
    // reply is routed home by interest — the PubAck pattern).
    let mut c2 = Raw::connect(n2.client_port).await;
    let v = c2
        .request(
            "$JS.API.CONSUMER.CREATE.r3c.dc",
            br#"{"config":{"durable_name":"dc","ack_policy":"explicit"}}"#,
        )
        .await;
    assert_eq!(
        v["type"].as_str(),
        Some("io.nats.jetstream.api.v1.consumer_create_response"),
        "{:?}",
        v
    );
    assert_eq!(v["name"].as_str(), Some("dc"), "{:?}", v);

    // Replicated: EVERY member answers CONSUMER.INFO from local state.
    for n in &nodes {
        let mut c = Raw::connect(n.client_port).await;
        let mut ok = false;
        for _ in 0..50 {
            let v = c.request("$JS.API.CONSUMER.INFO.r3c.dc", b"").await;
            if v["name"].as_str() == Some("dc") {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(ok, "consumer never appeared on {:?}", n.dir);
    }

    // Idempotent re-create returns the same info without a new proposal.
    let v = c2
        .request(
            "$JS.API.CONSUMER.CREATE.r3c.dc",
            br#"{"config":{"durable_name":"dc","ack_policy":"explicit"}}"#,
        )
        .await;
    assert_eq!(v["name"].as_str(), Some("dc"), "{:?}", v);

    // An invalid config fails inside the apply hook on every replica; the
    // leader relays the rendered JsError back to the requester.
    let v = c2
        .request(
            "$JS.API.CONSUMER.CREATE.r3c",
            br#"{"config":{"durable_name":"bad.name"}}"#,
        )
        .await;
    assert_eq!(v["error"]["err_code"].as_u64(), Some(10013), "{:?}", v);

    // Two committed messages, then a pull on NODE 3 (not the creator):
    // the replicated consumer serves from node 3's own store copy.
    let mut c3 = Raw::connect(n3.client_port).await;
    for i in 1..=2u64 {
        let mut ack = serde_json::json!({});
        for _ in 0..10 {
            c3.send(&format!("SUB _INBOX.cp.{} q{}\r\n", i, i)).await;
            let body = format!(r#"{{"k":{}}}"#, i);
            c3.send(&format!(
                "PUB r3c.x _INBOX.cp.{} {}\r\n{}\r\n",
                i,
                body.len(),
                body
            ))
            .await;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
            loop {
                let mut line = String::new();
                tokio::time::timeout(
                    deadline.saturating_duration_since(tokio::time::Instant::now()),
                    c3.r.read_line(&mut line),
                )
                .await
                .expect("puback timed out")
                .unwrap();
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.first().copied() == Some("MSG") && parts.len() >= 4 {
                    let nbytes: usize = parts[parts.len() - 1].parse().unwrap();
                    let mut buf = vec![0u8; nbytes + 2];
                    c3.r.read_exact(&mut buf).await.unwrap();
                    buf.truncate(nbytes);
                    ack = serde_json::from_slice(&buf).unwrap();
                    break;
                }
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
            }
            if ack.get("seq").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        assert_eq!(ack["seq"].as_u64(), Some(i), "puback: {:?}", ack);
    }
    let v = c3
        .request("$JS.API.CONSUMER.MSG.NEXT.r3c.dc", br#"{"batch":1}"#)
        .await;
    assert_eq!(v["k"].as_u64(), Some(1), "pull on non-creator: {:?}", v);

    // Delete through node 1 disappears everywhere.
    let v = c1.request("$JS.API.CONSUMER.DELETE.r3c.dc", b"").await;
    assert_eq!(v["success"].as_bool(), Some(true), "{:?}", v);
    for n in &nodes {
        let mut c = Raw::connect(n.client_port).await;
        let mut gone = false;
        for _ in 0..50 {
            let v = c.request("$JS.API.CONSUMER.INFO.r3c.dc", b"").await;
            if v["error"]["err_code"].as_u64() == Some(10014) {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(gone, "consumer delete never reached {:?}", n.dir);
    }

    std::fs::remove_dir_all(&d1).ok();
    std::fs::remove_dir_all(&d2).ok();
    std::fs::remove_dir_all(&d3).ok();
}

/// A cluster LARGER than num_replicas leaves some JS nodes outside the
/// group. CONSUMER.CREATE issued on such a non-member node must still
/// succeed: the op interest-routes to the members, the leader proposes
/// it, and the reply routes home to the non-member's client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_consumer_create_via_non_member_node() {
    // Four-node full mesh; the R3 stream's members are 3 of the 4.
    let listeners: Vec<TcpListener> = bind_listeners(4).await;
    let addrs: Vec<String> = listeners
        .iter()
        .map(|l| format!("127.0.0.1:{}", l.local_addr().unwrap().port()))
        .collect();
    let dirs: Vec<PathBuf> = (1..=4).map(|i| js_tmpdir(&format!("nm{}", i))).collect();

    let mut nodes = Vec::new();
    for (i, l) in listeners.into_iter().enumerate() {
        let routes: Vec<String> = addrs
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, a)| a.clone())
            .collect();
        nodes.push(spawn_js_node_with(CLUSTER, Some(l), routes, dirs[i].clone()).await);
    }
    for _ in 0..900 {
        if nodes.iter().all(|n| n.server.num_routes() == 3) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        nodes.iter().all(|n| n.server.num_routes() == 3),
        "4-node mesh not formed"
    );
    tokio::time::sleep(Duration::from_millis(1200)).await;

    let mut c1 = Raw::connect(nodes[0].client_port).await;
    let v = c1
        .request(
            "$JS.API.STREAM.CREATE.r3n",
            br#"{"name":"r3n","subjects":["r3n.>"],"num_replicas":3}"#,
        )
        .await;
    assert_eq!(v["config"]["num_replicas"].as_u64(), Some(3), "{:?}", v);
    let members: Vec<u64> = v["config"]["raft_members"]
        .as_array()
        .map(|a| a.iter().filter_map(|m| m.as_u64()).collect())
        .unwrap_or_default();
    assert_eq!(members.len(), 3, "members: {:?}", v);

    // Find the node OUTSIDE the member set.
    let outsider = nodes
        .iter()
        .find(|n| !members.contains(&n.server.raft_node_id))
        .expect("expected one non-member node");
    let mut co = Raw::connect(outsider.client_port).await;

    for _ in 0..100 {
        if !c1.request("$JS.API.STREAM.INFO.r3n", b"").await["cluster"]["leader"].is_null() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // Create through the non-member: forwarded, committed, answered.
    let v = co
        .request(
            "$JS.API.CONSUMER.CREATE.r3n.dc",
            br#"{"config":{"durable_name":"dc","ack_policy":"explicit"}}"#,
        )
        .await;
    assert_eq!(
        v["type"].as_str(),
        Some("io.nats.jetstream.api.v1.consumer_create_response"),
        "create via non-member: {:?}",
        v
    );

    // Every MEMBER replica has it.
    for n in nodes
        .iter()
        .filter(|n| members.contains(&n.server.raft_node_id))
    {
        let mut c = Raw::connect(n.client_port).await;
        let mut ok = false;
        for _ in 0..50 {
            let v = c.request("$JS.API.CONSUMER.INFO.r3n.dc", b"").await;
            if v["name"].as_str() == Some("dc") {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(ok, "consumer never appeared on member {:?}", n.dir);
    }

    // Delete through the non-member too.
    let v = co.request("$JS.API.CONSUMER.DELETE.r3n.dc", b"").await;
    assert_eq!(v["success"].as_bool(), Some(true), "delete: {:?}", v);

    for d in &dirs {
        std::fs::remove_dir_all(d).ok();
    }
}

/// Bind `n` ephemeral listeners (helper keeps the test readable).
async fn bind_listeners(n: usize) -> Vec<TcpListener> {
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(TcpListener::bind("127.0.0.1:0").await.unwrap());
    }
    v
}

/// Publish with a commit-confirmed PubAck (retry covers leader failover).
async fn publish_acked(c: &mut Raw, subject: &str, body: &str, expect_seq: u64) {
    for _ in 0..15 {
        c.inbox_n += 1;
        let inbox = format!("_INBOX.pa.{}", c.inbox_n);
        c.send(&format!("SUB {} pa{}\r\n", inbox, c.inbox_n)).await;
        c.send(&format!(
            "PUB {} {} {}\r\n{}\r\n",
            subject,
            inbox,
            body.len(),
            body
        ))
        .await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        let mut ack = serde_json::json!({});
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let mut line = String::new();
            match tokio::time::timeout(deadline - now, c.r.read_line(&mut line)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(_)) => {}
                _ => break,
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.first().copied() == Some("MSG") && parts.len() >= 4 {
                let nbytes: usize = parts[parts.len() - 1].parse().unwrap();
                let mut buf = vec![0u8; nbytes + 2];
                c.r.read_exact(&mut buf).await.unwrap();
                buf.truncate(nbytes);
                ack = serde_json::from_slice(&buf).unwrap_or(serde_json::json!({}));
                break;
            }
        }
        if ack.get("seq").and_then(|v| v.as_u64()) == Some(expect_seq) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    panic!("no PubAck with seq {} for {}", expect_seq, subject);
}

/// One batch-1 pull from a durable consumer; returns the delivered MSG's
/// (subject, reply, payload) or None on timeout. The reply is the $JS.ACK
/// token used to settle the message.
async fn pull_one(
    c: &mut Raw,
    consumer_subject: &str,
    timeout: Duration,
) -> Option<(String, Option<String>, Vec<u8>)> {
    c.inbox_n += 1;
    let inbox = format!("_INBOX.pl.{}", c.inbox_n);
    let sid = format!("pl{}", c.inbox_n);
    c.send(&format!("SUB {} {}\r\n", inbox, sid)).await;
    let body = br#"{"batch":1}"#;
    c.send(&format!(
        "PUB {} {} {}\r\n",
        consumer_subject,
        inbox,
        body.len()
    ))
    .await;
    c.w.write_all(body).await.unwrap();
    c.w.write_all(b"\r\n").await.unwrap();
    c.w.flush().await.unwrap();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return None;
        }
        let mut line = String::new();
        match tokio::time::timeout(deadline - now, c.r.read_line(&mut line)).await {
            Ok(Ok(0)) => return None,
            Ok(Ok(_)) => {}
            _ => return None,
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.first().copied() == Some("MSG") && parts.len() >= 4 {
            // MSG <subject> <sid> [<reply>] <len>
            let (subject, reply, len) = if parts.len() == 5 {
                (parts[1], Some(parts[3]), parts[4])
            } else {
                (parts[1], None, parts[3])
            };
            let nbytes: usize = len.parse().unwrap();
            let mut buf = vec![0u8; nbytes + 2];
            c.r.read_exact(&mut buf).await.unwrap();
            buf.truncate(nbytes);
            return Some((subject.to_string(), reply.map(String::from), buf));
        }
        // Status frames (408/404) and anything else: keep reading.
    }
}

/// B5: settled acks replicate through the R>1 stream's raft group. A
/// message delivered by node A and acked on node B must NOT be
/// redelivered by A when its ack_wait expires — without replication the
/// redelivery (phase 1 of pull fulfillment) wins over the backlog.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_ack_replicated_across_nodes() {
    let listeners = bind_listeners(3).await;
    let addrs: Vec<String> = listeners
        .iter()
        .map(|l| format!("127.0.0.1:{}", l.local_addr().unwrap().port()))
        .collect();
    let dirs: Vec<PathBuf> = (1..=3).map(|i| js_tmpdir(&format!("ack{}", i))).collect();
    let mut nodes = Vec::new();
    for (i, l) in listeners.into_iter().enumerate() {
        let routes: Vec<String> = addrs
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, a)| a.clone())
            .collect();
        nodes.push(spawn_js_node_with(CLUSTER, Some(l), routes, dirs[i].clone()).await);
    }
    for _ in 0..900 {
        if nodes.iter().all(|n| n.server.num_routes() == 2) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        nodes.iter().all(|n| n.server.num_routes() == 2),
        "mesh not formed"
    );
    tokio::time::sleep(Duration::from_millis(800)).await;

    let mut c1 = Raw::connect(nodes[0].client_port).await;
    let v = c1
        .request(
            "$JS.API.STREAM.CREATE.r3a",
            br#"{"name":"r3a","subjects":["r3a.>"],"num_replicas":3}"#,
        )
        .await;
    assert_eq!(v["config"]["num_replicas"].as_u64(), Some(3), "{:?}", v);
    // The group must be up (leader elected) before consumer ops can be
    // replicated — otherwise the intercept answers a retryable 503.
    for _ in 0..100 {
        if !c1.request("$JS.API.STREAM.INFO.r3a", b"").await["cluster"]["leader"].is_null() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // Short ack_wait (2s): an unacked delivery becomes redeliverable fast,
    // which is exactly what makes the cross-node ack observable.
    let v = c1
        .request(
            "$JS.API.CONSUMER.CREATE.r3a.ackc",
            br#"{"config":{"durable_name":"ackc","ack_policy":"explicit","ack_wait":2000000000}}"#,
        )
        .await;
    assert_eq!(
        v["type"].as_str(),
        Some("io.nats.jetstream.api.v1.consumer_create_response"),
        "{:?}",
        v
    );
    // The consumer must exist on every member before pulling.
    for n in &nodes {
        let mut c = Raw::connect(n.client_port).await;
        for _ in 0..50 {
            if c.request("$JS.API.CONSUMER.INFO.r3a.ackc", b"").await["name"].as_str()
                == Some("ackc")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    publish_acked(&mut c1, "r3a.x", "m1", 1).await;
    publish_acked(&mut c1, "r3a.x", "m2", 2).await;

    // Deliver m1 from node A (nodes[0]).
    let mut ca = Raw::connect(nodes[0].client_port).await;
    let (subj, ack_reply, payload) = pull_one(
        &mut ca,
        "$JS.API.CONSUMER.MSG.NEXT.r3a.ackc",
        Duration::from_secs(5),
    )
    .await
    .expect("first pull delivered nothing");
    assert_eq!(subj, "r3a.x");
    assert_eq!(payload, b"m1");
    let ack_reply = ack_reply.expect("delivery carries a $JS.ACK reply");
    assert!(ack_reply.starts_with("$JS.ACK.r3a.ackc."), "{}", ack_reply);

    // Settle it on NODE B (nodes[1]) — a member that never delivered it.
    let mut cb = Raw::connect(nodes[1].client_port).await;
    cb.send(&format!("PUB {} 0\r\n\r\n", ack_reply)).await;

    // Outlive ack_wait on node A: without replication, seq 1 is now due
    // for redelivery there and phase 1 of fulfillment would offer it
    // before the backlog.
    tokio::time::sleep(Duration::from_millis(2600)).await;

    let (subj2, _, payload2) = pull_one(
        &mut ca,
        "$JS.API.CONSUMER.MSG.NEXT.r3a.ackc",
        Duration::from_secs(5),
    )
    .await
    .expect("second pull delivered nothing");
    assert_eq!(subj2, "r3a.x");
    assert_eq!(
        String::from_utf8_lossy(&payload2),
        "m2",
        "cross-node ack did not replicate: node A redelivered the acked m1"
    );

    for d in &dirs {
        std::fs::remove_dir_all(d).ok();
    }
}
