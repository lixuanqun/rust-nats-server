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
    for _ in 0..200 {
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
