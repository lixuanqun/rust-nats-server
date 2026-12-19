//! Integration tests for route clustering: two in-process servers forming
//! a full mesh, clients on each side, cross-server routing.

use std::time::Duration;

use rust_nats_server::opts::UserCred;
use rust_nats_server::route::{accept_routes, dial_loop, dial_loop_account, normalize_url};
use rust_nats_server::server::Server;
use rust_nats_server::Options;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const CLUSTER: &str = "test-cluster";

struct Node {
    server: Arc<Server>,
    client_port: u16,
    cluster_port: Option<u16>,
}

/// Spawn a server node. `cluster_port: Some(0)` picks a free port;
/// `routes` are dialed in the background with automatic retry.
async fn spawn_node(cluster_name: &str, want_cluster: bool, routes: Vec<String>) -> Node {
    spawn_node_tls(cluster_name, want_cluster, routes, None).await
}

/// Like `spawn_node`, with optional (cert, key, ca) PEM paths enabling
/// cluster TLS on both the route listener and the dialer. `ca: Some`
/// turns on mutual certificate validation (Go's ca_file behavior).
async fn spawn_node_tls(
    cluster_name: &str,
    want_cluster: bool,
    routes: Vec<String>,
    cluster_tls: Option<(String, String, Option<String>)>,
) -> Node {
    spawn_node_full(cluster_name, want_cluster, routes, cluster_tls, |_| {}).await
}

/// Full-control spawner: `patch` tweaks the Options (compression etc.)
/// before the server is built.
async fn spawn_node_full(
    cluster_name: &str,
    want_cluster: bool,
    routes: Vec<String>,
    cluster_tls: Option<(String, String, Option<String>)>,
    patch: impl FnOnce(&mut Options),
) -> Node {
    let cl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_port = cl.local_addr().unwrap().port();

    let (cluster_listener, cport) = if want_cluster {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = l.local_addr().unwrap().port();
        (Some(l), Some(p))
    } else {
        (None, None)
    };

    let mut opts = Options {
        cluster_port: cport,
        cluster_name: cluster_name.to_string(),
        cluster_tls_cert: cluster_tls.as_ref().map(|(c, _, _)| c.clone()),
        cluster_tls_key: cluster_tls.as_ref().map(|(_, k, _)| k.clone()),
        cluster_tls_ca: cluster_tls.as_ref().and_then(|(_, _, ca)| ca.clone()),
        routes,
        ..Default::default()
    };
    patch(&mut opts);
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
    // Dedicated per-account dials (Go's solicitRoutes second pass), same
    // as route::start does for the binary.
    for acc in &server.opts.cluster_pinned_accounts {
        for url in &server.opts.routes {
            let addr = normalize_url(url).unwrap();
            let s = Arc::clone(&server);
            let acc = acc.clone();
            tokio::spawn(async move {
                dial_loop_account(s, addr, acc).await;
            });
        }
    }
    Node {
        server,
        client_port,
        cluster_port: cport,
    }
}

async fn wait_routes(a: &Server, b: &Server) {
    for _ in 0..100 {
        if a.num_routes() == 1 && b.num_routes() == 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "route did not establish: a={} b={}",
        a.num_routes(),
        b.num_routes()
    );
}

/// Compact raw NATS client.
struct Raw {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
}

#[derive(Debug)]
struct Msg {
    subject: String,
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
                    let (subject, nbytes) = match parts.len() {
                        4 => (parts[1].to_string(), parts[3].parse::<usize>().unwrap()),
                        5 => (parts[1].to_string(), parts[4].parse::<usize>().unwrap()),
                        _ => panic!("malformed MSG: {}", line),
                    };
                    let mut payload = vec![0u8; nbytes + 2];
                    self.r.read_exact(&mut payload).await.unwrap();
                    payload.truncate(nbytes);
                    return Msg {
                        subject,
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
                        headers: Some(buf[..hdrlen].to_vec()),
                        payload: buf[hdrlen..].to_vec(),
                    };
                }
                _ => continue,
            }
        }
    }

    async fn next_msg_timeout(&mut self, d: Duration) -> Option<Msg> {
        tokio::time::timeout(d, self.next_msg()).await.ok()
    }
}

#[tokio::test]
async fn cross_server_pubsub_both_directions() {
    let a = spawn_node(CLUSTER, true, vec![]).await;
    let b = spawn_node(
        CLUSTER,
        false,
        vec![format!("127.0.0.1:{}", a.cluster_port.unwrap())],
    )
    .await;
    wait_routes(&a.server, &b.server).await;

    // A subscribes, B publishes.
    let mut sub_a = Raw::connect(a.client_port).await;
    let mut pub_b = Raw::connect(b.client_port).await;
    sub_a.send("SUB cross.test 1\r\n").await;
    sub_a.flush().await;
    pub_b.send_pub("cross.test", b"b-to-a").await;
    let m = sub_a.next_msg().await;
    assert_eq!(m.subject, "cross.test");
    assert_eq!(m.payload, b"b-to-a");

    // B subscribes, A publishes.
    let mut sub_b = Raw::connect(b.client_port).await;
    let mut pub_a = Raw::connect(a.client_port).await;
    sub_b.send("SUB back.test 1\r\n").await;
    sub_b.flush().await;
    pub_a.send_pub("back.test", b"a-to-b").await;
    let m = sub_b.next_msg().await;
    assert_eq!(m.payload, b"a-to-b");
}

#[tokio::test]
async fn cross_server_wildcards() {
    let a = spawn_node(CLUSTER, true, vec![]).await;
    let b = spawn_node(
        CLUSTER,
        false,
        vec![format!("127.0.0.1:{}", a.cluster_port.unwrap())],
    )
    .await;
    wait_routes(&a.server, &b.server).await;

    let mut sub_a = Raw::connect(a.client_port).await;
    let mut pub_b = Raw::connect(b.client_port).await;
    sub_a.send("SUB x.*.z 1\r\n").await;
    sub_a.send("SUB y.> 2\r\n").await;
    sub_a.flush().await;

    pub_b.send_pub("x.mid.z", b"1").await;
    pub_b.send_pub("y.deep.deeper", b"2").await;
    pub_b.send_pub("nomatch.any", b"3").await;

    let m1 = sub_a.next_msg().await;
    assert_eq!(m1.subject, "x.mid.z");
    let m2 = sub_a.next_msg().await;
    assert_eq!(m2.subject, "y.deep.deeper");
    assert!(
        sub_a
            .next_msg_timeout(Duration::from_millis(300))
            .await
            .is_none(),
        "wildcard interest must not over-match across the route"
    );
}

#[tokio::test]
async fn queue_group_across_route() {
    let a = spawn_node(CLUSTER, true, vec![]).await;
    let b = spawn_node(
        CLUSTER,
        false,
        vec![format!("127.0.0.1:{}", a.cluster_port.unwrap())],
    )
    .await;
    wait_routes(&a.server, &b.server).await;

    // Two queue-group members on A, publisher on B.
    let mut q1 = Raw::connect(a.client_port).await;
    let mut q2 = Raw::connect(a.client_port).await;
    let mut pub_b = Raw::connect(b.client_port).await;
    q1.send("SUB tasks workers 1\r\n").await;
    q2.send("SUB tasks workers 2\r\n").await;
    q1.flush().await;
    q2.flush().await;

    const N: usize = 10;
    for i in 0..N {
        pub_b.send_pub("tasks", format!("{}", i).as_bytes()).await;
    }

    let t = Duration::from_millis(200);
    let mut c1 = 0;
    let mut c2 = 0;
    while q1.next_msg_timeout(t).await.is_some() {
        c1 += 1;
    }
    while q2.next_msg_timeout(t).await.is_some() {
        c2 += 1;
    }
    assert_eq!(c1 + c2, N, "exactly one queue member per message");
    assert!(c1 > 0 && c2 > 0, "load spread: c1={} c2={}", c1, c2);
}

#[tokio::test]
async fn unsub_propagates_to_route() {
    let a = spawn_node(CLUSTER, true, vec![]).await;
    let b = spawn_node(
        CLUSTER,
        false,
        vec![format!("127.0.0.1:{}", a.cluster_port.unwrap())],
    )
    .await;
    wait_routes(&a.server, &b.server).await;

    let mut sub_a = Raw::connect(a.client_port).await;
    let mut pub_b = Raw::connect(b.client_port).await;
    sub_a.send("SUB gone.route 1\r\n").await;
    sub_a.flush().await;
    pub_b.send_pub("gone.route", b"before").await;
    let m = sub_a.next_msg().await;
    assert_eq!(m.payload, b"before");

    sub_a.send("UNSUB 1\r\n").await;
    sub_a.flush().await;
    // Give the RS- a moment to cross the route.
    tokio::time::sleep(Duration::from_millis(100)).await;
    pub_b.send_pub("gone.route", b"after").await;
    assert!(
        sub_a
            .next_msg_timeout(Duration::from_millis(300))
            .await
            .is_none(),
        "no delivery after RS- propagation"
    );
}

#[tokio::test]
async fn resync_on_delayed_route_connect() {
    // Reserve a free port, start B dialing it before A exists, subscribe on
    // B, then bring A up: the dial retry must connect and the resync must
    // advertise B's existing subscription.
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let free_port = probe.local_addr().unwrap().port();
    drop(probe);

    let b = spawn_node(CLUSTER, false, vec![format!("127.0.0.1:{}", free_port)]).await;
    let mut sub_b = Raw::connect(b.client_port).await;
    sub_b.send("SUB resync.test 1\r\n").await;
    sub_b.flush().await;

    let a = spawn_node_on(CLUSTER, free_port).await;
    wait_routes(&a.server, &b.server).await;

    let mut pub_a = Raw::connect(a.client_port).await;
    pub_a.send_pub("resync.test", b"after-reconnect").await;
    let m = sub_b.next_msg().await;
    assert_eq!(m.payload, b"after-reconnect");
}

/// Spawn a node with the cluster listener on a specific port.
async fn spawn_node_on(cluster_name: &str, cluster_port: u16) -> Node {
    let cl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_port = cl.local_addr().unwrap().port();
    let listener = TcpListener::bind(("127.0.0.1", cluster_port))
        .await
        .unwrap();

    let opts = Options {
        cluster_port: Some(cluster_port),
        cluster_name: cluster_name.to_string(),
        ..Default::default()
    };
    let server = Server::new(opts);
    let s = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = s.serve(cl).await;
    });
    let s = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = accept_routes(s, listener).await;
    });
    Node {
        server,
        client_port,
        cluster_port: Some(cluster_port),
    }
}

#[tokio::test]
async fn cluster_name_mismatch_rejected() {
    let a = spawn_node(CLUSTER, true, vec![]).await;
    let b = spawn_node(
        "other-cluster",
        false,
        vec![format!("127.0.0.1:{}", a.cluster_port.unwrap())],
    )
    .await;
    // The handshake must fail and no route must register on either side.
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(a.server.num_routes(), 0, "A must reject foreign cluster");
    assert_eq!(b.server.num_routes(), 0, "B must reject foreign cluster");
}

#[tokio::test]
async fn varz_reports_routes() {
    let a = spawn_node(CLUSTER, true, vec![]).await;
    let b = spawn_node(
        CLUSTER,
        false,
        vec![format!("127.0.0.1:{}", a.cluster_port.unwrap())],
    )
    .await;
    wait_routes(&a.server, &b.server).await;
    let v: serde_json::Value = serde_json::from_str(&a.server.varz_json()).unwrap();
    assert_eq!(v["routes"], 1);
    assert_eq!(v["cluster"], CLUSTER);
}

#[tokio::test]
async fn queue_group_spanning_servers_single_delivery() {
    // One queue member on each server: the weighted cluster-wide pick must
    // deliver exactly one copy per message, split across both servers.
    let a = spawn_node(CLUSTER, true, vec![]).await;
    let b = spawn_node(
        CLUSTER,
        false,
        vec![format!("127.0.0.1:{}", a.cluster_port.unwrap())],
    )
    .await;
    wait_routes(&a.server, &b.server).await;

    let mut qa = Raw::connect(a.client_port).await;
    let mut qb = Raw::connect(b.client_port).await;
    let mut pub_a = Raw::connect(a.client_port).await;
    qa.send("SUB span.q workers 1\r\n").await;
    qb.send("SUB span.q workers 2\r\n").await;
    qa.flush().await;
    qb.flush().await;
    // Let RS+ interest (with weights) propagate in both directions.
    tokio::time::sleep(Duration::from_millis(300)).await;

    const N: usize = 10;
    for i in 0..N {
        pub_a.send_pub("span.q", format!("{}", i).as_bytes()).await;
    }

    let t = Duration::from_millis(250);
    let mut ca = 0;
    let mut cb = 0;
    while qa.next_msg_timeout(t).await.is_some() {
        ca += 1;
    }
    while qb.next_msg_timeout(t).await.is_some() {
        cb += 1;
    }
    assert_eq!(
        ca + cb,
        N,
        "exactly one cluster-wide delivery per message: a={} b={}",
        ca,
        cb
    );
    assert!(ca > 0 && cb > 0, "split across servers: a={} b={}", ca, cb);
}

#[tokio::test]
async fn headers_survive_route_forwarding() {
    // Both peers advertise headers:true, so header-bearing publishes cross
    // the route as HMSG and reach subscribers with headers intact.
    let a = spawn_node(CLUSTER, true, vec![]).await;
    let b = spawn_node(
        CLUSTER,
        false,
        vec![format!("127.0.0.1:{}", a.cluster_port.unwrap())],
    )
    .await;
    wait_routes(&a.server, &b.server).await;

    let hdrs = b"NATS/1.0\r\nX-Trace: abc\r\n\r\n";

    // A subscribes, B publishes with headers.
    let mut sub_a = Raw::connect(a.client_port).await;
    sub_a.send("SUB hdr.a 1\r\n").await;
    sub_a.flush().await;
    let mut pub_b = Raw::connect(b.client_port).await;
    tokio::time::sleep(Duration::from_millis(150)).await; // let RS+ propagate
    pub_b.send_hpub("hdr.a", hdrs, b"payload-a").await;
    let m = sub_a.next_msg().await;
    assert_eq!(m.subject, "hdr.a");
    assert_eq!(m.payload, b"payload-a");
    let h = m.headers.expect("headers must survive the route");
    assert_eq!(h, hdrs.to_vec());

    // B subscribes, A publishes with headers (other direction).
    let mut sub_b = Raw::connect(b.client_port).await;
    sub_b.send("SUB hdr.b 1\r\n").await;
    sub_b.flush().await;
    let mut pub_a = Raw::connect(a.client_port).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    pub_a.send_hpub("hdr.b", hdrs, b"payload-b").await;
    let m = sub_b.next_msg().await;
    assert_eq!(m.payload, b"payload-b");
    assert_eq!(m.headers.expect("headers back"), hdrs.to_vec());
}

// ---- cluster (route) TLS ----

/// Unique cert dir per call (parallel tests must not share files).
static CERT_DIR_N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Self-signed localhost cert/key PEMs for cluster TLS tests. SANs cover
/// DNS:localhost and IP:127.0.0.1 so CA-validating dialers (which connect
/// to 127.0.0.1) accept the peer certificate.
fn write_cluster_certs() -> (String, String) {
    let n = CERT_DIR_N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "rust-nats-ctls-{}-{}-{}",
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
async fn cluster_tls_encrypts_routes() {
    let (cert, key) = write_cluster_certs();
    let certs = (cert, key, None);
    let a = spawn_node_tls(CLUSTER, true, vec![], Some(certs.clone())).await;
    let b = spawn_node_tls(
        CLUSTER,
        false,
        vec![format!("127.0.0.1:{}", a.cluster_port.unwrap())],
        Some(certs),
    )
    .await;
    wait_routes(&a.server, &b.server).await;

    // Pub/sub must work across the encrypted route.
    let mut sub_a = Raw::connect(a.client_port).await;
    let mut pub_b = Raw::connect(b.client_port).await;
    sub_a.send("SUB tls.route 1\r\n").await;
    sub_a.flush().await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    pub_b.send_pub("tls.route", b"encrypted").await;
    let m = sub_a.next_msg().await;
    assert_eq!(m.subject, "tls.route");
    assert_eq!(m.payload, b"encrypted");
}

#[tokio::test]
async fn cluster_tls_rejects_plaintext_peer() {
    // TLS acceptor; plaintext dialer: handshakes fail, no route forms.
    let (cert, key) = write_cluster_certs();
    let a = spawn_node_tls(CLUSTER, true, vec![], Some((cert, key, None))).await;
    let b = spawn_node(
        CLUSTER,
        false,
        vec![format!("127.0.0.1:{}", a.cluster_port.unwrap())],
    )
    .await;
    // The dial loop retries; give it several attempts.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        a.server.num_routes(),
        0,
        "TLS route accepted a plaintext peer"
    );
    assert_eq!(
        b.server.num_routes(),
        0,
        "plaintext peer established a route"
    );
}

#[tokio::test]
async fn cluster_tls_ca_mutual_verification() {
    // Both nodes validate peers against the (self-signed) CA anchor: the
    // dialer checks the server cert, the listener requires + verifies the
    // dialer's client cert — Go's cluster ca_file semantics.
    let (cert, key) = write_cluster_certs();
    let certs = (cert.clone(), key.clone(), Some(cert));
    let a = spawn_node_tls(CLUSTER, true, vec![], Some(certs.clone())).await;
    let b = spawn_node_tls(
        CLUSTER,
        false,
        vec![format!("127.0.0.1:{}", a.cluster_port.unwrap())],
        Some(certs),
    )
    .await;
    wait_routes(&a.server, &b.server).await;

    let mut sub_a = Raw::connect(a.client_port).await;
    let mut pub_b = Raw::connect(b.client_port).await;
    sub_a.send("SUB mtls.route 1\r\n").await;
    sub_a.flush().await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    pub_b.send_pub("mtls.route", b"mutual").await;
    let m = sub_a.next_msg().await;
    assert_eq!(m.payload, b"mutual");
}

#[tokio::test]
async fn cluster_tls_ca_rejects_untrusted_peer() {
    // Node A validates peers against its own cert as CA anchor; node B
    // presents a DIFFERENT self-signed cert -> handshake must fail.
    let (cert_a, key_a) = write_cluster_certs();
    let (cert_b, key_b) = write_cluster_certs();
    let a = spawn_node_tls(
        CLUSTER,
        true,
        vec![],
        Some((cert_a.clone(), key_a, Some(cert_a))),
    )
    .await;
    let b = spawn_node_tls(
        CLUSTER,
        false,
        vec![format!("127.0.0.1:{}", a.cluster_port.unwrap())],
        Some((cert_b, key_b, None)),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        a.server.num_routes(),
        0,
        "untrusted client certificate was accepted"
    );
    assert_eq!(b.server.num_routes(), 0);
}

/// B9: route compression — both nodes configured with s2_fast, so the
/// double-INFO negotiation puts the whole route protocol inside s2
/// framing: interest propagation, small pubsub, a multi-chunk payload
/// and HMSG headers all ride the compressed link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compression_s2_fast_route() {
    let a = spawn_node_full(CLUSTER, true, vec![], None, |o| {
        o.cluster_compression = Some("s2_fast".to_string());
    })
    .await;
    let a_cport = a.cluster_port.unwrap();
    let b = spawn_node_full(
        CLUSTER,
        false,
        vec![format!("nats://127.0.0.1:{}", a_cport)],
        None,
        |o| o.cluster_compression = Some("s2_fast".to_string()),
    )
    .await;
    wait_routes(&a.server, &b.server).await;
    // Let the RS+ interest settle over the compressed link.
    tokio::time::sleep(Duration::from_millis(400)).await;

    let mut sub_a = Raw::connect(a.client_port).await;
    sub_a.send("SUB comp.small s1\r\n").await;
    sub_a.send("SUB comp.big s2\r\n").await;
    sub_a.send("SUB comp.hdr s3\r\n").await;
    sub_a.flush().await;
    tokio::time::sleep(Duration::from_millis(400)).await;

    let mut pub_b = Raw::connect(b.client_port).await;
    pub_b.send_pub("comp.small", b"hello-s2").await;
    let m = sub_a.next_msg().await;
    assert_eq!(m.subject, "comp.small");
    assert_eq!(m.payload, b"hello-s2");

    // A 300 KB payload: spans many s2 chunks in both directions.
    let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    pub_b.send_pub("comp.big", &big).await;
    let m = sub_a.next_msg().await;
    assert_eq!(m.subject, "comp.big");
    assert_eq!(m.payload.len(), big.len());
    assert_eq!(m.payload, big);

    // Headers survive the compressed route as HMSG.
    let hdrs = b"NATS/1.0\r\nK: v\r\n\r\n";
    pub_b.send_hpub("comp.hdr", hdrs, b"with-headers").await;
    let m = sub_a.next_msg().await;
    assert_eq!(m.subject, "comp.hdr");
    assert_eq!(m.payload, b"with-headers");
    assert!(m.headers.is_some(), "headers must survive the route");
}

/// Mixed configuration: the acceptor announces s2_auto, the dialer is not
/// configured — negotiation yields no compression and the route stays
/// plain, like an old server talking to a compression-ready peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compression_mixed_route_stays_plain() {
    let a = spawn_node_full(CLUSTER, true, vec![], None, |o| {
        o.cluster_compression = Some("s2_auto".to_string());
    })
    .await;
    let a_cport = a.cluster_port.unwrap();
    let b = spawn_node_full(
        CLUSTER,
        false,
        vec![format!("nats://127.0.0.1:{}", a_cport)],
        None,
        |_| {},
    )
    .await;
    wait_routes(&a.server, &b.server).await;
    tokio::time::sleep(Duration::from_millis(400)).await;

    let mut sub_a = Raw::connect(a.client_port).await;
    sub_a.send("SUB plain.route p1\r\n").await;
    sub_a.flush().await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let mut pub_b = Raw::connect(b.client_port).await;
    pub_b.send_pub("plain.route", b"still-works").await;
    let m = sub_a.next_msg().await;
    assert_eq!(m.subject, "plain.route");
    assert_eq!(m.payload, b"still-works");
}

// ---------------------------------------------------------------------------
// B14: route pooling
// ---------------------------------------------------------------------------

/// Poll until the server holds at least `n` route connections. The
/// window is generous (20s): mutual-dial dedup can transiently drop
/// BOTH directions of a link, and the jittered redials (2s + up to 1.5s
/// per round) need several rounds to converge on a loaded CI machine.
async fn wait_routes_n(s: &Server, n: usize) {
    for _ in 0..400 {
        if s.num_routes() >= n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("expected {} routes, got {}", n, s.num_routes());
}

type RouteSnap = Vec<(String, u16, bool, Option<String>, Vec<(String, String)>)>;

/// Poll until `probe` accepts the route debug snapshot.
async fn wait_route_pred(s: &Server, what: &str, probe: impl Fn(&RouteSnap) -> bool) {
    for _ in 0..200 {
        let snap = s.route_debug_snapshot();
        if probe(&snap) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "route predicate never satisfied: {} ({:?})",
        what,
        s.route_debug_snapshot()
    );
}

impl Raw {
    async fn connect_auth(port: u16, user: &str, pass: &str) -> Self {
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
        let connect = format!(
            "CONNECT {{\"verbose\":false,\"user\":\"{}\",\"pass\":\"{}\"}}\r\n",
            user, pass
        );
        w.write_all(connect.as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        Self { r, w }
    }
}

fn pool_users(o: &mut Options) {
    // Go golden vectors at pool size 3: $G -> idx 2,
    // "some.long.account.name" -> idx 0.
    o.cluster_pool_size = 3;
    o.users = vec![
        UserCred::global("gu", "gp"),
        UserCred {
            account: "some.long.account.name".to_string(),
            user: "lu".to_string(),
            pass: "lp".to_string(),
        },
    ];
}

/// B14: both sides pool_size 3 -> the pair forms EXACTLY 3 connections
/// (chained dials gated on PING/PONG), each account's interest rides the
/// conn at FNV32a(account) % 3, and cross-server data flows on every
/// account in both directions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pool_forms_three_conns_and_splits_interest() {
    let a = spawn_node_full(CLUSTER, true, vec![], None, pool_users).await;
    let b = spawn_node_full(
        CLUSTER,
        true,
        vec![format!("nats://127.0.0.1:{}", a.cluster_port.unwrap())],
        None,
        pool_users,
    )
    .await;
    wait_routes_n(&a.server, 3).await;
    wait_routes_n(&b.server, 3).await;
    // Settle: no surplus connections may appear (chaining stops at 3).
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(a.server.num_routes(), 3, "A conn count");
    assert_eq!(b.server.num_routes(), 3, "B conn count");
    for s in [&a.server, &b.server] {
        let mut idxs: Vec<u16> = s
            .route_debug_snapshot()
            .iter()
            .map(|(_, i, _, _, _)| *i)
            .collect();
        idxs.sort_unstable();
        assert_eq!(idxs, vec![0, 1, 2], "pool slots");
    }

    // A-side subs: $G client + long-name-account client (users are
    // configured, so every client authenticates).
    let mut a_g = Raw::connect_auth(a.client_port, "gu", "gp").await;
    a_g.send("SUB pool.g 1\r\n").await;
    a_g.flush().await;
    let mut a_l = Raw::connect_auth(a.client_port, "lu", "lp").await;
    a_l.send("SUB pool.l 2\r\n").await;
    a_l.flush().await;
    // B sees $G interest on its idx-2 conn and the long-name account's
    // on idx-0 (Go golden vectors), never mixed.
    wait_route_pred(&b.server, "$G interest on idx2", |snap| {
        snap.iter().any(|(_, i, _, d, ads)| {
            *i == 2 && d.is_none() && ads.iter().any(|(acc, s)| acc == "$G" && s == "pool.g")
        })
    })
    .await;
    wait_route_pred(&b.server, "long-name interest on idx0", |snap| {
        snap.iter().any(|(_, i, _, d, ads)| {
            *i == 0
                && d.is_none()
                && ads
                    .iter()
                    .any(|(acc, s)| acc == "some.long.account.name" && s == "pool.l")
        })
    })
    .await;
    let snap = b.server.route_debug_snapshot();
    assert!(
        !snap.iter().any(|(_, i, _, d, ads)| *i == 0
            && d.is_none()
            && ads.iter().any(|(acc, _)| acc == "$G")),
        "$G interest must not ride idx0: {:?}",
        snap
    );

    // Data both ways on both accounts.
    let mut b_g = Raw::connect_auth(b.client_port, "gu", "gp").await;
    let mut b_l = Raw::connect_auth(b.client_port, "lu", "lp").await;
    b_g.send_pub("pool.g", b"g-b2a").await;
    let m = a_g.next_msg().await;
    assert_eq!(m.payload, b"g-b2a");
    b_l.send_pub("pool.l", b"l-b2a").await;
    let m = a_l.next_msg().await;
    assert_eq!(m.subject, "pool.l");
    assert_eq!(m.payload, b"l-b2a");
    let mut bg_sub = Raw::connect_auth(b.client_port, "gu", "gp").await;
    bg_sub.send("SUB pool.g 3\r\n").await;
    bg_sub.flush().await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    a_g.send_pub("pool.g", b"g-a2b").await;
    let m = bg_sub.next_msg().await;
    assert_eq!(m.payload, b"g-a2b");
}

/// B14: mixed pool sizes (rust-1 vs rust-3): the effective size is the
/// MAX (Go's rolling-upgrade rule) — 3 conns form; the size-1 side keeps
/// ALL of its interest on its idx-0 conn (FNV % 1 == 0) while the size-3
/// side splits per account.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pool_mixed_sizes_use_max_and_split_asymmetrically() {
    let a = spawn_node_full(CLUSTER, true, vec![], None, |o: &mut Options| {
        o.cluster_pool_size = 1
    })
    .await;
    let b = spawn_node_full(
        CLUSTER,
        true,
        vec![format!("nats://127.0.0.1:{}", a.cluster_port.unwrap())],
        None,
        |o: &mut Options| o.cluster_pool_size = 3,
    )
    .await;
    wait_routes_n(&a.server, 3).await;
    wait_routes_n(&b.server, 3).await;

    // A's $G interest must sit on B's idx-0 conn ONLY (A sends FNV%1=0).
    let mut a_g = Raw::connect(a.client_port).await;
    a_g.send("SUB mixed.g 1\r\n").await;
    a_g.flush().await;
    wait_route_pred(&b.server, "A interest on idx0", |snap| {
        snap.iter()
            .any(|(_, i, _, _, ads)| *i == 0 && ads.iter().any(|(_, s)| s == "mixed.g"))
    })
    .await;
    let snap = b.server.route_debug_snapshot();
    assert!(
        !snap
            .iter()
            .any(|(_, i, _, _, ads)| *i != 0 && ads.iter().any(|(_, s)| s == "mixed.g")),
        "size-1 side must keep everything on idx0: {:?}",
        snap
    );
    // B's split interest still reaches A and data flows both ways.
    let mut b_g = Raw::connect(b.client_port).await;
    b_g.send("SUB mixed.g 2\r\n").await;
    b_g.flush().await;
    wait_route_pred(&a.server, "B interest on A's idx2", |snap| {
        snap.iter()
            .any(|(_, i, _, _, ads)| *i == 2 && ads.iter().any(|(_, s)| s == "mixed.g"))
    })
    .await;
    a_g.send_pub("mixed.g", b"a2b").await;
    let m = b_g.next_msg().await;
    assert_eq!(m.payload, b"a2b");
    b_g.send_pub("mixed.g", b"b2a").await;
    // a_g's own sub echoes its earlier publish back first (the raw
    // CONNECT leaves echo enabled), then b_g's publish arrives.
    let m = a_g.next_msg().await;
    assert_eq!(m.payload, b"a2b");
    let m = a_g.next_msg().await;
    assert_eq!(m.payload, b"b2a");
}

/// B14: a legacy peer (pool_size -1: no route_pool_size advertised) keeps
/// the pair on ONE no-pool connection carrying every account, even though
/// the other side is configured for pooling (Go: info.RoutePoolSize <= 0
/// -> pool=false, routesNoPool).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pool_legacy_peer_stays_single_conn() {
    let a = spawn_node_full(CLUSTER, true, vec![], None, |o: &mut Options| {
        o.cluster_pool_size = -1
    })
    .await;
    let b = spawn_node_full(
        CLUSTER,
        true,
        vec![format!("nats://127.0.0.1:{}", a.cluster_port.unwrap())],
        None,
        |o: &mut Options| o.cluster_pool_size = 3,
    )
    .await;
    wait_routes_n(&a.server, 1).await;
    wait_routes_n(&b.server, 1).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(a.server.num_routes(), 1, "legacy pair: one conn on A");
    assert_eq!(b.server.num_routes(), 1, "legacy pair: one conn on B");
    // B's view: the conn to the legacy peer is flagged no-pool.
    let snap = b.server.route_debug_snapshot();
    assert!(
        snap.iter().any(|(_, _, np, _, _)| *np),
        "B must mark the legacy peer's conn no_pool: {:?}",
        snap
    );
    // All accounts ride the single conn; data flows.
    let mut a_g = Raw::connect(a.client_port).await;
    a_g.send("SUB legacy.g 1\r\n").await;
    a_g.flush().await;
    let mut b_g = Raw::connect(b.client_port).await;
    wait_route_pred(&b.server, "A interest on the no-pool conn", |snap| {
        snap.iter()
            .any(|(_, _, np, _, ads)| *np && ads.iter().any(|(_, s)| s == "legacy.g"))
    })
    .await;
    b_g.send_pub("legacy.g", b"b2a").await;
    let m = a_g.next_msg().await;
    assert_eq!(m.payload, b"b2a");
    b_g.send("SUB legacy.g 2\r\n").await;
    b_g.flush().await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    a_g.send_pub("legacy.g", b"a2b").await;
    let m = b_g.next_msg().await;
    assert_eq!(m.payload, b"a2b");
}

/// B14: Go's default config pins $SYS to a DEDICATED route conn
/// (route_account in its delayed INFO). Such conns register outside the
/// pool (no idx collision with pool idx 0) and coexist with the pool
/// conns — verified by speaking the raw route protocol exactly like Go's
/// dialer (capture-verified frames: idx0 with the field absent, then the
/// dedicated conn, then chained idx1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dedicated_account_route_coexists_with_pool() {
    let a = spawn_node_full(CLUSTER, true, vec![], None, |o: &mut Options| {
        o.cluster_pool_size = 3
    })
    .await;
    let aport = a.cluster_port.unwrap();

    async fn go_dialer(
        port: u16,
        info_extras: &str,
        pipelined: &str,
    ) -> tokio::net::tcp::OwnedWriteHalf {
        let st = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (r, mut w) = st.into_split();
        let mut br = BufReader::new(r);
        let mut info1 = String::new();
        br.read_line(&mut info1).await.unwrap();
        assert!(info1.starts_with("INFO "), "{}", info1);
        assert!(
            info1.contains("\"route_pool_size\":3"),
            "acceptor must advertise its pool size: {}",
            info1
        );
        // ONE segment: CONNECT + INFO + trailing frames, exactly how Go
        // pipelines them (the race that broke dedicated-conn parsing:
        // the omitted-account RS± rides the same chunk as the INFO that
        // identifies the conn).
        let mut batch = String::from(
            "CONNECT {\"echo\":true,\"verbose\":false,\"pedantic\":false,\"tls_required\":false,\"headers\":true,\"name\":\"FAKEGO1\",\"cluster\":\"test-cluster\",\"lnoc\":true,\"ln\":true}\r\n",
        );
        batch.push_str(&format!(
            "INFO {{\"server_id\":\"FAKEGO1\",\"server_name\":\"FAKEGO1\",\"version\":\"2.16.0\",\"proto\":3,\"host\":\"127.0.0.1\",\"port\":9999,\"headers\":true,\"max_payload\":1048576,\"cluster\":\"test-cluster\",\"route_pool_size\":3{}}}\r\n",
            info_extras
        ));
        batch.push_str(pipelined);
        w.write_all(batch.as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        // Leak the read half into a keep-alive task so the conn stays up.
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                match tokio::io::AsyncReadExt::read(&mut br, &mut buf).await {
                    Ok(0) | Err(_) => break,
                    _ => {}
                }
            }
        });
        w
    }

    let _c0 = go_dialer(aport, "", "").await;
    // The $SYS dedicated conn pipelines an omitted-account RS+ in the
    // SAME segment as its INFO (capture-verified Go behavior).
    let _csys = go_dialer(
        aport,
        ",\"route_account\":\"$SYS\"",
        "RS+ $SYS.PIPE.TEST\r\nRS+ $SYS.REQ.ACCOUNT.*.CONNS\r\n",
    )
    .await;
    let _c1 = go_dialer(aport, ",\"route_pool_idx\":1", "").await;
    wait_routes_n(&a.server, 3).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let snap = a.server.route_debug_snapshot();
    assert_eq!(snap.len(), 3, "dedicated + idx0 + idx1: {:?}", snap);
    // The pipelined omitted-account RS± parsed with the conn's account
    // injected — the dedicated conn holds them and stayed registered.
    let ded = snap
        .iter()
        .find(|(_, _, _, d, _)| d.as_deref() == Some("$SYS"))
        .unwrap_or_else(|| panic!("dedicated $SYS conn missing: {:?}", snap));
    assert!(
        ded.4
            .iter()
            .any(|(acc, s)| acc == "$SYS" && s == "$SYS.PIPE.TEST"),
        "pipelined RS+ lost on the dedicated conn: {:?}",
        ded
    );
    assert!(
        ded.4
            .iter()
            .any(|(acc, s)| acc == "$SYS" && s == "$SYS.REQ.ACCOUNT.*.CONNS"),
        "pipelined wildcard RS+ lost: {:?}",
        ded
    );
    let mut idxs: Vec<u16> = snap
        .iter()
        .filter(|(_, _, _, d, _)| d.is_none())
        .map(|(_, i, _, _, _)| *i)
        .collect();
    idxs.sort_unstable();
    assert_eq!(idxs, vec![0, 1], "pool slots beside the dedicated conn");

    // A duplicate idx-0 conn from the same server is rejected (closed).
    let st = TcpStream::connect(("127.0.0.1", aport)).await.unwrap();
    let (r, mut w) = st.into_split();
    let mut br = BufReader::new(r);
    let mut info1 = String::new();
    br.read_line(&mut info1).await.unwrap();
    w.write_all(
        b"CONNECT {\"verbose\":false,\"name\":\"FAKEGO1\",\"cluster\":\"test-cluster\"}\r\n",
    )
    .await
    .unwrap();
    w.write_all(
        b"INFO {\"server_id\":\"FAKEGO1\",\"cluster\":\"test-cluster\",\"route_pool_size\":3}\r\n",
    )
    .await
    .unwrap();
    w.flush().await.unwrap();
    let mut rest = Vec::new();
    let n = tokio::time::timeout(
        Duration::from_secs(5),
        AsyncReadExt::read_to_end(&mut br, &mut rest),
    )
    .await
    .unwrap()
    .unwrap();
    let _ = n; // 0 == clean close on the duplicate
    assert_eq!(a.server.num_routes(), 3, "duplicate must not register");
}

// ---------------------------------------------------------------------------
// B18: pinned accounts (dedicated per-account route conns)
// ---------------------------------------------------------------------------

/// Both sides pin ACC1; the dialing side opens ONE dedicated conn for it
/// beside the pool conns. ACC1's interest rides ONLY the dedicated conn
/// (omitted-account wire form, injected back on receive), every other
/// account stays on the pool conns, and data flows on both classes both
/// ways. Subjects are direction-specific and sub conns never publish, so
/// neither local delivery nor echo can contaminate the assertions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pinned_account_dedicated_route() {
    fn pinned_users(o: &mut Options) {
        o.cluster_pool_size = 2;
        o.cluster_pinned_accounts = vec!["ACC1".to_string()];
        o.users = vec![
            UserCred::global("gu", "gp"),
            UserCred::in_account("ACC1", "au", "ap"),
        ];
    }
    let a = spawn_node_full(CLUSTER, true, vec![], None, pinned_users).await;
    let b = spawn_node_full(
        CLUSTER,
        true,
        vec![format!("nats://127.0.0.1:{}", a.cluster_port.unwrap())],
        None,
        pinned_users,
    )
    .await;
    // 2 pool conns + 1 dedicated ACC1 conn per side (B dials all of them;
    // poll for the settled shape — pool churn right after meshing can
    // transiently dip the count).
    wait_routes_n(&a.server, 3).await;
    wait_routes_n(&b.server, 3).await;
    for s in [&a.server, &b.server] {
        wait_route_pred(s, "1 dedicated + 2 pool", |snap| {
            snap.iter()
                .filter(|(_, _, _, d, _)| d.as_deref() == Some("ACC1"))
                .count()
                == 1
                && snap.iter().filter(|(_, _, _, d, _)| d.is_none()).count() == 2
        })
        .await;
    }

    // A-side subs: $G and ACC1, each on its own sub-only conn.
    let mut a_g = Raw::connect_auth(a.client_port, "gu", "gp").await;
    a_g.send("SUB pin.gb 1\r\n").await;
    a_g.flush().await;
    let mut a_1 = Raw::connect_auth(a.client_port, "au", "ap").await;
    a_1.send("SUB pin.1b 2\r\n").await;
    a_1.flush().await;

    // B sees ACC1's interest on the dedicated conn ONLY (the omitted
    // form arrived there and the parser injected the conn's account),
    // and $G's on a pool conn.
    wait_route_pred(&b.server, "ACC1 on dedicated conn", |snap| {
        snap.iter().any(|(_, _, _, d, ads)| {
            d.as_deref() == Some("ACC1")
                && ads.iter().any(|(acc, s)| acc == "ACC1" && s == "pin.1b")
        })
    })
    .await;
    wait_route_pred(&b.server, "$G on pool conn", |snap| {
        snap.iter().any(|(_, _, _, d, ads)| {
            d.is_none() && ads.iter().any(|(acc, s)| acc == "$G" && s == "pin.gb")
        })
    })
    .await;
    let snap = b.server.route_debug_snapshot();
    assert!(
        !snap
            .iter()
            .any(|(_, _, _, d, ads)| d.is_none() && ads.iter().any(|(acc, _)| acc == "ACC1")),
        "pinned-account interest must never ride pool conns: {:?}",
        snap
    );

    // B-side subs (A→B direction), then publishers on both sides.
    let mut b_g = Raw::connect_auth(b.client_port, "gu", "gp").await;
    b_g.send("SUB pin.ga 4\r\n").await;
    b_g.flush().await;
    let mut b_1 = Raw::connect_auth(b.client_port, "au", "ap").await;
    b_1.send("SUB pin.1a 3\r\n").await;
    b_1.flush().await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    // B's dedicated conn must also carry B's OWN ACC1 interest toward A
    // (omitted form both ways); A's dedicated conn shows it.
    wait_route_pred(&a.server, "B's ACC1 interest on dedicated", |snap| {
        snap.iter().any(|(_, _, _, d, ads)| {
            d.as_deref() == Some("ACC1")
                && ads.iter().any(|(acc, s)| acc == "ACC1" && s == "pin.1a")
        })
    })
    .await;

    let mut a_1_pub = Raw::connect_auth(a.client_port, "au", "ap").await;
    a_1_pub.send_pub("pin.1a", b"1-a2b").await;
    let m = b_1.next_msg().await;
    assert_eq!(m.subject, "pin.1a");
    assert_eq!(m.payload, b"1-a2b");
    let mut a_g_pub = Raw::connect_auth(a.client_port, "gu", "gp").await;
    a_g_pub.send_pub("pin.ga", b"g-a2b").await;
    let m = b_g.next_msg().await;
    assert_eq!(m.payload, b"g-a2b");
    let mut b_1_pub = Raw::connect_auth(b.client_port, "au", "ap").await;
    b_1_pub.send_pub("pin.1b", b"1-b2a").await;
    let m = a_1.next_msg().await;
    assert_eq!(m.payload, b"1-b2a");
    let mut b_g_pub = Raw::connect_auth(b.client_port, "gu", "gp").await;
    b_g_pub.send_pub("pin.gb", b"g-b2a").await;
    let m = a_g.next_msg().await;
    assert_eq!(m.payload, b"g-b2a");

    // Single delivery: the sub-only conns must not see second copies
    // (the selection + retraction invariants).
    tokio::time::sleep(Duration::from_millis(300)).await;
    for (name, c) in [
        ("a_1", &mut a_1),
        ("b_1", &mut b_1),
        ("a_g", &mut a_g),
        ("b_g", &mut b_g),
    ] {
        assert!(
            c.next_msg_timeout(Duration::from_millis(200))
                .await
                .is_none(),
            "{} got a duplicate delivery",
            name
        );
    }
}

/// Asymmetric pinning: the DIALING side (B) pins ACC1, the acceptor (A)
/// does not. A's acceptor stays LENIENT (Go's rejects with 'No route for
/// account' — a documented divergence, required for Go's own pinned-$SYS
/// dials), registers the conn, and both sides' ACC1 traffic converges on
/// it: B sends there by its pin rule, A by dedicated-conn preference.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pinned_account_asymmetric_still_routes() {
    fn users(o: &mut Options) {
        o.cluster_pool_size = 2;
        o.users = vec![
            UserCred::global("gu", "gp"),
            UserCred::in_account("ACC1", "au", "ap"),
        ];
    }
    let a = spawn_node_full(CLUSTER, true, vec![], None, users).await;
    let b = spawn_node_full(
        CLUSTER,
        true,
        vec![format!("nats://127.0.0.1:{}", a.cluster_port.unwrap())],
        None,
        |o: &mut Options| {
            users(o);
            o.cluster_pinned_accounts = vec!["ACC1".to_string()];
        },
    )
    .await;
    wait_routes_n(&a.server, 3).await;
    wait_routes_n(&b.server, 3).await;
    // B dialed the dedicated conn; A accepted it leniently.
    for s in [&a.server, &b.server] {
        wait_route_pred(s, "dedicated ACC1 conn", |snap| {
            snap.iter()
                .filter(|(_, _, _, d, _)| d.as_deref() == Some("ACC1"))
                .count()
                == 1
        })
        .await;
    }

    // Interest both sides (sub-only conns; publishers separate — echo).
    let mut a_1 = Raw::connect_auth(a.client_port, "au", "ap").await;
    a_1.send("SUB asym.b 1\r\n").await;
    a_1.flush().await;
    let mut b_1 = Raw::connect_auth(b.client_port, "au", "ap").await;
    b_1.send("SUB asym.a 2\r\n").await;
    b_1.flush().await;
    // Both sides converge on the dedicated conn for ACC1: A by
    // preference (an inbound dedicated conn exists), B by its pin rule.
    wait_route_pred(&b.server, "A's ACC1 interest on dedicated", |snap| {
        snap.iter().any(|(_, _, _, d, ads)| {
            d.as_deref() == Some("ACC1")
                && ads.iter().any(|(acc, s)| acc == "ACC1" && s == "asym.b")
        })
    })
    .await;
    wait_route_pred(&a.server, "B's ACC1 interest on dedicated", |snap| {
        snap.iter().any(|(_, _, _, d, ads)| {
            d.as_deref() == Some("ACC1")
                && ads.iter().any(|(acc, s)| acc == "ACC1" && s == "asym.a")
        })
    })
    .await;
    // A never leaked ACC1 interest onto its pool conns (the dedicated
    // conn existed before the sub, so preference picked it from the
    // start).
    let snap = a.server.route_debug_snapshot();
    assert!(
        !snap
            .iter()
            .any(|(_, _, _, d, ads)| d.is_none() && ads.iter().any(|(acc, _)| acc == "ACC1")),
        "ACC1 leaked onto a pool conn: {:?}",
        snap
    );

    // Data both ways over the dedicated conn.
    let mut b_pub = Raw::connect_auth(b.client_port, "au", "ap").await;
    b_pub.send_pub("asym.b", b"from-b").await;
    let m = a_1.next_msg().await;
    assert_eq!(m.payload, b"from-b");
    let mut a_pub = Raw::connect_auth(a.client_port, "au", "ap").await;
    a_pub.send_pub("asym.a", b"from-a").await;
    let m = b_1.next_msg().await;
    assert_eq!(m.payload, b"from-a");
    // Single delivery.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(a_1
        .next_msg_timeout(Duration::from_millis(200))
        .await
        .is_none());
    assert!(b_1
        .next_msg_timeout(Duration::from_millis(200))
        .await
        .is_none());
}

// ---------------------------------------------------------------------------
// B19: implicit route discovery (route INFO gossip)
// ---------------------------------------------------------------------------

/// Three-node chain with only two configured links (A→B, C→B; the hub B
/// has NO routes configured). When each spoke's route registers on B, B
/// floods its INFO to the other spoke (Go's
/// forwardNewRouteInfoToKnownServers): A learns C and dials it implicitly
/// (Go's processImplicitRoute), completing the full mesh. Data then flows
/// A↔C over the DIRECT implicit route, and the loop-safety rules hold
/// (the gossip-dialed conn is not re-forwarded without override mode).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn implicit_route_discovery_forms_mesh() {
    // B: the hub, dials nobody.
    let b = spawn_node(CLUSTER, true, vec![]).await;
    // A and C: each configured with B only.
    let a = spawn_node(
        CLUSTER,
        true,
        vec![format!("nats://127.0.0.1:{}", b.cluster_port.unwrap())],
    )
    .await;
    let c = spawn_node(
        CLUSTER,
        true,
        vec![format!("nats://127.0.0.1:{}", b.cluster_port.unwrap())],
    )
    .await;
    wait_routes_n(&a.server, 1).await;
    wait_routes_n(&c.server, 1).await;

    // B floods C's INFO to A (and A's to C is a no-op ordering-wise; the
    // mesh completes when A's implicit dial lands on C's acceptor).
    wait_routes_n(&a.server, 2).await;
    wait_routes_n(&c.server, 2).await;
    // Settle, then assert the exact mesh: everyone knows both others and
    // A's second remote really is C (not a duplicate of B).
    tokio::time::sleep(Duration::from_millis(500)).await;
    let a_ids: std::collections::HashSet<String> = a
        .server
        .route_debug_snapshot()
        .into_iter()
        .map(|(id, _, _, _, _)| id)
        .collect();
    let c_ids: std::collections::HashSet<String> = c
        .server
        .route_debug_snapshot()
        .into_iter()
        .map(|(id, _, _, _, _)| id)
        .collect();
    assert_eq!(a_ids.len(), 2, "A must know B and C: {:?}", a_ids);
    assert_eq!(c_ids.len(), 2, "C must know B and A: {:?}", c_ids);
    assert!(
        a_ids.contains(&c.server.server_id) && a_ids.contains(&b.server.server_id),
        "A must know B and C directly: {:?}",
        a_ids
    );
    assert!(
        c_ids.contains(&a.server.server_id) && c_ids.contains(&b.server.server_id),
        "C must know B and A directly: {:?}",
        c_ids
    );
    assert_eq!(b.server.num_routes(), 2, "B keeps exactly 2 conns");

    // Interest + data across the implicit A↔C route: sub on C, pub on A.
    let mut sub_c = Raw::connect(c.client_port).await;
    sub_c.send("SUB impl.test 1\r\n").await;
    sub_c.flush().await;
    // Wait until A's implicit conn to C carries the interest.
    let c_remote = c.server.server_id.clone();
    wait_route_pred(&a.server, "C interest on implicit route", |snap| {
        snap.iter().any(|(id, _, _, _, ads)| {
            *id == c_remote && ads.iter().any(|(acc, s)| acc == "$G" && s == "impl.test")
        })
    })
    .await;
    let mut pub_a = Raw::connect(a.client_port).await;
    pub_a.send_pub("impl.test", b"direct-a2c").await;
    let m = sub_c.next_msg().await;
    assert_eq!(m.subject, "impl.test");
    assert_eq!(m.payload, b"direct-a2c");
    // And the other way (C pubs, A subs) — proves bidirectional use of
    // the implicit route, not just interest propagation. Interest for
    // A's sub must arrive on C's DIRECT conn to A (routes never
    // re-propagate route-received interest to other routes).
    let a_remote = a.server.server_id.clone();
    let mut sub_a = Raw::connect(a.client_port).await;
    sub_a.send("SUB impl.back 2\r\n").await;
    sub_a.flush().await;
    wait_route_pred(&c.server, "A interest on implicit route", |snap| {
        snap.iter().any(|(id, _, _, _, ads)| {
            *id == a_remote && ads.iter().any(|(acc, s)| acc == "$G" && s == "impl.back")
        })
    })
    .await;
    sub_c.send("PUB impl.back 5\r\nhello\r\n").await;
    sub_c.flush().await;
    let m = sub_a.next_msg().await;
    assert_eq!(m.payload, b"hello");
}

/// Loop safety: a node that dialed implicitly from a NON-override gossip
/// INFO must not re-flood it (Go's fromGossip bail). Chain A→B→C→D where
/// D's INFO reaches A via B... in a 4-node chain the mesh must converge
/// without an INFO storm: after settling, every node holds exactly 3
/// conns (full mesh, single conn per remote at pool size 1) — duplicate
/// floods would show up as extra churn but dedup keeps one conn per
/// remote, so the strong check is convergence + exact counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn implicit_discovery_four_node_chain_converges() {
    let d = spawn_node(CLUSTER, true, vec![]).await;
    let c = spawn_node(
        CLUSTER,
        true,
        vec![format!("nats://127.0.0.1:{}", d.cluster_port.unwrap())],
    )
    .await;
    let b = spawn_node(
        CLUSTER,
        true,
        vec![format!("nats://127.0.0.1:{}", c.cluster_port.unwrap())],
    )
    .await;
    let a = spawn_node(
        CLUSTER,
        true,
        vec![format!("nats://127.0.0.1:{}", b.cluster_port.unwrap())],
    )
    .await;
    // Full mesh: 3 conns per node. Discovery is transitive: B floods C's
    // INFO to A with OVERRIDE (B's dial of C is configured) → A dials C
    // AND re-forwards (override propagates) → A's flood of D... D's INFO
    // reaches A via B only if B re-forwarded C's flood of D (B dialed C
    // configured → C floods D's INFO to B with override → B re-forwards
    // to A with... B's conn to A: A dialed B → accepted on B → not
    // configured → mode disabled → A dials D but does not re-forward.
    // Either way the mesh completes: 4 nodes × 3 conns.
    for (_, s) in [
        ("A", &a.server),
        ("B", &b.server),
        ("C", &c.server),
        ("D", &d.server),
    ] {
        wait_route_pred(s, "mesh converged (3 distinct remotes)", |snap| {
            snap.iter()
                .map(|(id, _, _, _, _)| id)
                .collect::<std::collections::HashSet<_>>()
                .len()
                == 3
        })
        .await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    for (name, s) in [
        ("A", &a.server),
        ("B", &b.server),
        ("C", &c.server),
        ("D", &d.server),
    ] {
        assert_eq!(s.num_routes(), 3, "{} mesh conn count", name);
        let ids: std::collections::HashSet<String> = s
            .route_debug_snapshot()
            .into_iter()
            .map(|(id, _, _, _, _)| id)
            .collect();
        assert_eq!(ids.len(), 3, "{} knows all 3 others: {:?}", name, ids);
    }
    // Data across the longest implicit hop (A↔D).
    let mut sub_d = Raw::connect(d.client_port).await;
    sub_d.send("SUB mesh.ad 1\r\n").await;
    sub_d.flush().await;
    wait_route_pred(&a.server, "D interest reached A", |snap| {
        snap.iter()
            .any(|(_, _, _, _, ads)| ads.iter().any(|(acc, s)| acc == "$G" && s == "mesh.ad"))
    })
    .await;
    let mut pub_a = Raw::connect(a.client_port).await;
    pub_a.send_pub("mesh.ad", b"a-to-d").await;
    let m = sub_d.next_msg().await;
    assert_eq!(m.payload, b"a-to-d");
}

// ---------------------------------------------------------------------------
// B21: route user/pass authentication (cluster authorization)
// ---------------------------------------------------------------------------

fn route_auth_patch(o: &mut Options) {
    o.cluster_user = Some("ru".to_string());
    o.cluster_pass = Some("rp".to_string());
}

/// Acceptor-side auth (Go: checkAuthentication BEFORE processRouteConnect):
/// the route INFO advertises auth_required, wrong or missing creds get the
/// exact `-ERR 'Authorization Violation'` + close, valid creds register.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_auth_rejects_bad_and_accepts_valid() {
    let a = spawn_node_full(CLUSTER, true, vec![], None, route_auth_patch).await;
    let port = a.cluster_port.unwrap();
    let dialer_info = r#"{"server_id":"RAWAUTH1","cluster":"test-cluster","headers":true}"#;

    // (a) wrong password -> exact Go error, conn closed, nothing registers.
    for (label, connect) in [
        (
            "wrong-pass",
            r#"{"verbose":false,"pedantic":false,"name":"RAWAUTH1","cluster":"test-cluster","user":"ru","pass":"WRONG"}"#,
        ),
        (
            "wrong-user",
            r#"{"verbose":false,"pedantic":false,"name":"RAWAUTH1","cluster":"test-cluster","user":"nope","pass":"rp"}"#,
        ),
        (
            "no-creds",
            r#"{"verbose":false,"pedantic":false,"name":"RAWAUTH1","cluster":"test-cluster"}"#,
        ),
    ] {
        let st = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (rd, mut wr) = st.into_split();
        let mut br = BufReader::new(rd);
        let mut info1 = String::new();
        tokio::time::timeout(Duration::from_secs(5), br.read_line(&mut info1))
            .await
            .unwrap()
            .unwrap();
        assert!(info1.starts_with("INFO "), "{}: {}", label, info1);
        assert!(
            info1.contains("\"auth_required\":true"),
            "{}: INFO must advertise auth_required: {}",
            label,
            info1
        );
        wr.write_all(format!("CONNECT {}\r\nINFO {}\r\n", connect, dialer_info).as_bytes())
            .await
            .unwrap();
        wr.flush().await.unwrap();
        let mut resp = String::new();
        tokio::time::timeout(Duration::from_secs(5), br.read_line(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp.trim(), "-ERR 'Authorization Violation'", "{}", label);
        // And the conn is gone (read hits EOF).
        let mut rest = String::new();
        let n = tokio::time::timeout(Duration::from_secs(5), br.read_line(&mut rest))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "{}: conn must close after -ERR", label);
    }
    assert_eq!(a.server.num_routes(), 0, "no rejected conn may register");

    // (b) valid creds -> registers and PING/PONG flows.
    let st = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (rd, mut wr) = st.into_split();
    let mut br = BufReader::new(rd);
    let mut info1 = String::new();
    br.read_line(&mut info1).await.unwrap();
    let connect = r#"{"verbose":false,"pedantic":false,"name":"RAWAUTH1","cluster":"test-cluster","user":"ru","pass":"rp"}"#;
    wr.write_all(format!("CONNECT {}\r\nINFO {}\r\n", connect, dialer_info).as_bytes())
        .await
        .unwrap();
    wr.flush().await.unwrap();
    wait_routes_n(&a.server, 1).await;
    wr.write_all(b"PING\r\n").await.unwrap();
    wr.flush().await.unwrap();
    let mut resp = String::new();
    tokio::time::timeout(Duration::from_secs(5), br.read_line(&mut resp))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.trim(), "PONG");
}

/// Per-URL userinfo creds (Go: sendRouteConnect reads c.route.url.User):
/// `nats://user:pass@host:port` authenticates the dial WITHOUT the global
/// --cluster-user/--cluster-pass pair.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_auth_url_userinfo_credentials() {
    let a = spawn_node_full(CLUSTER, true, vec![], None, route_auth_patch).await;
    // B has NO global cluster creds — only the URL userinfo.
    let b = spawn_node(
        CLUSTER,
        true,
        vec![format!(
            "nats://ru:rp@127.0.0.1:{}",
            a.cluster_port.unwrap()
        )],
    )
    .await;
    wait_routes(&a.server, &b.server).await;
    // Data still flows across the authenticated route.
    let mut sub_a = Raw::connect(a.client_port).await;
    sub_a.send("SUB auth.url 1\r\n").await;
    sub_a.flush().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut pub_b = Raw::connect(b.client_port).await;
    pub_b.send_pub("auth.url", b"creds-ok").await;
    let m = sub_a.next_msg().await;
    assert_eq!(m.payload, b"creds-ok");
}

/// B19 gap closure: implicit dials toward `auth_required` remotes reuse
/// the global cluster creds (Go: processImplicitRoute attaches
/// opts.Cluster.Username/Password). Chain A-B configured, A-C configured;
/// A floods C's auth_required INFO to B and B dials C with its creds —
/// full mesh, data over the authenticated implicit link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn implicit_discovery_with_auth_forms_mesh() {
    let b = spawn_node_full(CLUSTER, true, vec![], None, route_auth_patch).await;
    let a = spawn_node_full(
        CLUSTER,
        true,
        vec![format!("nats://127.0.0.1:{}", b.cluster_port.unwrap())],
        None,
        route_auth_patch,
    )
    .await;
    let c = spawn_node_full(
        CLUSTER,
        true,
        vec![format!("nats://127.0.0.1:{}", b.cluster_port.unwrap())],
        None,
        route_auth_patch,
    )
    .await;
    wait_routes_n(&a.server, 2).await;
    wait_routes_n(&c.server, 2).await;
    wait_route_pred(&a.server, "A knows B and C", |snap| {
        snap.iter()
            .map(|(id, _, _, _, _)| id)
            .collect::<std::collections::HashSet<_>>()
            .len()
            == 2
            && snap.iter().any(|(id, ..)| *id == c.server.server_id)
    })
    .await;
    // The flooded INFOs carried auth_required and B/A/C all hold the
    // global pair, so the implicit A<->C link authenticated fine.
    // Data across it: sub on C, pub on A.
    let mut sub_c = Raw::connect(c.client_port).await;
    sub_c.send("SUB auth.impl 1\r\n").await;
    sub_c.flush().await;
    wait_route_pred(&a.server, "C interest on implicit route", |snap| {
        snap.iter().any(|(id, _, _, _, ads)| {
            *id == c.server.server_id && ads.iter().any(|(acc, s)| acc == "$G" && s == "auth.impl")
        })
    })
    .await;
    let mut pub_a = Raw::connect(a.client_port).await;
    pub_a.send_pub("auth.impl", b"authed-implicit").await;
    let m = sub_c.next_msg().await;
    assert_eq!(m.payload, b"authed-implicit");
}

// ---------------------------------------------------------------------------
// B22: route cert-subject auth (cluster tls map / check-known-urls / pinned)
// ---------------------------------------------------------------------------

/// Self-signed cluster cert with an explicit CN (write_cluster_certs has
/// an empty DN); returns (cert_path, key_path, spki_fp, rdn_string) —
/// the fp/rdn come from the same x509lite paths the server uses.
fn write_route_cert(cn: &str) -> (String, String, String, String) {
    let n = CERT_DIR_N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "rust-nats-rtls-{}-{}-{}",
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
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    let fp = rust_nats_server::x509lite::spki_sha256_hex(cert.der()).unwrap();
    let rdn = rust_nats_server::x509lite::subject_rdn_string(cert.der()).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key_pair.serialize_pem()).unwrap();
    (
        cert_path.to_string_lossy().to_string(),
        key_path.to_string_lossy().to_string(),
        fp,
        rdn,
    )
}

/// Cluster TLS map auth (Go's isRouterAuthorized TLSMap branch): the
/// acceptor matches the dialer cert's subject candidates against
/// --cluster-user; CONNECT user/pass is NOT consulted. A non-matching
/// expectation rejects the route.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn route_tls_map_auth() {
    let (cert, key, _fp, rdn) = write_route_cert("routeMapLeaf");
    assert_eq!(rdn, "CN=routeMapLeaf");
    let tls = (cert.clone(), key.clone(), Some(cert.clone()));
    let a = spawn_node_full(
        CLUSTER,
        true,
        vec![],
        Some(tls.clone()),
        |o: &mut Options| {
            o.cluster_tls_map = true;
            o.cluster_user = Some(rdn.clone());
        },
    )
    .await;
    let b = spawn_node_full(
        CLUSTER,
        true,
        vec![format!("nats://127.0.0.1:{}", a.cluster_port.unwrap())],
        Some(tls.clone()),
        |_| {},
    )
    .await;
    wait_routes(&a.server, &b.server).await;
    // Data flows over the cert-authenticated route.
    let mut sub_a = Raw::connect(a.client_port).await;
    sub_a.send("SUB map.auth 1\r\n").await;
    sub_a.flush().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut pub_b = Raw::connect(b.client_port).await;
    pub_b.send_pub("map.auth", b"cert-ok").await;
    let m = sub_a.next_msg().await;
    assert_eq!(m.payload, b"cert-ok");

    // Negative: an acceptor expecting a different subject rejects the
    // very same dialer (route never registers; the dialer gets -ERR +
    // close and keeps redialing).
    let a2 = spawn_node_full(
        CLUSTER,
        true,
        vec![],
        Some(tls.clone()),
        |o: &mut Options| {
            o.cluster_tls_map = true;
            o.cluster_user = Some("CN=wrongLeaf".to_string());
        },
    )
    .await;
    let _b2 = spawn_node_full(
        CLUSTER,
        true,
        vec![format!("nats://127.0.0.1:{}", a2.cluster_port.unwrap())],
        Some(tls),
        |_| {},
    )
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        a2.server.num_routes(),
        0,
        "mismatched map expectation must reject"
    );
}

/// Cluster TLS check-known-urls (Go's TLSCheckKnownURLs branch): the
/// acceptor authorizes a dialer whose cert carries a DNS SAN matching
/// one of the acceptor's configured route hosts (RFC 6125 labels).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn route_tls_check_known_urls_auth() {
    let (cert, key, _fp, rdn) = write_route_cert("routeUrlsLeaf");
    assert_eq!(rdn, "CN=routeUrlsLeaf");
    let tls = (cert.clone(), key.clone(), Some(cert.clone()));
    // B is the acceptor with check-known-urls; its configured route host
    // "localhost" matches the dialer cert's DNS SAN. The route URL itself
    // points at a dead port — only its HOST takes part in matching (Go
    // compares url.Hostname() labels), and B never needs to dial it.
    let b = spawn_node_full(
        CLUSTER,
        true,
        vec![],
        Some(tls.clone()),
        |o: &mut Options| {
            o.cluster_tls_check_known_urls = true;
            o.routes = vec!["nats://localhost:9".to_string()];
        },
    )
    .await;
    let a = spawn_node_full(
        CLUSTER,
        true,
        vec![format!("nats://127.0.0.1:{}", b.cluster_port.unwrap())],
        Some(tls),
        |_| {},
    )
    .await;
    // B's dead-route dial loop never connects; the A->B route is the
    // only one that can form — wait on A first, then B.
    wait_routes_n(&a.server, 1).await;
    wait_routes_n(&b.server, 1).await;
    let mut sub_b = Raw::connect(b.client_port).await;
    sub_b.send("SUB known.urls 1\r\n").await;
    sub_b.flush().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut pub_a = Raw::connect(a.client_port).await;
    pub_a.send_pub("known.urls", b"urls-ok").await;
    let m = sub_b.next_msg().await;
    assert_eq!(m.payload, b"urls-ok");
}

/// Cluster TLS pinned certs (Go passes Cluster.TLSPinnedCerts to
/// doTLSHandshake on BOTH sides): a matching SPKI fingerprint is
/// accepted, a mismatch closes the conn after the TLS handshake —
/// before any protocol bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn route_tls_pinned_certs_accept_and_reject() {
    let (cert1, key1, fp1, _rdn1) = write_route_cert("pinOkLeaf");
    let (_cert2, _key2, fp2, _rdn2) = write_route_cert("pinOtherLeaf");
    assert_ne!(fp1, fp2);
    // Positive: hub pins the spoke's fingerprint.
    let a = spawn_node_full(
        CLUSTER,
        true,
        vec![],
        Some((cert1.clone(), key1.clone(), Some(cert1.clone()))),
        |o: &mut Options| {
            o.cluster_tls_pinned_certs = vec![fp1.clone()];
        },
    )
    .await;
    let b = spawn_node_full(
        CLUSTER,
        true,
        vec![format!("nats://127.0.0.1:{}", a.cluster_port.unwrap())],
        Some((cert1.clone(), key1.clone(), Some(cert1.clone()))),
        |_| {},
    )
    .await;
    wait_routes(&a.server, &b.server).await;

    // Negative: hub pins a DIFFERENT cert's fingerprint — the spoke's
    // conn is closed after the (CA-valid) TLS handshake, before any
    // protocol bytes; nothing registers on either side. b2 keeps
    // ca=cert1 so the handshake itself succeeds and the PIN check is
    // what rejects (b2 also pins fp2, exercising the dialer side).
    let a2 = spawn_node_full(
        CLUSTER,
        true,
        vec![],
        Some((cert1.clone(), key1.clone(), Some(cert1.clone()))),
        |o: &mut Options| {
            o.cluster_tls_pinned_certs = vec![fp2.clone()];
        },
    )
    .await;
    let _b2 = spawn_node_full(
        CLUSTER,
        true,
        vec![format!("nats://127.0.0.1:{}", a2.cluster_port.unwrap())],
        Some((cert1.clone(), key1, Some(cert1))),
        |o: &mut Options| {
            o.cluster_tls_pinned_certs = vec![fp2];
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        a2.server.num_routes(),
        0,
        "unpinned peer cert must be rejected"
    );
    // Dialer-side pinning too: b2 pinned fp2 but the hub serves cert1 —
    // b2's dial loop never establishes either.
    assert_eq!(_b2.server.num_routes(), 0, "dialer-side pin must reject");
}

// ---------------------------------------------------------------------------
// B25: client-side cluster discovery (connect_urls)
// ---------------------------------------------------------------------------

/// Go's connect_urls lifecycle (verified against the real server): a
/// STANDALONE server advertises no connect_urls; once a route event
/// changes the learned set, the client INFO carries the cluster-wide set
/// (own advertise URL first, then learned remotes — Go's
/// info.ClientConnectURLs order); the route registration that
/// contributes new URLs pushes an async INFO to proto>=1 clients (Go:
/// addConnectURLsAndSendINFOToClients → sendAsyncInfoToClients), and
/// fresh connections see the merged set in their initial INFO.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_urls_propagate_and_push_async_info() {
    // A with a distinctive advertise label (the label is advertised
    // verbatim — it does not need to be a real address).
    let a = spawn_node_full(CLUSTER, true, vec![], None, |o: &mut Options| {
        o.client_advertise = Some("10.9.8.7:4222".to_string());
    })
    .await;

    // Client connects BEFORE B exists. Go's lifecycle (empirically
    // verified against the real server): s.info.ClientConnectURLs is
    // only rebuilt once a route event changes the LEARNED set — a
    // standalone server advertises NO connect_urls at all.
    let st = TcpStream::connect(("127.0.0.1", a.client_port))
        .await
        .unwrap();
    let (rd, mut wr) = st.into_split();
    let mut br = BufReader::new(rd);
    let mut line = String::new();
    br.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("INFO "), "{}", line);
    let v: serde_json::Value =
        serde_json::from_str(line.strip_prefix("INFO ").unwrap().trim()).unwrap();
    assert!(
        v.get("connect_urls").is_none(),
        "standalone must not advertise connect_urls: {}",
        line
    );
    // proto:1 → eligible for async INFO pushes.
    wr.write_all(b"CONNECT {\"verbose\":false,\"proto\":1}\r\nPING\r\n")
        .await
        .unwrap();
    wr.flush().await.unwrap();
    loop {
        line.clear();
        br.read_line(&mut line).await.unwrap();
        if line.starts_with("PONG") {
            break;
        }
    }

    // B joins with its own advertise label.
    let _b = spawn_node_full(
        CLUSTER,
        true,
        vec![format!("nats://127.0.0.1:{}", a.cluster_port.unwrap())],
        None,
        |o: &mut Options| {
            o.client_advertise = Some("10.9.8.8:4222".to_string());
        },
    )
    .await;

    // The existing client must receive an async INFO with the merged set.
    let mut merged: Option<serde_json::Value> = None;
    for _ in 0..100 {
        line.clear();
        tokio::time::timeout(Duration::from_secs(5), br.read_line(&mut line))
            .await
            .expect("no async INFO arrived")
            .unwrap();
        if line.starts_with("INFO ") {
            let v: serde_json::Value =
                serde_json::from_str(line.strip_prefix("INFO ").unwrap().trim()).unwrap();
            let n = v["connect_urls"].as_array().map(|a| a.len()).unwrap_or(0);
            if n == 2 {
                merged = Some(v);
                break;
            }
        }
    }
    let v = merged.expect("async INFO with merged connect_urls never arrived");
    let urls: Vec<String> = v["connect_urls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u.as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        urls,
        vec!["10.9.8.7:4222".to_string(), "10.9.8.8:4222".to_string()],
        "own URL first, then learned remotes"
    );

    // A fresh connection sees the full set in its INITIAL INFO.
    let st2 = TcpStream::connect(("127.0.0.1", a.client_port))
        .await
        .unwrap();
    let (rd2, _w2) = st2.into_split();
    let mut br2 = BufReader::new(rd2);
    let mut l2 = String::new();
    br2.read_line(&mut l2).await.unwrap();
    let v2: serde_json::Value =
        serde_json::from_str(l2.strip_prefix("INFO ").unwrap().trim()).unwrap();
    let mut urls2: Vec<String> = v2["connect_urls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u.as_str().unwrap().to_string())
        .collect();
    urls2.sort();
    assert_eq!(
        urls2,
        vec!["10.9.8.7:4222".to_string(), "10.9.8.8:4222".to_string()]
    );
}
