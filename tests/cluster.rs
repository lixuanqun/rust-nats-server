//! Integration tests for route clustering: two in-process servers forming
//! a full mesh, clients on each side, cross-server routing.

use std::time::Duration;

use rust_nats_server::route::{accept_routes, dial_loop, normalize_url};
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
