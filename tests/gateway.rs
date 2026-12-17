//! Integration tests for super-cluster gateways: two in-process Rust
//! servers connected by name, clients on each side, cross-gateway pubsub /
//! request-reply (_GR_ mapping) / queue groups / headers, and the Go-parity
//! rejection rules.

use std::sync::Arc;
use std::time::Duration;

use rust_nats_server::opts::UserCred;
use rust_nats_server::server::Server;
use rust_nats_server::Options;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

struct GwNode {
    server: Arc<Server>,
    client_port: u16,
    gw_port: Option<u16>,
}

/// Spawn a server with gateway name `gw_name`; `want_listen` opens the
/// gateway accept port, `remotes` are explicit (name, host:port) dials.
async fn spawn_gw_node(gw_name: &str, want_listen: bool, remotes: Vec<(String, String)>) -> GwNode {
    spawn_gw_node_full(gw_name, want_listen, remotes, |_| {}).await
}

/// Full-control spawner: `patch` tweaks the Options (accounts etc.)
/// before the server is built.
async fn spawn_gw_node_full(
    gw_name: &str,
    want_listen: bool,
    remotes: Vec<(String, String)>,
    patch: impl FnOnce(&mut Options),
) -> GwNode {
    let cl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_port = cl.local_addr().unwrap().port();
    let (gwl, gw_port) = if want_listen {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = l.local_addr().unwrap().port();
        (Some(l), Some(p))
    } else {
        (None, None)
    };
    let mut opts = Options {
        gateway_name: Some(gw_name.to_string()),
        gateway_listen: gw_port,
        gateway_remotes: remotes,
        ..Default::default()
    };
    patch(&mut opts);
    let server = Server::new(opts);
    let s = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = s.serve(cl).await;
    });
    if let Some(l) = gwl {
        let s = Arc::clone(&server);
        let adv = format!("127.0.0.1:{}", gw_port.unwrap());
        tokio::spawn(async move {
            let _ = rust_nats_server::gateway::accept_gateways(s, l, adv).await;
        });
    }
    for (name, addr) in &server.opts.gateway_remotes {
        let s = Arc::clone(&server);
        let (n, a) = (name.clone(), addr.clone());
        tokio::spawn(async move {
            rust_nats_server::gateway::dial_loop(s, n, a).await;
        });
    }
    GwNode {
        server,
        client_port,
        gw_port,
    }
}

async fn wait_gateways(server: &Server, n: usize) {
    for _ in 0..100 {
        if server.num_gateways() >= n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "gateway count never reached {}: got {}",
        n,
        server.num_gateways()
    );
}

/// Compact raw NATS client (same shape as the other integration suites).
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

    /// Connect to a raw port WITHOUT reading INFO (gateway port probes).
    async fn connect_raw(port: u16) -> Self {
        let st = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        st.set_nodelay(true).unwrap();
        let (r, w) = st.into_split();
        Self {
            r: BufReader::new(r),
            w,
        }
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
            if line.starts_with("-ERR") {
                panic!("server error: {}", line);
            }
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

    /// Like `connect` but authenticates into a non-$G account.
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
        let cj = format!(
            "CONNECT {{\"verbose\":false,\"user\":\"{}\",\"pass\":\"{}\"}}\r\n",
            user, pass
        );
        w.write_all(cj.as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        Self { r, w }
    }

    /// Next MSG within `d`, or None (for asserting non-delivery).
    async fn next_msg_timeout(&mut self, d: Duration) -> Option<Msg> {
        tokio::time::timeout(d, self.next_msg()).await.ok()
    }
}

/// Publish until the subscriber sees a message (interest propagation across
/// the fresh gateway link is async; the retry loop absorbs that race).
async fn publish_until_delivered(pubc: &mut Raw, sub: &mut Raw, subject: &str, payload: &[u8]) {
    for attempt in 0..20 {
        pubc.send_pub(subject, payload).await;
        if tokio::time::timeout(Duration::from_millis(300), sub.next_msg())
            .await
            .is_ok()
        {
            return;
        }
        let _ = attempt;
    }
    panic!("delivery never arrived for {}", subject);
}

// ---------------------------------------------------------------------------

#[tokio::test]
async fn handshake_and_implicit_dialback() {
    // Only A configures the remote; B must dial back implicitly (Go:
    // processImplicitGateway) so both directions carry traffic.
    let b = spawn_gw_node("gwB", true, vec![]).await;
    let a = spawn_gw_node(
        "gwA",
        true,
        vec![(
            "gwB".to_string(),
            format!("127.0.0.1:{}", b.gw_port.unwrap()),
        )],
    )
    .await;
    // A: outbound(gwB) + inbound(from B's dial-back) = 2
    wait_gateways(&a.server, 2).await;
    // B: inbound(from A) + implicit outbound(gwA) = 2
    wait_gateways(&b.server, 2).await;
}

#[tokio::test]
async fn cross_gateway_pubsub_both_directions() {
    let b = spawn_gw_node("gwB2", true, vec![]).await;
    let a = spawn_gw_node(
        "gwA2",
        true,
        vec![(
            "gwB2".to_string(),
            format!("127.0.0.1:{}", b.gw_port.unwrap()),
        )],
    )
    .await;
    wait_gateways(&a.server, 2).await;
    wait_gateways(&b.server, 2).await;

    // A subscribes, B publishes (wildcard).
    let mut sub_a = Raw::connect(a.client_port).await;
    sub_a.send("SUB gw.a.> s1\r\n").await;
    sub_a.flush().await;
    let mut pub_b = Raw::connect(b.client_port).await;
    publish_until_delivered(&mut pub_b, &mut sub_a, "gw.a.test", b"b-to-a").await;

    // B subscribes, A publishes.
    let mut sub_b = Raw::connect(b.client_port).await;
    sub_b.send("SUB gw.b.* s1\r\n").await;
    sub_b.flush().await;
    let mut pub_a = Raw::connect(a.client_port).await;
    publish_until_delivered(&mut pub_a, &mut sub_b, "gw.b.x", b"a-to-b").await;
}

#[tokio::test]
async fn cross_gateway_request_reply() {
    // The full _GR_ mapped-reply round trip: A requests, B responds, the
    // response finds A's inbox via the cluster/server hashes.
    let b = spawn_gw_node("gwB3", true, vec![]).await;
    let a = spawn_gw_node(
        "gwA3",
        true,
        vec![(
            "gwB3".to_string(),
            format!("127.0.0.1:{}", b.gw_port.unwrap()),
        )],
    )
    .await;
    wait_gateways(&a.server, 2).await;
    wait_gateways(&b.server, 2).await;

    // Responder on B.
    let mut resp_b = Raw::connect(b.client_port).await;
    resp_b.send("SUB svc.echo s1\r\n").await;
    resp_b.flush().await;

    // Requester on A.
    let mut req_a = Raw::connect(a.client_port).await;
    req_a.send("SUB _INBOX.a.1 s2\r\n").await;
    req_a.flush().await;

    let mut got = None;
    for _ in 0..20 {
        req_a
            .send_pub_reply("svc.echo", "_INBOX.a.1", b"ping")
            .await;
        // B's responder sees the request with a _GR_-mapped reply.
        match tokio::time::timeout(Duration::from_millis(300), resp_b.next_msg()).await {
            Ok(m) => {
                assert_eq!(m.subject, "svc.echo");
                let reply = m.reply.expect("request must carry a mapped reply");
                assert!(
                    reply.starts_with("_GR_."),
                    "reply must be gateway-mapped, got {}",
                    reply
                );
                // Respond on the mapped subject.
                resp_b.send_pub(&reply, b"pong").await;
                // A receives it on the original inbox (prefix stripped).
                match tokio::time::timeout(Duration::from_millis(500), req_a.next_msg()).await {
                    Ok(back) => {
                        assert_eq!(back.subject, "_INBOX.a.1");
                        assert_eq!(back.payload, b"pong");
                        got = Some(back);
                        break;
                    }
                    Err(_) => continue,
                }
            }
            Err(_) => continue,
        }
    }
    assert!(
        got.is_some(),
        "request/reply across gateway never completed"
    );
}

#[tokio::test]
async fn cross_gateway_queue_group_single_delivery() {
    // Queue members ONLY on B: publishes on A must reach exactly one
    // member on B (interest advertised via RS+ with queue weight).
    let b = spawn_gw_node("gwB4", true, vec![]).await;
    let a = spawn_gw_node(
        "gwA4",
        true,
        vec![(
            "gwB4".to_string(),
            format!("127.0.0.1:{}", b.gw_port.unwrap()),
        )],
    )
    .await;
    wait_gateways(&a.server, 2).await;
    wait_gateways(&b.server, 2).await;

    let mut q_b = Raw::connect(b.client_port).await;
    q_b.send("SUB q.remote wg q1\r\n").await;
    q_b.flush().await;
    let mut pub_a = Raw::connect(a.client_port).await;
    // Give the RS+ (queue form) time to cross, then publish.
    let mut received = 0;
    for _ in 0..10 {
        pub_a.send_pub("q.remote", b"task").await;
    }
    while let Ok(m) = tokio::time::timeout(Duration::from_millis(500), q_b.next_msg()).await {
        assert_eq!(m.subject, "q.remote");
        received += 1;
    }
    assert_eq!(received, 10, "queue delivery across gateway lost messages");

    // Members on BOTH sides: a publish on A delivers once (locally); the
    // remote group must NOT receive a second copy (one delivery total).
    let mut q_a = Raw::connect(a.client_port).await;
    q_a.send("SUB q.both wg q2\r\n").await;
    q_a.flush().await;
    let mut q_b2 = Raw::connect(b.client_port).await;
    q_b2.send("SUB q.both wg q3\r\n").await;
    q_b2.flush().await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    for _ in 0..6 {
        pub_a.send_pub("q.both", b"once").await;
    }
    let mut a_count = 0;
    while tokio::time::timeout(Duration::from_millis(400), q_a.next_msg())
        .await
        .is_ok()
    {
        a_count += 1;
    }
    let mut b_count = 0;
    while tokio::time::timeout(Duration::from_millis(400), q_b2.next_msg())
        .await
        .is_ok()
    {
        b_count += 1;
    }
    assert_eq!(
        a_count + b_count,
        6,
        "queue group must deliver exactly once per message (a={}, b={})",
        a_count,
        b_count
    );
}

#[tokio::test]
async fn cross_gateway_headers() {
    let b = spawn_gw_node("gwB5", true, vec![]).await;
    let a = spawn_gw_node(
        "gwA5",
        true,
        vec![(
            "gwB5".to_string(),
            format!("127.0.0.1:{}", b.gw_port.unwrap()),
        )],
    )
    .await;
    wait_gateways(&a.server, 2).await;
    wait_gateways(&b.server, 2).await;

    // A subscribes, B publishes with headers (HMSG across the gateway).
    let mut sub_a = Raw::connect(a.client_port).await;
    sub_a.send("SUB hdr.gw s1\r\n").await;
    sub_a.flush().await;
    let mut pub_b = Raw::connect(b.client_port).await;
    let h = b"NATS/1.0\r\nX-T: gw\r\n\r\n";
    for _ in 0..20 {
        pub_b.send_hpub("hdr.gw", h, b"body").await;
        if let Ok(m) = tokio::time::timeout(Duration::from_millis(300), sub_a.next_msg()).await {
            assert_eq!(m.subject, "hdr.gw");
            assert_eq!(m.headers.as_deref(), Some(&h[..]));
            assert_eq!(m.payload, b"body");
            return;
        }
    }
    panic!("header message never crossed the gateway");
}

#[tokio::test]
async fn rejects_client_on_gateway_port() {
    // A plain client CONNECT (carrying "lang") on the gateway port gets
    // Go's rejection error and a close.
    let a = spawn_gw_node("gwA6", true, vec![]).await;
    let mut raw = Raw::connect_raw(a.gw_port.unwrap()).await;
    // Read (and ignore) the gateway INFO first.
    let mut info = String::new();
    raw.r.read_line(&mut info).await.unwrap();
    assert!(info.starts_with("INFO "));
    raw.send(r#"CONNECT {"lang":"rust","version":"0.1"}"#).await;
    raw.send("\r\n").await;
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(5), raw.r.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert!(line.starts_with("-ERR"), "expected -ERR, got {}", line);
    // Connection is closed afterwards.
    let mut rest = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(5), raw.r.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    let _ = n; // 0 == EOF
    assert_eq!(a.server.num_gateways(), 0);
}

#[tokio::test]
async fn rejects_self_connect() {
    // Dialing our OWN gateway: the INFO shows our own gateway name and the
    // outbound side refuses ("tried to connect to ourselves", Go parity).
    let a = spawn_gw_node("gwA7", true, vec![]).await;
    let port = a.gw_port.unwrap();
    let srv = Arc::clone(&a.server);
    let handle = tokio::spawn(async move {
        rust_nats_server::gateway::dial_loop(
            srv,
            "gwA7".to_string(),
            format!("127.0.0.1:{}", port),
        )
        .await;
    });
    // The dial loop retries forever; give it a few attempts and verify no
    // gateway ever registers.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(a.server.num_gateways(), 0, "self-connect must be rejected");
    handle.abort();
}

#[tokio::test]
async fn interest_withdraw_stops_delivery() {
    // UNSUB on B propagates RS- to A's outbound interest; subsequent
    // publishes on A must no longer cross.
    let b = spawn_gw_node("gwB8", true, vec![]).await;
    let a = spawn_gw_node(
        "gwA8",
        true,
        vec![(
            "gwB8".to_string(),
            format!("127.0.0.1:{}", b.gw_port.unwrap()),
        )],
    )
    .await;
    wait_gateways(&a.server, 2).await;
    wait_gateways(&b.server, 2).await;

    let mut sub_b = Raw::connect(b.client_port).await;
    sub_b.send("SUB un.pub s1\r\n").await;
    sub_b.flush().await;
    let mut pub_a = Raw::connect(a.client_port).await;
    publish_until_delivered(&mut pub_a, &mut sub_b, "un.pub", b"first").await;

    sub_b.send("UNSUB s1\r\n").await;
    sub_b.flush().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    pub_a.send_pub("un.pub", b"second").await;
    // Nothing may arrive on B within a quiet window.
    if let Ok(m) = tokio::time::timeout(Duration::from_millis(400), sub_b.next_msg()).await {
        panic!("message arrived after UNSUB: {:?}", m);
    }
}

/// B11: multi-account gateways — non-$G accounts flow across the super
/// cluster, accounts stay isolated, and interest churn (UNSUB → SUB) on a
/// non-$G account resumes delivery. Under interest-only mode no A-/A+
/// markers are sent (Go drops them); account interest rides RS± frames,
/// with each connection's first RS+ per account wrapped in cmd(2)/cmd(3)
/// AllSubs brackets (the exact rule Go enforces — see compat scenario C).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_account_pubsub_isolation_and_churn() {
    let users = |o: &mut Options| {
        o.users = vec![
            UserCred {
                account: "ACC1".to_string(),
                user: "gwu1".to_string(),
                pass: "gwp1".to_string(),
            },
            UserCred {
                account: "ACC2".to_string(),
                user: "gwu2".to_string(),
                pass: "gwp2".to_string(),
            },
        ];
    };
    let east = spawn_gw_node_full("east", true, vec![], users).await;
    let egw = east.gw_port.unwrap();
    let west = spawn_gw_node_full(
        "west",
        true,
        vec![("east".to_string(), format!("127.0.0.1:{}", egw))],
        users,
    )
    .await;
    wait_gateways(&east.server, 2).await;
    wait_gateways(&west.server, 2).await;

    // ACC1 and ACC2 subscribers on EAST.
    let mut e1 = Raw::connect_auth(east.client_port, "gwu1", "gwp1").await;
    e1.send("SUB acc1.sub s1\r\n").await;
    e1.flush().await;
    let mut e2 = Raw::connect_auth(east.client_port, "gwu2", "gwp2").await;
    e2.send("SUB acc2.sub s2\r\n").await;
    e2.flush().await;

    // WEST ACC1 publishes; the interest race is absorbed by the retry
    // loop, and the message must arrive on EAST's ACC1 subscriber.
    let mut w1 = Raw::connect_auth(west.client_port, "gwu1", "gwp1").await;
    publish_until_delivered(&mut w1, &mut e1, "acc1.sub", b"cross-acc1").await;

    // Account isolation: WEST ACC2 publishing to ACC1's subject must NOT
    // reach the ACC1 subscriber, and ACC1 -> ACC2's subject must not
    // reach the ACC2 subscriber.
    let mut w2 = Raw::connect_auth(west.client_port, "gwu2", "gwp2").await;
    w2.send_pub("acc1.sub", b"wrong-account").await;
    assert!(
        e1.next_msg_timeout(Duration::from_millis(500))
            .await
            .is_none(),
        "ACC2 publish leaked into ACC1"
    );
    w1.send_pub("acc2.sub", b"leak-attempt").await;
    assert!(
        e2.next_msg_timeout(Duration::from_millis(500))
            .await
            .is_none(),
        "ACC1 publish leaked into ACC2"
    );

    // Interest churn: east's ACC1 interest vanishes (UNSUB → RS-), then a
    // new subscription re-advertises it (bare RS+ — the account was
    // already bracket-introduced on this connection). Delivery MUST
    // resume; a second bracket is neither sent nor needed.
    e1.send("UNSUB s1\r\n").await;
    e1.flush().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    e1.send("SUB acc1.sub s3\r\n").await;
    e1.flush().await;
    publish_until_delivered(&mut w1, &mut e1, "acc1.sub", b"resumed").await;
}

/// Cluster-and-gateway node spawner mirroring main.rs wiring (client +
/// gateway listener + optional cluster listener + route/gateway dials).
/// Returns the node and its cluster port.
async fn spawn_cluster_gw_node(
    gw_name: &str,
    gw_remotes: Vec<(String, String)>,
    cluster_name: &str,
    want_cluster_listen: bool,
    routes: Vec<String>,
) -> (GwNode, Option<u16>) {
    use rust_nats_server::route::{accept_routes, dial_loop as route_dial_loop, normalize_url};
    let cl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_port = cl.local_addr().unwrap().port();
    let gwl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_port = gwl.local_addr().unwrap().port();
    let (cpl, cport) = if want_cluster_listen {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = l.local_addr().unwrap().port();
        (Some(l), Some(p))
    } else {
        (None, None)
    };
    let opts = Options {
        gateway_name: Some(gw_name.to_string()),
        gateway_listen: Some(gw_port),
        gateway_remotes: gw_remotes,
        cluster_name: cluster_name.to_string(),
        cluster_port: cport,
        routes,
        ..Default::default()
    };
    let server = Server::new(opts);
    let s = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = s.serve(cl).await;
    });
    {
        let s = Arc::clone(&server);
        let adv = format!("127.0.0.1:{}", gw_port);
        tokio::spawn(async move {
            let _ = rust_nats_server::gateway::accept_gateways(s, gwl, adv).await;
        });
    }
    if let Some(l) = cpl {
        let s = Arc::clone(&server);
        tokio::spawn(async move {
            let _ = accept_routes(s, l).await;
        });
    }
    for url in &server.opts.routes {
        let addr = normalize_url(url).unwrap();
        let s = Arc::clone(&server);
        tokio::spawn(async move {
            route_dial_loop(s, addr).await;
        });
    }
    for (name, addr) in &server.opts.gateway_remotes {
        let s = Arc::clone(&server);
        let (n, a) = (name.clone(), addr.clone());
        tokio::spawn(async move {
            rust_nats_server::gateway::dial_loop(s, n, a).await;
        });
    }
    (
        GwNode {
            server,
            client_port,
            gw_port: Some(gw_port),
        },
        cport,
    )
}

/// B12: gossip discovery — chain topology (A dials B, B dials C; A never
/// configured C). B gossips gwC to A's outbound connection when A's
/// inbound registers, A dials C, and C's dial-backs complete the full
/// mesh: every node ends with 2 outbound + 2 inbound connections, and
/// the A<->C link — which exists only via gossip — carries data.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gossip_completes_full_mesh() {
    let c = spawn_gw_node("gwC", true, vec![]).await;
    let cgw = c.gw_port.unwrap();
    let b = spawn_gw_node(
        "gwB",
        true,
        vec![("gwC".to_string(), format!("127.0.0.1:{}", cgw))],
    )
    .await;
    let bgw = b.gw_port.unwrap();
    let a = spawn_gw_node(
        "gwA",
        true,
        vec![("gwB".to_string(), format!("127.0.0.1:{}", bgw))],
    )
    .await;

    for n in [&a, &b, &c] {
        wait_gateways(&n.server, 4).await;
    }

    // A <-> C exists only via gossip (A dialed gwC from B's gossip INFO,
    // C dialed A back on inbound registration).
    let mut ca = Raw::connect(a.client_port).await;
    ca.send("SUB gossip.mesh s1\r\n").await;
    ca.flush().await;
    let mut cc = Raw::connect(c.client_port).await;
    publish_until_delivered(&mut cc, &mut ca, "gossip.mesh", b"via-gossip").await;
}

/// B12: Go floods the local cluster with gossip when a gateway connection
/// registers (forwardNewGatewayToLocalCluster) and tells fresh routes
/// about every gateway it has an outbound to (sendGatewayConfigsToRoute),
/// so EVERY cluster member dials every remote gateway even when only one
/// member is configured. x2 here has no gateway remotes at all: its
/// outbound to gwY can only come from x1's route gossip.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gossip_floods_via_route_to_cluster_peer() {
    let y = spawn_gw_node("gwY", true, vec![]).await;
    let ygw = y.gw_port.unwrap();
    let (_x1, x1cp) = spawn_cluster_gw_node(
        "gwX",
        vec![("gwY".to_string(), format!("127.0.0.1:{}", ygw))],
        "clX",
        true,
        vec![],
    )
    .await;
    let (x2, _) = spawn_cluster_gw_node(
        "gwX",
        vec![],
        "clX",
        true,
        vec![format!("nats://127.0.0.1:{}", x1cp.unwrap())],
    )
    .await;

    // x2 dials gwY purely from route gossip; Y dials the gwX cluster back.
    wait_gateways(&x2.server, 1).await;
    wait_gateways(&y.server, 2).await;

    // Data both ways across the gossip-established links: Y's interest
    // reaches x2 via its own outbound conn, x2's interest reaches Y via
    // the x1 hop (route RS+ rebroadcast to gateways).
    let mut sy = Raw::connect(y.client_port).await;
    sy.send("SUB flood.back s2\r\n").await;
    sy.flush().await;
    let mut px2 = Raw::connect(x2.client_port).await;
    publish_until_delivered(&mut px2, &mut sy, "flood.back", b"x2-to-y").await;

    let mut sx2 = Raw::connect(x2.client_port).await;
    sx2.send("SUB flood.test s1\r\n").await;
    sx2.flush().await;
    let mut py = Raw::connect(y.client_port).await;
    publish_until_delivered(&mut py, &mut sx2, "flood.test", b"y-to-x2").await;
}

/// B13: gateway user/pass auth (Go parity: one gateway username/password
/// pair — the acceptor validates CONNECT before anything else with
/// -ERR 'Authorization Violation' + close; the dialer's credentials come
/// from the remote-URL userinfo, else the global config; the acceptor's
/// INFO advertises auth_required).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_auth_userpass() {
    let east = spawn_gw_node_full("eastA", true, vec![], |o: &mut Options| {
        o.gateway_user = Some("gwU".to_string());
        o.gateway_pass = Some("gwP".to_string());
    })
    .await;
    let egw = east.gw_port.unwrap();
    // West presents credentials via remote-URL userinfo (Go: url.User
    // wins over the global gateway username/password).
    let west = spawn_gw_node(
        "westA",
        true,
        vec![("eastA".to_string(), format!("gwU:gwP@127.0.0.1:{}", egw))],
    )
    .await;
    wait_gateways(&east.server, 2).await;
    wait_gateways(&west.server, 2).await;

    // Data flows on the authenticated link.
    let mut ce = Raw::connect(east.client_port).await;
    ce.send("SUB auth.ok s1\r\n").await;
    ce.flush().await;
    let mut cw = Raw::connect(west.client_port).await;
    publish_until_delivered(&mut cw, &mut ce, "auth.ok", b"authenticated").await;

    // Raw dialer with the WRONG password: east's INFO#1 advertises
    // auth_required, then -ERR 'Authorization Violation' and EOF.
    let mut bad = Raw::connect_raw(egw).await;
    let mut info = String::new();
    bad.r.read_line(&mut info).await.unwrap();
    assert!(info.starts_with("INFO "), "{}", info);
    assert!(
        info.contains("\"auth_required\":true"),
        "INFO missing auth_required: {}",
        info
    );
    bad.send(
        r#"CONNECT {"verbose":false,"pedantic":false,"name":"bad","gateway":"badGW","user":"gwU","pass":"WRONG"}"#,
    )
    .await;
    bad.send("\r\n").await;
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(5), bad.r.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(line.trim(), "-ERR 'Authorization Violation'");
    let mut rest = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(5), bad.r.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0, "expected EOF after auth violation");
    // The rejected CONNECT registered nothing: still just the west pair.
    assert_eq!(east.server.num_gateways(), 2);
}

/// B13: reject_unknown_cluster (Go: processGatewayConnect refuses names
/// not in the configured remotes with the OWN gateway name in the error;
/// configured gateways still connect normally).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_reject_unknown_cluster() {
    // westOK listens only; east (reject_unknown) is configured with it.
    let west = spawn_gw_node("westOK", true, vec![]).await;
    let wgw = west.gw_port.unwrap();
    let east = spawn_gw_node_full(
        "gwRJ",
        true,
        vec![("westOK".to_string(), format!("127.0.0.1:{}", wgw))],
        |o: &mut Options| {
            o.gateway_reject_unknown = true;
        },
    )
    .await;
    // east dials westOK, westOK dials back: the configured pair meshes.
    wait_gateways(&east.server, 2).await;

    // A stranger's CONNECT is refused with Go's exact error (the message
    // carries the ACCEPTOR's own gateway name) and nothing registers.
    let mut raw = Raw::connect_raw(east.gw_port.unwrap()).await;
    let mut info = String::new();
    raw.r.read_line(&mut info).await.unwrap();
    assert!(info.starts_with("INFO "));
    raw.send(r#"CONNECT {"verbose":false,"pedantic":false,"name":"s","gateway":"strangerGW"}"#)
        .await;
    raw.send("\r\n").await;
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(5), raw.r.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        line.trim(),
        r#"-ERR 'Connection to gateway "gwRJ" rejected'"#
    );
    let mut rest = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(5), raw.r.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0, "expected EOF after rejection");
    assert_eq!(east.server.num_gateways(), 2);
}

// ---------------------------------------------------------------------------
// B15: gateway TLS pinned certs + cert-subject auth (TLSMap)
// ---------------------------------------------------------------------------

/// Self-signed localhost cert with a custom CN; returns (cert PEM path,
/// key PEM path, SPKI sha256 hex fingerprint, Go-pkix subject RDN
/// string). The fingerprint/subject come from the same x509lite code the
/// server uses — cross-checked against real Go in the unit tests and
/// against openssl/Go in the compat scenarios.
fn write_gw_cert(cn: &str) -> (String, String, String, String) {
    write_gw_cert_san(cn, &[])
}

/// Like `write_gw_cert`, with extra DNS SANs (B17: TLSMap tries DNS SAN
/// candidates and check-known-urls matches them against configured
/// remote hosts).
fn write_gw_cert_san(cn: &str, extra_dns: &[&str]) -> (String, String, String, String) {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("rust-nats-gwtls-{}-{}", std::process::id(), nanos));
    std::fs::create_dir_all(&dir).unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.subject_alt_names = vec![
        rcgen::SanType::DnsName("localhost".try_into().unwrap()),
        rcgen::SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))),
    ];
    for d in extra_dns {
        params
            .subject_alt_names
            .push(rcgen::SanType::DnsName((*d).try_into().unwrap()));
    }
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

/// B15: pinned certs (Go: matchesPinnedCert on BOTH handshake sides,
/// fingerprint = hex sha256 of the peer leaf's DER SPKI). A dialer whose
/// cert matches the pin meshes and carries data; a dialer with a
/// different key is closed at handshake time and never registers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_tls_pinned_certs_accept_and_reject() {
    let (cert, key, fp, _) = write_gw_cert("gw-pinned");
    let (c_e, k_e, f_e) = (cert.clone(), key.clone(), fp.clone());
    let east = spawn_gw_node_full("eastP", true, vec![], move |o: &mut Options| {
        o.gw_tls_ca = Some(c_e.clone()); // mutual: the self-signed cert anchors itself
        o.gw_tls_cert = Some(c_e);
        o.gw_tls_key = Some(k_e);
        o.gw_tls_pinned_certs = vec![f_e];
    })
    .await;
    let egw = east.gw_port.unwrap();
    // Good dialer: same cert → same SPKI → pin matches.
    let (c_w, k_w) = (cert.clone(), key.clone());
    let west = spawn_gw_node_full(
        "westP",
        true,
        vec![("eastP".to_string(), format!("127.0.0.1:{}", egw))],
        move |o: &mut Options| {
            o.gw_tls_ca = Some(c_w.clone());
            o.gw_tls_cert = Some(c_w);
            o.gw_tls_key = Some(k_w);
        },
    )
    .await;
    wait_gateways(&east.server, 2).await;
    wait_gateways(&west.server, 2).await;

    // Data flows over the pinned+encrypted link.
    let mut ce = Raw::connect(east.client_port).await;
    ce.send("SUB pin.ok s1\r\n").await;
    ce.flush().await;
    let mut cw = Raw::connect(west.client_port).await;
    publish_until_delivered(&mut cw, &mut ce, "pin.ok", b"pinned").await;

    // Bad dialer: a DIFFERENT key pair → different SPKI → east closes it
    // at handshake time; nothing ever registers on east.
    let (cert2, key2, _, _) = write_gw_cert("gw-intruder");
    let intruder = spawn_gw_node_full(
        "westBAD",
        true,
        vec![("eastP".to_string(), format!("127.0.0.1:{}", egw))],
        move |o: &mut Options| {
            o.gw_tls_ca = Some(cert); // same anchor; the KEY differs → pin fails
            o.gw_tls_cert = Some(cert2);
            o.gw_tls_key = Some(key2);
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        east.server.num_gateways(),
        2,
        "the unpinned dialer must never register on east"
    );
    assert_eq!(
        intruder.server.num_gateways(),
        0,
        "east closes the unpinned conn before registration"
    );
}

/// B15: TLSMap cert-subject auth (Go: isGatewayAuthorized →
/// checkClientTLSCertSubject; the subject RDN string is the username and
/// must equal the configured gateway user; CONNECT user/pass are not
/// consulted). Matching CN meshes without any CONNECT credentials; a
/// cert with a different CN gets -ERR 'Authorization Violation'.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_tls_map_auth() {
    let (cert, key, _, rdn) = write_gw_cert("gwuser");
    assert_eq!(rdn, "CN=gwuser");
    let (c_e, k_e, rdn_e) = (cert.clone(), key.clone(), rdn.clone());
    let east = spawn_gw_node_full("eastM", true, vec![], move |o: &mut Options| {
        o.gw_tls_ca = Some(c_e.clone());
        o.gw_tls_cert = Some(c_e);
        o.gw_tls_key = Some(k_e);
        o.gw_tls_map = true;
        o.gateway_user = Some(rdn_e); // "CN=gwuser"
    })
    .await;
    let egw = east.gw_port.unwrap();
    // Dialer with the SAME cert (CN=gwuser) and NO user/pass in CONNECT.
    let (c_w, k_w) = (cert.clone(), key.clone());
    let west = spawn_gw_node_full(
        "westM",
        true,
        vec![("eastM".to_string(), format!("127.0.0.1:{}", egw))],
        move |o: &mut Options| {
            o.gw_tls_ca = Some(c_w.clone());
            o.gw_tls_cert = Some(c_w);
            o.gw_tls_key = Some(k_w);
        },
    )
    .await;
    wait_gateways(&east.server, 2).await;
    wait_gateways(&west.server, 2).await;
    let mut ce = Raw::connect(east.client_port).await;
    ce.send("SUB map.ok s1\r\n").await;
    ce.flush().await;
    let mut cw = Raw::connect(west.client_port).await;
    publish_until_delivered(&mut cw, &mut ce, "map.ok", b"mapped").await;

    // Intruder: different CN → subject != gateway_user → violation.
    let (cert2, key2, _, rdn2) = write_gw_cert("intruder");
    assert_eq!(rdn2, "CN=intruder");
    let bad = spawn_gw_node_full(
        "westBAD2",
        true,
        vec![("eastM".to_string(), format!("127.0.0.1:{}", egw))],
        move |o: &mut Options| {
            o.gw_tls_ca = Some(cert);
            o.gw_tls_cert = Some(cert2);
            o.gw_tls_key = Some(key2);
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        east.server.num_gateways(),
        2,
        "the wrong-CN dialer must never register on east"
    );
    assert_eq!(bad.server.num_gateways(), 0);
}

/// B17: TLSMap matches ANY of Go's username candidates, not just the
/// subject: here the acceptor's gateway user is a DNS SAN of the peer
/// cert (the CN is deliberately different), proving the SAN candidate
/// path (Go: checkClientTLSCertSubject tries emails → DNS SANs → URIs →
/// rdn+DCs → rdn).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_tls_map_auth_via_san_candidate() {
    let (cert, key, _, rdn) = write_gw_cert_san("different-cn", &["map.example.com"]);
    assert_eq!(rdn, "CN=different-cn");
    let (c_e, k_e) = (cert.clone(), key.clone());
    let east = spawn_gw_node_full("eastS", true, vec![], move |o: &mut Options| {
        o.gw_tls_ca = Some(c_e.clone());
        o.gw_tls_cert = Some(c_e);
        o.gw_tls_key = Some(k_e);
        o.gw_tls_map = true;
        // The username is the DNS SAN — NOT the subject RDN string.
        o.gateway_user = Some("map.example.com".to_string());
    })
    .await;
    let egw = east.gw_port.unwrap();
    let (c_w, k_w) = (cert.clone(), key.clone());
    let west = spawn_gw_node_full(
        "westS",
        true,
        vec![("eastS".to_string(), format!("127.0.0.1:{}", egw))],
        move |o: &mut Options| {
            o.gw_tls_ca = Some(c_w.clone());
            o.gw_tls_cert = Some(c_w);
            o.gw_tls_key = Some(k_w);
        },
    )
    .await;
    wait_gateways(&east.server, 2).await;
    wait_gateways(&west.server, 2).await;
    let mut ce = Raw::connect(east.client_port).await;
    ce.send("SUB san.ok s1\r\n").await;
    ce.flush().await;
    let mut cw = Raw::connect(west.client_port).await;
    publish_until_delivered(&mut cw, &mut ce, "san.ok", b"san-mapped").await;
}

/// B17: --gw-tls-check-known-urls (Go's TLSCheckKnownURLs): a peer whose
/// cert carries a DNS SAN matching one of the CONFIGURED gateway remote
/// hosts is authorized with no user/pass anywhere; a cert without a
/// matching SAN gets -ERR 'Authorization Violation'.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_tls_check_known_urls_auth() {
    let (cert, key, _, _) = write_gw_cert_san("whoever", &["peer.example.com"]);
    let (c_e, k_e) = (cert.clone(), key.clone());
    // east has "peer.example.com" among its configured remotes (the dial
    // itself never succeeds — the host does not resolve; it only feeds
    // the known-URLs match, exactly like Go's opts.Gateway.Gateways).
    let east = spawn_gw_node_full(
        "eastU",
        true,
        vec![("gwPEER".to_string(), "peer.example.com:7999".to_string())],
        move |o: &mut Options| {
            o.gw_tls_ca = Some(c_e.clone());
            o.gw_tls_cert = Some(c_e);
            o.gw_tls_key = Some(k_e);
            o.gw_tls_check_known_urls = true;
        },
    )
    .await;
    let egw = east.gw_port.unwrap();
    let (c_w, k_w) = (cert.clone(), key.clone());
    let west = spawn_gw_node_full(
        "westU",
        true,
        vec![("eastU".to_string(), format!("127.0.0.1:{}", egw))],
        move |o: &mut Options| {
            o.gw_tls_ca = Some(c_w.clone());
            o.gw_tls_cert = Some(c_w);
            o.gw_tls_key = Some(k_w);
        },
    )
    .await;
    wait_gateways(&east.server, 2).await;
    wait_gateways(&west.server, 2).await;
    let mut ce = Raw::connect(east.client_port).await;
    ce.send("SUB known.ok s1\r\n").await;
    ce.flush().await;
    let mut cw = Raw::connect(west.client_port).await;
    publish_until_delivered(&mut cw, &mut ce, "known.ok", b"known-url").await;

    // Intruder: a cert whose SANs do NOT match any configured remote
    // host → rejected at CONNECT.
    let (cert2, key2, _, _) = write_gw_cert_san("intruder", &["other.example.org"]);
    let bad = spawn_gw_node_full(
        "westBAD3",
        true,
        vec![("eastU".to_string(), format!("127.0.0.1:{}", egw))],
        move |o: &mut Options| {
            o.gw_tls_ca = Some(cert);
            o.gw_tls_cert = Some(cert2);
            o.gw_tls_key = Some(key2);
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(east.server.num_gateways(), 2);
    assert_eq!(bad.server.num_gateways(), 0);
}
