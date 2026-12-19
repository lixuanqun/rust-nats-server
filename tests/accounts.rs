//! Integration tests for account isolation: users bound to different
//! accounts share subject names but never see each other's traffic —
//! locally and across routes.

use std::sync::Arc;
use std::time::Duration;

use rust_nats_server::opts::UserCred;
use rust_nats_server::route::{accept_routes, dial_loop, normalize_url};
use rust_nats_server::server::Server;
use rust_nats_server::Options;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

/// Users: a1/pa in account ACCT_A, b1/pb in account ACCT_B.
fn two_account_users() -> Vec<UserCred> {
    vec![
        UserCred::in_account("ACCT_A", "a1", "pa"),
        UserCred::in_account("ACCT_B", "b1", "pb"),
    ]
}

async fn spawn_server(users: Vec<UserCred>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let opts = Options {
        users,
        ..Default::default()
    };
    let server = Server::new(opts);
    tokio::spawn(async move {
        let _ = server.serve(listener).await;
    });
    port
}

struct Raw {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
}

impl Raw {
    /// Connect and authenticate as user/pass.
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

    /// Read the next MSG, returning (subject, payload). Panics on -ERR.
    async fn next_msg(&mut self) -> (String, Vec<u8>) {
        loop {
            let mut line = String::new();
            tokio::time::timeout(Duration::from_secs(5), self.r.read_line(&mut line))
                .await
                .expect("next_msg timed out")
                .unwrap();
            let line = line.trim_end().to_string();
            assert!(!line.starts_with("-ERR"), "server error: {}", line);
            if !line.starts_with("MSG ") {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            let (subject, nbytes) = match parts.len() {
                4 => (parts[1].to_string(), parts[3].parse::<usize>().unwrap()),
                5 => (parts[1].to_string(), parts[4].parse::<usize>().unwrap()),
                _ => panic!("malformed MSG: {}", line),
            };
            let mut payload = vec![0u8; nbytes + 2];
            self.r.read_exact(&mut payload).await.unwrap();
            payload.truncate(nbytes);
            return (subject, payload);
        }
    }

    async fn next_msg_timeout(&mut self, d: Duration) -> Option<(String, Vec<u8>)> {
        tokio::time::timeout(d, self.next_msg()).await.ok()
    }
}

#[tokio::test]
async fn accounts_isolate_local_pubsub() {
    let port = spawn_server(two_account_users()).await;
    let mut a = Raw::connect_auth(port, "a1", "pa").await;
    let mut b = Raw::connect_auth(port, "b1", "pb").await;

    // Both accounts subscribe to the SAME subject name.
    a.send("SUB shared.topic 1\r\n").await;
    b.send("SUB shared.topic 1\r\n").await;
    a.flush().await;
    b.flush().await;

    // a1 publishes: only the ACCT_A subscriber must receive it.
    a.send_pub("shared.topic", b"from-A").await;
    let (subj, payload) = a.next_msg().await;
    assert_eq!(subj, "shared.topic");
    assert_eq!(payload, b"from-A");
    assert!(
        b.next_msg_timeout(Duration::from_millis(300))
            .await
            .is_none(),
        "ACCT_B must NOT see ACCT_A's message"
    );

    // b1 publishes: only the ACCT_B subscriber must receive it.
    b.send_pub("shared.topic", b"from-B").await;
    let (_, payload) = b.next_msg().await;
    assert_eq!(payload, b"from-B");
    assert!(
        a.next_msg_timeout(Duration::from_millis(300))
            .await
            .is_none(),
        "ACCT_A must NOT see ACCT_B's message"
    );
}

#[tokio::test]
async fn accounts_isolate_wildcards_and_queues() {
    let port = spawn_server(two_account_users()).await;
    let mut a1 = Raw::connect_auth(port, "a1", "pa").await;
    let mut b1 = Raw::connect_auth(port, "b1", "pb").await;

    // Wildcard sub in A; queue sub with the SAME queue name in B.
    a1.send("SUB q.> 1\r\n").await;
    b1.send("SUB q.> workers 1\r\n").await;
    a1.flush().await;
    b1.flush().await;

    a1.send_pub("q.job", b"a-only").await;
    let (_, payload) = a1.next_msg().await;
    assert_eq!(payload, b"a-only");
    // B's queue group shares the name but not the account: no delivery.
    assert!(
        b1.next_msg_timeout(Duration::from_millis(300))
            .await
            .is_none(),
        "queue groups must not cross accounts"
    );

    b1.send_pub("q.job", b"b-only").await;
    let (_, payload) = b1.next_msg().await;
    assert_eq!(payload, b"b-only");
    assert!(
        a1.next_msg_timeout(Duration::from_millis(300))
            .await
            .is_none(),
        "wildcard sub must not cross accounts"
    );
}

#[tokio::test]
async fn wrong_account_credentials_rejected() {
    let port = spawn_server(two_account_users()).await;
    // Right password, wrong user -> rejected.
    let mut c = Raw::connect_auth(port, "a1", "pb").await;
    c.send("PING\r\n").await;
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(2), c.r.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    // Server sends -ERR then closes (read may yield the err or EOF).
    assert!(
        line.is_empty() || line.starts_with("-ERR"),
        "expected rejection, got: {}",
        line
    );
}

// ---- cross-route account isolation ----

struct Node {
    server: Arc<Server>,
    client_port: u16,
    cluster_port: Option<u16>,
}

async fn spawn_node(cluster_name: &str, want_cluster: bool, routes: Vec<String>) -> Node {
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
        users: two_account_users(),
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
        cluster_port: cport,
    }
}

#[tokio::test]
async fn accounts_isolate_across_routes() {
    let a = spawn_node("acct-cluster", true, vec![]).await;
    let b = spawn_node(
        "acct-cluster",
        false,
        vec![format!("127.0.0.1:{}", a.cluster_port.unwrap())],
    )
    .await;
    // Wait for the route.
    for _ in 0..100 {
        if a.server.num_routes() == 1 && b.server.num_routes() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(a.server.num_routes(), 1);
    assert_eq!(b.server.num_routes(), 1);

    // ACCT_A subscriber on server A; publishers on server B.
    let mut sub_a = Raw::connect_auth(a.client_port, "a1", "pa").await;
    let mut pub_b_a = Raw::connect_auth(b.client_port, "a1", "pa").await;
    let mut pub_b_b = Raw::connect_auth(b.client_port, "b1", "pb").await;

    sub_a.send("SUB cross.acct 1\r\n").await;
    sub_a.flush().await;
    // Let RS+ (account-scoped) propagate over the route.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Same account across the route: delivered.
    pub_b_a.send_pub("cross.acct", b"a-cross").await;
    let (subj, payload) = sub_a.next_msg().await;
    assert_eq!(subj, "cross.acct");
    assert_eq!(payload, b"a-cross");

    // Different account, same subject: must NOT cross the route.
    pub_b_b.send_pub("cross.acct", b"b-cross").await;
    assert!(
        sub_a
            .next_msg_timeout(Duration::from_millis(400))
            .await
            .is_none(),
        "ACCT_B traffic must not leak into ACCT_A across routes"
    );
}

#[tokio::test]
async fn connz_reports_accounts() {
    // Server with monitor port + two-account users.
    let cl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cport = cl.local_addr().unwrap().port();
    let ml = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mport = ml.local_addr().unwrap().port();
    let opts = Options {
        users: two_account_users(),
        monitor_port: Some(mport),
        ..Default::default()
    };
    let server = Server::new(opts);
    let s = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = s.serve(cl).await;
    });
    tokio::spawn(async move {
        let _ = rust_nats_server::monitor::serve_http(server, ml).await;
    });

    let _a = Raw::connect_auth(cport, "a1", "pa").await;
    let _b = Raw::connect_auth(cport, "b1", "pb").await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    // GET /connz?auth=1 and check the per-connection account field.
    // (Go's rule, mirrored in B32: `account` only renders under auth=1
    // and only when it is NOT the global account.)
    let mut ms = TcpStream::connect(("127.0.0.1", mport)).await.unwrap();
    ms.write_all(b"GET /connz?auth=1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    ms.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out).to_string();
    let body = text.split_once("\r\n\r\n").unwrap().1;
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    let accounts: Vec<String> = v["connections"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["account"].as_str().map(String::from))
        .collect();
    assert!(accounts.contains(&"ACCT_A".to_string()), "{:?}", accounts);
    assert!(accounts.contains(&"ACCT_B".to_string()), "{:?}", accounts);
    // auth=1 also surfaces the authenticated user (Go: getRawAuthUser).
    let users: Vec<String> = v["connections"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["authorized_user"].as_str().map(String::from))
        .collect();
    assert!(users.contains(&"a1".to_string()), "{:?}", users);
    assert!(users.contains(&"b1".to_string()), "{:?}", users);
}
