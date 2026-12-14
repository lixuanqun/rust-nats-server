//! Integration tests for the HTTP monitoring endpoints.

use std::time::Duration;

use rust_nats_server::monitor::serve_http;
use rust_nats_server::server::Server;
use rust_nats_server::Options;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

async fn spawn_all() -> (u16, u16) {
    let cl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ml = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cport = cl.local_addr().unwrap().port();
    let mport = ml.local_addr().unwrap().port();

    let opts = Options {
        monitor_port: Some(mport),
        ..Default::default()
    };
    let server = Server::new(opts);
    let s2 = std::sync::Arc::clone(&server);
    tokio::spawn(async move {
        let _ = server.serve(cl).await;
    });
    tokio::spawn(async move {
        let _ = serve_http(s2, ml).await;
    });
    (cport, mport)
}

/// Minimal HTTP/1.1 GET; returns (status line, body).
async fn http_get(port: u16, path: &str) -> (String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        path
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&out).to_string();
    let mut parts = text.splitn(2, "\r\n\r\n");
    let head = parts.next().unwrap_or("").to_string();
    let body = parts.next().unwrap_or("").to_string();
    (head, body)
}

/// Compact raw NATS client for driving traffic.
async fn raw_connect(
    port: u16,
) -> (
    BufReader<tokio::net::tcp::OwnedReadHalf>,
    tokio::net::tcp::OwnedWriteHalf,
) {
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
    // Read INFO line.
    let mut r = BufReader::new(r);
    let mut line = String::new();
    r.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("INFO "), "expected INFO, got {}", line);
    w.write_all(b"CONNECT {\"verbose\":false}\r\n")
        .await
        .unwrap();
    w.flush().await.unwrap();
    (r, w)
}

async fn send(w: &mut tokio::net::tcp::OwnedWriteHalf, data: &str) {
    w.write_all(data.as_bytes()).await.unwrap();
    w.flush().await.unwrap();
}

async fn flush_barrier(
    r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: &mut tokio::net::tcp::OwnedWriteHalf,
) {
    send(w, "PING\r\n").await;
    let mut line = String::new();
    loop {
        line.clear();
        tokio::time::timeout(Duration::from_secs(5), r.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        if line.trim_end() == "PONG" {
            break;
        }
    }
}

#[tokio::test]
async fn healthz_ok() {
    let (_, mport) = spawn_all().await;
    let (head, body) = http_get(mport, "/healthz").await;
    assert!(head.starts_with("HTTP/1.1 200"), "{}", head);
    assert_eq!(body.trim(), "ok");
}

#[tokio::test]
async fn not_found() {
    let (_, mport) = spawn_all().await;
    let (head, _) = http_get(mport, "/nope").await;
    assert!(head.starts_with("HTTP/1.1 404"), "{}", head);
}

#[tokio::test]
async fn index_page() {
    let (_, mport) = spawn_all().await;
    let (head, body) = http_get(mport, "/").await;
    assert!(head.starts_with("HTTP/1.1 200"), "{}", head);
    assert!(body.contains("/varz"));
}

#[tokio::test]
async fn varz_reflects_traffic() {
    let (cport, mport) = spawn_all().await;
    let (mut r, mut w) = raw_connect(cport).await;

    send(&mut w, "SUB mon.test 1\r\n").await;
    flush_barrier(&mut r, &mut w).await;
    send(&mut w, "PUB mon.test 5\r\nhello\r\n").await;
    // PONG is queued after the self-delivered MSG, so this barrier both
    // drains the MSG frame and proves the PUB counters are finalized.
    flush_barrier(&mut r, &mut w).await;

    let (_, body) = http_get(mport, "/varz").await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["connections"], 1);
    assert_eq!(v["total_connections"], 1);
    assert_eq!(v["subscriptions"], 1);
    assert_eq!(v["in_msgs"], 1);
    assert_eq!(v["out_msgs"], 1);
    assert_eq!(v["in_bytes"], 5);
    assert!(v["out_bytes"].as_u64().unwrap() > 0);
    assert_eq!(v["server_name"], "rust-nats-server");
    assert!(v["uptime"].as_str().unwrap().ends_with('s'));

    // /connz: one connection with its counters.
    let (_, body) = http_get(mport, "/connz").await;
    let c: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(c["num_connections"], 1);
    let conn = &c["connections"][0];
    assert_eq!(conn["in_msgs"], 1);
    assert_eq!(conn["out_msgs"], 1);
    assert_eq!(conn["subscriptions"], 1);
    assert!(conn["address"].as_str().unwrap().starts_with("127.0.0.1:"));

    // /subsz
    let (_, body) = http_get(mport, "/subsz").await;
    let s: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(s["num_subscriptions"], 1);

    // After disconnect, counters drop to zero live connections.
    drop(w);
    drop(r);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (_, body) = http_get(mport, "/varz").await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["connections"], 0);
    assert_eq!(v["total_connections"], 1);
    assert_eq!(v["subscriptions"], 0);
}
