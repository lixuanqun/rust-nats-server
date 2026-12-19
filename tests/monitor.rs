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
    // Go's healthz: JSON HealthStatus (golden-compared against the real
    // server — the old text/plain "ok\n" body was a divergence).
    let (head, body) = http_get(mport, "/healthz").await;
    assert!(head.starts_with("HTTP/1.1 200"), "{}", head);
    assert!(head.contains("application/json"), "{}", head);
    assert_eq!(body, r#"{"status":"ok"}"#);

    // js flags on a NON-JS server: Go stops at "!sopts.JetStream" → ok.
    for q in [
        "?js-enabled=true",
        "?js-enabled-only=1",
        "?js-server-only=1",
        "?details=true",
    ] {
        let (head, body) = http_get(mport, &format!("/healthz{}", q)).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{}: {}", q, head);
        assert_eq!(body, r#"{"status":"ok"}"#, "{}", q);
    }

    // Parameter combination rules → 400 with Go's exact JSON.
    let (head, body) = http_get(mport, "/healthz?stream=foo").await;
    assert!(head.starts_with("HTTP/1.1 400"), "{}", head);
    assert_eq!(
        body,
        r#"{"status":"error","error":"\"account\" must not be empty when checking stream health"}"#
    );
    let (head, body) = http_get(mport, "/healthz?consumer=c").await;
    assert!(head.starts_with("HTTP/1.1 400"), "{}", head);
    assert_eq!(
        body,
        r#"{"status":"error","error":"\"stream\" must not be empty when checking consumer health"}"#
    );
    // details=true → the errors-array shape with the UPPERCASE type.
    let (head, body) = http_get(mport, "/healthz?stream=foo&details=true").await;
    assert!(head.starts_with("HTTP/1.1 400"), "{}", head);
    assert_eq!(
        body,
        r#"{"status":"error","errors":[{"type":"BAD_REQUEST","error":"\"account\" must not be empty when checking stream health"}]}"#
    );

    // Bad booleans → Go's decodeBool 400 text for EVERY flag.
    for p in [
        "js-enabled",
        "js-enabled-only",
        "js-server-only",
        "js-meta-only",
        "leaf-remotes-connected",
        "operators-valid",
        "details",
    ] {
        let (head, body) = http_get(mport, &format!("/healthz?{}=maybe", p)).await;
        assert!(head.starts_with("HTTP/1.1 400"), "{}: {}", p, head);
        assert!(
            body.starts_with(&format!("Error decoding boolean for '{}':", p)),
            "{}: {}",
            p,
            body
        );
    }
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

    // /connz: one connection, Go's ConnInfo shape (B32).
    let (_, body) = http_get(mport, "/connz").await;
    let c: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(c["num_connections"], 1);
    assert_eq!(c["total"], 1);
    assert!(c.get("server_id").is_some() && c.get("now").is_some());
    assert_eq!(c["offset"], 0);
    assert_eq!(c["limit"], 1024); // Go's DefaultConnListSize
    let conn = &c["connections"][0];
    assert_eq!(conn["in_msgs"], 1);
    assert_eq!(conn["out_msgs"], 1);
    assert_eq!(conn["subscriptions"], 1);
    assert_eq!(conn["kind"].as_str(), Some("Client"));
    assert_eq!(conn["type"].as_str(), Some("nats"));
    assert_eq!(conn["ip"].as_str(), Some("127.0.0.1"));
    assert!(conn["port"].as_u64().unwrap() > 0);
    assert!(conn["pending_bytes"].as_u64().is_some());
    assert!(conn["start"].as_str().is_some());
    assert!(conn["last_activity"].as_str().is_some());
    assert!(conn["idle"].as_str().unwrap().ends_with('s'));
    // No auth parameter → no account/authorized_user (Go's rule).
    assert!(conn.get("account").is_none(), "{}", conn);
    // subs not requested → no list.
    assert!(conn.get("subscriptions_list").is_none());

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

// ---------------------------------------------------------------------------
// B16: /routez + /gatewayz (Go monitor parity)
// ---------------------------------------------------------------------------

use rust_nats_server::gateway::{accept_gateways, dial_loop as gw_dial_loop};
use rust_nats_server::route::{accept_routes, dial_loop as route_dial_loop, normalize_url};

/// Spawn a clustered node with client + monitor + cluster listeners;
/// returns (client_port, monitor_port, server).
async fn spawn_mon_node(
    cluster_name: &str,
    routes: Vec<String>,
) -> (u16, u16, std::sync::Arc<Server>) {
    let cl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_port = cl.local_addr().unwrap().port();
    let ml = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mport = ml.local_addr().unwrap().port();
    let cpl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cport = cpl.local_addr().unwrap().port();
    let opts = Options {
        monitor_port: Some(mport),
        cluster_name: cluster_name.to_string(),
        cluster_port: Some(cport),
        routes,
        ..Default::default()
    };
    let server = Server::new(opts);
    let s_serve = std::sync::Arc::clone(&server);
    let s_http = std::sync::Arc::clone(&server);
    let s_acc = std::sync::Arc::clone(&server);
    tokio::spawn(async move {
        let _ = s_serve.serve(cl).await;
    });
    tokio::spawn(async move {
        let _ = serve_http(s_http, ml).await;
    });
    tokio::spawn(async move {
        let _ = accept_routes(s_acc, cpl).await;
    });
    for url in &server.opts.routes {
        let addr = normalize_url(url).unwrap();
        let s3 = std::sync::Arc::clone(&server);
        tokio::spawn(async move {
            route_dial_loop(s3, addr).await;
        });
    }
    (client_port, mport, server)
}

/// Gateway-enabled node with client + monitor + gateway listeners;
/// returns (client_port, monitor_port, gw_port, server).
async fn spawn_gw_mon_node(
    gw_name: &str,
    gw_remotes: Vec<(String, String)>,
) -> (u16, u16, u16, std::sync::Arc<Server>) {
    let cl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_port = cl.local_addr().unwrap().port();
    let ml = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mport = ml.local_addr().unwrap().port();
    let gwl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_port = gwl.local_addr().unwrap().port();
    let opts = Options {
        monitor_port: Some(mport),
        gateway_name: Some(gw_name.to_string()),
        gateway_listen: Some(gw_port),
        gateway_remotes: gw_remotes,
        ..Default::default()
    };
    let server = Server::new(opts);
    let s_serve = std::sync::Arc::clone(&server);
    let s_http = std::sync::Arc::clone(&server);
    let s_acc = std::sync::Arc::clone(&server);
    tokio::spawn(async move {
        let _ = s_serve.serve(cl).await;
    });
    tokio::spawn(async move {
        let _ = serve_http(s_http, ml).await;
    });
    let adv = format!("127.0.0.1:{}", gw_port);
    tokio::spawn(async move {
        let _ = accept_gateways(s_acc, gwl, adv).await;
    });
    for (name, addr) in &server.opts.gateway_remotes {
        let s3 = std::sync::Arc::clone(&server);
        let (n, a) = (name.clone(), addr.clone());
        tokio::spawn(async move {
            gw_dial_loop(s3, n, a).await;
        });
    }
    (client_port, mport, gw_port, server)
}

async fn wait_for(what: &str, f: impl Fn() -> bool) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("condition never met: {}", what);
}

/// Read lines until an MSG frame header appears (the payload is left
/// buffered — tests only need the delivery proof, then drop the conn).
async fn wait_msg(br: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(400);
    while tokio::time::Instant::now() < deadline {
        let mut line = String::new();
        match tokio::time::timeout(Duration::from_millis(200), br.read_line(&mut line)).await {
            Ok(Ok(0)) => return false,
            Ok(Ok(_)) => {
                if line.starts_with("MSG ") {
                    return true;
                }
            }
            _ => return false,
        }
    }
    false
}

/// /routez mirrors Go's Routez/RouteInfo: server fields, num_routes and
/// per-conn entries with rid/remote_id/did_solicit/is_configured/ip/port/
/// uptime/idle/pending_size/in-out msgs-bytes/subscriptions/compression;
/// cross-route traffic moves the counters.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn routez_reports_cluster_connections() {
    let (a_client, a_mon, a) = spawn_mon_node("routezC", vec![]).await;
    let a_cport = a.opts.cluster_port.unwrap();
    let (b_client, b_mon, b) =
        spawn_mon_node("routezC", vec![format!("nats://127.0.0.1:{}", a_cport)]).await;
    wait_for("route mesh", || a.num_routes() >= 1 && b.num_routes() >= 1).await;

    let (_, body) = http_get(b_mon, "/routez").await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["server_id"].as_str().unwrap(), b.server_id);
    assert!(v["now"].as_str().unwrap().ends_with('Z'), "{}", body);
    assert!(v["num_routes"].as_u64().unwrap() >= 1);
    let r = &v["routes"][0];
    assert_eq!(r["remote_id"].as_str().unwrap(), a.server_id);
    assert_eq!(r["did_solicit"].as_bool(), Some(true));
    assert_eq!(r["is_configured"].as_bool(), Some(true));
    assert_eq!(r["ip"].as_str().unwrap(), "127.0.0.1");
    assert_eq!(r["port"].as_u64().unwrap(), a_cport as u64);
    assert_eq!(r["compression"].as_str().unwrap(), "off");
    assert!(r["uptime"].as_str().unwrap().ends_with('s'));
    assert!(r["start"].as_str().unwrap().contains('T'));
    for f in [
        "rid",
        "pending_size",
        "in_msgs",
        "out_msgs",
        "in_bytes",
        "out_bytes",
        "subscriptions",
    ] {
        assert!(r.get(f).is_some(), "routez entry missing {f}: {}", r);
    }

    // B subscribes, A publishes → A's out_msgs and B's in_msgs advance.
    let (mut br, mut bw) = raw_connect(b_client).await;
    send(&mut bw, "SUB routez.sub s1\r\n").await;
    flush_barrier(&mut br, &mut bw).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let (mut ar, mut aw) = raw_connect(a_client).await;
    let mut got = false;
    for _ in 0..10 {
        send(&mut aw, "PUB routez.sub 3\r\nabc\r\n").await;
        flush_barrier(&mut ar, &mut aw).await;
        if wait_msg(&mut br).await {
            got = true;
            break;
        }
    }
    assert!(got, "cross-route delivery never happened");

    let (_, body) = http_get(a_mon, "/routez").await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let out: u64 = v["routes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["out_msgs"].as_u64().unwrap_or(0))
        .sum();
    assert!(out >= 1, "A's route out_msgs did not advance: {}", body);
    let (_, body) = http_get(b_mon, "/routez").await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let inb: u64 = v["routes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["in_msgs"].as_u64().unwrap_or(0))
        .sum();
    assert!(inb >= 1, "B's route in_msgs did not advance: {}", body);
}

/// /gatewayz mirrors Go's Gatewayz: name/host/port of our gateway,
/// outbound_gateways keyed by remote name ({configured, connection}),
/// inbound_gateways keyed by name with an ARRAY of connections, and the
/// connection objects carrying Go's ConnInfo fields with kind=Gateway;
/// cross-gateway traffic moves the counters.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gatewayz_reports_both_directions() {
    let (e_client, e_mon, e_gw, e) = spawn_gw_mon_node("gwzE", vec![]).await;
    let (w_client, w_mon, _, w) = spawn_gw_mon_node(
        "gwzW",
        vec![("gwzE".to_string(), format!("127.0.0.1:{}", e_gw))],
    )
    .await;
    wait_for("gateway mesh", || {
        e.num_gateways() >= 2 && w.num_gateways() >= 2
    })
    .await;

    // West (the dialer): outbound_gateways["gwzE"] with configured=true.
    let (_, body) = http_get(w_mon, "/gatewayz").await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["name"].as_str().unwrap(), "gwzW");
    assert_eq!(
        v["port"].as_u64().unwrap(),
        w.opts.gateway_listen.unwrap() as u64
    );
    let og = &v["outbound_gateways"]["gwzE"];
    assert_eq!(og["configured"].as_bool(), Some(true));
    let c = &og["connection"];
    assert_eq!(c["kind"].as_str().unwrap(), "Gateway");
    assert_eq!(c["ip"].as_str().unwrap(), "127.0.0.1");
    assert_eq!(c["port"].as_u64().unwrap(), e_gw as u64);
    assert_eq!(c["name"].as_str().unwrap(), e.server_id);
    for f in [
        "cid",
        "start",
        "last_activity",
        "uptime",
        "idle",
        "pending_bytes",
        "in_msgs",
        "out_msgs",
        "in_bytes",
        "out_bytes",
        "subscriptions",
    ] {
        assert!(c.get(f).is_some(), "gateway conn missing {f}: {}", c);
    }
    // East (the acceptor): inbound_gateways["gwzW"] is an ARRAY; east also
    // dialed west back implicitly, so an outbound entry exists too.
    let (_, body) = http_get(e_mon, "/gatewayz").await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let ig = v["inbound_gateways"]["gwzW"]
        .as_array()
        .expect("inbound_gateways[gwzW] must be an array");
    assert!(!ig.is_empty());
    assert_eq!(ig[0]["configured"].as_bool(), Some(false));
    assert_eq!(ig[0]["connection"]["kind"].as_str().unwrap(), "Gateway");
    assert_eq!(ig[0]["connection"]["name"].as_str().unwrap(), w.server_id);
    assert!(v["outbound_gateways"]["gwzW"].is_object());

    // Drive traffic W->E and watch the counters move.
    let (mut er, mut ew) = raw_connect(e_client).await;
    send(&mut ew, "SUB gwz.sub s1\r\n").await;
    flush_barrier(&mut er, &mut ew).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let (mut wr, mut ww) = raw_connect(w_client).await;
    let mut got = false;
    for _ in 0..10 {
        send(&mut ww, "PUB gwz.sub 3\r\nabc\r\n").await;
        flush_barrier(&mut wr, &mut ww).await;
        if wait_msg(&mut er).await {
            got = true;
            break;
        }
    }
    assert!(got, "cross-gateway delivery never happened");
    let (_, body) = http_get(w_mon, "/gatewayz").await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(
        v["outbound_gateways"]["gwzE"]["connection"]["out_msgs"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "west out_msgs did not advance: {}",
        body
    );
    let (_, body) = http_get(e_mon, "/gatewayz").await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let inb: u64 = v["inbound_gateways"]["gwzW"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["connection"]["in_msgs"].as_u64().unwrap_or(0))
        .sum();
    assert!(inb >= 1, "east in_msgs did not advance: {}", body);
}

// ---------------------------------------------------------------------------
// B20: /accstatz + /leafz monitoring endpoints
// ---------------------------------------------------------------------------

/// Read lines until PONG (skipping any MSG/payload lines) so the server
/// has provably processed everything sent before it.
async fn drain_to_pong(r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) {
    loop {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(5), r.read_line(&mut line))
            .await
            .expect("pong timed out")
            .unwrap();
        if line.is_empty() || line.starts_with("PONG") {
            return;
        }
    }
}

/// Read one MSG (header + payload) from a raw client stream.
async fn read_one_msg(r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> (String, String) {
    loop {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(5), r.read_line(&mut line))
            .await
            .expect("msg timed out")
            .unwrap();
        if line.starts_with("MSG ") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            let subject = parts[1].to_string();
            let nbytes: usize = parts.last().unwrap().trim().parse().unwrap();
            let mut payload = vec![0u8; nbytes];
            r.read_exact(&mut payload).await.unwrap();
            let mut crlf = [0u8; 2];
            r.read_exact(&mut crlf).await.unwrap();
            return (subject, String::from_utf8(payload).unwrap());
        }
    }
}

/// /accstatz: Go's HandleAccountStatz shape — per-account totals with the
/// routes/leafs/gateways breakdowns; `name` falls back to the account
/// name; accounts without local conns/leafs are skipped unless
/// `?unused=true`. Field set verified against a REAL Go server (golden
/// comparison during B20 development).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accstatz_reports_account_traffic() {
    let (cport, mport, _srv) = spawn_mon_node("accstatz", vec![]).await;
    let (mut r, mut w) = raw_connect(cport).await;
    w.write_all(b"SUB acc.st 1\r\n").await.unwrap();
    for i in 0..3 {
        w.write_all(format!("PUB acc.st 2\r\nm{}\r\n", i).as_bytes())
            .await
            .unwrap();
    }
    w.write_all(b"PING\r\n").await.unwrap();
    w.flush().await.unwrap();
    drain_to_pong(&mut r).await;

    for _ in 0..100 {
        let (_, body) = http_get(mport, "/accstatz").await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(v.get("server_id").is_some() && v.get("now").is_some());
        if let Some(g) = v["account_statz"]
            .as_array()
            .and_then(|a| a.iter().find(|e| e["acc"] == "$G"))
        {
            if g["received"]["msgs"].as_u64().unwrap_or(0) >= 3 {
                assert_eq!(g["conns"].as_u64(), Some(1));
                assert_eq!(g["leafnodes"].as_u64(), Some(0));
                assert_eq!(g["total_conns"].as_u64(), Some(1));
                assert_eq!(g["name"].as_str(), Some("$G"));
                assert!(g["num_subscriptions"].as_u64().unwrap_or(0) >= 1);
                assert_eq!(g["received"]["msgs"].as_u64(), Some(3));
                assert_eq!(g["received"]["bytes"].as_u64(), Some(6));
                // Echo deliveries back to the publishing client.
                assert_eq!(g["sent"]["msgs"].as_u64(), Some(3));
                assert_eq!(g["sent"]["bytes"].as_u64(), Some(6));
                for k in ["gateways", "routes", "leafs"] {
                    assert_eq!(g["sent"][k]["msgs"].as_u64(), Some(0), "sent.{}", k);
                    assert_eq!(g["sent"][k]["bytes"].as_u64(), Some(0), "sent.{}.bytes", k);
                    assert_eq!(g["received"][k]["msgs"].as_u64(), Some(0), "recv.{}", k);
                    assert_eq!(
                        g["received"][k]["bytes"].as_u64(),
                        Some(0),
                        "recv.{}.bytes",
                        k
                    );
                }
                assert_eq!(g["slow_consumers"].as_u64(), Some(0));
                // ?unused=true is a superset (same $G entry present).
                let (_, body2) = http_get(mport, "/accstatz?unused=true").await;
                let v2: serde_json::Value = serde_json::from_str(&body2).unwrap();
                assert!(v2["account_statz"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|e| e["acc"] == "$G"));
                assert!(
                    v2["account_statz"].as_array().unwrap().len()
                        >= v["account_statz"].as_array().unwrap().len()
                );
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("/accstatz never reported the expected $G counters");
}

/// /leafz: Go's HandleLeafz shape (hub + spoke), incl. `?subs=1` and
/// `?acc=` filters, the is_spoke role flag, the "not supported"
/// compression default, and the cross-hop leafs breakdown in /accstatz
/// on BOTH sides of the link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leafz_reports_leafnodes_and_cross_traffic() {
    use rust_nats_server::leaf::{
        accept_leaves, dial_loop as leaf_dial_loop, resolve_spoke_auth, split_leaf_url,
    };

    // Hub: clients + monitor + leafnode listener.
    let cl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_cport = cl.local_addr().unwrap().port();
    let ml = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_mport = ml.local_addr().unwrap().port();
    let ll = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_lport = ll.local_addr().unwrap().port();
    let hub = Server::new(Options {
        monitor_port: Some(hub_mport),
        leaf_listen: Some(hub_lport),
        // Hub and spoke MUST differ: same cluster name is rejected
        // ("LeafNode Has Same Cluster Name", Go parity).
        cluster_name: "b20hub".to_string(),
        ..Default::default()
    });
    {
        let s = std::sync::Arc::clone(&hub);
        tokio::spawn(async move {
            let _ = s.serve(cl).await;
        });
        let s = std::sync::Arc::clone(&hub);
        tokio::spawn(async move {
            let _ = serve_http(s, ml).await;
        });
        let s = std::sync::Arc::clone(&hub);
        tokio::spawn(async move {
            let _ = accept_leaves(s, ll).await;
        });
    }

    // Spoke: clients + monitor, dials the hub.
    let cl2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let spoke_cport = cl2.local_addr().unwrap().port();
    let ml2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let spoke_mport = ml2.local_addr().unwrap().port();
    let spoke = Server::new(Options {
        monitor_port: Some(spoke_mport),
        cluster_name: "b20spoke".to_string(),
        leaf_remotes: vec![format!("nats-leaf://127.0.0.1:{}", hub_lport)],
        ..Default::default()
    });
    {
        let s = std::sync::Arc::clone(&spoke);
        tokio::spawn(async move {
            let _ = s.serve(cl2).await;
        });
        let s = std::sync::Arc::clone(&spoke);
        tokio::spawn(async move {
            let _ = serve_http(s, ml2).await;
        });
    }
    for url in &spoke.opts.leaf_remotes {
        let (addr, creds) = split_leaf_url(url).unwrap();
        let auth = resolve_spoke_auth(&spoke.opts, creds).unwrap();
        let s = std::sync::Arc::clone(&spoke);
        tokio::spawn(async move {
            leaf_dial_loop(s, addr, auth).await;
        });
    }

    // Spoke client subscribes; its interest must show up on the hub's
    // leaf conn.
    let (mut sr, mut sw) = raw_connect(spoke_cport).await;
    sw.write_all(b"SUB lz.test 1\r\nPING\r\n").await.unwrap();
    sw.flush().await.unwrap();
    drain_to_pong(&mut sr).await;

    let mut leaf0 = serde_json::Value::Null;
    for _ in 0..100 {
        let (_, body) = http_get(hub_mport, "/leafz?subs=1").await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(v.get("server_id").is_some() && v.get("now").is_some());
        // The registration snapshot ALWAYS carries the loop-detection
        // sub ($LDS.<...>, Go parity: it rides ln.subs too), so waiting
        // on `subscriptions >= 1` can capture a window where the
        // client's LS+ lz.test is still in flight — wait for the actual
        // subject to show up in the list.
        if v["leafnodes"].as_u64().unwrap_or(0) == 1
            && v["leafs"][0]["subscriptions"].as_u64().unwrap_or(0) >= 1
            && v["leafs"][0]["subscriptions_list"]
                .as_array()
                .map(|a| a.iter().any(|s| s.as_str() == Some("lz.test")))
                .unwrap_or(false)
        {
            leaf0 = v["leafs"][0].clone();
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!leaf0.is_null(), "hub /leafz never showed the spoke's sub");
    assert_eq!(leaf0["is_spoke"].as_bool(), Some(false));
    assert_eq!(leaf0["account"].as_str(), Some("$G"));
    assert_eq!(leaf0["ip"].as_str(), Some("127.0.0.1"));
    assert!(leaf0["port"].as_u64().unwrap_or(0) > 0);
    assert_eq!(leaf0["compression"].as_str(), Some("not supported"));
    assert!(!leaf0["name"].as_str().unwrap_or("").is_empty());
    assert!(leaf0["subscriptions_list"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s.as_str() == Some("lz.test")));
    assert!(leaf0.get("in_msgs").is_some() && leaf0.get("out_bytes").is_some());

    // Filters: acc match / no match.
    let (_, body) = http_get(hub_mport, "/leafz?acc=$G").await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["leafnodes"].as_u64(), Some(1));
    let (_, body) = http_get(hub_mport, "/leafz?acc=NOPE").await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["leafnodes"].as_u64(), Some(0));
    // Spoke side: it dialed, so is_spoke = true.
    let (_, body) = http_get(spoke_mport, "/leafz").await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["leafnodes"].as_u64(), Some(1));
    assert_eq!(v["leafs"][0]["is_spoke"].as_bool(), Some(true));

    // Hub publishes -> crosses the leaf link -> spoke client receives.
    let (_hr, mut hw) = raw_connect(hub_cport).await;
    hw.write_all(b"PUB lz.test 5\r\nhello\r\nPING\r\n")
        .await
        .unwrap();
    hw.flush().await.unwrap();
    let (subject, payload) = read_one_msg(&mut sr).await;
    assert_eq!(subject, "lz.test");
    assert_eq!(payload, "hello");

    // Counters: hub leaf out_msgs + accstatz sent.leafs; spoke leaf
    // in_msgs + accstatz received.leafs (and its own client delivery).
    let mut ok_hub = false;
    let mut ok_spoke = false;
    for _ in 0..100 {
        if !ok_hub {
            let (_, body) = http_get(hub_mport, "/leafz").await;
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            let (_, abody) = http_get(hub_mport, "/accstatz").await;
            let a: serde_json::Value = serde_json::from_str(&abody).unwrap();
            let g = a["account_statz"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["acc"] == "$G")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            if v["leafs"][0]["out_msgs"].as_u64().unwrap_or(0) >= 1
                && g["sent"]["leafs"]["msgs"].as_u64().unwrap_or(0) >= 1
                && g["sent"]["msgs"].as_u64().unwrap_or(0) >= 1
            {
                ok_hub = true;
            }
        }
        if !ok_spoke {
            let (_, body) = http_get(spoke_mport, "/leafz").await;
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            let (_, abody) = http_get(spoke_mport, "/accstatz").await;
            let a: serde_json::Value = serde_json::from_str(&abody).unwrap();
            let g = a["account_statz"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["acc"] == "$G")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            if v["leafs"][0]["in_msgs"].as_u64().unwrap_or(0) >= 1
                && g["received"]["leafs"]["msgs"].as_u64().unwrap_or(0) >= 1
                && g["received"]["msgs"].as_u64().unwrap_or(0) >= 1
                && g["sent"]["msgs"].as_u64().unwrap_or(0) >= 1
            {
                ok_spoke = true;
            }
        }
        if ok_hub && ok_spoke {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("cross-hop counters never reached expectations (hub={ok_hub}, spoke={ok_spoke})");
}

// ---------------------------------------------------------------------------
// B30: /subsz detail (Go's Subsz shape: stats + subscriptions_list with
// account/subject/qgroup/sid/msgs/max/cid, (cid,sid,subject) sort,
// offset/limit pagination, acc + test filters, Go's exact 400 bodies)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subsz_details_parity() {
    let (cport, mport) = spawn_all().await;

    // Client 1: plain sub, queue sub, wildcard sub with a max_msgs cap.
    let (mut r1, mut w1) = raw_connect(cport).await;
    send(
        &mut w1,
        "SUB sz.a 1\r\nSUB sz.* q1 2\r\nSUB sz.c.> 3\r\nUNSUB 3 2\r\n",
    )
    .await;
    flush_barrier(&mut r1, &mut w1).await;
    // Client 2: one plain sub on the same subject.
    let (mut r2, mut w2) = raw_connect(cport).await;
    send(&mut w2, "SUB sz.a 9\r\n").await;
    flush_barrier(&mut r2, &mut w2).await;

    // Two publishes on sz.a: hit sid 1 (cid A), the q1 group (sid 2,
    // cid A) and sid 9 (cid B) — msgs becomes 2 for each.
    send(&mut w2, "PUB sz.a 2\r\nhi\r\nPUB sz.a 2\r\nhi\r\n").await;
    flush_barrier(&mut r2, &mut w2).await;
    flush_barrier(&mut r1, &mut w1).await;

    // 1. Default: stats fields, NO subscriptions_list (Go: only with
    //    subs=1 — and omitempty means never an empty array).
    let (head, body) = http_get(mport, "/subsz").await;
    assert!(head.starts_with("HTTP/1.1 200"), "{}", head);
    let s: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(s.get("server_id").is_some() && s.get("now").is_some());
    assert_eq!(s["num_subscriptions"].as_u64(), Some(4));
    assert_eq!(s["total"].as_u64(), Some(0));
    assert_eq!(s["offset"].as_u64(), Some(0));
    assert_eq!(s["limit"].as_u64(), Some(1024)); // Go DefaultSubListSize
    for f in [
        "num_cache",
        "num_inserts",
        "num_removes",
        "num_matches",
        "cache_hit_rate",
        "max_fanout",
        "avg_fanout",
    ] {
        assert!(s.get(f).is_some(), "missing stats field {}", f);
    }
    assert!(s["num_inserts"].as_u64().unwrap() >= 4);
    assert!(s["num_matches"].as_u64().unwrap() >= 2);
    assert!(s.get("subscriptions_list").is_none());

    // 2. subs=1: the four details, sorted by (cid, sid, subject).
    let (_, body) = http_get(mport, "/subsz?subs=1").await;
    let s: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(s["total"].as_u64(), Some(4));
    let list = s["subscriptions_list"].as_array().unwrap();
    assert_eq!(list.len(), 4);
    let key = |d: &serde_json::Value| {
        (
            d["cid"].as_u64().unwrap(),
            d["sid"].as_str().unwrap().to_string(),
        )
    };
    let keys: Vec<_> = list.iter().map(key).collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted, "list must be sorted by (cid, sid)");
    // Find the sz.a sub of client 1: full SubDetail field set.
    let d = list
        .iter()
        .find(|d| d["sid"].as_str() == Some("1"))
        .expect("sid 1 missing");
    assert_eq!(d["account"].as_str(), Some("$G"));
    assert_eq!(d["subject"].as_str(), Some("sz.a"));
    assert_eq!(d["msgs"].as_u64(), Some(2));
    assert!(d["cid"].as_u64().unwrap() > 0);
    assert!(d.get("qgroup").is_none(), "plain sub has no qgroup");
    assert!(d.get("max").is_none(), "uncapped sub has no max");
    // The queue sub carries qgroup; the capped sub carries max=2.
    let q = list
        .iter()
        .find(|d| d["sid"].as_str() == Some("2"))
        .expect("sid 2 missing");
    assert_eq!(q["qgroup"].as_str(), Some("q1"));
    assert_eq!(q["msgs"].as_u64(), Some(2));
    let capped = list
        .iter()
        .find(|d| d["sid"].as_str() == Some("3"))
        .expect("sid 3 missing");
    assert_eq!(capped["subject"].as_str(), Some("sz.c.>"));
    assert_eq!(capped["max"].as_u64(), Some(2));
    assert_eq!(capped["msgs"].as_u64(), Some(0));

    // 3. test= filter: only subs a publish on sz.a would reach
    //    (sz.a x2 + the sz.* queue; NOT sz.c.>).
    let (_, body) = http_get(mport, "/subsz?subs=1&test=sz.a").await;
    let s: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(s["total"].as_u64(), Some(3));
    let list = s["subscriptions_list"].as_array().unwrap();
    assert!(list.iter().all(|d| d["subject"].as_str() != Some("sz.c.>")));

    // 4. acc filter: $G matches everything, unknown account → zero
    //    stats and no list (Go: the Range skips non-matching accounts).
    let (_, body) = http_get(mport, "/subsz?subs=1&acc=$G").await;
    let s: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(s["num_subscriptions"].as_u64(), Some(4));
    let (_, body) = http_get(mport, "/subsz?subs=1&acc=NOPE").await;
    let s: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(s["num_subscriptions"].as_u64(), Some(0));
    assert_eq!(s["total"].as_u64(), Some(0));
    assert!(s.get("subscriptions_list").is_none());

    // 5. Pagination: offset/limit slice the sorted list; total stays
    //    the filtered count; offset echoes the REQUESTED value even
    //    beyond the end (Go reports sz.Offset, not the clamped slice).
    let (_, body) = http_get(mport, "/subsz?subs=1&offset=1&limit=2").await;
    let s: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(s["total"].as_u64(), Some(4));
    assert_eq!(s["offset"].as_u64(), Some(1));
    assert_eq!(s["limit"].as_u64(), Some(2));
    assert_eq!(s["subscriptions_list"].as_array().unwrap().len(), 2);
    let (_, body) = http_get(mport, "/subsz?subs=1&offset=99").await;
    let s: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(s["total"].as_u64(), Some(4));
    assert_eq!(s["offset"].as_u64(), Some(99));
    assert!(s.get("subscriptions_list").is_none());

    // 6. Invalid test subject → 400 with Go's exact body.
    let (head, body) = http_get(mport, "/subsz?subs=1&test=sz.*").await;
    assert!(head.starts_with("HTTP/1.1 400"), "{}", head);
    assert_eq!(
        body,
        "invalid test subject, must be valid publish subject: sz.*"
    );

    // 7. Bad subs bool → Go's decodeBool 400 body.
    let (head, body) = http_get(mport, "/subsz?subs=maybe").await;
    assert!(head.starts_with("HTTP/1.1 400"), "{}", head);
    assert!(
        body.starts_with("Error decoding boolean for 'subs':"),
        "{}",
        body
    );

    // 8. Bad offset int → Go's decodeInt 400 body.
    let (head, body) = http_get(mport, "/subsz?offset=abc").await;
    assert!(head.starts_with("HTTP/1.1 400"), "{}", head);
    assert!(
        body.starts_with("Error decoding int for 'offset':"),
        "{}",
        body
    );
}

// ---------------------------------------------------------------------------
// B32: /connz detail parity (Go's ConnInfo/Connz) + /varz ws block
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connz_details_parity() {
    let (cport, mport) = spawn_all().await;

    // Client with CONNECT metadata + two subs (one queue) + traffic.
    let (mut r1, mut w1) = raw_connect_meta(cport).await;
    send(&mut w1, "SUB cz.a 1\r\nSUB cz.* q1 2\r\n").await;
    flush_barrier(&mut r1, &mut w1).await;
    send(&mut w1, "PUB cz.a 2\r\nhi\r\n").await;
    flush_barrier(&mut r1, &mut w1).await;

    // ?subs=1 → subject list (Go: newSubsList).
    let (_, body) = http_get(mport, "/connz?subs=1").await;
    let c: serde_json::Value = serde_json::from_str(&body).unwrap();
    let conn = &c["connections"][0];
    assert_eq!(conn["name"].as_str(), Some("probe"));
    assert_eq!(conn["lang"].as_str(), Some("rust-test"));
    assert_eq!(conn["version"].as_str(), Some("0.1"));
    let mut subs: Vec<String> = conn["subscriptions_list"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect();
    subs.sort();
    assert_eq!(subs, vec!["cz.*".to_string(), "cz.a".to_string()]);

    // ?subs=detail → newClientSubDetail fields (NO account field).
    let (_, body) = http_get(mport, "/connz?subs=detail").await;
    let c: serde_json::Value = serde_json::from_str(&body).unwrap();
    let conn = &c["connections"][0];
    let det = conn["subscriptions_list_detail"].as_array().unwrap();
    assert_eq!(det.len(), 2);
    let q = det.iter().find(|d| d["sid"].as_str() == Some("2")).unwrap();
    assert_eq!(q["qgroup"].as_str(), Some("q1"));
    assert_eq!(q["msgs"].as_u64(), Some(1));
    assert_eq!(q["cid"].as_u64(), conn["cid"].as_u64());
    assert!(q.get("account").is_none(), "{}", q);

    // Pagination echoes + slices; total is the CURRENT match count.
    let (_, body) = http_get(mport, "/connz?offset=0&limit=1").await;
    let c: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(c["total"], 1);
    assert_eq!(c["limit"], 1);
    assert_eq!(c["offset"], 0);
    let (_, body) = http_get(mport, "/connz?offset=99").await;
    let c: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(c["total"], 1);
    assert_eq!(c["num_connections"], 0);
    assert_eq!(c["offset"], 99);

    // acc filter: $G matches, unknown does not.
    let (_, body) = http_get(mport, "/connz?acc=$G").await;
    let c: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(c["total"], 1);
    let (_, body) = http_get(mport, "/connz?acc=NOPE").await;
    let c: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(c["total"], 0);

    // ?auth=1 → name_tag (Go's getNameTag account-name fallback); no
    // authorized_user/account here (no auth configured, account is $G).
    let (_, body) = http_get(mport, "/connz?auth=1").await;
    let c: serde_json::Value = serde_json::from_str(&body).unwrap();
    let conn = &c["connections"][0];
    assert_eq!(conn["name_tag"].as_str(), Some("$G"));
    assert!(conn.get("authorized_user").is_none(), "{}", conn);
    assert!(conn.get("account").is_none(), "{}", conn);

    // Decode errors use Go's bodies.
    let (head, body) = http_get(mport, "/connz?subs=maybe").await;
    assert!(head.starts_with("HTTP/1.1 400"), "{}", head);
    assert!(
        body.starts_with("Error decoding boolean for 'subs':"),
        "{}",
        body
    );
    let (head, _) = http_get(mport, "/connz?limit=x").await;
    assert!(head.starts_with("HTTP/1.1 400"), "{}", head);

    // /varz always carries the (here empty) websocket + mqtt blocks and
    // Go's count names (leafnodes/remotes) plus now.
    let (_, body) = http_get(mport, "/varz").await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(v["websocket"].as_object().unwrap().is_empty());
    assert!(v["mqtt"].as_object().unwrap().is_empty());
    assert_eq!(v["leafnodes"], 0);
    assert!(v.get("remotes").is_some());
    assert!(v["now"].as_str().is_some());
}

/// raw_connect with a CONNECT carrying name/lang/version metadata.
async fn raw_connect_meta(
    port: u16,
) -> (
    BufReader<tokio::net::tcp::OwnedReadHalf>,
    tokio::net::tcp::OwnedWriteHalf,
) {
    let st = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    st.set_nodelay(true).unwrap();
    let (r, mut w) = st.into_split();
    let mut r = BufReader::new(r);
    let mut line = String::new();
    r.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("INFO "), "expected INFO, got {}", line);
    w.write_all(
        b"CONNECT {\"verbose\":false,\"name\":\"probe\",\"lang\":\"rust-test\",\"version\":\"0.1\"}\r\n",
    )
    .await
    .unwrap();
    w.flush().await.unwrap();
    (r, w)
}
