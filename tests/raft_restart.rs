//! B3: crash/restart recovery for raft-replicated streams, at PROCESS
//! level. Three real server binaries form a full-mesh cluster with an R3
//! stream; node 3 is SIGKILLed (crash semantics: no graceful shutdown),
//! two more messages are acked while it is down, then it restarts on the
//! same store dir and must rejoin the group and converge to EXACTLY 5
//! messages — proving the durable journal + sm.json + the stream's
//! raft-index marker recover state without duplication or loss.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_rust-nats-server")
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn unique_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "rns-restart-{}-{}-{}",
        tag,
        std::process::id(),
        nanos
    ))
}

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Spawn one server process: client port, cluster port, monitor port,
/// explicit routes, JetStream store dir. stdout/stderr land in the node's
/// store dir for post-mortem debugging.
fn spawn_proc(
    client_port: u16,
    cluster_port: u16,
    monitor_port: u16,
    routes: &[u16],
    dir: &Path,
) -> KillOnDrop {
    std::fs::create_dir_all(dir).unwrap();
    let log = std::fs::File::create(dir.join("server.log")).unwrap();
    let err = log.try_clone().unwrap();
    let mut cmd = Command::new(bin());
    cmd.arg("--port")
        .arg(client_port.to_string())
        .arg("-c")
        .arg(cluster_port.to_string())
        .arg("--cluster-name")
        .arg("rns-restart")
        .arg("-m")
        .arg(monitor_port.to_string())
        .arg("-J")
        .arg("--store-dir")
        .arg(dir.to_str().unwrap())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(err));
    for r in routes {
        cmd.arg("--route").arg(format!("nats://127.0.0.1:{}", r));
    }
    KillOnDrop(cmd.spawn().expect("spawn rust-nats-server"))
}

/// GET /varz and extract the route count (tiny blocking HTTP/1.0 client).
fn varz_routes(monitor_port: u16) -> Option<u64> {
    use std::io::{Read, Write};
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", monitor_port).parse().ok()?;
    let mut s = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(500)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let req = "GET /varz HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    s.write_all(req.as_bytes()).ok()?;
    let mut buf = String::new();
    let _ = s.read_to_string(&mut buf); // timeout after body is fine
    let body = buf.split("\r\n\r\n").nth(1)?;
    let v: Value = serde_json::from_str(body).ok()?;
    v["routes"].as_u64()
}

async fn wait_varz_routes(monitor_port: u16, want: u64, what: &str) {
    for _ in 0..150 {
        if varz_routes(monitor_port) == Some(want) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!(
        "{} never reached {} routes (got {:?})",
        what,
        want,
        varz_routes(monitor_port)
    );
}

/// Compact raw NATS client (same shape as the other integration suites).
struct Raw {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
    inbox_n: u64,
}

impl Raw {
    async fn connect(port: u16) -> Self {
        let mut s = None;
        for _ in 0..100 {
            if let Ok(st) = TcpStream::connect(("127.0.0.1", port)).await {
                s = Some(st);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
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

    async fn request(&mut self, subject: &str, payload: &[u8]) -> Value {
        self.inbox_n += 1;
        let inbox = format!("_INBOX.rs.{}", self.inbox_n);
        let sid = format!("ib{}", self.inbox_n);
        self.send(&format!("SUB {} {}\r\n", inbox, sid)).await;
        let head = format!("PUB {} {} {}\r\n", subject, inbox, payload.len());
        self.w.write_all(head.as_bytes()).await.unwrap();
        self.w.write_all(payload).await.unwrap();
        self.w.write_all(b"\r\n").await.unwrap();
        self.w.flush().await.unwrap();
        loop {
            let mut line = String::new();
            tokio::time::timeout(Duration::from_secs(10), self.r.read_line(&mut line))
                .await
                .expect("request timed out")
                .unwrap();
            if line.is_empty() {
                panic!("connection closed during request");
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.first().copied() == Some("MSG") && parts.len() >= 4 {
                let nbytes: usize = parts[parts.len() - 1].parse().unwrap();
                let mut body = vec![0u8; nbytes + 2];
                self.r.read_exact(&mut body).await.unwrap();
                body.truncate(nbytes);
                self.send(&format!("UNSUB {}\r\n", sid)).await;
                return serde_json::from_slice(&body)
                    .unwrap_or(Value::String(String::from_utf8_lossy(&body).into_owned()));
            }
        }
    }

    /// Publish until the commit-confirmed PubAck arrives with `expect_seq`
    /// (retries cover leader failover after a node crash).
    async fn publish_acked(&mut self, subject: &str, body: &str, expect_seq: u64) {
        for attempt in 0..20 {
            self.inbox_n += 1;
            let inbox = format!("_INBOX.pa.{}", self.inbox_n);
            self.send(&format!("SUB {} pa{}\r\n", inbox, self.inbox_n))
                .await;
            self.send(&format!(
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
                match tokio::time::timeout(deadline - now, self.r.read_line(&mut line)).await {
                    Ok(Ok(0)) => break, // EOF
                    Ok(Ok(_)) => {}
                    _ => break,
                }
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.first().copied() == Some("MSG") && parts.len() >= 4 {
                    let nbytes: usize = parts[parts.len() - 1].parse().unwrap();
                    let mut buf = vec![0u8; nbytes + 2];
                    self.r.read_exact(&mut buf).await.unwrap();
                    buf.truncate(nbytes);
                    ack = serde_json::from_slice(&buf).unwrap_or(serde_json::json!({}));
                    break;
                }
            }
            if ack.get("seq").and_then(Value::as_u64) == Some(expect_seq) {
                return;
            }
            assert!(
                ack.get("error").is_none() || attempt < 19,
                "publish rejected: {:?}",
                ack
            );
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        panic!("no PubAck with seq {} for {}", expect_seq, subject);
    }
}

async fn info(c: &mut Raw) -> Value {
    c.request("$JS.API.STREAM.INFO.rs3", b"").await
}

async fn wait_messages(c: &mut Raw, want: u64, what: &str) {
    for _ in 0..150 {
        let v = info(c).await;
        if v["state"]["messages"].as_u64() == Some(want) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!(
        "{} never reached {} messages: {:?}",
        what,
        want,
        info(c).await
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_stream_recovers_after_node_crash() {
    let (p1, p2, p3) = (free_port(), free_port(), free_port()); // client
    let (c1, c2, c3) = (free_port(), free_port(), free_port()); // cluster
    let (m1, m2, m3) = (free_port(), free_port(), free_port()); // monitor
    let d1 = unique_dir("n1");
    let d2 = unique_dir("n2");
    let d3 = unique_dir("n3");

    let n1 = spawn_proc(p1, c1, m1, &[c2, c3], &d1);
    let n2 = spawn_proc(p2, c2, m2, &[c1, c3], &d2);
    let mut n3 = Some(spawn_proc(p3, c3, m3, &[c1, c2], &d3));

    wait_varz_routes(m1, 2, "node1").await;
    wait_varz_routes(m2, 2, "node2").await;
    wait_varz_routes(m3, 2, "node3").await;
    // Let the $RNS.RAFT.NODE.* hellos converge so membership picks all 3.
    tokio::time::sleep(Duration::from_secs(1)).await;

    // Create the R3 stream and wait for its leader.
    let mut a = Raw::connect(p1).await;
    let v = a
        .request(
            "$JS.API.STREAM.CREATE.rs3",
            br#"{"name":"rs3","subjects":["rs3.>"],"num_replicas":3}"#,
        )
        .await;
    assert_eq!(v["config"]["num_replicas"].as_u64(), Some(3), "{:?}", v);
    for _ in 0..100 {
        if !info(&mut a).await["cluster"]["leader"].is_null() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        !info(&mut a).await["cluster"]["leader"].is_null(),
        "R3 group never elected a leader"
    );

    // Three acked writes (through node 2 to exercise the routed path).
    let mut b = Raw::connect(p2).await;
    for i in 1..=3u64 {
        b.publish_acked("rs3.x", &format!("m{}", i), i).await;
    }
    wait_messages(&mut a, 3, "node1").await;
    wait_messages(&mut b, 3, "node2").await;
    {
        let mut c = Raw::connect(p3).await;
        wait_messages(&mut c, 3, "node3").await;
    }
    // The durable raft state exists on disk.
    assert!(d3.join("raft").join("rs3").is_dir(), "no raft dir on node3");
    assert!(
        d3.join("streams").join("rs3").join("raft-index").is_file(),
        "no raft-index marker on node3"
    );

    // CRASH node 3 (SIGKILL semantics: no graceful shutdown, no flush).
    let mut killed = n3.take().unwrap();
    killed.0.kill().unwrap();
    killed.0.wait().unwrap();
    // Failover window if node3 held the lease.
    tokio::time::sleep(Duration::from_millis(1500)).await;

    // Two more acked writes while node 3 is down.
    a.publish_acked("rs3.x", "m4", 4).await;
    a.publish_acked("rs3.x", "m5", 5).await;
    wait_messages(&mut a, 5, "node1-after-crash").await;

    // A durable consumer created WHILE node 3 is down: it never touches
    // node3's disk, so after the restart it can only appear there via
    // raft catch-up (B4 consumer replication).
    let v = a
        .request(
            "$JS.API.CONSUMER.CREATE.rs3.rc1",
            br#"{"config":{"durable_name":"rc1","ack_policy":"explicit"}}"#,
        )
        .await;
    assert_eq!(
        v["type"].as_str(),
        Some("io.nats.jetstream.api.v1.consumer_create_response"),
        "{:?}",
        v
    );

    // Restart node 3 on the SAME store dir and ports: it must rejoin from
    // its durable journal and catch up to exactly 5 messages.
    n3 = Some(spawn_proc(p3, c3, m3, &[c1, c2], &d3));
    wait_varz_routes(m3, 2, "node3-restarted").await;
    {
        let mut c = Raw::connect(p3).await;
        for _ in 0..100 {
            let v = info(&mut c).await;
            if !v["cluster"]["leader"].is_null() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let v = info(&mut c).await;
        assert!(
            !v["cluster"]["leader"].is_null(),
            "restarted node never saw a leader: {:?}",
            v
        );
        // THE assertion: exactly 5 — replay duplication would show 8, loss
        // would show fewer.
        wait_messages(&mut c, 5, "node3-restarted").await;
        // The consumer created while down arrived via raft catch-up.
        let mut have_consumer = false;
        for _ in 0..100 {
            let v = c.request("$JS.API.CONSUMER.INFO.rs3.rc1", b"").await;
            if v["name"].as_str() == Some("rc1") {
                have_consumer = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(
            have_consumer,
            "consumer created during the outage never reached the restarted node"
        );
    }

    // The surviving nodes still agree.
    wait_messages(&mut a, 5, "node1-final").await;
    wait_messages(&mut b, 5, "node2-final").await;

    // Writes keep flowing through the recovered cluster.
    a.publish_acked("rs3.x", "m6", 6).await;
    {
        let mut c = Raw::connect(p3).await;
        wait_messages(&mut c, 6, "node3-after-recovery-write").await;
    }

    drop(n1);
    drop(n2);
    drop(n3);
    for d in [&d1, &d2, &d3] {
        let _ = std::fs::remove_dir_all(d);
    }
}
