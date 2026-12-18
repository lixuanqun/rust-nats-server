//! Throughput / latency benchmark using the OFFICIAL async-nats client.
//!
//! Because it uses the standard client, the exact same binary can
//! benchmark any NATS server (this one or the Go nats-server) for a fair
//! apples-to-apples comparison on the same machine.
//!
//! Usage:
//!   cargo run --release --example bench -- nats://127.0.0.1:4222

use std::time::{Duration, Instant};

use futures::StreamExt;

const THROUGHPUT_SMALL: (usize, usize) = (128, 500_000); // (bytes, msgs)
const THROUGHPUT_LARGE: (usize, usize) = (1024, 200_000);
const LATENCY_WARMUP: usize = 2_000;
const LATENCY_ITERS: usize = 20_000;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "nats://127.0.0.1:4222".to_string());
    println!("benchmarking {}", url);

    // Diagnostic mode: publish to a subject with NO subscribers —
    // isolates the server's parse + subject-match + interest-check path
    // from the delivery/write path (same official client both servers).
    if std::env::args().nth(2).as_deref() == Some("pubonly") {
        pub_only("bench.noint", THROUGHPUT_SMALL.0, THROUGHPUT_SMALL.1, &url).await?;
        return Ok(());
    }

    throughput("bench.t128", THROUGHPUT_SMALL.0, THROUGHPUT_SMALL.1, &url).await?;
    throughput("bench.t1k", THROUGHPUT_LARGE.0, THROUGHPUT_LARGE.1, &url).await?;
    latency(&url).await?;
    Ok(())
}

async fn pub_only(
    subject: &str,
    size: usize,
    count: usize,
    url: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let pub_conn = async_nats::connect(url).await?;
    let payload = vec![b'x'; size];
    let t0 = Instant::now();
    for _ in 0..count {
        pub_conn
            .publish(subject.to_string(), payload.clone().into())
            .await?;
    }
    pub_conn.flush().await?;
    let elapsed = t0.elapsed();
    let msgs = count as f64 / elapsed.as_secs_f64();
    println!(
        "pub-only {:>5}B x {:>7}: {:>12.0} msgs/s  (total {:.2}s)",
        size,
        count,
        msgs,
        elapsed.as_secs_f64()
    );
    Ok(())
}

async fn throughput(
    subject: &str,
    size: usize,
    count: usize,
    url: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let sub_conn = async_nats::connect(url).await?;
    let pub_conn = async_nats::connect(url).await?;
    let mut sub = sub_conn.subscribe(subject.to_string()).await?;

    // Ensure the subscription is registered server-side before publishing.
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Drain concurrently with publishing — a NATS server treats a
    // non-reading subscriber as a slow consumer and drops its messages
    // (at-most-once semantics), which would stall a publish-then-read loop.
    let counter = tokio::spawn(async move {
        let mut received = 0usize;
        while received < count {
            match tokio::time::timeout(Duration::from_secs(60), sub.next()).await {
                Ok(Some(_)) => received += 1,
                _ => break,
            }
        }
        received
    });

    let payload = vec![b'x'; size];
    let t0 = Instant::now();
    for _ in 0..count {
        pub_conn
            .publish(subject.to_string(), payload.clone().into())
            .await?;
    }
    pub_conn.flush().await?;

    let received = counter.await?;
    let elapsed = t0.elapsed();
    if received < count {
        println!(
            "WARNING: received {}/{} (slow-consumer drops?)",
            received, count
        );
    }
    let msgs = received as f64 / elapsed.as_secs_f64();
    let mbs = msgs * size as f64 / (1024.0 * 1024.0);
    println!(
        "throughput {:>5}B x {:>7}: {:>12.0} msgs/s  {:>8.1} MB/s  (total {:.2}s)",
        size,
        count,
        msgs,
        mbs,
        elapsed.as_secs_f64()
    );
    Ok(())
}

async fn latency(url: &str) -> Result<(), Box<dyn std::error::Error>> {
    // Responder echoes every request back.
    let resp_conn = async_nats::connect(url).await?;
    let mut resp_sub = resp_conn.subscribe("bench.echo".to_string()).await?;
    tokio::spawn(async move {
        while let Some(msg) = resp_sub.next().await {
            if let Some(reply) = msg.reply {
                let _ = resp_conn.publish(reply, msg.payload).await;
            }
        }
    });

    let req_conn = async_nats::connect(url).await?;
    tokio::time::sleep(Duration::from_millis(250)).await;

    for _ in 0..LATENCY_WARMUP {
        let _ = req_conn
            .request("bench.echo".to_string(), "ping".into())
            .await?;
    }

    let mut durations: Vec<Duration> = Vec::with_capacity(LATENCY_ITERS);
    for _ in 0..LATENCY_ITERS {
        let t = Instant::now();
        let _ = req_conn
            .request("bench.echo".to_string(), "ping".into())
            .await?;
        durations.push(t.elapsed());
    }
    durations.sort();
    let pct = |p: f64| durations[((durations.len() as f64 * p) as usize).min(durations.len() - 1)];
    let avg = durations.iter().sum::<Duration>() / durations.len() as u32;
    println!(
        "latency  serial request/reply n={}: avg {:>6.1}µs  p50 {:>6.1}µs  p95 {:>6.1}µs  p99 {:>6.1}µs  max {:>7.1}µs",
        LATENCY_ITERS,
        avg.as_secs_f64() * 1e6,
        pct(0.50).as_secs_f64() * 1e6,
        pct(0.95).as_secs_f64() * 1e6,
        pct(0.99).as_secs_f64() * 1e6,
        durations.last().unwrap().as_secs_f64() * 1e6,
    );
    Ok(())
}
