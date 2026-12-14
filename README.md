# rust-nats-server

[![CI](https://github.com/lixuanqun/rust-nats-server/actions/workflows/ci.yml/badge.svg)](https://github.com/lixuanqun/rust-nats-server/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Rust](https://img.shields.io/badge/rust-1.75%2B-orange.svg)
[![NATS protocol](https://img.shields.io/badge/NATS%20protocol-v1-27aa57.svg)](https://github.com/nats-io/nats-protocol)

A from-scratch **Rust implementation of the NATS core protocol server** — an experiment in rebuilding the [NATS](https://nats.io) messaging system's "smart client, dumb server" architecture with `tokio`, targeting zero-GC tail latency and a minimal footprint.

> Not affiliated with Synadia or the NATS project. The goal is wire-level compatibility with the [NATS client protocol](https://github.com/nats-io/nats-protocol), so official NATS clients can connect unmodified.

## Verified compatibility

Official NATS clients connect **unmodified** and pass the full compatibility suite
([`tests/compat/nats_py_compat.py`](tests/compat/nats_py_compat.py), run against a live server):

```
PASS  connect + INFO handshake
PASS  wildcard '>' pubsub
PASS  request/reply
PASS  queue group: 10 msgs split 5/5 across 2 members
PASS  unsubscribe stops delivery
```

Try it yourself:

```bash
cargo run -- --port 4222            # terminal 1
pip install nats-py                 # once
python tests/compat/nats_py_compat.py   # terminal 2
```

## Status: Phase 1 — Core NATS ✅ (basic)

| Feature | Status |
|---|---|
| Client protocol (`CONNECT` / `SUB` / `UNSUB` / `PUB` / `MSG` / `PING` / `PONG`) | ✅ |
| Incremental stream parser (fragmentation-safe, binary payloads) | ✅ |
| Subject tree with `*` / `>` wildcards | ✅ |
| Queue groups (round-robin load balancing) | ✅ |
| Request/Reply (reply-to subjects) | ✅ |
| `UNSUB sid max_msgs` auto-unsubscribe | ✅ |
| Verbose / silent modes, `-ERR` handling | ✅ |
| Slow consumer protection (bounded outbound queue) | ✅ |
| Max payload enforcement | ✅ |
| Monitoring (`/varz`, `/connz`, `/subsz`, `/healthz`) | ✅ |
| Auth: connection token (`--auth`, constant-time compare) | ✅ |
| Clustering (full-mesh routes, interest propagation, resync on reconnect) | ✅ |
| Route wire-compat with Go `nats-server` | ⬜ Phase 2 |
| Gateways / Super Cluster | ⬜ Later |
| Leaf nodes | ⬜ Later |
| Auth: users / TLS / NKey / JWT accounts | ⬜ Phase 2 |
| JetStream (streams, consumers, KV, object store) | ⬜ Phase 3 |
| MQTT protocol support | ⬜ Phase 3 |

## Quickstart

```bash
cargo run --release -- --port 4222
```

Then connect with any NATS client:

```bash
# Using the official nats CLI
nats pub foo.bar "hello from rust"
nats sub "foo.>"
```

```rust
// Using the official async-nats client
let client = async_nats::connect("nats://127.0.0.1:4222").await?;
client.publish("foo.bar", "hello".into()).await?;
```

## Options

```
-p, --port <PORT>           Port to listen on (default: 4222)
-H, --host <HOST>           Bind address (default: 0.0.0.0)
-m, --monitor <PORT>        Enable HTTP monitoring on PORT
                            (/varz /connz /subsz /healthz)
    --auth <TOKEN>          Require TOKEN in the client's CONNECT
                            (auth_token or token field)
-c, --cluster-port <PORT>   Accept route connections on PORT
    --cluster-name <NAME>   Cluster name (default: rust-nats-cluster)
    --route <URL>           Remote route to dial, e.g. nats://host:6222
                            (repeatable, comma-separated)
    --max-payload <BYTES>   Maximum payload size (default: 1048576)
    --name <NAME>           Server name reported in INFO
```

## Monitoring

Start with `-m` to enable the HTTP monitoring endpoints (same paths as the Go server):

```bash
cargo run -- --port 4222 -m 8222
curl localhost:8222/varz     # uptime, connections, subscriptions, in/out msgs+bytes
curl localhost:8222/connz    # per-connection stats
curl localhost:8222/subsz    # subscription summary
curl localhost:8222/healthz  # liveness probe → "ok"
```

## Clustering

Two-server mesh (each node accepts routes and dials the other):

```bash
# node A
cargo run -- --port 4222 -c 6222 --route nats://127.0.0.1:6223
# node B
cargo run -- --port 4223 -c 6223 --route nats://127.0.0.1:6222
```

A subscriber on A and a publisher on B now communicate transparently. Routes
exchange subscription interest (`RS+`/`RS-`), forward one message copy per
interested route (`RMSG`), heartbeat with `PING`/`PONG`, reject mismatched
cluster names, deduplicate by server id, and **resync all local subscriptions
on reconnect** — so dial retries converge after an outage without clients
noticing. `curl :8222/varz | jq .routes` shows the route count.

Current v0.1 semantics: full mesh only (messages from a route are never
re-forwarded), and the route wire protocol is this project's own — joining a
Go `nats-server` cluster as a route peer is on the roadmap.

## Development

```bash
cargo test          # unit + integration tests (raw TCP protocol tests)
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

### Architecture

```
src/
├── main.rs     CLI + tracing setup
├── lib.rs      library entrypoint
├── opts.rs     server options
├── proto.rs    incremental NATS protocol parser (state machine)
├── sublist.rs  subject tree: wildcards, queue groups, matching
├── server.rs   routing core: registry, publish fan-out, stats
├── client.rs   per-connection read loop + writer task (tokio)
├── route.rs    clustering: route handshake, interest propagation, RMSG forwarding
└── monitor.rs  hand-rolled HTTP server for /varz /connz /subsz /healthz
```

Design notes:

- **Sublist** — subjects are split on `.` into a token tree with `pwc` (`*`) and `fwc` (`>`) branches, mirroring the Go server's structure. A `Match` separates plain subscribers from queue groups; each queue group receives exactly one delivery, picked round-robin.
- **Parser** — a byte-level state machine (`Op` → `Payload` → `Trailer`) that survives arbitrary fragmentation and handles payloads containing `\r\n`. The route protocol reuses the same design.
- **Backpressure** — every connection has a bounded outbound channel; a client that falls behind is treated as a slow consumer and its messages are dropped, preserving Core NATS at-most-once semantics.
- **Clustering** — each route keeps its own interest tree built from the peer's `RS+`/`RS-` advertisements; a client publish is forwarded as a single `RMSG` per interested route, and the receiving server does the local fan-out (so cross-server queue groups still get exactly one delivery).

## Roadmap

1. **Phase 2**: route wire-compat with the Go `nats-server`, users/NKey/JWT accounts, TLS.
2. **Phase 3**: JetStream (WAL-based storage + Raft replicas via `openraft`), KV, object store.
3. **Later**: MQTT support, leaf nodes, gateways.

## License

Apache-2.0 (same as the official NATS server).
