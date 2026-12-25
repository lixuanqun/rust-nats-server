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

## Benchmarks

Same machine, same official `async-nats` client, ALTERNATING rust/Go runs
in the same quiet window, best-of-3 per side (Windows 11, localhost TCP;
reproduce with `cargo run --release --example bench -- nats://host:port`;
add `pubonly` as a second argument for the no-subscriber ingest
diagnostic):

| Metric | rust-nats-server | Go nats-server v2.16-dev |
|---|---|---|
| Throughput, 128B pub→sub | 1.40M msgs/s | **2.15M msgs/s** |
| Throughput, 1KB pub→sub | 658k msgs/s (642 MB/s) | **669k msgs/s (653 MB/s)** |
| Ingest diagnostic, 128B pub-only | 2.31M msgs/s | **4.08M msgs/s** |
| Request/reply avg | **81 µs** | 88 µs |
| Request/reply p50 | **76 µs** | 83 µs |
| Request/reply p99 | 145 µs | **144 µs** |
| Request/reply max | **1.1 ms** | 1.2 ms |

Takeaways: near-parity at 1KB payloads, ~8% lower avg/p50 round-trip
latency with p99 at parity in this window. Go's mature write path still
leads ~1.5x on small-message fanout; the pub-only diagnostic shows the
gap is mostly INGEST-side (parse-to-match before any delivery).
Optimization history
(all measured with this alternating best-of-N protocol): Arc-shared
subscriptions + frames built directly into their final buffer added
16–23%; the atomic-gate/direct-counter/match-reuse round lifted ingest
+25% (1.6→2.0M/s) and 128B pub→sub +12%; the delivery de-locking round
(subscriptions carry their conn state — the pub→sub path went from 4
RwLocks to 1, routes/leaves locks only when links exist) tightened the
tail (p99 −12%); the parser pooling round made steady-state client
parsing allocation-free (recycled line/payload buffers, string pool,
allocation-free opcode dispatch) for +17% ingest (2.0→2.35M/s, +47%
over the original 1.6M/s); the write-path round stages every outbound
frame IN PLACE in a per-connection buffer (no per-delivery frame
allocation, Bytes conversion, channel slot or writer-side copy; the
writer wakes once per batch) for +16% on 128B pub→sub (1.17→1.36M/s);
the borrowed-parse round completes the ingest path — a complete
PUB/HPUB inside one read chunk is processed as zero-copy slices
(subject/reply/payload borrowed straight from the socket buffer) and
per-connection account counters are cached at CONNECT, removing the
last per-message payload copy and account-map lookup. Because pooling
had already removed the allocations, measured throughput stayed within
noise of the pooled round (128B pub→sub 1.40M/s, ingest 2.31M/s): the
remaining small-message gap lives in the I/O/task layer, not in
parse-to-fanout allocation. Numbers vary with environment — treat these
as a baseline, not a verdict.

## Status: Phase 1 — Core NATS ✅ (basic)

| Feature | Status |
|---|---|
| Client protocol (`CONNECT` / `SUB` / `UNSUB` / `PUB` / `MSG` / `PING` / `PONG`) | ✅ |
| Headers (`HPUB` / `HMSG`, MIME-style, verified with nats-py) | ✅ |
| Incremental stream parser (fragmentation-safe, binary payloads) | ✅ |
| Subject tree with `*` / `>` wildcards | ✅ |
| Queue groups (round-robin load balancing) | ✅ |
| Request/Reply (reply-to subjects) | ✅ |
| `UNSUB sid max_msgs` auto-unsubscribe | ✅ |
| Verbose / silent modes, `-ERR` handling | ✅ |
| Slow consumer protection (bounded outbound queue) | ✅ |
| Max payload enforcement | ✅ |
| Monitoring (`/varz`, `/connz`, `/subsz`, `/routez`, `/gatewayz`, `/leafz`, `/accstatz`, `/healthz` — Go-shaped JSON) | ✅ |
| Auth: connection token (`--auth`) + users (`--user`, constant-time compare) | ✅ |
| Auth: NKey challenge-response (`--nkey`, Ed25519, cross-verified vs Go nkeys) | ✅ |
| Accounts: per-account subject isolation (config users, `$G` default, route-aware) | ✅ |
| Clustering (full-mesh routes, interest propagation, resync on reconnect, client-side discovery via `connect_urls` + async INFO pushes) | ✅ |
| Route wire-compat with Go `nats-server` (mixed clusters, HMSG headers, CI-verified) | ✅ |
| Route compression (`--cluster-compression`, Go's s2 framing + delayed-INFO handshake, asymmetric levels Go-interop both directions) | ✅ |
| Route authentication (`--cluster-user/--cluster-pass` + cert-subject auth `--cluster-tls-map/--cluster-tls-check-known-urls/--cluster-tls-pinned-cert`, Go's cluster authorization/tls verify_and_map/verify_cert_and_check_known_urls/pinned_certs, Go-interop both directions) | ✅ |
| Route pooling (`--cluster-pool-size`, Go 2.10+: FNV per-account conn split, chained dials, mixed-size rolling upgrades) + pinned accounts (`--cluster-pinned-account`, dedicated `route_account` conns dialed AND accepted) | ✅ |
| Implicit route discovery (route-INFO gossip: `ip` fill-in, `gossip_mode` override/disabled loop rules, implicit + per-account redials — full mesh from partial config, Go-interop both directions) | ✅ |
| Gateways / Super Cluster (`--gateway-name/--gateway-listen/--gateway-remote`, multi-account, gossip mesh discovery, user/pass + pinned-cert + cert-subject + known-URLs auth, reject-unknown, Go-interop both directions) | ✅ |
| Leaf nodes (`--leaf-listen` hub / `--leaf-remote` spoke incl. `ws://`/`wss://` remotes, Go-interop both directions) | ✅ |
| TLS for leafnodes (`--leaf-tls-cert/--leaf-tls-key/--leaf-tls-ca`, Go-interop verified) | ✅ |
| Leafnode auth (user/pass, token, nkey+nonce, JWT chain; URL creds/.creds/seed on spokes) | ✅ |
| Leafnode compression (`--leaf-compression`, Go's s2/snappy framing + negotiation incl. asymmetric levels, Go-interop both directions) | ✅ |
| Auth: JWT accounts (operator-signed users, permissions, nsc/nats-py creds) | ✅ |
| TLS for client connections (`--tls-cert/--tls-key`, rustls/ring) | ✅ |
| TLS for routes (`--cluster-tls-cert/--cluster-tls-key`, Go-interop verified) | ✅ |
| JetStream: file-backed streams, pull consumers, replay, ack/nak | ✅ |
| JetStream: ack_wait redelivery, NAK delay, +WPI, max_deliver, max_ack_pending | ✅ |
| JetStream: push consumers (deliver_subject, queue groups, heartbeats, flow control) | ✅ |
| JetStream KV: buckets, put/get/delete/purge/history/watch (nats-py verified) | ✅ |
| JetStream object store: put/get/list/delete, multi-chunk + digests | ✅ |
| JetStream: cluster metadata sync (streams visible + captured on every node) | ✅ |
| JetStream: Raft-replicated streams (num_replicas 2-8, majority-acked PubAcks, openraft over the route fabric) | ✅ |
| JetStream: durable raft log + crash/restart recovery (CRC journal, fsynced votes, idempotent apply, process-kill tested) | ✅ |
| JetStream: replicated consumers for R>1 streams (create/delete via raft, visible + pullable on every member, survives restarts) | ✅ |
| JetStream: replicated consumer acks for R>1 (settled acks clear in-flight state cluster-wide — ack on any member, no redelivery from any member) | ✅ |
| MQTT 3.1.1 adapter (`--mqtt-listen`, QoS 0/1/2, wills, takeover, `+`/`#` level-up; retained + persistent sessions via JetStream with `-J`; paho-verified identical to Go) | ✅ |
| WebSocket clients (`--websocket-port`, RFC 6455 frames around the ordinary NATS protocol, Go's handshake/error/close semantics + browser fragmentation + `Nats-No-Masking` + permessage-deflate (`--websocket-compression`) + origin checks, MQTT and leafnode over ws (`/mqtt`, `/leafnode` paths) plus `ws://`/`wss://` leaf remotes on the dial side, ws `connect_urls` discovery across routes, frame-by-frame Go-interop) | ✅ |

## Quickstart

Grab a prebuilt binary (Linux musl/glibc, macOS x86/ARM, Windows) from
[Releases](https://github.com/lixuanqun/rust-nats-server/releases), or build
from source:

```bash
cargo build --release    # binary at target/release/rust-nats-server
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
                            (/varz /connz /subsz /routez /gatewayz /leafz
                             /accstatz /healthz)
    --auth <TOKEN>          Require TOKEN in the client's CONNECT
                            (auth_token or token field)
    --user <CRED>           Add a user credential (repeatable):
                            NAME:PASS (global account $G) or
                            ACCOUNT:NAME:PASS (account-scoped, isolated
                            subject namespace)
    --nkey <PUBKEY>         Allow a user NKey (U..., repeatable); clients
                            sign the per-connection INFO nonce (Ed25519
                            challenge-response)
    --trusted <KEY|FILE>    Trusted operator key (O...) or file with it /
                            an operator JWT (repeatable); enables JWT auth
    --account-jwt <F|DIR>   Account JWT file or directory of *.jwt to
                            preload, verified against --trusted
    --tls-cert <FILE>       PEM certificate chain (enables client TLS)
    --tls-key <FILE>        PEM private key (with --tls-cert)
-c, --cluster-port <PORT>   Accept route connections on PORT
    --cluster-name <NAME>   Cluster name (default: rust-nats-cluster)
    --route <URL>           Remote route to dial, e.g. nats://host:6222
                            (repeatable, comma-separated)
    --client-advertise <HP> Client-facing advertise host:port for cluster
                            discovery (Go's client_advertise; rides in
                            connect_urls cluster-wide)
    --cluster-no-advertise  Suppress connect_urls advertisement over
                            routes (Go's cluster no_advertise)
    --cluster-tls-cert <F>  PEM cert chain for route (cluster) TLS;
    --cluster-tls-key <F>   encrypts all route traffic (pair required)
    --cluster-tls-ca <F>    PEM trust anchors for route peers: mutual
                            cert validation (Go's cluster ca_file)
    --cluster-user <U>      Route auth (Go's cluster authorization):
    --cluster-pass <P>      require + send user/pass (pair required;
                            nats://user:pass@host route URLs override)
    --cluster-tls-pinned-cert <HEX>
                            Pin route peers by leaf SPKI sha256
                            (repeatable; both handshake sides)
    --cluster-tls-map       Auth route peers by cert subject: candidates
                            must equal --cluster-user (Go's cluster tls
                            verify_and_map)
    --cluster-tls-check-known-urls
                            Accept route peers whose cert DNS SAN matches
                            a configured route host (Go's
                            verify_cert_and_check_known_urls)
    --websocket-port <PORT> Accept NATS clients over WebSocket (Go's
                            websocket.port; wss:// when TLS is configured,
                            else requires --websocket-no-tls)
    --websocket-no-tls      Permit a plain ws:// listener (Go's
                            websocket.no_tls)
    --websocket-advertise <HP>
                            WebSocket host:port advertised cluster-wide
                            (Go's websocket.advertise; ws clients see the
                            merged set as connect_urls)
    --websocket-compression Negotiate permessage-deflate with ws clients
                            offering it (Go's websocket compression;
                            default off, like Go)
    --websocket-same-origin Require the ws Origin header to match the
                            request Host (Go's websocket.same_origin)
    --websocket-allowed-origin <URL>
                            Allowed ws origin: absolute http(s) URL,
                            repeatable (Go's websocket.allowed_origins;
                            scheme+host+port match, 80/443 defaults)
-J, --jetstream             Enable JetStream (persistent streams)
    --store-dir <DIR>       JetStream storage directory
                            (default: rust-nats-jetstream)
    --mqtt-listen <PORT>    Accept MQTT 3.1.1 clients on PORT
    --max-payload <BYTES>   Maximum payload size (default: 1048576)
    --name <NAME>           Server name reported in INFO
```

## TLS

Enable client TLS with a PEM cert/key pair. The server sends the initial
`INFO` line in plaintext with `"tls_required": true`; clients then upgrade
the same socket with a standard TLS handshake — the exact NATS flow, so
official clients (`tls://` URLs) work as-is:

```bash
cargo run -- --port 4222 --tls-cert cert.pem --tls-key key.pem
nats pub -s tls://localhost:4222 foo bar     # official CLI
```

Backed by [rustls](https://github.com/rustls/rustls) with the `ring`
provider (TLS 1.2/1.3). Verified with a raw rustls client in
[`tests/tls.rs`](tests/tls.rs) and with the official `nats-py` client over
`tls://`.

### Route (cluster) TLS

`--cluster-tls-cert/--cluster-tls-key` encrypt **all** route traffic. Like
the Go server, the TLS handshake precedes every protocol byte — INFO,
CONNECT, RS±, RMSG/HMSG all travel inside the tunnel — and the dialer
presents its cluster certificate because Go's cluster TLS forces
`RequireAndVerifyClientCert`. Mixed Rust↔Go TLS clusters work in both
dial directions (scenarios C/D of `go_cluster_compat.py`, CI-verified):

```bash
# node A                      # node B
cargo run -- -c 6222 \        cargo run -- --port 4223 -c 6223 \
  --cluster-tls-cert c.pem \    --cluster-tls-cert c.pem \
  --cluster-tls-key k.pem \     --cluster-tls-key k.pem \
  --route nats://127.0.0.1:6223 --route nats://127.0.0.1:6222
```

With `--cluster-tls-ca <ca.pem>` peers are fully validated both ways —
dialers check the peer's server certificate and the listener requires and
verifies peer client certificates (mirroring Go's cluster `ca_file`, which
forces `RequireAndVerifyClientCert`). Without a CA, route TLS is
encryption-only (any peer certificate is accepted): use it inside a
trusted network/VPN.

## Authentication

Four credential modes (a CONNECT carrying a `jwt` takes precedence;
otherwise users > nkeys > token, like the Go server). All comparisons are
constant-time and `CONNECT` must be the first command — anything before
it gets `-ERR 'Authorization Violation'` and the connection is closed.

```bash
# Token
cargo run -- --auth S3CRET
# Users
cargo run -- --user alice:pw1 --user bob:pw2
# NKeys (Ed25519 challenge-response; INFO carries a fresh per-connection nonce)
cargo run -- --nkey UB2R5GKQSP4LVK2S7QQ462JVFEOLWYP2W7OFTXGK54TY47KBKDBG5Y66
# JWT accounts (NATS 2.0 decentralized auth, nsc-generated chains)
cargo run -- --trusted operator.jwt --account-jwt ./accounts/
```

The NKey implementation (strkey base32 + CRC-16/XMODEM, nonce generation,
Ed25519 verification) is cross-verified against the official Go `nkeys`
library: a key generated by Go, signed by Python `nkeys` through
`nats-py`, verifies on this server — and the Go signature is replayed as a
permanent test vector in `src/nkeys.rs`.

### JWT accounts

Decentralized auth with `nsc`-style chains: `--trusted` pins operator
public keys (inline `O...` key, key file, or a self-verified operator
JWT); `--account-jwt` preloads account JWTs (file or directory — non-
account tokens in a directory are skipped). Clients send their user JWT
plus a signature of the INFO nonce in CONNECT (`.creds` files work
as-is with official clients); **bearer** users skip the signature.
The user → account → operator chain is verified (v2 tokens, Ed25519),
each connection binds to its account's isolated namespace, and the
claims' `pub`/`sub` allow/deny permission lists (wildcards supported)
are enforced — violations return Go's exact `-ERR 'Permissions
Violation for ...'` and close the connection. Verified against real
Go-generated tokens (nats-io/jwt v2) in `tests/jwt_auth.rs` and with
`nats-py` `.creds` auth in
[`tests/compat/nats_py_jwt.py`](tests/compat/nats_py_jwt.py).

## Accounts

Users can be bound to named accounts; each account is a fully isolated
subject namespace (like the Go server's config-based accounts). The same
subject in two accounts never crosses: not locally, not through queue
groups, and not across routes (interest propagates as
`RS+ <account> <subject> [<queue> <weight>]`, matching the Go wire format).

```bash
cargo run -- --user sales:alice:pw1 --user engineering:bob:pw2
# alice and bob can both use "events.>" without seeing each other's traffic
```

Without accounts, everything lives in the global account `$G` — byte-for-byte
the same wire behavior as before, so mixed clusters with the Go server keep
working (verified by the `go-compat` CI job). `/connz` reports each
connection's account. JetStream v0 operates in `$G` only. Operator-signed
[JWT accounts](#jwt-accounts) bind connections to account namespaces the
same way.

## JetStream (v0)

Persistent streams with pull **and push** consumers plus **KeyValue** and
**Object Store**, driven by the standard `$JS.API.*` surface — the official
clients' JetStream APIs work unmodified (verified with `nats-py`:
add_stream / publish+PubAck / pull_subscribe / fetch / subscribe (push) /
queue groups / ack / nak / purge / delete / ack_wait-expiry & nak-delay
redelivery / create_key_value + put/get/delete/purge/history/watch /
object put/get/list/delete with multi-chunk + SHA-256 digests, see
[`tests/compat/`](tests/compat/)).

```bash
cargo run -- --port 4222 -J --store-dir ./data
```

```python
js = nc.jetstream()
await js.add_stream(name="S", subjects=["events.>"])
await js.publish("events.a", b"hello")           # -> PubAck(stream=S, seq=1)
psub = await js.pull_subscribe("events.>", "C")
msgs = await psub.fetch(10, timeout=5)           # metadata + ack reply built in
await msgs[0].ack()

# Push consumer: server delivers proactively to the subscription.
sub = await js.subscribe("events.>", durable="P")
msg = await sub.next_msg(timeout=5)
await msg.ack()
```

What's in v0:
- **Storage**: append-only CRC-32-protected log per stream (`storage: file`)
  or in-memory (`memory`), with an index rebuilt by replay on startup —
  torn tail records from crashes are detected and truncated
- **Streams**: create (idempotent)/info/delete/purge/list/names, subject
  overlap rejection, purge with `filter`/`keep`/`seq` (the subject-scoped
  purge KV's `purge_deletes` relies on), `max_msgs`/`max_bytes`/`max_age`
  retention by oldest-eviction (age sweep runs on the server timer), and
  `duplicate_window` publisher de-duplication (`Nats-Msg-Id` → PubAck
  `duplicate: true`)
- **Delivery fidelity (Go parity)**: consumer deliveries carry the stored
  message's own subject and headers verbatim — metadata travels in the
  `$JS.ACK` reply tokens — and idle heartbeats include
  `Nats-Last-Consumer`/`Nats-Last-Stream` for ordered-consumer gap
  detection
- **Pull consumers**: durable (persisted) + ephemeral, deliver policies
  `all`/`last`/`new`/`by_start_sequence`/`last_per_subject`, filter
  subjects, `MSG.NEXT` with `batch`/`no_wait`/`expires`/`idle_heartbeat`,
  404/408/409-EOB/100 status frames, V1 `$JS.ACK` reply subjects, metadata
  headers, ack floor tracking
- **Push consumers**: proactive delivery to a `deliver_subject` (driven by
  capture + the server timer), queue-group fan-out via `deliver_group`,
  `idle_heartbeat` liveness frames, `MSG.NEXT` rejected with `409` (Go
  compatible), deliver-subject validation (wildcards → 10079, reserved →
  10112), and `flow_control` byte-window pacing (`NATS/1.0 100
  FlowControl Request` frames on `$JS.FC.*` reply subjects, slow-start
  window doubling, Go's 32 MiB cap) — works with `nats-py`'s
  `js.subscribe()` including `queue=` and `ordered_consumer=True`
- **Redelivery**: unacked messages expire after `ack_wait` and are offered
  again — to parked pull requests / push subjects via the server timer, or
  on the next fetch — with the real attempt count in the ack reply
  (`num_delivered`); `-NAK` retries immediately (or after
  `-NAK {"delay": <ns>}`), `+WPI` extends the deadline, `max_deliver`
  caps attempts (exhausted messages are dropped and the ack floor
  advances), `max_ack_pending` limits in-flight deliveries; durable
  consumers persist in-flight state across restarts; ephemerals with
  `inactivity_threshold` are auto-deleted when idle (the cleanup
  `kv.watch()` relies on); `CONSUMER.LIST`/`CONSUMER.NAMES` supported
- PubAck on captured publishes; routed publishes are captured too (stream
  subjects advertise route interest, so peers forward matching messages
  and the PubAck travels back); restart replay of streams and durables
- **KeyValue**: the official clients' KV API works end-to-end (verified
  with `nats-py`, see
  [`tests/compat/nats_py_kv.py`](tests/compat/nats_py_kv.py)): bucket
  create/delete, put/get/get-by-revision, create/update with optimistic
  concurrency (`Nats-Expected-Last-Subject-Sequence` /
  `Nats-Expected-Last-Sequence` gates, rejected publishes get a PubAck
  carrying Go's `10071 wrong last sequence` error), delete + purge
  tombstones with `Nats-Rollup: sub` compaction, `history` via
  `max_msgs_per_subject`, and `watch` via push consumers with
  `last_per_subject`. Reads use consumer-less `$JS.API.DIRECT.GET`
  (wildcard-aware, like Go's LoadLastMsg) and the JSON `STREAM.MSG.GET`
  fallback
- **Object Store**: bucket lifecycle, chunked put/get with client-side
  SHA-256 digest verification, `get_info`/`list` (wildcard last-by-subject
  reads) and delete tombstones — verified with `nats-py` in
  [`tests/compat/nats_py_objectstore.py`](tests/compat/nats_py_objectstore.py)

- **Clustered metadata**: stream create/delete/purge propagate to every
  cluster peer (and leafnode) over the internal `$RNS.JS.CTL` subject;
  streams are cluster-visible and `$JS.API` answers consistently on any
  node. Late joiners receive a full sync on route registration (sent
  directly on the fresh route, since the peer's interest advertisement
  may not have arrived yet). Control ops never cross gateways —
  independent clusters keep independent namespaces.
- **Raft-replicated streams (`num_replicas` 2–8)**: replicated streams
  run a per-stream Raft group (openraft 0.10) whose RPCs ride the
  existing route fabric as internal `$RNS.RAFT.*` messages — no extra
  ports or connections. Every publish is proposed by the group leader
  (non-leader members see the routed copy and stay quiet — exactly one
  proposal per message) and the PubAck returns only after a **majority
  commit**; each replica's state machine appends to its own store in
  commit order, so sequences are identical everywhere. Members are the
  first N JS nodes by id (recorded in the stream config, synced cluster-
  wide); `STREAM.INFO` reports a `cluster` section with leader and
  replicas; leader loss triggers re-election and writes continue.
- **Durable raft state + crash recovery**: each group member persists an
  append-only CRC journal (log entries, votes — fsynced before ack,
  commit marks, truncate/purge markers with compaction on snapshot),
  the applied watermark (`sm.json`), snapshot files, and a per-stream
  `raft-index` marker that makes crash replay idempotent — store appends
  stay exactly-once even after `kill -9` mid-batch. The server id itself
  is persisted in `<store_dir>/id` (Go parity), so raft node identity —
  and therefore group membership — survives restarts. A killed node
  restarts, rejoins the group, catches up on missed entries and
  converges with no duplication and no loss (CI runs the real-process
  test: crash → 2 acked writes while down → restart → exactly 5
  messages everywhere → writes keep flowing).

- **Replicated consumers (R>1 streams)**: `CONSUMER.CREATE` /
  `CONSUMER.DELETE` for a replicated stream ride the same raft group —
  the request lands on any member, an internal `$RNS.JS.CAPI.<stream>`
  op interest-routes to the group, the leader proposes it, every replica
  applies it (durable config on each member's disk) and the leader
  answers the original inbox via reply interest (the PubAck pattern).
  Consumers are therefore visible, pullable and restart-durable on every
  member; invalid configs fail identically on all replicas and the
  rendered error travels back through the commit response. Push
  consumers deliver from the group leader only (no per-replica
  duplicates); pull requests are served by whichever member the client
  asks. **Settled acks replicate too** (`+ACK`/`+TERM`/empty): a message
  delivered by node A and acked on node B is cleared from A's in-flight
  set through the group, so no member redelivers it after its ack_wait
  expires — verified by a cross-node ack test with a 2s ack_wait.

v0 limits (documented, on the roadmap): per-node delivery tracking
stays local — NAK/WPI timing, redelivery counters and the push delivery
position are not replicated (at-least-once semantics; pull from one
node consistently for exact-once-ish behavior); ephemeral-consumer
inactivity cleanup is skipped for R>1 (activity is node-local, so the
leader cannot tell idle from active-elsewhere); on a cluster larger than
`num_replicas`, read APIs (CONSUMER.INFO/LIST/NAMES) served by a
NON-member node report only its local state — create/delete are
forwarded to the group and answer correctly; group membership is fixed
at creation (no automatic replacement of a permanently lost node); R1
stream consumers stay node-scoped (R1 keeps the Phase-A async-copy
semantics).

## Monitoring

Start with `-m` to enable the HTTP monitoring endpoints (same paths and
JSON shapes as the Go server):

```bash
cargo run -- --port 4222 -m 8222
curl localhost:8222/varz      # uptime, connections, subscriptions, in/out
                              #   msgs+bytes, leafnodes/remotes counts,
                              #   websocket/mqtt config-echo blocks, now
curl localhost:8222/connz     # per-connection Go ConnInfo shape (kind,
                              #   type nats|websocket, ip/port, start,
                              #   last_activity, uptime/idle, pending_bytes,
                              #   counters, name/lang/version from CONNECT);
                              #   ?subs=1 subject list, ?subs=detail the
                              #   SubDetail list, ?auth=1 authorized_user +
                              #   name_tag + account (non-$G only, Go's
                              #   rule), ?acc= filter, ?offset=/?limit=
                              #   paginate (default 1024)
curl localhost:8222/subsz     # sublist stats; ?subs=1 lists every sub
                              #   (account/subject/qgroup/sid/msgs/max/cid),
                              #   ?test=SUBJECT filters to matching subs,
                              #   ?acc=NAME filters by account,
                              #   ?offset=/?limit= paginate (default 1024)
curl localhost:8222/routez    # every route conn (pool idx, did_solicit,
                              #   is_configured, compression, per-conn
                              #   in/out msgs+bytes, subscriptions, ...)
curl localhost:8222/gatewayz  # outbound_gateways by name + inbound_gateways
                              #   (array per name), each with a Go-shaped
                              #   connection object (kind=Gateway, ...)
curl localhost:8222/leafz     # every leafnode conn (name, is_spoke, account,
                              #   ip/port, in/out msgs+bytes, subscriptions;
                              #   ?subs=1 lists them, ?acc=NAME filters)
curl localhost:8222/accstatz  # per-account traffic (conns/leafnodes/subs,
                              #   sent+received totals with routes/leafs/
                              #   gateways breakdowns; ?unused=true includes
                              #   accounts with no local conns)
curl localhost:8222/healthz   # JSON HealthStatus ({"status":"ok"});
                              #   js-enabled[-only]/js-server-only gate on
                              #   JetStream, account/stream/consumer check
                              #   JS asset existence (404 + "unavailable"
                              #   with Go's exact texts), details=true
                              #   switches to the errors[] shape
```

`/routez` and `/gatewayz` mirror Go's `Routez`/`Gatewayz` field-for-field
(verified against live Go output; `rtt` is the only omitted field), down
to the quirks: uptime/idle render as whole seconds, `pool_idx` and other
Go `omitempty` fields appear only when set, inbound gateway entries are
keyed by remote gateway NAME with one array element per remote server,
and the counters are real per-connection message/byte totals (inbound
gateway conns count received RMSG/HMSG; outbound conns count what the
server forwarded through them).

`/leafz` and `/accstatz` mirror Go's `Leafz`/`AccountStatz` (field sets
verified against live Go output): leaf entries always carry
`compression` ("not supported" when the link never negotiated one, like
Go) and omit only what Go's `omitempty` allows us to lack (`rtt`,
`is_isolated`, `websocket`, `proxy`); account entries follow Go's
`acc.stats` semantics — top-level `sent`/`received` count EVERY delivered
or received copy (clients, routes, leafs, gateways; bytes = payload
bytes, Go's convention), with the `routes`/`leafs`/`gateways` breakdowns
fed at the same protocol boundaries Go uses (routed receives count on
arrival before interest checks, MQTT deliveries count in the totals with
no breakdown bucket), `num_subscriptions` aggregates local subs plus the
remote interest advertised over leaf/route conns (Go's account-sublist
count), and `name` mirrors Go's name-tag fallback to the account name.

`/subsz` mirrors Go's `Subsz` (golden-compared against the live Go
server across 13 parameter combinations — detail contents, `(cid, sid,
subject)` sort order, `test`/`acc` filtering, offset/limit echoing
(including the requested-offset quirk and negative clamping), the 1024
default limit, and byte-identical 400 bodies for invalid test subjects
and undecodable parameters). Documented divergences: our list contains
CLIENT subs only — Go's also includes its `$SYS` system-account and
per-account service-import internals (we have no system account, the
same deliberate divergence as pinned routes), which also shifts Go's
`total` and its paginated slices; and the cache-derived stats
(`num_cache`, `cache_hit_rate`, `max_fanout`, `avg_fanout`) are honest
zeros because we compute matches fresh (thread-local buffer reuse)
instead of caching result sets — `num_subscriptions`/`num_inserts`/
`num_removes`/`num_matches` are real counters.

`/connz` mirrors Go's `Connz`/`ConnInfo` (golden-compared against the
live Go server, with and without auth, across the default/subs/
subs=detail/auth/pagination forms): the envelope
(`server_id`/`now`/`num_connections`/`total`/`offset`/`limit`), the
per-conn field set (`kind`/`type` — `websocket` marks ws conns —
`ip`/`port` split, `start`/`last_activity` RFC3339, `uptime`/`idle`,
`pending_bytes`, counters, CONNECT-declared `name`/`lang`/`version`),
`subscriptions_list` / `subscriptions_list_detail`, and Go's auth=1
rules (`authorized_user` per getRawAuthUser's nkey > user > token
precedence with the token redacted, `account` only when NOT `$G`,
`name_tag` with the account-name fallback). `/varz` gained Go's count
names (`leafnodes`, `remotes`, `gateway` name), `now`, and the always-
present `websocket`/`mqtt` config-echo blocks (empty objects when the
listeners are off, exactly like Go's struct-valued omitempty fields).
Documented divergences: connz has no `rtt` (we don't run server-PING
RTT probes), doesn't list leafnode conns (Go merges `s.leafs` in; ours
live in `/leafz`) or MQTT sessions, and lacks the jwt/issuer_key/tags
auth fields plus the sort/cid/state/user/mqtt_client filters; varz
omits Go's runtime stats (cpu/mem/goroutines/go version, http_req_stats,
slow/stale-consumer stats, config_digest, feature_flags) and its
varz `subscriptions` count excludes Go's `$SYS` internals (no system
account).

`/healthz` mirrors Go's `healthz` (golden-compared against the live Go
server, with and without JetStream): the JSON `HealthStatus` body in
Go's field order, every boolean parameter decode-checked with Go's
exact 400 texts, the parameter-combination 400 rules ("account"/"stream"
must-not-be-empty), the `!JetStream → stop` early exit, `js-server-only`
/ `js-enabled[-only]` gates, and the account/stream/consumer existence
checks with Go's 404 + `"unavailable"` + UPPERCASE `errors[].type`
details shape. Documented divergences: `leaf-remotes-connected`,
`operators-valid` and `js-meta-only` are accepted (decode-checked) but
not enforced, and stream/consumer checks test registry existence (Go
also verifies on-disk recovery).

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
interested route (`RMSG`, or `HMSG` when the message has headers and the peer
advertised `headers: true`), heartbeat with `PING`/`PONG`, reject mismatched
cluster names, deduplicate by server id, and **resync all local subscriptions
on reconnect** — so dial retries converge after an outage without clients
noticing. `curl :8222/varz | jq .routes` shows the route count.

Current v0.1 semantics: full mesh only (messages from a route are never
re-forwarded). Accounts ride on routes (interest and messages carry the
account token), and route TLS is supported
(`--cluster-tls-cert/--cluster-tls-key`, see [TLS](#tls)).

**Route compression** (`--cluster-compression`, same modes as leafnodes:
`off | accept | s2_auto | s2_uncompressed | s2_fast | s2_better | s2_best`)
implements Go's exact route handshake sequencing: the solicitor sends its
plaintext `CONNECT` on connect (Go's parser rejects INFO-before-CONNECT on
route connections), negotiates on the acceptor's INFO, sends its plaintext
INFO#2, switches to s2 framing, consumes the acceptor's COMPRESSED INFO#2
and then re-sends its delayed initial INFO **through the framing** — the
Go acceptor completes route registration only on that second INFO
(`addRoute`'s `sendDelayedInfo` path). Compression layers inside route TLS
when both are enabled.

**Route pooling** (`--cluster-pool-size`, Go's `cluster.pool_size`) spreads
a server pair's traffic over several route connections: each account's
interest and messages ride the connection at `FNV32a(account) % pool_size`
(the exact hash Go uses — verified against golden vectors), so hot accounts
stop head-of-line-blocking the others. The wire protocol matches Go 2.10+
frame for frame: the route INFO advertises `route_pool_size` (and the
solicitor's delayed INFO carries its assigned `route_pool_idx`, omitted at
0 like Go's omitempty); pool connections are chained by the solicitor —
register, immediate `PING`, dial the next free slot on the `PONG` — up to
`effective = max(our size, peer size)` (Go's rolling-upgrade rule); a peer
that advertises no size pins the pair to one legacy no-pool connection
carrying every account (`--cluster-pool-size -1` disables pooling on our
side entirely). Gateway-config floods and JetStream metadata
sync run once per remote on the idx-0 connection (Go's `doOnce`). Our
default size is 1 (Go's is 3); mixed rust/Go clusters still pool up to
Go's size because the effective size is the max.

**Pinned accounts** (`--cluster-pinned-account <ACC>`, repeatable or
comma-separated — Go's `cluster { accounts: [...] }`) give an account its
own dedicated route connection beside the pool: one extra conn per
configured route, whose INFO carries `route_account` and whose
RS±/RMSG/HMSG frames all OMIT the account token (the conn implies it —
Go's `c.route.accName` rule, both directions). Uncompressed dedicated
conns batch CONNECT+INFO immediately (Go's `routeShouldDelayInfo` is
false for them); compressed ones follow the delayed-INFO negotiation.
Pinned-account interest never rides pool conns (Go's
`acc.routePoolIdx < 0` selection: dedicated conns + no-pool remotes
only), and when a dedicated conn registers, any interest previously
advertised for that account on the pair's pool conns is withdrawn — the
same single-conn-class invariant Go maintains, so no double deliveries.
Incoming dedicated conns are accepted **leniently**: Go rejects conns for
accounts it has not pinned itself (`-ERR 'No route for account ...'`),
while we register them and converge the account's traffic onto them —
required for interop with Go's auto-pinned `$SYS` route. Divergences from
Go, both deliberate: we do not auto-pin `$SYS` (this server has no system
account, so the conn would be dead weight), and asymmetric pinning (one
side only) still routes the account instead of blackholing it. Both ends
of a route should pin the same accounts — a Go peer rejects dedicated
conns for accounts it has not pinned.

**Implicit route discovery** (Go's route-INFO gossip): when a route
registers, its peer's INFO is flooded to every OTHER remote (Go's
`forwardNewRouteInfoToKnownServers`) with the `ip` field filled from the
conn's TCP peer address + the INFO's cluster port when the peer does not
advertise one. Receivers dial unknown, unconfigured, same-cluster
remotes from those INFOs (Go's `processImplicitRoute`) — including
per-account (`route_account`) INFOs when the account is locally pinned —
and retry them on death like configured routes (Go's `retryImplicit`).
Loop safety uses Go's exact `gossip_mode` semantics (0/1/2 =
default/disabled/override on the wire): INFOs from configured dials
flood with override and propagate transitively (chains become full
meshes); conns dialed FROM gossip are not re-forwarded unless their
triggering INFO carried override; accepted conns flood as disabled
except toward remotes we dial by config. Implicit dials toward
`auth_required` remotes reuse the global cluster credentials (Go's
`processImplicitRoute` attaches `opts.Cluster.Username/Password`); they
are skipped when we have none. So a
3-node chain `A → B → C` with only two configured links converges to the
full mesh, verified against the real Go server in both gossip roles
(compat scenario O).

**Route authentication** (`--cluster-user`/`--cluster-pass`, Go's
`cluster { authorization { user, password } }`): when configured, our
route INFO advertises `auth_required: true` and the acceptor validates
every route CONNECT's `user`/`pass` with constant-time compares BEFORE
the cluster-name check (Go: `checkAuthentication` runs ahead of
`processRouteConnect`) — failure returns the exact
`-ERR 'Authorization Violation'` and closes. Dialers resolve credentials
like Go: the route URL's own userinfo (`nats://user:pass@host:port`,
Go's `sendRouteConnect` reads `url.User`) wins over the global pair,
which also rides implicit dials to `auth_required` remotes. Verified
against the real Go server in both directions (compat scenarios P/Q).
Cert-subject auth completes Go's `isRouterAuthorized` chain: with
`--cluster-tls-map` the peer certificate's username candidates (the B17
chain: email/DNS/URI SANs → rdn+DCs → rdn) must equal `--cluster-user`
(Go's `cluster { tls { verify_and_map: true } }` + `authorization {
user }`); with `--cluster-tls-check-known-urls` a DNS-SAN candidate
matching one of OUR configured route hosts authorizes the peer (Go's
`verify_cert_and_check_known_urls`, same RFC 6125 matcher as the
gateways); either flag REPLACES user/pass (CONNECT credentials are then
ignored, exactly like Go); and `--cluster-tls-pinned-cert <HEX>`
(repeatable) enforces SPKI-sha256 pins on BOTH handshake sides (Go
passes `Cluster.TLSPinnedCerts` to `doTLSHandshake` for solicited and
accepted conns). Subject auth runs where the CONNECT is received (the
acceptor), Go's split. Verified against the real Go server in both
directions (compat scenarios R/S).

**Client-side cluster discovery** (Go's `connect_urls`): every route
INFO carries the sender's full client-URL set (own + learned — Go's
transitive propagation), registrations merge contributed URLs into a
refcounted cluster-wide set (Go's `clientConnectURLsMap`; a URL leaves
only when its LAST contributing route dies, and dedicated conns
contribute none — Go's split), and any set change pushes an async
`INFO` to every client whose CONNECT announced `proto >= 1` (Go's
`sendAsyncInfoToClients` gate). CLIENT INFOs follow Go's exact
activation lifecycle (verified empirically against the real server):
`connect_urls` is advertised only once a route event has first changed
the learned set — a standalone server sends none, and after activation
own URLs stay advertised even when every route later dies (Go rebuilds
`s.info.ClientConnectURLs` only inside
`updateServerINFOAndSendINFOToClients`). Our own URL comes from
`--client-advertise` (Go's `client_advertise`, `nats://` prefix and
missing port tolerated), else `host:port` when the bind host is not a
wildcard, else the machine's primary IP (a single-address approximation
of Go's interface enumeration); `--cluster-no-advertise` suppresses the
whole mechanism (Go's `cluster { no_advertise }`). Verified against the
real Go server in both roles (compat scenario T).

### Mixed clusters with the real Go nats-server

The route protocol is **wire-compatible** with the official Go server —
including Go's default route pooling: our INFO advertises
`route_pool_size`, so a modern Go server pools routes with us
(`effective = max` of both sides) instead of falling back to the legacy
single connection. A rust-nats-server can join a Go cluster in either
direction — Go dials us, or we dial Go:

```bash
# Go server (go.conf: cluster { name: "c1"  listen: 127.0.0.1:6222 })
nats-server -c go.conf -p 4222
# Rust server joins it
cargo run -- --port 4223 --cluster-name c1 --route nats://127.0.0.1:6222
```

This is verified end-to-end in CI (`go-compat` job) and locally via
[`tests/compat/go_cluster_compat.py`](tests/compat/go_cluster_compat.py),
which drives both dial directions — plaintext, TLS, s2 compression
(including asymmetric levels: Go `s2_best` ↔ Rust `s2_fast`) — both
pooling directions (rust chaining Go's default pool of 3; Go chaining 3
pool conns PLUS its dedicated `$SYS` route into rust), pinned
accounts in both dial shapes (rust-dials and mutual-dial, incl. Go's
auto-pinned `$SYS` dedicated conn), and a 3-node implicit-discovery
chain (Go A ↔ rust B ↔ Go C with only two configured links — rust
dials the third hop from Go's flooded route INFO), with the official
`nats-py` client (16 scenarios, 145 checks — run against both Go 2.15.x
and 2.16.x):

```
PASS  A(rust-dials-go): rust -> go  wildcard '>' pubsub
PASS  A(rust-dials-go): go   -> rust wildcard '*' pubsub
PASS  A(rust-dials-go): queue group on go, pub from rust: 10 msgs split 4/6
PASS  A(rust-dials-go): queue group on rust, pub from go: 10 msgs split 5/5
PASS  A(rust-dials-go): request/reply across route (responder on rust)
PASS  A(rust-dials-go): request/reply across route (responder on go)
PASS  A(rust-dials-go): headers rust -> go  (HMSG across route)
PASS  A(rust-dials-go): headers go   -> rust (HMSG across route)
PASS  B(go-dials-rust): ... (same 8 checks, Go soliciting)
PASS  M(rust-dials-go+pinned-ACC1): ACC1 rust -> go  (dedicated conn, omitted form)
PASS  M(rust-dials-go+pinned-ACC1): ACC1 queue group across dedicated conn: 4/6
PASS  M(rust-dials-go+pinned-ACC1): ACC1 single delivery (no duplicates)
PASS  N(both-dial+pinned-ACC1): ... (same checks, mutual dials + Go's $SYS conn)
PASS  O(implicit-discovery-chain):B-C-implicit: ... (8 checks over the GOSSIPED link)
PASS  O(implicit-discovery-chain): implicit mesh formed (all nodes >=6 conns)
PASS  P(rust-dials-go+route-auth): ... (8 checks, Go's cluster authorization)
PASS  Q(go-dials-rust+route-auth): ... (8 checks, Go's route URL userinfo creds)
PASS  R(rust-dials-go+tls-map): ... (8 checks, Go's verify_and_map cert auth)
PASS  S(go-dials-rust+tls-map): ... (8 checks, rust --cluster-tls-map cert auth)
PASS  T(connect-urls-discovery): rust+go client INFOs carry both cluster URLs
```

```bash
# run it yourself (needs nats-py and a nats-server binary)
cargo build
python tests/compat/go_cluster_compat.py --go /path/to/nats-server
```

## Leafnodes

Edge/branch servers connect to a hub over the leafnode protocol — a compact
interest-based link (`LS+`/`LS-` + `LMSG`/`HMSG`, no account or sid on the
wire; the connection is bound to one account). This server speaks it in
**both roles**:

```bash
# hub: accept leafnodes on 7422
cargo run -- --port 4222 --leaf-listen 7422
# spoke: dial a remote hub (redials forever on failure)
cargo run -- --port 4223 --leaf-remote nats-leaf://hub.example.com:7422
# hub with TLS (spokes upgrade after INFO; add --leaf-tls-ca for mutual verification)
cargo run -- --port 4222 --leaf-listen 7422 --leaf-tls-cert leaf.pem --leaf-tls-key leaf-key.pem
# spoke over websocket: dial the hub's ws listener (add --leaf-ws-compression
# to offer permessage-deflate; wss:// needs the --leaf-tls-* client config)
cargo run -- --port 4223 --leaf-remote ws://hub.example.com:7522
```

The implementation follows the Go server's wire behavior closely:

- Hub sends `INFO` immediately on accept — including the non-zero
  `client_id` and `leafnode_urls` array that Go leaves require (missing
  either makes a Go spoke close with *"attempted to connect to wrong
  port"*). The spoke sends `CONNECT` (never `lang` — Go uses that to
  detect clients on the wrong port) and both sides then exchange their
  full interest graphs as `LS+` batches.
- Interest is aggregated per `(subject, queue)` with weights, propagates
  leaf ↔ hub ↔ routes (a leaf's `LS+` becomes `RS+` toward cluster peers
  and `LS+` toward other leaves, never back to the origin), and is
  withdrawn on `LS-` or disconnect.
- Messages fan out as `LMSG <subject> [reply] <size>` /
  `LMSG <subject> + <reply> <queues…> <size>` / `| <queues…>` directed
  forms, and `HMSG` with `<hdr> <total>` when both sides advertised
  `headers: true` (headers are stripped for header-less peers, like Go).
  Queue groups get exactly one delivery across locals + routes + leaves
  via the same weighted pick as clustering.
- `$LDS.<rand>` loop-detection subjects are advertised per leaf; if one
  comes back, the link is closed. Same-cluster-name spokes are rejected
  with Go's `-ERR 'LeafNode Has Same Cluster Name'`, and `LS+` arriving
  before `CONNECT` gets Go's `-ERR 'Authorization Violation'`.
- Leaf-origin publishes are captured by JetStream and forwarded to routes
  (unlike route-origin messages, which are never re-routed).

**Leafnode TLS** (`--leaf-tls-cert/--leaf-tls-key`, optional `--leaf-tls-ca`)
uses Go's client-style upgrade: the hub sends plaintext `INFO` carrying
`tls_required: true`, then both sides handshake — unlike route TLS, which
tunnels the entire protocol. With `--leaf-tls-ca` the spoke validates the
hub's certificate and the hub requires + verifies spoke client certificates
(Go's `ca_file` semantics); without it, the link is encryption-only.

**Leafnode auth** — the hub challenges each spoke with a fresh per-connection
nonce in its INFO and verifies the CONNECT credentials, Go's precedence
included: `jwt`+`sig` (full user→account→operator chain, shared with client
JWT auth), `nkey`+`sig` (checked against `--nkey`), `--leaf-auth-user`/
`--leaf-auth-pass`, or `--leaf-auth-token`; failures get `-ERR 'Authorization
Violation'` and a close. Spokes present credentials from the remote URL
(`nats-leaf://user:pass@host:port`), a `.creds` file (`--leaf-creds`, signs
the hub nonce with the seed), or a bare NKey seed (`--leaf-nkey-seed`).

**Leafnode compression** (`--leaf-compression off|accept|s2_auto|
s2_uncompressed|s2_fast|s2_better|s2_best`) implements Go's s2/snappy
framing negotiation byte-for-byte: the mode is announced in the hub's
INFO (`compression` field), the spoke replies with a plaintext INFO#2
carrying its selected mode, the hub answers with a COMPRESSED INFO#2
(its s2 writer is created first — Go's exact ordering), and everything
afterwards runs framed (stream identifier, CRC-32C-masked chunks).
`selectCompressionMode` semantics match Go (`accept` defers to the peer,
`accept`+`accept` stays off, `s2_auto` resolves by connection-age RTT
thresholds 10/50/100ms → uncompressed/fast/better/best), levels are
per-direction so asymmetric configurations interoperate. The bundled s2
block decoder handles the s2-only REPEAT extension that plain snappy
decoders reject; the write direction emits standard snappy blocks that
s2 reads natively. Compression layers under TLS when both are enabled.
One default divergence: Go (verified on 2.15.3 and 2.16.x) defaults
*unconfigured* leafnode compression to `s2_auto` on both the listener
and every remote, so Go↔Go links negotiate s2 automatically; we default
to unconfigured and stay plain unless `--leaf-compression` is set.
Mixed links negotiate down cleanly in both directions (the Go side's
selection lands on "not supported"/"off" against our silent INFO).

**Websocket leaf remotes** (`--leaf-remote ws://host:port` or
`wss://…`) dial through Go's exact `leafNodeSolicitWSConnection`
handshake: the upgrade request targets `/leafnode` (or
`<user path>/leafnode`), `wss://` wraps TLS around the TCP conn BEFORE
the handshake (divergence: Go trusts the system CA store, we reuse the
leafnode TLS client configuration — wss remotes need `--leaf-tls-ca` or
`--leaf-tls-cert/key`), and the link then speaks the ordinary leaf
protocol inside masked ws frames — never the in-frame `tls_required`
upgrade, matching Go's `!c.isWebsocket()` gate. `--leaf-ws-compression`
offers permessage-deflate and `--leaf-ws-no-masking` requests
`Nats-No-Masking` (Go configures these per remote as `ws_compression` /
`ws_no_masking`; ours apply to every ws leaf remote). When deflate is
negotiated, s2 is NEVER layered on top (Go's
`negotiateLeafCompression` early-out): hubs suppress `compression` in
the leaf INFO#1, configured spokes claim `compress_mode: "off"` in
their CONNECT, and `/leafz` marks these links `"websocket": true`.

Interop is verified against the real Go nats-server in **both directions,
plaintext, TLS, user/pass auth, s2 compression (incl. asymmetric
levels), and websocket leaf remotes in both dial directions (incl.
permessage-deflate + no-masking with s2 configured — proving the
suppression rules)** (CI `go-compat` job,
[`tests/compat/go_leaf_compat.py`](tests/compat/go_leaf_compat.py)):
12 scenarios — wildcard pubsub both ways, queue groups across
the link, request/reply, headers, and the hub `/leafz` websocket +
compression claims on ws links — 100/100 locally against Go 2.15.3
and 2.16.0-dev.

Current v0 limits: single-account binding (`$G`); s2_better/s2_best
locally emit fast-class blocks (ratios, never interop, are affected).

## Gateways (Super Cluster)

Connect independent clusters by name — each pair of clusters uses two
unidirectional TCP connections (outbound sends, inbound receives), exactly
like the Go server:

```bash
# cluster "east" — accepts gateways and dials west
cargo run -- --port 4222 --gateway-name east --gateway-listen 7522 \
             --gateway-remote west@127.0.0.1:7523
# cluster "west"
cargo run -- --port 4223 --gateway-name west --gateway-listen 7523 \
             --gateway-remote east@127.0.0.1:7522
```

Even with only ONE side configured, traffic flows both ways: accepting an
inbound connection triggers an implicit dial-back using the peer's
advertised `gateway_urls` (Go's `processImplicitGateway`).

The implementation follows Go's modern gateway behavior:

- **InterestOnly mode only** — since Go 2.9 servers declare
  `gateway_iom: true` and switch every account to InterestOnly; the
  legacy optimistic/bounce mode is gone. On registration the inbound side
  sends the full interest graph bracketed by INFO commands
  (`gateway_cmd` 2/3, base64 `gateway_cmd_payload` — Go encodes it as
  `[]byte`), then incremental `RS+ <acc> <subj> [queue weight]` /
  `RS- <acc> <subj> [queue]`.
- **Multi-account**: RS± carries the account token for every account, not
  just `$G`, and registration brackets every known account ($G, accounts
  with interest, and all configured `--user` accounts). The bracket rule
  is load-bearing: Go's `processGatewayRSub` silently drops a plain RS+
  for an account it has no `outsim` entry for, and under InterestOnly
  only the cmd(2)/cmd(3) brackets create one — so each connection wraps
  the FIRST RS+ per account in brackets and sends bare frames after.
  Optimistic-mode `A+`/`A-` markers are never sent (Go's IOM peers don't
  use them) but are still accepted defensively on receipt.
- **Messages use the exact route frames** (`RMSG`/`HMSG` with `+`/`|`
  queue guidance and account token), so gateways reuse the clustering
  wire code; RMSG on an outbound connection (or RS± on an inbound one)
  is a protocol violation, like Go.
- **Request/reply across clusters** via `_GR_` mapped replies: replies
  are prefixed `_GR_.<6-char sha256(gw name)>.<6-char sha256(server id)>.`
  (Go's base62 digit table), responses are direct-sent to the matching
  outbound connection by cluster hash, and the origin server strips the
  prefix and delivers to the original inbox.
- **Queue groups deliver once per message cluster-wide**: groups already
  delivered locally/via route/via leaf are excluded from the gateway
  frame's guidance (Go's `qgroups` semantics).
- Gateway interest is **non-transitive** (Go parity): interest received
  from remote cluster A propagates to routes and leaves, but never to
  other gateways — super-clusters mesh directly.
- **Gossip-driven mesh discovery** (Go's `gatewayCmdGossip` parity):
  registering an inbound gateway gossips every OTHER known gateway to it
  on that connection (`INFO` with `gateway_cmd: 1`, `gateway` name and
  scheme-less `gateway_urls`); newly registered outbound gateways are
  flooded to the local cluster's routes (`server_id` prefixed `"GW"`,
  Go's `forwardNewGatewayToLocalCluster`), and a fresh route receives
  every gateway with a live outbound (`sendGatewayConfigsToRoute`) — so
  EVERY cluster member dials every remote gateway even when only one
  member configured it. Receivers merge URLs and dial unknown gateways
  with Go's dedup rules: own name excluded, configured/connected remotes
  only get their URL set augmented.
- **Cluster-wide interest on gateway connections**: route-received
  interest is re-advertised to gateways (Go's
  `maybeSendSubOrUnsubToGateways` fires for route-origin subs too — the
  remote cluster's single outbound connection lands on ONE node, so that
  connection must carry the WHOLE cluster's interest, with queue weights
  aggregated per account); registration batches merge local, leaf and
  route-received interest the same way.
- Handshake: TLS is route-style (tunnel precedes all bytes,
  `--gw-tls-cert/--gw-tls-key`, optional `--gw-tls-ca` mutual
  verification); outbound validates the peer INFO gateway name and
  refuses self-connects; a CONNECT without a `gateway` field is rejected
  as a client/route on the wrong port.
- **Authentication**: one gateway `--gateway-user/--gateway-pass` pair
  (Go's single gateway username/password): the acceptor validates the
  inbound CONNECT before anything else (constant-time compares; failure
  is `-ERR 'Authorization Violation'` + close), its INFO advertises
  `auth_required`, and dialers take credentials from the remote-URL
  userinfo (`--gateway-remote NAME@user:pass@host:port`) falling back to
  the global pair (Go: url.User wins over opts.Gateway). Userinfo never
  leaves the server — gossip advertises bare host:port only.
- **`--gateway-reject-unknown`** (Go's `reject_unknown_cluster`):
  inbound CONNECTs from names not in the configured remotes are refused
  with `-ERR 'Connection to gateway "<own name>" rejected'`, and gossip
  about unknown gateways is ignored on outbound connections.
- **TLS pinned certs** (`--gw-tls-pinned-cert <HEX>`, repeatable — Go's
  `gateway { tls { pinned_certs } }`): lower-hex SHA-256 of the peer
  leaf cert's DER SubjectPublicKeyInfo, enforced at handshake time on
  **both** the accept and dial sides (Go passes the same set to
  doTLSHandshake either way); a non-matching key closes the connection
  before any protocol byte.
- **Cert-subject auth** (`--gw-tls-map` — Go's gateway `tls map`) and
  **`--gw-tls-check-known-urls`** (Go's `tls_check_known_urls`): either
  flag routes gateway auth through the peer certificate's username
  candidates in Go's exact trial order — email SANs, DNS SANs, URI SANs,
  the subject RDN string with DCs appended, then the plain RDN string
  (rendered like Go's pkix output; the candidate list is unit-tested
  against real Go `crypto/x509` output). Under `tls map` any candidate
  equal to `--gateway-user` authorizes; under `check_known_urls` a DNS
  SAN matching a configured gateway remote's host authorizes (RFC 6125
  label rules: case-insensitive, equal label count, leftmost-only
  single-label wildcard). CONNECT user/pass are not consulted in either
  mode.

Interop is verified against the real Go nats-server in **both dial
directions**, a **multi-account** scenario, **three gossip scenarios**,
**both user/pass auth directions** and **four TLS-auth scenarios**
(pinned certs each way, cert-subject mapping, DNS-SAN known-urls; CI
`go-compat` job,
[`tests/compat/go_gateway_compat.py`](tests/compat/go_gateway_compat.py)):
wildcard pubsub, queue groups, request/reply both ways (exercising the
`_GR_` hashes byte-for-byte), headers, cross-account isolation, interest
churn, rust→go gossip, go→rust gossip, the route-gossip flood into a
mixed rust+Go cluster, Go acceptor auth with rust URL-creds, rust
acceptor auth with Go URL-creds, Go pinning rust's cert pubkey, rust
pinning Go's, rust authenticating Go by cert subject, and rust
authenticating Go by DNS SAN — 38/38 locally across 12 scenarios, run
against both Go 2.15.x and 2.16.x.

Current v0 limits: an implicit gateway's dial loop sticks to the first
address gossiped for it (later URLs are merged for re-gossiping only);
cert-subject auth skips Go's LDAP-DN candidate (the gateway/route auth
fns reject it anyway); `leafnode_urls` from route INFOs are not
propagated (leaf URLs are config-only; `ws_connect_urls` ARE — see the
WebSocket section);
wildcard-host advertise resolution yields one primary IP where Go
enumerates all interface addresses; and unlike Go we never auto-pin
`$SYS` (no system account) and we accept incoming dedicated conns for
accounts we have not pinned (Go rejects those) — see the cluster
section for why both divergences are deliberate.

## MQTT

`--mqtt-listen <PORT>` opens an MQTT **3.1.1** listener that bridges MQTT
clients into the NATS fabric. The same sessions also ride the websocket
listener's `/mqtt` path (browser MQTT clients; verified with paho's
websockets transport against the Go server — see the WebSocket
section). Topics share the NATS subject space using
the Go server's exact conversion rules (`mqttToNATSSubjectConversion`):

| MQTT topic | NATS subject | Rule |
|---|---|---|
| `foo/bar` | `foo.bar` | `/` → `.` |
| `/foo` | `/.foo` | leading `/` → `/.` |
| `foo/` | `foo./` | trailing `/` → `./` |
| `foo//bar` | `foo./.bar` | doubled `/` → `./.` |
| `foo.bar` | `foo//bar` | `.` → `//` |
| `a/+/b` (filter) | `a.*.b` | `+` → `*` |
| `a/#` (filter) | `a.>` **+** `a` | `#` → `>` plus a level-up sub (`#` matches the parent) |

So an MQTT publish on `sensors/kitchen/temp` is a plain NATS publish on
`sensors.kitchen.temp`: NATS clients, routes, leafnodes, gateways and
JetStream capture all see it, and the reverse direction converts subjects
back to topics on delivery. Whitespace/DEL in topics, wildcards in publish
topics, and `$MQTT.` internal subjects are rejected like the Go server.

Supported: CONNECT/CONNACK (3.1 + 3.1.1, return codes 0/1/2/4/5),
username/password mapped onto `--user` credentials, PUBLISH QoS 0/1
(PUBACK) and inbound QoS 2 (PUBREC/PUBREL/PUBCOMP), SUBSCRIBE/SUBACK
(QoS 2 requests granted as 1), UNSUBSCRIBE, PINGREQ, DISCONNECT, retained
messages (empty payload clears), will messages (suppressed on clean
DISCONNECT and on takeover), same-client-id session takeover, and
keepalive enforcement (1.5×, [MQTT-3.1.2-22]).

Verified with **paho-mqtt** running the identical check battery against
this server (plain and with `-J`) and the real Go nats-server (CI
`go-compat` job,
[`tests/compat/mqtt_compat.py`](tests/compat/mqtt_compat.py)): pub/sub,
wildcard level-up, both cross-protocol directions incl. escape
round-trips, retained, wills, takeover — plus persistent sessions on
the JetStream-backed flavors: 29/29 identical.

With JetStream enabled (`-J`), **retained messages persist** in the
internal `$MQTT_rmsgs` stream (Go parity — one record per topic via
`max_msgs_per_subject: 1`, tombstones for deletions): they survive
restarts (rebuilt at startup) and propagate across a cluster through
the normal capture routing. The stream is invisible to the client API
(`STREAM.LIST`/`NAMES`/`INFO` answer as for any unknown `$`-stream) and
MQTT clients cannot subscribe or publish into `$MQTT.` topics.

**Persistent sessions** (`clean_session=0`, with `-J`): the subscription
set is saved per client in the internal `$MQTT_sess` stream (one record
per client id, keyed by its sha256 — the same JS-backed pattern Go uses
and the retained store above), rewritten on every SUBSCRIBE/UNSUBSCRIBE,
restored on reconnect with `session_present=1` (retained messages
redeliver for restored filters), and tombstoned by a `clean_session=1`
connect [MQTT-3.1.2-4]. Because the records ride the normal capture
routing, sessions **survive restarts and are honored on every cluster
node** — a client may reconnect to any node (R1 async-copy semantics:
propagation is milliseconds-fast but not synchronous). paho verifies
this against the Go server (29/29 across all three flavors).

Current v0 limits: session persistence covers subscriptions only — no
in-flight QoS 1/2 redelivery across reconnects; without `-J` retained
messages and sessions are in-memory, server-local; no outbound QoS 2,
no shared subscriptions, MQTT 5 is rejected with CONNACK code 1.

## WebSocket

The server accepts ordinary NATS clients over WebSocket (Go's
`websocket {}` block), so browser and WebSocket-only clients can
connect with the standard NATS protocol inside RFC 6455 binary frames:

```bash
cargo run -- --websocket-port 8443 --websocket-no-tls
# wss:// automatically when --tls-cert/--tls-key are configured
# (Go parity: a TLS config wins even with no_tls set)
```

Wire behavior mirrors the Go server byte-for-byte where it is
observable: the handshake validation order and exact HTTP status /
reason strings, `Sec-WebSocket-Accept`, the `Nats-No-Masking`
negotiation header, frame-level protocol errors closing with
`{1002, <Go's exact message>}` ("mask bit missing", "unknown opcode
N", ...), close-frame status/body validation and echo, ping → pong,
server close frames carrying Go's ClosedState mapping — 1000 "Client
Closed" by default, 1008 "Authentication Failure" and 1009 "Maximum
Message Payload Exceeded" for the inline self-closing violations, and
**1001 "Read Error"** for parser-level failures (Go's
`closedStateForErr` on the ws read loop; the same errors that make Go
close silently or after `-ERR 'Unknown Protocol Operation'` on plain
TCP), and `Mozilla/` user agents getting ≤4096-byte frames like Go's
browser path. Websocket clients also get Go's INFO swap: `host`/`port`
are the ws listener's, the TLS bits are the ws TLS state, and
`connect_urls` is REPLACED by the cluster-wide **ws** URL set
(`ws_connect_urls` rides route INFOs with the same refcounted merge +
async-INFO push as the plain set; like Go, a standalone server
advertises no connect_urls until a route event changes the learned
set).

`--websocket-compression` enables Go's permessage-deflate support
(Go's `websocket { compression: true }`, default off): the negotiation
answer is Go's exact extension line (`server_no_context_takeover;
client_no_context_takeover`), compressed messages are raw-deflate with
the sync-flush trailer stripped (Go's `flate.BestSpeed` + trailing-4
removal) and Go's 9-byte `compressLastBlock` on the receive side,
batches ≤64 bytes stay uncompressed (`wsCompressThreshold`), browser
connections fragment compressed output into BIN+RSV1 → continuation
frames at 4096 bytes (Safari's `nocompfrag` exception included), and
Go's two size guards are enforced: accumulated compressed bytes over
`max_payload×8` (cap 64MB) or decompressed bytes over `max_payload`
close with `{1001, "Read Error"}` (Go: ErrMaxPayload →
closedStateForErr).

Verified frame-by-frame against the real Go server in
[`tests/compat/go_ws_compat.py`](tests/compat/go_ws_compat.py) — the
same batteries run against both servers (including the compression and
the MQTT+leafnode-over-ws batteries), the two 101 responses must be
byte-identical, and a routed
Go ↔ rust cluster proves ws URL sets merge in both directions (79
checks / 9 scenarios, run against both Go 2.15.x and 2.16.x). Two
empirically-verified Go behaviors are mirrored even where they look
like bugs: pipelined data behind the handshake closes SILENTLY (Go's
400 is written to an already-hijacked dead ResponseWriter), and Go's
protocol-error close frame races its own TCP teardown (it frequently
never reaches the wire — ours always does, which is a compatible
superset).

Origin checks follow Go's `checkOrigin` exactly (verified against the
live server): defaults accept everything; a missing `Origin` (and
`Sec-Websocket-Origin` fallback) header always passes (RFC 6455 §1.6);
`--websocket-same-origin` compares scheme+host+port against the request
Host with the listener's scheme and 80/443 port defaults;
`--websocket-allowed-origin` entries (startup-validated with Go's exact
error strings) match the same way; failures answer Go's 403 shape.

MQTT and leafnode protocols ride the same listener (Go's wsUpgrade
kind dispatch): `/mqtt` upgrades with Go's exact
`Sec-Websocket-Protocol: mqtt` response line and runs the full MQTT
3.1.1 session inside frames (verified with the official paho client's
websockets transport against both servers, including retained-message
redelivery), and `/leafnode` runs the leafnode hub side inside frames
(leaf INFO verbatim — including `tls_required` when leafnode TLS is
configured — but NO in-frame TLS upgrade on ws conns, exactly Go's
`!c.isWebsocket() && info.TLSRequired` gate; the ws/wss listener is the
encryption boundary). Without the corresponding listener configured,
`/mqtt` answers 404 and `/leafnode` closes after the upgrade — both
Go's behavior. The leaf DIAL side rides ws too: `ws://` / `wss://`
`--leaf-remote` URLs perform Go's exact solicitation handshake and speak
the ordinary leaf protocol inside masked frames — see
[Leafnodes](#leafnodes) for the details and the `--leaf-ws-compression`
/ `--leaf-ws-no-masking` knobs.

Current limits: the websocket-specific
authorization block, cookie auth,
custom response headers and the server ping interval are not
configurable (Go defaults for all of these match our fixed behavior);
wss:// reuses the client TLS certificate pair, and wss:// leaf remotes
validate the hub against the leafnode TLS client configuration
(`--leaf-tls-ca` / cert+key) instead of Go's system trust store.

## Development

```bash
cargo test          # unit + integration tests (raw TCP protocol tests)
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

### Architecture

```
src/
├── main.rs         CLI + tracing setup
├── lib.rs          library entrypoint
├── opts.rs         server options
├── proto.rs        incremental NATS protocol parser (state machine)
├── sublist.rs      subject tree: wildcards, queue groups, matching
├── server.rs       routing core: registry, publish fan-out, stats
├── client.rs       per-connection read loop + writer task (tokio, TLS)
├── route.rs        clustering: Go route protocol, HMSG, route TLS
├── leaf.rs         leafnodes: LS±/LMSG/HMSG protocol, hub + spoke roles,
│                   s2 compression negotiation
├── s2frame.rs      s2/snappy stream framing codec (CRC-32C, REPEAT decode)
├── gateway.rs      super-cluster gateways: InterestOnly, _GR_ reply mapping
├── mqtt.rs         MQTT 3.1.1 adapter: codec, sessions, retained, wills
├── websocket.rs    RFC 6455 handshake + frame codec + stream adapter
│                   (ws clients reuse the ordinary client session)
├── monitor.rs      hand-rolled HTTP server for /varz /connz /subsz /routez /gatewayz /leafz /accstatz /healthz
├── nkeys.rs        strkey codec, nonce, Ed25519 verification
├── jwt.rs          NATS JWT v2 decode/verify, account chains, permissions
└── jetstream/
    ├── mod.rs      $JS.API router, capture hook, ack/FC routing, timers
    ├── store.rs    append-only CRC-32 log + in-memory store
    ├── stream.rs   config/state/capture/retention/direct-get
    ├── consumer.rs pull (fetch/ack/waiting) + push (proactive) consumers
    └── raft.rs     openraft integration: R>1 groups over $RNS.RAFT.* RPCs,
                    durable journal + crash-restart recovery
```

Design notes:

- **Sublist** — subjects are split on `.` into a token tree with `pwc` (`*`) and `fwc` (`>`) branches, mirroring the Go server's structure. A `Match` separates plain subscribers from queue groups; each queue group receives exactly one delivery, picked round-robin. One tree per account keeps tenants isolated.
- **Parser** — a byte-level state machine (`Op` → `Payload` → `Trailer`) that survives arbitrary fragmentation and handles payloads containing `\r\n`. The route protocol reuses the same design.
- **Backpressure** — every connection has a bounded outbound channel; a client that falls behind is treated as a slow consumer and its messages are dropped, preserving Core NATS at-most-once semantics.
- **Clustering** — routes speak the Go wire protocol: `RS+ $G <subject> [<queue> <weight>]` aggregated interest, `RMSG $G ...` / `HMSG $G ... <hdr> <total>` forwarding (headers preserved for `headers:true` peers) with directed queue guidance (`+`/`|` reply indicators). Each queue group gets exactly one delivery **cluster-wide**: the publishing server makes a single weighted pick across local members (weight 1 each) and per-route advertised weights, exactly like the Go server. A receiver delivers routed messages to plain subscribers always, and to queue groups only when named in the header.

## Roadmap

1. **Phase 2**: NKey/JWT accounts, route TLS, route pooling.
2. **Phase 3**: JetStream (WAL-based storage + Raft replicas via `openraft`), KV, object store.
3. **Later**: MQTT session persistence (clean_session=0), multi-account
   gateways, gossip-driven gateway discovery, gateway auth (user/pass,
   TLS pinned certs, cert-subject mapping) and route pooling — all
   delivered. The committed roadmap is empty.

## License

Apache-2.0 (same as the official NATS server).
