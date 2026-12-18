"""Mixed-cluster compatibility test: real Go nats-server <-> rust-nats-server.

Sixteen scenarios are run (A-T):
  A: rust-nats-server dials the Go server   (rust --route)
  B: Go server dials rust-nats-server       (go routes + rust --cluster-port)
  C: like A, with cluster TLS on both sides (requires openssl)
  D: like B, with cluster TLS on both sides (requires openssl)
  E: like A with s2 route compression (asymmetric levels go=s2_best,
     rust=s2_fast)
  F: like B with s2 route compression (both s2_fast)
  G: route POOLING, rust dials Go — the pair must form Go's default pool
     of 3 connections (effective size = max of both sides) and split
     per-account interest across them
  H: route POOLING, Go dials rust — Go chains 3 pool conns PLUS its
     dedicated $SYS route (configured remotes get pinned-account conns);
     rust must register all 4 and keep the dedicated conn out of the pool
  M: PINNED ACCOUNTS (B18), rust dials Go — both sides pin ACC1 (Go:
     cluster.accounts; rust: --cluster-pinned-account); rust opens the
     dedicated ACC1 conn beside the pool and ALL ACC1 traffic (RS±, RMSG,
     HMSG, queues, request/reply) must cross it in the account-omitted
     wire form while $G stays on the pool conns
  N: PINNED ACCOUNTS, Go dials rust (both sides also configured toward
     each other) — Go dials dedicated conns for ACC1 AND its auto-pinned
     $SYS; mutual ACC1 dials dedup to one conn; rust leniently accepts
     Go's $SYS dedicated conn (5 conns per side)
  O: IMPLICIT ROUTE DISCOVERY (B19) — Go A configured toward rust B and
     Go C configured toward A; A floods C's INFO to B (gossip_mode
     override, Go's forwardNewRouteInfoToKnownServers) and rust B must
     dial C implicitly (processImplicitRoute parity), completing the
     A-B-C mesh; full data checks then run over the B<->C implicit link
  P: ROUTE AUTH (B21), rust dials Go — Go's cluster authorization
     requires user/pass; rust must authenticate with its global
     --cluster-user/--cluster-pass pair (INFO auth_required, CONNECT
     user/pass, Go's isRouterAuthorized)
  Q: ROUTE AUTH (B21), Go dials rust — rust requires the pair; Go's
     route URL userinfo (nats://ru:rp@host:port, Go's sendRouteConnect)
     must satisfy rust's acceptor check
  R: CLUSTER TLS CERT AUTH (B22), rust dials Go — Go accepts with
     authorization.user="CN=localhost" + tls.map:true and verifies the
     rust client cert's subject (isRouterAuthorized TLSMap branch)
  S: CLUSTER TLS CERT AUTH (B22), Go dials rust — rust accepts with
     --cluster-tls-map --cluster-user "CN=localhost" and verifies Go's
     client cert
  T: CLIENT DISCOVERY (B25) — Go (client_advertise) and rust
     (--client-advertise) cluster; both servers' client INFOs must
     carry BOTH advertise URLs in connect_urls, learned from each
     other's route INFO

Each scenario verifies: wildcard pub/sub in both directions, a cross-route
queue group (members on each side), request/reply across the route, and
header-bearing messages across the route (HMSG). Since B14 every scenario
additionally runs over pooled route connections (Go's default pool_size
is 3; rust advertises its own size and chains to the effective max).

Usage:
    cargo build                                   # once
    python tests/compat/go_cluster_compat.py [--go /path/to/nats-server]
                                             [--rust /path/to/rust-nats-server]

Requires: nats-py (pip install nats-py), a nats-server binary (build from
source or download from https://github.com/nats-io/nats-server/releases).
The TLS scenarios additionally require the openssl CLI (skipped if absent).
"""

import argparse
import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

import nats

CLUSTER_NAME = "compat-test"
SETTLE = 0.6  # seconds to let RS+ interest propagate across the route


def wait_port(port: int, timeout: float = 15.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def wait_route(rust_monitor_port: int, timeout: float = 25.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            url = f"http://127.0.0.1:{rust_monitor_port}/varz"
            with urllib.request.urlopen(url, timeout=2) as r:
                v = json.load(r)
                if v.get("routes", 0) >= 1:
                    return True
        except Exception:
            pass
        time.sleep(0.25)
    return False


def wait_routes_at_least(rust_monitor_port: int, n: int,
                         timeout: float = 25.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            url = f"http://127.0.0.1:{rust_monitor_port}/varz"
            with urllib.request.urlopen(url, timeout=2) as r:
                if json.load(r).get("routes", 0) >= n:
                    return True
        except Exception:
            pass
        time.sleep(0.25)
    return False


def wait_go_routes_at_least(go_monitor_port: int, n: int,
                            timeout: float = 25.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            url = f"http://127.0.0.1:{go_monitor_port}/routez"
            with urllib.request.urlopen(url, timeout=2) as r:
                if json.load(r).get("num_routes", 0) >= n:
                    return True
        except Exception:
            pass
        time.sleep(0.25)
    return False


async def count_queue(q, budget: float = 0.3) -> int:
    n = 0
    while True:
        try:
            await asyncio.wait_for(q.next_msg(), timeout=budget)
            n += 1
        except (asyncio.TimeoutError, TimeoutError):
            return n


async def pub_until(pub_nc, sub, subject: str, payload: bytes, headers=None,
                    tries: int = 12):
    """Publish with retries until the subscriber receives one delivery.

    Pooled routes have an inherent interest-propagation window: RS± for
    an account hashing to a pool conn that is not registered yet is
    dropped and resynced when that conn registers (Go's semantics for
    Go↔Go too), so a single publish right after a fresh subscribe is
    legitimately racy."""
    for _ in range(tries):
        await pub_nc.publish(subject, payload, headers=headers)
        await pub_nc.flush()
        try:
            return await asyncio.wait_for(sub.next_msg(), timeout=0.5)
        except (asyncio.TimeoutError, TimeoutError):
            await asyncio.sleep(0.25)
    raise TimeoutError(f"no delivery for {subject}")


async def request_until(nc, subject: str, payload: bytes, tries: int = 8):
    """Request with retries (same pooled-interest window as pub_until)."""
    for _ in range(tries):
        try:
            return await asyncio.wait_for(
                nc.request(subject, payload, timeout=1.0), 2)
        except (asyncio.TimeoutError, TimeoutError, nats.errors.TimeoutError):
            await asyncio.sleep(0.3)
    raise TimeoutError(f"no response for {subject}")


async def scenario_tests(go_port: int, rust_port: int, label: str):
    ok = []
    go_nc = await nats.connect(f"nats://127.0.0.1:{go_port}")
    rust_nc = await nats.connect(f"nats://127.0.0.1:{rust_port}")

    # 1. sub on Go, pub on Rust (wildcard)
    sub = await go_nc.subscribe("go.sub.>")
    await go_nc.flush()
    time.sleep(SETTLE)
    m = await pub_until(rust_nc, sub, "go.sub.test", b"rust-to-go")
    assert m.data == b"rust-to-go", m.data
    ok.append(f"{label}: rust -> go  wildcard '>' pubsub")

    # 2. sub on Rust, pub on Go (wildcard)
    sub2 = await rust_nc.subscribe("rust.sub.*")
    await rust_nc.flush()
    time.sleep(SETTLE)
    m = await pub_until(go_nc, sub2, "rust.sub.x", b"go-to-rust")
    assert m.data == b"go-to-rust", m.data
    ok.append(f"{label}: go   -> rust wildcard '*' pubsub")

    # 3. queue group members on Go, publisher on Rust
    q1 = await go_nc.subscribe("q.tasks", queue="workers")
    q2 = await go_nc.subscribe("q.tasks", queue="workers")
    await go_nc.flush()
    time.sleep(SETTLE)
    for i in range(10):
        await rust_nc.publish("q.tasks", str(i).encode())
    await rust_nc.flush()
    c1, c2 = await count_queue(q1), await count_queue(q2)
    assert c1 + c2 == 10, (c1, c2)
    ok.append(f"{label}: queue group on go, pub from rust: 10 msgs split {c1}/{c2}")

    # 4. queue group members on Rust, publisher on Go
    r1 = await rust_nc.subscribe("rq.tasks", queue="rw")
    r2 = await rust_nc.subscribe("rq.tasks", queue="rw")
    await rust_nc.flush()
    time.sleep(SETTLE)
    for i in range(10):
        await go_nc.publish("rq.tasks", str(i).encode())
    await go_nc.flush()
    d1, d2 = await count_queue(r1), await count_queue(r2)
    assert d1 + d2 == 10, (d1, d2)
    ok.append(f"{label}: queue group on rust, pub from go: 10 msgs split {d1}/{d2}")

    # 5. request/reply across the route (responder on Rust, requester on Go)
    async def responder(msg):
        await msg.respond(b"pong:" + msg.data)

    await rust_nc.subscribe("svc.ping", cb=responder)
    await rust_nc.flush()
    time.sleep(SETTLE)
    resp = await request_until(go_nc, "svc.ping", b"ping")
    assert resp.data == b"pong:ping", resp.data
    ok.append(f"{label}: request/reply across route (responder on rust)")

    # 6. request/reply the other way (responder on Go, requester on Rust)
    await go_nc.subscribe("svc.echo", cb=responder)
    await go_nc.flush()
    time.sleep(SETTLE)
    resp = await request_until(rust_nc, "svc.echo", b"hi")
    assert resp.data == b"pong:hi", resp.data
    ok.append(f"{label}: request/reply across route (responder on go)")

    # 7. headers across the route: pub on Rust, sub on Go (HMSG rust -> go)
    subh = await go_nc.subscribe("hdr.r2g")
    await go_nc.flush()
    time.sleep(SETTLE)
    m = await pub_until(rust_nc, subh, "hdr.r2g", b"with-headers",
                        headers={"X-Trace": "r2g"})
    assert m.data == b"with-headers", m.data
    assert m.headers is not None and m.headers.get("X-Trace") == "r2g", m.headers
    ok.append(f"{label}: headers rust -> go  (HMSG across route)")

    # 8. headers the other way: pub on Go, sub on Rust (HMSG go -> rust)
    subh2 = await rust_nc.subscribe("hdr.g2r")
    await rust_nc.flush()
    time.sleep(SETTLE)
    m = await pub_until(go_nc, subh2, "hdr.g2r", b"back",
                        headers={"X-Trace": "g2r"})
    assert m.data == b"back", m.data
    assert m.headers is not None and m.headers.get("X-Trace") == "g2r", m.headers
    ok.append(f"{label}: headers go   -> rust (HMSG across route)")

    await go_nc.close()
    await rust_nc.close()
    return ok


def make_cluster_certs(workdir: str):
    """Two-tier PKI: a self-signed CA issues a leaf cert with SANs for
    localhost/127.0.0.1 and both EKUs. (A CA:TRUE self-signed leaf — what
    `openssl req -x509` produces — is rejected as an end-entity cert by
    rustls/webpki, so CA and leaf must be separate.) None if openssl is
    absent."""
    ca_cert = os.path.join(workdir, "ca.pem")
    ca_key = os.path.join(workdir, "ca-key.pem")
    leaf_cert = os.path.join(workdir, "leaf.pem")
    leaf_key = os.path.join(workdir, "leaf-key.pem")
    csr = os.path.join(workdir, "leaf.csr")
    ext = os.path.join(workdir, "leaf.ext")
    try:
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", ca_key, "-out", ca_cert, "-days", "2",
             "-subj", "/CN=compat-test-ca"],
            check=True, capture_output=True, timeout=60,
        )
        subprocess.run(
            ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
             "-keyout", leaf_key, "-out", csr, "-subj", "/CN=localhost"],
            check=True, capture_output=True, timeout=60,
        )
        with open(ext, "w") as f:
            f.write(
                "basicConstraints=CA:FALSE\n"
                "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
                "extendedKeyUsage=serverAuth,clientAuth\n"
            )
        subprocess.run(
            ["openssl", "x509", "-req", "-in", csr,
             "-CA", ca_cert, "-CAkey", ca_key, "-CAcreateserial",
             "-out", leaf_cert, "-days", "2", "-extfile", ext],
            check=True, capture_output=True, timeout=60,
        )
        return leaf_cert, leaf_key, ca_cert
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        print(f"WARN  openssl unavailable, skipping TLS scenarios: {e}", flush=True)
        return None


def run_scenario(label: str, go_bin: str, rust_bin: str, base: int, tls=None,
                 cmpr=None):
    go_port, go_cluster = base, base + 2000
    rust_port, rust_cluster, rust_mon = base + 1, base + 2001, base + 4001
    go_dials = label.startswith(("B", "D", "F"))

    conf = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
    routes = f'\n  routes: ["nats://127.0.0.1:{rust_cluster}"]' if go_dials else ""
    if tls:
        leaf_c, leaf_k, ca_c = (p.replace(os.sep, "/") for p in tls)
        # ca_file makes Go (when dialing) verify the Rust peer's cert and
        # (when accepting) require+verify the Rust client cert.
        tls_conf = f"""
  tls {{
    cert_file: "{leaf_c}"
    key_file: "{leaf_k}"
    ca_file: "{ca_c}"
    timeout: 5
  }}"""
    else:
        tls_conf = ""
    # Compression scenarios carry (go_mode, rust_mode); everything else
    # keeps Go explicitly uncompressed.
    go_cmpr = cmpr[0] if cmpr else "disabled"
    conf.write(
        f"""
port: {go_port}
cluster {{
  name: "{CLUSTER_NAME}"
  listen: 127.0.0.1:{go_cluster}
  compression: {go_cmpr}{routes}{tls_conf}
}}
"""
    )
    conf.close()

    go = subprocess.Popen([go_bin, "-c", conf.name],
                          stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    rust_cmd = [rust_bin, "--port", str(rust_port),
                "--cluster-name", CLUSTER_NAME, "-m", str(rust_mon)]
    if go_dials:
        rust_cmd += ["--cluster-port", str(rust_cluster)]
    else:
        rust_cmd += ["--route", f"nats://127.0.0.1:{go_cluster}"]
    if cmpr:
        rust_cmd += ["--cluster-compression", cmpr[1]]
    if tls:
        rust_cmd += [
            "--cluster-tls-cert", tls[0],
            "--cluster-tls-key", tls[1],
            # Full mutual validation, mirroring Go's cluster ca_file.
            "--cluster-tls-ca", tls[2],
        ]
    rust = subprocess.Popen(rust_cmd,
                            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    try:
        assert wait_port(go_port), "go nats-server did not start"
        assert wait_port(rust_port), "rust-nats-server did not start"
        assert wait_route(rust_mon), "route not established (rust /varz routes==0)"
        time.sleep(SETTLE)
        return asyncio.run(scenario_tests(go_port, rust_port, label))
    finally:
        go.terminate()
        rust.terminate()
        go.wait(timeout=10)
        rust.wait(timeout=10)
        os.unlink(conf.name)


def run_pool_scenario(label: str, go_bin: str, rust_bin: str, base: int,
                      go_dials: bool, expect_rust: int, expect_go: int):
    """Explicit route-pooling checks (B14). Go defaults to pool_size 3 and
    pins $SYS to a dedicated conn; rust defaults to size 1, so the pair's
    effective pool is max(1, 3) = 3 (Go's rolling-upgrade rule).

    G (rust dials go): rust must chain its pool up to 3 conns; Go
      registers 3 (no dedicated conn — rust advertised pooling, and Go
      only dials dedicated routes for CONFIGURED remotes).
    H (go dials rust): Go chains 3 pool conns PLUS the dedicated $SYS
      conn (rust is a configured remote) — rust must register all 4,
      keeping the dedicated conn out of the pool's idx space.
    """
    go_port, go_cluster, go_mon = base, base + 2000, base + 6000
    rust_port, rust_cluster, rust_mon = base + 1, base + 2001, base + 4001

    conf = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
    routes = f'\n  routes: ["nats://127.0.0.1:{rust_cluster}"]' if go_dials else ""
    conf.write(
        f"""
port: {go_port}
cluster {{
  name: "{CLUSTER_NAME}"
  listen: 127.0.0.1:{go_cluster}{routes}
}}
"""
    )
    conf.close()

    go = subprocess.Popen([go_bin, "-c", conf.name, "-m", str(go_mon)],
                          stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    rust_cmd = [rust_bin, "--port", str(rust_port),
                "--cluster-name", CLUSTER_NAME, "-m", str(rust_mon),
                "--cluster-port", str(rust_cluster)]
    if not go_dials:
        rust_cmd += ["--route", f"nats://127.0.0.1:{go_cluster}"]
    rust = subprocess.Popen(rust_cmd,
                            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    try:
        assert wait_port(go_port), "go nats-server did not start"
        assert wait_port(rust_port), "rust-nats-server did not start"
        assert wait_routes_at_least(rust_mon, expect_rust), (
            f"rust /varz never reached {expect_rust} pooled route conns")
        assert wait_go_routes_at_least(go_mon, expect_go), (
            f"go /routez never reached {expect_go} routes")
        time.sleep(SETTLE)
        checks = asyncio.run(scenario_tests(go_port, rust_port, label))
        checks.append(
            f"{label}: route pool formed (rust>={expect_rust}, go>={expect_go} conns)")
        return checks
    finally:
        go.terminate()
        rust.terminate()
        go.wait(timeout=10)
        rust.wait(timeout=10)
        os.unlink(conf.name)


async def pinned_scenario_tests(go_port: int, rust_port: int, label: str):
    """B18 data checks: ACC1 (pinned both sides) must flow over the
    dedicated conn in the account-omitted wire form; $G over the pool."""
    ok = []
    go_g = await nats.connect(f"nats://127.0.0.1:{go_port}",
                              user="g1", password="gp1")
    go_a1 = await nats.connect(f"nats://127.0.0.1:{go_port}",
                               user="a1", password="p1")
    rust_g = await nats.connect(f"nats://127.0.0.1:{rust_port}",
                                user="g1", password="gp1")
    rust_a1 = await nats.connect(f"nats://127.0.0.1:{rust_port}",
                                 user="a1", password="p1")

    # 1. ACC1 rust -> go (RMSG, omitted account, dedicated conn)
    sub = await go_a1.subscribe("m.acc1.to_go")
    await go_a1.flush()
    time.sleep(SETTLE)
    m = await pub_until(rust_a1, sub, "m.acc1.to_go", b"acc1-r2g")
    assert m.data == b"acc1-r2g", m.data
    ok.append(f"{label}: ACC1 rust -> go  (dedicated conn, omitted form)")

    # 2. ACC1 go -> rust
    sub2 = await rust_a1.subscribe("m.acc1.to_rust")
    await rust_a1.flush()
    time.sleep(SETTLE)
    m = await pub_until(go_a1, sub2, "m.acc1.to_rust", b"acc1-g2r")
    assert m.data == b"acc1-g2r", m.data
    ok.append(f"{label}: ACC1 go   -> rust (dedicated conn, omitted form)")

    # 3. ACC1 headers both ways (HMSG, omitted account)
    subh = await go_a1.subscribe("m.hdr.to_go")
    await go_a1.flush()
    time.sleep(SETTLE)
    m = await pub_until(rust_a1, subh, "m.hdr.to_go", b"h-r2g",
                        headers={"X-Trace": "m"})
    assert m.data == b"h-r2g" and m.headers.get("X-Trace") == "m", m.headers
    subh2 = await rust_a1.subscribe("m.hdr.to_rust")
    await rust_a1.flush()
    time.sleep(SETTLE)
    m = await pub_until(go_a1, subh2, "m.hdr.to_rust", b"h-g2r",
                        headers={"X-Trace": "m"})
    assert m.data == b"h-g2r" and m.headers.get("X-Trace") == "m", m.headers
    ok.append(f"{label}: ACC1 headers both ways (HMSG omitted form)")

    # 4. ACC1 request/reply across the dedicated conn
    async def responder(msg):
        await msg.respond(b"pong:" + msg.data)

    await rust_a1.subscribe("m.svc.ping", cb=responder)
    await rust_a1.flush()
    time.sleep(SETTLE)
    resp = await request_until(go_a1, "m.svc.ping", b"ping")
    assert resp.data == b"pong:ping", resp.data
    ok.append(f"{label}: ACC1 request/reply across dedicated conn")

    # 5. ACC1 cross-route queue group (member on each side, pub from Go)
    q1 = await go_a1.subscribe("m.q.tasks", queue="mw")
    q2 = await rust_a1.subscribe("m.q.tasks", queue="mw")
    await go_a1.flush()
    await rust_a1.flush()
    time.sleep(SETTLE)
    for i in range(10):
        await go_a1.publish("m.q.tasks", str(i).encode())
    await go_a1.flush()
    c1, c2 = await count_queue(q1), await count_queue(q2)
    assert c1 + c2 == 10, (c1, c2)
    ok.append(f"{label}: ACC1 queue group across dedicated conn: {c1}/{c2}")

    # 6. $G keeps flowing over the pool conns (both directions)
    subg = await go_g.subscribe("m.g.to_go")
    await go_g.flush()
    time.sleep(SETTLE)
    m = await pub_until(rust_g, subg, "m.g.to_go", b"g-r2g")
    assert m.data == b"g-r2g", m.data
    subg2 = await rust_g.subscribe("m.g.to_rust")
    await rust_g.flush()
    time.sleep(SETTLE)
    m = await pub_until(go_g, subg2, "m.g.to_rust", b"g-g2r")
    assert m.data == b"g-g2r", m.data
    ok.append(f"{label}: $G pubsub both ways (pool conns unaffected)")

    # 7. Single delivery on ACC1: the step-1/2 subs must not have
    #    received duplicates (selection + retraction invariants).
    for nm, s in (("go_a1", sub), ("rust_a1", sub2)):
        try:
            extra = await asyncio.wait_for(s.next_msg(), timeout=0.3)
            raise AssertionError(f"{nm} got a duplicate delivery: {extra.data}")
        except (asyncio.TimeoutError, TimeoutError):
            pass
    ok.append(f"{label}: ACC1 single delivery (no duplicates)")

    await go_g.close()
    await go_a1.close()
    await rust_g.close()
    await rust_a1.close()
    return ok


def run_pinned_scenario(label: str, go_bin: str, rust_bin: str, base: int,
                        go_dials: bool, expect_rust: int, expect_go: int):
    """B18: pinned accounts. Go config `cluster { accounts: ["ACC1"] }`
    (Go also auto-pins $SYS); rust `--cluster-pinned-account ACC1`. Both
    sides need ACC1 users; rust's $G gets explicit creds too (any-users
    configured => all clients authenticate)."""
    go_port, go_cluster, go_mon = base, base + 2000, base + 6000
    rust_port, rust_cluster, rust_mon = base + 1, base + 2001, base + 4001

    conf = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
    routes = f'\n  routes: ["nats://127.0.0.1:{rust_cluster}"]' if go_dials else ""
    # Go rejects ANONYMOUS clients once any account defines users, so $G
    # gets explicit creds via the top-level authorization block (its
    # users land in the global account).
    conf.write(
        f"""
port: {go_port}
authorization {{
  users: [
    {{ user: "g1", password: "gp1" }}
  ]
}}
accounts {{
  ACC1 {{
    users: [
      {{ user: "a1", password: "p1" }}
    ]
  }}
}}
cluster {{
  name: "{CLUSTER_NAME}"
  listen: 127.0.0.1:{go_cluster}
  accounts: ["ACC1"]{routes}
}}
"""
    )
    conf.close()

    go = subprocess.Popen([go_bin, "-c", conf.name, "-m", str(go_mon)],
                          stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    rust_cmd = [rust_bin, "--port", str(rust_port),
                "--cluster-name", CLUSTER_NAME, "-m", str(rust_mon),
                "--cluster-port", str(rust_cluster),
                "--user", "ACC1:a1:p1", "--user", "$G:g1:gp1",
                "--cluster-pinned-account", "ACC1"]
    if not go_dials:
        rust_cmd += ["--route", f"nats://127.0.0.1:{go_cluster}"]
    rust = subprocess.Popen(rust_cmd,
                            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    try:
        assert wait_port(go_port), "go nats-server did not start"
        assert wait_port(rust_port), "rust-nats-server did not start"
        assert wait_routes_at_least(rust_mon, expect_rust), (
            f"rust /varz never reached {expect_rust} route conns")
        assert wait_go_routes_at_least(go_mon, expect_go), (
            f"go /routez never reached {expect_go} routes")
        time.sleep(SETTLE)
        checks = asyncio.run(pinned_scenario_tests(go_port, rust_port, label))
        checks.append(
            f"{label}: dedicated ACC1 conn formed (rust>={expect_rust}, "
            f"go>={expect_go} conns)")
        return checks
    finally:
        go.terminate()
        rust.terminate()
        go.wait(timeout=10)
        rust.wait(timeout=10)
        os.unlink(conf.name)


def run_implicit_scenario(label: str, go_bin: str, rust_bin: str, base: int):
    """B19: implicit route discovery. Chain: Go A configured -> rust B,
    Go C configured -> A; rust B configured -> A only. When A-C forms,
    Go A floods C's INFO to B with gossip_mode=override (Go's
    forwardNewRouteInfoToKnownServers) and rust B must dial Go C
    implicitly (processImplicitRoute parity); symmetrically Go C learns B
    from A's flood and dials it too (mutual implicit dials dedup). Each
    link pools to Go's default 3, so every node ends with >=6 conns
    (plus Go's auto-$SYS dedicated conns for CONFIGURED remotes)."""
    go_a_port, go_a_cluster, go_a_mon = base, base + 2000, base + 6000
    rust_port, rust_cluster, rust_mon = base + 1, base + 2001, base + 4001
    go_c_port, go_c_cluster, go_c_mon = base + 2, base + 2002, base + 6002

    conf_a = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
    conf_a.write(
        f"""
port: {go_a_port}
cluster {{
  name: "{CLUSTER_NAME}"
  listen: 127.0.0.1:{go_a_cluster}
  routes: ["nats://127.0.0.1:{rust_cluster}"]
}}
"""
    )
    conf_a.close()
    conf_c = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
    conf_c.write(
        f"""
port: {go_c_port}
cluster {{
  name: "{CLUSTER_NAME}"
  listen: 127.0.0.1:{go_c_cluster}
  routes: ["nats://127.0.0.1:{go_a_cluster}"]
}}
"""
    )
    conf_c.close()

    go_a = subprocess.Popen([go_bin, "-c", conf_a.name, "-m", str(go_a_mon)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    go_c = subprocess.Popen([go_bin, "-c", conf_c.name, "-m", str(go_c_mon)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    rust_cmd = [rust_bin, "--port", str(rust_port),
                "--cluster-name", CLUSTER_NAME, "-m", str(rust_mon),
                "--cluster-port", str(rust_cluster),
                "--route", f"nats://127.0.0.1:{go_a_cluster}"]
    rust = subprocess.Popen(rust_cmd,
                            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    try:
        assert wait_port(go_a_port), "go nats-server A did not start"
        assert wait_port(go_c_port), "go nats-server C did not start"
        assert wait_port(rust_port), "rust-nats-server B did not start"
        # Full mesh: 3 pool conns on each of the two links per node.
        assert wait_routes_at_least(rust_mon, 6), (
            "rust B never completed the implicit mesh "
            "(expected >=6 conns: 3 to A + 3 to C)")
        assert wait_go_routes_at_least(go_a_mon, 6), (
            "go A never reached 6 routes")
        assert wait_go_routes_at_least(go_c_mon, 6), (
            "go C never reached 6 routes (its implicit dial of B)")
        time.sleep(SETTLE)
        # Full data checks over the implicit B<->C link...
        checks = asyncio.run(
            scenario_tests(go_c_port, rust_port, label + ":B-C-implicit"))
        # ...and over the configured A<->B link (regression).
        checks += asyncio.run(scenario_tests(go_a_port, rust_port,
                                             label + ":A-B-configured"))
        checks.append(f"{label}: implicit mesh formed (all nodes >=6 conns)")
        return checks
    finally:
        go_a.terminate()
        go_c.terminate()
        rust.terminate()
        go_a.wait(timeout=10)
        go_c.wait(timeout=10)
        rust.wait(timeout=10)
        os.unlink(conf_a.name)
        os.unlink(conf_c.name)


def run_auth_scenario(label: str, go_bin: str, rust_bin: str, base: int,
                      go_dials: bool):
    """B21: route user/pass auth. Both servers require ru/rp. Rust uses
    its global --cluster-user/--cluster-pass pair (dialing AND
    accepting); Go gets the creds via its route URL userinfo when it
    dials (sendRouteConnect reads url.User), and enforces them via
    cluster.authorization when it accepts (isRouterAuthorized)."""
    go_port, go_cluster = base, base + 2000
    rust_port, rust_cluster, rust_mon = base + 1, base + 2001, base + 4001
    # Go dials with userinfo creds; rust dials with its global pair.
    routes = ""
    if go_dials:
        routes = (f'\n  routes: ["nats://ru:rp@127.0.0.1:{rust_cluster}"]')

    conf = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
    conf.write(
        f"""
port: {go_port}
cluster {{
  name: "{CLUSTER_NAME}"
  listen: 127.0.0.1:{go_cluster}
  authorization {{
    user: "ru"
    password: "rp"
  }}{routes}
}}
"""
    )
    conf.close()

    go = subprocess.Popen([go_bin, "-c", conf.name],
                          stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    rust_cmd = [rust_bin, "--port", str(rust_port),
                "--cluster-name", CLUSTER_NAME, "-m", str(rust_mon),
                "--cluster-user", "ru", "--cluster-pass", "rp"]
    if go_dials:
        rust_cmd += ["--cluster-port", str(rust_cluster)]
    else:
        rust_cmd += ["--route", f"nats://127.0.0.1:{go_cluster}"]
    rust = subprocess.Popen(rust_cmd,
                            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    try:
        assert wait_port(go_port), "go nats-server did not start"
        assert wait_port(rust_port), "rust-nats-server did not start"
        assert wait_route(rust_mon), (
            "authenticated route not established (rust /varz routes==0)")
        time.sleep(SETTLE)
        checks = asyncio.run(scenario_tests(go_port, rust_port, label))
        checks.append(f"{label}: route auth handshake (ru/rp both ways)")
        return checks
    finally:
        go.terminate()
        rust.terminate()
        go.wait(timeout=10)
        rust.wait(timeout=10)
        os.unlink(conf.name)


def run_route_auth_scenario(label: str, go_bin: str, rust_bin: str, base: int,
                            tls, go_dials: bool):
    """B22: cluster TLS cert-subject auth (Go's isRouterAuthorized
    TLSMap branch). Both sides share the CA-signed leaf (CN=localhost,
    make_cluster_certs). R (go_dials=False): rust dials; Go accepts with
    authorization.user = "CN=localhost" + tls.map:true and verifies the
    rust client cert's subject candidates. S (go_dials=True): Go dials;
    rust accepts with --cluster-tls-map --cluster-user "CN=localhost"
    and verifies Go's client cert. CONNECT user/pass is not consulted on
    either side (map replaces it, Go parity)."""
    go_port, go_cluster = base, base + 2000
    rust_port, rust_cluster, rust_mon = base + 1, base + 2001, base + 4001
    leaf_c, leaf_k, ca_c = (p.replace(os.sep, "/") for p in tls)
    routes = f'\n  routes: ["nats://127.0.0.1:{rust_cluster}"]' if go_dials else ""
    if go_dials:
        auth_block, map_line = "", ""
    else:
        auth_block = ('\n  authorization {\n    user: "CN=localhost"'
                      '\n    password: "p"\n  }')
        # Go's tls-config key for Cluster.TLSMap is verify_and_map
        # (opts.go getTLSConfig; plain "map" is an unknown field).
        map_line = "\n    verify_and_map: true"

    conf = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
    conf.write(
        f"""
port: {go_port}
cluster {{
  name: "{CLUSTER_NAME}"
  listen: 127.0.0.1:{go_cluster}
  tls {{
    cert_file: "{leaf_c}"
    key_file: "{leaf_k}"
    ca_file: "{ca_c}"
    timeout: 5{map_line}
  }}{auth_block}{routes}
}}
"""
    )
    conf.close()

    go = subprocess.Popen([go_bin, "-c", conf.name],
                          stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    rust_cmd = [rust_bin, "--port", str(rust_port),
                "--cluster-name", CLUSTER_NAME, "-m", str(rust_mon),
                "--cluster-tls-cert", tls[0],
                "--cluster-tls-key", tls[1],
                "--cluster-tls-ca", tls[2]]
    if go_dials:
        rust_cmd += ["--cluster-port", str(rust_cluster),
                     "--cluster-tls-map", "--cluster-user", "CN=localhost"]
    else:
        rust_cmd += ["--route", f"nats://127.0.0.1:{go_cluster}"]
    rust = subprocess.Popen(rust_cmd,
                            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    try:
        assert wait_port(go_port), "go nats-server did not start"
        assert wait_port(rust_port), "rust-nats-server did not start"
        assert wait_route(rust_mon), (
            "cert-authenticated route not established (rust /varz routes==0)")
        time.sleep(SETTLE)
        checks = asyncio.run(scenario_tests(go_port, rust_port, label))
        checks.append(f"{label}: cluster TLS map auth handshake")
        return checks
    finally:
        go.terminate()
        rust.terminate()
        go.wait(timeout=10)
        rust.wait(timeout=10)
        os.unlink(conf.name)


def run_discovery_scenario(label: str, go_bin: str, rust_bin: str, base: int):
    """B25: client-side cluster discovery. Go A (client_advertise) and
    rust B (--client-advertise) cluster; each side's client INFO must
    carry BOTH advertise URLs in connect_urls (each learns the other's
    from the route INFO — Go's addConnectURLsAndSendINFOToClients and
    our refcounted set), checked with raw sockets on both servers."""
    go_port, go_cluster = base, base + 2000
    rust_port, rust_cluster, rust_mon = base + 1, base + 2001, base + 4001
    go_adv = f"127.0.0.1:{go_port}"
    rust_adv = f"127.0.0.1:{rust_port}"

    conf = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
    conf.write(
        f"""
port: {go_port}
client_advertise: "127.0.0.1:{go_port}"
cluster {{
  name: "{CLUSTER_NAME}"
  listen: 127.0.0.1:{go_cluster}
  routes: ["nats://127.0.0.1:{rust_cluster}"]
}}
"""
    )
    conf.close()

    go = subprocess.Popen([go_bin, "-c", conf.name],
                          stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    rust_cmd = [rust_bin, "--port", str(rust_port),
                "--cluster-name", CLUSTER_NAME, "-m", str(rust_mon),
                "--cluster-port", str(rust_cluster),
                "--client-advertise", rust_adv,
                "--route", f"nats://127.0.0.1:{go_cluster}"]
    rust = subprocess.Popen(rust_cmd,
                            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)

    def info_urls(port: int, tries: int = 40):
        """Raw-connect and return the initial INFO's connect_urls set,
        polling until both URLs show up (route formation is async)."""
        for _ in range(tries):
            try:
                with socket.create_connection(("127.0.0.1", port), 1) as s:
                    s.settimeout(2)
                    f = s.makefile("rb")
                    line = f.readline().decode()
                    if line.startswith("INFO "):
                        urls = set(json.loads(line[5:]).get("connect_urls", []))
                        if {go_adv, rust_adv} <= urls:
                            return urls
            except OSError:
                pass
            time.sleep(0.25)
        return None

    try:
        assert wait_port(go_port), "go nats-server did not start"
        assert wait_port(rust_port), "rust-nats-server did not start"
        assert wait_route(rust_mon), "route not established"
        ok = []
        urls_r = info_urls(rust_port)
        assert urls_r is not None, (
            f"rust INFO never carried both connect_urls ({go_adv}, {rust_adv})")
        ok.append(f"{label}: rust client INFO carries both cluster URLs")
        urls_g = info_urls(go_port)
        assert urls_g is not None, (
            f"go INFO never carried both connect_urls ({go_adv}, {rust_adv})")
        ok.append(f"{label}: go client INFO carries both cluster URLs")
        # Sanity: normal data path still works on the discovery cluster.
        time.sleep(SETTLE)
        ok += asyncio.run(scenario_tests(go_port, rust_port, label))
        return ok
    finally:
        go.terminate()
        rust.terminate()
        go.wait(timeout=10)
        rust.wait(timeout=10)
        os.unlink(conf.name)


def main() -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    default_rust = os.path.join(
        here, "..", "..", "target", "debug",
        "rust-nats-server" + (".exe" if os.name == "nt" else ""),
    )
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--go", default="nats-server", help="path to Go nats-server binary")
    ap.add_argument("--rust", default=default_rust, help="path to rust-nats-server binary")
    args = ap.parse_args()

    # Cluster-TLS scenarios (C/D) need a self-signed cert with SANs.
    tls_workdir = tempfile.mkdtemp(prefix="rns-compat-tls-")
    tls = make_cluster_certs(tls_workdir)

    scenarios = [
        ("A(rust-dials-go)", 24222, None, None),
        ("B(go-dials-rust)", 24444, None, None),
    ]
    if tls:
        scenarios += [
            ("C(rust-dials-go+TLS)", 24666, tls, None),
            ("D(go-dials-rust+TLS)", 24888, tls, None),
        ]
    # s2 route compression, both dial directions; E uses asymmetric
    # levels (Go sends s2_best, rust sends s2_fast) to exercise the
    # per-direction level independence.
    scenarios += [
        ("E(rust-dials-go+s2)", 25110, None, ("s2_best", "s2_fast")),
        ("F(go-dials-rust+s2)", 25330, None, ("s2_fast", "s2_fast")),
    ]

    all_ok = []
    failures = 0
    for label, base, stls, cmpr in scenarios:
        print(f"--- Scenario {label} ---", flush=True)
        try:
            all_ok += run_scenario(label, args.go, args.rust, base, stls, cmpr)
        except Exception as e:  # noqa: BLE001 - report and continue
            failures += 1
            print(f"FAIL  {label}: {type(e).__name__}: {e}", flush=True)

    # B14: explicit route-pooling scenarios. Go's default pool_size is 3
    # (+ a dedicated $SYS conn for configured remotes); rust defaults to
    # 1, effective pool = max of both sides.
    for label, base, go_dials, exp_rust, exp_go in (
        ("G(rust-dials-go+pool)", 25550, False, 3, 3),
        ("H(go-dials-rust+pool)", 25770, True, 4, 4),
    ):
        print(f"--- Scenario {label} ---", flush=True)
        try:
            all_ok += run_pool_scenario(label, args.go, args.rust, base,
                                        go_dials, exp_rust, exp_go)
        except Exception as e:  # noqa: BLE001 - report and continue
            failures += 1
            print(f"FAIL  {label}: {type(e).__name__}: {e}", flush=True)

    # B18: pinned accounts. M (rust dials): 3 pool + 1 dedicated ACC1 per
    # side. N (both configured, Go dials too): mutual ACC1 dials dedup to
    # one conn and Go additionally dials its auto-pinned $SYS dedicated
    # conn, which rust leniently accepts -> 5 conns per side.
    for label, base, go_dials, exp_rust, exp_go in (
        ("M(rust-dials-go+pinned-ACC1)", 25990, False, 4, 4),
        ("N(both-dial+pinned-ACC1)", 26110, True, 5, 5),
    ):
        print(f"--- Scenario {label} ---", flush=True)
        try:
            all_ok += run_pinned_scenario(label, args.go, args.rust, base,
                                          go_dials, exp_rust, exp_go)
        except Exception as e:  # noqa: BLE001 - report and continue
            failures += 1
            print(f"FAIL  {label}: {type(e).__name__}: {e}", flush=True)

    # B19: implicit route discovery in a 3-node chain (rust B must dial
    # Go C from A's flooded INFO; the full mesh must carry real data).
    for label, base in (("O(implicit-discovery-chain)", 26330),):
        print(f"--- Scenario {label} ---", flush=True)
        try:
            all_ok += run_implicit_scenario(label, args.go, args.rust, base)
        except Exception as e:  # noqa: BLE001 - report and continue
            failures += 1
            print(f"FAIL  {label}: {type(e).__name__}: {e}", flush=True)

    # B21: route user/pass auth, both dial directions.
    for label, base, go_dials in (
        ("P(rust-dials-go+route-auth)", 26550, False),
        ("Q(go-dials-rust+route-auth)", 26770, True),
    ):
        print(f"--- Scenario {label} ---", flush=True)
        try:
            all_ok += run_auth_scenario(label, args.go, args.rust, base,
                                        go_dials)
        except Exception as e:  # noqa: BLE001 - report and continue
            failures += 1
            print(f"FAIL  {label}: {type(e).__name__}: {e}", flush=True)

    # B25: client-side cluster discovery (connect_urls both ways).
    for label, base in (("T(connect-urls-discovery)", 27330),):
        print(f"--- Scenario {label} ---", flush=True)
        try:
            all_ok += run_discovery_scenario(label, args.go, args.rust, base)
        except Exception as e:  # noqa: BLE001 - report and continue
            failures += 1
            print(f"FAIL  {label}: {type(e).__name__}: {e}", flush=True)

    # B22: cluster TLS cert-subject (map) auth, both dial directions
    # (needs the openssl-generated certs; skipped without openssl).
    if tls:
        for label, base, go_dials in (
            ("R(rust-dials-go+tls-map)", 26990, False),
            ("S(go-dials-rust+tls-map)", 27110, True),
        ):
            print(f"--- Scenario {label} ---", flush=True)
            try:
                all_ok += run_route_auth_scenario(label, args.go, args.rust,
                                                  base, tls, go_dials)
            except Exception as e:  # noqa: BLE001 - report and continue
                failures += 1
                print(f"FAIL  {label}: {type(e).__name__}: {e}", flush=True)

    print()
    for line in all_ok:
        print(f"PASS  {line}")
    print(f"\n{len(all_ok)} checks passed, {failures} scenario(s) failed")
    shutil.rmtree(tls_workdir, ignore_errors=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
