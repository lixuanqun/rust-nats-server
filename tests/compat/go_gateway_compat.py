"""Gateway (super-cluster) compatibility test: real Go nats-server <-> rust-nats-server.

Twelve scenarios are run:
  A: rust dials the Go gateway      (rust --gateway-remote + go gateway block)
  B: Go dials the rust gateway      (go gateways remote + rust --gateway-listen)
  C: multi-account (ACC1/ACC2) rust dials Go — isolation + bracket protocol
  D: rust GOSSIPS a third gateway to real Go (Go must implicitly dial it)
  E: real Go GOSSIPS a third gateway to rust (rust must implicitly dial it)
  F: rust floods its MIXED route cluster with a GW-prefixed gossip INFO
     (Go's forwardNewGatewayToLocalCluster parity — go1 must dial the
     gateway rust is connected to)
  G: real Go acceptor with gateway authorization (user/pass); rust dials
     with remote-URL userinfo credentials
  H: rust acceptor with --gateway-user/pass; real Go dials with URL
     userinfo (nats://user:pass@host:port)
  I: Go acceptor pins rust's client-cert public key (gateway tls
     pinned_certs — hex sha256 of the DER SPKI); rust dials with the
     pinned cert through the shared CA
  J: rust acceptor pins Go's client-cert public key
     (--gw-tls-pinned-cert); Go dials via a tls:// remote
  K: rust acceptor auths Go by CERT SUBJECT (--gw-tls-map): Go's
     CN=gwKleaf client cert must map to --gateway-user "CN=gwKleaf"
     with no user/pass in Go's CONNECT
  L: rust acceptor auths Go by DNS SAN known-url
     (--gw-tls-check-known-urls): Go's leaf carries SAN DNS:localhost
     and rust has a configured remote host "localhost" — Go parity for
     TLSCheckKnownURLs' dnsAltNameMatches

Scenarios A/B verify: wildcard pub/sub in both directions, a queue
group across the gateway (single delivery), request/reply across the
gateway in both directions (exercises the _GR_ mapped-reply hashes —
they must match Go's sha256/base62 derivation byte for byte), and
header-bearing messages across the gateway.

Usage:
    cargo build                                   # once
    python tests/compat/go_gateway_compat.py [--go /path/to/nats-server]
                                               [--rust /path/to/rust-nats-server]

Requires: nats-py (pip install nats-py), a nats-server binary.
"""

import argparse
import asyncio
import hashlib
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

SETTLE = 1.0  # seconds to let RS+ interest propagate across the gateway


def wait_port(port: int, timeout: float = 15.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def wait_rust_gateways(monitor_port: int, timeout: float = 25.0) -> bool:
    """Poll rust /varz until at least one gateway connection exists."""
    end = time.time() + timeout
    while time.time() < end:
        try:
            url = f"http://127.0.0.1:{monitor_port}/varz"
            with urllib.request.urlopen(url, timeout=2) as r:
                if json.load(r).get("gateways", 0) >= 2:  # out + implicit in
                    return True
        except Exception:
            pass
        time.sleep(0.25)
    return False


def wait_go_gateways(monitor_port: int, timeout: float = 25.0) -> bool:
    """Poll Go /gatewayz until an outbound gateway is registered. The
    endpoint returns dicts keyed by remote gateway name (not counts)."""
    end = time.time() + timeout
    while time.time() < end:
        try:
            url = f"http://127.0.0.1:{monitor_port}/gatewayz"
            with urllib.request.urlopen(url, timeout=2) as r:
                v = json.load(r)
                if len(v.get("outbound_gateways") or {}) >= 1:
                    return True
        except Exception:
            pass
        time.sleep(0.25)
    return False


async def count_queue(q, budget: float = 0.4) -> int:
    n = 0
    while True:
        try:
            await asyncio.wait_for(q.next_msg(), timeout=budget)
            n += 1
        except (asyncio.TimeoutError, TimeoutError):
            return n


async def scenario_tests(go_port: int, rust_port: int, label: str):
    ok = []
    go_nc = await nats.connect(f"nats://127.0.0.1:{go_port}")
    rust_nc = await nats.connect(f"nats://127.0.0.1:{rust_port}")

    # 1. sub on Go, pub on Rust (wildcard)
    sub = await go_nc.subscribe("go.gw.>")
    await go_nc.flush()
    time.sleep(SETTLE)
    await rust_nc.publish("go.gw.test", b"rust-to-go")
    await rust_nc.flush()
    m = await asyncio.wait_for(sub.next_msg(), timeout=3)
    assert m.data == b"rust-to-go", m.data
    ok.append(f"{label}: rust -> go  wildcard '>' pubsub")

    # 2. sub on Rust, pub on Go (wildcard)
    sub2 = await rust_nc.subscribe("rust.gw.*")
    await rust_nc.flush()
    time.sleep(SETTLE)
    await go_nc.publish("rust.gw.x", b"go-to-rust")
    await go_nc.flush()
    m = await asyncio.wait_for(sub2.next_msg(), timeout=3)
    assert m.data == b"go-to-rust", m.data
    ok.append(f"{label}: go   -> rust wildcard '*' pubsub")

    # 3. queue group members ONLY on Go, publisher on Rust: all 10 must
    #    reach the Go side (interest-only mode across the gateway).
    q1 = await go_nc.subscribe("q.gw", queue="workers")
    q2 = await go_nc.subscribe("q.gw", queue="workers")
    await go_nc.flush()
    time.sleep(SETTLE)
    for i in range(10):
        await rust_nc.publish("q.gw", str(i).encode())
    await rust_nc.flush()
    c1, c2 = await count_queue(q1), await count_queue(q2)
    assert c1 + c2 == 10, (c1, c2)
    ok.append(f"{label}: queue group on go, pub from rust: 10 msgs split {c1}/{c2}")

    # 4. queue group members ONLY on Rust, publisher on Go
    r1 = await rust_nc.subscribe("rq.gw", queue="rw")
    r2 = await rust_nc.subscribe("rq.gw", queue="rw")
    await rust_nc.flush()
    time.sleep(SETTLE)
    for i in range(10):
        await go_nc.publish("rq.gw", str(i).encode())
    await go_nc.flush()
    d1, d2 = await count_queue(r1), await count_queue(r2)
    assert d1 + d2 == 10, (d1, d2)
    ok.append(f"{label}: queue group on rust, pub from go: 10 msgs split {d1}/{d2}")

    # 5. request/reply across the gateway (responder on Rust, requester on
    #    Go): Go maps the reply with ITS _GR_ hash of the rust cluster;
    #    rust must parse and strip it correctly.
    async def responder(msg):
        await msg.respond(b"pong:" + msg.data)

    await rust_nc.subscribe("svc.gw.ping", cb=responder)
    await rust_nc.flush()
    time.sleep(SETTLE)
    resp = await asyncio.wait_for(go_nc.request("svc.gw.ping", b"ping", timeout=3), 5)
    assert resp.data == b"pong:ping", resp.data
    ok.append(f"{label}: request/reply across gateway (responder on rust)")

    # 6. request/reply the other way (responder on Go, requester on Rust):
    #    rust maps the reply with its own _GR_ hashes; Go must route the
    #    response back by cluster/server hash.
    await go_nc.subscribe("svc.gw.echo", cb=responder)
    await go_nc.flush()
    time.sleep(SETTLE)
    resp = await asyncio.wait_for(rust_nc.request("svc.gw.echo", b"hi", timeout=3), 5)
    assert resp.data == b"pong:hi", resp.data
    ok.append(f"{label}: request/reply across gateway (responder on go)")

    # 7. headers across the gateway: pub on Rust, sub on Go (HMSG)
    subh = await go_nc.subscribe("hdr.gw.r2g")
    await go_nc.flush()
    time.sleep(SETTLE)
    await rust_nc.publish("hdr.gw.r2g", b"with-headers", headers={"X-Trace": "r2g"})
    await rust_nc.flush()
    m = await asyncio.wait_for(subh.next_msg(), timeout=3)
    assert m.data == b"with-headers", m.data
    assert m.headers is not None and m.headers.get("X-Trace") == "r2g", m.headers
    ok.append(f"{label}: headers rust -> go  (HMSG across gateway)")

    # 8. headers the other way: pub on Go, sub on Rust
    subh2 = await rust_nc.subscribe("hdr.gw.g2r")
    await rust_nc.flush()
    time.sleep(SETTLE)
    await go_nc.publish("hdr.gw.g2r", b"back", headers={"X-Trace": "g2r"})
    await go_nc.flush()
    m = await asyncio.wait_for(subh2.next_msg(), timeout=3)
    assert m.data == b"back", m.data
    assert m.headers is not None and m.headers.get("X-Trace") == "g2r", m.headers
    ok.append(f"{label}: headers go   -> rust (HMSG across gateway)")

    await go_nc.close()
    await rust_nc.close()
    return ok


async def account_tests(go_port: int, rust_port: int, label: str):
    """Multi-account gateway checks (scenario C): non-$G accounts ride
    the same gateway connection, stay isolated, and survive an A-/A+
    interest-marker cycle against the real Go implementation."""
    ok = []
    go1 = await nats.connect(f"nats://gwu1:gwp1@127.0.0.1:{go_port}")
    rust1 = await nats.connect(f"nats://gwu1:gwp1@127.0.0.1:{rust_port}")
    go2 = await nats.connect(f"nats://gwu2:gwp2@127.0.0.1:{go_port}")

    # 1. ACC1: sub on Go, pub on Rust.
    sub = await go1.subscribe("acc1.gw.>")
    await go1.flush()
    time.sleep(SETTLE)
    await rust1.publish("acc1.gw.test", b"r2g-acc1")
    await rust1.flush()
    m = await asyncio.wait_for(sub.next_msg(), timeout=3)
    assert m.data == b"r2g-acc1", m.data
    ok.append(f"{label}: ACC1 rust -> go across gateway")

    # 2. ACC1: sub on Rust, pub on Go.
    sub2 = await rust1.subscribe("acc1.back.*")
    await rust1.flush()
    time.sleep(SETTLE)
    await go1.publish("acc1.back.x", b"g2r-acc1")
    await go1.flush()
    m = await asyncio.wait_for(sub2.next_msg(), timeout=3)
    assert m.data == b"g2r-acc1", m.data
    ok.append(f"{label}: ACC1 go -> rust across gateway")

    # 3. Isolation: Go's ACC2 publishes onto a subject Rust's ACC1 is
    #    subscribed to — separate namespaces, nothing may arrive.
    sub3 = await rust1.subscribe("acc1.iso")
    await rust1.flush()
    time.sleep(SETTLE)
    await go2.publish("acc1.iso", b"wrong-account")
    await go2.flush()
    leaked = None
    try:
        leaked = await asyncio.wait_for(sub3.next_msg(), timeout=1.0)
    except (asyncio.TimeoutError, TimeoutError):
        pass
    assert leaked is None, "ACC2 publish leaked into ACC1"
    ok.append(f"{label}: ACC2 -> ACC1 subject stays isolated")

    # 4. Interest churn: drop ALL of rust's ACC1 interest (RS-), then
    #    re-subscribe (bare RS+ — the account already has its cmd2/cmd3
    #    AllSubs brackets on this connection). Go must resume forwarding
    #    ACC1: its processGatewayRSub only honors plain RS+ for accounts
    #    with an outsim entry, which the brackets created.
    await sub2.unsubscribe()
    await sub3.unsubscribe()
    await rust1.flush()
    time.sleep(SETTLE)
    sub4 = await rust1.subscribe("acc1.cycle")
    await rust1.flush()
    got4 = None
    for _ in range(12):
        await go1.publish("acc1.cycle", b"resumed")
        await go1.flush()
        try:
            got4 = await asyncio.wait_for(sub4.next_msg(), timeout=0.5)
            break
        except (asyncio.TimeoutError, TimeoutError):
            await asyncio.sleep(0.3)
    assert got4 is not None and got4.data == b"resumed", "churn did not resume ACC1"
    ok.append(f"{label}: interest churn resumes ACC1 delivery")

    await go1.close()
    await go2.close()
    await rust1.close()
    return ok


def run_scenario(label: str, go_bin: str, rust_bin: str, base: int,
                 accounts: bool = False):
    go_port, go_gw, go_mon = base, base + 3000, base + 5000
    rust_port, rust_gw, rust_mon = base + 1, base + 3001, base + 5001
    rust_dials = label in ("A", "C")

    # Multi-account scenario: the same user/pass -> account mapping on
    # both servers (Go config accounts block, rust --user ACC:NAME:PASS).
    go_accounts = ""
    if accounts:
        go_accounts = """
accounts {
  ACC1 { users: [ { user: "gwu1", password: "gwp1" } ] }
  ACC2 { users: [ { user: "gwu2", password: "gwp2" } ] }
}
"""
    conf = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
    if rust_dials:
        # Go accepts + knows rust as a remote too (both sides dial; the
        # duplicate-name registration guard keeps one outbound each way).
        conf.write(
            f"""
port: {go_port}{go_accounts}
gateway {{
  name: "gwGO"
  listen: 127.0.0.1:{go_gw}
}}
"""
        )
    else:
        # Go dials the Rust gateway.
        conf.write(
            f"""
port: {go_port}{go_accounts}
gateway {{
  name: "gwGO"
  listen: 127.0.0.1:{go_gw}
  gateways [
    {{ name: "gwRUST", urls: ["nats://127.0.0.1:{rust_gw}"] }}
  ]
}}
"""
        )
    conf.close()

    go = subprocess.Popen(
        [go_bin, "-c", conf.name, "-m", str(go_mon)],
        stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
    )
    rust_cmd = [rust_bin, "--port", str(rust_port), "-m", str(rust_mon),
                "--gateway-name", "gwRUST", "--gateway-listen", str(rust_gw)]
    if rust_dials:
        rust_cmd += ["--gateway-remote", f"gwGO@127.0.0.1:{go_gw}"]
    if accounts:
        rust_cmd += ["--user", "ACC1:gwu1:gwp1", "--user", "ACC2:gwu2:gwp2"]
    rust = subprocess.Popen(rust_cmd, stdout=subprocess.DEVNULL,
                            stderr=subprocess.STDOUT)

    checks = []
    try:
        if not wait_port(go_port):
            raise RuntimeError(f"go client port {go_port} never opened")
        if not wait_port(rust_port):
            raise RuntimeError(f"rust client port {rust_port} never opened")
        # Both directions registered: rust shows out+in (2), go shows an
        # outbound (either its own dial or the implicit one after accept).
        if not wait_rust_gateways(rust_mon):
            raise RuntimeError("rust gateway connections never established")
        if not wait_go_gateways(go_mon):
            raise RuntimeError("go outbound gateway never established")
        if accounts:
            checks = asyncio.run(account_tests(go_port, rust_port, label))
        else:
            checks = asyncio.run(scenario_tests(go_port, rust_port, label))
    finally:
        for p in (go, rust):
            p.kill()
            p.wait(timeout=10)
    return checks


def wait_go_gateway_named(mon_port: int, name: str, timeout: float = 25.0) -> bool:
    """Poll Go /gatewayz until the named outbound gateway exists (proves an
    implicit dial from gossip, not just any connection)."""
    end = time.time() + timeout
    while time.time() < end:
        try:
            url = f"http://127.0.0.1:{mon_port}/gatewayz"
            with urllib.request.urlopen(url, timeout=2) as r:
                v = json.load(r)
                if name in (v.get("outbound_gateways") or {}):
                    return True
        except Exception:
            pass
        time.sleep(0.25)
    return False


def wait_rust_gateways_at_least(mon_port: int, n: int, timeout: float = 25.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            url = f"http://127.0.0.1:{mon_port}/varz"
            with urllib.request.urlopen(url, timeout=2) as r:
                if json.load(r).get("gateways", 0) >= n:
                    return True
        except Exception:
            pass
        time.sleep(0.25)
    return False


async def cross_pubsub(pub_port: int, sub_port: int, subject: str,
                       payload: bytes, label: str) -> str:
    """Subscribe on sub_port, publish from pub_port with retries (absorbs
    the interest-propagation race), assert the message arrives."""
    sub_nc = await nats.connect(f"nats://127.0.0.1:{sub_port}")
    pub_nc = await nats.connect(f"nats://127.0.0.1:{pub_port}")
    try:
        sub = await sub_nc.subscribe(subject)
        await sub_nc.flush()
        got = None
        for _ in range(12):
            await pub_nc.publish(subject, payload)
            await pub_nc.flush()
            try:
                got = await asyncio.wait_for(sub.next_msg(), timeout=0.5)
                break
            except (asyncio.TimeoutError, TimeoutError):
                await asyncio.sleep(0.3)
        assert got is not None and got.data == payload, f"{label}: no delivery"
    finally:
        await sub_nc.close()
        await pub_nc.close()
    return label


def _popen(cmd):
    return subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                            stderr=subprocess.STDOUT)


def _go_conf(text: str) -> str:
    f = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
    f.write(text)
    f.close()
    return f.name


def run_scenario_d(rust_bin: str, go_bin: str, base: int):
    """Rust is the hub: go1 dials rust, rust is configured with go2. When
    go1's inbound registers, rust must gossip gwGO2 (cmd-1 INFO with
    gateway/gateway_urls) to go1, and REAL Go must implicitly dial go2."""
    go1_port, go1_gw, go1_mon = base, base + 3000, base + 5000
    go2_port, go2_gw, go2_mon = base + 1, base + 3001, base + 5001
    rust_port, rust_gw, rust_mon = base + 2, base + 3002, base + 5002
    go1 = _popen([go_bin, "-c", _go_conf(f"""
port: {go1_port}
gateway {{
  name: "gwGO1"
  listen: 127.0.0.1:{go1_gw}
  gateways [
    {{ name: "gwRUST", urls: ["nats://127.0.0.1:{rust_gw}"] }}
  ]
}}
"""), "-m", str(go1_mon)])
    go2 = _popen([go_bin, "-c", _go_conf(f"""
port: {go2_port}
gateway {{
  name: "gwGO2"
  listen: 127.0.0.1:{go2_gw}
}}
"""), "-m", str(go2_mon)])
    rust = _popen([rust_bin, "--port", str(rust_port), "-m", str(rust_mon),
                   "--gateway-name", "gwRUST", "--gateway-listen", str(rust_gw),
                   "--gateway-remote", f"gwGO2@127.0.0.1:{go2_gw}"])
    checks = []
    try:
        for p in (go1_port, go2_port, rust_port):
            if not wait_port(p):
                raise RuntimeError(f"port {p} never opened")
        if not wait_go_gateway_named(go1_mon, "gwRUST"):
            raise RuntimeError("go1 never connected to rust")
        if not wait_go_gateway_named(go1_mon, "gwGO2"):
            raise RuntimeError("go1 never implicitly dialed gwGO2 (rust gossip ignored)")
        checks.append(asyncio.run(cross_pubsub(
            go2_port, go1_port, "d.gossip.>", b"via-rust-gossip",
            "D: go2 -> go1 across the gossip-formed link")))
        checks.append(asyncio.run(cross_pubsub(
            go1_port, go2_port, "d.back.*", b"reverse",
            "D: go1 -> go2 reverse direction")))
    finally:
        for p in (go1, go2, rust):
            p.kill()
            p.wait(timeout=10)
    return checks


def run_scenario_e(rust_bin: str, go_bin: str, base: int):
    """Rust dials go1; go1 is configured with go2. REAL Go must gossip
    gwGO2 to rust's outbound conn, and rust must implicitly dial go2."""
    go1_port, go1_gw, go1_mon = base, base + 3000, base + 5000
    go2_port, go2_gw, go2_mon = base + 1, base + 3001, base + 5001
    rust_port, rust_gw, rust_mon = base + 2, base + 3002, base + 5002
    go1 = _popen([go_bin, "-c", _go_conf(f"""
port: {go1_port}
gateway {{
  name: "gwGO1"
  listen: 127.0.0.1:{go1_gw}
  gateways [
    {{ name: "gwGO2", urls: ["nats://127.0.0.1:{go2_gw}"] }}
  ]
}}
"""), "-m", str(go1_mon)])
    go2 = _popen([go_bin, "-c", _go_conf(f"""
port: {go2_port}
gateway {{
  name: "gwGO2"
  listen: 127.0.0.1:{go2_gw}
}}
"""), "-m", str(go2_mon)])
    rust = _popen([rust_bin, "--port", str(rust_port), "-m", str(rust_mon),
                   "--gateway-name", "gwRUST", "--gateway-listen", str(rust_gw),
                   "--gateway-remote", f"gwGO1@127.0.0.1:{go1_gw}"])
    checks = []
    try:
        for p in (go1_port, go2_port, rust_port):
            if not wait_port(p):
                raise RuntimeError(f"port {p} never opened")
        # rust: outbound gwGO1 + gwGO2 (gossip) + both dial-backs inbound.
        if not wait_rust_gateways_at_least(rust_mon, 3):
            raise RuntimeError("rust never dialed gwGO2 from Go's gossip")
        checks.append(asyncio.run(cross_pubsub(
            go2_port, rust_port, "e.gossip.*", b"via-go-gossip",
            "E: go2 -> rust across the gossip-formed link")))
        checks.append(asyncio.run(cross_pubsub(
            rust_port, go2_port, "e.back.>", b"reverse",
            "E: rust -> go2 reverse direction")))
    finally:
        for p in (go1, go2, rust):
            p.kill()
            p.wait(timeout=10)
    return checks


def run_scenario_f(rust_bin: str, go_bin: str, base: int):
    """Rust1 shares a MIXED ROUTE cluster with go1 (one gateway name for
    the whole cluster, as Go requires: gateway.name must equal
    cluster.name) and dials the go2 gateway. Rust1 must flood the route
    with a GW-prefixed gossip INFO (Go's forwardNewGatewayToLocalCluster
    parity), and REAL Go (go1) must parse it on the route conn and
    implicitly dial go2 itself."""
    go1_port, go1_cl, go1_gw, go1_mon = base, base + 2000, base + 3000, base + 5000
    go2_port, go2_gw, go2_mon = base + 1, base + 3001, base + 5001
    rust_port, rust_cl, rust_gw, rust_mon = base + 2, base + 2002, base + 3002, base + 5002
    go1 = _popen([go_bin, "-c", _go_conf(f"""
port: {go1_port}
cluster {{
  name: "gwX"
  listen: 127.0.0.1:{go1_cl}
}}
gateway {{
  name: "gwX"
  listen: 127.0.0.1:{go1_gw}
}}
"""), "-m", str(go1_mon)])
    go2 = _popen([go_bin, "-c", _go_conf(f"""
port: {go2_port}
gateway {{
  name: "gwGO2"
  listen: 127.0.0.1:{go2_gw}
}}
"""), "-m", str(go2_mon)])
    rust = _popen([rust_bin, "--port", str(rust_port), "-m", str(rust_mon),
                   "--cluster-name", "gwX", "-c", str(rust_cl),
                   "--route", f"nats://127.0.0.1:{go1_cl}",
                   "--gateway-name", "gwX", "--gateway-listen", str(rust_gw),
                   "--gateway-remote", f"gwGO2@127.0.0.1:{go2_gw}"])
    checks = []
    try:
        for p in (go1_port, go2_port, rust_port):
            if not wait_port(p):
                raise RuntimeError(f"port {p} never opened")
        if not wait_go_gateway_named(go1_mon, "gwGO2"):
            raise RuntimeError("go1 never dialed gwGO2 from rust's route gossip flood")
        checks.append(asyncio.run(cross_pubsub(
            go2_port, go1_port, "f.gossip.>", b"via-route-flood",
            "F: go2 -> go1 across the route-gossip-formed link")))
        checks.append(asyncio.run(cross_pubsub(
            rust_port, go2_port, "f.rust.*", b"configured-link",
            "F: rust -> go2 on the configured link still works")))
    finally:
        for p in (go1, go2, rust):
            p.kill()
            p.wait(timeout=10)
    return checks


def run_scenario_g(rust_bin: str, go_bin: str, base: int):
    """REAL Go acceptor with gateway authorization (user/pass); rust
    dials with remote-URL userinfo credentials. Go validates the CONNECT
    (isGatewayAuthorized) — wrong/missing creds would -ERR and close."""
    go_port, go_gw, go_mon = base, base + 3000, base + 5000
    rust_port, rust_gw, rust_mon = base + 1, base + 3001, base + 5001
    go = _popen([go_bin, "-c", _go_conf(f"""
port: {go_port}
gateway {{
  name: "gwGO"
  listen: 127.0.0.1:{go_gw}
  authorization {{
    user: "gwU"
    password: "gwP"
  }}
}}
"""), "-m", str(go_mon)])
    rust = _popen([rust_bin, "--port", str(rust_port), "-m", str(rust_mon),
                   "--gateway-name", "gwRUST", "--gateway-listen", str(rust_gw),
                   "--gateway-remote", f"gwGO@gwU:gwP@127.0.0.1:{go_gw}"])
    checks = []
    try:
        for p in (go_port, rust_port):
            if not wait_port(p):
                raise RuntimeError(f"port {p} never opened")
        if not wait_go_gateway_named(go_mon, "gwRUST"):
            raise RuntimeError("go never registered the authenticated rust gateway")
        if not wait_rust_gateways_at_least(rust_mon, 2):
            raise RuntimeError("rust gateway connections never established")
        checks.append(asyncio.run(cross_pubsub(
            go_port, rust_port, "g.auth.*", b"go-to-rust",
            "G: go -> rust across the user/pass-authenticated link")))
        checks.append(asyncio.run(cross_pubsub(
            rust_port, go_port, "g.back.>", b"rust-to-go",
            "G: rust -> go reverse direction")))
    finally:
        for p in (go, rust):
            p.kill()
            p.wait(timeout=10)
    return checks


def run_scenario_h(rust_bin: str, go_bin: str, base: int):
    """Rust acceptor with --gateway-user/pass; REAL Go dials with URL
    userinfo (nats://user:pass@host:port) — Go's sendGatewayConnect puts
    url.User in the CONNECT, rust must validate it like Go does."""
    go_port, go_gw, go_mon = base, base + 3000, base + 5000
    rust_port, rust_gw, rust_mon = base + 1, base + 3001, base + 5001
    go = _popen([go_bin, "-c", _go_conf(f"""
port: {go_port}
gateway {{
  name: "gwGO"
  listen: 127.0.0.1:{go_gw}
  gateways [
    {{ name: "gwRUST", urls: ["nats://gwU:gwP@127.0.0.1:{rust_gw}"] }}
  ]
}}
"""), "-m", str(go_mon)])
    rust = _popen([rust_bin, "--port", str(rust_port), "-m", str(rust_mon),
                   "--gateway-name", "gwRUST", "--gateway-listen", str(rust_gw),
                   "--gateway-user", "gwU", "--gateway-pass", "gwP"])
    checks = []
    try:
        for p in (go_port, rust_port):
            if not wait_port(p):
                raise RuntimeError(f"port {p} never opened")
        if not wait_rust_gateways_at_least(rust_mon, 2):
            raise RuntimeError("rust never accepted the authenticated go gateway")
        if not wait_go_gateway_named(go_mon, "gwRUST"):
            raise RuntimeError("go outbound to gwRUST never registered")
        checks.append(asyncio.run(cross_pubsub(
            go_port, rust_port, "h.auth.*", b"go-to-rust",
            "H: go -> rust across the user/pass-authenticated link")))
        checks.append(asyncio.run(cross_pubsub(
            rust_port, go_port, "h.back.>", b"rust-to-go",
            "H: rust -> go reverse direction")))
    finally:
        for p in (go, rust):
            p.kill()
            p.wait(timeout=10)
    return checks


def make_gw_certs(workdir: str):
    """CA + three CA-signed leaf certs (go/rust/map) with localhost SANs
    and both EKUs (a CA:TRUE self-signed leaf is rejected as an
    end-entity cert by rustls/webpki, so CA and leaves are separate).
    Returns (ca_path, {name: (cert, key, cn)}) or None without openssl."""
    ca = os.path.join(workdir, "ca.pem")
    ca_key = os.path.join(workdir, "ca-key.pem")
    try:
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", ca_key, "-out", ca, "-days", "2",
             "-subj", "/CN=gw-compat-ca"],
            check=True, capture_output=True, timeout=60,
        )
        leaves = {}
        for name, cn in (("go", "gwgo"), ("rust", "gwrust"), ("map", "gwKleaf")):
            key = os.path.join(workdir, f"{name}-key.pem")
            csr = os.path.join(workdir, f"{name}.csr")
            crt = os.path.join(workdir, f"{name}.pem")
            ext = os.path.join(workdir, f"{name}.ext")
            subprocess.run(
                ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", key, "-out", csr, "-subj", f"/CN={cn}"],
                check=True, capture_output=True, timeout=60,
            )
            with open(ext, "w") as f:
                f.write(
                    "basicConstraints=CA:FALSE\n"
                    "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
                    "extendedKeyUsage=serverAuth,clientAuth\n"
                )
            subprocess.run(
                ["openssl", "x509", "-req", "-in", csr, "-CA", ca,
                 "-CAkey", ca_key, "-CAcreateserial", "-out", crt,
                 "-days", "2", "-extfile", ext],
                check=True, capture_output=True, timeout=60,
            )
            leaves[name] = (crt, key, cn)
        return ca, leaves
    except Exception as e:  # noqa: BLE001
        print(f"WARN  openssl unavailable, skipping TLS scenarios: {e}",
              flush=True)
        return None


def spki_pin(cert_path: str) -> str:
    """Go's pinned-cert key id: lower-hex sha256 of the leaf cert's DER
    SubjectPublicKeyInfo (matches Go's matchesPinnedCert and our
    x509lite::spki_sha256_hex)."""
    p1 = subprocess.run(["openssl", "x509", "-in", cert_path, "-noout",
                         "-pubkey"], check=True, capture_output=True)
    p2 = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "der"],
                        input=p1.stdout, check=True, capture_output=True)
    return hashlib.sha256(p2.stdout).hexdigest()


def run_tls_scenario(label: str, rust_bin: str, go_bin: str, base: int,
                     mode: str, certs):
    """Gateway TLS auth scenarios (B15):
      I (go-pins):   rust dials Go; Go's gateway tls pinned_certs holds
                     rust's leaf SPKI fingerprint — a wrong key would be
                     closed at handshake (ErrCertNotPinned).
      J (rust-pins): Go dials rust (tls:// remote); rust pins Go's leaf.
      K (rust-map):  Go dials rust with a CN=gwKleaf client cert; rust
                     auths via --gw-tls-map: the cert subject RDN string
                     must equal --gateway-user (Go sends no user/pass).
    """
    ca, leaves = certs
    go_port, go_gw, go_mon = base, base + 3000, base + 5000
    rust_port, rust_gw, rust_mon = base + 1, base + 3001, base + 5001
    goc, gok, _ = leaves["go"]
    rusc, rusk, _ = leaves["rust"]
    mapc, mapk, mapcn = leaves["map"]

    def P(p: str) -> str:
        return p.replace(os.sep, "/")

    go_remotes = ""
    if mode in ("rust-pins", "rust-map", "rust-known-urls"):
        go_remotes = f"""
  gateways [
    {{ name: "gwRUST", urls: ["tls://127.0.0.1:{rust_gw}"] }}
  ]"""
    dial_leaf, dial_key = (mapc, mapk) if mode == "rust-map" else (goc, gok)
    pinned = ""
    if mode == "go-pins":
        pinned = f'\n    pinned_certs: ["{spki_pin(rusc)}"]'
    go = _popen([go_bin, "-c", _go_conf(f"""
port: {go_port}
gateway {{
  name: "gwGO"
  listen: 127.0.0.1:{go_gw}
  tls {{
    cert_file: "{P(dial_leaf)}"
    key_file: "{P(dial_key)}"
    ca_file: "{P(ca)}"{pinned}
  }}{go_remotes}
}}
"""), "-m", str(go_mon)])
    rust_cmd = [rust_bin, "--port", str(rust_port), "-m", str(rust_mon),
                "--gateway-name", "gwRUST", "--gateway-listen", str(rust_gw),
                "--gw-tls-cert", rusc, "--gw-tls-key", rusk,
                "--gw-tls-ca", ca]
    if mode == "go-pins":
        rust_cmd += ["--gateway-remote", f"gwGO@127.0.0.1:{go_gw}"]
    elif mode == "rust-pins":
        rust_cmd += ["--gw-tls-pinned-cert", spki_pin(goc)]
    elif mode == "rust-known-urls":
        # The Go leaf cert carries SAN DNS:localhost; the configured
        # remote's host "localhost" makes it a known URL (Go's
        # TLSCheckKnownURLs parity — no user/pass anywhere).
        rust_cmd += ["--gw-tls-check-known-urls",
                     "--gateway-remote", f"gwGO@localhost:{go_gw}"]
    else:  # rust-map
        rust_cmd += ["--gw-tls-map", "--gateway-user", f"CN={mapcn}"]
    rust = _popen(rust_cmd)
    checks = []
    try:
        for p in (go_port, rust_port):
            if not wait_port(p):
                raise RuntimeError(f"port {p} never opened")
        if not wait_go_gateway_named(go_mon, "gwRUST"):
            raise RuntimeError(f"go never registered gwRUST ({mode})")
        if not wait_rust_gateways_at_least(rust_mon, 2):
            raise RuntimeError(f"rust gateway conns never formed ({mode})")
        checks.append(asyncio.run(cross_pubsub(
            go_port, rust_port, f"tls.{mode}.*", b"go-to-rust",
            f"{label}: go -> rust across the TLS-authenticated link")))
        checks.append(asyncio.run(cross_pubsub(
            rust_port, go_port, f"tls.{mode}.>", b"rust-to-go",
            f"{label}: rust -> go reverse direction")))
    finally:
        for p in (go, rust):
            p.kill()
            p.wait(timeout=10)
    return checks


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--go", default="nats-server")
    ap.add_argument("--rust", default="target/debug/rust-nats-server")
    args = ap.parse_args()

    total, failed = 0, 0
    for i, (label, desc, accounts) in enumerate(
        (
            ("A", "rust dials go gateway", False),
            ("B", "go dials rust gateway", False),
            ("C", "multi-account rust dials go gateway", True),
        )
    ):
        base = 16400 + i * 100
        print(f"--- scenario {label}: {desc} (ports {base}+) ---", flush=True)
        try:
            checks = run_scenario(label, args.go, args.rust, base, accounts)
        except Exception as e:  # noqa: BLE001 - report and continue
            print(f"FAIL  scenario {label}: {e}", flush=True)
            failed += 1
            continue
        for c in checks:
            total += 1
            print(f"ok    {c}", flush=True)

    for label, desc, runner, base in (
        ("D", "rust gossip makes go dial a third gateway", run_scenario_d, 16700),
        ("E", "go gossip makes rust dial a third gateway", run_scenario_e, 16800),
        ("F", "rust route flood makes go dial a gateway", run_scenario_f, 16900),
        ("G", "go acceptor auth, rust dials with URL creds", run_scenario_g, 17000),
        ("H", "rust acceptor auth, go dials with URL creds", run_scenario_h, 17100),
    ):
        print(f"--- scenario {label}: {desc} (ports {base}+) ---", flush=True)
        try:
            checks = runner(args.rust, args.go, base)
        except Exception as e:  # noqa: BLE001 - report and continue
            print(f"FAIL  scenario {label}: {e}", flush=True)
            failed += 1
            continue
        for c in checks:
            total += 1
            print(f"ok    {c}", flush=True)

    # B15: gateway TLS pinned certs + cert-subject auth (need openssl).
    tls_workdir = tempfile.mkdtemp(prefix="rns-gwcompat-tls-")
    certs = make_gw_certs(tls_workdir)
    if certs:
        for label, desc, mode, base in (
            ("I", "go acceptor pins rust's cert pubkey", "go-pins", 17200),
            ("J", "rust acceptor pins go's cert pubkey", "rust-pins", 17300),
            ("K", "rust acceptor auths go by cert subject (tls map)",
             "rust-map", 17400),
            ("L", "rust acceptor auths go by DNS SAN known-url",
             "rust-known-urls", 17500),
        ):
            print(f"--- scenario {label}: {desc} (ports {base}+) ---",
                  flush=True)
            try:
                checks = run_tls_scenario(label, args.rust, args.go, base,
                                          mode, certs)
            except Exception as e:  # noqa: BLE001 - report and continue
                print(f"FAIL  scenario {label}: {e}", flush=True)
                failed += 1
                continue
            for c in checks:
                total += 1
                print(f"ok    {c}", flush=True)
    shutil.rmtree(tls_workdir, ignore_errors=True)

    print(f"\n{total} checks passed, {failed} scenarios failed", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
