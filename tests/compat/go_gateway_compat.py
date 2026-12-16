"""Gateway (super-cluster) compatibility test: real Go nats-server <-> rust-nats-server.

Two scenarios are run:
  A: rust dials the Go gateway      (rust --gateway-remote + go gateway block)
  B: Go dials the rust gateway      (go gateways remote + rust --gateway-listen)

Each scenario verifies: wildcard pub/sub in both directions, a queue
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
import json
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

    print(f"\n{total} checks passed, {failed} scenarios failed", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
