"""Leafnode compatibility test: real Go nats-server <-> rust-nats-server.

Two scenarios are run:
  A: Go server dials the Rust hub as a leaf   (go leafnodes.remotes +
                                               rust --leaf-listen)
  B: Rust server dials the Go hub as a leaf   (go leafnodes.listen +
                                               rust --leaf-remote)

Each scenario verifies: wildcard pub/sub in both directions, a queue
group across the leaf link (members on each side), request/reply across
the link, and header-bearing messages across the link.

Usage:
    cargo build                                   # once
    python tests/compat/go_leaf_compat.py [--go /path/to/nats-server]
                                          [--rust /path/to/rust-nats-server]

Requires: nats-py (pip install nats-py), a nats-server binary (build from
source or download from https://github.com/nats-io/nats-server/releases).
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

SETTLE = 0.8  # seconds to let LSUB interest propagate across the leaf link


def wait_port(port: int, timeout: float = 15.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def wait_leafs(monitor_port: int, timeout: float = 25.0) -> bool:
    """Poll a server's /varz until it reports at least one leafnode."""
    end = time.time() + timeout
    while time.time() < end:
        try:
            url = f"http://127.0.0.1:{monitor_port}/varz"
            with urllib.request.urlopen(url, timeout=2) as r:
                v = json.load(r)
                # Go reports "leafnodes", rust-nats-server reports "leafs".
                n = v.get("leafs", v.get("leafnodes", v.get("leaf_nodes", 0)))
                if n >= 1:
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


async def scenario_tests(go_port: int, rust_port: int, label: str):
    ok = []
    go_nc = await nats.connect(f"nats://127.0.0.1:{go_port}")
    rust_nc = await nats.connect(f"nats://127.0.0.1:{rust_port}")

    # 1. sub on Go, pub on Rust (wildcard)
    sub = await go_nc.subscribe("go.sub.>")
    await go_nc.flush()
    time.sleep(SETTLE)
    await rust_nc.publish("go.sub.test", b"rust-to-go")
    await rust_nc.flush()
    m = await asyncio.wait_for(sub.next_msg(), timeout=3)
    assert m.data == b"rust-to-go", m.data
    ok.append(f"{label}: rust -> go  wildcard '>' pubsub")

    # 2. sub on Rust, pub on Go (wildcard)
    sub2 = await rust_nc.subscribe("rust.sub.*")
    await rust_nc.flush()
    time.sleep(SETTLE)
    await go_nc.publish("rust.sub.x", b"go-to-rust")
    await go_nc.flush()
    m = await asyncio.wait_for(sub2.next_msg(), timeout=3)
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

    # 5. request/reply across the link (responder on Rust, requester on Go)
    async def responder(msg):
        await msg.respond(b"pong:" + msg.data)

    await rust_nc.subscribe("svc.ping", cb=responder)
    await rust_nc.flush()
    time.sleep(SETTLE)
    resp = await asyncio.wait_for(go_nc.request("svc.ping", b"ping", timeout=3), 5)
    assert resp.data == b"pong:ping", resp.data
    ok.append(f"{label}: request/reply across leaf link (responder on rust)")

    # 6. request/reply the other way (responder on Go, requester on Rust)
    await go_nc.subscribe("svc.echo", cb=responder)
    await go_nc.flush()
    time.sleep(SETTLE)
    resp = await asyncio.wait_for(rust_nc.request("svc.echo", b"hi", timeout=3), 5)
    assert resp.data == b"pong:hi", resp.data
    ok.append(f"{label}: request/reply across leaf link (responder on go)")

    # 7. headers across the link: pub on Rust, sub on Go
    subh = await go_nc.subscribe("hdr.r2g")
    await go_nc.flush()
    time.sleep(SETTLE)
    await rust_nc.publish("hdr.r2g", b"with-headers", headers={"X-Trace": "r2g"})
    await rust_nc.flush()
    m = await asyncio.wait_for(subh.next_msg(), timeout=3)
    assert m.data == b"with-headers", m.data
    assert m.headers is not None and m.headers.get("X-Trace") == "r2g", m.headers
    ok.append(f"{label}: headers rust -> go  (across leaf link)")

    # 8. headers the other way: pub on Go, sub on Rust
    subh2 = await rust_nc.subscribe("hdr.g2r")
    await rust_nc.flush()
    time.sleep(SETTLE)
    await go_nc.publish("hdr.g2r", b"back", headers={"X-Trace": "g2r"})
    await go_nc.flush()
    m = await asyncio.wait_for(subh2.next_msg(), timeout=3)
    assert m.data == b"back", m.data
    assert m.headers is not None and m.headers.get("X-Trace") == "g2r", m.headers
    ok.append(f"{label}: headers go   -> rust (across leaf link)")

    await go_nc.close()
    await rust_nc.close()
    return ok


def run_scenario(label: str, go_bin: str, rust_bin: str, base: int):
    go_port, go_leaf, go_mon = base, base + 3000, base + 5000
    rust_port, rust_leaf, rust_mon = base + 1, base + 3001, base + 5001
    go_dials = label.startswith("A")  # A: go is the leaf, rust is the hub

    conf = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
    if go_dials:
        # Go solicits the Rust hub.
        conf.write(
            f"""
port: {go_port}
leafnodes {{
  remotes [
    {{ url: "nats-leaf://127.0.0.1:{rust_leaf}" }}
  ]
}}
"""
        )
    else:
        # Go accepts; Rust solicits.
        conf.write(
            f"""
port: {go_port}
leafnodes {{
  listen: 127.0.0.1:{go_leaf}
}}
"""
        )
    conf.close()

    go = subprocess.Popen(
        [go_bin, "-c", conf.name, "-m", str(go_mon)],
        stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
    )
    rust_cmd = [rust_bin, "--port", str(rust_port), "-m", str(rust_mon)]
    if go_dials:
        rust_cmd += ["--leaf-listen", str(rust_leaf)]
    else:
        rust_cmd += ["--leaf-remote", f"nats-leaf://127.0.0.1:{go_leaf}"]
    rust = subprocess.Popen(rust_cmd, stdout=subprocess.DEVNULL,
                            stderr=subprocess.STDOUT)

    checks = []
    try:
        if not wait_port(go_port):
            raise RuntimeError(f"go client port {go_port} never opened")
        if not wait_port(rust_port):
            raise RuntimeError(f"rust client port {rust_port} never opened")
        # Leaf link established: the HUB side reports leafs >= 1.
        hub_mon = rust_mon if go_dials else go_mon
        if not wait_leafs(hub_mon):
            raise RuntimeError(f"leaf link never established (hub varz on {hub_mon})")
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
    for i, label in enumerate(("A", "B")):
        base = 15400 + i * 100
        print(f"--- scenario {label}: "
              f"{'go dials rust hub' if label == 'A' else 'rust dials go hub'}"
              f" (ports {base}+) ---", flush=True)
        try:
            checks = run_scenario(label, args.go, args.rust, base)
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
