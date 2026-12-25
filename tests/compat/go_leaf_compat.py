"""Leafnode compatibility test: real Go nats-server <-> rust-nats-server.

Base scenarios are run in both dial directions:
  A: Go server dials the Rust hub as a leaf   (go leafnodes.remotes +
                                               rust --leaf-listen)
  B: Rust server dials the Go hub as a leaf   (go leafnodes.listen +
                                               rust --leaf-remote)
  I-L: the same two directions over WEBSOCKET leaf remotes (B35); K/L
  additionally negotiate permessage-deflate with s2 configured on both
  sides — ws compression must win and s2 must never be layered on top
  (Go: negotiateLeafCompression early-out + createLeafNode suppressing
  the INFO compression field).

Each scenario verifies: wildcard pub/sub in both directions, a queue
group across the leaf link (members on each side), request/reply across
the link, and header-bearing messages across the link. WS scenarios
also check the hub's /leafz (websocket:true + the compression claim).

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
import os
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


async def scenario_tests(go_port: int, rust_port: int, label: str,
                         leafz_mon: int = 0,
                         leafz_claim: str = "not supported"):
    ok = []
    go_nc = await nats.connect(f"nats://127.0.0.1:{go_port}")
    rust_nc = await nats.connect(f"nats://127.0.0.1:{rust_port}")

    # 0. ws scenarios: the HUB's /leafz marks the link (Go: LeafInfo
    #    websocket:true; compression omitempty — plain ws links claim
    #    "not supported", deflate links with s2 configured claim "off"
    #    per negotiateLeafCompression's early-out).
    if leafz_mon:
        url = f"http://127.0.0.1:{leafz_mon}/leafz"
        with urllib.request.urlopen(url, timeout=2) as r:
            lz = json.load(r)
        assert lz.get("leafs"), lz
        leaf0 = lz["leafs"][0]
        assert leaf0.get("websocket") is True, leaf0
        assert leaf0.get("compression") == leafz_claim, leaf0
        ok.append(f"{label}: hub /leafz websocket:true + compression '{leafz_claim}'")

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


def make_leaf_certs(workdir: str):
    """Two-tier PKI: a self-signed CA issues a leaf cert with SANs for
    localhost/127.0.0.1 and both EKUs (rustls/webpki reject CA:TRUE certs
    in the end-entity role, so CA and leaf must be separate). None if
    openssl is absent."""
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
             "-subj", "/CN=leaf-compat-ca"],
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
                 compression=None, ws=False, ws_deflate=False):
    go_port, go_leaf, go_mon = base, base + 3000, base + 5000
    rust_port, rust_leaf, rust_mon = base + 1, base + 3001, base + 5001
    go_ws, rust_ws = base + 2, base + 3
    go_dials = label in ("A", "C", "E", "G", "I", "K")  # go is the leaf
    auth = label in ("E", "F")
    # user/pass both sides must agree on when auth scenarios run.
    creds = "leafu:leafp@" if auth else ""
    # (go_mode, rust_mode) for compression scenarios; None = plain.
    go_cmpr = compression[0] if compression else None
    rust_cmpr = compression[1] if compression else None

    conf = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
    if tls:
        leaf_c, leaf_k, ca_c = (p.replace(os.sep, "/") for p in tls)
        tls_conf = f"""
    tls {{
      cert_file: "{leaf_c}"
      key_file: "{leaf_k}"
      ca_file: "{ca_c}"
      timeout: 5
    }}"""
    else:
        tls_conf = ""
    go_cmpr_conf = f"\n      compression: {go_cmpr}" if go_cmpr else ""
    if ws:
        # Websocket leaf remotes (B35). The deflate scenarios ALSO
        # configure s2 on the leaf side to prove ws compression
        # suppresses s2 layering (Go: negotiateLeafCompression
        # early-out; hub INFO#1 compression suppression).
        if go_dials:
            # Go's leaf-remote ws knobs are FLAT keys (opts.go:
            # "ws_compression", "ws_no_masking"), not a websocket block.
            ws_block = ("\n      ws_compression: true"
                        "\n      ws_no_masking: true" if ws_deflate else "")
            s2_block = "\n      compression: s2_auto" if ws_deflate else ""
            conf.write(
                f"""
port: {go_port}
leafnodes {{
  remotes [
    {{ url: "ws://127.0.0.1:{rust_ws}"{s2_block}{ws_block} }}
  ]
}}
"""
            )
        else:
            hub_s2 = "\n  compression: s2_auto" if ws_deflate else ""
            hub_wsd = "\n  compression: true" if ws_deflate else ""
            conf.write(
                f"""
port: {go_port}
leafnodes {{
  listen: 127.0.0.1:{go_leaf}{hub_s2}
}}
websocket {{
  port: {go_ws}
  no_tls: true{hub_wsd}
}}
"""
            )
    elif go_dials:
        # Go solicits the Rust hub (remote-level tls block when TLS;
        # credentials ride in the remote URL when auth; remote-level
        # compression when negotiated).
        conf.write(
            f"""
port: {go_port}
leafnodes {{
  remotes [
    {{ url: "nats-leaf://{creds}127.0.0.1:{rust_leaf}"{go_cmpr_conf}{tls_conf} }}
  ]
}}
"""
        )
    else:
        # Go accepts; Rust solicits (listener-level tls block when TLS;
        # authorization block when auth).
        hub_tls = ""
        if tls:
            leaf_c, leaf_k, ca_c = (p.replace(os.sep, "/") for p in tls)
            hub_tls = (
                "\n  tls {\n"
                f'    cert_file: "{leaf_c}"\n'
                f'    key_file: "{leaf_k}"\n'
                f'    ca_file: "{ca_c}"\n'
                "    timeout: 5\n"
                "  }"
            )
        hub_auth = ""
        if auth:
            hub_auth = (
                "\n  authorization {\n"
                '    user: "leafu"\n'
                '    password: "leafp"\n'
                "    timeout: 5\n"
                "  }"
            )
        hub_cmpr = f"\n  compression: {go_cmpr}" if go_cmpr else ""
        conf.write(
            f"""
port: {go_port}
leafnodes {{
  listen: 127.0.0.1:{go_leaf}{hub_cmpr}{hub_tls}{hub_auth}
}}
"""
        )
    conf.close()

    go = subprocess.Popen(
        [go_bin, "-c", conf.name, "-m", str(go_mon)],
        stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
    )
    rust_cmd = [rust_bin, "--port", str(rust_port), "-m", str(rust_mon)]
    if ws:
        if go_dials:
            # Rust is the ws leaf HUB: ws listener + leaf accept port.
            rust_cmd += ["--leaf-listen", str(rust_leaf),
                         "--websocket-port", str(rust_ws), "--websocket-no-tls"]
            if ws_deflate:
                rust_cmd += ["--websocket-compression",
                             "--leaf-compression", "s2_auto"]
        else:
            # Rust is the ws leaf SPOKE dialing the Go hub's ws port.
            rust_cmd += ["--leaf-remote", f"ws://127.0.0.1:{go_ws}"]
            if ws_deflate:
                rust_cmd += ["--leaf-ws-compression", "--leaf-ws-no-masking",
                             "--leaf-compression", "s2_auto"]
    elif go_dials:
        rust_cmd += ["--leaf-listen", str(rust_leaf)]
        if auth:
            rust_cmd += ["--leaf-auth-user", "leafu", "--leaf-auth-pass", "leafp"]
    else:
        rust_cmd += ["--leaf-remote", f"nats-leaf://{creds}127.0.0.1:{go_leaf}"]
    if rust_cmpr:
        rust_cmd += ["--leaf-compression", rust_cmpr]
    if tls:
        leaf_c, leaf_k, ca_c = tls
        rust_cmd += ["--leaf-tls-cert", leaf_c, "--leaf-tls-key", leaf_k,
                     "--leaf-tls-ca", ca_c]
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
        # Expected /leafz compression claim on the hub (Go's spoke claim
        # state machine, processLeafnodeInfo):
        # - Go hubs default leaf compression to s2_auto (opts.go), so an
        #   unconfigured rust spoke sees the advertised mode and claims
        #   "off" (Go's else branch: hub advertised, spoke not configured).
        # - A rust hub does not advertise by default, so the go spoke's
        #   negotiation lands nowhere and it OMITS the claim; the hub
        #   normalizes that to "not supported".
        # - Deflate scenarios always claim "off" (negotiateLeafCompression
        #   ws early-out), whichever side dials.
        if not ws:
            leafz_claim = None
        elif ws_deflate or not go_dials:
            leafz_claim = "off"
        else:
            leafz_claim = "not supported"
        checks = asyncio.run(scenario_tests(
            go_port, rust_port, label,
            leafz_mon=hub_mon if ws else 0,
            leafz_claim=leafz_claim or "not supported"))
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

    tls = None
    workdir = tempfile.mkdtemp(prefix="leaf-compat-tls-")
    tls = make_leaf_certs(workdir)

    total, failed = 0, 0
    scenarios = {
        "A": ("go dials rust hub", None, None, False, False),
        "B": ("rust dials go hub", None, None, False, False),
        "C": ("go dials rust hub + TLS", tls, None, False, False),
        "D": ("rust dials go hub + TLS", tls, None, False, False),
        "E": ("go dials rust hub + user/pass auth", None, None, False, False),
        "F": ("rust dials go hub + user/pass auth", None, None, False, False),
        # s2 compression both dial directions; H uses asymmetric levels
        # (Go sends s2_best, rust sends s2_fast) to prove the per-direction
        # level independence the protocol promises.
        "G": ("go dials rust hub + s2_fast compression", None,
              ("s2_fast", "s2_fast"), False, False),
        "H": ("rust dials go hub + asymmetric s2 compression", None,
              ("s2_best", "s2_fast"), False, False),
        # B35: websocket leaf remotes in both dial directions; K/L add
        # permessage-deflate while ALSO configuring s2 on both sides —
        # ws compression must win, s2 must never be layered on top, and
        # the hub /leafz must show websocket:true + the "off" claim
        # (Go: negotiateLeafCompression early-out).
        "I": ("go dials rust hub via ws", None, None, True, False),
        "J": ("rust dials go hub via ws", None, None, True, False),
        "K": ("go dials rust hub via ws + deflate (s2 configured)",
              None, None, True, True),
        "L": ("rust dials go hub via ws + deflate (s2 configured)",
              None, None, True, True),
    }
    for i, (label, (desc, stls, cmpr, ws, wsd)) in enumerate(scenarios.items()):
        if stls is None and label in ("C", "D"):
            continue
        if label in ("C", "D") and not tls:
            print(f"--- scenario {label}: {desc} SKIPPED (no openssl) ---",
                  flush=True)
            continue
        base = 15400 + i * 100
        print(f"--- scenario {label}: {desc} (ports {base}+) ---", flush=True)
        try:
            checks = run_scenario(label, args.go, args.rust, base, stls, cmpr,
                                  ws, wsd)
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
