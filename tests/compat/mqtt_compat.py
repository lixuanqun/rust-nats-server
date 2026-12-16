"""MQTT compatibility test: real Go nats-server vs rust-nats-server.

The SAME paho-mqtt + nats-py check battery runs against both servers so
the Rust adapter must behave identically to the Go implementation:

  1. QoS 0/1 publish/subscribe between two MQTT clients
  2. Wildcards '+' and '#' — including '#' matching the PARENT level
     (Go registers an extra level-up subscription for that)
  3. MQTT -> NATS cross-protocol: topic 'cross/to-nats' == subject
     'cross.to-nats'
  4. NATS -> MQTT cross-protocol, including escape round-trips:
     subject 'esc//ape' must arrive as topic 'esc.ape'
  5. Retained messages: delivered on subscribe (retain flag set),
     removed by an empty retained publish
  6. Will message: fires on keepalive timeout (abnormal), suppressed on
     clean DISCONNECT
  7. Session takeover: a second CONNECT with the same client-id closes
     the first connection
  8. Persistent session (JetStream flavors only): clean_session=0 keeps
     the subscription set — reconnect reports session_present and
     messages flow without re-subscribing

The Go server requires JetStream + an explicit server_name for MQTT
(errMQTTStandaloneNeedsJetStream); the script configures both.

Usage:
    cargo build
    python tests/compat/mqtt_compat.py [--go /path/to/nats-server]
                                       [--rust /path/to/rust-nats-server]

Requires: paho-mqtt >= 2.0 (pip install paho-mqtt), nats-py.
"""

import argparse
import asyncio
import os
import socket
import subprocess
import sys
import tempfile
import time

import nats
import paho.mqtt.client as mqtt

RESULTS = []  # (flavor, name, ok)


def wait_port(port: int, timeout: float = 20.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def check(flavor: str, name: str, ok: bool):
    RESULTS.append((flavor, name, ok))
    print(f"{'ok  ' if ok else 'FAIL'} [{flavor}] {name}")


def wait_msgs(box, n, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end and len(box) < n:
        time.sleep(0.03)
    return len(box) >= n


def new_client(cid, will=None, keepalive=30):
    c = mqtt.Client(
        mqtt.CallbackAPIVersion.VERSION2,
        client_id=cid,
        protocol=mqtt.MQTTv311,
    )
    if will:
        c.will_set(will[0], will[1], qos=will[2], retain=False)
    c.keepalive = keepalive
    return c


def connect_loop(c, port):
    c.connect("127.0.0.1", port, keepalive=c.keepalive)
    c.loop_start()


# ---------------------------------------------------------------------------
# The check battery (identical for both flavors)
# ---------------------------------------------------------------------------


async def run_checks(flavor: str, nats_port: int, mqtt_port: int, js: bool):
    # --- 1. QoS 0/1 pub/sub ------------------------------------------------
    got = []
    sub = new_client(f"{flavor}-s1")
    sub.on_message = lambda c, u, m: got.append(m)
    connect_loop(sub, mqtt_port)
    sub.subscribe("q/test", qos=1)
    time.sleep(0.3)
    pub = new_client(f"{flavor}-p1")
    connect_loop(pub, mqtt_port)
    pub.publish("q/test", b"m0", qos=0).wait_for_publish(5)
    info1 = pub.publish("q/test", b"m1", qos=1)
    info1.wait_for_publish(5)
    ok = wait_msgs(got, 2)
    payloads = sorted(m.payload for m in got)
    qos1_seen = any(m.qos == 1 for m in got)
    check(flavor, "qos0+qos1 pub/sub", ok and payloads == [b"m0", b"m1"] and qos1_seen)
    sub.loop_stop()
    pub.loop_stop()
    sub.disconnect()
    pub.disconnect()

    # --- 2. Wildcards incl. '#' level-up -----------------------------------
    got = []
    sub = new_client(f"{flavor}-s2")
    sub.on_message = lambda c, u, m: got.append(m)
    connect_loop(sub, mqtt_port)
    sub.subscribe([("w/+/z", 0), ("h/#", 0)])
    time.sleep(0.3)
    pub = new_client(f"{flavor}-p2")
    connect_loop(pub, mqtt_port)
    pub.publish("w/x/z", b"pm", qos=0)
    pub.publish("h/a/b", b"deep", qos=0)
    pub.publish("h", b"parent", qos=0)  # '#' must match the parent level
    ok = wait_msgs(got, 3)
    topics = sorted(m.topic for m in got)
    check(flavor, "wildcards + and # (level-up)", ok and topics == ["h", "h/a/b", "w/x/z"])
    sub.loop_stop()
    pub.loop_stop()

    # --- 3. MQTT -> NATS ----------------------------------------------------
    nc = await nats.connect(f"nats://127.0.0.1:{nats_port}")
    nsub = await nc.subscribe("cross.to-nats")
    await nc.flush()
    pub = new_client(f"{flavor}-p3")
    connect_loop(pub, mqtt_port)
    pub.publish("cross/to-nats", b"to-nats", qos=0)
    try:
        msg = await asyncio.wait_for(nsub.next_msg(), 5)
        check(flavor, "MQTT publish -> NATS subject", msg.data == b"to-nats")
    except asyncio.TimeoutError:
        check(flavor, "MQTT publish -> NATS subject", False)
    await nsub.unsubscribe()

    # --- 4. NATS -> MQTT incl. escape round-trip ----------------------------
    got = []
    sub = new_client(f"{flavor}-s4")
    sub.on_message = lambda c, u, m: got.append(m)
    connect_loop(sub, mqtt_port)
    sub.subscribe([("from/+", 0), ("esc.ape", 0)])
    time.sleep(0.3)
    await nc.publish("from.nats", b"from-nats")
    await nc.publish("esc//ape", b"escaped")
    await nc.flush()
    ok = wait_msgs(got, 2)
    by_topic = {m.topic: m.payload for m in got}
    check(
        flavor,
        "NATS publish -> MQTT topic (escapes)",
        ok and by_topic == {"from/nats": b"from-nats", "esc.ape": b"escaped"},
    )
    await nc.close()
    sub.loop_stop()
    pub.loop_stop()

    # --- 5. Retained ---------------------------------------------------------
    pub = new_client(f"{flavor}-p5")
    connect_loop(pub, mqtt_port)
    pub.publish("ret/msg", b"R", qos=0, retain=True).wait_for_publish(5)
    time.sleep(0.8)  # Go persists retained via JetStream
    got = []
    sub = new_client(f"{flavor}-s5")
    sub.on_message = lambda c, u, m: got.append(m)
    connect_loop(sub, mqtt_port)
    sub.subscribe("ret/msg", qos=1)
    ok = wait_msgs(got, 1, 5.0)
    check(
        flavor,
        "retained delivered on subscribe",
        ok and got[0].payload == b"R" and got[0].retain,
    )
    sub.loop_stop()

    pub.publish("ret/msg", b"", qos=0, retain=True).wait_for_publish(5)
    time.sleep(0.8)
    got2 = []
    sub2 = new_client(f"{flavor}-s5b")
    sub2.on_message = lambda c, u, m: got2.append(m)
    connect_loop(sub2, mqtt_port)
    sub2.subscribe("ret/msg", qos=0)
    time.sleep(1.2)
    check(flavor, "empty retained publish clears", len(got2) == 0)
    sub2.loop_stop()
    pub.loop_stop()

    # --- 6. Will: abnormal vs clean -----------------------------------------
    got = []
    sub = new_client(f"{flavor}-s6")
    sub.on_message = lambda c, u, m: got.append(m)
    connect_loop(sub, mqtt_port)
    sub.subscribe("will/go", qos=0)
    time.sleep(0.3)

    # Abnormal: keepalive=1, stop the network loop without DISCONNECT; the
    # server must time out the connection (~1.5-2x keepalive) and fire the
    # will.
    w = new_client(f"{flavor}-w6", will=("will/go", b"gone", 0), keepalive=1)
    connect_loop(w, mqtt_port)
    time.sleep(0.3)
    w.loop_stop()  # no DISCONNECT sent: keepalive starvation
    ok = wait_msgs(got, 1, 8.0)
    check(flavor, "will fires on abnormal close", ok and got[0].payload == b"gone")

    # Clean DISCONNECT suppresses the will.
    w2 = new_client(f"{flavor}-w6b", will=("will/go", b"never", 0))
    connect_loop(w2, mqtt_port)
    time.sleep(0.3)
    w2.disconnect()
    w2.loop_stop()
    time.sleep(1.0)
    check(flavor, "clean DISCONNECT suppresses will", len(got) == 1)
    sub.loop_stop()

    # --- 7. Takeover ----------------------------------------------------------
    disc_flag = []
    c1 = new_client(f"{flavor}-dup")
    c1.on_disconnect = lambda *a: disc_flag.append(1)
    connect_loop(c1, mqtt_port)
    time.sleep(0.3)
    c2 = new_client(f"{flavor}-dup")
    connect_loop(c2, mqtt_port)
    end = time.time() + 6
    while time.time() < end and not disc_flag:
        time.sleep(0.05)
    check(flavor, "same client-id takeover closes old conn", bool(disc_flag))
    c1.loop_stop()
    c2.loop_stop()

    # --- 8. Persistent session (needs JetStream on both servers) -------------
    if not js:
        print(f"skip [{flavor}] persistent session (no JetStream)")
        return

    def sess_client():
        c = mqtt.Client(
            mqtt.CallbackAPIVersion.VERSION2,
            client_id=f"{flavor}-sess",
            protocol=mqtt.MQTTv311,
            clean_session=False,
        )
        c.keepalive = 30
        return c

    sp1 = []
    sc = sess_client()
    # VERSION2 on_connect takes 5 args for MQTTv311 (properties last).
    sc.on_connect = lambda *a: sp1.append(a[2].session_present)
    connect_loop(sc, mqtt_port)
    sc.subscribe("sess/ion", qos=1)
    time.sleep(0.3)
    sc.disconnect()  # clean close: the session must be kept
    sc.loop_stop()
    time.sleep(0.5)

    got = []
    sp2 = []
    sc2 = sess_client()
    sc2.on_connect = lambda *a: sp2.append(a[2].session_present)
    sc2.on_message = lambda c, u, m: got.append(m)
    connect_loop(sc2, mqtt_port)
    time.sleep(0.3)
    pub = new_client(f"{flavor}-p8")
    connect_loop(pub, mqtt_port)
    pub.publish("sess/ion", b"persisted", qos=0)
    ok = wait_msgs(got, 1, 5.0)
    check(
        flavor,
        "persistent session (session_present + restored sub)",
        ok and got[0].payload == b"persisted" and sp2 == [True],
    )
    sc2.loop_stop()
    pub.loop_stop()


# ---------------------------------------------------------------------------
# Server orchestration
# ---------------------------------------------------------------------------


def start_rust(binary: str, nats_port: int, mqtt_port: int, js_dir: str = None):
    cmd = [
        binary,
        "--port",
        str(nats_port),
        "--mqtt-listen",
        str(mqtt_port),
    ]
    if js_dir:
        # JetStream on: retained messages persist in the internal
        # $MQTT_rmsgs stream (Go-parity path).
        cmd += ["-J", "--store-dir", js_dir]
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if not wait_port(nats_port) or not wait_port(mqtt_port):
        proc.kill()
        raise RuntimeError("rust server did not come up")
    return proc


def start_go(binary: str, nats_port: int, mqtt_port: int, store_dir: str):
    # Go's config parser treats backslashes in quoted strings as escapes:
    # normalize Windows paths to forward slashes.
    store_dir = store_dir.replace(os.sep, "/")
    cfg = f"""
server_name: "goMQTT"
listen: 127.0.0.1:{nats_port}
jetstream {{ store_dir: "{store_dir}" }}
mqtt {{ listen: 127.0.0.1:{mqtt_port} }}
"""
    path = os.path.join(store_dir, "go-mqtt.conf")
    with open(path, "w", encoding="utf-8") as f:
        f.write(cfg)
    log = open(os.path.join(store_dir, "go.log"), "w", encoding="utf-8")
    proc = subprocess.Popen(
        [binary, "-c", path],
        stdout=log,
        stderr=log,
    )
    if not wait_port(nats_port) or not wait_port(mqtt_port):
        proc.kill()
        log.flush()
        with open(os.path.join(store_dir, "go.log"), encoding="utf-8") as f:
            print(f.read()[-2000:], file=sys.stderr)
        raise RuntimeError("go server did not come up")
    return proc


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--go", default="nats-server")
    ap.add_argument("--rust", default="target/debug/rust-nats-server")
    args = ap.parse_args()

    flavors = []

    rust_proc = start_rust(args.rust, 14360, 14361)
    flavors.append(("rust", 14360, 14361, False, rust_proc))

    # Rust with JetStream: retained messages go through the persistent
    # $MQTT_rmsgs stream and sessions persist (the same machinery Go uses).
    rustjs_tmp = tempfile.mkdtemp(prefix="rust-mqtt-js-")
    rustjs_proc = start_rust(args.rust, 14364, 14365, js_dir=rustjs_tmp)
    flavors.append(("rust-js", 14364, 14365, True, rustjs_proc))

    gotmp = tempfile.mkdtemp(prefix="go-mqtt-")
    go_proc = start_go(args.go, 14362, 14363, gotmp)
    flavors.append(("go", 14362, 14363, True, go_proc))

    try:
        for name, nats_port, mqtt_port, js, _ in flavors:
            print(f"--- checks against {name} server ---")
            await run_checks(name, nats_port, mqtt_port, js)
    finally:
        for _, _, _, _, proc in flavors:
            proc.kill()

    failed = [r for r in RESULTS if not r[2]]
    total = len(RESULTS)
    print()
    if failed:
        print(f"{len(failed)}/{total} CHECKS FAILED:")
        for f, n, _ in failed:
            print(f"  [{f}] {n}")
        sys.exit(1)
    print(f"MQTT compatibility: {total}/{total} checks passed "
          f"(rust, rust+JetStream, and the real Go nats-server)")


if __name__ == "__main__":
    asyncio.run(main())
