"""Wire-compatibility check: the official nats-py client against rust-nats-server.

The whole point of this project is protocol compatibility, so we verify it
with a real, unmodified official client.

Usage:
    cargo run -- --port 4222          # terminal 1: start the server
    pip install nats-py               # once
    python tests/compat/nats_py_compat.py [port]   # terminal 2
"""

import asyncio
import sys
from importlib.metadata import version

import nats

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 4222


async def main() -> None:
    ok = []

    # --- connection + server INFO handshake ---
    nc_srv = await nats.connect(f"nats://127.0.0.1:{PORT}")
    si = getattr(nc_srv, "_server_info", {})
    assert si.get("server_name") == "rust-nats-server", si
    ok.append(f"connect + INFO handshake (server_id={si.get('server_id')})")

    # --- responder for request/reply ---
    async def responder(msg):
        await msg.respond(b"echo:" + msg.data)

    await nc_srv.subscribe("svc.echo", cb=responder)

    nc = await nats.connect(f"nats://127.0.0.1:{PORT}")

    # --- wildcard pub/sub ---
    sub = await nc.subscribe("orders.>")
    await nc.publish("orders.created", b"o1")
    await nc.publish("orders.shipped.eu", b"o2")
    await nc.publish("other.thing", b"no")
    await nc.flush()
    got = []
    for _ in range(2):
        m = await asyncio.wait_for(sub.next_msg(), timeout=2)
        got.append((m.subject, m.data))
    assert ("orders.created", b"o1") in got, got
    assert ("orders.shipped.eu", b"o2") in got, got
    ok.append(f"wildcard '>' pubsub: {got}")

    # --- request/reply ---
    resp = await asyncio.wait_for(nc.request("svc.echo", b"hi", timeout=2), 3)
    assert resp.data == b"echo:hi", resp.data
    ok.append(f"request/reply: {resp.data}")

    # --- queue group load balancing ---
    q1 = await nc.subscribe("tasks", queue="w")
    q2 = await nc.subscribe("tasks", queue="w")
    for i in range(10):
        await nc.publish("tasks", str(i).encode())
    await nc.flush()
    counts = {"q1": 0, "q2": 0}
    for q, name in ((q1, "q1"), (q2, "q2")):
        while True:
            try:
                await asyncio.wait_for(q.next_msg(), timeout=0.2)
            except (asyncio.TimeoutError, TimeoutError):
                break
            counts[name] += 1
    assert counts["q1"] + counts["q2"] == 10, counts
    ok.append(
        f"queue group: 10 msgs split {counts['q1']}/{counts['q2']} across 2 members"
    )

    # --- unsubscribe ---
    s2 = await nc.subscribe("gone.*")
    await s2.unsubscribe()
    await nc.publish("gone.now", b"x")
    await nc.flush()
    try:
        await asyncio.wait_for(s2.next_msg(), timeout=0.3)
        raise AssertionError("message after unsubscribe!")
    except (asyncio.TimeoutError, TimeoutError):
        pass
    ok.append("unsubscribe stops delivery")

    await nc.close()
    await nc_srv.close()
    print("\n".join(f"PASS  {line}" for line in ok))
    print(f"\nAll {len(ok)} compatibility checks passed with nats-py {version('nats-py')}")


if __name__ == "__main__":
    asyncio.run(main())
