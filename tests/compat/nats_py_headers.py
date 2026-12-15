"""Verify header (HPUB/HMSG) support with the official nats-py client.

Usage: start the server (cargo run -- --port 4222), then:
    python tests/compat/nats_py_headers.py [port]
"""
import asyncio
import sys

import nats

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 4222


async def main():
    nc = await nats.connect(f"nats://127.0.0.1:{PORT}")
    got = asyncio.Future()

    async def cb(msg):
        if not got.done():
            got.set_result(msg)

    await nc.subscribe("hdr.demo", cb=cb)
    # nats-py header API: Dict[str, str] on send; parsed back to
    # Dict[str, str] on receive (email-parser based).
    await nc.publish(
        "hdr.demo",
        b"body-bytes",
        headers={"X-Trace": "abc123", "Kind": "check"},
    )
    await nc.flush()

    msg = await asyncio.wait_for(got, timeout=3)
    assert msg.data == b"body-bytes", msg.data
    assert msg.headers is not None, "headers missing"
    assert msg.headers.get("X-Trace") == "abc123", msg.headers
    assert msg.headers.get("Kind") == "check", msg.headers
    print("PASS  nats-py header pub/sub:", dict(msg.headers))

    # request/reply; nats-py's respond() auto-echoes the request headers
    async def echo(msg):
        await msg.respond(b"re:" + msg.data)

    await nc.subscribe("hdr.echo", cb=echo)
    resp = await asyncio.wait_for(
        nc.request("hdr.echo", b"x", headers={"K": "v"}), timeout=3
    )
    assert resp.data == b"re:x", resp.data
    assert resp.headers is not None and resp.headers.get("K") == "v", resp.headers
    print("PASS  nats-py request/reply with headers echoed")

    await nc.close()
    print("\nnats-py headers compatibility verified")


asyncio.run(main())
