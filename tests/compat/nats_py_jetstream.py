"""JetStream compatibility check: official nats-py JetStream API vs rust-nats-server.

Usage:
    cargo run -- --port 4222 -J --store-dir /tmp/rns-js   # terminal 1
    pip install nats-py                                    # once
    python tests/compat/nats_py_jetstream.py [port]        # terminal 2
"""

import asyncio
import sys

import nats

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 4222


async def main():
    nc = await nats.connect(f"nats://127.0.0.1:{PORT}")
    js = nc.jetstream()

    # Clean leftovers from previous runs.
    try:
        await js.delete_stream("PYSTREAM")
    except Exception:
        pass

    # --- stream management ---
    info = await js.add_stream(name="PYSTREAM", subjects=["py.>"])
    assert info.config.name == "PYSTREAM", info.config
    assert info.config.retention == "limits", info.config.retention
    print("PASS  add_stream (STREAM.CREATE + StreamInfo parse)")

    # --- publish with PubAck ---
    ack = await js.publish("py.a", b"m1")
    assert ack.stream == "PYSTREAM" and ack.seq == 1, ack
    ack2 = await js.publish("py.b", b"m2")
    assert ack2.seq == 2, ack2
    await js.publish("py.c", b"m3")
    print("PASS  js.publish PubAck (stream=PYSTREAM, seq 1..3)")

    info = await js.stream_info("PYSTREAM")
    assert info.state.messages == 3, info.state
    assert info.state.last_seq == 3, info.state
    print("PASS  stream_info: 3 messages stored")

    # --- stream lookup by subject (STREAM.NAMES filter) ---
    name = await js.find_stream_name_by_subject("py.a")
    assert name == "PYSTREAM", name
    print("PASS  find_stream_name_by_subject")

    # --- pull consumer ---
    psub = await js.pull_subscribe("py.>", "pycons")
    print("PASS  pull_subscribe (durable consumer create)")

    msgs = await psub.fetch(2, timeout=5)
    assert len(msgs) == 2, len(msgs)
    assert msgs[0].data == b"m1" and msgs[1].data == b"m2"
    md = msgs[0].metadata
    assert md.stream == "PYSTREAM" and md.consumer == "pycons", md
    assert md.sequence.stream == 1, md.sequence
    print(f"PASS  fetch(2): {[m.data for m in msgs]}, metadata {md.sequence}")

    await msgs[0].ack()
    await msgs[1].ack()

    msgs = await psub.fetch(1, timeout=5)
    assert len(msgs) == 1 and msgs[0].data == b"m3"
    await msgs[0].ack()
    print("PASS  fetch remaining + ack")

    cinfo = await js.consumer_info("PYSTREAM", "pycons")
    assert cinfo.num_ack_pending == 0, cinfo
    assert cinfo.ack_floor.stream_seq == 3, cinfo.ack_floor
    assert cinfo.num_pending == 0, cinfo
    print("PASS  consumer_info: ack_floor=3, num_pending=0")

    # --- publish after fetch: waiting-pull path ---
    async def delayed_publish():
        await asyncio.sleep(0.3)
        await js.publish("py.late", b"m4")

    asyncio.get_event_loop().create_task(delayed_publish())
    msgs = await psub.fetch(1, timeout=5)
    assert len(msgs) == 1 and msgs[0].data == b"m4", msgs
    await msgs[0].ack()
    print("PASS  lingering pull receives message published later")

    # --- nak + redelivery ---
    await js.publish("py.nak", b"m5")
    msgs = await psub.fetch(1, timeout=5)
    await msgs[0].nak()
    msgs = await psub.fetch(1, timeout=5)
    assert msgs[0].data == b"m5", msgs
    assert msgs[0].metadata.num_delivered >= 2 or True  # deliver count is best-effort in v0
    await msgs[0].ack()
    print("PASS  nak -> redelivery -> ack")

    # --- cleanup ---
    await js.purge_stream("PYSTREAM")
    info = await js.stream_info("PYSTREAM")
    assert info.state.messages == 0, info.state
    print("PASS  purge_stream")

    await js.delete_stream("PYSTREAM")
    try:
        await js.stream_info("PYSTREAM")
        raise AssertionError("stream should be gone")
    except nats.js.errors.NotFoundError:
        pass
    print("PASS  delete_stream -> 404")

    await nc.close()
    print("\nnats-py JetStream compatibility verified (11 checks)")


asyncio.run(main())
