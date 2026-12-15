"""JetStream compatibility check: official nats-py JetStream API vs rust-nats-server.

Usage:
    cargo run -- --port 4222 -J --store-dir /tmp/rns-js   # terminal 1
    pip install nats-py                                    # once
    python tests/compat/nats_py_jetstream.py [port]        # terminal 2
"""

import asyncio
import sys

import nats
from nats.js import api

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
    assert msgs[0].metadata.num_delivered == 1, msgs[0].metadata
    await msgs[0].nak()
    msgs = await psub.fetch(1, timeout=5)
    assert msgs[0].data == b"m5", msgs
    assert msgs[0].metadata.num_delivered == 2, msgs[0].metadata
    await msgs[0].ack()
    print("PASS  nak -> redelivery num_delivered=2 -> ack")

    # --- ack_wait expiry / nak(delay) / max_deliver on a dedicated stream ---
    try:
        await js.delete_stream("AWSTREAM")
    except Exception:
        pass
    await js.add_stream(name="AWSTREAM", subjects=["aw.>"])
    await js.add_consumer(
        "AWSTREAM",
        api.ConsumerConfig(
            durable_name="awcons",
            ack_policy=api.AckPolicy.EXPLICIT,
            ack_wait=0.5,  # seconds on the client, ns on the wire
            max_deliver=3,
            filter_subject="aw.>",
        ),
    )
    cinfo = await js.consumer_info("AWSTREAM", "awcons")
    assert cinfo.config.ack_wait == 0.5, cinfo.config.ack_wait
    assert cinfo.config.max_deliver == 3, cinfo.config.max_deliver
    print("PASS  consumer create with ack_wait/max_deliver (ns<->s roundtrip)")

    awsub = await js.pull_subscribe("aw.>", "awcons", stream="AWSTREAM")
    await js.publish("aw.a", b"redeliver-me")
    msgs = await awsub.fetch(1, timeout=5)
    assert msgs[0].data == b"redeliver-me"
    assert msgs[0].metadata.num_delivered == 1, msgs[0].metadata

    # No ack: after ack_wait (500ms) the message must be offered again.
    await asyncio.sleep(0.75)
    msgs = await awsub.fetch(1, timeout=5)
    assert msgs[0].data == b"redeliver-me"
    assert msgs[0].metadata.num_delivered == 2, msgs[0].metadata
    print("PASS  ack_wait expiry -> redelivery num_delivered=2")

    # NAK with a 400ms delay: not immediately, but after the delay.
    await msgs[0].nak(delay=0.4)
    await asyncio.sleep(0.55)
    msgs = await awsub.fetch(1, timeout=5)
    assert msgs[0].data == b"redeliver-me"
    assert msgs[0].metadata.num_delivered == 3, msgs[0].metadata
    await msgs[0].ack()
    cinfo = await js.consumer_info("AWSTREAM", "awcons")
    assert cinfo.num_ack_pending == 0, cinfo
    assert cinfo.ack_floor.stream_seq == 1, cinfo.ack_floor
    print("PASS  nak(delay=0.4) -> redelivery num_delivered=3 -> ack")
    await js.delete_stream("AWSTREAM")

    # --- max_age retention (server-side expiry sweep) ---
    try:
        await js.delete_stream("AGESTREAM")
    except Exception:
        pass
    await js.add_stream(name="AGESTREAM", subjects=["age.>"], max_age=0.5)
    info = await js.stream_info("AGESTREAM")
    assert info.config.max_age == 0.5, info.config.max_age
    await js.publish("age.a", b"ephemeral")
    await asyncio.sleep(0.9)
    info = await js.stream_info("AGESTREAM")
    assert info.state.messages == 0, info.state
    print("PASS  max_age: config roundtrip (s<->ns) + expiry eviction")
    await js.delete_stream("AGESTREAM")

    # --- publish de-duplication (Nats-Msg-Id within duplicate_window) ---
    try:
        await js.delete_stream("DDSTREAM")
    except Exception:
        pass
    await js.add_stream(name="DDSTREAM", subjects=["dd.>"], duplicate_window=60)
    pa1 = await js.publish("dd.a", b"once", headers={"Nats-Msg-Id": "id-1"})
    pa2 = await js.publish("dd.a", b"once", headers={"Nats-Msg-Id": "id-1"})
    assert pa1.seq == pa2.seq, (pa1, pa2)
    assert not pa1.duplicate and pa2.duplicate, (pa1.duplicate, pa2.duplicate)
    info = await js.stream_info("DDSTREAM")
    assert info.state.messages == 1, info.state
    await js.delete_stream("DDSTREAM")
    print("PASS  Nats-Msg-Id dedup within duplicate_window (duplicate:true)")

    # --- push consumer via js.subscribe() ---
    psub = await js.subscribe("py.push", durable="pushcons")
    await js.publish("py.push", b"p1")
    msg = await psub.next_msg(timeout=5)
    assert msg.data == b"p1", msg.data
    assert msg.metadata.num_delivered == 1, msg.metadata
    await msg.ack()
    print("PASS  js.subscribe push: spontaneous delivery + metadata + ack")

    # NAK -> the server pushes the retry spontaneously (no client request).
    await js.publish("py.push", b"p2")
    msg = await psub.next_msg(timeout=5)
    await msg.nak()
    msg = await psub.next_msg(timeout=5)
    assert msg.data == b"p2"
    assert msg.metadata.num_delivered == 2, msg.metadata
    await msg.ack()
    print("PASS  push nak -> spontaneous redelivery num_delivered=2")

    # Queue group: two members on one durable, exactly-once per message.
    q1 = await js.subscribe("py.pushq", queue="workers")
    q2 = await js.subscribe("py.pushq", queue="workers")
    for i in range(4):
        await js.publish("py.pushq", f"q{i}".encode())
    got = []
    deadline = asyncio.get_event_loop().time() + 5
    while len(got) < 4 and asyncio.get_event_loop().time() < deadline:
        for q in (q1, q2):
            try:
                m = await q.next_msg(timeout=0.3)
                got.append(m.data)
                await m.ack()
            except Exception:
                pass
    assert sorted(got) == [b"q0", b"q1", b"q2", b"q3"], got
    print("PASS  push queue group: exactly-once across 2 members")

    # --- ordered consumer: flow control over a multi-MiB burst ---
    try:
        await js.delete_stream("FCSTREAM")
    except Exception:
        pass
    await js.add_stream(name="FCSTREAM", subjects=["fc.>"])
    osub = await js.subscribe("fc.>", stream="FCSTREAM", ordered_consumer=True)
    payload = b"x" * (64 * 1024)
    N = 60  # 3.75 MiB total: forces FC pauses (initial window is 2 MiB)
    for _ in range(N):
        await js.publish("fc.d", payload)
    got_n = 0
    while got_n < N:
        await asyncio.wait_for(osub.next_msg(), timeout=15)
        got_n += 1
    print(f"PASS  ordered consumer flow control: {got_n} x 64KiB delivered")
    await js.delete_stream("FCSTREAM")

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
    print("\nnats-py JetStream compatibility verified (20 checks)")


asyncio.run(main())
