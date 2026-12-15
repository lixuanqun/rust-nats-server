"""KeyValue compatibility check: official nats-py KV API vs rust-nats-server.

Exercises the full KV stack on the server side: KV_<bucket> stream creation
($KV.> subjects, allow_direct, allow_rollup_hdrs, max_msgs_per_subject
history), DIRECT.GET reads (last_by_subj + seq), tombstones with
KV-Operation headers, Nats-Rollup compaction, and watch() over a push
consumer with idle heartbeats.

Usage:
    cargo run -- --port 4222 -J --store-dir /tmp/rns-js   # terminal 1
    pip install nats-py                                    # once
    python tests/compat/nats_py_kv.py [port]               # terminal 2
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
        await js.delete_key_value("TEST")
    except Exception:
        pass

    # --- bucket lifecycle ---
    kv = await js.create_key_value(bucket="TEST", history=5)
    print("PASS  create_key_value (KV_TEST stream, history=5)")

    info = await js.stream_info("KV_TEST")
    assert info.config.max_msgs_per_subject == 5, info.config
    assert info.config.allow_rollup_hdrs is True, info.config
    print("PASS  bucket stream config (max_msgs_per_subject + rollup)")

    # --- put / get ---
    rev = await kv.put("name", b"alice")
    assert rev >= 1, rev
    entry = await kv.get("name")
    assert entry.value == b"alice", entry
    assert entry.revision == rev, entry
    print("PASS  put/get roundtrip")

    await kv.put("name", b"bob")
    entry = await kv.get("name")
    assert entry.value == b"bob", entry
    print("PASS  overwrite: get returns newest (last_by_subj)")

    # --- get by revision (direct seq get) ---
    entry = await kv.get("name", revision=rev)
    assert entry.value == b"alice", entry
    print("PASS  get(revision=) via direct seq get")

    # --- missing key -> 404 -> KeyNotFoundError ---
    try:
        await kv.get("missing")
        raise AssertionError("expected KeyNotFoundError")
    except nats.js.errors.KeyNotFoundError:
        pass
    print("PASS  missing key -> KeyNotFoundError")

    # --- delete: KV-Operation tombstone; get raises KeyNotFoundError ---
    # (nats-py's delete() sends no Nats-Rollup header, so on the real Go
    # server prior revisions are NOT compacted either — history cap and
    # purge handle that.)
    await kv.delete("name")
    try:
        await kv.get("name")
        raise AssertionError("expected KeyNotFoundError after delete")
    except nats.js.errors.KeyNotFoundError:
        pass
    info = await js.stream_info("KV_TEST")
    assert info.state.messages == 3, info.state  # alice, bob, tombstone
    print("PASS  delete -> tombstone -> KeyNotFoundError")

    # --- purge: tombstone + Nats-Rollup:sub compacts the key ---
    await kv.put("p1", b"x")
    await kv.purge("p1")
    try:
        await kv.get("p1")
        raise AssertionError("expected KeyNotFoundError after purge")
    except nats.js.errors.KeyNotFoundError:
        pass
    info = await js.stream_info("KV_TEST")
    # 3 from "name" + 1 compacted "p1" tombstone.
    assert info.state.messages == 4, info.state
    print("PASS  purge -> KeyNotFoundError + rollup compaction")

    # --- create: conditional publish (Nats-Expected-Last-Subject-Sequence) ---
    await kv.create("c1", b"cv1")
    try:
        await kv.create("c1", b"cv2")
        raise AssertionError("expected KeyWrongLastSequenceError")
    except nats.js.errors.KeyWrongLastSequenceError:
        pass
    entry = await kv.get("c1")
    assert entry.value == b"cv1", entry
    print("PASS  create once; duplicate create -> KeyWrongLastSequenceError (10071)")

    # --- update with explicit revision (optimistic concurrency) ---
    rev = entry.revision
    await kv.update("c1", b"cv2", last=rev)
    entry = await kv.get("c1")
    assert entry.value == b"cv2", entry
    try:
        await kv.update("c1", b"cv3", last=rev)  # stale revision
        raise AssertionError("expected KeyWrongLastSequenceError")
    except nats.js.errors.KeyWrongLastSequenceError:
        pass
    print("PASS  update(last=revision) + stale revision rejected")

    # --- history honors max_msgs_per_subject ---
    for i in range(7):
        await kv.put("h", str(i).encode())
    hist = await kv.history("h")
    assert len(hist) == 5, [e.value for e in hist]
    assert hist[-1].value == b"6", hist[-1]
    print("PASS  history capped at 5 entries")

    # --- watch: push consumer with heartbeats ---
    w = await kv.watch("wkey")
    await kv.put("wkey", b"v1")
    entry = None
    for _ in range(3):  # first event may be the initial None marker
        try:
            entry = await asyncio.wait_for(w.updates(), timeout=5)
        except asyncio.TimeoutError:
            break
        if entry is not None:
            break
    assert entry is not None and entry.value == b"v1", entry
    await w.stop()
    print("PASS  watch receives live updates (push consumer)")

    # --- purge_deletes: subject-filtered purge must not wipe the bucket ---
    await kv.put("pd", b"x")
    await kv.delete("pd")
    before = (await js.stream_info("KV_TEST")).state.messages
    await kv.purge_deletes(olderthan=0)
    after = (await js.stream_info("KV_TEST")).state.messages
    assert after < before, (before, after)
    entry = await kv.get("h")  # live keys untouched
    assert entry.value == b"6", entry
    print(f"PASS  purge_deletes: filtered purge ({before} -> {after}), live keys intact")

    # --- cleanup ---
    await js.delete_key_value("TEST")
    try:
        await js.stream_info("KV_TEST")
        raise AssertionError("bucket stream should be gone")
    except nats.js.errors.NotFoundError:
        pass
    print("PASS  delete_key_value")

    await nc.close()
    print("\nnats-py KeyValue compatibility verified (14 checks)")


asyncio.run(main())
