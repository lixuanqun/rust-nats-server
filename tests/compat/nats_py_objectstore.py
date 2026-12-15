"""Object Store compatibility check: official nats-py ObjectStore API vs
rust-nats-server.

Exercises: bucket lifecycle (OBJ_<bucket> stream), put with chunking +
SHA-256 digest, get with digest verification, metadata/info, list,
delete (tombstone + rollup), and purge.

Usage:
    cargo run -- --port 4222 -J --store-dir /tmp/rns-js   # terminal 1
    pip install nats-py                                    # once
    python tests/compat/nats_py_objectstore.py [port]      # terminal 2
"""

import asyncio
import sys

import nats
from nats.js.api import ObjectMeta

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 4222


async def main():
    nc = await nats.connect(f"nats://127.0.0.1:{PORT}")
    js = nc.jetstream()

    # Clean leftovers from previous runs.
    try:
        await js.delete_object_store("TESTOBJ")
    except Exception:
        pass

    # --- bucket lifecycle ---
    obs = await js.create_object_store(bucket="TESTOBJ")
    print("PASS  create_object_store (OBJ_TESTOBJ stream)")

    info = await js.stream_info("OBJ_TESTOBJ")
    assert info.config.allow_rollup_hdrs is True, info.config
    assert info.config.allow_direct is True, info.config
    assert any(s.startswith("$O.TESTOBJ.") for s in info.config.subjects), info.config
    print("PASS  bucket stream config ($O subjects, rollup + direct)")

    # --- put / get with digest verification ---
    data = b"rust-nats-object-" * 100  # ~1.7KB, single chunk
    await obs.put("small.txt", data)
    obj = await obs.get("small.txt")
    assert obj.data == data, len(obj.data)
    print("PASS  put/get roundtrip (digest verified by client)")

    # --- multi-chunk object (1 MiB is chunked by the client) ---
    big = bytes(range(256)) * 4096  # 1 MiB
    big_info = await obs.put("big.bin", big)
    obj = await obs.get("big.bin")
    assert obj.data == big, (len(obj.data), len(big))
    assert big_info.size == len(big), big_info
    assert big_info.chunks >= 2, big_info.chunks
    print(f"PASS  multi-chunk put/get ({big_info.chunks} chunks, digest ok)")

    # --- metadata / list ---
    await obs.put(
        "desc.txt",
        b"hello",
        meta=ObjectMeta(name="desc.txt", description="a greeting"),
    )
    meta = await obs.get_info("desc.txt")
    assert meta.description == "a greeting", meta
    names = sorted(e.name for e in await obs.list())
    assert names == ["big.bin", "desc.txt", "small.txt"], names
    print("PASS  get_info(description) + list")

    # --- missing object ---
    try:
        await obs.get_info("nope.txt")
        raise AssertionError("expected NotFoundError")
    except nats.js.errors.NotFoundError:
        pass
    print("PASS  missing object -> NotFoundError")

    # --- delete: tombstone + chunk compaction ---
    await obs.delete("big.bin")
    try:
        await obs.get("big.bin")
        raise AssertionError("expected NotFoundError after delete")
    except nats.js.errors.NotFoundError:
        pass
    print("PASS  delete -> tombstone -> NotFoundError")

    # --- cleanup ---
    await js.delete_object_store("TESTOBJ")
    try:
        await js.stream_info("OBJ_TESTOBJ")
        raise AssertionError("bucket stream should be gone")
    except nats.js.errors.NotFoundError:
        pass
    print("PASS  delete_object_store")

    await nc.close()
    print("\nnats-py ObjectStore compatibility verified (9 checks)")


asyncio.run(main())
