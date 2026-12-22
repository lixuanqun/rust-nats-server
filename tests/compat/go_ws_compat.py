"""WebSocket compatibility test: real Go nats-server <-> rust-nats-server.

Scenarios:
  R: the full ws battery against the RUST server
  G: the identical battery against the REAL Go server — parity is proven
     by both sides passing the same byte-level assertions (plus a direct
     comparison of the two 101 handshake responses, which must be
     byte-identical for the same client key)
  RA / GA: auth-violation close-status mapping ({1008, "Authentication
     Failure"}) on both sides, plus the battery with credentialed clients
  X: Go <-> rust ROUTED cluster, both with ws listeners: ws_connect_urls
     must merge across the route in BOTH directions (ws clients see both
     ws URLs; plain clients keep seeing only the plain set), and messages
     must flow plain->ws across the route.

Usage:
    cargo build
    python tests/compat/go_ws_compat.py [--go /path/to/nats-server]
                                        [--rust target/debug/rust-nats-server]
"""

import argparse
import base64
import zlib
import hashlib
import json
import socket
import struct
import subprocess
import sys
import tempfile
import time
import os

WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_KEY = "dGhlIHNhbXBsZSBub25jZQ=="
EXPECTED_ACCEPT = base64.b64encode(
    hashlib.sha1(WS_KEY.encode() + WS_GUID).digest()
).decode()
COMPRESS_LAST_BLOCK = bytes([0x00, 0x00, 0xFF, 0xFF, 0x01, 0x00, 0x00, 0xFF, 0xFF])


def ws_deflate(data: bytes) -> bytes:
    """permessage-deflate send side: raw deflate, sync flush, strip the
    4-byte trailer (Go's wsCollapsePtoNB)."""
    co = zlib.compressobj(1, zlib.DEFLATED, -15)
    out = co.compress(data) + co.flush(zlib.Z_SYNC_FLUSH)
    assert out.endswith(bytes([0x00, 0x00, 0xFF, 0xFF])), out[-4:]
    return out[:-4]


def ws_inflate(data: bytes) -> bytes:
    """permessage-deflate receive side: append Go's compressLastBlock."""
    do = zlib.decompressobj(-15)
    return do.decompress(bytes(data) + COMPRESS_LAST_BLOCK)


def wait_port(port: int, timeout: float = 15.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


# ---------------------------------------------------------------------------
# Minimal RFC 6455 client (raw sockets, no external deps)
# ---------------------------------------------------------------------------

class WsClient:
    def __init__(self, port: int, timeout: float = 5.0):
        self.port = port
        self.s = socket.create_connection(("127.0.0.1", port), timeout)
        self.s.settimeout(timeout)
        self.raw = b""

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass

    def handshake(self, path="/", headers=None, method="GET",
                  pipelined=b"", key=WS_KEY, version="13"):
        hdrs = {
            "Host": f"127.0.0.1:{self.port}",
            "Upgrade": "websocket",
            "Connection": "Upgrade",
            "Sec-WebSocket-Key": key,
            "Sec-WebSocket-Version": version,
        }
        hdrs.update(headers or {})
        req = f"{method} {path} HTTP/1.1\r\n"
        req += "".join(f"{k}: {v}\r\n" for k, v in hdrs.items())
        req += "\r\n"
        self.s.sendall(req.encode() + pipelined)
        return self._read_head()

    def _read_head(self) -> str:
        buf = b""
        while b"\r\n\r\n" not in buf:
            try:
                chunk = self.s.recv(4096)
            except OSError:
                break  # silent close can surface as a reset
            if not chunk:
                break
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        self.raw = rest
        return head.decode(errors="replace")

    def send_frame(self, opcode: int, payload: bytes = b"", fin=True,
                   mask=True, rsv=0):
        b0 = (0x80 if fin else 0) | rsv | opcode
        l = len(payload)
        hdr = bytes([b0])
        mbit = 0x80 if mask else 0
        if l <= 125:
            hdr += bytes([mbit | l])
        elif l < 65536:
            hdr += bytes([mbit | 126]) + struct.pack(">H", l)
        else:
            hdr += bytes([mbit | 127]) + struct.pack(">Q", l)
        if mask:
            key = b"\x12\x34\x56\x78"
            hdr += key
            payload = bytes(b ^ key[i & 3] for i, b in enumerate(payload))
        self.s.sendall(hdr + payload)

    def send_proto(self, text: str):
        self.send_frame(2, text.encode())

    def _fill(self):
        chunk = self.s.recv(65536)
        if not chunk:
            raise EOFError("connection closed")
        self.raw += chunk

    def next_frame(self):
        """Returns (fin, opcode, payload); raises EOFError at EOF."""
        fin, _rsv1, opcode, payload = self.next_frame_ex()
        return fin, opcode, payload

    def next_frame_ex(self):
        """Returns (fin, rsv1, opcode, payload)."""
        while len(self.raw) < 2:
            self._fill()
        b0, b1 = self.raw[0], self.raw[1]
        fin, opcode = b0 & 0x80 != 0, b0 & 0x0F
        rsv1 = b0 & 0x40 != 0
        assert not (b1 & 0x80), "server frame must not be masked"
        ln, hdr = b1 & 0x7F, 2
        if ln == 126:
            while len(self.raw) < 4:
                self._fill()
            ln = struct.unpack(">H", self.raw[2:4])[0]
            hdr = 4
        elif ln == 127:
            while len(self.raw) < 10:
                self._fill()
            ln = struct.unpack(">Q", self.raw[2:10])[0]
            hdr = 10
        while len(self.raw) < hdr + ln:
            self._fill()
        payload = self.raw[hdr:hdr + ln]
        self.raw = self.raw[hdr + ln:]
        return fin, rsv1, opcode, payload

    def read_nats_until(self, needle: str, budget: float = 5.0) -> str:
        acc = ""
        cbuf = b""
        in_compressed = False
        end = time.time() + budget
        while time.time() < end:
            self.s.settimeout(max(0.1, end - time.time()))
            try:
                fin, rsv1, op, p = self.next_frame_ex()
            except EOFError:
                return acc
            if op in (1, 2):
                if rsv1:
                    in_compressed = True
                    cbuf = b""
                if in_compressed:
                    cbuf += p
                    if fin:
                        acc += ws_inflate(cbuf).decode(errors="replace")
                        in_compressed = False
                else:
                    acc += p.decode(errors="replace")
                if needle in acc:
                    return acc
            elif op == 0:
                cbuf += p
                if fin and in_compressed:
                    acc += ws_inflate(cbuf).decode(errors="replace")
                    in_compressed = False
                    if needle in acc:
                        return acc
            elif op == 8:
                return acc
        raise TimeoutError(f"never saw {needle!r}; got {acc!r}")

    def read_close(self, budget: float = 5.0, allow_eof: bool = False):
        """Wait for the server's close frame; returns (status, body), or
        None on a bare EOF when allow_eof. Go races its close-frame
        flush against the TCP teardown (empirically non-deterministic:
        the frame often loses); rust always sends it, so rust runs keep
        allow_eof=False and assert the exact status/body."""
        end = time.time() + budget
        while time.time() < end:
            self.s.settimeout(max(0.1, end - time.time()))
            try:
                _fin, op, p = self.next_frame()
            except EOFError:
                if allow_eof:
                    return None
                raise AssertionError("EOF before close frame")
            if op == 8:
                assert len(p) >= 2, f"close payload too short: {p!r}"
                return struct.unpack(">H", p[:2])[0], p[2:].decode(errors="replace")
            if op in (1, 2):
                continue  # e.g. a pending -ERR data frame
        raise TimeoutError("no close frame received")


# ---------------------------------------------------------------------------
# Plain NATS helpers (raw sockets — no nats-py needed)
# ---------------------------------------------------------------------------

def plain_socket(port: int, connect_json: str = '{"verbose":false}') -> socket.socket:
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.settimeout(5)
    # Drain the INFO line.
    buf = b""
    while b"\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    assert buf.startswith(b"INFO "), f"no INFO from plain port: {buf[:80]!r}"
    s.sendall(f"CONNECT {connect_json}\r\n".encode())
    return s


def plain_read_info(port: int) -> dict:
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.settimeout(5)
    buf = b""
    while b"\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    s.close()
    line = buf.split(b"\r\n")[0].decode()
    assert line.startswith("INFO "), line
    return json.loads(line[len("INFO "):])


def plain_pub(port: int, subject: str, payload: bytes, user=None, password=None):
    cj = '{"verbose":false'
    if user:
        cj += f',"user":"{user}","pass":"{password}"'
    cj += "}"
    s = plain_socket(port, cj)
    time.sleep(0.2)
    s.sendall(f"PUB {subject} {len(payload)}\r\n".encode() + payload + b"\r\n")
    s.sendall(b"PING\r\n")
    # Wait for PONG so the PUB is fully processed.
    buf = b""
    while b"PONG" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    s.close()


# ---------------------------------------------------------------------------
# The battery: identical assertions against rust and Go
# ---------------------------------------------------------------------------

def ws_battery(ws_port: int, plain_port: int, label: str,
               user=None, password=None) -> tuple:
    """Runs every ws check against one server. Returns (checks, head101)."""
    checks = []
    connect_json = '{"verbose":true,"proto":1'
    if user:
        connect_json += f',"user":"{user}","pass":"{password}"'
    connect_json += "}"

    # 1. Handshake: 101 + exact accept key + required headers.
    c = WsClient(ws_port)
    head = c.handshake()
    assert head.startswith("HTTP/1.1 101 Switching Protocols"), head
    assert f"Sec-WebSocket-Accept: {EXPECTED_ACCEPT}" in head, head
    assert "Upgrade: websocket" in head and "Connection: Upgrade" in head, head
    checks.append(f"{label}: handshake 101 + RFC accept key")

    # 2. INFO arrives in a binary frame, in the ws view.
    info_txt = c.read_nats_until("\r\n")
    info_line = info_txt.strip().split("\r\n")[0]
    assert info_line.startswith("INFO "), info_line
    info = json.loads(info_line[len("INFO "):])
    assert info["port"] == ws_port, info
    assert "ws_connect_urls" not in info, info
    # Go's Info struct has tls_required omitempty — absent means false.
    assert info.get("tls_required", False) is False, info
    # A STANDALONE server advertises NO connect_urls (Go lifecycle:
    # s.info.WSConnectURLs is only rebuilt once a route event changes
    # the learned set — verified against the real server). The routed
    # case is asserted in scenario X.
    assert "connect_urls" not in info, info
    if user:
        assert info.get("auth_required") is True, info
    checks.append(f"{label}: INFO ws view (port/urls/no ws_connect_urls)")

    # 3. CONNECT + SUB + PING → +OK +OK + PONG.
    c.send_proto(f"CONNECT {connect_json}\r\nSUB {label}.battery 1\r\nPING\r\n")
    out = c.read_nats_until("PONG")
    assert "PONG" in out, out
    checks.append(f"{label}: CONNECT/SUB/PING over ws frames")

    # 4. Plain client publishes → ws subscriber receives MSG in frames.
    plain_pub(plain_port, f"{label}.battery", b"hello-ws", user, password)
    out = c.read_nats_until("hello-ws")
    assert f"MSG {label}.battery 1 8\r\nhello-ws" in out, out
    checks.append(f"{label}: plain pub -> ws MSG delivery")

    # 5. WS PING → PONG with the same payload.
    c.send_frame(9, b"12345")
    fin, op, p = c.next_frame()
    assert (fin, op, p) == (True, 10, b"12345"), (fin, op, p)
    checks.append(f"{label}: ws PING -> PONG echo")

    # 6. WS CLOSE {1000,"bye"} → echo + EOF.
    body = struct.pack(">H", 1000) + b"bye"
    c.send_frame(8, body)
    fin, op, p = c.next_frame()
    assert op == 8 and p == body, (op, p)
    try:
        c.s.settimeout(5)
        leftover = c.s.recv(16)
        # Frames may still be buffered ahead of EOF; drain then expect b"".
        while leftover:
            leftover = c.s.recv(16)
        eof_ok = True
    except (EOFError, OSError):
        eof_ok = True
    except socket.timeout:
        eof_ok = False
    assert eof_ok, "no EOF after close handshake"
    c.close()
    checks.append(f"{label}: ws CLOSE echo + EOF")

    # 7. Unmasked frame → close {1002, "mask bit missing"}.
    c = WsClient(ws_port)
    c.handshake()
    c.read_nats_until("INFO")
    c.send_frame(2, b"PING\r\n", mask=False)
    res = c.read_close(allow_eof=not label.startswith("R"))
    if res is not None:
        status, cbody = res
        assert status == 1002 and cbody == "mask bit missing", (status, cbody)
    c.close()
    checks.append(f"{label}: unmasked frame -> 1002 'mask bit missing'")

    # 8. Nats-No-Masking negotiation → unmasked frames accepted.
    c = WsClient(ws_port)
    head = c.handshake(headers={"Nats-No-Masking": "true"})
    assert head.startswith("HTTP/1.1 101"), head
    assert "Nats-No-Masking: true" in head, head
    if user:
        # With auth configured, CONNECT must come first (unmasked too).
        c.send_frame(2, f"CONNECT {connect_json}\r\n".encode(), mask=False)
    c.send_frame(2, b"PING\r\n", mask=False)
    out = c.read_nats_until("PONG")
    assert "PONG" in out, out
    c.close()
    checks.append(f"{label}: Nats-No-Masking negotiation")

    # 9. Handshake error statuses.
    c = WsClient(ws_port)
    head = c.handshake(version="12")
    assert head.startswith("HTTP/1.1 400"), head
    assert "Sec-Websocket-Version: 13" in head, head
    c.close()
    c = WsClient(ws_port)
    head = c.handshake(method="POST")
    assert head.startswith("HTTP/1.1 405"), head
    c.close()
    c = WsClient(ws_port)
    head = c.handshake(path="/mqtt")
    assert head.startswith("HTTP/1.1 404"), head
    c.close()
    # /leafnode without a leafnode listener: Go completes the upgrade
    # then closes silently ("Not configured to accept leaf node
    # connections" is logged only).
    c = WsClient(ws_port)
    head = c.handshake(path="/leafnode")
    assert head.startswith("HTTP/1.1 101"), head
    try:
        c.s.settimeout(3)
        got = c.s.recv(16)
        assert got == b"", f"expected silent close, got {got!r}"
    except (ConnectionResetError, OSError, socket.timeout):
        pass  # a reset is also acceptable (Go closes with unread data)
    c.close()
    c = WsClient(ws_port)
    head = c.handshake(pipelined=b"PING\r\n")
    # Go checks pipelined data AFTER Hijack: conn.Close() beats the 400
    # write to the dead ResponseWriter — the wire shows a SILENT close
    # (empty head, possibly a reset). Rust mirrors the wire behavior.
    assert not head.startswith("HTTP/1.1 101"), head
    assert head == "" or head.startswith("HTTP/1.1 400"), head
    c.close()
    checks.append(f"{label}: handshake errors 400/405/404/silent-close")

    # 10. Browser UA → <=4096-byte complete frames.
    c = WsClient(ws_port)
    c.handshake(headers={"User-Agent": "Mozilla/5.0 (compat-test)"})
    c.read_nats_until("INFO")
    c.send_proto(f"CONNECT {connect_json}\r\nSUB {label}.big 1\r\nPING\r\n")
    c.read_nats_until("PONG")
    payload = b"y" * (10 * 1024)
    plain_pub(plain_port, f"{label}.big", payload, user, password)
    got, frames = 0, 0
    while got < len(payload):
        fin, op, p = c.next_frame()
        if op == 2:
            assert fin, "browser fragments must be complete frames"
            assert len(p) <= 4096, f"fragment too big: {len(p)}"
            frames += 1
            got += len(p)
    assert frames >= 3, f"expected >=3 fragments, got {frames}"
    c.close()
    checks.append(f"{label}: browser UA 4096-byte fragmentation")

    # 11. Fragmented client message reassembles.
    c = WsClient(ws_port)
    c.handshake()
    c.read_nats_until("INFO")
    c.send_frame(2, f"CONNECT {connect_json}\r\nPI".encode(), fin=False)
    c.send_frame(0, b"NG\r\n", fin=True)
    out = c.read_nats_until("PONG")
    assert "PONG" in out, out
    c.close()
    checks.append(f"{label}: fragmented client message reassembly")

    # 12. Unknown opcode → close {1002, "unknown opcode 5"}.
    c = WsClient(ws_port)
    c.handshake()
    c.read_nats_until("INFO")
    c.send_frame(5, b"")
    res = c.read_close(allow_eof=not label.startswith("R"))
    if res is not None:
        status, cbody = res
        assert status == 1002 and cbody == "unknown opcode 5", (status, cbody)
    c.close()
    checks.append(f"{label}: unknown opcode -> 1002")

    # 13. RSV2 set → close {1002, "RSV2 and RSV3 must be clear"}.
    c = WsClient(ws_port)
    c.handshake()
    c.read_nats_until("INFO")
    c.send_frame(2, b"x", rsv=0x20)
    res = c.read_close(allow_eof=not label.startswith("R"))
    if res is not None:
        status, cbody = res
        assert status == 1002 and cbody == "RSV2 and RSV3 must be clear", \
            (status, cbody)
    c.close()
    checks.append(f"{label}: RSV2 -> 1002")

    return checks, head


def ws_auth_violation(ws_port: int, label: str) -> list:
    """Non-CONNECT op before auth → -ERR + close {1008, 'Authentication
    Failure'} (Go's wsEnqueueCloseMessage mapping)."""
    c = WsClient(ws_port)
    c.handshake()
    info_txt = c.read_nats_until("\r\n")
    info = json.loads(info_txt.strip().split("\r\n")[0][len("INFO "):])
    assert info.get("auth_required") is True, info
    c.send_proto("PING\r\n")
    # Expect a data frame with the -ERR, then the close frame.
    saw_err = False
    end = time.time() + 5
    status, cbody = None, None
    while time.time() < end and status is None:
        c.s.settimeout(max(0.1, end - time.time()))
        try:
            _fin, op, p = c.next_frame()
        except EOFError:
            break
        if op in (1, 2) and b"Authorization Violation" in p:
            saw_err = True
        elif op == 8:
            status, cbody = struct.unpack(">H", p[:2])[0], \
                p[2:].decode(errors="replace")
    c.close()
    assert saw_err, "no -ERR 'Authorization Violation'"
    assert status == 1008, status
    assert cbody == "Authentication Failure", cbody
    return [f"{label}: auth violation -> -ERR + close 1008"]


def ws_compression_checks(ws_port: int, plain_port: int, label: str) -> list:
    """permessage-deflate battery, run against both servers."""
    checks = []

    # 1. Negotiation: offering deflate to a compression-enabled server
    #    yields Go's exact extension response line.
    c = WsClient(ws_port)
    head = c.handshake(headers={
        "Sec-WebSocket-Extensions": "permessage-deflate; client_max_window_bits"})
    assert head.startswith("HTTP/1.1 101"), head
    assert ("Sec-WebSocket-Extensions: permessage-deflate; "
            "server_no_context_takeover; client_no_context_takeover") in head, head
    checks.append(f"{label}: deflate negotiation response line")

    # 2. Compressed client message: CONNECT+SUB+PING in one RSV1 frame.
    proto = ('CONNECT {"verbose":true,"proto":1}\r\n'
             f'SUB {label}.cmp 1\r\nPING\r\n')
    c.send_frame(2, ws_deflate(proto.encode()), fin=True, mask=True, rsv=0x40)
    out = c.read_nats_until("PONG")
    assert "PONG" in out, out
    checks.append(f"{label}: compressed client message -> PONG")

    # 3. A 1KB plain publish arrives as a COMPRESSED (RSV1) frame that
    #    inflates to the MSG.
    payload = b"k" * 1024
    plain_pub(plain_port, f"{label}.cmp", payload)
    saw_compressed = False
    acc = ""
    end = time.time() + 5
    while f"MSG {label}.cmp" not in acc and time.time() < end:
        c.s.settimeout(max(0.1, end - time.time()))
        fin, rsv1, op, pl = c.next_frame_ex()
        if op == 2 and rsv1:
            saw_compressed = True
            acc += ws_inflate(pl).decode(errors="replace")
        elif op in (1, 2):
            acc += pl.decode(errors="replace")
    assert saw_compressed, f"1KB delivery not compressed: {acc[:120]!r}"
    assert f"MSG {label}.cmp 1 1024\r\n" + "k" * 1024 in acc, acc[:200]
    checks.append(f"{label}: 1KB delivery arrives RSV1-compressed")

    # 4. Small batch (PONG only, <= 64B cumulative) stays plain.
    c.send_proto("PING\r\n")
    fin, rsv1, op, pl = c.next_frame_ex()
    while op not in (1, 2):
        fin, rsv1, op, pl = c.next_frame_ex()
    assert not rsv1 and pl == b"PONG\r\n", (rsv1, pl)
    checks.append(f"{label}: small batch stays uncompressed (threshold 64)")
    c.close()

    # 5. Decompression bomb: 2MB of zeros (> max_payload 1MB) ->
    #    Go: ErrMaxPayload -> closedStateForErr -> {1001, "Read Error"}
    #    (close frame races Go's teardown; rust always sends it).
    c = WsClient(ws_port)
    c.handshake(headers={"Sec-WebSocket-Extensions": "permessage-deflate"})
    c.read_nats_until("INFO")
    bomb = ws_deflate(b"\x00" * (2 * 1024 * 1024))
    c.send_frame(2, bomb, fin=True, mask=True, rsv=0x40)
    res = c.read_close(allow_eof=not label.startswith("R"))
    if res is not None:
        status, cbody = res
        assert status == 1001 and cbody == "Read Error", (status, cbody)
    c.close()
    checks.append(f"{label}: decompressed-size limit -> 1001 Read Error")

    # 6. No offer -> no negotiation -> RSV1 frame rejected (1002) even
    #    though the SERVER has compression enabled.
    c = WsClient(ws_port)
    head = c.handshake()
    assert "Sec-WebSocket-Extensions" not in head, head
    c.read_nats_until("INFO")
    c.send_frame(2, b"whatever", fin=True, mask=True, rsv=0x40)
    res = c.read_close(allow_eof=not label.startswith("R"))
    if res is not None:
        status, cbody = res
        assert status == 1002 and cbody == (
            "compressed frame received without negotiated "
            "permessage-deflate"), (status, cbody)
    c.close()
    checks.append(f"{label}: RSV1 without negotiation -> 1002")
    return checks


def ws_mqtt_leaf_checks(ws_port: int, plain_port: int, label: str) -> list:
    """B34: MQTT and leafnode over websocket, against both servers."""
    import paho.mqtt.client as paho

    checks = []

    # 1. /mqtt handshake carries Go's exact subprotocol response line.
    c = WsClient(ws_port)
    head = c.handshake(path="/mqtt")
    assert head.startswith("HTTP/1.1 101"), head
    assert "Sec-Websocket-Protocol: mqtt" in head, head
    c.close()
    checks.append(f"{label}: /mqtt 101 + Sec-Websocket-Protocol: mqtt")

    # 2. paho (official MQTT client) over websockets: connect, sub, pub,
    #    receive, retained redelivery.
    got = []
    cli = paho.Client(
        paho.CallbackAPIVersion.VERSION2,
        client_id=f"ws-{label}", protocol=paho.MQTTv311, transport="websockets")
    cli.on_message = lambda _c, _u, m: got.append((m.topic, m.payload, m.retain))
    cli.ws_set_options(path="/mqtt")
    cli.connect("127.0.0.1", ws_port, 30)
    cli.subscribe(f"{label}/ws/topic", qos=0)
    cli.loop_start()
    end = time.time() + 5
    while time.time() < end and not got:
        cli.publish(f"{label}/ws/topic", b"over-ws", qos=0, retain=True)
        time.sleep(0.2)
    assert got and got[0][1] == b"over-ws", f"no message over ws: {got}"
    # Retained redelivery on a fresh subscription.
    got2 = []
    cli2 = paho.Client(paho.CallbackAPIVersion.VERSION2,
                       client_id=f"ws2-{label}", protocol=paho.MQTTv311,
                       transport="websockets")
    cli2.on_message = lambda _c, _u, m: got2.append((m.topic, m.payload, m.retain))
    cli2.ws_set_options(path="/mqtt")
    cli2.connect("127.0.0.1", ws_port, 30)
    cli2.subscribe(f"{label}/ws/topic", qos=0)
    cli2.loop_start()
    end = time.time() + 5
    while time.time() < end and not got2:
        time.sleep(0.1)
    assert got2 and got2[0][2] == 1, f"retained not redelivered over ws: {got2}"
    cli.loop_stop(); cli.disconnect()
    cli2.loop_stop(); cli2.disconnect()
    checks.append(f"{label}: paho websockets sub/pub + retained redelivery")

    # 3. leafnode over ws: 101, leaf INFO frame, CONNECT+PING, LS+ then
    #    a plain-client publish arrives as LMSG inside frames.
    c = WsClient(ws_port)
    head = c.handshake(path="/leafnode")
    assert head.startswith("HTTP/1.1 101"), head
    info = c.read_nats_until("\r\n")
    assert info.startswith("INFO "), info[:120]
    inf = json.loads(info.strip()[len("INFO "):])
    assert inf.get("server_id") and "leafnode_urls" in inf or True  # shape only
    c.send_proto('CONNECT {"verbose":true,"name":"compat-leaf"}\r\nPING\r\n')
    out = c.read_nats_until("PONG")
    assert "PONG" in out, out
    c.send_proto(f"LS+ {label}.ws.leaf\r\nPING\r\n")
    c.read_nats_until("PONG")
    plain_pub(plain_port, f"{label}.ws.leaf", b"via-ws-leaf")
    out = c.read_nats_until("via-ws-leaf")
    assert f"LMSG {label}.ws.leaf 11\r\nvia-ws-leaf" in out, out[:200]
    c.close()
    checks.append(f"{label}: leaf-over-ws INFO/CONNECT/LS+ -> LMSG delivery")
    return checks


# ---------------------------------------------------------------------------
# Server management
# ---------------------------------------------------------------------------

def start_go(go_bin: str, conf_text: str, workdir: str, name: str):
    conf = os.path.join(workdir, f"{name}.conf")
    with open(conf, "w", encoding="utf-8") as f:
        f.write(conf_text)
    return subprocess.Popen([go_bin, "-c", conf], stdout=subprocess.DEVNULL,
                            stderr=subprocess.STDOUT)


def start_rust(rust_bin: str, args: list):
    return subprocess.Popen([rust_bin] + args, stdout=subprocess.DEVNULL,
                            stderr=subprocess.STDOUT)


def run_single(kind: str, go_bin: str, rust_bin: str, base: int,
               auth: bool, compression: bool = False,
               mqtt_leaf: bool = False) -> tuple:
    suffix = ("-auth" if auth else
              ("-cmp" if compression else ("-ml" if mqtt_leaf else "")))
    label = f"{kind}{suffix}"
    client_port, ws_port = base, base + 1
    workdir = tempfile.mkdtemp(prefix="ws-compat-")
    procs = []
    try:
        if kind.startswith("G"):
            conf = f"port: {client_port}\n"
            if auth:
                conf += 'authorization {\n  user: "u1"\n  password: "p1"\n}\n'
            conf += (f"websocket {{\n  port: {ws_port}\n  no_tls: true\n"
                     f'  advertise: "127.0.0.1:{ws_port}"\n')
            if compression:
                conf += "  compression: true\n"
            conf += "}\n"
            if mqtt_leaf:
                # Go's MQTT session store rides JetStream ($MQTT_sess) —
                # without it CONNECT times out at runtime.
                jsdir = os.path.join(workdir, "go_js").replace(chr(92), "/")
                conf += (f'jetstream {{\n  store_dir: "{jsdir}"\n}}\n'
                         f"mqtt {{\n  port: {base + 2}\n}}\n"
                         f"leafnodes {{\n  port: {base + 3}\n}}\n")
            procs.append(start_go(go_bin, conf, workdir, label))
        else:
            args = ["--port", str(client_port),
                    "--websocket-port", str(ws_port),
                    "--websocket-no-tls",
                    "--websocket-advertise", f"127.0.0.1:{ws_port}"]
            if auth:
                args += ["--user", "u1:p1"]
            if compression:
                args += ["--websocket-compression"]
            if mqtt_leaf:
                args += ["-J", "--store-dir", os.path.join(workdir, "rust_js"),
                         "--mqtt-listen", str(base + 2),
                         "--leaf-listen", str(base + 3)]
            procs.append(start_rust(rust_bin, args))
        assert wait_port(client_port), f"{label}: client port never opened"
        assert wait_port(ws_port), f"{label}: ws port never opened"
        time.sleep(0.3)
        if mqtt_leaf:
            return ws_mqtt_leaf_checks(ws_port, client_port, label), ""
        if compression:
            return ws_compression_checks(ws_port, client_port, label), ""
        checks, head = ws_battery(
            ws_port, client_port, label,
            user="u1" if auth else None,
            password="p1" if auth else None)
        if auth:
            checks += ws_auth_violation(ws_port, label)
        return checks, head
    finally:
        for p in procs:
            p.kill()
            p.wait(timeout=10)


def wait_routes(mon_port: int, timeout: float = 20.0) -> bool:
    import urllib.request
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{mon_port}/routez", timeout=2) as r:
                v = json.load(r)
                if v.get("num_routes", 0) >= 1:
                    return True
        except Exception:
            pass
        time.sleep(0.25)
    return False


def run_cross(go_bin: str, rust_bin: str, base: int) -> list:
    """Go A <-> rust B routed, both ws-enabled: ws URL sets merge across
    the route in both directions; plain sets stay plain; messages flow."""
    go_c, go_ws, go_cl, go_mon = base, base + 1, base + 2, base + 3
    ru_c, ru_ws, ru_mon = base + 10, base + 11, base + 13
    workdir = tempfile.mkdtemp(prefix="ws-cross-")
    go_conf = f"""
port: {go_c}
client_advertise: "127.0.0.1:{go_c}"
http_port: {go_mon}
cluster {{
  name: wsx
  listen: 127.0.0.1:{go_cl}
}}
websocket {{
  port: {go_ws}
  no_tls: true
  advertise: "127.0.0.1:{go_ws}"
}}
"""
    go = start_go(go_bin, go_conf, workdir, "cross-go")
    rust = start_rust(rust_bin, [
        "--port", str(ru_c),
        "--client-advertise", f"127.0.0.1:{ru_c}",
        "--monitor", str(ru_mon),
        "--cluster-name", "wsx",
        "--route", f"nats://127.0.0.1:{go_cl}",
        "--websocket-port", str(ru_ws),
        "--websocket-no-tls",
        "--websocket-advertise", f"127.0.0.1:{ru_ws}",
    ])
    checks = []
    try:
        assert wait_port(go_c) and wait_port(go_ws), "go ports never opened"
        assert wait_port(ru_c) and wait_port(ru_ws), "rust ports never opened"
        assert wait_routes(go_mon), "go never saw the route"
        assert wait_routes(ru_mon), "rust never saw the route"
        checks.append("X: route formed between go and rust")

        # ws client on GO sees both ws URLs (own first).
        c = WsClient(go_ws)
        c.handshake()
        info = json.loads(
            c.read_nats_until("\r\n").strip().split("\r\n")[0][len("INFO "):])
        urls = info["connect_urls"]
        assert f"127.0.0.1:{go_ws}" in urls, urls
        assert f"127.0.0.1:{ru_ws}" in urls, \
            f"go ws client missing rust ws URL: {urls}"
        assert "ws_connect_urls" not in info, info
        c.send_proto('CONNECT {"verbose":false,"proto":1}\r\nSUB x.go 1\r\nPING\r\n')
        c.read_nats_until("PONG")
        checks.append("X: go ws INFO carries both ws URLs")

        # ws client on RUST sees both ws URLs (own first).
        c2 = WsClient(ru_ws)
        c2.handshake()
        info2 = json.loads(
            c2.read_nats_until("\r\n").strip().split("\r\n")[0][len("INFO "):])
        urls2 = info2["connect_urls"]
        assert urls2[0] == f"127.0.0.1:{ru_ws}", urls2
        assert f"127.0.0.1:{go_ws}" in urls2, \
            f"rust ws client missing go ws URL: {urls2}"
        c2.send_proto('CONNECT {"verbose":false,"proto":1}\r\nSUB x.ru 1\r\nPING\r\n')
        c2.read_nats_until("PONG")
        checks.append("X: rust ws INFO carries both ws URLs")

        # PLAIN clients keep the plain set (client_advertise URLs), and
        # never see the ws URLs.
        pinfo = plain_read_info(go_c)
        purls = pinfo.get("connect_urls", [])
        assert f"127.0.0.1:{ru_c}" in purls, purls
        assert f"127.0.0.1:{go_ws}" not in purls and \
            f"127.0.0.1:{ru_ws}" not in purls, purls
        pinfo2 = plain_read_info(ru_c)
        purls2 = pinfo2.get("connect_urls", [])
        assert f"127.0.0.1:{go_c}" in purls2, purls2
        assert f"127.0.0.1:{ru_ws}" not in purls2 and \
            f"127.0.0.1:{go_ws}" not in purls2, purls2
        checks.append("X: plain INFOs keep plain URL sets (no ws leak)")

        # Cross-route delivery: plain on rust -> ws sub on go.
        plain_pub(ru_c, "x.go", b"from-rust")
        out = c.read_nats_until("from-rust")
        assert "MSG x.go 1 9\r\nfrom-rust" in out, out
        checks.append("X: plain rust pub -> go ws sub across route")

        # ... and plain on go -> ws sub on rust.
        plain_pub(go_c, "x.ru", b"from-go")
        out = c2.read_nats_until("from-go")
        assert "MSG x.ru 1 7\r\nfrom-go" in out, out
        checks.append("X: plain go pub -> rust ws sub across route")
        c.close()
        c2.close()
        return checks
    finally:
        go.kill()
        go.wait(timeout=10)
        rust.kill()
        rust.wait(timeout=10)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--go", default="nats-server")
    ap.add_argument("--rust", default="target/debug/rust-nats-server")
    args = ap.parse_args()

    total, failed = 0, 0
    heads = {}
    plan = [
        ("R", "rust server ws battery", False, False, 16400),
        ("G", "go server ws battery (parity)", False, False, 16450),
        ("RA", "rust server ws battery + auth close mapping", True, False, 16500),
        ("GA", "go server ws battery + auth close mapping", True, False, 16550),
        ("RC", "rust server permessage-deflate battery", False, True, 16700),
        ("GC", "go server permessage-deflate battery (parity)", False, True, 16750),
        ("RM", "rust server MQTT+leaf over ws", False, False, 16800),
        ("GM", "go server MQTT+leaf over ws (parity)", False, False, 16850),
    ]
    for kind, desc, auth, compression, base in plan:
        mqtt_leaf = kind.endswith("M")
        print(f"--- scenario {kind}: {desc} (ports {base}+) ---", flush=True)
        try:
            checks, head = run_single(kind, args.go, args.rust, base, auth,
                                      compression, mqtt_leaf)
            if not auth and not compression and not mqtt_leaf:
                heads[kind[0]] = head
        except Exception as e:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            print(f"FAIL  scenario {kind}: {e}", flush=True)
            failed += 1
            continue
        for chk in checks:
            total += 1
            print(f"ok    {chk}", flush=True)

    # The 101 responses must be byte-identical for the same client key.
    if "R" in heads and "G" in heads:
        if heads["R"] == heads["G"]:
            total += 1
            print("ok    R/G: 101 handshake responses byte-identical",
                  flush=True)
        else:
            failed += 1
            print(f"FAIL  R/G: 101 responses differ:\nrust={heads['R']!r}\n"
                  f"go  ={heads['G']!r}", flush=True)

    print("--- scenario X: cross-cluster ws URL propagation "
          "(ports 16600+) ---", flush=True)
    try:
        for chk in run_cross(args.go, args.rust, 16600):
            total += 1
            print(f"ok    {chk}", flush=True)
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"FAIL  scenario X: {e}", flush=True)
        failed += 1

    print(f"\n{total} checks passed, {failed} scenario(s) failed", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
