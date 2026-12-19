//! WebSocket client support (Go: server/websocket.go).
//!
//! A websocket listener accepts HTTP/1.1 upgrade requests, completes the
//! RFC 6455 handshake and then carries the ordinary NATS client protocol
//! inside binary frames — exactly like the Go server, whose wsUpgrade
//! hijacks the connection and hands it to the regular client readLoop.
//! Implementation shape: [`WsStream`] deframes inbound frames into a byte
//! stream and frames outbound bytes, so the connection reuses the
//! unchanged `client::run_session` pipeline.
//!
//! Go parity details preserved here:
//! * handshake validation order and the exact HTTP status/reason strings;
//! * `Sec-WebSocket-Accept = base64(sha1(key + GUID))`;
//! * the `Nats-No-Masking: true` negotiation header;
//! * frame-level protocol errors close with `{1002, <exact Go message>}`;
//! * close-frame status/body validation, UTF-8 body check and the echo;
//! * ping → pong with the same payload; control frames precede pending
//!   data frames on the wire (Go's wsCollapsePtoNB starts with ws.frames);
//! * `Mozilla/` user agents get 4096-byte frames (wsFrameSizeForBrowsers);
//! * server close on teardown carries the Go ClosedState mapping
//!   (1000 "Client Closed" default; the session sets 1002/1008/1009).
//!
//! Documented divergences (deliberate, keep this list honest):
//! * permessage-deflate is never negotiated (Go's default is off too; a
//!   client offering it simply gets no extension back, as in Go);
//! * MQTT-over-WS and leafnode-over-WS paths complete the upgrade and
//!   close (Go would run those protocols inside the frames);
//! * the websocket-specific authorization block, cookie auth,
//! * same_origin/allowed_origins lists, custom response headers and the
//! * server-initiated ping interval are not configurable (Go defaults:
//! * origin checks off, no cookies, no ping interval — so default
//! * behavior matches);
//! * wss:// reuses the client TLS certificate (Go has a separate
//!   websocket TLS block; our CLI has one cert pair).

use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use anyhow::Context as _;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;

use crate::server::Server;

/// RFC 6455 handshake GUID.
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const OP_CONT: u8 = 0;
const OP_TEXT: u8 = 1;
const OP_BIN: u8 = 2;
const OP_CLOSE: u8 = 8;
const OP_PING: u8 = 9;
const OP_PONG: u8 = 10;

const FIN: u8 = 0x80;
const RSV1: u8 = 0x40;
const RSV23: u8 = 0x30;
const MASK: u8 = 0x80;

/// Go: wsMaxControlPayloadSize.
const MAX_CTRL_PAYLOAD: u64 = 125;
/// Go: wsFrameSizeForBrowsers.
const BROWSER_FRAME_SIZE: usize = 4096;
/// Cap for the pre-handshake HTTP header block (Go's http server has its
/// own limit; ours is a fixed guard).
const MAX_HANDSHAKE_BYTES: usize = 64 * 1024;

const CLOSE_NORMAL: u16 = 1000;
const CLOSE_PROTOCOL_ERROR: u16 = 1002;
const CLOSE_NO_STATUS: u16 = 1005;
const CLOSE_INVALID_UTF8: u16 = 1007;

/// What the upgrade request asked for (Go: wsUpgrade kind).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum WsKind {
    Client,
    Leaf,
    Mqtt,
}

/// Negotiated handshake parameters.
#[derive(Debug)]
pub struct WsParams {
    /// Server expects masked client frames (Go: ws.maskread).
    pub mask_read: bool,
    /// `Mozilla/` user agent — fragment writes at 4096 bytes.
    pub browser: bool,
    /// The computed Sec-WebSocket-Accept value.
    pub accept: String,
}

/// HTTP status + Go's exact reason (logged; the body is the status text).
/// `silent`: Go checks the pipelined-data condition AFTER hijacking the
/// connection — conn.Close() runs before the 400 is written to the
/// (now-dead) ResponseWriter, so the wire behavior is a silent close
/// with NO response. We mirror the wire, not the intent.
#[derive(Debug)]
pub struct HttpError {
    pub status: u16,
    pub reason: String,
    pub silent: bool,
}

/// `base64(sha1(key || GUID))` — Go's wsAcceptKey.
pub fn accept_key(key: &str) -> String {
    use base64::Engine;
    let mut h = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    h.update(key.as_bytes());
    h.update(WS_GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(h.finish().as_ref())
}

/// Go's wsIsValidCloseStatus.
fn valid_close_status(code: u16) -> bool {
    if matches!(code, 1004 | 1005 | 1006 | 1015) {
        return false;
    }
    if !(1000..5000).contains(&code) {
        return false;
    }
    !(1016..=2999).contains(&code)
}

// ---------------------------------------------------------------------------
// HTTP upgrade request
// ---------------------------------------------------------------------------

/// A minimal HTTP/1.1 request head (header names lowercased; repeated
/// headers keep their order — `get` returns the first, `contains_token`
/// checks all, mirroring Go's http.Header semantics).
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
}

impl HttpRequest {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Go's wsHeaderContains: any header line's comma-separated tokens,
    /// trimmed of spaces/tabs, compared case-insensitively.
    pub fn contains_token(&self, name: &str, value: &str) -> bool {
        self.headers
            .iter()
            .filter(|(n, _)| n == name)
            .flat_map(|(_, v)| v.split(','))
            .any(|t| {
                t.trim_matches(|c| c == ' ' || c == '\t')
                    .eq_ignore_ascii_case(value)
            })
    }
}

pub fn parse_http_request(head: &[u8]) -> Option<HttpRequest> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let mut req = lines.next()?.splitn(3, ' ');
    let method = req.next()?;
    let path = req.next()?;
    let version = req.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':')?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
    }
    Some(HttpRequest {
        method: method.to_string(),
        path: path.to_string(),
        headers,
    })
}

/// Read the request head (up to the blank line). Returns the request and
/// any bytes that followed it in the same reads — Go rejects a handshake
/// when the client pipelined data (`brw.Reader.Buffered() > 0`).
pub async fn read_http_request<R: AsyncRead + Unpin>(
    rd: &mut R,
) -> std::io::Result<(HttpRequest, Vec<u8>)> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let req = parse_http_request(&buf[..end]).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "malformed HTTP request")
            })?;
            return Ok((req, buf[end + 4..].to_vec()));
        }
        if buf.len() >= MAX_HANDSHAKE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP request head too large",
            ));
        }
        let n = rd.read(&mut tmp).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed during handshake",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Go's wsUpgrade validation, in its exact order with its exact reasons.
/// `extra`: bytes the client pipelined behind the request head.
pub fn validate_upgrade(
    req: &HttpRequest,
    extra: &[u8],
    mqtt_enabled: bool,
) -> Result<(WsParams, WsKind), HttpError> {
    let err = |status: u16, reason: &str| {
        Err(HttpError {
            status,
            reason: reason.to_string(),
            silent: false,
        })
    };
    // Path suffix selects the protocol kind (Go: leafNodeWSPath/mqttWSPath).
    let path = req.path.split(['?', '#']).next().unwrap_or("");
    let kind = if path.ends_with("/leafnode") {
        WsKind::Leaf
    } else if path.ends_with("/mqtt") {
        WsKind::Mqtt
    } else {
        WsKind::Client
    };
    if kind == WsKind::Mqtt && !mqtt_enabled {
        return err(404, "mqtt websocket endpoint not enabled");
    }
    if req.method != "GET" {
        return err(405, "request method must be GET");
    }
    if req.get("host").unwrap_or("").is_empty() {
        return err(400, "'Host' missing in request");
    }
    if !req.contains_token("upgrade", "websocket") {
        return err(400, "invalid value for header 'Upgrade'");
    }
    if !req.contains_token("connection", "Upgrade") {
        return err(400, "invalid value for header 'Connection'");
    }
    let key = req.get("sec-websocket-key").unwrap_or("");
    if key.is_empty() {
        return err(400, "key missing");
    }
    {
        use base64::Engine;
        let decoded = base64::engine::general_purpose::STANDARD.decode(key);
        match decoded {
            Ok(d) if d.len() == 16 => {}
            _ => return err(400, "invalid websocket key"),
        }
    }
    if !req.contains_token("sec-websocket-version", "13") {
        return err(400, "invalid version");
    }
    // Origin checks: Go's defaults (sameOrigin=false, empty allowed list)
    // accept everything; the configurable variants are not implemented.
    // Compression: never negotiated (Go default off).
    let no_masking = req.get("nats-no-masking") == Some("true");
    if !extra.is_empty() {
        // Go: hijack already happened — the conn is closed silently and
        // the 400 never reaches the wire (see HttpError::silent).
        return Err(HttpError {
            status: 400,
            reason: "client sent data before handshake is complete".to_string(),
            silent: true,
        });
    }
    let browser = req
        .get("user-agent")
        .is_some_and(|ua| ua.starts_with("Mozilla/"));
    Ok((
        WsParams {
            mask_read: !no_masking,
            browser,
            accept: accept_key(key),
        },
        kind,
    ))
}

fn status_text(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Internal Server Error",
    }
}

/// Go's wsReturnHTTPError shape: the Sec-Websocket-Version header plus
/// net/http's Error page (status text + newline body).
pub fn http_error_response(status: u16) -> Vec<u8> {
    let text = status_text(status);
    let body_len = text.len() + 1;
    format!(
        "HTTP/1.1 {} {}\r\n\
         Sec-Websocket-Version: 13\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\
         Content-Length: {}\r\n\
         \r\n\
         {}\n",
        status, text, body_len, text
    )
    .into_bytes()
}

/// The exact 101 response Go writes after hijacking (no Date header —
/// the raw write contains only these lines).
pub fn switching_protocols_response(accept: &str, no_masking: bool) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n",
        accept
    );
    if no_masking {
        r.push_str("Nats-No-Masking: true\r\n");
    }
    r.push_str("\r\n");
    r.into_bytes()
}

// ---------------------------------------------------------------------------
// Frame codec
// ---------------------------------------------------------------------------

/// Append a server frame header + payload (never masked, never RSV1 —
/// Go's wsFillFrameHeader with useMasking=false, compressed=false).
pub fn frame_into(out: &mut BytesMut, opcode: u8, payload: &[u8]) {
    out.put_u8(FIN | opcode);
    let l = payload.len();
    if l <= 125 {
        out.put_u8(l as u8);
    } else if l < 65536 {
        out.put_u8(126);
        out.put_u16(l as u16);
    } else {
        out.put_u8(127);
        out.put_u64(l as u64);
    }
    out.put_slice(payload);
}

pub fn build_frame(opcode: u8, payload: &[u8]) -> Bytes {
    let mut b = BytesMut::with_capacity(payload.len() + 10);
    frame_into(&mut b, opcode, payload);
    b.freeze()
}

/// Go's wsCreateCloseMessage: 2-byte status + body, with the body
/// truncated to 120 bytes + "..." when it would exceed the control-frame
/// payload limit.
pub fn build_close(status: u16, body: &str) -> Bytes {
    let mut body = body.as_bytes();
    let mut tmp;
    if body.len() > (MAX_CTRL_PAYLOAD - 2) as usize {
        tmp = Vec::with_capacity(123);
        tmp.extend_from_slice(&body[..(MAX_CTRL_PAYLOAD - 5) as usize]);
        tmp.extend_from_slice(b"...");
        body = &tmp;
    }
    let mut p = BytesMut::with_capacity(2 + body.len());
    p.put_u16(status);
    p.put_slice(body);
    build_frame(OP_CLOSE, &p)
}

#[derive(PartialEq, Eq)]
enum DState {
    B0,
    B1,
    Ext,
    MKey,
    Data,
    Ctrl,
}

/// Inbound frame deframer — Go's wsReadLoop state, fed incrementally.
/// Data-frame payloads land in `rx` (streamed to the NATS parser without
/// message reassembly, exactly like Go); control frames produce framed
/// responses in the caller's outbox; protocol violations enqueue the
/// close frame and latch `stopped`.
pub struct Deframer {
    state: DState,
    opcode: u8,
    fin: bool,
    rsv1: bool,
    rem: u64,
    ext: [u8; 8],
    ext_pos: usize,
    ext_need: usize,
    mkey: [u8; 4],
    mkpos: usize,
    mask: bool,
    /// Go's r.ff: true while a NEW message may start.
    ff: bool,
    ctrl: Vec<u8>,
    stopped: bool,
}

impl Deframer {
    pub fn new(mask: bool) -> Self {
        Deframer {
            state: DState::B0,
            opcode: 0,
            fin: false,
            rsv1: false,
            rem: 0,
            ext: [0; 8],
            ext_pos: 0,
            ext_need: 0,
            mkey: [0; 4],
            mkpos: 0,
            mask,
            ff: true,
            ctrl: Vec::new(),
            stopped: false,
        }
    }

    pub fn stopped(&self) -> bool {
        self.stopped
    }

    fn fatal(&mut self, out: &mut Vec<Bytes>, msg: &str) {
        out.push(build_close(CLOSE_PROTOCOL_ERROR, msg));
        self.stopped = true;
    }

    /// Feed one socket chunk; returns the number of bytes consumed
    /// (everything after a fatal/close stop is discarded, like Go's
    /// read loop returning the error immediately).
    pub fn feed(&mut self, data: &[u8], rx: &mut BytesMut, out: &mut Vec<Bytes>) -> usize {
        let mut i = 0;
        loop {
            if self.stopped {
                break;
            }
            // Zero-remainder settle (needs no input bytes): completes
            // empty control frames, empty data frames, and payloads
            // that ended exactly at a chunk boundary.
            if self.rem == 0 {
                match self.state {
                    DState::Ctrl => {
                        self.handle_ctrl(out);
                        self.state = DState::B0;
                        continue;
                    }
                    DState::Data => {
                        self.state = DState::B0;
                        continue;
                    }
                    _ => {}
                }
            }
            if i >= data.len() {
                break;
            }
            match self.state {
                DState::B0 => {
                    let b0 = data[i];
                    i += 1;
                    self.opcode = b0 & 0x0F;
                    self.fin = b0 & FIN != 0;
                    self.rsv1 = b0 & RSV1 != 0;
                    if b0 & RSV23 != 0 {
                        self.fatal(out, "RSV2 and RSV3 must be clear");
                        break;
                    }
                    if self.rsv1 {
                        self.fatal(
                            out,
                            "compressed frame received without negotiated permessage-deflate",
                        );
                        break;
                    }
                    self.state = DState::B1;
                }
                DState::B1 => {
                    let b1 = data[i];
                    i += 1;
                    // Clients MUST mask (unless Nats-No-Masking was
                    // negotiated) — Go: "mask bit missing".
                    if self.mask && b1 & MASK == 0 {
                        self.fatal(out, "mask bit missing");
                        break;
                    }
                    let rem7 = (b1 & 0x7F) as u64;
                    match self.opcode {
                        OP_CLOSE | OP_PING | OP_PONG => {
                            if rem7 > MAX_CTRL_PAYLOAD {
                                self.fatal(
                                    out,
                                    &format!(
                                        "control frame length bigger than maximum allowed of {} bytes",
                                        MAX_CTRL_PAYLOAD
                                    ),
                                );
                                break;
                            }
                            if !self.fin {
                                self.fatal(out, "control frame does not have final bit set");
                                break;
                            }
                            self.rem = rem7;
                            self.ctrl.clear();
                            self.ext_pos = 0;
                            self.state = if self.mask {
                                DState::MKey
                            } else {
                                DState::Ctrl
                            };
                        }
                        OP_TEXT | OP_BIN => {
                            if !self.ff {
                                self.fatal(
                                    out,
                                    "new message started before final frame for previous message was received",
                                );
                                break;
                            }
                            self.ff = self.fin;
                            self.rem = rem7;
                            self.state = self.len_state(rem7);
                        }
                        OP_CONT => {
                            // The compressed bit is only valid on the
                            // first frame (checked via rsv1 above); ff
                            // must be false (a message is in progress).
                            if self.ff {
                                self.fatal(out, "invalid continuation frame");
                                break;
                            }
                            self.ff = self.fin;
                            self.rem = rem7;
                            self.state = self.len_state(rem7);
                        }
                        other => {
                            self.fatal(out, &format!("unknown opcode {}", other));
                            break;
                        }
                    }
                }
                DState::Ext => {
                    let take = std::cmp::min(self.ext_need - self.ext_pos, data.len() - i);
                    self.ext[self.ext_pos..self.ext_pos + take].copy_from_slice(&data[i..i + take]);
                    self.ext_pos += take;
                    i += take;
                    if self.ext_pos == self.ext_need {
                        let v = if self.ext_need == 2 {
                            u16::from_be_bytes([self.ext[0], self.ext[1]]) as u64
                        } else {
                            u64::from_be_bytes(self.ext)
                        };
                        if self.ext_need == 8 && v & (1u64 << 63) != 0 {
                            self.fatal(out, "invalid 64-bit payload length");
                            break;
                        }
                        self.rem = v;
                        // MKey reuses ext_pos as its collector index —
                        // reset it (the Ext path consumed 2/8 bytes).
                        self.ext_pos = 0;
                        self.state = if self.mask {
                            DState::MKey
                        } else {
                            DState::Data
                        };
                    }
                }
                DState::MKey => {
                    let take = std::cmp::min(4 - self.ext_pos, data.len() - i);
                    self.mkey[self.ext_pos..self.ext_pos + take]
                        .copy_from_slice(&data[i..i + take]);
                    self.ext_pos += take;
                    i += take;
                    if self.ext_pos == 4 {
                        self.mkpos = 0;
                        self.state = match self.opcode {
                            OP_CLOSE | OP_PING | OP_PONG => DState::Ctrl,
                            _ => DState::Data,
                        };
                    }
                }
                DState::Data => {
                    let n = std::cmp::min(data.len() - i, self.rem as usize);
                    if self.mask {
                        for k in 0..n {
                            rx.put_u8(data[i + k] ^ self.mkey[(self.mkpos + k) & 3]);
                        }
                        self.mkpos = (self.mkpos + n) & 3;
                    } else {
                        rx.put_slice(&data[i..i + n]);
                    }
                    i += n;
                    self.rem -= n as u64;
                    if self.rem == 0 {
                        self.state = DState::B0;
                    }
                }
                DState::Ctrl => {
                    let n = std::cmp::min(data.len() - i, self.rem as usize);
                    for k in 0..n {
                        let b = if self.mask {
                            data[i + k] ^ self.mkey[(self.mkpos + k) & 3]
                        } else {
                            data[i + k]
                        };
                        self.ctrl.push(b);
                    }
                    if self.mask {
                        self.mkpos = (self.mkpos + n) & 3;
                    }
                    i += n;
                    self.rem -= n as u64;
                    // rem == 0 completes in the settle step at the loop
                    // top (works even when the payload ended exactly at
                    // the chunk boundary).
                }
            }
        }
        i
    }

    fn len_state(&mut self, rem7: u64) -> DState {
        match rem7 {
            126 => {
                self.ext_need = 2;
                self.ext_pos = 0;
                DState::Ext
            }
            127 => {
                self.ext_need = 8;
                self.ext_pos = 0;
                DState::Ext
            }
            _ => {
                if self.mask {
                    self.ext_pos = 0;
                    DState::MKey
                } else {
                    DState::Data
                }
            }
        }
    }

    /// Go's wsHandleControlFrame.
    fn handle_ctrl(&mut self, out: &mut Vec<Bytes>) {
        match self.opcode {
            OP_CLOSE => {
                let lp = self.ctrl.len();
                if lp == 1 {
                    self.fatal(out, "close frame payload cannot be 1 byte");
                    return;
                }
                let mut status = CLOSE_NO_STATUS;
                let mut body: &[u8] = &[];
                if lp >= 2 {
                    status = u16::from_be_bytes([self.ctrl[0], self.ctrl[1]]);
                    if !valid_close_status(status) {
                        self.fatal(out, &format!("invalid close status code {}", status));
                        return;
                    }
                    body = &self.ctrl[2..];
                    if std::str::from_utf8(body).is_err() {
                        // RFC 6455: a close body must be valid UTF-8.
                        status = CLOSE_INVALID_UTF8;
                        body = b"invalid utf8 body in close frame";
                    }
                }
                // Go always answers a close frame; with no status
                // received the echo has an empty payload.
                let mut p = Vec::with_capacity(2 + body.len());
                if status != CLOSE_NO_STATUS {
                    p.extend_from_slice(&status.to_be_bytes());
                    p.extend_from_slice(body);
                }
                out.push(build_frame(OP_CLOSE, &p));
                self.stopped = true;
            }
            OP_PING => {
                let p = std::mem::take(&mut self.ctrl);
                out.push(build_frame(OP_PONG, &p));
            }
            _ => {} // PONG: nothing to do (Go parity).
        }
    }
}

// ---------------------------------------------------------------------------
// Stream adapter
// ---------------------------------------------------------------------------

/// Close status/body the session hints for the shutdown-time close frame
/// (Go's wsEnqueueCloseMessage ClosedState mapping). Defaults to
/// `{1000, "Client Closed"}`.
pub struct WsCloseHint {
    status: AtomicU16,
    body: Mutex<String>,
}

impl WsCloseHint {
    pub fn new() -> Arc<Self> {
        Arc::new(WsCloseHint {
            status: AtomicU16::new(CLOSE_NORMAL),
            body: Mutex::new("Client Closed".to_string()),
        })
    }
    pub fn set(&self, status: u16, body: &str) {
        self.status.store(status, Ordering::Relaxed);
        *self.body.lock().unwrap() = body.to_string();
    }
    pub fn get(&self) -> (u16, String) {
        (
            self.status.load(Ordering::Relaxed),
            self.body.lock().unwrap().clone(),
        )
    }
}

/// Wraps a post-handshake stream so the ordinary NATS client session can
/// run over websocket frames: `AsyncRead` yields deframed (unmasked)
/// payload bytes, `AsyncWrite` frames staged bytes into binary messages.
/// Control frames seen on the read side are answered through the write
/// side (flushed eagerly, and always ahead of pending data — Go's
/// wsCollapsePtoNB puts queued control frames first).
pub struct WsStream<S> {
    inner: S,
    defr: Deframer,
    rx: BytesMut,
    scratch: Vec<u8>,
    /// Framed control responses waiting for the write side.
    outbox: Vec<Bytes>,
    /// Framed bytes waiting to hit the socket.
    tx: BytesMut,
    /// The current poll_write buffer is already framed into `tx`.
    staged: bool,
    stage_len: usize,
    close_sent: bool,
    eof: bool,
    browser: bool,
    hint: Arc<WsCloseHint>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    pub fn new(inner: S, browser: bool, mask_read: bool, hint: Arc<WsCloseHint>) -> Self {
        WsStream {
            inner,
            defr: Deframer::new(mask_read),
            rx: BytesMut::new(),
            scratch: vec![0u8; 16 * 1024],
            outbox: Vec::new(),
            tx: BytesMut::new(),
            staged: false,
            stage_len: 0,
            close_sent: false,
            eof: false,
            browser,
            hint,
        }
    }

    /// Move queued control frames to the FRONT of tx (Go's ordering) and
    /// flush what we can.
    fn drive_outbox(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if !self.outbox.is_empty() {
            let mut front = BytesMut::new();
            for f in self.outbox.drain(..) {
                front.extend_from_slice(&f);
            }
            if !self.tx.is_empty() {
                front.extend_from_slice(&self.tx);
            }
            self.tx = front;
        }
        self.drive_flush(cx)
    }

    fn drive_flush(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while !self.tx.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "websocket write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    fn stage_data(&mut self, data: &[u8]) {
        if self.browser && data.len() > BROWSER_FRAME_SIZE {
            // Go's mfs path: each <=4096-byte chunk becomes its own
            // complete (FIN) binary frame.
            for chunk in data.chunks(BROWSER_FRAME_SIZE) {
                frame_into(&mut self.tx, OP_BIN, chunk);
            }
        } else {
            frame_into(&mut self.tx, OP_BIN, data);
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let me = self.get_mut();
        loop {
            if !me.rx.is_empty() {
                let n = std::cmp::min(buf.remaining(), me.rx.len());
                buf.put_slice(&me.rx.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if me.eof {
                return Poll::Ready(Ok(())); // 0 bytes filled = EOF
            }
            let mut rb = ReadBuf::new(&mut me.scratch);
            match Pin::new(&mut me.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        // TCP EOF without a close frame (Go: read error →
                        // closeConnection); the teardown still sends our
                        // close frame on shutdown if the socket allows.
                        me.eof = true;
                        continue;
                    }
                    // borrow split: defr vs rx/outbox are distinct fields
                    let consumed = {
                        let defr = &mut me.defr;
                        let rx = &mut me.rx;
                        let out = &mut me.outbox;
                        defr.feed(&me.scratch[..n], rx, out)
                    };
                    let _ = consumed;
                    if me.defr.stopped() {
                        me.eof = true;
                        me.close_sent = true;
                    }
                    // Answer control frames immediately (Go: flushSignal
                    // after wsEnqueueControlMessage).
                    if !me.outbox.is_empty() || !me.tx.is_empty() {
                        let _ = me.drive_outbox(cx);
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let me = self.get_mut();
        if !me.staged {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let _ = me.drive_outbox(cx); // control frames precede data (Go)
            me.stage_data(buf);
            me.staged = true;
            me.stage_len = buf.len();
        }
        match me.drive_flush(cx) {
            Poll::Ready(Ok(())) => {
                me.staged = false;
                let n = me.stage_len;
                me.stage_len = 0;
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => {
                me.staged = false;
                me.stage_len = 0;
                Poll::Ready(Err(e))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let me = self.get_mut();
        me.drive_outbox(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let me = self.get_mut();
        if !me.close_sent {
            let (status, body) = me.hint.get();
            me.tx.extend_from_slice(&build_close(status, &body));
            me.close_sent = true;
        }
        match me.drive_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut me.inner).poll_shutdown(cx),
            Poll::Ready(Err(_)) => Poll::Ready(Ok(())), // socket already gone
            Poll::Pending => Poll::Pending,
        }
    }
}

// ---------------------------------------------------------------------------
// Listener
// ---------------------------------------------------------------------------

/// Whether websocket connections run inside TLS (Go: a websocket TLS
/// config wins even when no_tls is set — no_tls only PERMITS plain).
pub fn ws_tls_enabled(server: &Server) -> bool {
    server.opts.websocket_port != 0 && server.tls_acceptor.is_some()
}

/// Perform the handshake on an accepted connection. `Ok(None)`: the
/// connection is done (an HTTP error response was written, or the socket
/// broke during the handshake).
async fn ws_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    server: &Server,
    stream: &mut S,
) -> std::io::Result<Option<(WsParams, WsKind)>> {
    let (req, extra) = match read_http_request(stream).await {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!(error = %e, "websocket handshake: no valid HTTP request");
            return Ok(None);
        }
    };
    match validate_upgrade(&req, &extra, server.opts.mqtt_listen.is_some()) {
        Err(HttpError {
            status,
            reason,
            silent,
        }) => {
            tracing::debug!(%reason, status, silent, "websocket handshake rejected");
            if !silent {
                let _ = stream.write_all(&http_error_response(status)).await;
                let _ = stream.flush().await;
            }
            // silent: Go closes the hijacked conn without a response.
            Ok(None)
        }
        Ok((params, kind)) => {
            let resp = switching_protocols_response(&params.accept, !params.mask_read);
            stream.write_all(&resp).await?;
            stream.flush().await?;
            Ok(Some((params, kind)))
        }
    }
}

/// Accept-loop body for one connection (TLS variant: the handshake runs
/// inside the tunnel, like Go's tls.NewListener wrapping).
pub(crate) async fn accept_ws<S>(
    server: Arc<Server>,
    mut stream: S,
    cid: u64,
    addr: std::net::SocketAddr,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match ws_handshake(&server, &mut stream).await {
        Ok(Some((params, WsKind::Client))) => {
            let hint = WsCloseHint::new();
            let ws = WsStream::new(stream, params.browser, params.mask_read, Arc::clone(&hint));
            crate::client::run_ws_session(server, ws, cid, addr, hint).await;
        }
        Ok(Some((_, kind))) => {
            // leafnode/mqtt over websocket: the upgrade completed (Go
            // parity for the unsupported-leaf case) but we do not run
            // those protocols inside frames — close (documented).
            tracing::debug!(?kind, "websocket kind not supported, closing");
        }
        Ok(None) => {}
        Err(e) => tracing::debug!(error = %e, "websocket handshake I/O error"),
    }
}

/// Start the websocket listener (Go: startWebsocketServer). Binds and
/// spawns the accept loop, returning immediately (like the other
/// subsystem `start` functions).
pub async fn start(server: Arc<Server>) -> anyhow::Result<()> {
    let port = server.opts.websocket_port;
    let addr = format!("{}:{}", server.opts.host, port);
    let listener = TcpListener::bind(&addr)
        .await
        .with_context(|| format!("failed to bind websocket address {}", addr))?;
    if ws_tls_enabled(&server) {
        tracing::info!(%addr, "Listening for websocket clients on wss://{}", addr);
        let acceptor = server
            .tls_acceptor
            .clone()
            .context("websocket TLS acceptor missing")?;
        tokio::spawn(async move {
            loop {
                let (stream, peer) = match listener.accept().await {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::debug!(error = %e, "websocket accept failed");
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);
                let cid = server.next_client_id();
                let srv = Arc::clone(&server);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    match acceptor.accept(stream).await {
                        Ok(tls) => accept_ws(srv, tls, cid, peer).await,
                        Err(e) => tracing::debug!(error = %e, "websocket TLS handshake failed"),
                    }
                });
            }
        });
    } else {
        // Go logs this warning verbatim for a plain websocket listener.
        tracing::warn!("Websocket not configured with TLS. DO NOT USE IN PRODUCTION!");
        tracing::info!(%addr, "Listening for websocket clients on ws://{}", addr);
        tokio::spawn(async move {
            loop {
                let (stream, peer) = match listener.accept().await {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::debug!(error = %e, "websocket accept failed");
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);
                let cid = server.next_client_id();
                let srv = Arc::clone(&server);
                tokio::spawn(async move {
                    accept_ws(srv, stream, cid, peer).await;
                });
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masked_frame(opcode: u8, fin: bool, payload: &[u8], key: [u8; 4]) -> Vec<u8> {
        let mut f = Vec::new();
        f.push((if fin { FIN } else { 0 }) | opcode);
        let l = payload.len();
        f.push(MASK | if l <= 125 { l as u8 } else { 126 });
        if l > 125 {
            f.extend_from_slice(&(l as u16).to_be_bytes());
        }
        f.extend_from_slice(&key);
        for (i, b) in payload.iter().enumerate() {
            f.push(b ^ key[i & 3]);
        }
        f
    }

    #[test]
    fn accept_key_rfc_vector() {
        // RFC 6455 section 1.3 worked example.
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn frame_headers_sizes() {
        let mut b = BytesMut::new();
        frame_into(&mut b, OP_BIN, &[0u8; 10]);
        assert_eq!(&b[..2], &[FIN | OP_BIN, 10]);
        b.clear();
        frame_into(&mut b, OP_BIN, &[0u8; 1000]);
        assert_eq!(&b[..4], &[FIN | OP_BIN, 126, 0x03, 0xE8]);
        b.clear();
        frame_into(&mut b, OP_BIN, &[0u8; 70000]);
        assert_eq!(b[0], FIN | OP_BIN);
        assert_eq!(b[1], 127);
        assert_eq!(u64::from_be_bytes(b[2..10].try_into().unwrap()), 70000);
    }

    #[test]
    fn close_message_truncation() {
        let long = "x".repeat(200);
        let f = build_close(CLOSE_PROTOCOL_ERROR, &long);
        // 2 header + 2 status + 120 body + 3 dots, 125 > 125? total
        // payload = 125 -> header uses the 126 extended form? No: 2+123
        // = 125 payload bytes fits the 7-bit form exactly.
        assert_eq!(f[0], FIN | OP_CLOSE);
        assert_eq!(f[1], 125);
        assert_eq!(&f[f.len() - 3..], b"...");
    }

    fn feed_all(defr: &mut Deframer, data: &[u8]) -> (BytesMut, Vec<Bytes>) {
        let mut rx = BytesMut::new();
        let mut out = Vec::new();
        defr.feed(data, &mut rx, &mut out);
        (rx, out)
    }

    #[test]
    fn deframe_masked_binary() {
        let mut d = Deframer::new(true);
        let f = masked_frame(OP_BIN, true, b"PING\r\n", [1, 2, 3, 4]);
        let (rx, out) = feed_all(&mut d, &f);
        assert_eq!(&rx[..], b"PING\r\n");
        assert!(out.is_empty() && !d.stopped());
    }

    #[test]
    fn deframe_unmasked_rejected() {
        let mut d = Deframer::new(true);
        // Server-style (unmasked) frame arriving from the client.
        let f = build_frame(OP_BIN, b"PING\r\n");
        let (_, out) = feed_all(&mut d, &f);
        assert!(d.stopped());
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0],
            build_close(CLOSE_PROTOCOL_ERROR, "mask bit missing")
        );
    }

    #[test]
    fn deframe_no_masking_negotiated() {
        let mut d = Deframer::new(false);
        let f = build_frame(OP_BIN, b"PING\r\n");
        let (rx, _) = feed_all(&mut d, &f);
        assert_eq!(&rx[..], b"PING\r\n");
    }

    #[test]
    fn deframe_fragmented_message_streams() {
        let mut d = Deframer::new(true);
        let f1 = masked_frame(OP_BIN, false, b"PUB a ", [9, 9, 9, 9]);
        let f2 = masked_frame(OP_CONT, true, b"3\r\nxyz\r\n", [1, 1, 1, 1]);
        let (rx, _) = feed_all(&mut d, &f1);
        assert_eq!(&rx[..], b"PUB a ");
        let (rx2, _) = feed_all(&mut d, &f2);
        assert_eq!(&rx2[..], b"3\r\nxyz\r\n");
        assert!(!d.stopped());
    }

    #[test]
    fn deframe_new_message_before_final_rejected() {
        let mut d = Deframer::new(true);
        let f1 = masked_frame(OP_BIN, false, b"part", [2, 2, 2, 2]);
        let f2 = masked_frame(OP_BIN, true, b"next", [2, 2, 2, 2]);
        let mut both = f1;
        both.extend_from_slice(&f2);
        let (_, out) = feed_all(&mut d, &both);
        assert!(d.stopped());
        assert_eq!(
            out[0],
            build_close(
                CLOSE_PROTOCOL_ERROR,
                "new message started before final frame for previous message was received"
            )
        );
    }

    #[test]
    fn deframe_ping_pongs_and_close_echoes() {
        let mut d = Deframer::new(true);
        let f = masked_frame(OP_PING, true, b"12345", [7, 7, 7, 7]);
        let (_, out) = feed_all(&mut d, &f);
        assert_eq!(out, vec![build_frame(OP_PONG, b"12345")]);
        // Close with status + body echoes verbatim and stops the stream.
        let mut body = Vec::new();
        body.extend_from_slice(&1000u16.to_be_bytes());
        body.extend_from_slice(b"bye");
        let f = masked_frame(OP_CLOSE, true, &body, [3, 3, 3, 3]);
        let (_, out) = feed_all(&mut d, &f);
        assert!(d.stopped());
        assert_eq!(out, vec![build_frame(OP_CLOSE, &body)]);
    }

    #[test]
    fn deframe_close_no_status_echoes_empty() {
        let mut d = Deframer::new(true);
        let f = masked_frame(OP_CLOSE, true, b"", [3, 3, 3, 3]);
        let (_, out) = feed_all(&mut d, &f);
        assert!(d.stopped());
        assert_eq!(out, vec![build_frame(OP_CLOSE, b"")]);
    }

    #[test]
    fn deframe_close_one_byte_rejected() {
        let mut d = Deframer::new(true);
        let f = masked_frame(OP_CLOSE, true, b"x", [3, 3, 3, 3]);
        let (_, out) = feed_all(&mut d, &f);
        assert_eq!(
            out[0],
            build_close(CLOSE_PROTOCOL_ERROR, "close frame payload cannot be 1 byte")
        );
    }

    #[test]
    fn deframe_invalid_close_status() {
        let mut d = Deframer::new(true);
        let f = masked_frame(OP_CLOSE, true, &500u16.to_be_bytes(), [3, 3, 3, 3]);
        let (_, out) = feed_all(&mut d, &f);
        assert_eq!(
            out[0],
            build_close(CLOSE_PROTOCOL_ERROR, "invalid close status code 500")
        );
    }

    #[test]
    fn deframe_control_frame_checks() {
        // Not final.
        let mut d = Deframer::new(true);
        let f = masked_frame(OP_PING, false, b"x", [1, 2, 3, 4]);
        let (_, out) = feed_all(&mut d, &f);
        assert_eq!(
            out[0],
            build_close(
                CLOSE_PROTOCOL_ERROR,
                "control frame does not have final bit set"
            )
        );
        // Unknown opcode.
        let mut d = Deframer::new(true);
        let f = masked_frame(5, true, b"", [1, 2, 3, 4]);
        let (_, out) = feed_all(&mut d, &f);
        assert_eq!(
            out[0],
            build_close(CLOSE_PROTOCOL_ERROR, "unknown opcode 5")
        );
        // RSV2 set.
        let mut d = Deframer::new(true);
        let mut f = masked_frame(OP_BIN, true, b"hi", [1, 2, 3, 4]);
        f[0] |= 0x20;
        let (_, out) = feed_all(&mut d, &f);
        assert_eq!(
            out[0],
            build_close(CLOSE_PROTOCOL_ERROR, "RSV2 and RSV3 must be clear")
        );
        // RSV1 (compression) without negotiation.
        let mut d = Deframer::new(true);
        let mut f = masked_frame(OP_BIN, true, b"hi", [1, 2, 3, 4]);
        f[0] |= RSV1;
        let (_, out) = feed_all(&mut d, &f);
        assert_eq!(
            out[0],
            build_close(
                CLOSE_PROTOCOL_ERROR,
                "compressed frame received without negotiated permessage-deflate"
            )
        );
    }

    #[test]
    fn deframe_split_across_feeds() {
        let mut d = Deframer::new(true);
        let f = masked_frame(OP_BIN, true, b"SUB foo.bar 1\r\n", [5, 6, 7, 8]);
        let mut rx = BytesMut::new();
        let mut out = Vec::new();
        // One byte at a time — the state machine must reassemble.
        for chunk in f.chunks(1) {
            d.feed(chunk, &mut rx, &mut out);
        }
        assert_eq!(&rx[..], b"SUB foo.bar 1\r\n");
        assert!(!d.stopped());
    }

    #[test]
    fn deframe_extended_length_and_rolling_mask() {
        let mut d = Deframer::new(true);
        let payload = vec![b'z'; 1000];
        let f = masked_frame(OP_BIN, true, &payload, [0xAA, 0xBB, 0xCC, 0xDD]);
        // Feed in odd-sized chunks so the rolling mask key position is
        // exercised across boundaries.
        let mut rx = BytesMut::new();
        let mut out = Vec::new();
        for chunk in f.chunks(7) {
            d.feed(chunk, &mut rx, &mut out);
        }
        assert_eq!(rx.len(), 1000);
        assert!(rx.iter().all(|b| *b == b'z'));
    }

    fn req(headers: &[(&str, &str)]) -> HttpRequest {
        HttpRequest {
            method: "GET".to_string(),
            path: "/".to_string(),
            headers: headers
                .iter()
                .map(|(n, v)| (n.to_ascii_lowercase(), v.to_string()))
                .collect(),
        }
    }

    const GOOD: &[(&str, &str)] = &[
        ("Host", "127.0.0.1:14333"),
        ("Upgrade", "websocket"),
        ("Connection", "Upgrade"),
        ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ("Sec-WebSocket-Version", "13"),
    ];

    #[test]
    fn handshake_validation_order() {
        let (p, kind) = validate_upgrade(&req(GOOD), &[], false).unwrap();
        assert!(p.mask_read && !p.browser);
        assert_eq!(p.accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        assert_eq!(kind, WsKind::Client);

        // No-masking + browser detection.
        let mut h = GOOD.to_vec();
        h.push(("Nats-No-Masking", "true"));
        h.push(("User-Agent", "Mozilla/5.0 (X11)"));
        let (p, _) = validate_upgrade(&req(&h), &[], false).unwrap();
        assert!(!p.mask_read && p.browser);

        let mut r = req(GOOD);
        r.method = "POST".to_string();
        assert_eq!(validate_upgrade(&r, &[], false).unwrap_err().status, 405);

        let mut h = GOOD.to_vec();
        h.retain(|(n, _)| *n != "Host");
        assert_eq!(
            validate_upgrade(&req(&h), &[], false).unwrap_err().status,
            400
        );

        let mut h = GOOD.to_vec();
        h.push(("Upgrade", "h2c"));
        let r = {
            let mut r = req(&h);
            r.headers
                .retain(|(n, v)| !(n == "upgrade" && v == "websocket"));
            r
        };
        assert_eq!(validate_upgrade(&r, &[], false).unwrap_err().status, 400);

        let mut h = GOOD.to_vec();
        h.retain(|(n, _)| *n != "Sec-WebSocket-Key");
        assert_eq!(
            validate_upgrade(&req(&h), &[], false).unwrap_err().status,
            400
        );

        let mut h = GOOD.to_vec();
        h.retain(|(n, _)| *n != "Sec-WebSocket-Key");
        h.push(("Sec-WebSocket-Key", "not-base64!!"));
        assert_eq!(
            validate_upgrade(&req(&h), &[], false).unwrap_err().status,
            400
        );

        let mut h = GOOD.to_vec();
        h.retain(|(n, _)| *n != "Sec-WebSocket-Version");
        assert_eq!(
            validate_upgrade(&req(&h), &[], false).unwrap_err().status,
            400
        );

        // Pipelined data behind the request head.
        assert_eq!(
            validate_upgrade(&req(GOOD), b"SUB x 1\r\n", false)
                .unwrap_err()
                .reason,
            "client sent data before handshake is complete"
        );
    }

    #[test]
    fn handshake_paths_and_mqtt_gate() {
        let mut r = req(GOOD);
        r.path = "/leafnode".to_string();
        assert_eq!(validate_upgrade(&r, &[], false).unwrap().1, WsKind::Leaf);
        let mut r = req(GOOD);
        r.path = "/mqtt".to_string();
        let e = validate_upgrade(&r, &[], false).unwrap_err();
        assert_eq!(e.status, 404);
        assert_eq!(e.reason, "mqtt websocket endpoint not enabled");
        assert_eq!(validate_upgrade(&r, &[], true).unwrap().1, WsKind::Mqtt);
        // Query strings do not affect the suffix match.
        let mut r = req(GOOD);
        r.path = "/leafnode?jwt=x".to_string();
        assert_eq!(validate_upgrade(&r, &[], false).unwrap().1, WsKind::Leaf);
    }

    #[test]
    fn parse_request_head() {
        let raw = b"GET / HTTP/1.1\r\nHost: x:1\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-Websocket-Key: abc\r\n\r\n";
        let r = parse_http_request(&raw[..raw.len() - 4]).unwrap();
        assert_eq!(r.method, "GET");
        assert!(r.contains_token("connection", "Upgrade"));
        assert_eq!(r.get("sec-websocket-key"), Some("abc"));
    }
}
