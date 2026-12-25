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
/// Go: wsCompressThreshold — cumulative pending bytes at or below this
/// go out UNCOMPRESSED even on a compression-negotiated conn.
const COMPRESS_THRESHOLD: usize = 64;
/// Go: wsMaxMsgPayloadMultiple / wsMaxMsgPayloadLimit — the cap on the
/// accumulated COMPRESSED bytes of one message.
const MAX_MSG_PAYLOAD_MULTIPLE: u64 = 8;
const MAX_MSG_PAYLOAD_LIMIT: u64 = 64 * 1024 * 1024;
/// Go: compressLastBlock — appended to the accumulated compressed bytes
/// of a message before inflating (sync-flush trailer + empty FINAL
/// stored block), so senders that omit the final block still decode.
const COMPRESS_LAST_BLOCK: [u8; 9] = [0x00, 0x00, 0xff, 0xff, 0x01, 0x00, 0x00, 0xff, 0xff];
/// Go: wsPMCFullResponse (without the trailing CRLF handling).
const PMC_EXTENSION: &str = "permessage-deflate";
const PMC_RESPONSE_LINE: &str = "Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover; client_no_context_takeover\r\n";

const CLOSE_NORMAL: u16 = 1000;
const CLOSE_PROTOCOL_ERROR: u16 = 1002;
const CLOSE_NO_STATUS: u16 = 1005;
const CLOSE_INVALID_UTF8: u16 = 1007;
/// Go: every ws read-path error that is not io.EOF closes via
/// closedStateForErr → ReadError (wsEnqueueCloseMessage: 1001).
const CLOSE_READ_ERROR: u16 = 1001;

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
    /// permessage-deflate negotiated (server-enabled AND client-offered).
    pub compress: bool,
    /// Go: ws.nocompfrag — Safari (compressed negotiated + UA has both
    /// "Version/" and "Safari/") gets UNfragmented compressed frames.
    pub nocompfrag: bool,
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

/// A parsed allowed/ws origin: (scheme, lowercased host, port with the
/// scheme default applied — Go's wsGetHostAndPort: 443 for https, 80
/// otherwise).
pub type WsOrigin = (String, String, String);

/// Server-side configuration consulted during the upgrade (Go:
/// opts.Websocket + the mqtt listener presence).
pub struct WsHandshakeCfg<'a> {
    pub mqtt_enabled: bool,
    pub compression_enabled: bool,
    pub same_origin: bool,
    pub allowed_origins: &'a [WsOrigin],
    /// The ws listener runs inside TLS (drives the same-origin scheme).
    pub ws_tls: bool,
}

/// Go's wsUpgrade validation, in its exact order with its exact reasons.
/// `extra`: bytes the client pipelined behind the request head.
pub fn validate_upgrade(
    req: &HttpRequest,
    extra: &[u8],
    cfg: &WsHandshakeCfg,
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
    if kind == WsKind::Mqtt && !cfg.mqtt_enabled {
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
    // Point 7 — origin checks (Go: s.websocket.checkOrigin; the default
    // configuration with same_origin=false and an empty allowed list
    // accepts everything, including requests with no Origin header).
    if let Err(e) = check_origin(req, cfg) {
        return err(403, &format!("origin not allowed: {}", e));
    }
    // Compression (Go: opts.Websocket.Compression && the client offers
    // permessage-deflate — wsPMCExtensionSupport with checkPMCOnly: the
    // mere presence of the extension token suffices, its parameters are
    // ignored; the server answers with its own fixed ones).
    let compress = cfg.compression_enabled && pmc_offered(req);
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
    let ua = req.get("user-agent").unwrap_or("");
    let browser = ua.starts_with("Mozilla/");
    // Go: Safari (both markers) never gets fragmented COMPRESSED frames.
    let nocompfrag = compress && ua.contains("Version/") && ua.contains("Safari/");
    Ok((
        WsParams {
            mask_read: !no_masking,
            browser,
            compress,
            nocompfrag,
            accept: accept_key(key),
        },
        kind,
    ))
}

/// Go's wsPMCExtensionSupport(checkPMCOnly=true): the extension token
/// appears in any Sec-WebSocket-Extensions header line (comma-separated
/// extensions, semicolon-separated parameters, all case-insensitive).
fn pmc_offered(req: &HttpRequest) -> bool {
    req.headers
        .iter()
        .filter(|(n, _)| n == "sec-websocket-extensions")
        .flat_map(|(_, v)| v.split(','))
        .flat_map(|ext| ext.split(';'))
        .any(|p| {
            p.trim_matches(|c| c == ' ' || c == '\t')
                .eq_ignore_ascii_case(PMC_EXTENSION)
        })
}

/// Go's srvWebsocket.checkOrigin. Defaults (same_origin=false, empty
/// allowed list) accept everything; a MISSING Origin header is always
/// accepted (RFC 6455 §1.6: non-browser clients need no origin model).
/// Failures carry Go's exact reason strings ("not same origin" / "not
/// in the allowed list") — they are logged; the wire shows only the 403.
fn check_origin(req: &HttpRequest, cfg: &WsHandshakeCfg) -> Result<(), String> {
    if !cfg.same_origin && cfg.allowed_origins.is_empty() {
        return Ok(());
    }
    let origin = req
        .get("origin")
        .or_else(|| req.get("sec-websocket-origin"))
        .unwrap_or("");
    if origin.is_empty() {
        return Ok(());
    }
    let (oscheme, ohost, oport) =
        parse_origin(origin).ok_or_else(|| format!("parse {}", origin))?;
    if cfg.same_origin {
        // Compare against the request's Host header with the listener's
        // scheme (Go: r.TLS decides http vs https).
        let (rh, rp) = split_host_port(req.get("host").unwrap_or(""), cfg.ws_tls);
        let rs = if cfg.ws_tls { "https" } else { "http" };
        if ohost != rh || oport != rp || !oscheme.eq_ignore_ascii_case(rs) {
            return Err("not same origin".to_string());
        }
        // Go continues into the allowed-list check after same-origin
        // success (both can be configured).
    }
    if !cfg.allowed_origins.is_empty() {
        let allowed = cfg
            .allowed_origins
            .iter()
            .any(|(s, h, p)| *h == ohost && s.eq_ignore_ascii_case(&oscheme) && *p == oport);
        if !allowed {
            return Err("not in the allowed list".to_string());
        }
    }
    Ok(())
}

/// Parse an absolute http/https URL into (scheme, lowercased host,
/// port-with-scheme-default) — Go's url.ParseRequestURI +
/// wsGetHostAndPort. Path/query/fragment are ignored (Go compares
/// u.Host only).
pub fn parse_origin(origin: &str) -> Option<WsOrigin> {
    let (scheme, rest) = origin.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let hostport = rest.split(['/', '?', '#']).next().unwrap_or("");
    if hostport.is_empty() {
        return None;
    }
    let (h, p) = split_host_port(hostport, scheme == "https");
    Some((scheme, h, p))
}

/// Go's wsGetHostAndPort: split "host[:port]" with the scheme-based
/// default port (tls → 443, else 80) and a lowercased host. IPv6
/// literals keep their brackets on both sides of every comparison, so
/// the normalization stays internally consistent.
pub fn split_host_port(hp: &str, tls: bool) -> (String, String) {
    let default = || {
        (
            hp.to_ascii_lowercase(),
            if tls { "443" } else { "80" }.to_string(),
        )
    };
    if hp.contains(']') {
        // IPv6 literal: the port follows the closing bracket, if any.
        return match hp.rsplit_once(':') {
            Some((h, p)) if h.ends_with(']') => (h.to_ascii_lowercase(), p.to_string()),
            _ => default(),
        };
    }
    match hp.rsplit_once(':') {
        Some((h, p)) => (h.to_ascii_lowercase(), p.to_string()),
        None => default(),
    }
}

/// Go's wsSetOriginOptions parsing with validateWebsocketOptions' exact
/// startup errors: every entry must be an absolute http/https URL with
/// a host.
pub fn parse_allowed_origins(list: &[String]) -> Result<Vec<WsOrigin>, String> {
    let mut out = Vec::with_capacity(list.len());
    for ao in list {
        match parse_origin(ao) {
            Some((scheme, host, port)) if !host.is_empty() => {
                out.push((scheme, host, port));
            }
            Some(_) => {
                return Err(format!(
                    "unable to parse allowed origin {:?}: host is required",
                    ao
                ))
            }
            None => {
                return Err(format!(
                    "unable to parse allowed origin {:?}: allowed origins must be absolute URLs with http or https scheme",
                    ao
                ))
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Dialer side (B35: ws:// / wss:// leafnode remotes — Go's
// leafNodeSolicitWSConnection)
// ---------------------------------------------------------------------------

/// Go: wsPMCReqHeaderValue — the extension offer a dialing leaf sends
/// when its remote has websocket compression enabled.
pub const PMC_REQUEST_VALUE: &str =
    "permessage-deflate; server_no_context_takeover; client_no_context_takeover";

/// A fresh random masking key (Go: crypto/rand per frame).
fn rand_mask_key() -> [u8; 4] {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut k = [0u8; 4];
    let _ = SystemRandom::new().fill(&mut k);
    k
}

/// Client-side frame: like wsFillFrameHeader with useMasking=true — the
/// mask bit, a fresh random key, and the payload XORed with it.
pub fn frame_masked_into(out: &mut BytesMut, fin: bool, rsv1: bool, opcode: u8, payload: &[u8]) {
    let key = rand_mask_key();
    let mut b0 = opcode;
    if fin {
        b0 |= FIN;
    }
    if rsv1 {
        b0 |= RSV1;
    }
    out.put_u8(b0);
    let l = payload.len();
    if l <= 125 {
        out.put_u8(MASK | l as u8);
    } else if l < 65536 {
        out.put_u8(MASK | 126);
        out.put_u16(l as u16);
    } else {
        out.put_u8(MASK | 127);
        out.put_u64(l as u64);
    }
    out.put_slice(&key);
    for (i, b) in payload.iter().enumerate() {
        out.put_u8(b ^ key[i & 3]);
    }
}

pub fn build_frame_masked(opcode: u8, payload: &[u8]) -> Bytes {
    let mut b = BytesMut::with_capacity(payload.len() + 14);
    frame_masked_into(&mut b, true, false, opcode, payload);
    b.freeze()
}

/// Read an HTTP RESPONSE head (up to the blank line); returns the head
/// bytes and anything pipelined behind it (Go slurps the bufio
/// remainder into the read loop as preBuf).
async fn read_response_head<R: AsyncRead + Unpin>(
    rd: &mut R,
) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return Ok((buf[..end].to_vec(), buf[end + 4..].to_vec()));
        }
        if buf.len() >= MAX_HANDSHAKE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP response head too large",
            ));
        }
        let n = rd.read(&mut tmp).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed during websocket handshake",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Go's wsPMCExtensionSupport(checkPMCOnly=false): (extension present,
/// BOTH no-context-takeover parameters present).
fn pmc_response_support(lines: &[&str]) -> (bool, bool) {
    for line in lines {
        for ext in line.split(',') {
            let params: Vec<&str> = ext
                .split(';')
                .map(|p| p.trim_matches(|c| c == ' ' || c == '\t'))
                .collect();
            if params
                .first()
                .is_some_and(|p| p.eq_ignore_ascii_case(PMC_EXTENSION))
            {
                let snc = params[1..]
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case("server_no_context_takeover"));
                let cnc = params[1..]
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case("client_no_context_takeover"));
                return (true, snc && cnc);
            }
        }
    }
    (false, false)
}

/// Negotiated dialer parameters.
pub struct WsDialResult {
    pub compress: bool,
    /// False only when we offered Nats-No-Masking and the server echoed
    /// it (Go: otherwise "need to mask our writes as any client would").
    pub mask_write: bool,
    /// Bytes the server pipelined behind the 101 (Go's preBuf).
    pub pre: Vec<u8>,
}

/// Go's leafNodeSolicitWSConnection: send the upgrade request (random
/// 16-byte base64 key, `/leafnode`-style path, optional PMC offer and
/// Nats-No-Masking) and validate the response EXACTLY like Go: 101 +
/// Upgrade/Connection headers (EqualFold) + accept-key match, else
/// "invalid websocket connection"; compression offered but absent →
/// silently disabled, present without both no-context-takeover params →
/// "compression negotiation error".
pub async fn dial_ws<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    path: &str,
    offer_compress: bool,
    offer_no_masking: bool,
) -> Result<WsDialResult, String> {
    use base64::Engine;
    use ring::rand::{SecureRandom, SystemRandom};
    let mut kb = [0u8; 16];
    SystemRandom::new()
        .fill(&mut kb)
        .map_err(|_| "challenge key generation failed".to_string())?;
    let key = base64::engine::general_purpose::STANDARD.encode(kb);
    let mut req = format!(
        "GET {} HTTP/1.1\r\n\
         Host: {}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {}\r\n\
         Sec-WebSocket-Version: 13\r\n",
        path, host, key
    );
    if offer_compress {
        req.push_str(&format!(
            "Sec-WebSocket-Extensions: {}\r\n",
            PMC_REQUEST_VALUE
        ));
    }
    if offer_no_masking {
        req.push_str("Nats-No-Masking: true\r\n");
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("cannot send websocket handshake: {}", e))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("cannot flush websocket handshake: {}", e))?;
    let (head, pre) = read_response_head(stream)
        .await
        .map_err(|e| format!("websocket handshake response: {}", e))?;
    let head = String::from_utf8_lossy(&head).to_string();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let code = status_line.split(' ').nth(1).unwrap_or("");
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if let Some((n, v)) = line.split_once(':') {
            headers.push((n.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    let get = |n: &str| {
        headers
            .iter()
            .find(|(k, _)| k == n)
            .map(|(_, v)| v.as_str())
    };
    if code != "101"
        || !get("upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        || !get("connection").is_some_and(|v| v.eq_ignore_ascii_case("upgrade"))
        || get("sec-websocket-accept") != Some(accept_key(&key).as_str())
    {
        return Err("invalid websocket connection".to_string());
    }
    let mut compress = false;
    if offer_compress {
        let ext_lines: Vec<&str> = headers
            .iter()
            .filter(|(n, _)| n == "sec-websocket-extensions")
            .map(|(_, v)| v.as_str())
            .collect();
        let (srv, noctx) = pmc_response_support(&ext_lines);
        if !srv {
            compress = false; // server declined — Go disables silently
        } else if !noctx {
            return Err("compression negotiation error".to_string());
        } else {
            compress = true;
        }
    }
    let mask_write = !(offer_no_masking && get("nats-no-masking") == Some("true"));
    Ok(WsDialResult {
        compress,
        mask_write,
        pre,
    })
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
pub fn switching_protocols_response(
    accept: &str,
    compress: bool,
    no_masking: bool,
    mqtt_subprotocol: bool,
) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n",
        accept
    );
    // Go's wsUpgrade append order: accept → PMC → no-masking → mqtt
    // subprotocol → custom headers.
    if compress {
        r.push_str(PMC_RESPONSE_LINE);
    }
    if no_masking {
        r.push_str("Nats-No-Masking: true\r\n");
    }
    if mqtt_subprotocol {
        // Go: wsMQTTSecProto — exact header spelling ("Websocket").
        r.push_str("Sec-Websocket-Protocol: mqtt\r\n");
    }
    r.push_str("\r\n");
    r.into_bytes()
}

// ---------------------------------------------------------------------------
// Frame codec
// ---------------------------------------------------------------------------

/// Append a server frame header + payload (never masked — Go's
/// wsFillFrameHeader with useMasking=false).
pub fn frame_into(out: &mut BytesMut, opcode: u8, payload: &[u8]) {
    frame_full_into(out, true, false, opcode, payload);
}

/// Full header control: FIN / RSV1 (compressed) / opcode — Go's
/// wsFillFrameHeader server-side shapes (compressed first frames carry
/// RSV1; browser-fragmented compressed messages continue with opcode 0
/// and no RSV1).
pub fn frame_full_into(out: &mut BytesMut, fin: bool, rsv1: bool, opcode: u8, payload: &[u8]) {
    let mut b0 = opcode;
    if fin {
        b0 |= FIN;
    }
    if rsv1 {
        b0 |= RSV1;
    }
    out.put_u8(b0);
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

/// Go's compression side: flate BestSpeed (level 1), sync-flush, then
/// the 4-byte trailer (00 00 ff ff) removed — permessage-deflate with
/// no context takeover (a fresh compressor per batch, like Go's
/// cp.Reset(nil) after every flush).
pub fn deflate_sync(data: &[u8]) -> Option<Vec<u8>> {
    use flate2::{Compress, Compression, FlushCompress, Status};
    // Raw deflate (no zlib header), level 1 = Go's flate.BestSpeed.
    let mut c = Compress::new(Compression::new(1), false);
    let mut out = Vec::with_capacity(data.len() + data.len() / 100 + 128);
    loop {
        let start = c.total_in() as usize;
        let status = c
            .compress_vec(&data[start..], &mut out, FlushCompress::Sync)
            .ok()?;
        let end = c.total_in() as usize;
        if end >= data.len() {
            break;
        }
        if matches!(status, Status::BufError) && end == start {
            // compress_vec only uses the Vec's SPARE capacity — grow and
            // retry (each Sync flush emits a legal empty stored block,
            // so continuing the stream is decodable by any peer).
            out.reserve(out.len().max(4096));
        }
    }
    if out.ends_with(&[0x00, 0x00, 0xff, 0xff]) {
        out.truncate(out.len() - 4);
    }
    Some(out)
}

/// Go's wsDecompressAndParse side: append compressLastBlock, inflate
/// (raw), and cap the DECOMPRESSED size at max_payload (Go's
/// LimitedReader(mpay+1) + total>mpay → ErrMaxPayload → ReadError).
pub fn inflate_capped(compressed: &[u8], max_payload: usize) -> Result<Vec<u8>, &'static str> {
    use std::io::Read;
    let mut data = Vec::with_capacity(compressed.len() + COMPRESS_LAST_BLOCK.len());
    data.extend_from_slice(compressed);
    data.extend_from_slice(&COMPRESS_LAST_BLOCK);
    let mut d = flate2::bufread::DeflateDecoder::new(&data[..]);
    let mut out = Vec::new();
    let mut t = (&mut d).take(max_payload as u64 + 1);
    t.read_to_end(&mut out).map_err(|_| "inflate failed")?;
    if out.len() > max_payload {
        return Err("decompressed size exceeds max_payload");
    }
    Ok(out)
}

/// Go's wsMaxMessageSize: cap on the accumulated COMPRESSED bytes of
/// one message.
pub fn ws_max_message_size(max_payload: usize) -> u64 {
    let mp = if max_payload == 0 {
        1024 * 1024
    } else {
        max_payload
    } as u64;
    std::cmp::min(mp * MAX_MSG_PAYLOAD_MULTIPLE, MAX_MSG_PAYLOAD_LIMIT)
}

/// Go's wsCreateCloseMessage: 2-byte status + body, with the body
/// truncated to 120 bytes + "..." when it would exceed the control-frame
/// payload limit.
/// Go's wsCreateCloseMessage body: 2-byte status + text, truncated to
/// 120 bytes + "..." when it would exceed the control-frame limit.
fn close_payload(status: u16, body: &str) -> Vec<u8> {
    let mut body = body.as_bytes();
    let mut tmp;
    if body.len() > (MAX_CTRL_PAYLOAD - 2) as usize {
        tmp = Vec::with_capacity(123);
        tmp.extend_from_slice(&body[..(MAX_CTRL_PAYLOAD - 5) as usize]);
        tmp.extend_from_slice(b"...");
        body = &tmp;
    }
    let mut p = Vec::with_capacity(2 + body.len());
    p.extend_from_slice(&status.to_be_bytes());
    p.extend_from_slice(body);
    p
}

pub fn build_close(status: u16, body: &str) -> Bytes {
    build_frame(OP_CLOSE, &close_payload(status, body))
}

/// The same close frame with client-side masking (Go's
/// wsEnqueueControlMessageLocked honors ws.maskwrite).
pub fn build_close_masked(status: u16, body: &str) -> Bytes {
    build_frame_masked(OP_CLOSE, &close_payload(status, body))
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
    /// permessage-deflate was negotiated on this conn.
    compress_negotiated: bool,
    /// Server max_payload — the decompressed-size cap (Go's
    /// wsDecompressAndParse LimitedReader).
    mpay: usize,
    /// Go's r.fc: the CURRENT message is compressed (RSV1 on its first
    /// frame).
    fc: bool,
    /// Accumulated compressed bytes of the in-progress message (Go's
    /// r.cbufs — compressed messages must be complete before inflate).
    cbuf: Vec<u8>,
    /// B35: dialer side masks the control frames it emits (Go's
    /// ws.maskwrite on a solicited ws leaf conn).
    mask_write: bool,
}

impl Deframer {
    pub fn new(mask: bool, compress_negotiated: bool, max_payload: usize) -> Self {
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
            compress_negotiated,
            mpay: max_payload,
            fc: false,
            cbuf: Vec::new(),
            mask_write: false,
        }
    }

    /// Dialer mode: emitted control frames are masked.
    pub fn with_mask_write(mut self, mask_write: bool) -> Self {
        self.mask_write = mask_write;
        self
    }

    fn build_ctrl(&self, opcode: u8, payload: &[u8]) -> Bytes {
        if self.mask_write {
            build_frame_masked(opcode, payload)
        } else {
            build_frame(opcode, payload)
        }
    }

    fn build_close_frame(&self, status: u16, msg: &str) -> Bytes {
        if self.mask_write {
            build_close_masked(status, msg)
        } else {
            build_close(status, msg)
        }
    }

    pub fn stopped(&self) -> bool {
        self.stopped
    }

    fn fatal(&mut self, out: &mut Vec<Bytes>, msg: &str) {
        self.fatal_status(out, CLOSE_PROTOCOL_ERROR, msg);
    }

    /// Fatal with an explicit close status: frame-level protocol errors
    /// are {1002, msg} (Go's wsHandleProtocolError); read-path failures
    /// (compressed-size / inflate errors → ErrMaxPayload etc.) close via
    /// closedStateForErr → {1001, "Read Error"}.
    fn fatal_status(&mut self, out: &mut Vec<Bytes>, status: u16, msg: &str) {
        out.push(self.build_close_frame(status, msg));
        self.stopped = true;
    }

    /// Complete a data frame that just hit rem==0: when it was the
    /// message's FINAL frame and the message is compressed, inflate the
    /// accumulated bytes into `rx` (Go: handle(b, fc, final) →
    /// wsDecompressAndParse). Returns false when a limit was hit (fatal
    /// already enqueued).
    fn finish_message(&mut self, rx: &mut BytesMut, out: &mut Vec<Bytes>) -> bool {
        if self.fin && self.fc {
            match inflate_capped(&self.cbuf, self.mpay) {
                Ok(b) => rx.extend_from_slice(&b),
                Err(_) => {
                    self.fatal_status(out, CLOSE_READ_ERROR, "Read Error");
                    return false;
                }
            }
            self.cbuf.clear();
            self.fc = false;
        }
        true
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
                        if !self.finish_message(rx, out) {
                            break;
                        }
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
                    if self.rsv1 && !self.compress_negotiated {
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
                            // Go's r.fc: the message is compressed when
                            // its FIRST frame carries RSV1.
                            self.fc = self.rsv1;
                            self.rem = rem7;
                            self.state = self.len_state(rem7);
                        }
                        OP_CONT => {
                            // The compressed bit is only valid on the
                            // first frame (Go: `r.ff || compressed` →
                            // "invalid continuation frame"); ff must be
                            // false (a message is in progress).
                            if self.ff || self.rsv1 {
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
                    if self.fc {
                        // Compressed message: accumulate (capped at
                        // Go's wsMaxMessageSize) — inflate happens when
                        // the final frame completes.
                        let cap = ws_max_message_size(self.mpay) as usize;
                        if self.cbuf.len() + n > cap {
                            self.fatal_status(out, CLOSE_READ_ERROR, "Read Error");
                            break;
                        }
                        if self.mask {
                            for k in 0..n {
                                self.cbuf
                                    .push(data[i + k] ^ self.mkey[(self.mkpos + k) & 3]);
                            }
                            self.mkpos = (self.mkpos + n) & 3;
                        } else {
                            self.cbuf.extend_from_slice(&data[i..i + n]);
                        }
                    } else if self.mask {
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
                        if !self.finish_message(rx, out) {
                            break;
                        }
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
                out.push(self.build_ctrl(OP_CLOSE, &p));
                self.stopped = true;
            }
            OP_PING => {
                let p = std::mem::take(&mut self.ctrl);
                out.push(self.build_ctrl(OP_PONG, &p));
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
    /// permessage-deflate negotiated — outbound batches over the
    /// threshold go out compressed (Go: ws.compress).
    compress: bool,
    /// Safari: compressed frames are NOT fragmented (Go: ws.nocompfrag).
    nocompfrag: bool,
    /// B35 dialer side: every emitted frame is masked with a fresh
    /// random key (Go: ws.maskwrite on solicited ws leaf conns).
    mask_write: bool,
    /// Bytes the peer pipelined behind the handshake 101 (Go's preBuf)
    /// — fed through the deframer before any inner reads.
    pre: Vec<u8>,
    hint: Arc<WsCloseHint>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    pub fn new(inner: S, params: &WsParams, max_payload: usize, hint: Arc<WsCloseHint>) -> Self {
        WsStream {
            inner,
            defr: Deframer::new(params.mask_read, params.compress, max_payload),
            rx: BytesMut::new(),
            scratch: vec![0u8; 16 * 1024],
            outbox: Vec::new(),
            tx: BytesMut::new(),
            staged: false,
            stage_len: 0,
            close_sent: false,
            eof: false,
            browser: params.browser,
            compress: params.compress,
            nocompfrag: params.nocompfrag,
            mask_write: false,
            pre: Vec::new(),
            hint,
        }
    }

    /// B35: dialer-side stream (ws leaf remote). The peer (hub) never
    /// masks, so the deframer runs unmasked; OUR frames are masked
    /// unless Nats-No-Masking was negotiated AND echoed. `pre` carries
    /// bytes pipelined behind the 101.
    pub fn new_client(
        inner: S,
        compress: bool,
        mask_write: bool,
        max_payload: usize,
        pre: Vec<u8>,
        hint: Arc<WsCloseHint>,
    ) -> Self {
        WsStream {
            inner,
            defr: Deframer::new(false, compress, max_payload).with_mask_write(mask_write),
            rx: BytesMut::new(),
            scratch: vec![0u8; 16 * 1024],
            outbox: Vec::new(),
            tx: BytesMut::new(),
            staged: false,
            stage_len: 0,
            close_sent: false,
            eof: false,
            browser: false,
            compress,
            nocompfrag: false,
            mask_write,
            pre,
            hint,
        }
    }

    /// Emit one frame with this side's masking mode.
    fn frame_out(&mut self, fin: bool, rsv1: bool, opcode: u8, payload: &[u8]) {
        if self.mask_write {
            frame_masked_into(&mut self.tx, fin, rsv1, opcode, payload);
        } else {
            frame_full_into(&mut self.tx, fin, rsv1, opcode, payload);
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
        // Go's wsCollapsePtoNB: with compression negotiated, batches
        // over the threshold go out as ONE RSV1 frame (or, for browser
        // conns, as first+continuation fragments of the compressed
        // bytes); small batches stay uncompressed.
        if self.compress && data.len() > COMPRESS_THRESHOLD {
            if let Some(c) = deflate_sync(data) {
                if self.browser && !self.nocompfrag && c.len() > BROWSER_FRAME_SIZE {
                    let n = c.len();
                    let mut off = 0usize;
                    let mut first = true;
                    while off < n {
                        let end = std::cmp::min(off + BROWSER_FRAME_SIZE, n);
                        let fin = end == n;
                        self.frame_out(
                            fin,
                            first, // RSV1 only on the first frame
                            if first { OP_BIN } else { OP_CONT },
                            &c[off..end],
                        );
                        off = end;
                        first = false;
                    }
                } else {
                    self.frame_out(true, true, OP_BIN, &c);
                }
                return;
            }
            // Compression failure: fall through to the uncompressed path.
        }
        if self.browser && data.len() > BROWSER_FRAME_SIZE {
            // Go's mfs path: each <=4096-byte chunk becomes its own
            // complete (FIN) binary frame.
            for chunk in data.chunks(BROWSER_FRAME_SIZE) {
                self.frame_out(true, false, OP_BIN, chunk);
            }
        } else {
            self.frame_out(true, false, OP_BIN, data);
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
            // B35: bytes pipelined behind the dialer's 101 (Go's preBuf)
            // go through the deframer before any inner reads.
            if !me.pre.is_empty() {
                let chunk = std::mem::take(&mut me.pre);
                {
                    let defr = &mut me.defr;
                    let rx = &mut me.rx;
                    let out = &mut me.outbox;
                    defr.feed(&chunk, rx, out);
                }
                if me.defr.stopped() {
                    me.eof = true;
                    me.close_sent = true;
                }
                if !me.outbox.is_empty() || !me.tx.is_empty() {
                    let _ = me.drive_outbox(cx);
                }
                continue;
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
            let frame = if me.mask_write {
                build_close_masked(status, &body)
            } else {
                build_close(status, &body)
            };
            me.tx.extend_from_slice(&frame);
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
    let cfg = WsHandshakeCfg {
        mqtt_enabled: server.opts.mqtt_listen.is_some(),
        compression_enabled: server.opts.websocket_compression,
        same_origin: server.opts.websocket_same_origin,
        allowed_origins: server.ws_allowed_origins(),
        ws_tls: ws_tls_enabled(server),
    };
    match validate_upgrade(&req, &extra, &cfg) {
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
            let resp = switching_protocols_response(
                &params.accept,
                params.compress,
                !params.mask_read,
                kind == WsKind::Mqtt,
            );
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
        Ok(Some((params, kind))) => {
            let hint = WsCloseHint::new();
            // Negotiated permessage-deflate flag — the leaf hub side needs
            // it to suppress `compression` in its INFO (Go: never layer s2
            // on top of ws compression).
            let ws_compress = params.compress;
            let ws = WsStream::new(stream, &params, server.opts.max_payload, Arc::clone(&hint));
            match kind {
                WsKind::Client => crate::client::run_ws_session(server, ws, cid, addr, hint).await,
                // Go: wsUpgrade kind MQTT → createMQTTClient over the ws
                // wrapper (the /mqtt path 404s during the handshake when
                // MQTT is disabled — validate_upgrade mirrors that).
                WsKind::Mqtt => {
                    if let Err(e) = crate::mqtt::handle_conn(server, ws).await {
                        tracing::debug!(error = %e, "mqtt-over-websocket closed");
                    }
                }
                // Go: kind LEAF → createLeafNode when leafnodes are
                // configured; otherwise the upgraded conn is closed
                // silently ("Not configured to accept leaf node
                // connections").
                WsKind::Leaf => {
                    if server.opts.leaf_listen.is_some() {
                        if let Err(e) =
                            crate::leaf::handle_leaf_accept_ws(server, ws, addr, ws_compress).await
                        {
                            tracing::debug!(error = %e, "leafnode-over-websocket closed");
                        }
                    } else {
                        tracing::debug!("Not configured to accept leaf node connections");
                    }
                }
            }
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
        let mut d = Deframer::new(true, false, 1024 * 1024);
        let f = masked_frame(OP_BIN, true, b"PING\r\n", [1, 2, 3, 4]);
        let (rx, out) = feed_all(&mut d, &f);
        assert_eq!(&rx[..], b"PING\r\n");
        assert!(out.is_empty() && !d.stopped());
    }

    #[test]
    fn deframe_unmasked_rejected() {
        let mut d = Deframer::new(true, false, 1024 * 1024);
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
        let mut d = Deframer::new(false, false, 1024 * 1024);
        let f = build_frame(OP_BIN, b"PING\r\n");
        let (rx, _) = feed_all(&mut d, &f);
        assert_eq!(&rx[..], b"PING\r\n");
    }

    #[test]
    fn deframe_fragmented_message_streams() {
        let mut d = Deframer::new(true, false, 1024 * 1024);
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
        let mut d = Deframer::new(true, false, 1024 * 1024);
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
        let mut d = Deframer::new(true, false, 1024 * 1024);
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
        let mut d = Deframer::new(true, false, 1024 * 1024);
        let f = masked_frame(OP_CLOSE, true, b"", [3, 3, 3, 3]);
        let (_, out) = feed_all(&mut d, &f);
        assert!(d.stopped());
        assert_eq!(out, vec![build_frame(OP_CLOSE, b"")]);
    }

    #[test]
    fn deframe_close_one_byte_rejected() {
        let mut d = Deframer::new(true, false, 1024 * 1024);
        let f = masked_frame(OP_CLOSE, true, b"x", [3, 3, 3, 3]);
        let (_, out) = feed_all(&mut d, &f);
        assert_eq!(
            out[0],
            build_close(CLOSE_PROTOCOL_ERROR, "close frame payload cannot be 1 byte")
        );
    }

    #[test]
    fn deframe_invalid_close_status() {
        let mut d = Deframer::new(true, false, 1024 * 1024);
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
        let mut d = Deframer::new(true, false, 1024 * 1024);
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
        let mut d = Deframer::new(true, false, 1024 * 1024);
        let f = masked_frame(5, true, b"", [1, 2, 3, 4]);
        let (_, out) = feed_all(&mut d, &f);
        assert_eq!(
            out[0],
            build_close(CLOSE_PROTOCOL_ERROR, "unknown opcode 5")
        );
        // RSV2 set.
        let mut d = Deframer::new(true, false, 1024 * 1024);
        let mut f = masked_frame(OP_BIN, true, b"hi", [1, 2, 3, 4]);
        f[0] |= 0x20;
        let (_, out) = feed_all(&mut d, &f);
        assert_eq!(
            out[0],
            build_close(CLOSE_PROTOCOL_ERROR, "RSV2 and RSV3 must be clear")
        );
        // RSV1 (compression) without negotiation.
        let mut d = Deframer::new(true, false, 1024 * 1024);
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
        let mut d = Deframer::new(true, false, 1024 * 1024);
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
        let mut d = Deframer::new(true, false, 1024 * 1024);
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
        let (p, kind) = validate_upgrade(&req(GOOD), &[], &tcfg(false, false)).unwrap();
        assert!(p.mask_read && !p.browser);
        assert_eq!(p.accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        assert_eq!(kind, WsKind::Client);

        // No-masking + browser detection.
        let mut h = GOOD.to_vec();
        h.push(("Nats-No-Masking", "true"));
        h.push(("User-Agent", "Mozilla/5.0 (X11)"));
        let (p, _) = validate_upgrade(&req(&h), &[], &tcfg(false, false)).unwrap();
        assert!(!p.mask_read && p.browser);

        let mut r = req(GOOD);
        r.method = "POST".to_string();
        assert_eq!(
            validate_upgrade(&r, &[], &tcfg(false, false))
                .unwrap_err()
                .status,
            405
        );

        let mut h = GOOD.to_vec();
        h.retain(|(n, _)| *n != "Host");
        assert_eq!(
            validate_upgrade(&req(&h), &[], &tcfg(false, false))
                .unwrap_err()
                .status,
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
        assert_eq!(
            validate_upgrade(&r, &[], &tcfg(false, false))
                .unwrap_err()
                .status,
            400
        );

        let mut h = GOOD.to_vec();
        h.retain(|(n, _)| *n != "Sec-WebSocket-Key");
        assert_eq!(
            validate_upgrade(&req(&h), &[], &tcfg(false, false))
                .unwrap_err()
                .status,
            400
        );

        let mut h = GOOD.to_vec();
        h.retain(|(n, _)| *n != "Sec-WebSocket-Key");
        h.push(("Sec-WebSocket-Key", "not-base64!!"));
        assert_eq!(
            validate_upgrade(&req(&h), &[], &tcfg(false, false))
                .unwrap_err()
                .status,
            400
        );

        let mut h = GOOD.to_vec();
        h.retain(|(n, _)| *n != "Sec-WebSocket-Version");
        assert_eq!(
            validate_upgrade(&req(&h), &[], &tcfg(false, false))
                .unwrap_err()
                .status,
            400
        );

        // Pipelined data behind the request head.
        assert_eq!(
            validate_upgrade(&req(GOOD), b"SUB x 1\r\n", &tcfg(false, false))
                .unwrap_err()
                .reason,
            "client sent data before handshake is complete"
        );
    }

    #[test]
    fn handshake_paths_and_mqtt_gate() {
        let mut r = req(GOOD);
        r.path = "/leafnode".to_string();
        assert_eq!(
            validate_upgrade(&r, &[], &tcfg(false, false)).unwrap().1,
            WsKind::Leaf
        );
        let mut r = req(GOOD);
        r.path = "/mqtt".to_string();
        let e = validate_upgrade(&r, &[], &tcfg(false, false)).unwrap_err();
        assert_eq!(e.status, 404);
        assert_eq!(e.reason, "mqtt websocket endpoint not enabled");
        assert_eq!(
            validate_upgrade(&r, &[], &tcfg(true, false)).unwrap().1,
            WsKind::Mqtt
        );
        // Query strings do not affect the suffix match.
        let mut r = req(GOOD);
        r.path = "/leafnode?jwt=x".to_string();
        assert_eq!(
            validate_upgrade(&r, &[], &tcfg(false, false)).unwrap().1,
            WsKind::Leaf
        );
    }

    #[test]
    fn parse_request_head() {
        let raw = b"GET / HTTP/1.1\r\nHost: x:1\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-Websocket-Key: abc\r\n\r\n";
        let r = parse_http_request(&raw[..raw.len() - 4]).unwrap();
        assert_eq!(r.method, "GET");
        assert!(r.contains_token("connection", "Upgrade"));
        assert_eq!(r.get("sec-websocket-key"), Some("abc"));
    }

    /// Default test handshake config (no origin restrictions).
    fn tcfg(mqtt: bool, compression: bool) -> WsHandshakeCfg<'static> {
        WsHandshakeCfg {
            mqtt_enabled: mqtt,
            compression_enabled: compression,
            same_origin: false,
            allowed_origins: &[],
            ws_tls: false,
        }
    }

    #[test]
    fn origin_default_accepts_everything() {
        // No restrictions: any origin (or none) passes — Go's default.
        let mut h = GOOD.to_vec();
        h.push(("Origin", "http://evil.example:1234"));
        assert!(validate_upgrade(&req(&h), &[], &tcfg(false, false)).is_ok());
        assert!(validate_upgrade(&req(GOOD), &[], &tcfg(false, false)).is_ok());
    }

    #[test]
    fn origin_same_origin_rule() {
        let mut cfg = tcfg(false, false);
        cfg.same_origin = true;
        // Request Host is 127.0.0.1:14333 (see req()); listener plain
        // (ws_tls=false → scheme must be http, default port 80 rules).
        let mut h = GOOD.to_vec();
        h.push(("Origin", "http://127.0.0.1:14333"));
        assert!(validate_upgrade(&req(&h), &[], &cfg).is_ok());
        // Missing Origin → accepted (RFC 6455 non-browser rule).
        assert!(validate_upgrade(&req(GOOD), &[], &cfg).is_ok());
        // Wrong port / scheme / host → 403 with Go's reason.
        let mut h = GOOD.to_vec();
        h.push(("Origin", "http://127.0.0.1:9999"));
        let e = validate_upgrade(&req(&h), &[], &cfg).unwrap_err();
        assert_eq!(e.status, 403);
        assert_eq!(e.reason, "origin not allowed: not same origin");
        let mut h = GOOD.to_vec();
        h.push(("Origin", "https://127.0.0.1:14333"));
        assert_eq!(
            validate_upgrade(&req(&h), &[], &cfg).unwrap_err().reason,
            "origin not allowed: not same origin"
        );
    }

    #[test]
    fn origin_allowed_list_rule() {
        let allowed = parse_allowed_origins(&[
            "http://ok.example".to_string(),
            "https://secure.example:8443".to_string(),
        ])
        .unwrap();
        assert_eq!(
            allowed[0],
            ("http".into(), "ok.example".into(), "80".into())
        );
        assert_eq!(
            allowed[1],
            ("https".into(), "secure.example".into(), "8443".into())
        );
        let cfg = WsHandshakeCfg {
            mqtt_enabled: false,
            compression_enabled: false,
            same_origin: false,
            allowed_origins: &allowed,
            ws_tls: false,
        };
        let mut h = GOOD.to_vec();
        h.push(("Origin", "http://ok.example"));
        assert!(validate_upgrade(&req(&h), &[], &cfg).is_ok());
        // Port defaults must match (http://ok.example:80 ok, :81 not).
        let mut h = GOOD.to_vec();
        h.push(("Origin", "http://ok.example:80"));
        assert!(validate_upgrade(&req(&h), &[], &cfg).is_ok());
        let mut h = GOOD.to_vec();
        h.push(("Origin", "http://ok.example:81"));
        let e = validate_upgrade(&req(&h), &[], &cfg).unwrap_err();
        assert_eq!(e.status, 403);
        assert_eq!(e.reason, "origin not allowed: not in the allowed list");
        // Sec-Websocket-Origin fallback header is honored.
        let mut h = GOOD.to_vec();
        h.push(("Sec-Websocket-Origin", "https://secure.example:8443"));
        assert!(validate_upgrade(&req(&h), &[], &cfg).is_ok());
    }

    #[test]
    fn origin_config_validation_errors() {
        // Go's validateWebsocketOptions exact startup strings.
        let e = parse_allowed_origins(&["ftp://x".to_string()]).unwrap_err();
        assert_eq!(
            e,
            "unable to parse allowed origin \"ftp://x\": allowed origins must be absolute URLs with http or https scheme"
        );
        let e = parse_allowed_origins(&["not a url".to_string()]).unwrap_err();
        assert!(e.starts_with("unable to parse allowed origin"), "{}", e);
    }

    // ------------------------------------------------------------------
    // B31: permessage-deflate
    // ------------------------------------------------------------------

    fn masked_frame_rsv(
        opcode: u8,
        fin: bool,
        rsv1: bool,
        payload: &[u8],
        key: [u8; 4],
    ) -> Vec<u8> {
        let mut f = Vec::new();
        f.push((if fin { FIN } else { 0 }) | (if rsv1 { RSV1 } else { 0 }) | opcode);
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
    fn compression_negotiation() {
        // Server disabled → never negotiated, even when offered.
        let mut h = GOOD.to_vec();
        h.push((
            "Sec-WebSocket-Extensions",
            "permessage-deflate; client_max_window_bits",
        ));
        let (p, _) = validate_upgrade(&req(&h), &[], &tcfg(false, false)).unwrap();
        assert!(!p.compress);
        // Server enabled + client offers (params ignored, Go's
        // checkPMCOnly) → negotiated; Safari flag combo detected.
        let (p, _) = validate_upgrade(&req(&h), &[], &tcfg(false, true)).unwrap();
        assert!(p.compress && !p.nocompfrag);
        // Server enabled but client does NOT offer → not negotiated.
        let (p, _) = validate_upgrade(&req(GOOD), &[], &tcfg(false, true)).unwrap();
        assert!(!p.compress);
        // The 101 response carries Go's exact extension line.
        let resp =
            String::from_utf8(switching_protocols_response("acc", true, false, false)).unwrap();
        assert!(resp.contains(PMC_RESPONSE_LINE.trim_end()), "{}", resp);
        let resp =
            String::from_utf8(switching_protocols_response("acc", false, false, false)).unwrap();
        assert!(!resp.contains("Sec-WebSocket-Extensions"), "{}", resp);
        // Safari: compress + Version/ + Safari/ → nocompfrag.
        let mut h2 = h.clone();
        h2.push((
            "User-Agent",
            "Mozilla/5.0 (Macintosh) Version/17.0 Safari/605.1.15",
        ));
        let (p, _) = validate_upgrade(&req(&h2), &[], &tcfg(false, true)).unwrap();
        assert!(p.compress && p.browser && p.nocompfrag);
    }

    #[test]
    fn deflate_inflate_roundtrip() {
        let data = b"CONNECT {\"verbose\":false}\r\nSUB foo.bar 1\r\nPING\r\n".repeat(4);
        let c = deflate_sync(&data).unwrap();
        assert!(c.len() < data.len(), "should compress: {}", c.len());
        assert!(!c.ends_with(&[0x00, 0x00, 0xff, 0xff]), "trailer stripped");
        let back = inflate_capped(&c, 1024 * 1024).unwrap();
        assert_eq!(back, data);
    }

    #[test]
    fn inflate_cap_enforced() {
        let data = vec![b'A'; 1000];
        let c = deflate_sync(&data).unwrap();
        assert!(inflate_capped(&c, 999).is_err());
        assert!(inflate_capped(&c, 1000).is_ok());
    }

    #[test]
    fn deframe_compressed_message() {
        let payload = b"PUB sz.comp 5\r\nhello\r\nPING\r\n".repeat(6);
        let c = deflate_sync(&payload).unwrap();
        let f = masked_frame_rsv(OP_BIN, true, true, &c, [4, 3, 2, 1]);
        let mut d = Deframer::new(true, true, 1024 * 1024);
        let (rx, out) = feed_all(&mut d, &f);
        assert_eq!(&rx[..], &payload[..]);
        assert!(out.is_empty() && !d.stopped());
    }

    #[test]
    fn deframe_compressed_fragmented() {
        let payload = b"SUB some.subject 1\r\nPING\r\n".repeat(8);
        let c = deflate_sync(&payload).unwrap();
        let mid = c.len() / 2;
        let f1 = masked_frame_rsv(OP_BIN, false, true, &c[..mid], [1, 2, 3, 4]);
        let f2 = masked_frame_rsv(OP_CONT, true, false, &c[mid..], [5, 6, 7, 8]);
        let mut d = Deframer::new(true, true, 1024 * 1024);
        let mut rx = BytesMut::new();
        let mut out = Vec::new();
        d.feed(&f1, &mut rx, &mut out);
        assert!(rx.is_empty(), "inflate waits for the final frame");
        d.feed(&f2, &mut rx, &mut out);
        assert_eq!(&rx[..], &payload[..]);
        assert!(!d.stopped());
    }

    #[test]
    fn deframe_compressed_over_mpay_closes_1001() {
        // Decompressed size exceeds max_payload → Go: ErrMaxPayload →
        // closedStateForErr → {1001, "Read Error"}.
        let payload = vec![b'B'; 500];
        let c = deflate_sync(&payload).unwrap();
        let f = masked_frame_rsv(OP_BIN, true, true, &c, [9, 9, 9, 9]);
        let mut d = Deframer::new(true, true, 100);
        let (_, out) = feed_all(&mut d, &f);
        assert!(d.stopped());
        assert_eq!(out[0], build_close(CLOSE_READ_ERROR, "Read Error"));
    }

    #[test]
    fn deframe_rsv1_on_continuation_rejected() {
        let c = deflate_sync(b"some compressed bytes here").unwrap();
        let mid = c.len() / 2;
        let f1 = masked_frame_rsv(OP_BIN, false, true, &c[..mid], [1, 1, 1, 1]);
        let f2 = masked_frame_rsv(OP_CONT, true, true, &c[mid..], [2, 2, 2, 2]);
        let mut d = Deframer::new(true, true, 1024 * 1024);
        let mut both = f1;
        both.extend_from_slice(&f2);
        let (_, out) = feed_all(&mut d, &both);
        assert!(d.stopped());
        assert_eq!(
            out[0],
            build_close(CLOSE_PROTOCOL_ERROR, "invalid continuation frame")
        );
    }

    #[test]
    fn ws_max_message_size_cap() {
        assert_eq!(ws_max_message_size(1024 * 1024), 8 * 1024 * 1024);
        assert_eq!(ws_max_message_size(16 * 1024 * 1024), MAX_MSG_PAYLOAD_LIMIT);
    }

    /// Parse server-shaped (unmasked) frames out of a raw byte stream.
    fn parse_frames(raw: &[u8]) -> Vec<(bool, bool, u8, Vec<u8>)> {
        let mut out = Vec::new();
        let mut i = 0;
        while i + 2 <= raw.len() {
            let b0 = raw[i];
            let b1 = raw[i + 1];
            let fin = b0 & FIN != 0;
            let rsv1 = b0 & RSV1 != 0;
            let op = b0 & 0x0F;
            let mut len = (b1 & 0x7F) as usize;
            let mut hdr = 2;
            if len == 126 {
                len = u16::from_be_bytes([raw[i + 2], raw[i + 3]]) as usize;
                hdr = 4;
            } else if len == 127 {
                len = u64::from_be_bytes(raw[i + 2..i + 10].try_into().unwrap()) as usize;
                hdr = 10;
            }
            if i + hdr + len > raw.len() {
                break;
            }
            out.push((fin, rsv1, op, raw[i + hdr..i + hdr + len].to_vec()));
            i += hdr + len;
        }
        out
    }

    fn ws_params(browser: bool, compress: bool) -> WsParams {
        WsParams {
            mask_read: true,
            browser,
            compress,
            nocompfrag: false,
            accept: String::new(),
        }
    }

    #[tokio::test]
    async fn ws_stream_compresses_large_batches_only() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (a, mut b) = tokio::io::duplex(256 * 1024);
        let mut ws = WsStream::new(a, &ws_params(false, true), 1024 * 1024, WsCloseHint::new());
        // Small batch (<= threshold) stays UNCOMPRESSED (Go's
        // wsCompressThreshold branch).
        let small = vec![b'x'; 30];
        ws.write_all(&small).await.unwrap();
        // Large batch goes out as ONE RSV1 binary frame.
        let big = b"MSG subject sid payload\r\n".repeat(20);
        ws.write_all(&big).await.unwrap();
        ws.flush().await.unwrap();
        let mut raw = vec![0u8; 64 * 1024];
        let n = b.read(&mut raw).await.unwrap();
        let frames = parse_frames(&raw[..n]);
        assert_eq!(
            frames.len(),
            2,
            "{:?}",
            frames.iter().map(|f| f.2).collect::<Vec<_>>()
        );
        assert!(!frames[0].1 && frames[0].2 == OP_BIN && frames[0].3 == small);
        assert!(
            frames[1].0 && frames[1].1 && frames[1].2 == OP_BIN,
            "big frame must be FIN+RSV1+BIN"
        );
        let back = inflate_capped(&frames[1].3, 1024 * 1024).unwrap();
        assert_eq!(back, big);
    }

    #[tokio::test]
    async fn ws_stream_browser_compressed_fragmentation() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (a, mut b) = tokio::io::duplex(512 * 1024);
        let mut ws = WsStream::new(
            a,
            &ws_params(true, true),
            8 * 1024 * 1024,
            WsCloseHint::new(),
        );
        // Incompressible data → the compressed form still exceeds 4096
        // → Go's compressed mfs path: BIN+RSV1 first, continuation
        // frames after, FIN on the last.
        let mut data = vec![0u8; 20 * 1024];
        let mut s = 12345u32;
        for byte in data.iter_mut() {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            *byte = (s >> 24) as u8;
        }
        ws.write_all(&data).await.unwrap();
        ws.flush().await.unwrap();
        let mut raw = vec![0u8; 128 * 1024];
        let mut filled = 0;
        while filled < raw.len() {
            match b.read(&mut raw[filled..]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => filled += n,
            }
            if parse_frames(&raw[..filled]).iter().any(|f| f.0) {
                // saw a FIN frame — check if the stream is complete by
                // trying a nonblocking-ish extra read with a short poll
                break;
            }
        }
        let frames = parse_frames(&raw[..filled]);
        assert!(
            frames.len() >= 3,
            "expected fragmented frames, got {}",
            frames.len()
        );
        assert!(frames[0].1 && frames[0].2 == OP_BIN, "first: BIN+RSV1");
        assert!(!frames[0].0, "first fragment must not be FIN");
        for f in &frames[1..] {
            assert!(!f.1 && f.2 == OP_CONT, "middle frames: CONT, no RSV1");
            assert!(f.3.len() <= BROWSER_FRAME_SIZE);
        }
        assert!(frames.last().unwrap().0, "last fragment carries FIN");
        // Reassemble + inflate.
        let mut c = Vec::new();
        for f in &frames {
            c.extend_from_slice(&f.3);
        }
        assert_eq!(inflate_capped(&c, 8 * 1024 * 1024).unwrap(), data);
    }
}
