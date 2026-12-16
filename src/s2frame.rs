//! S2/Snappy stream framing (B8) — the compression layer Go's leafnode
//! (and route) connections use.
//!
//! Wire format (klauspost/compress s2, byte-compatible with the Snappy
//! framing format):
//! - Stream identifier chunk first: `0xff 0x06 0x00 0x00` + body, where
//!   the body is `"S2sTwO"` (s2 native) or `"sNaPpY"` (snappy); readers
//!   MUST accept both, this writer emits the snappy magic.
//! - Data chunks: `[u8 type][u24 LE length]` where length covers the
//!   4-byte masked CRC-32C (Castagnoli) of the UNCOMPRESSED block plus
//!   the block bytes. Type `0x00` = snappy-compressed block, `0x01` =
//!   raw block. Mask: `((crc >> 15) | (crc << 17)) + 0xa282ead8`.
//! - Chunk types `0x02..=0x7f` are reserved-unskippable (corrupt
//!   stream); `0x80..=0xfe` (incl. `0x99` s2 index and `0xfe` padding)
//!   are skipped — exactly the Go s2 reader's tolerance.
//!
//! Compression levels: Go maps s2_uncompressed / s2_fast / s2_better /
//! s2_best onto s2 writer options. Levels are per-direction and the
//! decoder is level-agnostic, so this implementation emits raw chunks
//! for `s2_uncompressed` and `snap` (snappy "fast"-class) blocks for
//! every compressed mode — a documented simplification: better/best
//! ratios are not pursued, interop is unaffected.

use std::io;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Maximum uncompressed block this writer emits (snappy framing cap).
const MAX_BLOCK: usize = 64 * 1024;
/// s2's maxBlockSize (4 MiB) + CRC — anything larger is corrupt.
const MAX_CHUNK_PAYLOAD: usize = 4 * 1024 * 1024 + 4;

const CHUNK_COMPRESSED: u8 = 0x00;
const CHUNK_UNCOMPRESSED: u8 = 0x01;
const CHUNK_IDENTIFIER: u8 = 0xff;
const MAGIC_S2: &[u8; 6] = b"S2sTwO";
const MAGIC_SNAPPY: &[u8; 6] = b"sNaPpY";

/// Compression level for the send direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// Emit raw (uncompressed) chunks — Go's `s2_uncompressed`.
    Uncompressed,
    /// snappy fast-class blocks — Go's `s2_fast` (and our mapping for
    /// `s2_better`/`s2_best`/`s2_auto`-resolved levels).
    Fast,
}

// ---------------------------------------------------------------------------
// Mode negotiation (Go parity: server.go selectCompressionMode & friends;
// shared by leafnode and route compression). Modes are asymmetric: each
// side picks the level for its SEND direction; the decoder is
// level-agnostic, so mismatched levels interoperate.
// ---------------------------------------------------------------------------

/// Go: needsCompression — the mode asks for negotiation.
pub fn needs_compression(m: &str) -> bool {
    !m.is_empty() && m != "off" && m != "not supported"
}

/// Go: selectCompressionMode. `scm` is our configured mode (not off /
/// not-supported), `rcm` what the peer announced in its INFO. None =
/// no compression; Err = unknown remote mode (Go closes the connection).
pub fn select_compression_mode(scm: &str, rcm: &str) -> Result<Option<String>, String> {
    if rcm.is_empty() || rcm == "not supported" {
        return Ok(None);
    }
    match rcm {
        "off" => Ok(None),
        "accept" => {
            if scm == "accept" {
                Ok(None)
            } else {
                Ok(Some(scm.to_string()))
            }
        }
        "s2_auto" | "s2_uncompressed" | "s2_fast" | "s2_better" | "s2_best" => {
            if scm == "accept" {
                // Adopt their mode; auto peers fall back to fast (Go parity).
                Ok(Some(if rcm == "s2_auto" {
                    "s2_fast".to_string()
                } else {
                    rcm.to_string()
                }))
            } else {
                Ok(Some(scm.to_string()))
            }
        }
        other => Err(format!("unsupported compression mode {:?}", other)),
    }
}

/// Go: selectS2AutoModeBasedOnRTT with the default thresholds, where RTT
/// is computeRTT(connStart) — the time elapsed since the connection was
/// established (Go uses exactly that as its RTT estimate).
pub fn resolve_auto(mode: &str, rtt: std::time::Duration) -> String {
    if mode != "s2_auto" {
        return mode.to_string();
    }
    if rtt <= std::time::Duration::from_millis(10) {
        "s2_uncompressed".to_string()
    } else if rtt <= std::time::Duration::from_millis(50) {
        "s2_fast".to_string()
    } else if rtt <= std::time::Duration::from_millis(100) {
        "s2_better".to_string()
    } else {
        "s2_best".to_string()
    }
}

/// Go: compressionModeForInfoProtocol — an auto-configured server keeps
/// announcing "s2_auto"; otherwise the concrete selected mode.
pub fn announce_mode(configured: &str, selected: &str) -> String {
    if configured == "s2_auto" {
        "s2_auto".to_string()
    } else {
        selected.to_string()
    }
}

/// s2 writer level for a resolved mode. v1 simplification: better/best
/// emit snap (fast-class) blocks — decode is level-agnostic, so this only
/// affects our compression ratio, never interop.
pub fn level_for(mode: &str) -> Level {
    if mode == "s2_uncompressed" {
        Level::Uncompressed
    } else {
        Level::Fast
    }
}

// ---------------------------------------------------------------------------
// CRC-32C (Castagnoli), reflected table, + snappy mask
// ---------------------------------------------------------------------------

fn crc32c_table() -> &'static [u32; 256] {
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for i in 0..256u32 {
            let mut c = i;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ 0x82F6_3B78
                } else {
                    c >> 1
                };
            }
            t[i as usize] = c;
        }
        t
    })
}

pub fn crc32c(data: &[u8]) -> u32 {
    let table = crc32c_table();
    let mut crc: u32 = 0xFFFF_FFFF;
    for b in data {
        crc = (crc >> 8) ^ table[((crc ^ *b as u32) & 0xff) as usize];
    }
    !crc
}

// ---------------------------------------------------------------------------
// S2 block decoder
// ---------------------------------------------------------------------------

/// Decode one s2/snappy block: varint uncompressed length, then tagged
/// elements. The s2 format extends snappy with ONE new encoding: a copy1
/// whose 11-bit offset is zero means REPEAT — reuse the previous copy
/// offset, with length extensions for raw values 5/6/7 (+1/+2/+3 extra
/// bytes). Everything else (literals, copy1/2/4) is byte-identical to
/// snappy, whose own decoders reject the repeat form — which is why the
/// read direction cannot use the `snap` crate (the s2 README: "content
/// compressed with S2 cannot be decompressed by Snappy"). The write
/// direction keeps emitting plain snappy blocks, which s2 reads natively.
fn s2_decode_block(src: &[u8]) -> Result<Vec<u8>, String> {
    let mut s = 0usize;
    // Varint uncompressed length (LEB128, like snappy).
    let mut expected: u64 = 0;
    let mut shift = 0u32;
    loop {
        if s >= src.len() || shift > 63 {
            return Err("bad block length varint".into());
        }
        let b = src[s];
        s += 1;
        expected |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    if expected > 16 * 1024 * 1024 {
        return Err("block length too large".into());
    }
    let mut dst: Vec<u8> = Vec::with_capacity(expected as usize);
    let mut offset: usize = 0; // last copy offset (REPEAT memory)

    macro_rules! need {
        ($n:expr) => {
            if s + $n > src.len() {
                return Err("block truncated".into());
            }
        };
    }

    while s < src.len() {
        let tag = src[s];
        let length: usize;
        match tag & 0x03 {
            // Literal.
            0 => {
                let x = (tag >> 2) as usize;
                let n = if x < 60 {
                    s += 1;
                    x as u64
                } else {
                    let extra = x - 59; // 60..63 -> 1..4 bytes
                    need!(1 + extra);
                    let mut v: u64 = 0;
                    for i in 0..extra {
                        v |= (src[s + 1 + i] as u64) << (8 * i);
                    }
                    s += 1 + extra;
                    v
                };
                length = n as usize + 1;
                need!(length);
                dst.extend_from_slice(&src[s..s + length]);
                s += length;
                continue;
            }
            // Copy with 1-byte offset — plus the s2 REPEAT extension.
            1 => {
                need!(2);
                let b0 = src[s];
                let b1 = src[s + 1];
                s += 2;
                let raw = ((b0 >> 2) & 0x07) as usize;
                let toffset = (((b0 & 0xe0) as usize) << 3) | b1 as usize;
                if toffset == 0 {
                    // REPEAT: keep the previous offset; raw 5/6/7 extend
                    // the length by 1/2/3 extra bytes (each +4 on top of
                    // the shared +4 below, per the s2 decoder).
                    if offset == 0 {
                        return Err("repeat copy without prior offset".into());
                    }
                    length = match raw {
                        5 => {
                            need!(1);
                            let v = src[s] as usize;
                            s += 1;
                            v + 4
                        }
                        6 => {
                            need!(2);
                            let v = u16::from_le_bytes([src[s], src[s + 1]]) as usize;
                            s += 2;
                            v + (1 << 8)
                        }
                        7 => {
                            need!(3);
                            let v = (src[s] as usize)
                                | ((src[s + 1] as usize) << 8)
                                | ((src[s + 2] as usize) << 16);
                            s += 3;
                            v + (1 << 16)
                        }
                        l => l, // 0..4 -> +4 below (4..8)
                    } + 4;
                } else {
                    offset = toffset;
                    length = raw + 4;
                }
            }
            // Copy with 2-byte offset.
            2 => {
                need!(3);
                length = 1 + (tag >> 2) as usize;
                offset = u16::from_le_bytes([src[s + 1], src[s + 2]]) as usize;
                s += 3;
            }
            // Copy with 4-byte offset.
            _ => {
                need!(5);
                length = 1 + (tag >> 2) as usize;
                offset =
                    u32::from_le_bytes([src[s + 1], src[s + 2], src[s + 3], src[s + 4]]) as usize;
                s += 5;
            }
        }
        // Back-reference copy (overlap copies run forwards, byte by byte).
        if offset == 0 || offset > dst.len() {
            return Err("copy offset out of range".into());
        }
        if offset >= length {
            let start = dst.len() - offset;
            dst.extend_from_within(start..start + length);
        } else {
            for _ in 0..length {
                let b = dst[dst.len() - offset];
                dst.push(b);
            }
        }
    }
    if dst.len() as u64 != expected {
        return Err(format!(
            "block length mismatch: {} vs {}",
            dst.len(),
            expected
        ));
    }
    Ok(dst)
}

/// Snappy framing checksum mask (s2's `crc()`: shift/or bind tighter
/// than +, so this is ((c>>15)|(c<<17)) + magic, per the spec).
pub fn mask_crc(c: u32) -> u32 {
    c.rotate_right(15).wrapping_add(0xa282_ead8)
}

// ---------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------

/// AsyncWrite wrapper: buffers plaintext, emits framed chunks on flush.
/// The identifier chunk is written once, before the first data chunk.
pub struct S2Writer<W> {
    inner: W,
    level: Level,
    started: bool,
    /// Plaintext waiting to be encoded (filled by poll_write).
    plain: Vec<u8>,
    /// Encoded bytes waiting to reach the inner writer.
    out: Vec<u8>,
    out_pos: usize,
}

impl<W> S2Writer<W> {
    pub fn new(inner: W, level: Level) -> Self {
        Self {
            inner,
            level,
            started: false,
            plain: Vec::new(),
            out: Vec::new(),
            out_pos: 0,
        }
    }

    /// Encode all buffered plaintext into `out`.
    fn encode(&mut self) {
        if self.plain.is_empty() {
            return;
        }
        if !self.started {
            self.out
                .extend_from_slice(&[CHUNK_IDENTIFIER, 0x06, 0x00, 0x00]);
            self.out.extend_from_slice(MAGIC_SNAPPY);
            self.started = true;
        }
        let mut encoder = snap::raw::Encoder::new();
        for block in self.plain.chunks(MAX_BLOCK) {
            let (ctype, payload): (u8, Vec<u8>) = match self.level {
                Level::Uncompressed => (CHUNK_UNCOMPRESSED, block.to_vec()),
                Level::Fast => match encoder.compress_vec(block) {
                    Ok(c) if c.len() < block.len() => (CHUNK_COMPRESSED, c),
                    _ => (CHUNK_UNCOMPRESSED, block.to_vec()),
                },
            };
            let crc = mask_crc(crc32c(block));
            let len = (payload.len() + 4) as u32;
            self.out.push(ctype);
            self.out.extend_from_slice(&len.to_le_bytes()[..3]);
            self.out.extend_from_slice(&crc.to_le_bytes());
            self.out.extend_from_slice(&payload);
        }
        self.plain.clear();
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for S2Writer<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        let me = self.get_mut();
        // Drain encoded backlog first so the inner writer makes progress.
        while me.out_pos < me.out.len() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.out[me.out_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "s2 write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => me.out_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        if me.out_pos == me.out.len() {
            me.out.clear();
            me.out_pos = 0;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Accept the whole buffer; encoding happens on flush (the leaf
        // writer task flushes per frame batch, keeping latency flat).
        me.plain.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        let me = self.get_mut();
        me.encode();
        while me.out_pos < me.out.len() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.out[me.out_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "s2 write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => me.out_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        me.out.clear();
        me.out_pos = 0;
        Pin::new(&mut me.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }
        let me = self.get_mut();
        Pin::new(&mut me.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------

/// AsyncRead wrapper: parses framed chunks from the inner reader and
/// yields plaintext. The first chunk MUST be a stream identifier.
pub struct S2Reader<R> {
    inner: R,
    /// Raw compressed bytes read from inner but not yet parsed.
    raw: Vec<u8>,
    raw_pos: usize,
    /// Decoded plaintext not yet returned to the caller.
    plain: Vec<u8>,
    plain_pos: usize,
    started: bool,
    broken: bool,
    scratch: Box<[u8; 16384]>,
}

impl<R> S2Reader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            raw: Vec::with_capacity(32 * 1024),
            raw_pos: 0,
            plain: Vec::new(),
            plain_pos: 0,
            started: false,
            broken: false,
            scratch: Box::new([0u8; 16384]),
        }
    }

    /// Seed the raw buffer with bytes already read off the wire (e.g.
    /// pipelined data behind the plaintext INFO line the leaf handshake
    /// consumed before switching to compression).
    pub fn with_leftover(inner: R, leftover: Vec<u8>) -> Self {
        let mut s = Self::new(inner);
        s.raw = leftover;
        s
    }

    /// Parse one chunk from `raw[raw_pos..]`.
    /// Ok(true) = chunk consumed (maybe more), Ok(false) = need more
    /// bytes, Err = corrupt stream.
    fn decode_chunk(&mut self) -> Result<bool, String> {
        let avail = self.raw.len() - self.raw_pos;
        if avail < 4 {
            return Ok(false);
        }
        let head = &self.raw[self.raw_pos..self.raw_pos + 4];
        let ctype = head[0];
        let len = u32::from_le_bytes([head[1], head[2], head[3], 0]) as usize;
        if ctype == CHUNK_IDENTIFIER {
            if len != 6 {
                return Err("bad stream identifier length".into());
            }
            if avail < 4 + 6 {
                return Ok(false);
            }
            let body = &self.raw[self.raw_pos + 4..self.raw_pos + 10];
            if body != MAGIC_S2 && body != MAGIC_SNAPPY {
                return Err("unknown stream identifier".into());
            }
            self.started = true;
            self.raw_pos += 10;
            return Ok(true);
        }
        if !self.started {
            return Err("missing stream identifier".into());
        }
        match ctype {
            CHUNK_COMPRESSED | CHUNK_UNCOMPRESSED => {
                if !(4..=MAX_CHUNK_PAYLOAD).contains(&len) {
                    return Err("bad chunk length".into());
                }
                if avail < 4 + len {
                    return Ok(false);
                }
                let base = self.raw_pos + 4;
                let crc_bytes = [
                    self.raw[base],
                    self.raw[base + 1],
                    self.raw[base + 2],
                    self.raw[base + 3],
                ];
                let want = u32::from_le_bytes(crc_bytes);
                let payload = &self.raw[base + 4..base + len];
                if ctype == CHUNK_UNCOMPRESSED {
                    if mask_crc(crc32c(payload)) != want {
                        return Err("crc mismatch".into());
                    }
                    self.plain.extend_from_slice(payload);
                } else {
                    // s2-native block decode (accepts plain snappy blocks
                    // too — the format is a strict superset).
                    let decoded = s2_decode_block(payload)?;
                    if mask_crc(crc32c(&decoded)) != want {
                        return Err("crc mismatch".into());
                    }
                    self.plain.extend_from_slice(&decoded);
                }
                self.raw_pos = base + len;
                Ok(true)
            }
            0x02..=0x7f => Err("reserved unskippable chunk".into()),
            _ => {
                // 0x80..=0xfe: padding / s2 index / reserved skippable.
                if avail < 4 + len {
                    return Ok(false);
                }
                self.raw_pos += 4 + len;
                Ok(true)
            }
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for S2Reader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let me = self.get_mut();
        loop {
            // Serve decoded plaintext first.
            if me.plain_pos < me.plain.len() {
                let rest = &me.plain[me.plain_pos..];
                let n = rest.len().min(buf.remaining());
                buf.put_slice(&rest[..n]);
                me.plain_pos += n;
                if me.plain_pos == me.plain.len() {
                    me.plain.clear();
                    me.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if me.broken {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "s2 stream corrupt",
                )));
            }
            // Parse as many chunks as possible.
            loop {
                match me.decode_chunk() {
                    Ok(true) => continue,
                    Ok(false) => break,
                    Err(_) => {
                        me.broken = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "s2 stream corrupt",
                        )));
                    }
                }
            }
            if me.plain_pos < me.plain.len() {
                continue;
            }
            // Need more raw bytes.
            if me.raw_pos > 0 {
                me.raw.drain(..me.raw_pos);
                me.raw_pos = 0;
            }
            let mut rb = ReadBuf::new(&mut me.scratch[..]);
            match Pin::new(&mut me.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(())); // EOF
                    }
                    me.raw.extend_from_slice(&rb.filled()[..n]);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn crc32c_known_vector() {
        // RFC 3720 test vector: crc32c of 32 zero bytes... use the
        // canonical "123456789" check value 0xE3069283.
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn block_decoder_handles_snappy_blocks() {
        // Our writer emits snap (snappy) blocks; the s2 decoder is a
        // strict superset and must decode them.
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 256) as u8).collect();
        let block = snap::raw::Encoder::new().compress_vec(&data).unwrap();
        assert_eq!(s2_decode_block(&block).unwrap(), data);
    }

    #[test]
    fn block_decoder_repeat_extension() {
        // Hand-built s2 block exercising the REPEAT extension (copy1 with
        // zero offset reuses the previous offset):
        //   literal "abcdefgh" ; copy2 off=8 len=4 -> "abcd"
        //   ; repeat len=4 off=8 -> copies dst[4..8] = "efgh"
        let block: Vec<u8> = vec![
            0x10, // uncompressed length 16
            0x1c, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h', // literal 8
            0x0e, 0x08, 0x00, // copy2: len 4, offset 8
            0x01, 0x00, // copy1 REPEAT: raw len 0 -> 4, keep offset
        ];
        assert_eq!(
            String::from_utf8(s2_decode_block(&block).unwrap()).unwrap(),
            "abcdefghabcdefgh"
        );

        // Extended repeat length (raw 5: +1 extra byte; len = byte+8):
        //   literal "xy" ; copy2 off=2 len=2 ; repeat(raw5, byte=0) len=8
        //   -> "xyxy" + overlapping 8 bytes "xyxyxyxy"
        let block: Vec<u8> = vec![
            0x0c, // uncompressed length 12
            0x04, b'x', b'y', // literal 2
            0x06, 0x02, 0x00, // copy2: len 2, offset 2
            0x15, 0x00, 0x00, // copy1 REPEAT raw5: extra byte 0 -> len 8
        ];
        assert_eq!(
            String::from_utf8(s2_decode_block(&block).unwrap()).unwrap(),
            "xyxyxyxyxyxy"
        );
    }

    #[test]
    fn block_decoder_rejects_garbage() {
        assert!(s2_decode_block(&[]).is_err());
        // Repeat with no prior offset.
        let block: Vec<u8> = vec![0x04, 0x01, 0x00];
        assert!(s2_decode_block(&block).is_err());
        // Length mismatch.
        let block: Vec<u8> = vec![0x10, 0x04, b'x', b'y'];
        assert!(s2_decode_block(&block).is_err());
    }

    #[tokio::test]
    async fn roundtrip_small() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let mut w = S2Writer::new(client, Level::Fast);
        let mut r = S2Reader::new(server);
        let msg = b"LS+ $G foo.bar 1\r\n";
        let payload = msg.to_vec();
        tokio::spawn(async move {
            w.write_all(&payload).await.unwrap();
            w.flush().await.unwrap();
            // Keep the writer alive until the reader consumed everything.
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            drop(w);
        });
        let mut got = vec![0u8; msg.len()];
        r.read_exact(&mut got).await.unwrap();
        assert_eq!(got, msg);
    }

    #[tokio::test]
    async fn roundtrip_multiblock() {
        // > MAX_BLOCK forces several chunks; > 1 MiB spans widths too.
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let (client, server) = tokio::io::duplex(1024 * 1024);
        let mut w = S2Writer::new(client, Level::Fast);
        let mut r = S2Reader::new(server);
        let payload = data.clone();
        tokio::spawn(async move {
            w.write_all(&payload).await.unwrap();
            w.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            drop(w);
        });
        let mut got = vec![0u8; data.len()];
        r.read_exact(&mut got).await.unwrap();
        assert_eq!(got, data);
    }

    #[tokio::test]
    async fn roundtrip_uncompressed_level() {
        let data = b"hello uncompressed leaf".to_vec();
        let (client, server) = tokio::io::duplex(64 * 1024);
        let mut w = S2Writer::new(client, Level::Uncompressed);
        let mut r = S2Reader::new(server);
        let payload = data.clone();
        tokio::spawn(async move {
            w.write_all(&payload).await.unwrap();
            w.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            drop(w);
        });
        let mut got = vec![0u8; data.len()];
        r.read_exact(&mut got).await.unwrap();
        assert_eq!(got, data);
    }

    #[tokio::test]
    async fn accepts_s2_magic_identifier() {
        // Hand-built stream with the "S2sTwO" identifier and one raw
        // chunk, as Go's s2 writer emits it.
        let mut stream: Vec<u8> = vec![0xff, 0x06, 0x00, 0x00];
        stream.extend_from_slice(MAGIC_S2);
        let block = b"from go";
        let crc = mask_crc(crc32c(block));
        let len = (block.len() + 4) as u32;
        stream.push(CHUNK_UNCOMPRESSED);
        stream.extend_from_slice(&len.to_le_bytes()[..3]);
        stream.extend_from_slice(&crc.to_le_bytes());
        stream.extend_from_slice(block);

        let mut r = S2Reader::new(&stream[..]);
        let mut got = String::new();
        r.read_to_string(&mut got).await.unwrap();
        assert_eq!(got, "from go");
    }

    #[tokio::test]
    async fn rejects_corrupt_crc() {
        // Hand-built stream whose data chunk carries a bad CRC.
        let mut stream: Vec<u8> = vec![0xff, 0x06, 0x00, 0x00];
        stream.extend_from_slice(MAGIC_SNAPPY);
        let block = b"payload";
        let crc = mask_crc(crc32c(block)) ^ 0xdead_beef;
        let len = (block.len() + 4) as u32;
        stream.push(CHUNK_UNCOMPRESSED);
        stream.extend_from_slice(&len.to_le_bytes()[..3]);
        stream.extend_from_slice(&crc.to_le_bytes());
        stream.extend_from_slice(block);
        let mut r = S2Reader::new(&stream[..]);
        let mut out = Vec::new();
        assert!(r.read_to_end(&mut out).await.is_err());
    }

    #[test]
    fn encoder_output_parses_by_hand() {
        // Verify our emitted bytes: snappy magic identifier + one chunk
        // whose CRC validates against the uncompressed block.
        let mut w = S2Writer::new(Vec::<u8>::new(), Level::Fast);
        w.plain.extend_from_slice(b"LS+ $G a.b 1");
        w.encode();
        let out = &w.out;
        assert_eq!(&out[..4], &[0xff, 0x06, 0x00, 0x00]);
        assert_eq!(&out[4..10], MAGIC_SNAPPY);
        let ctype = out[10];
        assert!(ctype == CHUNK_COMPRESSED || ctype == CHUNK_UNCOMPRESSED);
        let len = u32::from_le_bytes([out[11], out[12], out[13], 0]) as usize;
        let crc = u32::from_le_bytes([out[14], out[15], out[16], out[17]]);
        let payload = &out[18..14 + len];
        let decoded = if ctype == CHUNK_UNCOMPRESSED {
            payload.to_vec()
        } else {
            snap::raw::Decoder::new().decompress_vec(payload).unwrap()
        };
        assert_eq!(decoded, b"LS+ $G a.b 1");
        assert_eq!(mask_crc(crc32c(&decoded)), crc);
    }
}
