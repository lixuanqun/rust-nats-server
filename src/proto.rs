//! Incremental parser for the NATS client protocol.
//!
//! Handles arbitrary stream fragmentation: an operation line or a `PUB`
//! payload may be split across reads in any way. Payloads are binary and
//! may themselves contain `\r\n` sequences, so they are framed strictly by
//! the byte count in the `PUB` header.

const MAX_LINE: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Raw JSON of the CONNECT operation.
    Connect(String),
    Sub {
        subject: String,
        queue: Option<String>,
        sid: String,
    },
    Unsub {
        sid: String,
        max_msgs: Option<u64>,
    },
    Pub {
        subject: String,
        reply: Option<String>,
        payload: Vec<u8>,
    },
    /// HPUB: headers + body. `headers` is the raw MIME-style block
    /// (starts with "NATS/1.0\r\n"); `payload` is the body.
    Hpub {
        subject: String,
        reply: Option<String>,
        headers: Vec<u8>,
        payload: Vec<u8>,
    },
    Ping,
    Pong,
}

/// Client-protocol parse errors, classified by the WIRE behavior the Go
/// server shows (verified live): `UnknownOp` sends
/// `-ERR 'Unknown Protocol Operation'` then closes (Go's parseErr label:
/// unknown ops, ops invalid for a client, a BARE pub/hpub/sub/unsub
/// without argument separator, payload-trailer mismatch); `Silent`
/// closes WITHOUT any -ERR (Go's process* arg errors `return err`
/// straight out of the parser: wrong arg count/sizes with args present);
/// `MaxPayload` and `MaxControlLine` self-close inline in Go
/// (maxPayloadViolation / overMaxControlLineLimit) after their own -ERR.
#[derive(Debug)]
pub enum ProtoError {
    UnknownOp(String),
    Silent(String),
    MaxPayload,
    MaxControlLine,
}

impl ProtoError {
    /// The -ERR text (Go-exact). `Silent` is never sent to the client —
    /// the string is for server-side logs only.
    pub fn err_msg(&self) -> String {
        match self {
            ProtoError::UnknownOp(_) => "Unknown Protocol Operation".to_string(),
            ProtoError::Silent(m) => m.clone(),
            ProtoError::MaxPayload => "Maximum Payload Violation".to_string(),
            ProtoError::MaxControlLine => "Maximum Control Line Exceeded".to_string(),
        }
    }

    /// True when Go sends NO -ERR before closing (process* errors that
    /// return straight out of the parser).
    pub fn is_silent(&self) -> bool {
        matches!(self, ProtoError::Silent(_))
    }
}

#[derive(Debug, Default)]
enum State {
    #[default]
    Op,
    Payload {
        subject: String,
        reply: Option<String>,
        total: usize,
        /// Header block length; 0 for plain PUB, >0 for HPUB.
        hdr_len: usize,
    },
    /// Consuming the trailing CRLF after a complete payload.
    Trailer { consumed: u8 },
}

enum LineAction {
    None,
    Cmd(Command),
    Payload {
        subject: String,
        reply: Option<String>,
        total: usize,
        hdr_len: usize,
    },
}

#[derive(Debug, Default)]
struct Inner {
    state: State,
    line: Vec<u8>,
    payload: Vec<u8>,
    /// B26: allocation caches (pure allocator reuse — no semantic
    /// change). `pool_strings` backs PUB/HPUB subject+reply Strings;
    /// `pool_vecs` re-arms `payload` after it is taken by a completed
    /// command. Bounded so a burst of large frames cannot pin memory.
    pool_strings: Vec<String>,
    pool_vecs: Vec<Vec<u8>>,
}

/// Cap for each parser allocation cache.
const POOL_MAX: usize = 8;

/// A String carrying `s`, reusing a pooled allocation when available.
fn pooled_string(pool: &mut Vec<String>, s: &str) -> String {
    let mut v = pool.pop().unwrap_or_default();
    v.push_str(s);
    v
}

/// Streaming protocol parser. Feed it raw bytes as they arrive.
#[derive(Debug, Default)]
pub struct Parser {
    inner: Inner,
}

/// B28: a parsed command that may BORROW from the input chunk. A
/// complete PUB/HPUB inside one contiguous chunk is handed out as slices
/// (no subject/reply Strings, no payload copy); everything else — and
/// any fragmented command — materializes as the classic owned
/// [`Command`]. Processing is identical for both shapes.
pub enum CmdView<'a> {
    Pub {
        subject: &'a str,
        reply: Option<&'a str>,
        payload: &'a [u8],
    },
    Hpub {
        subject: &'a str,
        reply: Option<&'a str>,
        headers: &'a [u8],
        payload: &'a [u8],
    },
    Owned(Command),
}

impl CmdView<'_> {
    /// Materialize a borrowed view into an owned command (wrapper API
    /// and test compatibility).
    pub fn into_owned(self) -> Command {
        match self {
            CmdView::Pub {
                subject,
                reply,
                payload,
            } => Command::Pub {
                subject: subject.to_string(),
                reply: reply.map(|s| s.to_string()),
                payload: payload.to_vec(),
            },
            CmdView::Hpub {
                subject,
                reply,
                headers,
                payload,
            } => Command::Hpub {
                subject: subject.to_string(),
                reply: reply.map(|s| s.to_string()),
                headers: headers.to_vec(),
                payload: payload.to_vec(),
            },
            CmdView::Owned(c) => c,
        }
    }
}

impl Parser {
    pub fn parse(&mut self, data: &[u8], max_payload: usize) -> Result<Vec<Command>, ProtoError> {
        Ok(self
            .inner
            .parse(data, max_payload)?
            .into_iter()
            .map(CmdView::into_owned)
            .collect())
    }

    /// Zero-copy variant of [`Parser::parse`] for the client hot path:
    /// complete PUB/HPUB commands within `data` come back as borrowed
    /// slices with no per-message allocation or payload copy.
    pub fn parse_views<'a>(
        &mut self,
        data: &'a [u8],
        max_payload: usize,
    ) -> Result<Vec<CmdView<'a>>, ProtoError> {
        self.inner.parse(data, max_payload)
    }

    /// B26: recycle the buffers of a PROCESSED Pub/Hpub command back into
    /// the parser's allocation caches (pure allocator reuse — commands
    /// are semantically unchanged). Call after the server is done with
    /// the command's data. `headers`: the HPUB header block, if any.
    pub fn recycle_pub(
        &mut self,
        subject: String,
        reply: Option<String>,
        payload: Vec<u8>,
        headers: Option<Vec<u8>>,
    ) {
        let i = &mut self.inner;
        if i.pool_strings.len() < POOL_MAX {
            let mut s = subject;
            s.clear();
            i.pool_strings.push(s);
        }
        if let Some(mut r) = reply {
            if i.pool_strings.len() < POOL_MAX {
                r.clear();
                i.pool_strings.push(r);
            }
        }
        let mut p = payload;
        p.clear();
        if p.capacity() > i.payload.capacity() {
            let old = std::mem::replace(&mut i.payload, p);
            if old.capacity() > 0 && i.pool_vecs.len() < POOL_MAX {
                i.pool_vecs.push(old);
            }
        } else if i.pool_vecs.len() < POOL_MAX {
            i.pool_vecs.push(p);
        }
        if let Some(mut h) = headers {
            h.clear();
            if h.capacity() > 0 && i.pool_vecs.len() < POOL_MAX {
                i.pool_vecs.push(h);
            }
        }
    }
}

impl Inner {
    fn parse<'a>(
        &mut self,
        data: &'a [u8],
        max_payload: usize,
    ) -> Result<Vec<CmdView<'a>>, ProtoError> {
        let mut out = Vec::new();
        let mut i = 0;
        loop {
            // A payload can already be complete without consuming new input
            // (e.g. zero-byte PUB at the end of the previous chunk).
            if let State::Payload { total, .. } = &self.state {
                if self.payload.len() >= *total {
                    let st = std::mem::take(&mut self.state);
                    if let State::Payload {
                        subject,
                        reply,
                        hdr_len,
                        ..
                    } = st
                    {
                        let buf = std::mem::take(&mut self.payload);
                        if hdr_len > 0 {
                            out.push(CmdView::Owned(Command::Hpub {
                                subject,
                                reply,
                                headers: buf[..hdr_len].to_vec(),
                                payload: buf[hdr_len..].to_vec(),
                            }));
                        } else {
                            out.push(CmdView::Owned(Command::Pub {
                                subject,
                                reply,
                                payload: buf,
                            }));
                        }
                        self.state = State::Trailer { consumed: 0 };
                        continue;
                    }
                }
            }
            if i >= data.len() {
                break;
            }
            // B28 borrowed fast path: at a command boundary with no
            // partial line, a COMPLETE PUB/HPUB inside this chunk is
            // handed out as slices of `data` — no line buffering, no
            // subject/reply Strings, no payload copy. Anything else
            // (fragmented commands, other ops, malformed lines) falls
            // through to the byte-wise state machine below, which keeps
            // its exact error behavior.
            if matches!(self.state, State::Op) && self.line.is_empty() {
                if let Some((view, advance)) = scan_pub(&data[i..], max_payload) {
                    out.push(view);
                    i += advance;
                    continue;
                }
            }
            let state = std::mem::take(&mut self.state);
            self.state = match state {
                State::Op => match data[i..].iter().position(|&b| b == b'\n') {
                    Some(pos) => {
                        self.line.extend_from_slice(&data[i..i + pos]);
                        i += pos + 1;
                        // B26: hand the line buffer to process_line and
                        // PUT IT BACK afterwards — steady-state line
                        // processing allocates nothing.
                        let mut raw = std::mem::take(&mut self.line);
                        let action = process_line(&raw, max_payload, &mut self.pool_strings);
                        raw.clear();
                        self.line = raw;
                        match action? {
                            LineAction::None => State::Op,
                            LineAction::Cmd(c) => {
                                out.push(CmdView::Owned(c));
                                State::Op
                            }
                            LineAction::Payload {
                                subject,
                                reply,
                                total,
                                hdr_len,
                            } => {
                                // Re-arm the payload buffer from the pool
                                // (the completed command took the previous
                                // one; recycle_pub returns it later).
                                if self.payload.capacity() == 0 {
                                    if let Some(v) = self.pool_vecs.pop() {
                                        self.payload = v;
                                    }
                                }
                                self.payload.reserve(total);
                                State::Payload {
                                    subject,
                                    reply,
                                    total,
                                    hdr_len,
                                }
                            }
                        }
                    }
                    None => {
                        self.line.extend_from_slice(&data[i..]);
                        if self.line.len() > MAX_LINE {
                            return Err(ProtoError::MaxControlLine);
                        }
                        i = data.len();
                        State::Op
                    }
                },
                State::Payload {
                    subject,
                    reply,
                    total,
                    hdr_len,
                } => {
                    let need = total - self.payload.len();
                    let avail = data.len() - i;
                    let take = need.min(avail);
                    self.payload.extend_from_slice(&data[i..i + take]);
                    i += take;
                    State::Payload {
                        subject,
                        reply,
                        total,
                        hdr_len,
                    }
                }
                State::Trailer { consumed } => {
                    let b = data[i];
                    if b == b'\n' {
                        i += 1;
                        State::Op
                    } else if b == b'\r' && consumed == 0 {
                        i += 1;
                        State::Trailer { consumed: 1 }
                    } else {
                        return Err(ProtoError::UnknownOp(
                            "expected CRLF after payload".to_string(),
                        ));
                    }
                }
            };
        }
        Ok(out)
    }
}

/// B28 fast-path scanner: when `data` (positioned at a command boundary)
/// begins with a COMPLETE `PUB`/`HPUB` command — header line, full
/// payload and trailing CRLF all contiguous — return the borrowed view
/// and the consumed byte count. `None` on ANY doubt (partial chunk,
/// other op, malformed args, oversize, bad UTF-8): the caller's
/// byte-wise state machine then processes the bytes with its exact
/// original semantics, including error strings.
fn scan_pub<'a>(data: &'a [u8], max_payload: usize) -> Option<(CmdView<'a>, usize)> {
    let (is_hpub, op_len) = if data.len() > 4
        && data[..3].eq_ignore_ascii_case(b"PUB")
        && data[3].is_ascii_whitespace()
    {
        (false, 3)
    } else if data.len() > 5
        && data[..4].eq_ignore_ascii_case(b"HPUB")
        && data[4].is_ascii_whitespace()
    {
        (true, 4)
    } else {
        return None;
    };
    // Header line must be complete in this chunk.
    let nl = data.iter().position(|&b| b == b'\n')?;
    let mut line = &data[op_len..nl];
    if line.last() == Some(&b'\r') {
        line = &line[..line.len() - 1];
    }
    let args_str = std::str::from_utf8(line).ok()?.trim();
    // PUB: subject [reply] bytes | HPUB: subject [reply] hdrLen totalLen
    // — parsed with the bare iterator (no collect: the fast path must
    // not allocate); too many args → None → the state machine raises
    // its exact BadArgs error.
    let mut it = args_str.split_whitespace();
    let a1 = it.next()?;
    let a2 = it.next()?;
    let (subject, reply, hdr_len, total) = if is_hpub {
        let a3 = it.next()?;
        match it.next() {
            None => (a1, None, a2, a3),
            Some(a4) => {
                if it.next().is_some() {
                    return None;
                }
                (a1, Some(a2), a3, a4)
            }
        }
    } else {
        match it.next() {
            None => (a1, None, "", a2),
            Some(a3) => {
                if it.next().is_some() {
                    return None;
                }
                (a1, Some(a2), "", a3)
            }
        }
    };
    let hdr_len: usize = if is_hpub { hdr_len.parse().ok()? } else { 0 };
    let total: usize = total.parse().ok()?;
    if total > max_payload || hdr_len > total {
        return None; // state machine raises the proper ProtoError
    }
    let payload_start = nl + 1;
    let end = payload_start + total;
    if data.len() < end + 2 || &data[end..end + 2] != b"\r\n" {
        return None; // payload/trailer spans chunks or is malformed
    }
    let body = &data[payload_start..end];
    let view = if is_hpub {
        CmdView::Hpub {
            subject,
            reply,
            headers: &body[..hdr_len],
            payload: &body[hdr_len..],
        }
    } else {
        CmdView::Pub {
            subject,
            reply,
            payload: body,
        }
    };
    Some((view, end + 2))
}

fn process_line(
    raw: &[u8],
    max_payload: usize,
    strings: &mut Vec<String>,
) -> Result<LineAction, ProtoError> {
    let text = String::from_utf8_lossy(raw);
    let text = text.trim_end_matches('\r').trim();
    if text.is_empty() {
        return Ok(LineAction::None);
    }
    let mut it = text.split_whitespace();
    let op = it.next().unwrap();
    // B26: case-insensitive compares instead of `to_ascii_uppercase()` —
    // the per-line String allocation is gone from the hot path.
    let action = if op.eq_ignore_ascii_case("PING") {
        LineAction::Cmd(Command::Ping)
    } else if op.eq_ignore_ascii_case("PONG") {
        LineAction::Cmd(Command::Pong)
    } else if op.eq_ignore_ascii_case("CONNECT") {
        LineAction::Cmd(Command::Connect(text[op.len()..].trim().to_string()))
    } else if op.eq_ignore_ascii_case("SUB") {
        let args: Vec<&str> = it.collect();
        match args.len() {
            2 => LineAction::Cmd(Command::Sub {
                subject: args[0].to_string(),
                queue: None,
                sid: args[1].to_string(),
            }),
            3 => LineAction::Cmd(Command::Sub {
                subject: args[0].to_string(),
                queue: Some(args[1].to_string()),
                sid: args[2].to_string(),
            }),
            // Go: a BARE "SUB" (no argument separator) hits the parser's
            // parseErr label → -ERR 'Unknown Protocol Operation'; with
            // args present, parseSub's error returns silently out of the
            // parser (no -ERR, connection closes).
            0 => return Err(ProtoError::UnknownOp("SUB".to_string())),
            _ => {
                return Err(ProtoError::Silent(
                    "SUB takes subject [queue] sid".to_string(),
                ))
            }
        }
    } else if op.eq_ignore_ascii_case("UNSUB") {
        let args: Vec<&str> = it.collect();
        match args.len() {
            1 => LineAction::Cmd(Command::Unsub {
                sid: args[0].to_string(),
                max_msgs: None,
            }),
            2 => {
                let m: u64 = args[1].parse().map_err(|_| {
                    ProtoError::Silent("UNSUB max_msgs must be a number".to_string())
                })?;
                LineAction::Cmd(Command::Unsub {
                    sid: args[0].to_string(),
                    max_msgs: Some(m),
                })
            }
            0 => return Err(ProtoError::UnknownOp("UNSUB".to_string())),
            _ => return Err(ProtoError::Silent("UNSUB takes sid [max_msgs]".to_string())),
        }
    } else if op.eq_ignore_ascii_case("PUB") {
        let args: Vec<&str> = it.collect();
        let (subject, reply, nbytes) = match args.len() {
            2 => (args[0], None, args[1]),
            3 => (args[0], Some(args[1]), args[2]),
            // Go: bare "PUB" → parseErr (-ERR); with args, processPub's
            // error returns silently (no -ERR).
            0 => return Err(ProtoError::UnknownOp("PUB".to_string())),
            _ => {
                return Err(ProtoError::Silent(
                    "PUB takes subject [reply] bytes".to_string(),
                ))
            }
        };
        let total: usize = nbytes
            .parse()
            .map_err(|_| ProtoError::Silent("PUB byte count must be a number".to_string()))?;
        if total > max_payload {
            return Err(ProtoError::MaxPayload);
        }
        LineAction::Payload {
            subject: pooled_string(strings, subject),
            reply: reply.map(|s| pooled_string(strings, s)),
            total,
            hdr_len: 0,
        }
    } else if op.eq_ignore_ascii_case("HPUB") {
        // HPUB <subject> [reply] <hdrLen> <totalLen>; totalLen includes
        // the header block, payload = totalLen - hdrLen bytes after it.
        let args: Vec<&str> = it.collect();
        let (subject, reply, hdrs, nbytes) = match args.len() {
            3 => (args[0], None, args[1], args[2]),
            4 => (args[0], Some(args[1]), args[2], args[3]),
            0 => return Err(ProtoError::UnknownOp("HPUB".to_string())),
            _ => {
                return Err(ProtoError::Silent(
                    "HPUB takes subject [reply] hdrLen totalLen".to_string(),
                ))
            }
        };
        let hdr_len: usize = hdrs
            .parse()
            .map_err(|_| ProtoError::Silent("HPUB header length must be a number".to_string()))?;
        let total: usize = nbytes
            .parse()
            .map_err(|_| ProtoError::Silent("HPUB byte count must be a number".to_string()))?;
        if total > max_payload {
            return Err(ProtoError::MaxPayload);
        }
        if hdr_len > total {
            return Err(ProtoError::Silent(
                "HPUB header length exceeds total".to_string(),
            ));
        }
        LineAction::Payload {
            subject: pooled_string(strings, subject),
            reply: reply.map(|s| pooled_string(strings, s)),
            total,
            hdr_len,
        }
    } else {
        return Err(ProtoError::UnknownOp(op.to_ascii_uppercase()));
    };
    Ok(action)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: usize = 1024 * 1024;

    fn parse_all(p: &mut Parser, data: &[u8]) -> Vec<Command> {
        p.parse(data, MAX).unwrap()
    }

    #[test]
    fn simple_ops() {
        let mut p = Parser::default();
        let cmds = parse_all(&mut p, b"PING\r\nPONG\r\n");
        assert_eq!(cmds, vec![Command::Ping, Command::Pong]);
    }

    #[test]
    fn sub_with_and_without_queue() {
        let mut p = Parser::default();
        let cmds = parse_all(&mut p, b"SUB foo 1\r\nSUB bar workers 2\r\n");
        assert_eq!(
            cmds,
            vec![
                Command::Sub {
                    subject: "foo".into(),
                    queue: None,
                    sid: "1".into()
                },
                Command::Sub {
                    subject: "bar".into(),
                    queue: Some("workers".into()),
                    sid: "2".into()
                },
            ]
        );
    }

    #[test]
    fn connect_json_preserved() {
        let mut p = Parser::default();
        let cmds = parse_all(&mut p, b"CONNECT {\"verbose\":false,\"name\":\"x\"}\r\n");
        assert_eq!(cmds.len(), 1);
        match &cmds[0] {
            Command::Connect(j) => {
                let v: serde_json::Value = serde_json::from_str(j).unwrap();
                assert_eq!(v["verbose"], false);
                assert_eq!(v["name"], "x");
            }
            _ => panic!("expected Connect"),
        }
    }

    #[test]
    fn pub_basic_and_reply() {
        let mut p = Parser::default();
        let cmds = parse_all(&mut p, b"PUB foo 5\r\nhello\r\nPUB bar _INBOX.1 0\r\n\r\n");
        assert_eq!(cmds.len(), 2);
        assert_eq!(
            cmds[0],
            Command::Pub {
                subject: "foo".into(),
                reply: None,
                payload: b"hello".to_vec()
            }
        );
        assert_eq!(
            cmds[1],
            Command::Pub {
                subject: "bar".into(),
                reply: Some("_INBOX.1".into()),
                payload: vec![]
            }
        );
    }

    #[test]
    fn payload_with_embedded_crlf() {
        let mut p = Parser::default();
        let cmds = parse_all(&mut p, b"PUB foo 7\r\nhe\r\nlo!\r\n");
        assert_eq!(cmds.len(), 1);
        assert_eq!(
            cmds[0],
            Command::Pub {
                subject: "foo".into(),
                reply: None,
                payload: b"he\r\nlo!".to_vec()
            }
        );
    }

    #[test]
    fn byte_at_a_time_fragmentation() {
        let mut p = Parser::default();
        let data = b"SUB foo 1\r\nPUB foo 5\r\nhello\r\nPING\r\n";
        let mut all = Vec::new();
        for b in data {
            all.extend(parse_all(&mut p, std::slice::from_ref(b)));
        }
        assert_eq!(all.len(), 3);
        assert!(matches!(all[0], Command::Sub { .. }));
        assert!(matches!(all[1], Command::Pub { .. }));
        assert_eq!(all[2], Command::Ping);
    }

    #[test]
    fn zero_byte_pub_at_chunk_end_emitted_immediately() {
        let mut p = Parser::default();
        // No trailing CRLF yet: the command must still be produced because
        // the payload is already complete.
        let cmds = parse_all(&mut p, b"PUB foo 0\r\n");
        assert_eq!(cmds.len(), 1);
        assert_eq!(
            cmds[0],
            Command::Pub {
                subject: "foo".into(),
                reply: None,
                payload: vec![]
            }
        );
    }

    #[test]
    fn lf_only_line_endings_accepted() {
        let mut p = Parser::default();
        let cmds = parse_all(&mut p, b"PING\nPUB foo 2\nhi\n");
        assert_eq!(cmds.len(), 2);
        assert_eq!(cmds[0], Command::Ping);
        assert!(matches!(cmds[1], Command::Pub { .. }));
    }

    #[test]
    fn case_insensitive_ops() {
        let mut p = Parser::default();
        let cmds = parse_all(&mut p, b"ping\r\nsub foo 1\r\n");
        assert_eq!(cmds.len(), 2);
    }

    #[test]
    fn unknown_op_errors() {
        let mut p = Parser::default();
        let err = p.parse(b"BOGUS arg\r\n", MAX).unwrap_err();
        assert!(matches!(err, ProtoError::UnknownOp(_)));
        // Go's -ERR carries NO op suffix (parser.go parseErr label).
        assert_eq!(err.err_msg(), "Unknown Protocol Operation");
    }

    #[test]
    fn go_error_table_bare_ops_err() {
        // Bare op (no argument separator) → Go's parseErr label:
        // -ERR 'Unknown Protocol Operation' + close.
        for bare in ["SUB\r\n", "UNSUB\r\n", "PUB\r\n", "HPUB\r\n"] {
            let mut p = Parser::default();
            let err = p.parse(bare.as_bytes(), MAX).unwrap_err();
            assert!(matches!(err, ProtoError::UnknownOp(_)), "{bare}: {:?}", err);
            assert_eq!(err.err_msg(), "Unknown Protocol Operation");
        }
    }

    #[test]
    fn go_error_table_arg_errors_silent() {
        // Arg errors WITH args present → Go closes WITHOUT any -ERR
        // (processPub/parseSub errors return straight out of the parser).
        for line in [
            "SUB a\r\n",
            "SUB a b c d\r\n",
            "UNSUB 1 2 3\r\n",
            "UNSUB 1 x\r\n",
            "PUB a\r\n",
            "PUB a b c 0\r\n",
            "PUB a x\r\n",
            "PUB a -5\r\n",
            "HPUB a\r\n",
            "HPUB a 2\r\n",
            "HPUB a x 2\r\n",
            "HPUB a 5 2\r\n",
        ] {
            let mut p = Parser::default();
            let err = p.parse(line.as_bytes(), MAX).unwrap_err();
            assert!(err.is_silent(), "{line}: {:?}", err);
        }
    }

    #[test]
    fn max_payload_violation() {
        let mut p = Parser::default();
        let err = p.parse(b"PUB foo 100\r\n", 10).unwrap_err();
        assert!(matches!(err, ProtoError::MaxPayload));
    }

    #[test]
    fn garbage_after_payload_errors() {
        let mut p = Parser::default();
        let err = p.parse(b"PUB foo 2\r\nhiXY", MAX).unwrap_err();
        assert!(matches!(err, ProtoError::UnknownOp(_)));
    }

    #[test]
    fn hpub_basic_and_reply() {
        let mut p = Parser::default();
        let hdr = b"NATS/1.0\r\nKey: val\r\n\r\n";
        let body = b"hello";
        let mut data =
            format!("HPUB foo {} {}\r\n", hdr.len(), hdr.len() + body.len()).into_bytes();
        data.extend_from_slice(hdr);
        data.extend_from_slice(body);
        data.extend_from_slice(b"\r\n");
        // second: with reply, empty body
        let hdr2 = b"NATS/1.0\r\nA: b\r\n\r\n";
        data.extend(format!("HPUB bar _INBOX.1 {} {}\r\n", hdr2.len(), hdr2.len()).into_bytes());
        data.extend_from_slice(hdr2);
        data.extend_from_slice(b"\r\n");

        let cmds = parse_all(&mut p, &data);
        assert_eq!(cmds.len(), 2);
        assert_eq!(
            cmds[0],
            Command::Hpub {
                subject: "foo".into(),
                reply: None,
                headers: hdr.to_vec(),
                payload: b"hello".to_vec(),
            }
        );
        assert_eq!(
            cmds[1],
            Command::Hpub {
                subject: "bar".into(),
                reply: Some("_INBOX.1".into()),
                headers: hdr2.to_vec(),
                payload: vec![],
            }
        );
    }

    #[test]
    fn hpub_fragmented() {
        let mut p = Parser::default();
        let frame = b"HPUB foo 18 23\r\nNATS/1.0\r\nK: v\r\n\r\nhello\r\n";
        let mut all = Vec::new();
        for b in frame {
            all.extend(parse_all(&mut p, std::slice::from_ref(b)));
        }
        assert_eq!(all.len(), 1);
        match &all[0] {
            Command::Hpub {
                headers, payload, ..
            } => {
                assert_eq!(headers, b"NATS/1.0\r\nK: v\r\n\r\n");
                assert_eq!(payload, b"hello");
            }
            other => panic!("unexpected: {:?}", other),
        }
    }

    #[test]
    fn hpub_header_len_exceeds_total_rejected() {
        let mut p = Parser::default();
        let err = p.parse(b"HPUB foo 100 10\r\n", MAX).unwrap_err();
        assert!(matches!(err, ProtoError::Silent(_)));
    }

    #[test]
    fn hpub_max_payload_violation() {
        let mut p = Parser::default();
        let err = p.parse(b"HPUB foo 5 100\r\n", 10).unwrap_err();
        assert!(matches!(err, ProtoError::MaxPayload));
    }
}
