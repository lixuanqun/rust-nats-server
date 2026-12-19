//! Per-connection client handling: read loop, command dispatch and writer task.
//!
//! When TLS is configured, the connection follows the NATS flow: the
//! server sends the INFO line in plaintext (with `tls_required: true`),
//! the client then initiates the TLS handshake on the same socket, and the
//! protocol continues inside the tunnel.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::proto::{CmdView, Command, Parser};
use crate::server::{ClientOut, Server};
use crate::sublist::{subject_is_valid, Subscription};

const READ_BUF: usize = 64 * 1024;

pub async fn handle(server: Arc<Server>, stream: TcpStream, cid: u64) {
    let _ = stream.set_nodelay(true);
    let addr = stream
        .peer_addr()
        .unwrap_or_else(|_| "0.0.0.0:0".parse::<SocketAddr>().unwrap());

    // Fresh per-connection challenge for NKey/JWT auth (like the Go server).
    let nonce = if server.opts.nkeys.is_empty() && server.opts.trusted_operators.is_empty() {
        None
    } else {
        Some(crate::nkeys::generate_nonce())
    };

    match &server.tls_acceptor {
        Some(acceptor) => {
            // INFO goes out in plaintext; the client sees tls_required and
            // starts the handshake on the same connection. Split to write
            // the INFO, then reunite for the TLS upgrade.
            let info = format!("INFO {}\r\n", server.info_json(cid, nonce.as_deref()));
            let (rd, mut wr) = stream.into_split();
            if wr.write_all(info.as_bytes()).await.is_err() || wr.flush().await.is_err() {
                return;
            }
            let stream = match rd.reunite(wr) {
                Ok(s) => s,
                Err(_) => return,
            };
            match acceptor.accept(stream).await {
                Ok(tls) => run_session(server, tls, cid, addr, true, nonce, None).await,
                Err(e) => {
                    tracing::debug!(cid, error = %e, "TLS handshake failed");
                }
            }
        }
        None => run_session(server, stream, cid, addr, false, nonce, None).await,
    }
}

/// B29: session entry for websocket connections — the stream is the
/// frame adapter (crate::websocket::WsStream), INFO uses the ws view
/// and the close hint carries Go's ClosedState mapping for the
/// shutdown-time close frame.
pub(crate) async fn run_ws_session<S>(
    server: Arc<Server>,
    stream: S,
    cid: u64,
    addr: SocketAddr,
    ws_hint: Arc<crate::websocket::WsCloseHint>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    run_session(server, stream, cid, addr, false, None, Some(ws_hint)).await
}

async fn run_session<S>(
    server: Arc<Server>,
    stream: S,
    cid: u64,
    addr: SocketAddr,
    info_sent: bool,
    nonce: Option<String>,
    ws_hint: Option<Arc<crate::websocket::WsCloseHint>>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (rd, wr) = tokio::io::split(stream);
    let mut reader = tokio::io::BufReader::new(rd);
    // B27: one staging buffer + wake signal replaces the per-frame
    // mpsc<Bytes>; every byte bound for this client (frames built in
    // place by deliver(), control frames via send()) shares ONE order.
    let out = ClientOut::new();

    let cs = server.register_client(cid, addr, Arc::clone(&out));
    if ws_hint.is_some() {
        // Async INFO pushes must use the ws view for this conn.
        cs.is_ws.store(true, Ordering::Relaxed);
    }
    if !info_sent {
        // The INFO line is sent immediately on connect, per protocol.
        // Websocket clients get the ws view (Go: generateClientInfoJSON).
        let json = match &ws_hint {
            Some(_) => server.info_json_ws(cid, nonce.as_deref()),
            None => server.info_json(cid, nonce.as_deref()),
        };
        if !cs.out.send(Bytes::from(format!("INFO {}\r\n", json))) {
            server.unregister_client(cid);
            return;
        }
    }

    let writer = tokio::spawn(writer_task(wr, out.clone()));

    let mut parser = Parser::default();
    let mut verbose = true;
    let mut subs: HashMap<String, Subscription> = HashMap::new();
    let mut buf = vec![0u8; READ_BUF];
    let auth_required = server.opts.auth_token.is_some()
        || !server.opts.users.is_empty()
        || !server.opts.nkeys.is_empty()
        || !server.opts.trusted_operators.is_empty();
    let mut authed = !auth_required;
    let mut closed = false;
    // Account this connection operates in; resolved during CONNECT auth.
    let mut account = crate::opts::GLOBAL_ACCOUNT.to_string();
    // JWT user permissions (None = unrestricted); enforced on SUB/PUB.
    let mut jwt_perms: Option<crate::jwt::JwtPermissions> = None;
    // B29: hint the websocket close-frame status/body for the teardown
    // (Go's wsEnqueueCloseMessage ClosedState mapping; default stays
    // 1000 "Client Closed").
    let ws_close = |status: u16, body: &str| {
        if let Some(h) = &ws_hint {
            h.set(status, body);
        }
    };

    loop {
        let n = match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        // B32: connz "idle"/"last_activity" (Go updates c.last on every
        // read; one relaxed store per chunk, not per message).
        cs.last_activity_ms
            .store(crate::route::now_ms(), Ordering::Relaxed);
        let views = match parser.parse_views(&buf[..n], server.opts.max_payload) {
            Ok(c) => c,
            Err(e) => {
                // Go's wire behavior (verified live): max payload and
                // control-line violations self-close inline with their
                // own -ERR (ws: 1009/1008); every other parser error
                // either sends -ERR 'Unknown Protocol Operation'
                // (parseErr label) or NOTHING (process* arg errors
                // return silently) — and on ws the read loop's
                // closedStateForErr maps them all to {1001 "Read Error"}.
                match e {
                    crate::proto::ProtoError::MaxPayload => {
                        ws_close(1009, "Maximum Message Payload Exceeded");
                        send_err(&out, &e.err_msg());
                    }
                    crate::proto::ProtoError::MaxControlLine => {
                        ws_close(1008, "Maximum Control Line Exceeded");
                        send_err(&out, &e.err_msg());
                    }
                    crate::proto::ProtoError::UnknownOp(_) => {
                        ws_close(1001, "Read Error");
                        send_err(&out, &e.err_msg());
                    }
                    crate::proto::ProtoError::Silent(_) => {
                        ws_close(1001, "Read Error");
                    }
                }
                break;
            }
        };
        for view in views {
            // B28: complete PUB/HPUB inside one chunk arrive as borrowed
            // slices (zero copy); everything else materializes as the
            // classic owned command and runs the identical processing.
            let cmd = match view {
                CmdView::Pub {
                    subject,
                    reply,
                    payload,
                } => {
                    if !authed {
                        ws_close(1008, "Authentication Failure");
                        send_err(&out, "Authorization Violation");
                        closed = true;
                        break;
                    }
                    if process_pub(
                        &server, &cs, &account, &jwt_perms, subject, reply, None, payload, &out,
                        verbose,
                    ) {
                        // Go: pub permission violations close the conn
                        // as an authentication failure (1008).
                        ws_close(1008, "Authentication Failure");
                        closed = true;
                        break;
                    }
                    continue;
                }
                CmdView::Hpub {
                    subject,
                    reply,
                    headers,
                    payload,
                } => {
                    if !authed {
                        ws_close(1008, "Authentication Failure");
                        send_err(&out, "Authorization Violation");
                        closed = true;
                        break;
                    }
                    if process_pub(
                        &server,
                        &cs,
                        &account,
                        &jwt_perms,
                        subject,
                        reply,
                        Some(headers),
                        payload,
                        &out,
                        verbose,
                    ) {
                        // Go: pub permission violations close the conn
                        // as an authentication failure (1008).
                        ws_close(1008, "Authentication Failure");
                        closed = true;
                        break;
                    }
                    continue;
                }
                CmdView::Owned(cmd) => cmd,
            };
            // When auth is configured, CONNECT must be the first command.
            if !authed && !matches!(cmd, Command::Connect(_)) {
                ws_close(1008, "Authentication Failure");
                send_err(&out, "Authorization Violation");
                closed = true;
                break;
            }
            match cmd {
                Command::Connect(json) => {
                    // Go: processConnect's json.Unmarshal error returns
                    // straight out of the parser — the conn closes with
                    // NO -ERR and NO +OK (a bare "CONNECT" behaves the
                    // same: its empty arg fails to parse).
                    let v = match serde_json::from_str::<serde_json::Value>(&json) {
                        Ok(v) => Some(v),
                        Err(_) => {
                            ws_close(1001, "Read Error");
                            closed = true;
                            break;
                        }
                    };
                    if let Some(v) = &v {
                        verbose = v.get("verbose").and_then(|b| b.as_bool()).unwrap_or(true);
                        // B25: proto >= 1 clients accept async INFO updates
                        // (Go: ClientProtoInfo gate in sendAsyncInfoToClients).
                        let proto = v.get("proto").and_then(|p| p.as_u64()).unwrap_or(0);
                        cs.proto
                            .store(proto.min(255) as u8, std::sync::atomic::Ordering::Relaxed);
                        // B32: CONNECT-declared identity for /connz (Go:
                        // c.opts.Name/Lang/Version).
                        {
                            let s = |k: &str| {
                                v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
                            };
                            let mut m = cs.meta.write().unwrap();
                            m.name = s("name");
                            m.lang = s("lang");
                            m.version = s("version");
                        }
                        // B32: Go's getRawAuthUser precedence: nkey >
                        // username > JWT pubkey > "[REDACTED]" token.
                        // (JWT-pubkey derivation is not mirrored — a
                        // JWT-only conn shows no authorized_user here.)
                        {
                            let nonempty = |k: &str| {
                                v.get(k)
                                    .and_then(|x| x.as_str())
                                    .filter(|x| !x.is_empty())
                                    .map(str::to_string)
                            };
                            let raw = nonempty("nkey")
                                .or_else(|| nonempty("user"))
                                .or_else(|| nonempty("jwt").map(|_| String::new()))
                                .or_else(|| {
                                    nonempty("auth_token")
                                        .or_else(|| nonempty("token"))
                                        .map(|_| "[REDACTED]".to_string())
                                })
                                .unwrap_or_default();
                            *cs.auth_user.write().unwrap() = raw;
                        }
                    }
                    if auth_required {
                        // A CONNECT carrying a user JWT takes precedence
                        // (NATS 2.0 decentralized auth); otherwise the
                        // precedence mirrors the Go server: users > nkeys >
                        // token.
                        let jwt_token = v
                            .as_ref()
                            .and_then(|v| v.get("jwt"))
                            .and_then(|s| s.as_str())
                            .filter(|s| !s.is_empty());
                        if let Some(tok) = jwt_token {
                            match authenticate_jwt(&server, tok, v.as_ref(), nonce.as_deref()) {
                                Ok((acct_name, perms)) => {
                                    account = acct_name;
                                    *cs.account.write().unwrap() = account.clone();
                                    // B28: refresh the cached account counters.
                                    *cs.acc_counters.write().unwrap() =
                                        server.acc_counters(&account);
                                    jwt_perms = Some(perms);
                                }
                                Err(e) => {
                                    ws_close(1008, "Authentication Failure");
                                    send_err(&out, &e);
                                    closed = true;
                                    break;
                                }
                            }
                            authed = true;
                            send_ok(&out, verbose);
                            continue;
                        }
                        // Precedence mirrors the Go server: users > nkeys > token.
                        let authorized = if !server.opts.users.is_empty() {
                            let user = v
                                .as_ref()
                                .and_then(|v| v.get("user"))
                                .and_then(|u| u.as_str())
                                .unwrap_or("");
                            let pass = v
                                .as_ref()
                                .and_then(|v| v.get("pass"))
                                .and_then(|p| p.as_str())
                                .unwrap_or("");
                            match server
                                .opts
                                .users
                                .iter()
                                .find(|c| ct_eq(&c.user, user) && ct_eq(&c.pass, pass))
                            {
                                Some(cred) => {
                                    // Bind this connection to the user's account.
                                    account = cred.account.clone();
                                    *cs.account.write().unwrap() = account.clone();
                                    // B28: refresh the cached account counters.
                                    *cs.acc_counters.write().unwrap() =
                                        server.acc_counters(&account);
                                    true
                                }
                                None => false,
                            }
                        } else if !server.opts.nkeys.is_empty() {
                            // NKey challenge-response: the client signs the
                            // INFO nonce with its Ed25519 private key.
                            let nkey_str = v
                                .as_ref()
                                .and_then(|v| v.get("nkey"))
                                .and_then(|s| s.as_str())
                                .unwrap_or("");
                            let sig_b64 = v
                                .as_ref()
                                .and_then(|v| v.get("sig"))
                                .and_then(|s| s.as_str())
                                .unwrap_or("");
                            match (
                                crate::nkeys::decode_user_pubkey(nkey_str),
                                crate::nkeys::decode_sig(sig_b64),
                            ) {
                                (Ok(pk), Ok(sig)) => {
                                    server.opts.nkeys.iter().any(|k| k == nkey_str)
                                        && crate::nkeys::verify_sig(
                                            &pk,
                                            nonce.as_deref().unwrap_or("").as_bytes(),
                                            &sig,
                                        )
                                }
                                _ => false,
                            }
                        } else {
                            let expected = server.opts.auth_token.as_deref().unwrap_or("");
                            let provided = v
                                .as_ref()
                                .and_then(|v| {
                                    v.get("auth_token")
                                        .or_else(|| v.get("token"))
                                        .and_then(|t| t.as_str())
                                })
                                .unwrap_or("");
                            ct_eq(provided, expected)
                        };
                        if !authorized {
                            ws_close(1008, "Authentication Failure");
                            send_err(&out, "Authorization Violation");
                            closed = true;
                            break;
                        }
                        authed = true;
                    }
                    send_ok(&out, verbose);
                }
                Command::Sub {
                    subject,
                    queue,
                    sid,
                } => {
                    if !subject_is_valid(&subject) {
                        send_err(&out, "Invalid Subject");
                        continue;
                    }
                    if let Some(p) = &jwt_perms {
                        if !p.can_subscribe(&subject) {
                            // Go closes the connection on a violation.
                            ws_close(1008, "Authentication Failure");
                            send_err(
                                &out,
                                &format!("Permissions Violation for Subscription to {:?}", subject),
                            );
                            closed = true;
                            break;
                        }
                    }
                    if queue
                        .as_ref()
                        .is_some_and(|q| q.contains(char::is_whitespace))
                    {
                        send_err(&out, "Invalid Queue Group");
                        continue;
                    }
                    if let Some(old) = subs.remove(&sid) {
                        server.unsubscribe(&account, &old.subject, cid, &sid);
                        cs.num_subs.fetch_sub(1, Ordering::Relaxed);
                    }
                    let mut sub = Subscription::new(cid, sid.clone(), subject, queue);
                    // B24: capture the conn state so delivery never takes
                    // the clients-map lock (this task holds the Arc).
                    sub.client = Some(cs.clone());
                    match server.subscribe(&account, sub.clone()) {
                        Ok(()) => {
                            cs.num_subs.fetch_add(1, Ordering::Relaxed);
                            subs.insert(sid, sub);
                            send_ok(&out, verbose);
                        }
                        Err(e) => send_err(&out, &e),
                    }
                }
                Command::Unsub { sid, max_msgs } => {
                    if let Some(sub) = subs.remove(&sid) {
                        server.unsubscribe(&account, &sub.subject, cid, &sid);
                        cs.num_subs.fetch_sub(1, Ordering::Relaxed);
                        if let Some(m) = max_msgs {
                            if m > 0 {
                                // Re-register with an auto-unsubscribe limit
                                // `m` messages beyond those already delivered.
                                let mut ns = sub.clone();
                                ns.max_msgs = Some(ns.delivered.load(Ordering::Relaxed) + m);
                                if server.subscribe(&account, ns.clone()).is_ok() {
                                    cs.num_subs.fetch_add(1, Ordering::Relaxed);
                                    subs.insert(sid, ns);
                                }
                            }
                        }
                    }
                    send_ok(&out, verbose);
                }
                Command::Pub {
                    subject,
                    reply,
                    payload,
                } => {
                    if process_pub(
                        &server,
                        &cs,
                        &account,
                        &jwt_perms,
                        &subject,
                        reply.as_deref(),
                        None,
                        &payload,
                        &out,
                        verbose,
                    ) {
                        // Go: pub permission violations close the conn
                        // as an authentication failure (1008).
                        ws_close(1008, "Authentication Failure");
                        closed = true;
                        break;
                    }
                    // B26: the command's buffers are dead now — hand them
                    // back to the parser's allocation caches.
                    parser.recycle_pub(subject, reply, payload, None);
                }
                Command::Hpub {
                    subject,
                    reply,
                    headers,
                    payload,
                } => {
                    if process_pub(
                        &server,
                        &cs,
                        &account,
                        &jwt_perms,
                        &subject,
                        reply.as_deref(),
                        Some(&headers),
                        &payload,
                        &out,
                        verbose,
                    ) {
                        // Go: pub permission violations close the conn
                        // as an authentication failure (1008).
                        ws_close(1008, "Authentication Failure");
                        closed = true;
                        break;
                    }
                    parser.recycle_pub(subject, reply, payload, Some(headers));
                }
                Command::Ping => {
                    let _ = out.send(Bytes::from_static(b"PONG\r\n"));
                }
                Command::Pong => {}
            }
        }
        if closed {
            break;
        }
    }

    // Cleanup: drop this client's subscriptions, then close the writer.
    for (sid, sub) in &subs {
        server.unsubscribe(&account, &sub.subject, cid, sid);
    }
    server.unregister_client(cid);
    out.close();
    let _ = writer.await;
    tracing::debug!(cid, "client disconnected");
}

/// Shared PUB/HPUB processing for both the borrowed (zero-copy) and the
/// owned command paths: subject validation, JWT publish permissions,
/// fan-out and +OK. Returns `true` when the connection must be closed
/// (permissions violation, like the Go server); validation errors only
/// send -ERR and the connection survives.
#[allow(clippy::too_many_arguments)]
fn process_pub(
    server: &Server,
    cs: &crate::server::ClientState,
    account: &str,
    jwt_perms: &Option<crate::jwt::JwtPermissions>,
    subject: &str,
    reply: Option<&str>,
    headers: Option<&[u8]>,
    payload: &[u8],
    out: &ClientOut,
    verbose: bool,
) -> bool {
    if !subject_is_valid(subject) {
        send_err(out, "Invalid Subject");
        return false;
    }
    if let Some(r) = reply {
        if !subject_is_valid(r) {
            send_err(out, "Invalid Subject");
            return false;
        }
    }
    if let Some(p) = jwt_perms {
        if !p.can_publish(subject) {
            send_err(
                out,
                &format!("Permissions Violation for Publish to {:?}", subject),
            );
            return true;
        }
        if let Some(r) = reply {
            if !p.can_publish(r) {
                send_err(
                    out,
                    &format!("Permissions Violation for Publish with Reply of {:?}", r),
                );
                return true;
            }
        }
    }
    server.publish(Some(cs), account, subject, reply, headers, payload);
    send_ok(out, verbose);
    false
}

async fn writer_task<W>(mut wr: W, out: Arc<ClientOut>)
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    // B27: batch-drain the shared staging buffer. The Notify permit
    // semantics guarantee no lost wakeups: anything appended after our
    // last drain leaves a permit pending, so the next `notified()`
    // returns immediately and we re-check the buffer. One write syscall
    // per accumulated batch — the coalescing the old channel+drain loop
    // provided, without the per-frame allocations and channel slots.
    // (Vectored writev was tried earlier and measured SLOWER on Windows:
    // WSASend per-buffer overhead beats the saved memcpy.)
    loop {
        out.notify.notified().await;
        loop {
            let chunk = {
                let mut b = out.buf.lock().unwrap();
                if b.is_empty() {
                    break;
                }
                b.split()
            };
            if wr.write_all(&chunk).await.is_err() {
                let _ = wr.shutdown().await;
                return;
            }
        }
        if out.is_closed() {
            // Final drain: a producer may have appended between the last
            // split and the close flag becoming visible.
            let chunk = {
                let mut b = out.buf.lock().unwrap();
                b.split()
            };
            if !chunk.is_empty() {
                let _ = wr.write_all(&chunk).await;
            }
            break;
        }
    }
    let _ = wr.shutdown().await;
}

fn send_ok(out: &ClientOut, verbose: bool) {
    if verbose {
        let _ = out.send(Bytes::from_static(b"+OK\r\n"));
    }
}

/// Constant-time string equality, to avoid leaking credential contents
/// through comparison timing.
pub(crate) fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Authenticate a CONNECT carrying a user JWT (NATS 2.0 decentralized
/// auth). Verifies the user -> account -> operator chain against the
/// preloaded accounts, checks the INFO nonce signature with the user's
/// nkey (bearer tokens are exempt, matching Go), and returns the account
/// name to bind plus the user's pub/sub permissions.
pub(crate) fn authenticate_jwt(
    server: &Server,
    token: &str,
    connect: Option<&serde_json::Value>,
    nonce: Option<&str>,
) -> Result<(String, crate::jwt::JwtPermissions), String> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let d = crate::jwt::DecodedJwt::decode(token)
        .map_err(|e| format!("Authorization Violation: {}", e))?;
    // Resolve the issuing account, then look it up among the preloaded,
    // operator-verified accounts.
    let acct_key = crate::jwt::resolve_account_key(&d)
        .ok_or("Authorization Violation: cannot resolve account from JWT")?;
    let acct = {
        let accounts = server.jwt_accounts.read().unwrap();
        accounts.get(&acct_key).cloned()
    };
    let Some(acct) = acct else {
        return Err("Account Not Found".into());
    };
    // Full chain verification: self-signature, issuer relationship, times,
    // permissions extraction.
    let user = crate::jwt::verify_user(&d, &acct, now_unix)
        .map_err(|e| format!("Authorization Violation: {}", e))?;
    // Nonce challenge-response with the user's nkey.
    if !user.bearer {
        let sig_b64 = connect
            .and_then(|v| v.get("sig"))
            .and_then(|s| s.as_str())
            .unwrap_or("");
        let (_, pk) = crate::nkeys::decode_pubkey_any(&user.public_key)
            .map_err(|_| "Authorization Violation: bad user key".to_string())?;
        let sig = crate::nkeys::decode_sig(sig_b64)
            .map_err(|_| "Authorization Violation: bad signature encoding".to_string())?;
        if !crate::nkeys::verify_sig(&pk, nonce.unwrap_or("").as_bytes(), &sig) {
            return Err("Authorization Violation".into());
        }
    }
    Ok((acct.name.clone(), user.permissions))
}

fn send_err(out: &ClientOut, msg: &str) {
    let _ = out.send(Bytes::from(format!("-ERR '{}'\r\n", msg)));
}
