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

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::proto::{Command, Parser};
use crate::server::{Server, OUT_QUEUE};
use crate::sublist::{subject_is_valid, Subscription};

const READ_BUF: usize = 64 * 1024;
/// Upper bound for one coalesced writer flush (4 MiB).
const MAX_WRITE_BATCH: usize = 4 * 1024 * 1024;

pub async fn handle(server: Arc<Server>, stream: TcpStream, cid: u64) {
    let _ = stream.set_nodelay(true);
    let addr = stream
        .peer_addr()
        .unwrap_or_else(|_| "0.0.0.0:0".parse::<SocketAddr>().unwrap());

    // Fresh per-connection challenge for NKey auth (like the Go server).
    let nonce = if server.opts.nkeys.is_empty() {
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
                Ok(tls) => run_session(server, tls, cid, addr, true, nonce).await,
                Err(e) => {
                    tracing::debug!(cid, error = %e, "TLS handshake failed");
                }
            }
        }
        None => run_session(server, stream, cid, addr, false, nonce).await,
    }
}

async fn run_session<S>(
    server: Arc<Server>,
    stream: S,
    cid: u64,
    addr: SocketAddr,
    info_sent: bool,
    nonce: Option<String>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (rd, wr) = tokio::io::split(stream);
    let mut reader = tokio::io::BufReader::new(rd);
    let (tx, rx) = mpsc::channel::<Bytes>(OUT_QUEUE);

    let cs = server.register_client(cid, addr, tx.clone());
    if !info_sent {
        // The INFO line is sent immediately on connect, per protocol.
        let info = format!("INFO {}\r\n", server.info_json(cid, nonce.as_deref()));
        if cs.tx.send(Bytes::from(info)).await.is_err() {
            server.unregister_client(cid);
            return;
        }
    }

    let writer = tokio::spawn(writer_task(wr, rx));

    let mut parser = Parser::default();
    let mut verbose = true;
    let mut subs: HashMap<String, Subscription> = HashMap::new();
    let mut buf = vec![0u8; READ_BUF];
    let auth_required = server.opts.auth_token.is_some()
        || !server.opts.users.is_empty()
        || !server.opts.nkeys.is_empty();
    let mut authed = !auth_required;
    let mut closed = false;
    // Account this connection operates in; resolved during CONNECT auth.
    let mut account = crate::opts::GLOBAL_ACCOUNT.to_string();

    loop {
        let n = match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let cmds = match parser.parse(&buf[..n], server.opts.max_payload) {
            Ok(c) => c,
            Err(e) => {
                send_err(&tx, &e.err_msg());
                break;
            }
        };
        for cmd in cmds {
            // When auth is configured, CONNECT must be the first command.
            if !authed && !matches!(cmd, Command::Connect(_)) {
                send_err(&tx, "Authorization Violation");
                closed = true;
                break;
            }
            match cmd {
                Command::Connect(json) => {
                    let v = serde_json::from_str::<serde_json::Value>(&json).ok();
                    if let Some(v) = &v {
                        verbose = v.get("verbose").and_then(|b| b.as_bool()).unwrap_or(true);
                    }
                    if auth_required {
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
                            send_err(&tx, "Authorization Violation");
                            closed = true;
                            break;
                        }
                        authed = true;
                    }
                    send_ok(&tx, verbose);
                }
                Command::Sub {
                    subject,
                    queue,
                    sid,
                } => {
                    if !subject_is_valid(&subject) {
                        send_err(&tx, "Invalid Subject");
                        continue;
                    }
                    if queue
                        .as_ref()
                        .is_some_and(|q| q.contains(char::is_whitespace))
                    {
                        send_err(&tx, "Invalid Queue Group");
                        continue;
                    }
                    if let Some(old) = subs.remove(&sid) {
                        server.unsubscribe(&account, &old.subject, cid, &sid);
                        cs.num_subs.fetch_sub(1, Ordering::Relaxed);
                    }
                    let sub = Subscription::new(cid, sid.clone(), subject, queue);
                    match server.subscribe(&account, sub.clone()) {
                        Ok(()) => {
                            cs.num_subs.fetch_add(1, Ordering::Relaxed);
                            subs.insert(sid, sub);
                            send_ok(&tx, verbose);
                        }
                        Err(e) => send_err(&tx, &e),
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
                    send_ok(&tx, verbose);
                }
                Command::Pub {
                    subject,
                    reply,
                    payload,
                } => {
                    if !subject_is_valid(&subject) {
                        send_err(&tx, "Invalid Subject");
                        continue;
                    }
                    if let Some(r) = &reply {
                        if !subject_is_valid(r) {
                            send_err(&tx, "Invalid Subject");
                            continue;
                        }
                    }
                    server.publish(cid, &account, &subject, reply.as_deref(), None, &payload);
                    send_ok(&tx, verbose);
                }
                Command::Hpub {
                    subject,
                    reply,
                    headers,
                    payload,
                } => {
                    if !subject_is_valid(&subject) {
                        send_err(&tx, "Invalid Subject");
                        continue;
                    }
                    if let Some(r) = &reply {
                        if !subject_is_valid(r) {
                            send_err(&tx, "Invalid Subject");
                            continue;
                        }
                    }
                    server.publish(
                        cid,
                        &account,
                        &subject,
                        reply.as_deref(),
                        Some(&headers),
                        &payload,
                    );
                    send_ok(&tx, verbose);
                }
                Command::Ping => {
                    let _ = tx.try_send(Bytes::from_static(b"PONG\r\n"));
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
    drop(tx);
    let _ = writer.await;
    tracing::debug!(cid, "client disconnected");
}

async fn writer_task<W>(mut wr: W, mut rx: mpsc::Receiver<Bytes>)
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    // Burst coalescing: block for the first frame, drain everything already
    // queued into one contiguous buffer and write it in a single syscall.
    // (Vectored writev was tried and measured SLOWER on Windows: WSASend
    // per-buffer overhead beats the saved memcpy.)
    let mut buf = BytesMut::with_capacity(64 * 1024);
    loop {
        match rx.recv().await {
            Some(data) => buf.extend_from_slice(&data),
            None => break,
        }
        while buf.len() < MAX_WRITE_BATCH {
            match rx.try_recv() {
                Ok(data) => buf.extend_from_slice(&data),
                Err(_) => break,
            }
        }
        if wr.write_all(&buf).await.is_err() {
            break;
        }
        buf.clear();
    }
    let _ = wr.shutdown().await;
}

fn send_ok(tx: &mpsc::Sender<Bytes>, verbose: bool) {
    if verbose {
        let _ = tx.try_send(Bytes::from_static(b"+OK\r\n"));
    }
}

/// Constant-time string equality, to avoid leaking credential contents
/// through comparison timing.
fn ct_eq(a: &str, b: &str) -> bool {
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

fn send_err(tx: &mpsc::Sender<Bytes>, msg: &str) {
    let _ = tx.try_send(Bytes::from(format!("-ERR '{}'\r\n", msg)));
}
