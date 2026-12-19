//! Minimal HTTP monitoring server, mirroring the Go server's endpoints:
//! `/varz`, `/connz`, `/subsz`, `/routez`, `/gatewayz`, `/leafz`,
//! `/accstatz`, `/healthz`.
//!
//! Hand-rolled HTTP/1.1 (single request per connection, `Connection: close`)
//! to keep the dependency footprint at zero — the same philosophy as Core
//! NATS itself.

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::server::Server;

const MAX_REQ: usize = 8192;

/// One query parameter's value from a raw request path.
fn query_param<'a>(raw_path: &'a str, key: &str) -> Option<&'a str> {
    let q = raw_path.split_once('?')?.1;
    q.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (k == key).then_some(v)
    })
}

/// Go's decodeBool (strconv.ParseBool) for a query parameter.
fn query_bool(raw_path: &str, key: &str) -> bool {
    matches!(
        query_param(raw_path, key),
        Some("1") | Some("t") | Some("T") | Some("true") | Some("TRUE") | Some("True")
    )
}

/// Go's decodeBool with its exact 400 body (strict variant used by
/// /subsz, where Go surfaces decode errors).
fn decode_bool_strict(raw_path: &str, key: &str) -> Result<bool, String> {
    match query_param(raw_path, key) {
        None | Some("") => Ok(false),
        Some("1") | Some("t") | Some("T") | Some("true") | Some("TRUE") | Some("True") => Ok(true),
        Some("0") | Some("f") | Some("F") | Some("false") | Some("FALSE") | Some("False") => {
            Ok(false)
        }
        Some(v) => Err(format!(
            "Error decoding boolean for '{}': strconv.ParseBool: parsing \"{}\": invalid syntax",
            key, v
        )),
    }
}

/// Go's decodeInt (strconv.Atoi) with its exact 400 body.
fn decode_int_strict(raw_path: &str, key: &str) -> Result<i64, String> {
    match query_param(raw_path, key) {
        None | Some("") => Ok(0),
        Some(v) => v.parse::<i64>().map_err(|_| {
            format!(
                "Error decoding int for '{}': strconv.Atoi: parsing \"{}\": invalid syntax",
                key, v
            )
        }),
    }
}

pub async fn serve_http(server: Arc<Server>, listener: TcpListener) -> std::io::Result<()> {
    let local = listener.local_addr()?;
    tracing::info!(%local, "HTTP monitor listening (/varz /connz /subsz /routez /gatewayz /leafz /accstatz /healthz)");
    loop {
        let (stream, _) = listener.accept().await?;
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            if let Err(e) = handle_http(srv, stream).await {
                tracing::debug!(error = %e, "monitor connection closed");
            }
        });
    }
}

async fn handle_http(server: Arc<Server>, mut stream: TcpStream) -> std::io::Result<()> {
    let mut buf = vec![0u8; MAX_REQ];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let mut parts = req.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/");

    let (status, ctype, body) = if method != "GET" && method != "HEAD" {
        (
            "405 Method Not Allowed",
            "text/plain",
            "method not allowed\n".to_string(),
        )
    } else {
        match path {
            "/varz" => ("200 OK", "application/json", server.varz_json()),
            // Go: /connz?subs=1|detail&auth=1&acc=&offset=&limit= —
            // decodeBool/decodeInt failures answer 400 with Go's texts.
            "/connz" => {
                let parsed = (|| -> Result<(u8, bool, Option<&str>, i64, i64), String> {
                    let subs_mode = match query_param(raw_path, "subs") {
                        None | Some("") => 0,
                        Some(v) if v.eq_ignore_ascii_case("detail") => 2,
                        Some(_) => u8::from(decode_bool_strict(raw_path, "subs")?),
                    };
                    Ok((
                        subs_mode,
                        decode_bool_strict(raw_path, "auth")?,
                        query_param(raw_path, "acc").filter(|a| !a.is_empty()),
                        decode_int_strict(raw_path, "offset")?,
                        decode_int_strict(raw_path, "limit")?,
                    ))
                })();
                match parsed {
                    Ok((subs_mode, auth, acc, offset, limit)) => (
                        "200 OK",
                        "application/json",
                        server.connz_json(subs_mode, auth, acc, offset, limit),
                    ),
                    Err(e) => ("400 Bad Request", "text/plain", e),
                }
            }
            // Go: /subsz?subs=1&offset=&limit=&acc=&test= — bad params
            // and an invalid test subject answer 400 with Go's exact
            // body text.
            "/subsz" => {
                let parsed = decode_bool_strict(raw_path, "subs")
                    .and_then(|subs| {
                        Ok((
                            subs,
                            decode_int_strict(raw_path, "offset")?,
                            decode_int_strict(raw_path, "limit")?,
                        ))
                    })
                    .and_then(|(subs, offset, limit)| {
                        server.subsz_json(
                            subs,
                            offset,
                            limit,
                            query_param(raw_path, "acc").filter(|a| !a.is_empty()),
                            query_param(raw_path, "test").filter(|t| !t.is_empty()),
                        )
                    });
                match parsed {
                    Ok(b) => ("200 OK", "application/json", b),
                    Err(e) => ("400 Bad Request", "text/plain", e),
                }
            }
            "/routez" => ("200 OK", "application/json", server.routez_json()),
            "/gatewayz" => ("200 OK", "application/json", server.gatewayz_json()),
            // Go: /leafz?subs=1 includes subscriptions_list, ?acc=NAME
            // filters by the bound account.
            "/leafz" => (
                "200 OK",
                "application/json",
                server.leafz_json(
                    query_bool(raw_path, "subs"),
                    query_param(raw_path, "acc").filter(|a| !a.is_empty()),
                ),
            ),
            // Go: /accstatz?unused=true includes accounts with no local
            // conns/leafs.
            "/accstatz" => (
                "200 OK",
                "application/json",
                server.accstatz_json(query_bool(raw_path, "unused")),
            ),
            // Go's /healthz: JSON HealthStatus; every boolean parameter
            // runs through decodeBool (400 with Go's exact text on
            // garbage), js/leaf/operator flags gate the checks, and
            // account/stream/consumer drive the JS asset checks.
            "/healthz" => {
                let parsed = (|| -> Result<crate::server::HealthzOpts, String> {
                    let b = |k: &str| decode_bool_strict(raw_path, k);
                    // These three are decode-checked but not enforced
                    // (documented divergence in Server::healthz).
                    b("js-meta-only")?;
                    b("leaf-remotes-connected")?;
                    b("operators-valid")?;
                    let sp = |k: &str| {
                        query_param(raw_path, k)
                            .filter(|v| !v.is_empty())
                            .map(String::from)
                    };
                    Ok(crate::server::HealthzOpts {
                        js_enabled: b("js-enabled")?,
                        js_enabled_only: b("js-enabled-only")?,
                        js_server_only: b("js-server-only")?,
                        details: b("details")?,
                        account: sp("account"),
                        stream: sp("stream"),
                        consumer: sp("consumer"),
                    })
                })();
                match parsed {
                    Ok(opts) => {
                        let (code, body) = server.healthz(&opts);
                        let status = match code {
                            200 => "200 OK",
                            400 => "400 Bad Request",
                            404 => "404 Not Found",
                            503 => "503 Service Unavailable",
                            _ => "500 Internal Server Error",
                        };
                        (status, "application/json", body)
                    }
                    Err(e) => ("400 Bad Request", "text/plain", e),
                }
            }
            "/" => (
                "200 OK",
                "text/html",
                INDEX_HTML.replace("{VERSION}", env!("CARGO_PKG_VERSION")),
            ),
            _ => ("404 Not Found", "text/plain", "not found\n".to_string()),
        }
    };

    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n{}",
        status,
        ctype,
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.shutdown().await
}

const INDEX_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>rust-nats-server {VERSION}</title></head>
<body>
<h2>rust-nats-server {VERSION}</h2>
<ul>
  <li><a href="/varz">/varz</a> — general server information</li>
  <li><a href="/connz">/connz</a> — connection information</li>
  <li><a href="/subsz">/subsz</a> — subscription information</li>
  <li><a href="/routez">/routez</a> — route (cluster) connections</li>
  <li><a href="/gatewayz">/gatewayz</a> — gateway connections</li>
  <li><a href="/leafz">/leafz</a> — leafnode connections</li>
  <li><a href="/accstatz">/accstatz</a> — per-account traffic statistics</li>
  <li><a href="/healthz">/healthz</a> — health check</li>
</ul>
</body>
</html>
"#;
