//! Minimal HTTP monitoring server, mirroring the Go server's endpoints:
//! `/varz`, `/connz`, `/subsz`, `/healthz`.
//!
//! Hand-rolled HTTP/1.1 (single request per connection, `Connection: close`)
//! to keep the dependency footprint at zero — the same philosophy as Core
//! NATS itself.

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::server::Server;

const MAX_REQ: usize = 8192;

pub async fn serve_http(server: Arc<Server>, listener: TcpListener) -> std::io::Result<()> {
    let local = listener.local_addr()?;
    tracing::info!(%local, "HTTP monitor listening (/varz /connz /subsz /routez /gatewayz /healthz)");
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
            "/connz" => ("200 OK", "application/json", server.connz_json()),
            "/subsz" => ("200 OK", "application/json", server.subsz_json()),
            "/routez" => ("200 OK", "application/json", server.routez_json()),
            "/gatewayz" => ("200 OK", "application/json", server.gatewayz_json()),
            "/healthz" => ("200 OK", "text/plain", "ok\n".to_string()),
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
  <li><a href="/healthz">/healthz</a> — health check</li>
</ul>
</body>
</html>
"#;
