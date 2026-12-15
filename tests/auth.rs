//! Integration tests for token authentication.

use std::time::Duration;

use rust_nats_server::opts::UserCred;
use rust_nats_server::server::Server;
use rust_nats_server::Options;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const TOKEN: &str = "s3cret-token";

async fn spawn_auth_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let opts = Options {
        auth_token: Some(TOKEN.to_string()),
        ..Default::default()
    };
    let server = Server::new(opts);
    tokio::spawn(async move {
        let _ = server.serve(listener).await;
    });
    port
}

struct Raw {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
}

impl Raw {
    /// Connect and read the INFO line (returned raw).
    async fn connect(port: u16) -> (Self, String) {
        let mut s = None;
        for _ in 0..50 {
            if let Ok(st) = TcpStream::connect(("127.0.0.1", port)).await {
                s = Some(st);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let st = s.expect("server did not come up");
        st.set_nodelay(true).unwrap();
        let (r, w) = st.into_split();
        let mut raw = Self {
            r: BufReader::new(r),
            w,
        };
        let mut info = String::new();
        raw.r.read_line(&mut info).await.unwrap();
        (raw, info)
    }

    async fn send(&mut self, data: &str) {
        self.w.write_all(data.as_bytes()).await.unwrap();
        self.w.flush().await.unwrap();
    }

    /// Read the next non-empty line; None on EOF (server closed).
    async fn read_line(&mut self) -> Option<String> {
        let mut line = String::new();
        match tokio::time::timeout(Duration::from_secs(5), self.r.read_line(&mut line)).await {
            Ok(Ok(0)) => None,
            Ok(Ok(_)) => Some(line.trim_end().to_string()),
            _ => None,
        }
    }

    /// Read lines until EOF or timeout; returns everything received.
    async fn drain(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        while let Some(l) = self.read_line().await {
            out.push(l);
        }
        out
    }
}

#[tokio::test]
async fn info_advertises_auth_required() {
    let port = spawn_auth_server().await;
    let (_, info) = Raw::connect(port).await;
    let v: serde_json::Value = serde_json::from_str(&info["INFO ".len()..]).unwrap();
    assert_eq!(v["auth_required"], true);
}

#[tokio::test]
async fn command_before_connect_rejected() {
    let port = spawn_auth_server().await;
    let (mut c, _) = Raw::connect(port).await;
    c.send("PING\r\n").await;
    let lines = c.drain().await;
    assert!(
        lines.iter().any(|l| l.contains("Authorization Violation")),
        "expected auth error, got {:?}",
        lines
    );
    // Server must close the connection; no PONG.
    assert!(!lines.iter().any(|l| l == "PONG"), "{:?}", lines);
}

#[tokio::test]
async fn wrong_token_rejected() {
    let port = spawn_auth_server().await;
    let (mut c, _) = Raw::connect(port).await;
    c.send("CONNECT {\"verbose\":true,\"auth_token\":\"wrong\"}\r\n")
        .await;
    let lines = c.drain().await;
    assert_eq!(
        lines.first().map(|l| l.as_str()),
        Some("-ERR 'Authorization Violation'")
    );
}

#[tokio::test]
async fn missing_token_rejected() {
    let port = spawn_auth_server().await;
    let (mut c, _) = Raw::connect(port).await;
    c.send("CONNECT {\"verbose\":true}\r\n").await;
    let lines = c.drain().await;
    assert_eq!(
        lines.first().map(|l| l.as_str()),
        Some("-ERR 'Authorization Violation'")
    );
}

#[tokio::test]
async fn correct_token_accepted() {
    let port = spawn_auth_server().await;
    let (mut c, _) = Raw::connect(port).await;
    c.send(&format!(
        "CONNECT {{\"verbose\":true,\"auth_token\":\"{}\"}}\r\n",
        TOKEN
    ))
    .await;
    assert_eq!(c.read_line().await.as_deref(), Some("+OK"));

    // Full pub/sub round-trip works after auth.
    c.send("SUB auth.test 1\r\n").await;
    assert_eq!(c.read_line().await.as_deref(), Some("+OK"));
    c.send("PUB auth.test 2\r\nhi\r\n").await;
    // Self-delivered MSG is queued before the PUB's +OK (same order as the
    // Go server: delivery happens during PUB processing).
    let msg = c.read_line().await.unwrap();
    assert!(msg.starts_with("MSG auth.test 1 2"), "{}", msg);
    let mut payload = [0u8; 4]; // "hi" + CRLF
    c.r.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload[..2], b"hi");
    assert_eq!(c.read_line().await.as_deref(), Some("+OK"));
}

#[tokio::test]
async fn token_field_alias_accepted() {
    // Some clients send "token" instead of "auth_token".
    let port = spawn_auth_server().await;
    let (mut c, _) = Raw::connect(port).await;
    c.send(&format!(
        "CONNECT {{\"verbose\":true,\"token\":\"{}\"}}\r\n",
        TOKEN
    ))
    .await;
    assert_eq!(c.read_line().await.as_deref(), Some("+OK"));
}

#[tokio::test]
async fn no_auth_server_accepts_plain_connect() {
    // Default server (no token) keeps the old behavior.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = Server::new(Options::default());
    tokio::spawn(async move {
        let _ = server.serve(listener).await;
    });

    let (mut c, info) = Raw::connect(port).await;
    let v: serde_json::Value = serde_json::from_str(&info["INFO ".len()..]).unwrap();
    assert_eq!(v["auth_required"], false);
    c.send("CONNECT {\"verbose\":true}\r\n").await;
    assert_eq!(c.read_line().await.as_deref(), Some("+OK"));
    c.send("PING\r\n").await;
    assert_eq!(c.read_line().await.as_deref(), Some("PONG"));
}

// ---- users (name/password) authentication ----

async fn spawn_users_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let opts = Options {
        users: vec![
            UserCred::global("alice", "secret1"),
            UserCred::global("bob", "secret2"),
        ],
        ..Default::default()
    };
    let server = Server::new(opts);
    tokio::spawn(async move {
        let _ = server.serve(listener).await;
    });
    port
}

#[tokio::test]
async fn users_info_advertises_auth_required() {
    let port = spawn_users_server().await;
    let (_, info) = Raw::connect(port).await;
    let v: serde_json::Value = serde_json::from_str(&info["INFO ".len()..]).unwrap();
    assert_eq!(v["auth_required"], true);
}

#[tokio::test]
async fn users_correct_credentials_accepted() {
    let port = spawn_users_server().await;
    let (mut c, _) = Raw::connect(port).await;
    c.send("CONNECT {\"verbose\":true,\"user\":\"bob\",\"pass\":\"secret2\"}\r\n")
        .await;
    assert_eq!(c.read_line().await.as_deref(), Some("+OK"));
    // Full round-trip after auth.
    c.send("SUB users.test 1\r\n").await;
    assert_eq!(c.read_line().await.as_deref(), Some("+OK"));
    c.send("PUB users.test 2\r\nhi\r\n").await;
    let msg = c.read_line().await.unwrap();
    assert!(msg.starts_with("MSG users.test 1 2"), "{}", msg);
}

#[tokio::test]
async fn users_wrong_password_rejected() {
    let port = spawn_users_server().await;
    let (mut c, _) = Raw::connect(port).await;
    c.send("CONNECT {\"verbose\":true,\"user\":\"alice\",\"pass\":\"wrong\"}\r\n")
        .await;
    let lines = c.drain().await;
    assert_eq!(
        lines.first().map(|l| l.as_str()),
        Some("-ERR 'Authorization Violation'")
    );
}

#[tokio::test]
async fn users_unknown_user_rejected() {
    let port = spawn_users_server().await;
    let (mut c, _) = Raw::connect(port).await;
    c.send("CONNECT {\"verbose\":true,\"user\":\"eve\",\"pass\":\"secret1\"}\r\n")
        .await;
    let lines = c.drain().await;
    assert_eq!(
        lines.first().map(|l| l.as_str()),
        Some("-ERR 'Authorization Violation'")
    );
}

#[tokio::test]
async fn users_missing_credentials_rejected() {
    let port = spawn_users_server().await;
    let (mut c, _) = Raw::connect(port).await;
    c.send("CONNECT {\"verbose\":true}\r\n").await;
    let lines = c.drain().await;
    assert_eq!(
        lines.first().map(|l| l.as_str()),
        Some("-ERR 'Authorization Violation'")
    );
}

#[tokio::test]
async fn users_take_precedence_over_token() {
    // When both are configured, user/pass is the accepted credential path.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let opts = Options {
        auth_token: Some("tok".to_string()),
        users: vec![UserCred::global("alice", "secret1")],
        ..Default::default()
    };
    let server = Server::new(opts);
    tokio::spawn(async move {
        let _ = server.serve(listener).await;
    });

    let (mut c, _) = Raw::connect(port).await;
    // Valid token but users configured -> rejected (Go semantics: users win).
    c.send("CONNECT {\"verbose\":true,\"auth_token\":\"tok\"}\r\n")
        .await;
    let lines = c.drain().await;
    assert_eq!(
        lines.first().map(|l| l.as_str()),
        Some("-ERR 'Authorization Violation'")
    );
}
