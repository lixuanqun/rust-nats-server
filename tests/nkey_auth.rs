//! Integration tests for NKey challenge-response authentication.

use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use rust_nats_server::nkeys::encode_user_pubkey;
use rust_nats_server::server::Server;
use rust_nats_server::Options;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const SEED: [u8; 32] = [7u8; 32];
const OTHER_SEED: [u8; 32] = [9u8; 32];

// ring 0.17 cannot export an Ed25519 public key, so tests generate and
// sign with ed25519-dalek; the server verifies via ring.
fn keypair(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed)
}

fn pubkey_str(pair: &SigningKey) -> String {
    encode_user_pubkey(&pair.verifying_key().to_bytes())
}

async fn spawn_nkey_server(keys: Vec<String>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let opts = Options {
        nkeys: keys,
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
    /// Connect and return the parsed INFO json.
    async fn connect(port: u16) -> (Self, serde_json::Value) {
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
        assert!(info.starts_with("INFO "), "expected INFO, got {}", info);
        let v: serde_json::Value = serde_json::from_str(info["INFO ".len()..].trim()).unwrap();
        (raw, v)
    }

    async fn send(&mut self, data: &str) {
        self.w.write_all(data.as_bytes()).await.unwrap();
        self.w.flush().await.unwrap();
    }

    async fn read_line(&mut self) -> Option<String> {
        let mut line = String::new();
        match tokio::time::timeout(Duration::from_secs(5), self.r.read_line(&mut line)).await {
            Ok(Ok(0)) => None,
            Ok(Ok(_)) => Some(line.trim_end().to_string()),
            _ => None,
        }
    }

    async fn drain(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        while let Some(l) = self.read_line().await {
            out.push(l);
        }
        out
    }
}

fn signed_connect(nkey: &str, pair: &SigningKey, nonce: &str) -> String {
    let sig = pair.sign(nonce.as_bytes());
    format!(
        "CONNECT {{\"verbose\":true,\"nkey\":\"{}\",\"sig\":\"{}\"}}\r\n",
        nkey,
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    )
}

#[tokio::test]
async fn info_carries_nonce_and_auth_required() {
    let pair = keypair(&SEED);
    let port = spawn_nkey_server(vec![pubkey_str(&pair)]).await;
    let (_, info) = Raw::connect(port).await;
    assert_eq!(info["auth_required"], true);
    let nonce = info["nonce"].as_str().expect("nonce required");
    assert_eq!(nonce.len(), 15, "nonce must be 15 base64 chars");
}

#[tokio::test]
async fn nonce_is_unique_per_connection() {
    let pair = keypair(&SEED);
    let port = spawn_nkey_server(vec![pubkey_str(&pair)]).await;
    let (_, i1) = Raw::connect(port).await;
    let (_, i2) = Raw::connect(port).await;
    assert_ne!(
        i1["nonce"], i2["nonce"],
        "each connection gets a fresh nonce"
    );
}

#[tokio::test]
async fn correct_signature_accepted() {
    let pair = keypair(&SEED);
    let nkey = pubkey_str(&pair);
    let port = spawn_nkey_server(vec![nkey.clone()]).await;
    let (mut c, info) = Raw::connect(port).await;
    let nonce = info["nonce"].as_str().unwrap();

    c.send(&signed_connect(&nkey, &pair, nonce)).await;
    assert_eq!(c.read_line().await.as_deref(), Some("+OK"));

    // Connection is fully usable after auth.
    c.send("SUB nkey.test 1\r\n").await;
    assert_eq!(c.read_line().await.as_deref(), Some("+OK"));
    c.send("PUB nkey.test 2\r\nhi\r\n").await;
    let msg = c.read_line().await.unwrap();
    assert!(msg.starts_with("MSG nkey.test 1 2"), "{}", msg);
}

#[tokio::test]
async fn wrong_signature_rejected() {
    let pair = keypair(&SEED);
    let nkey = pubkey_str(&pair);
    let port = spawn_nkey_server(vec![nkey.clone()]).await;
    let (mut c, _info) = Raw::connect(port).await;

    // Sign the wrong challenge (not this connection's nonce).
    c.send(&signed_connect(&nkey, &pair, "AAAAAAAAAAAAAAA"))
        .await;
    let lines = c.drain().await;
    assert_eq!(
        lines.first().map(|l| l.as_str()),
        Some("-ERR 'Authorization Violation'")
    );
}

#[tokio::test]
async fn unconfigured_nkey_rejected() {
    let allowed = keypair(&SEED);
    let intruder = keypair(&OTHER_SEED);
    let port = spawn_nkey_server(vec![pubkey_str(&allowed)]).await;
    let (mut c, info) = Raw::connect(port).await;
    let nonce = info["nonce"].as_str().unwrap();

    // Valid signature, but the public key is not in the allow-list.
    let intruder_nkey = pubkey_str(&intruder);
    c.send(&signed_connect(&intruder_nkey, &intruder, nonce))
        .await;
    let lines = c.drain().await;
    assert_eq!(
        lines.first().map(|l| l.as_str()),
        Some("-ERR 'Authorization Violation'")
    );
}

#[tokio::test]
async fn missing_sig_rejected() {
    let pair = keypair(&SEED);
    let nkey = pubkey_str(&pair);
    let port = spawn_nkey_server(vec![nkey.clone()]).await;
    let (mut c, _info) = Raw::connect(port).await;

    c.send(&format!(
        "CONNECT {{\"verbose\":true,\"nkey\":\"{}\"}}\r\n",
        nkey
    ))
    .await;
    let lines = c.drain().await;
    assert_eq!(
        lines.first().map(|l| l.as_str()),
        Some("-ERR 'Authorization Violation'")
    );
}

#[tokio::test]
async fn command_before_connect_rejected_with_nkeys() {
    let pair = keypair(&SEED);
    let port = spawn_nkey_server(vec![pubkey_str(&pair)]).await;
    let (mut c, _) = Raw::connect(port).await;
    c.send("PING\r\n").await;
    let lines = c.drain().await;
    assert!(
        lines.iter().any(|l| l.contains("Authorization Violation")),
        "expected auth error, got {:?}",
        lines
    );
}
