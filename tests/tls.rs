//! Integration tests for client TLS: plaintext INFO -> handshake upgrade,
//! protocol over the tunnel, and rejection of non-TLS garbage.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rust_nats_server::server::Server;
use rust_nats_server::Options;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

type TlsStream = tokio_rustls::client::TlsStream<TcpStream>;
type TlsRw = (
    BufReader<tokio::io::ReadHalf<TlsStream>>,
    tokio::io::WriteHalf<TlsStream>,
);

/// Test-only verifier: accepts the self-signed certificate.
#[derive(Debug)]
struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
        ]
    }
}

/// Per-process counter: guarantees unique cert dirs even when parallel
/// test threads observe the same clock tick (a nanos-only suffix collided
/// under load, mixing cert/key files between tests).
static CERT_DIR_N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn write_certs(tag: &str) -> (PathBuf, PathBuf) {
    let n = CERT_DIR_N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "rust-nats-tls-{}-{}-{}-{}",
        tag,
        std::process::id(),
        nanos,
        n
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.key_pair.serialize_pem()).unwrap();
    (cert, key)
}

async fn spawn_tls_server(users: Vec<rust_nats_server::opts::UserCred>) -> u16 {
    let (cert, key) = write_certs("srv");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let opts = Options {
        tls_cert: Some(cert.to_string_lossy().to_string()),
        tls_key: Some(key.to_string_lossy().to_string()),
        users,
        ..Default::default()
    };
    // Server::new loads the PEM files synchronously.
    let server = Server::new(opts);
    tokio::spawn(async move {
        let _ = server.serve(listener).await;
    });
    // Wait for the listener task to start accepting.
    for _ in 0..50 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    port
}

/// Read the plaintext INFO, assert tls_required, then upgrade to TLS.
async fn tls_connect(port: u16) -> TlsRw {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut br = BufReader::new(tcp);
    let mut info = String::new();
    tokio::time::timeout(Duration::from_secs(5), br.read_line(&mut info))
        .await
        .expect("INFO timed out")
        .unwrap();
    assert!(info.starts_with("INFO "), "expected INFO, got: {}", info);
    let v: serde_json::Value = serde_json::from_str(info["INFO ".len()..].trim()).unwrap();
    assert_eq!(v["tls_required"], true, "INFO must advertise tls_required");
    let tcp = br.into_inner();

    // ring provider: deprecated upstream (no PQ), but builds everywhere;
    // matches the server's choice. See src/server.rs.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let domain = ServerName::try_from("localhost").unwrap().to_owned();
    let tls = tokio::time::timeout(Duration::from_secs(5), connector.connect(domain, tcp))
        .await
        .expect("TLS handshake timed out")
        .expect("TLS handshake failed");
    let (rd, wr) = tokio::io::split(tls);
    (BufReader::new(rd), wr)
}

async fn send(w: &mut tokio::io::WriteHalf<TlsStream>, data: &[u8]) {
    tokio::time::timeout(Duration::from_secs(5), w.write_all(data))
        .await
        .unwrap()
        .unwrap();
    w.flush().await.unwrap();
}

async fn read_line(r: &mut BufReader<tokio::io::ReadHalf<TlsStream>>) -> String {
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(5), r.read_line(&mut line))
        .await
        .expect("read timed out")
        .unwrap();
    line.trim_end().to_string()
}

#[tokio::test]
async fn tls_pubsub_roundtrip() {
    let port = spawn_tls_server(vec![]).await;
    let (mut r, mut w) = tls_connect(port).await;

    send(&mut w, b"CONNECT {\"verbose\":false}\r\n").await;
    send(&mut w, b"SUB tls.test 1\r\n").await;
    send(&mut w, b"PUB tls.test 5\r\nhello\r\n").await;

    // Self-delivery: read the MSG frame over the tunnel.
    let msg = loop {
        let line = read_line(&mut r).await;
        if line.starts_with("MSG ") {
            break line;
        }
        assert!(!line.starts_with("-ERR"), "server error: {}", line);
    };
    let parts: Vec<&str> = msg.split_whitespace().collect();
    assert_eq!(parts[1], "tls.test");
    let nbytes: usize = parts.last().unwrap().parse().unwrap();
    let mut payload = vec![0u8; nbytes + 2];
    tokio::time::timeout(Duration::from_secs(5), r.read_exact(&mut payload))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&payload[..nbytes], b"hello");

    // PING/PONG over TLS.
    send(&mut w, b"PING\r\n").await;
    assert_eq!(read_line(&mut r).await, "PONG");
}

#[tokio::test]
async fn tls_with_users_auth() {
    let port = spawn_tls_server(vec![rust_nats_server::opts::UserCred::global(
        "alice", "secret1",
    )])
    .await;

    // Wrong password -> -ERR and the server closes.
    let (mut r, mut w) = tls_connect(port).await;
    send(
        &mut w,
        b"CONNECT {\"verbose\":true,\"user\":\"alice\",\"pass\":\"nope\"}\r\n",
    )
    .await;
    assert_eq!(read_line(&mut r).await, "-ERR 'Authorization Violation'");

    // Correct credentials -> works.
    let (mut r, mut w) = tls_connect(port).await;
    send(
        &mut w,
        b"CONNECT {\"verbose\":true,\"user\":\"alice\",\"pass\":\"secret1\"}\r\n",
    )
    .await;
    assert_eq!(read_line(&mut r).await, "+OK");
    send(&mut w, b"PING\r\n").await;
    assert_eq!(read_line(&mut r).await, "PONG");
}

#[tokio::test]
async fn plaintext_garbage_closes_connection() {
    let port = spawn_tls_server(vec![]).await;
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut br = BufReader::new(tcp);
    let mut info = String::new();
    br.read_line(&mut info).await.unwrap(); // consume plaintext INFO
    let mut tcp = br.into_inner();

    // Speak non-TLS bytes: the handshake must fail and the server must hang up.
    tcp.write_all(b"CONNECT {}\r\nPING\r\n").await.unwrap();
    tcp.flush().await.unwrap();
    let mut rest = Vec::new();
    let done = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut rest)).await;
    assert!(
        done.is_ok(),
        "server must close a connection that fails the TLS handshake"
    );
}
