/// Server configuration.
#[derive(Debug, Clone)]
pub struct Options {
    pub host: String,
    pub port: u16,
    /// Maximum payload size in bytes accepted for a single `PUB`.
    pub max_payload: usize,
    pub server_name: String,
    /// HTTP monitoring port (`/varz`, `/connz`, `/subsz`, `/healthz`).
    /// Disabled when `None`, matching the Go server's `-m` behavior.
    pub monitor_port: Option<u16>,
    /// Connection token. When set, INFO advertises `auth_required: true`
    /// and clients must send a matching `auth_token` in CONNECT.
    pub auth_token: Option<String>,
    /// User/password credentials. When non-empty, CONNECT must carry a
    /// matching `user`/`pass` pair (takes precedence over `auth_token`).
    pub users: Vec<(String, String)>,
    /// Allowed user NKeys (strkey "U..." public keys). When non-empty,
    /// INFO carries a fresh per-connection nonce and CONNECT must carry
    /// a matching `nkey` + `sig` (Ed25519 signature of the nonce).
    /// Checked after `users`, before `auth_token`.
    pub nkeys: Vec<String>,
    /// PEM certificate chain file. When set (with `tls_key`), client
    /// connections are upgraded to TLS after the initial plaintext INFO.
    pub tls_cert: Option<String>,
    /// PEM private key file for `tls_cert`.
    pub tls_key: Option<String>,
    /// Enable JetStream (persistent streams + pull consumers).
    pub jetstream: bool,
    /// JetStream storage directory.
    pub store_dir: String,
    /// Port accepting inbound route connections. Clustering is disabled
    /// when `None`.
    pub cluster_port: Option<u16>,
    /// Cluster name; routes to servers with a different name are rejected.
    pub cluster_name: String,
    /// Outbound route URLs (e.g. `nats://host:6222`) to dial and redial.
    pub routes: Vec<String>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            host: "0.0.0.0".to_string(),
            port: 4222,
            max_payload: 1024 * 1024,
            server_name: "rust-nats-server".to_string(),
            monitor_port: None,
            auth_token: None,
            users: Vec::new(),
            nkeys: Vec::new(),
            tls_cert: None,
            tls_key: None,
            jetstream: false,
            store_dir: "rust-nats-jetstream".to_string(),
            cluster_port: None,
            cluster_name: "rust-nats-cluster".to_string(),
            routes: Vec::new(),
        }
    }
}
