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
        }
    }
}
