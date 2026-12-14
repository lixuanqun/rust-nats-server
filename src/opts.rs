/// Server configuration.
#[derive(Debug, Clone)]
pub struct Options {
    pub host: String,
    pub port: u16,
    /// Maximum payload size in bytes accepted for a single `PUB`.
    pub max_payload: usize,
    pub server_name: String,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            host: "0.0.0.0".to_string(),
            port: 4222,
            max_payload: 1024 * 1024,
            server_name: "rust-nats-server".to_string(),
        }
    }
}
