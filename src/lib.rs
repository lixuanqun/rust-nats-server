pub mod client;
pub mod gateway;
pub mod jetstream;
pub mod jwt;
pub mod leaf;
pub mod monitor;
pub mod mqtt;
pub mod nkeys;
pub mod opts;
pub mod proto;
pub mod route;
pub mod s2frame;
pub mod server;
pub mod sublist;
pub mod websocket;
pub mod x509lite;

pub use opts::Options;

use tokio::net::TcpListener;

/// Convenience entrypoint: run a server on an already-bound listener.
/// Used by tests and embedders.
pub async fn start(opts: Options, listener: TcpListener) -> std::io::Result<()> {
    let server = server::Server::new(opts);
    server.serve(listener).await
}
