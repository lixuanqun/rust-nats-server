use anyhow::{bail, Context, Result};
use rust_nats_server::opts::Options;
use rust_nats_server::server::Server;

const HELP: &str = "\
rust-nats-server — a Rust implementation of the NATS core protocol

USAGE:
    rust-nats-server [OPTIONS]

OPTIONS:
    -p, --port <PORT>           Port to listen on (default: 4222)
    -H, --host <HOST>           Host/address to bind (default: 0.0.0.0)
        --max-payload <BYTES>   Maximum payload size (default: 1048576)
        --name <NAME>           Server name reported in INFO
    -h, --help                  Print this help message
    -V, --version               Print version information

ENV:
    RUST_LOG                    Log filter, e.g. RUST_LOG=debug (default: info)
";

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let opts = parse_args()?;
    let server = Server::new(opts);
    server.run().await.context("server failed")
}

fn parse_args() -> Result<Options> {
    let mut o = Options::default();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{}", HELP);
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("rust-nats-server {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "-p" | "--port" => {
                let v = args.next().context("--port requires a value")?;
                o.port = v.parse().context("invalid port")?;
            }
            "-H" | "--host" => {
                o.host = args.next().context("--host requires a value")?;
            }
            "--max-payload" => {
                let v = args.next().context("--max-payload requires a value")?;
                o.max_payload = v.parse().context("invalid max payload")?;
            }
            "--name" => {
                o.server_name = args.next().context("--name requires a value")?;
            }
            other => bail!("unknown argument: {} (try --help)", other),
        }
    }
    Ok(o)
}
