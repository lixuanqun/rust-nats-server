use anyhow::{bail, Context, Result};
use rust_nats_server::opts::Options;
use rust_nats_server::server::Server;
use std::sync::Arc;
use tokio::net::TcpListener;

const HELP: &str = "\
rust-nats-server — a Rust implementation of the NATS core protocol

USAGE:
    rust-nats-server [OPTIONS]

OPTIONS:
    -p, --port <PORT>           Port to listen on (default: 4222)
    -H, --host <HOST>           Host/address to bind (default: 0.0.0.0)
        --client-advertise <HP> Client-facing advertise host:port for
                                cluster discovery (Go's client_advertise;
                                goes into connect_urls cluster-wide)
        --websocket-port <PORT> Accept NATS clients over WebSocket
                                (Go's websocket.port; wss:// when TLS is
                                configured, else requires --websocket-no-tls)
        --websocket-no-tls      Permit a plain ws:// listener (Go's
                                websocket.no_tls)
        --websocket-advertise <HP>
                                WebSocket host:port advertised cluster-wide
                                (Go's websocket.advertise; ws clients see
                                it as connect_urls)
        --websocket-compression Negotiate permessage-deflate with ws
                                clients offering it (Go's websocket
                                compression; default off like Go)
        --websocket-same-origin Require ws Origin to match the request
                                Host (Go's websocket.same_origin)
        --websocket-allowed-origin <URL>
                                Allowed ws origin, absolute http(s) URL
                                (Go's websocket.allowed_origins;
                                repeatable)
    -m, --monitor <PORT>        Enable HTTP monitoring on PORT
                                (/varz /connz /subsz /routez /gatewayz
                                 /leafz /accstatz /healthz)
        --auth <TOKEN>          Require TOKEN in the client's CONNECT
        --user <CRED>           Add a user credential (repeatable):
                            NAME:PASS (global account $G) or
                            ACCOUNT:NAME:PASS (account-scoped, isolated
                            subject namespace)
        --nkey <PUBKEY>         Allow a user NKey (U..., repeatable);
                                clients sign the INFO nonce (Ed25519
                                challenge-response)
        --trusted <KEY|FILE>    Trusted operator public key (O...) or file
                                holding it / an operator JWT (repeatable);
                                enables JWT-based accounts
        --account-jwt <F|DIR>   Account JWT file (or directory of *.jwt) to
                                preload, verified against --trusted
                                (repeatable)
    -c, --cluster-port <PORT>   Accept route connections on PORT
        --cluster-name <NAME>   Cluster name (default: rust-nats-cluster)
        --cluster-pool-size <N> Route connections per server pair (Go's
                                cluster.pool_size; default 1, -1 disables
                                pooling; pairs use max of both sides)
        --cluster-pinned-account <ACC>
                                Account with a dedicated route conn (Go's
                                cluster.accounts; repeatable/comma-split).
                                Both ends must pin the same accounts.
        --cluster-no-advertise  Do not advertise/propagate client
                                connect_urls over routes (Go's cluster
                                no_advertise)
        --route <URL>           Remote route to dial, e.g. nats://host:6222
                                (repeatable)
        --cluster-tls-cert <F>  PEM cert chain for route TLS (encrypts all
        --cluster-tls-key <F>   route traffic; both flags required together)
        --cluster-tls-ca <F>    PEM trust anchors for route peers: enables
                                mutual cert validation (Go's cluster ca_file)
        --cluster-user <U>      Route authentication (Go's cluster
        --cluster-pass <P>      authorization { user, password }): require
                                it on inbound routes and send it when
                                dialing (both flags required together;
                                nats://user:pass@host route URLs override)
        --cluster-tls-pinned-cert <HEX>
                                Pin route peers by leaf-cert SPKI sha256
                                (repeatable; both handshake sides, Go's
                                cluster tls pinned_certs)
        --cluster-tls-map       Authenticate route peers by cert subject
                                (candidates must equal --cluster-user;
                                Go's cluster tls map)
        --cluster-tls-check-known-urls
                                Accept route peers whose cert DNS SAN
                                matches a configured route host (Go's
                                verify_cert_and_check_known_urls)
        --cluster-compression <M>
                                Route compression mode (Go parity): off |
                                accept | s2_auto | s2_uncompressed | s2_fast
                                | s2_better | s2_best
        --leaf-listen <PORT>    Accept leafnode connections on PORT
                                (this server acts as the hub)
        --leaf-remote <URL>     Hub to connect to as a leafnode, e.g.
                                nats-leaf://host:7422 or ws://host:7522
                                / wss://host:7523 (repeatable)
        --leaf-tls-cert <F>     PEM cert chain for leafnode TLS (hub sends
        --leaf-tls-key <F>      INFO first, then upgrades; both together)
        --leaf-tls-ca <F>       PEM trust anchors for leafnode peers:
                                enables mutual cert validation
        --leaf-auth-token <T>   Hub: require token T in leaf CONNECT
        --leaf-auth-user <U>    Hub: require user U in leaf CONNECT
        --leaf-auth-pass <P>    Hub: password paired with --leaf-auth-user
        --leaf-creds <FILE>     Spoke: .creds file (JWT + seed); CONNECT
                                carries jwt + sig over the hub nonce
        --leaf-nkey-seed <S|F>  Spoke: NKey seed (S... inline or file);
                                CONNECT carries nkey + sig
        --leaf-compression <M>  Leafnode compression mode (both roles):
                                off | accept | s2_auto | s2_uncompressed |
                                s2_fast | s2_better | s2_best (Go parity)
        --leaf-ws-compression   Spoke: offer permessage-deflate when
                                dialing ws:// / wss:// leaf remotes (s2
                                is then never layered on top, Go parity)
        --leaf-ws-no-masking    Spoke: request Nats-No-Masking when
                                dialing ws leaf remotes (effective only
                                when the hub echoes the header)
        --gateway-name <NAME>   This cluster's gateway name (enables the
                                super-cluster gateway subsystem)
        --gateway-listen <PORT> Accept inbound gateway connections on PORT
        --mqtt-listen <PORT>    Accept MQTT 3.1.1 clients on PORT
        --gateway-remote <R>    Remote gateway to dial: NAME@host:port or
                                NAME@user:pass@host:port (repeatable)
        --gateway-user <U>      Gateway auth: inbound CONNECTs must carry
        --gateway-pass <P>        this pair; outbound default credential
        --gateway-reject-unknown
                                Reject inbound gateways not configured as
                                remotes (Go's reject_unknown_cluster)
        --gw-tls-cert <F>       PEM cert chain for gateway TLS (handshake
        --gw-tls-key <F>        precedes all protocol bytes, like routes)
        --gw-tls-ca <F>         PEM trust anchors: mutual cert validation
        --gw-tls-pinned-cert <HEX>
                                Pin peer cert public keys (repeatable):
                                hex sha256 of DER SubjectPublicKeyInfo
        --gw-tls-map            Gateway auth from peer cert subject
                                (username = RDN string, needs --gateway-user)
        --gw-tls-check-known-urls
                                Authorize peers whose cert DNS SAN matches
                                a configured gateway remote host
        --tls-cert <FILE>       PEM certificate chain (enables client TLS)
        --tls-key <FILE>        PEM private key (with --tls-cert)
    -J, --jetstream             Enable JetStream (persistent streams)
        --store-dir <DIR>       JetStream storage directory
                                (default: rust-nats-jetstream)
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
    if opts.tls_cert.is_some() != opts.tls_key.is_some() {
        bail!("--tls-cert and --tls-key must be specified together");
    }
    if opts.cluster_tls_cert.is_some() != opts.cluster_tls_key.is_some() {
        bail!("--cluster-tls-cert and --cluster-tls-key must be specified together");
    }
    // Cert-subject auth (map/known-urls) matches candidates against
    // --cluster-user alone (Go's isRouterAuthorized compares
    // Cluster.Username and never consults the password there), so the
    // pair requirement only applies to plain user/pass route auth.
    if opts.cluster_user.is_some() != opts.cluster_pass.is_some()
        && !(opts.cluster_tls_map || opts.cluster_tls_check_known_urls)
    {
        bail!("--cluster-user and --cluster-pass must be specified together");
    }
    if opts.leaf_tls_cert.is_some() != opts.leaf_tls_key.is_some() {
        bail!("--leaf-tls-cert and --leaf-tls-key must be specified together");
    }
    if opts.leaf_auth_user.is_some() != opts.leaf_auth_pass.is_some() {
        bail!("--leaf-auth-user and --leaf-auth-pass must be specified together");
    }
    if opts.gw_tls_cert.is_some() != opts.gw_tls_key.is_some() {
        bail!("--gw-tls-cert and --gw-tls-key must be specified together");
    }
    if (opts.gateway_listen.is_some() || !opts.gateway_remotes.is_empty())
        && opts.gateway_name.is_none()
    {
        bail!("gateways require --gateway-name");
    }
    // Go's validateWebsocketOptions: a websocket port without TLS is a
    // startup error unless explicitly permitted (no_tls). When TLS certs
    // exist the listener is wss:// regardless of no_tls (Go: "If a TLS
    // configuration is available, use it, regardless of NoTLS").
    if opts.websocket_port != 0 && !opts.websocket_no_tls && opts.tls_cert.is_none() {
        bail!("websocket requires TLS configuration");
    }
    // Go's validateWebsocketOptions: every allowed origin must parse as
    // an absolute http/https URL with a host (its exact error strings).
    if let Err(e) =
        rust_nats_server::websocket::parse_allowed_origins(&opts.websocket_allowed_origins)
    {
        bail!("{}", e);
    }
    let server = Server::new(opts);

    if let Some(mport) = server.opts.monitor_port {
        let addr = format!("{}:{}", server.opts.host, mport);
        let listener = TcpListener::bind(&addr)
            .await
            .with_context(|| format!("failed to bind monitor address {}", addr))?;
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            let _ = rust_nats_server::monitor::serve_http(srv, listener).await;
        });
    }

    if server.opts.cluster_port.is_some() || !server.opts.routes.is_empty() {
        rust_nats_server::route::start(Arc::clone(&server))
            .await
            .context("failed to start clustering")?;
    }

    if server.opts.leaf_listen.is_some() || !server.opts.leaf_remotes.is_empty() {
        rust_nats_server::leaf::start(Arc::clone(&server))
            .await
            .context("failed to start leafnodes")?;
    }

    if server.opts.gateway_name.is_some() {
        rust_nats_server::gateway::start(Arc::clone(&server))
            .await
            .context("failed to start gateways")?;
    }

    if server.opts.mqtt_listen.is_some() {
        rust_nats_server::mqtt::start(Arc::clone(&server))
            .await
            .context("failed to start MQTT")?;
    }

    if server.opts.websocket_port != 0 {
        rust_nats_server::websocket::start(Arc::clone(&server))
            .await
            .context("failed to start websocket listener")?;
    }

    if server.js.is_some() {
        // Timer for pull-request expiry (408) and idle heartbeats (100).
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            let mut t = tokio::time::interval(std::time::Duration::from_millis(250));
            loop {
                t.tick().await;
                if let Some(js) = &srv.js {
                    js.timer_tick(&srv);
                }
            }
        });
    }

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
            "-m" | "--monitor" => {
                let v = args.next().context("--monitor requires a value")?;
                o.monitor_port = Some(v.parse().context("invalid monitor port")?);
            }
            "--auth" => {
                o.auth_token = Some(args.next().context("--auth requires a value")?);
            }
            "--user" => {
                let v = args.next().context("--user requires a value")?;
                // NAME:PASS (global account) or ACCOUNT:NAME:PASS.
                let parts: Vec<&str> = v.splitn(3, ':').collect();
                let (account, name, pass) = match parts.len() {
                    2 => (rust_nats_server::opts::GLOBAL_ACCOUNT, parts[0], parts[1]),
                    3 => (parts[0], parts[1], parts[2]),
                    _ => bail!("--user must be NAME:PASS or ACCOUNT:NAME:PASS"),
                };
                if name.is_empty() {
                    bail!("--user name must not be empty");
                }
                if account.is_empty()
                    || !account
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '$')
                {
                    bail!("--user account must be alphanumeric/_/- (or $G)");
                }
                o.users.push(rust_nats_server::opts::UserCred {
                    account: account.to_string(),
                    user: name.to_string(),
                    pass: pass.to_string(),
                });
            }
            "--nkey" => {
                let v = args.next().context("--nkey requires a value")?;
                if rust_nats_server::nkeys::decode_user_pubkey(&v).is_err() {
                    bail!("--nkey must be a valid user public key (starts with 'U')");
                }
                o.nkeys.push(v);
            }
            "--trusted" => {
                let v = args.next().context("--trusted requires a value")?;
                o.trusted_operators.push(resolve_operator_key(&v)?);
            }
            "--account-jwt" => {
                let v = args.next().context("--account-jwt requires a value")?;
                o.account_jwt_paths.push(v);
            }
            "-c" | "--cluster-port" => {
                let v = args.next().context("--cluster-port requires a value")?;
                o.cluster_port = Some(v.parse().context("invalid cluster port")?);
            }
            "--cluster-name" => {
                o.cluster_name = args.next().context("--cluster-name requires a value")?;
            }
            "--cluster-pool-size" => {
                let v = args
                    .next()
                    .context("--cluster-pool-size requires a value")?;
                o.cluster_pool_size = v.parse().context("invalid cluster pool size")?;
            }
            "--cluster-pinned-account" => {
                let v = args
                    .next()
                    .context("--cluster-pinned-account requires a value")?;
                o.cluster_pinned_accounts.extend(
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                );
            }
            "--route" => {
                let v = args.next().context("--route requires a value")?;
                o.routes.extend(
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                );
            }
            "--cluster-tls-cert" => {
                o.cluster_tls_cert =
                    Some(args.next().context("--cluster-tls-cert requires a value")?);
            }
            "--cluster-tls-key" => {
                o.cluster_tls_key =
                    Some(args.next().context("--cluster-tls-key requires a value")?);
            }
            "--cluster-tls-ca" => {
                o.cluster_tls_ca = Some(args.next().context("--cluster-tls-ca requires a value")?);
            }
            "--cluster-user" => {
                o.cluster_user = Some(args.next().context("--cluster-user requires a value")?);
            }
            "--cluster-pass" => {
                o.cluster_pass = Some(args.next().context("--cluster-pass requires a value")?);
            }
            "--client-advertise" => {
                o.client_advertise =
                    Some(args.next().context("--client-advertise requires a value")?);
            }
            "--cluster-no-advertise" => {
                o.cluster_no_advertise = true;
            }
            "--websocket-port" => {
                let v = args.next().context("--websocket-port requires a value")?;
                o.websocket_port = v.parse().context("invalid websocket port")?;
            }
            "--websocket-no-tls" => {
                o.websocket_no_tls = true;
            }
            "--websocket-advertise" => {
                o.websocket_advertise = Some(
                    args.next()
                        .context("--websocket-advertise requires a value")?,
                );
            }
            "--websocket-compression" => {
                o.websocket_compression = true;
            }
            "--websocket-same-origin" => {
                o.websocket_same_origin = true;
            }
            "--websocket-allowed-origin" => {
                o.websocket_allowed_origins.push(
                    args.next()
                        .context("--websocket-allowed-origin requires a value")?,
                );
            }
            "--cluster-tls-pinned-cert" => {
                // Go's validatePinnedCerts: hex-encoded sha256 of the DER
                // SubjectPublicKeyInfo (64 hex chars); stored lower-case.
                let v = args
                    .next()
                    .context("--cluster-tls-pinned-cert requires a value")?;
                let v = v.trim().to_lowercase();
                if v.len() != 64 || !v.chars().all(|c| c.is_ascii_hexdigit()) {
                    bail!(
                        "--cluster-tls-pinned-cert wants hex-encoded sha256 of DER SubjectPublicKeyInfo, got {}",
                        v
                    );
                }
                o.cluster_tls_pinned_certs.push(v);
            }
            "--cluster-tls-map" => {
                o.cluster_tls_map = true;
            }
            "--cluster-tls-check-known-urls" => {
                o.cluster_tls_check_known_urls = true;
            }
            "--cluster-compression" => {
                let v = args
                    .next()
                    .context("--cluster-compression requires a value")?;
                if !matches!(
                    v.as_str(),
                    "off"
                        | "accept"
                        | "s2_auto"
                        | "s2_uncompressed"
                        | "s2_fast"
                        | "s2_better"
                        | "s2_best"
                ) {
                    bail!("--cluster-compression wants off|accept|s2_auto|s2_uncompressed|s2_fast|s2_better|s2_best");
                }
                o.cluster_compression = Some(v);
            }
            "--leaf-listen" => {
                let v = args.next().context("--leaf-listen requires a value")?;
                o.leaf_listen = Some(v.parse().context("invalid leafnode port")?);
            }
            "--leaf-remote" => {
                let v = args.next().context("--leaf-remote requires a value")?;
                o.leaf_remotes.extend(
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                );
            }
            "--leaf-tls-cert" => {
                o.leaf_tls_cert = Some(args.next().context("--leaf-tls-cert requires a value")?);
            }
            "--leaf-tls-key" => {
                o.leaf_tls_key = Some(args.next().context("--leaf-tls-key requires a value")?);
            }
            "--leaf-tls-ca" => {
                o.leaf_tls_ca = Some(args.next().context("--leaf-tls-ca requires a value")?);
            }
            "--leaf-auth-token" => {
                o.leaf_auth_token =
                    Some(args.next().context("--leaf-auth-token requires a value")?);
            }
            "--leaf-auth-user" => {
                o.leaf_auth_user = Some(args.next().context("--leaf-auth-user requires a value")?);
            }
            "--leaf-auth-pass" => {
                o.leaf_auth_pass = Some(args.next().context("--leaf-auth-pass requires a value")?);
            }
            "--leaf-creds" => {
                o.leaf_creds = Some(args.next().context("--leaf-creds requires a value")?);
            }
            "--leaf-nkey-seed" => {
                o.leaf_nkey_seed = Some(args.next().context("--leaf-nkey-seed requires a value")?);
            }
            "--leaf-compression" => {
                let v = args.next().context("--leaf-compression requires a value")?;
                if !matches!(
                    v.as_str(),
                    "off"
                        | "accept"
                        | "s2_auto"
                        | "s2_uncompressed"
                        | "s2_fast"
                        | "s2_better"
                        | "s2_best"
                ) {
                    bail!("--leaf-compression wants off|accept|s2_auto|s2_uncompressed|s2_fast|s2_better|s2_best");
                }
                o.leaf_compression = Some(v);
            }
            "--leaf-ws-compression" => o.leaf_ws_compression = true,
            "--leaf-ws-no-masking" => o.leaf_ws_no_masking = true,
            "--gateway-name" => {
                o.gateway_name = Some(args.next().context("--gateway-name requires a value")?);
            }
            "--gateway-listen" => {
                let v = args.next().context("--gateway-listen requires a value")?;
                o.gateway_listen = Some(v.parse().context("invalid gateway port")?);
            }
            "--mqtt-listen" => {
                let v = args.next().context("--mqtt-listen requires a value")?;
                o.mqtt_listen = Some(v.parse().context("invalid MQTT port")?);
            }
            "--gateway-remote" => {
                // NAME@host:port (repeatable; also accepts NAME@nats://host:port)
                let v = args.next().context("--gateway-remote requires a value")?;
                for spec in v.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    let (name, url) = spec.split_once('@').with_context(|| {
                        format!("--gateway-remote wants NAME@host:port, got {}", spec)
                    })?;
                    let url = url
                        .strip_prefix("nats://")
                        .unwrap_or(url)
                        .strip_prefix("nats-leaf://")
                        .unwrap_or(url);
                    o.gateway_remotes.push((name.to_string(), url.to_string()));
                }
            }
            "--gateway-user" => {
                o.gateway_user = Some(args.next().context("--gateway-user requires a value")?);
            }
            "--gateway-pass" => {
                o.gateway_pass = Some(args.next().context("--gateway-pass requires a value")?);
            }
            "--gateway-reject-unknown" => {
                o.gateway_reject_unknown = true;
            }
            "--gw-tls-cert" => {
                o.gw_tls_cert = Some(args.next().context("--gw-tls-cert requires a value")?);
            }
            "--gw-tls-key" => {
                o.gw_tls_key = Some(args.next().context("--gw-tls-key requires a value")?);
            }
            "--gw-tls-ca" => {
                o.gw_tls_ca = Some(args.next().context("--gw-tls-ca requires a value")?);
            }
            "--gw-tls-pinned-cert" => {
                // Go's validatePinnedCerts: hex-encoded sha256 of the DER
                // SubjectPublicKeyInfo (64 hex chars); stored lower-case.
                let v = args
                    .next()
                    .context("--gw-tls-pinned-cert requires a value")?;
                let v = v.trim().to_lowercase();
                if v.len() != 64 || !v.chars().all(|c| c.is_ascii_hexdigit()) {
                    bail!(
                        "--gw-tls-pinned-cert wants hex-encoded sha256 of DER SubjectPublicKeyInfo, got {}",
                        v
                    );
                }
                o.gw_tls_pinned_certs.push(v);
            }
            "--gw-tls-map" => {
                o.gw_tls_map = true;
            }
            "--gw-tls-check-known-urls" => {
                o.gw_tls_check_known_urls = true;
            }
            "--max-payload" => {
                let v = args.next().context("--max-payload requires a value")?;
                o.max_payload = v.parse().context("invalid max payload")?;
            }
            "--tls-cert" => {
                o.tls_cert = Some(args.next().context("--tls-cert requires a value")?);
            }
            "--tls-key" => {
                o.tls_key = Some(args.next().context("--tls-key requires a value")?);
            }
            "-J" | "--jetstream" => {
                o.jetstream = true;
            }
            "--store-dir" => {
                o.store_dir = args.next().context("--store-dir requires a value")?;
            }
            "--name" => {
                o.server_name = args.next().context("--name requires a value")?;
            }
            other => bail!("unknown argument: {} (try --help)", other),
        }
    }
    Ok(o)
}

/// Resolve a `--trusted` value to an operator public key ("O..."):
/// an inline key, a file containing one, or an operator JWT (verified
/// self-signature, like Go's --trusted accepting a JWT).
fn resolve_operator_key(spec: &str) -> Result<String> {
    use rust_nats_server::jwt::DecodedJwt;
    let s = spec.trim();
    if s.starts_with('O') && !s.contains('.') {
        return Ok(s.to_string());
    }
    // File: either a bare public key or an operator JWT.
    let content =
        std::fs::read_to_string(s).with_context(|| format!("cannot read --trusted file {}", s))?;
    let content = content.trim();
    if content.contains('.') {
        let d = DecodedJwt::decode(content)
            .map_err(anyhow::Error::msg)
            .context("invalid operator JWT")?;
        if d.nats_type() != Some("operator") {
            bail!("--trusted JWT is not an operator claim");
        }
        let sub = d.sub().context("operator JWT has no subject")?.to_string();
        d.verify_sig(&sub)
            .map_err(anyhow::Error::msg)
            .context("operator JWT signature is invalid")?;
        Ok(sub)
    } else if content.starts_with('O') {
        Ok(content.to_string())
    } else {
        bail!(
            "--trusted file {} contains neither an O... key nor a JWT",
            s
        );
    }
}
