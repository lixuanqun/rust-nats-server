/// The default (global) account name, matching the Go server's `$G`.
pub const GLOBAL_ACCOUNT: &str = "$G";

/// A user credential, optionally scoped to an account.
#[derive(Debug, Clone)]
pub struct UserCred {
    /// Account this user belongs to (`$G` when unspecified).
    pub account: String,
    pub user: String,
    pub pass: String,
}

impl UserCred {
    /// Credential in the default global account.
    pub fn global(user: &str, pass: &str) -> Self {
        Self {
            account: GLOBAL_ACCOUNT.to_string(),
            user: user.to_string(),
            pass: pass.to_string(),
        }
    }
    pub fn in_account(account: &str, user: &str, pass: &str) -> Self {
        Self {
            account: account.to_string(),
            user: user.to_string(),
            pass: pass.to_string(),
        }
    }
}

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
    /// User/password credentials, each optionally scoped to an account.
    /// When non-empty, CONNECT must carry a matching `user`/`pass` pair
    /// (takes precedence over `auth_token`); the connection is bound to
    /// the matched user's account for subject isolation.
    pub users: Vec<UserCred>,
    /// Allowed user NKeys (strkey "U..." public keys). When non-empty,
    /// INFO carries a fresh per-connection nonce and CONNECT must carry
    /// a matching `nkey` + `sig` (Ed25519 signature of the nonce).
    /// Checked after `users`, before `auth_token`.
    pub nkeys: Vec<String>,
    /// Trusted operator public keys ("O...") for JWT-based accounts. When
    /// non-empty, CONNECT may carry a `jwt` (user claims) + `sig`; the
    /// user->account->operator chain is verified and the connection is
    /// bound to the resolved account with the claims' permissions.
    pub trusted_operators: Vec<String>,
    /// Account JWT files (or directories of *.jwt) to preload; each is
    /// verified against `trusted_operators` at startup.
    pub account_jwt_paths: Vec<String>,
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
    /// Route pool size (Go's `cluster.pool_size`): number of route
    /// connections per server pair, with each account's interest and
    /// messages pinned to `FNV32a(account) % pool_size`. Advertised in
    /// the route INFO; the pair uses `max(ours, theirs)` connections
    /// (Go's rolling-upgrade semantics). `-1` disables pooling entirely
    /// (legacy single connection, no INFO advertisement). Go's default
    /// is 3; ours is 1 (conservative), but mixed rust/Go clusters still
    /// pool up to Go's size because the effective size is the max.
    pub cluster_pool_size: i32,
    /// Accounts with a DEDICATED route connection (Go's
    /// `cluster { accounts: [...] }` → PinnedAccounts): one extra route
    /// conn per configured route × account, carrying ONLY that account's
    /// interest and messages, in the account-omitted wire form (the
    /// conn's `route_account` implies the token). Pinned-account interest
    /// never rides pool conns (Go: acc.routePoolIdx < 0 → accRoutes +
    /// noPool selection only). Both ends of a route must pin the same
    /// accounts — Go's acceptor rejects dedicated conns for accounts it
    /// has not pinned (`-ERR 'No route for account ...'`); ours accepts
    /// leniently. Go also auto-pins $SYS whenever pooling is on; this
    /// server has no system account, so it dials dedicated conns only for
    /// explicitly configured accounts (incoming ones, e.g. Go's pinned
    /// $SYS, are still accepted and used).
    pub cluster_pinned_accounts: Vec<String>,
    /// PEM certificate chain for route (cluster) TLS. When set with
    /// `cluster_tls_key`, all route connections — inbound and outbound —
    /// run inside a TLS tunnel (the whole route protocol is encrypted,
    /// matching the Go server's `cluster { tls { ... } }`).
    pub cluster_tls_cert: Option<String>,
    /// PEM private key file for `cluster_tls_cert`.
    pub cluster_tls_key: Option<String>,
    /// PEM trust anchors for route peers (Go's cluster `ca_file`). When
    /// set, dialers validate the peer's server certificate and the route
    /// listener requires + verifies peer client certificates — the full
    /// mutual-TLS behavior Go forces on cluster connections. Without it,
    /// route TLS is encryption-only (any peer certificate is accepted).
    pub cluster_tls_ca: Option<String>,
    /// Route (cluster) user/pass authentication — Go's
    /// `cluster { authorization { user, password } }`. When set, our
    /// route INFO advertises `auth_required: true`, the acceptor
    /// validates every route CONNECT's user/pass (constant-time compare;
    /// failure = `-ERR 'Authorization Violation'` + close, checked
    /// BEFORE the cluster-name check like Go's), and our dialers send
    /// these credentials unless a route URL carries its own userinfo
    /// (`nats://user:pass@host:port` — Go injects the global pair into
    /// configured URLs at config-parse time; URL userinfo wins). Both
    /// must be set together.
    pub cluster_user: Option<String>,
    /// Password for `cluster_user`.
    pub cluster_pass: Option<String>,
    /// Client-facing advertise address ("host:port" or
    /// "nats://host:port") for cluster discovery (Go's
    /// `client_advertise`): the URL this server contributes to the
    /// cluster-wide `connect_urls` set. Unset: derived from `host` when
    /// it is not a wildcard, else from the machine's primary IP (Go's
    /// getConnectURLs resolution).
    pub client_advertise: Option<String>,
    /// Disable advertising client URLs over routes (Go's
    /// `cluster { no_advertise }`): our route INFOs then carry no
    /// `connect_urls` and learned peer URLs are not propagated to our
    /// clients.
    pub cluster_no_advertise: bool,
    /// WebSocket client listener port (Go's `websocket { port }`). 0 =
    /// disabled. Requires TLS (the client `--tls-cert`/`--tls-key` pair
    /// is reused) unless `websocket_no_tls` is set — Go's
    /// validateWebsocketOptions: "websocket requires TLS configuration".
    pub websocket_port: u16,
    /// Permit a PLAIN (ws://) websocket listener (Go's
    /// `websocket { no_tls: true }`). Like Go, this only relaxes the
    /// requirement: when a TLS config exists the listener is wss://
    /// regardless.
    pub websocket_no_tls: bool,
    /// Host:port advertised to websocket clients cluster-wide (Go's
    /// `websocket { advertise }`): the ws URL this server contributes to
    /// the discovery set. Unset: derived like `client_advertise` (host
    /// when non-wildcard, else the primary local IP) with the websocket
    /// port.
    pub websocket_advertise: Option<String>,
    /// Negotiate permessage-deflate with websocket clients that offer it
    /// (Go's `websocket { compression: true }`; default off, matching
    /// Go). Negotiated connections answer with Go's fixed parameters:
    /// `server_no_context_takeover; client_no_context_takeover`.
    pub websocket_compression: bool,
    /// Enforce same-origin checks on the ws handshake (Go's
    /// `websocket { same_origin: true }`): the Origin header's
    /// scheme/host/port must equal the request's.
    pub websocket_same_origin: bool,
    /// Allowed ws origins (Go's `websocket { allowed_origins }`):
    /// absolute http/https URLs; matched by scheme+host+port with
    /// scheme-defaulted ports (80/443). Startup-validated with Go's
    /// exact error strings.
    pub websocket_allowed_origins: Vec<String>,
    /// Pinned peer certificate fingerprints for route TLS (Go's
    /// `cluster { tls { pinned_certs } }` → opts.Cluster.TLSPinnedCerts,
    /// enforced in doTLSHandshake on BOTH sides): lower-hex SHA-256 of
    /// the DER SubjectPublicKeyInfo; non-empty = required match, failure
    /// closes the connection.
    pub cluster_tls_pinned_certs: Vec<String>,
    /// Route cert-subject auth (Go's `cluster { tls { map: true } }` →
    /// opts.Cluster.TLSMap): the peer certificate's username candidates
    /// (B17 chain: email/DNS/URI SANs → rdn+DCs → rdn) are matched
    /// against `cluster_user`; CONNECT user/pass are not consulted.
    /// Acceptor-side only, like Go's isRouterAuthorized.
    pub cluster_tls_map: bool,
    /// Authorize route peers whose cert carries a DNS SAN matching one
    /// of OUR configured route URL hosts (Go's
    /// `cluster { tls { verify_cert_and_check_known_urls: true } }` →
    /// opts.Cluster.TLSCheckKnownURLs; RFC 6125 label matching). Either
    /// flag routes auth through the cert candidates, exactly like Go —
    /// and like Go it then IGNORES user/pass on the CONNECT.
    pub cluster_tls_check_known_urls: bool,
    /// Cluster (route) compression mode — the same s2/snappy negotiation
    /// as leafnodes (Go's `cluster { compression { mode } }`): off |
    /// accept | s2_auto | s2_uncompressed | s2_fast | s2_better | s2_best.
    /// None = not advertised (behaves like an old server).
    pub cluster_compression: Option<String>,
    /// Port accepting inbound leafnode connections (this server acts as
    /// the hub/cluster side). Disabled when `None`.
    pub leaf_listen: Option<u16>,
    /// Outbound leafnode remote URLs (e.g. `nats-leaf://host:7422`): this
    /// server dials each remote hub as a leaf and redials on failure.
    pub leaf_remotes: Vec<String>,
    /// PEM certificate chain for leafnode TLS. When set with
    /// `leaf_tls_key`, the hub advertises `tls_required: true` in its
    /// leafnode INFO and upgrades the connection right after (Go's
    /// client-style leafnode TLS, unlike route TLS which tunnels the
    /// whole protocol). Spokes upgrade when the hub's INFO says so.
    pub leaf_tls_cert: Option<String>,
    /// PEM private key file for `leaf_tls_cert`.
    pub leaf_tls_key: Option<String>,
    /// PEM trust anchors for leafnode peers (Go's leafnode `ca_file`).
    /// When set, spokes validate the hub's certificate and the hub
    /// requires + verifies spoke client certificates. Without it,
    /// leafnode TLS is encryption-only.
    pub leaf_tls_ca: Option<String>,
    /// Hub side: token a leaf's CONNECT must carry (`auth_token`).
    pub leaf_auth_token: Option<String>,
    /// Hub side: user a leaf's CONNECT must carry (with `leaf_auth_pass`).
    pub leaf_auth_user: Option<String>,
    /// Hub side: password paired with `leaf_auth_user`.
    pub leaf_auth_pass: Option<String>,
    /// Spoke side: path to a `.creds` file (user JWT + NKey seed); the
    /// CONNECT carries `jwt` + a `sig` over the hub's INFO nonce.
    pub leaf_creds: Option<String>,
    /// Spoke side: inline NKey seed ("S...") or path to a file holding
    /// one; the CONNECT carries `nkey` + a `sig` over the hub's nonce.
    pub leaf_nkey_seed: Option<String>,
    /// Leafnode compression mode (Go parity: `off`, `accept`, `s2_auto`,
    /// `s2_uncompressed`, `s2_fast`, `s2_better`, `s2_best`). None = not
    /// advertised (behaves like an old server). Applies to both hub and
    /// spoke sides.
    pub leaf_compression: Option<String>,
    /// Spoke side (B35): offer `permessage-deflate` when dialing ws:// /
    /// wss:// leaf remotes (Go: per-remote `ws_compression`; ours applies
    /// to every websocket leaf remote). When deflate is negotiated, s2
    /// compression is never layered on top (Go parity).
    pub leaf_ws_compression: bool,
    /// Spoke side (B35): send `Nats-No-Masking: true` in the ws upgrade
    /// request (Go: per-remote `ws_no_masking`; ours global). Only takes
    /// effect when the hub echoes the header.
    pub leaf_ws_no_masking: bool,
    /// Gateway (super-cluster) name. When set, the gateway subsystem is
    /// enabled; remote clusters are reached by name.
    pub gateway_name: Option<String>,
    /// Port accepting inbound gateway connections.
    pub gateway_listen: Option<u16>,
    /// Explicit remote gateways to dial: (gateway name, host:port). The
    /// address may carry userinfo (`user:pass@host:port`, Go's remote URL
    /// credentials); userinfo never leaves the server (stripped from all
    /// gossip/URL advertisements).
    pub gateway_remotes: Vec<(String, String)>,
    /// Gateway authentication (Go's single gateway username/password):
    /// inbound CONNECTs must present it, outbound CONNECTs use it as the
    /// default credential when the remote address carries no userinfo.
    pub gateway_user: Option<String>,
    pub gateway_pass: Option<String>,
    /// Reject inbound gateway CONNECTs from names not present in
    /// `gateway_remotes` and ignore their gossip (Go's
    /// `reject_unknown_cluster`).
    pub gateway_reject_unknown: bool,
    /// PEM certificate chain for gateway TLS. Like route TLS the handshake
    /// precedes ALL protocol bytes (INFO/CONNECT travel inside the tunnel).
    pub gw_tls_cert: Option<String>,
    /// PEM private key file for `gw_tls_cert`.
    pub gw_tls_key: Option<String>,
    /// PEM trust anchors for gateway peers; enables mutual cert
    /// verification. Without it, gateway TLS is encryption-only.
    pub gw_tls_ca: Option<String>,
    /// Pinned peer certificate fingerprints for gateway TLS (Go's
    /// `gateway { tls { pinned_certs } }`): lower-hex SHA-256 of the DER
    /// SubjectPublicKeyInfo. Non-empty = both handshake sides require the
    /// peer's leaf cert to match one entry (Go enforces the same set on
    /// accept and dial; failure closes the connection).
    pub gw_tls_pinned_certs: Vec<String>,
    /// Gateway cert-subject auth (Go's `tls map`): the peer certificate's
    /// subject RDN string ("CN=...,O=...") IS the username and must equal
    /// `gateway_user`; CONNECT user/pass are not consulted.
    pub gw_tls_map: bool,
    /// Authorize gateway peers whose cert carries a DNS SAN matching one
    /// of the configured gateway remote hosts (Go's
    /// `tls_check_known_urls`; RFC 6125 label matching, leftmost-only
    /// single-label wildcard). Combines with `gw_tls_map` exactly like
    /// Go: either flag routes auth through the cert-subject candidates.
    pub gw_tls_check_known_urls: bool,
    /// Port accepting MQTT 3.1.1 clients (adapter bridging MQTT into the
    /// NATS fabric; see the `mqtt` module). Disabled when `None`.
    pub mqtt_listen: Option<u16>,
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
            trusted_operators: Vec::new(),
            account_jwt_paths: Vec::new(),
            tls_cert: None,
            tls_key: None,
            jetstream: false,
            store_dir: "rust-nats-jetstream".to_string(),
            cluster_port: None,
            cluster_name: "rust-nats-cluster".to_string(),
            cluster_pool_size: 1,
            cluster_pinned_accounts: Vec::new(),
            routes: Vec::new(),
            cluster_tls_cert: None,
            cluster_tls_key: None,
            cluster_tls_ca: None,
            cluster_user: None,
            cluster_pass: None,
            client_advertise: None,
            cluster_no_advertise: false,
            websocket_port: 0,
            websocket_no_tls: false,
            websocket_advertise: None,
            websocket_compression: false,
            websocket_same_origin: false,
            websocket_allowed_origins: Vec::new(),
            cluster_tls_pinned_certs: Vec::new(),
            cluster_tls_map: false,
            cluster_tls_check_known_urls: false,
            cluster_compression: None,
            leaf_listen: None,
            leaf_remotes: Vec::new(),
            leaf_tls_cert: None,
            leaf_tls_key: None,
            leaf_tls_ca: None,
            leaf_auth_token: None,
            leaf_auth_user: None,
            leaf_auth_pass: None,
            leaf_creds: None,
            leaf_nkey_seed: None,
            leaf_compression: None,
            leaf_ws_compression: false,
            leaf_ws_no_masking: false,
            gateway_name: None,
            gateway_listen: None,
            gateway_remotes: Vec::new(),
            gateway_user: None,
            gateway_pass: None,
            gateway_reject_unknown: false,
            gw_tls_cert: None,
            gw_tls_key: None,
            gw_tls_ca: None,
            gw_tls_pinned_certs: Vec::new(),
            gw_tls_map: false,
            gw_tls_check_known_urls: false,
            mqtt_listen: None,
        }
    }
}
