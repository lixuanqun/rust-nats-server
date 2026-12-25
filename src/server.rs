use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::net::TcpListener;
use tokio::sync::Notify;

use crate::client;
use crate::gateway::{gw_hash, Gateway};
use crate::leaf::{lmsg_frame, ls_minus_frame, ls_plus_frame, Leaf};
use crate::opts::{Options, GLOBAL_ACCOUNT};
use crate::route::{
    hmsg_frame, hmsg_frame_ded, now_ms, rmsg_frame, rmsg_frame_ded, rs_minus_frame,
    rs_minus_frame_ded, rs_plus_frame, rs_plus_frame_ded, Route,
};
use crate::sublist::{Sublist, Subscription};

/// Size of the per-connection outbound queue. Clients that cannot keep up
/// are treated as slow consumers (messages are dropped, matching Core NATS
/// at-most-once semantics).
pub const OUT_QUEUE: usize = 64 * 1024;

/// Aggregated route interest key: (account, subject, queue group).
type InterestKey = (String, String, Option<String>);

/// One row of [`Server::route_debug_snapshot`]: (remote server id, pool
/// index, no-pool flag, dedicated account, advertised (account, subject)
/// pairs).
pub type RouteDebugRow = (String, u16, bool, Option<String>, Vec<(String, String)>);

/// B27: per-connection outbound staging. EVERY byte bound for the client
/// lands in one mutex-guarded buffer — data frames are built IN PLACE by
/// deliver(), control frames (INFO/PONG/+OK/-ERR) append pre-encoded
/// bytes — and the writer task wakes at most once per batch (permit-based
/// Notify) to drain the whole buffer in a single write. Replaces the old
/// per-frame mpsc<Bytes>, removing the per-delivery frame Vec, the Bytes
/// conversion, the channel slot and the writer-side copy, while keeping
/// one total order for control and data frames.
#[derive(Debug)]
pub struct ClientOut {
    pub(crate) buf: Mutex<BytesMut>,
    pub(crate) notify: Notify,
    closed: AtomicBool,
}

/// Soft byte cap on staged outbound data: deliver() drops (and counts a
/// slow consumer) beyond it — the analogue of the old bounded frame
/// queue's drop semantics (Go bounds clients by write deadline instead;
/// at-most-once behavior matches).
pub const CLIENT_MAX_PENDING: usize = 64 * 1024 * 1024;

impl ClientOut {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            buf: Mutex::new(BytesMut::with_capacity(16 * 1024)),
            notify: Notify::new(),
            closed: AtomicBool::new(false),
        })
    }

    /// Queue pre-encoded bytes (control frames, INFO). Returns false once
    /// the connection is closing.
    pub fn send(&self, data: Bytes) -> bool {
        if self.closed.load(Ordering::Relaxed) {
            return false;
        }
        self.buf.lock().unwrap().extend_from_slice(&data);
        self.notify.notify_one();
        true
    }

    /// Tell the writer to drain what remains and stop.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.notify.notify_one();
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }
}

/// Per-connection state and counters, shared between the client task,
/// the routing core and the HTTP monitor.
#[derive(Debug)]
pub struct ClientState {
    pub cid: u64,
    pub addr: SocketAddr,
    pub start: Instant,
    /// Account this connection belongs to; set on successful CONNECT auth
    /// (`$G` before/without accounts).
    pub account: RwLock<String>,
    /// Client protocol level from its CONNECT (`proto`); >= 1 means the
    /// client accepts asynchronous INFO updates (Go: ClientProtoInfo —
    /// the gate for connect_urls pushes).
    pub proto: std::sync::atomic::AtomicU8,
    /// B28: cached per-account counters for THIS conn's account (set at
    /// CONNECT auth) — the publish/deliver hot paths read this instead of
    /// the account_stats map (lock + hash + Arc clone per message).
    pub acc_counters: RwLock<Arc<AccountCounters>>,
    /// B29: this connection arrived via the websocket listener — INFOs
    /// (initial and async) use the ws view: host/port of the ws
    /// listener, its TLS state, and connect_urls replaced by the ws URL
    /// set (Go: generateClientInfoJSON's isWebsocket branch).
    pub is_ws: std::sync::atomic::AtomicBool,
    /// B32: CONNECT metadata for /connz (Go: c.opts.Name/Lang/Version —
    /// omitempty on the wire, so empty strings render as absent).
    pub meta: RwLock<ConnMeta>,
    /// B32: wall-clock start (Go: c.start renders as connz "start").
    pub start_wall: SystemTime,
    /// B32: last read activity, ms since epoch (Go: c.last → "idle" and
    /// "last_activity").
    pub last_activity_ms: AtomicU64,
    /// B32: the authenticated identity for /connz?auth=1 (Go:
    /// getRawAuthUser — nkey > username > JWT pubkey > "[REDACTED]"
    /// token).
    pub auth_user: RwLock<String>,
    pub out: Arc<ClientOut>,
    pub in_msgs: AtomicU64,
    pub out_msgs: AtomicU64,
    pub in_bytes: AtomicU64,
    pub out_bytes: AtomicU64,
    pub num_subs: AtomicU64,
    pub slow_consumers: AtomicU64,
}

/// B32: the CONNECT-declared client identity echoed by /connz (Go's
/// ConnInfo name/lang/version fields).
#[derive(Default, Debug)]
pub struct ConnMeta {
    pub name: String,
    pub lang: String,
    pub version: String,
}

/// Per-account traffic counters — the data source of `/accstatz` (Go's
/// `acc.stats`: top-level in/out count EVERY delivered/received message
/// copy, with routes/leafs/gateways breakdowns; client deliveries have
/// no breakdown bucket, exactly like Go's dlvClientMsgs which feeds only
/// the totals). Bytes follow Go's convention: message payload bytes.
#[derive(Default, Debug)]
pub struct AccountCounters {
    pub in_msgs: AtomicU64,
    pub in_bytes: AtomicU64,
    pub out_msgs: AtomicU64,
    pub out_bytes: AtomicU64,
    pub rt_in_msgs: AtomicU64,
    pub rt_in_bytes: AtomicU64,
    pub rt_out_msgs: AtomicU64,
    pub rt_out_bytes: AtomicU64,
    pub ln_in_msgs: AtomicU64,
    pub ln_in_bytes: AtomicU64,
    pub ln_out_msgs: AtomicU64,
    pub ln_out_bytes: AtomicU64,
    pub gw_in_msgs: AtomicU64,
    pub gw_in_bytes: AtomicU64,
    pub gw_out_msgs: AtomicU64,
    pub gw_out_bytes: AtomicU64,
    pub slow_consumers: AtomicU64,
}

/// Websocket listener view for the ws-client INFO swap (Go: the
/// immutable s.websocket.host/port/tls fields set by
/// startWebsocketServer).
#[derive(Debug, Clone)]
pub struct WsInfoView {
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

/// Go's HealthzOptions — the subset /healthz acts on here (the
/// leaf-remotes-connected / operators-valid / js-meta-only booleans are
/// validated by the monitor layer but not enforced; see
/// [`Server::healthz`]).
pub struct HealthzOpts {
    pub js_enabled: bool,
    pub js_enabled_only: bool,
    pub js_server_only: bool,
    pub details: bool,
    pub account: Option<String>,
    pub stream: Option<String>,
    pub consumer: Option<String>,
}

/// Which ingress/egress class a message copy traveled (drives the
/// routes/leafs/gateways breakdown of [`AccountCounters`]).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AccClass {
    Client,
    Route,
    Leaf,
    Gateway,
}

pub struct Server {
    pub opts: Options,
    pub server_id: String,
    pub start: Instant,
    /// Unix seconds at which the server started.
    pub started_at: i64,
    /// TLS acceptor for client connections (None = plaintext only).
    pub tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    /// Route (cluster) TLS: when configured, EVERY route connection runs
    /// inside a TLS tunnel — the handshake precedes all protocol bytes,
    /// matching the Go server's `cluster { tls { ... } }` behavior.
    pub route_tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    pub route_tls_connector: Option<tokio_rustls::TlsConnector>,
    /// Leafnode TLS: client-style upgrade — the hub sends plaintext INFO
    /// with `tls_required: true`, then both sides handshake (Go parity,
    /// leafnode.go). `None` = plaintext leafnodes only.
    pub leaf_tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    pub leaf_tls_connector: Option<tokio_rustls::TlsConnector>,
    /// JetStream subsystem (None = disabled).
    pub js: Option<Arc<crate::jetstream::JetStream>>,
    /// Preloaded JWT accounts keyed by account public key (decentralized
    /// auth via --trusted/--account-jwt). Empty in static-auth modes.
    pub jwt_accounts: RwLock<HashMap<String, Arc<crate::jwt::JwtAccount>>>,
    /// Per-account subject trees: account name -> sublist. Accounts are
    /// fully isolated subject namespaces (a publish in one account never
    /// matches subscriptions in another).
    subs: RwLock<HashMap<String, Sublist>>,
    clients: RwLock<HashMap<u64, Arc<ClientState>>>,
    /// Every client subscription on this server, keyed by `acct\x00cid:sid`.
    /// Used for cleanup and to recover subject/queue on unsubscribe.
    local_subs: RwLock<HashMap<String, Subscription>>,
    /// Aggregated route interest: (account, subject, queue) -> member count.
    /// Mirrors the Go server's interest aggregation; drives RS+/RS- with
    /// account and queue weights toward routes.
    route_interest: RwLock<HashMap<InterestKey, u64>>,
    /// Aggregated interest received from REMOTE gateways (on outbound
    /// gateway connections). Kept separate from route_interest: it feeds
    /// routes and leaves (so cluster peers and edge nodes can serve remote
    /// clusters) but is never relayed to other gateways — Go keeps
    /// gateway interest non-transitive (super-clusters are full-mesh).
    gw_interest: RwLock<HashMap<InterestKey, u64>>,
    /// Aggregated interest received from ROUTE peers, re-advertised to
    /// gateways only (Go: maybeSendSubOrUnsubToGateways fires for
    /// route-received subs too — the remote cluster's single outbound
    /// gateway conn lands on ONE node and must see the WHOLE cluster's
    /// interest). Never re-broadcast to other routes (full mesh: the
    /// originator told every peer directly) nor to leaves (leaf delivery
    /// matches the leaf conn's own advertised interest).
    route_gw_interest: RwLock<HashMap<InterestKey, u64>>,
    /// Per-account traffic counters for /accstatz (Go's acc.stats).
    /// Entries are created lazily on first activity and never removed —
    /// `?unused=true` reports exactly this accumulated set.
    account_stats: RwLock<HashMap<String, Arc<AccountCounters>>>,
    /// B25: this server's own client-facing URL(s) (Go:
    /// s.clientConnectURLs — from client_advertise, else the resolved
    /// host:port). Always listed first in advertised connect_urls.
    own_client_urls: Vec<String>,
    /// Refcounted set of REMOTE client URLs learned from route INFOs
    /// (Go: s.clientConnectURLsMap — several routes can contribute the
    /// same URL, so removals only drop it at refcount zero).
    remote_client_urls: RwLock<HashMap<String, u32>>,
    /// B29: websocket listener view for the ws-client INFO swap (Go:
    /// s.websocket.{host,port,tls} — immutable after startup).
    ws_view: Option<WsInfoView>,
    /// B29: this server's own ws URL(s) (Go: s.websocket.connectURLs —
    /// websocket.advertise, else the resolved host:port).
    own_ws_urls: Vec<String>,
    /// B29: refcounted REMOTE ws URLs learned from route INFOs (Go:
    /// s.websocket.connectURLsMap).
    remote_ws_urls: RwLock<HashMap<String, u32>>,
    /// B33: parsed --websocket-allowed-origin entries (Go:
    /// s.websocket.allowedOrigins, built by wsSetOriginOptions). Invalid
    /// entries are a startup error in main; direct Server::new callers
    /// get them skipped.
    ws_allowed_origins: Vec<crate::websocket::WsOrigin>,
    /// Go lifecycle: s.info.{ClientConnectURLs,WSConnectURLs} are only
    /// rebuilt when the LEARNED map changes (updateServerINFOAndSend-
    /// INFOToClients → updateInfo) — a standalone server (or one whose
    /// routes never contributed URLs) advertises NO connect_urls to its
    /// clients at all; after the first set change, own URLs stay in the
    /// advertised set even when every route later dies.
    client_urls_active: std::sync::atomic::AtomicBool,
    ws_urls_active: std::sync::atomic::AtomicBool,
    /// Established routes by route id.
    routes: RwLock<HashMap<u64, Arc<Route>>>,
    /// Route peers' advertised pool sizes by server id (Go's
    /// remoteRoutePoolSize): drives the effective pool size (max of both
    /// sides) and the chained-dial decisions. 0/absent = legacy peer.
    remote_pool_sizes: RwLock<HashMap<String, u16>>,
    /// Established leafnode connections by leaf id.
    leaves: RwLock<HashMap<u64, Arc<Leaf>>>,
    /// Outbound gateway connections by remote gateway name: WE send
    /// messages through these (matched against the remote's interest).
    gateways_out: RwLock<HashMap<String, Arc<Gateway>>>,
    /// Inbound gateway connections by connection id: the remote cluster
    /// sends messages through these; we advertise our interest on them.
    gateways_in: RwLock<HashMap<u64, Arc<Gateway>>>,
    /// Known gateway URLs (Go's `gateway.remotes` map): gateway name →
    /// scheme-less "host:port" addresses (Go's getURLsAsStrings/addURLs
    /// format). Seeded from configured remotes, merged from peer INFOs
    /// and gossip; the source for outbound gossip frames.
    gw_urls: RwLock<HashMap<String, HashSet<String>>>,
    /// Gateways an implicit dial loop was spawned for (Go registers an
    /// implicit remote cfg before soliciting — the cfg is the dedup
    /// guard against duplicate outbound connections).
    gw_implicit: RwLock<HashSet<String>>,
    /// Local raft endpoints keyed `<group>\x00<node_id>` — targets of
    /// `$RNS.RAFT.*.req` dispatch (see jetstream::raft).
    raft_endpoints: RwLock<HashMap<String, Arc<dyn crate::jetstream::raft::RaftEndpoint>>>,
    /// Pending raft RPC responses keyed by reply subject.
    raft_pending: Mutex<HashMap<String, tokio::sync::oneshot::Sender<Vec<u8>>>>,
    /// Live MQTT sessions keyed by session id (see crate::mqtt).
    mqtt_sessions: RwLock<HashMap<u64, Arc<crate::mqtt::MqttSession>>>,
    /// MQTT client_id -> session id, for same-id takeover (Go parity).
    mqtt_by_client: RwLock<HashMap<String, u64>>,
    /// Interest of every MQTT subscription (global account, plain subs
    /// only). Kept apart from `subs`: MQTT delivery is PUBLISH frames,
    /// not NATS MSG frames, and MQTT has no queue groups.
    mqtt_subs: RwLock<Sublist>,
    /// In-memory index of retained MQTT messages: subject -> (qos,
    /// payload). With JetStream enabled the records persist and cluster
    /// through the internal `$MQTT_rmsgs` stream (B6); this map is the
    /// serving copy, kept in sync by the capture hook and rebuilt at
    /// startup. Without JS it is the store (server-local).
    mqtt_retained: RwLock<HashMap<String, (u8, Vec<u8>)>>,
    /// In-memory index of saved MQTT sessions (clean_session=0):
    /// client_id -> [(filter, requested qos)]. Same JS-backed pattern as
    /// retained messages via the internal `$MQTT_sess` stream (B10), so
    /// a session created on one node is honored on every other node
    /// (Go stores sessions in JetStream too).
    mqtt_saved_sessions: RwLock<HashMap<String, Vec<(String, u8)>>>,
    next_client_id: AtomicU64,
    next_route_id: AtomicU64,
    next_leaf_id: AtomicU64,
    next_gateway_id: AtomicU64,
    next_mqtt_id: AtomicU64,
    /// Gateway TLS: like route TLS the handshake precedes ALL protocol
    /// bytes (Go: doTLSHandshake before any INFO on gateway conns).
    pub gw_tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    pub gw_tls_connector: Option<tokio_rustls::TlsConnector>,
    /// `_GR_.<6:sha256(gw name)>.<6:sha256(server_id)>.` — the mapped
    /// reply prefix for cross-gateway request/reply (empty when the
    /// gateway subsystem is disabled).
    pub gw_reply_prefix: String,
    /// sha256-derived 6-char hash of our gateway name (cluster hash in
    /// `_GR_` subjects).
    pub gw_cluster_hash: String,
    /// sha256-derived 6-char hash of our server id.
    pub gw_server_hash: String,
    /// Stable u64 identity of this server in raft groups (FNV-1a of the
    /// server id). Advertised as `$RNS.RAFT.NODE.<id>` cluster interest
    /// when JetStream is enabled so peers can enumerate JS-capable nodes
    /// for raft group membership.
    pub raft_node_id: u64,
    /// Global round-robin counter used to pick queue-group members.
    rr: AtomicU64,
    pub total_connections: AtomicU64,
    pub in_msgs: AtomicU64,
    pub out_msgs: AtomicU64,
    pub in_bytes: AtomicU64,
    pub out_bytes: AtomicU64,
    pub slow_consumers: AtomicU64,
    /// Live-count mirrors of the link maps (B23): the publish fast path
    /// reads these instead of taking RwLocks on maps that are empty on a
    /// standalone server. Maintained at the register/unregister sites.
    route_len: AtomicUsize,
    leaf_len: AtomicUsize,
    gw_out_len: AtomicUsize,
    mqtt_clients_len: AtomicUsize,
}

impl Server {
    pub fn new(opts: Options) -> Arc<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tls_acceptor = build_tls_acceptor(&opts);
        let (route_tls_acceptor, route_tls_connector) = build_route_tls(&opts);
        let (leaf_tls_acceptor, leaf_tls_connector) = build_leaf_tls(&opts);
        // B25: computed before `opts` moves into the struct.
        let own_urls = own_client_urls(&opts);
        // B29: the websocket INFO view + own ws URLs (Go:
        // startWebsocketServer sets s.websocket.{tls,host,port} and
        // connectURLs once at startup). ws TLS = a TLS config exists
        // (Go uses the websocket TLS config even when no_tls is set;
        // no_tls only permits plain when there is none).
        let ws_view = if opts.websocket_port != 0 {
            Some(WsInfoView {
                host: opts.host.clone(),
                port: opts.websocket_port,
                tls: tls_acceptor.is_some(),
            })
        } else {
            None
        };
        let own_ws_urls = own_ws_urls_for(&opts);
        let ws_allowed_origins =
            crate::websocket::parse_allowed_origins(&opts.websocket_allowed_origins)
                .unwrap_or_default();
        let jwt_accounts = load_jwt_accounts(&opts);
        // Configured remotes seed the known-gateway URL map (Go's
        // gateway.remotes): gossip advertises them to new peers — with
        // any userinfo stripped (credentials never leave the server).
        let gw_urls_seed: HashMap<String, HashSet<String>> = opts
            .gateway_remotes
            .iter()
            .map(|(n, a)| {
                let host = a
                    .rsplit_once('@')
                    .map(|(_, hp)| hp.to_string())
                    .unwrap_or_else(|| a.clone());
                (n.clone(), HashSet::from([host]))
            })
            .collect();
        // JetStream fails fast on invalid storage configuration.
        let js = if opts.jetstream {
            let dir = std::path::PathBuf::from(&opts.store_dir);
            match crate::jetstream::JetStream::new(dir.clone()) {
                Ok(js) => {
                    tracing::info!(store = %dir.display(), "JetStream enabled");
                    Some(js)
                }
                Err(e) => panic!("JetStream init failed: {}", e.description),
            }
        } else {
            None
        };
        // Server identity. With JetStream enabled it is PERSISTED in
        // `<store_dir>/id` (Go parity: the Go server keeps its id in the
        // store dir), so raft node ids — derived from it — and the
        // raft_members lists stored in replicated stream configs stay
        // valid across restarts. Without JS the id is per-process.
        let server_id = match &js {
            Some(js) => {
                let id_file = js.store_dir.join("id");
                match std::fs::read_to_string(&id_file) {
                    Ok(id) if !id.trim().is_empty() => id.trim().to_string(),
                    _ => {
                        let id = format!("NR{:X}", nanos);
                        let _ = std::fs::write(&id_file, &id);
                        id
                    }
                }
            }
            None => format!("NR{:X}", nanos),
        };
        // Gateway reply-mapping identity: _GR_.<cluster hash>.<server hash>.
        // Hashes are Go's getGWHash: first 6 bytes of sha256 mapped through
        // the base62 digit table (events.go getHashSize).
        let gw_name = opts.gateway_name.clone().unwrap_or_default();
        let gw_cluster_hash = if gw_name.is_empty() {
            String::new()
        } else {
            gw_hash(&gw_name)
        };
        let gw_server_hash = if gw_name.is_empty() {
            String::new()
        } else {
            gw_hash(&server_id)
        };
        let gw_reply_prefix = if gw_name.is_empty() {
            String::new()
        } else {
            format!("_GR_.{}.{}.", gw_cluster_hash, gw_server_hash)
        };
        let (gw_tls_acceptor, gw_tls_connector) = build_gw_tls(&opts);
        // Stable raft identity for this server (never 0 — openraft treats
        // ids as opaque, but 0 reads like "unset" in subjects).
        let raft_node_id = fnv1a64(&server_id);
        let server = Arc::new(Self {
            opts,
            server_id,
            start: Instant::now(),
            started_at: (nanos / 1_000_000_000) as i64,
            tls_acceptor,
            route_tls_acceptor,
            route_tls_connector,
            leaf_tls_acceptor,
            leaf_tls_connector,
            js,
            jwt_accounts,
            subs: RwLock::new(HashMap::new()),
            clients: RwLock::new(HashMap::new()),
            local_subs: RwLock::new(HashMap::new()),
            route_interest: RwLock::new(HashMap::new()),
            gw_interest: RwLock::new(HashMap::new()),
            route_gw_interest: RwLock::new(HashMap::new()),
            account_stats: RwLock::new(HashMap::new()),
            own_client_urls: own_urls,
            remote_client_urls: RwLock::new(HashMap::new()),
            ws_view,
            own_ws_urls,
            remote_ws_urls: RwLock::new(HashMap::new()),
            ws_allowed_origins,
            client_urls_active: std::sync::atomic::AtomicBool::new(false),
            ws_urls_active: std::sync::atomic::AtomicBool::new(false),
            routes: RwLock::new(HashMap::new()),
            remote_pool_sizes: RwLock::new(HashMap::new()),
            leaves: RwLock::new(HashMap::new()),
            gateways_out: RwLock::new(HashMap::new()),
            gateways_in: RwLock::new(HashMap::new()),
            // Configured remotes seed the known-gateway URL map (Go's
            // gateway.remotes): gossip advertises them to new peers.
            gw_urls: RwLock::new(gw_urls_seed),
            gw_implicit: RwLock::new(HashSet::new()),
            raft_endpoints: RwLock::new(HashMap::new()),
            raft_pending: Mutex::new(HashMap::new()),
            mqtt_sessions: RwLock::new(HashMap::new()),
            mqtt_by_client: RwLock::new(HashMap::new()),
            mqtt_subs: RwLock::new(Sublist::new()),
            mqtt_retained: RwLock::new(HashMap::new()),
            mqtt_saved_sessions: RwLock::new(HashMap::new()),
            next_client_id: AtomicU64::new(1),
            next_route_id: AtomicU64::new(1),
            next_leaf_id: AtomicU64::new(1),
            next_gateway_id: AtomicU64::new(1),
            next_mqtt_id: AtomicU64::new(1),
            gw_tls_acceptor,
            gw_tls_connector,
            gw_reply_prefix,
            gw_cluster_hash,
            gw_server_hash,
            raft_node_id,
            rr: AtomicU64::new(0),
            total_connections: AtomicU64::new(0),
            in_msgs: AtomicU64::new(0),
            out_msgs: AtomicU64::new(0),
            in_bytes: AtomicU64::new(0),
            out_bytes: AtomicU64::new(0),
            slow_consumers: AtomicU64::new(0),
            route_len: AtomicUsize::new(0),
            leaf_len: AtomicUsize::new(0),
            gw_out_len: AtomicUsize::new(0),
            mqtt_clients_len: AtomicUsize::new(0),
        });
        // Advertise route interest for startup-restored streams so peers
        // route matching publishes to this node for capture (JS is $G-only;
        // the interest table is snapshotted to every route on connect).
        if let Some(js) = &server.js {
            // Wire the engine to this server (needed for raft group tasks).
            js.attach(Arc::downgrade(&server), Arc::downgrade(js));
            // Internal cluster-control subject for JS metadata sync: every
            // JS node advertises it so peers' broadcasts reach us.
            server.add_stream_interest(crate::jetstream::CTL_SUBJECT);
            let streams = js.streams.read().unwrap();
            for s in streams.values() {
                for subj in &s.subjects {
                    server.add_stream_interest(subj);
                }
            }
            drop(streams);
            // MQTT persistence (Go parity): provision the internal
            // $MQTT_rmsgs / $MQTT_sess streams and rebuild the in-memory
            // indexes from them (latest record per subject wins).
            if server.opts.mqtt_listen.is_some() {
                js.ensure_mqtt_stream(&server);
                crate::mqtt::rebuild_retained_from_stream(&server);
                crate::mqtt::rebuild_sessions_from_stream(&server);
            }
        }
        server
    }

    /// Advertise route interest for a JetStream stream subject so peer
    /// nodes route matching publishes here (where the stream captures them).
    pub fn add_stream_interest(&self, subject: &str) {
        self.update_cluster_interest(crate::opts::GLOBAL_ACCOUNT, subject, None, 1, None);
    }

    /// Withdraw stream route interest (stream deleted).
    pub fn remove_stream_interest(&self, subject: &str) {
        self.update_cluster_interest(crate::opts::GLOBAL_ACCOUNT, subject, None, -1, None);
    }

    pub fn next_client_id(&self) -> u64 {
        self.next_client_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn next_route_id(&self) -> u64 {
        self.next_route_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn next_leaf_id(&self) -> u64 {
        self.next_leaf_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn next_gateway_id(&self) -> u64 {
        self.next_gateway_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn info_json(&self, cid: u64, nonce: Option<&str>) -> String {
        let mut v = serde_json::json!({
            "server_id": self.server_id,
            "server_name": self.opts.server_name,
            "version": env!("CARGO_PKG_VERSION"),
            "proto": 1,
            "host": self.opts.host,
            "port": self.opts.port,
            "max_payload": self.opts.max_payload,
            "client_id": cid,
            "auth_required": self.opts.auth_token.is_some()
                || !self.opts.users.is_empty()
                || !self.opts.nkeys.is_empty()
                || !self.opts.trusted_operators.is_empty(),
            "tls_required": self.tls_acceptor.is_some(),
            "headers": true,
        });
        // Fresh per-connection challenge for NKey auth (like the Go server).
        if let Some(n) = nonce {
            v["nonce"] = serde_json::Value::String(n.to_string());
        }
        // B25: cluster discovery — the client may add these to its server
        // pool (Go: info.ClientConnectURLs, omitempty; own URL first).
        let urls = self.client_connect_urls();
        if !urls.is_empty() {
            v["connect_urls"] = serde_json::json!(urls);
        }
        v.to_string()
    }

    /// B29: INFO for a WEBSOCKET client (Go: generateClientInfoJSON's
    /// isWebsocket branch): host/port are the ws listener's, the TLS
    /// bits are the ws TLS state, and connect_urls is REPLACED by the ws
    /// URL set. The `ws_connect_urls` field itself never reaches any
    /// client (Go nils it after the swap) — it only rides route/leaf
    /// INFOs between servers.
    pub fn info_json_ws(&self, cid: u64, nonce: Option<&str>) -> String {
        let mut v: serde_json::Value =
            serde_json::from_str(&self.info_json(cid, nonce)).unwrap_or_default();
        if let Some(ws) = &self.ws_view {
            v["host"] = serde_json::json!(ws.host);
            v["port"] = serde_json::json!(ws.port);
            v["tls_required"] = serde_json::json!(ws.tls);
            let urls = self.ws_connect_urls();
            if urls.is_empty() {
                if let Some(o) = v.as_object_mut() {
                    o.remove("connect_urls");
                }
            } else {
                v["connect_urls"] = serde_json::json!(urls);
            }
        }
        v.to_string()
    }

    pub fn num_subs(&self) -> u64 {
        self.subs
            .read()
            .unwrap()
            .values()
            .map(|sl| sl.num_subs())
            .sum()
    }

    pub fn num_clients(&self) -> usize {
        self.clients.read().unwrap().len()
    }

    pub fn num_routes(&self) -> usize {
        self.routes.read().unwrap().len()
    }

    /// Debug view of established routes (see [`RouteDebugRow`]) — used by
    /// the pooling tests to verify that each account's interest rides
    /// exactly the conn Go's hash assigns it to.
    pub fn route_debug_snapshot(&self) -> Vec<RouteDebugRow> {
        self.routes
            .read()
            .unwrap()
            .values()
            .map(|r| {
                (
                    r.remote_server_id.clone(),
                    r.pool_idx,
                    r.no_pool,
                    r.dedicated_account.clone(),
                    r.advertised()
                        .into_iter()
                        .map(|(a, s, _, _)| (a, s))
                        .collect(),
                )
            })
            .collect()
    }

    pub fn num_leaves(&self) -> usize {
        self.leaves.read().unwrap().len()
    }

    /// Total gateway connections (outbound + inbound).
    pub fn num_gateways(&self) -> usize {
        self.gateways_out.read().unwrap().len() + self.gateways_in.read().unwrap().len()
    }

    /// Register an OUTBOUND gateway (we send messages through it).
    /// Returns false when a gateway with the same name is already
    /// registered (Go rejects the duplicate; the caller closes the conn).
    pub fn register_gateway_out(&self, gw: Arc<Gateway>) -> bool {
        let inserted = self
            .gateways_out
            .write()
            .unwrap()
            .insert(gw.name.clone(), gw)
            .is_none();
        if inserted {
            self.gw_out_len.fetch_add(1, Ordering::Relaxed);
        }
        inserted
    }

    /// Register an INBOUND gateway (the remote sends messages through it;
    /// we advertise our interest on it).
    pub fn register_gateway_in(&self, gw: Arc<Gateway>) {
        self.gateways_in.write().unwrap().insert(gw.id, gw);
    }

    /// Drop an outbound gateway by id (no interest cleanup: the remote's
    /// interest died with the connection).
    pub fn unregister_gateway_out(&self, id: u64, name: &str) {
        let mut out = self.gateways_out.write().unwrap();
        if out.get(name).map(|g| g.id) == Some(id) {
            out.remove(name);
            self.gw_out_len.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Drop an inbound gateway and withdraw the interest we advertised on
    /// it — nothing else references that interest, so no fanout needed.
    pub fn unregister_gateway_in(&self, id: u64) {
        self.gateways_in.write().unwrap().remove(&id);
    }

    /// Do we already have an outbound gateway to the named cluster?
    pub fn has_outbound_gateway(&self, name: &str) -> bool {
        self.gateways_out.read().unwrap().contains_key(name)
    }

    /// Merge advertised URLs for a gateway name (Go: cfg.addURLs — the
    /// remote's url set grows with every INFO/gossip that carries new
    /// addresses; scheme-less "host:port" strings).
    pub fn gw_merge_urls(&self, name: &str, urls: &[String]) {
        if name.is_empty() || urls.is_empty() {
            return;
        }
        let mut m = self.gw_urls.write().unwrap();
        let e = m.entry(name.to_string()).or_default();
        for u in urls {
            // Strip userinfo before storing (Go's getURLsAsStrings
            // advertises u.Host only) — gossip must never leak dial
            // credentials.
            let host = u.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(u);
            e.insert(host.to_string());
        }
    }

    /// Snapshot of known gateway names → URLs, for building gossip INFO
    /// frames (Go iterates gateway.remotes when a new gateway or route
    /// registers). Entries without URLs are skipped, like Go.
    pub fn gw_urls_snapshot(&self) -> Vec<(String, Vec<String>)> {
        self.gw_urls
            .read()
            .unwrap()
            .iter()
            .filter(|(_, u)| !u.is_empty())
            .map(|(n, u)| (n.clone(), u.iter().cloned().collect()))
            .collect()
    }

    /// Claim the right to spawn an implicit gateway dial loop for `name`.
    /// Returns false when already claimed (Go: the implicit cfg is already
    /// in remotes, so a repeat gossip only augments URLs).
    pub fn gw_claim_implicit(&self, name: &str) -> bool {
        self.gw_implicit.write().unwrap().insert(name.to_string())
    }

    /// Go: getRemoteGateway — the remotes map holds both configured AND
    /// implicit entries; reject_unknown_cluster and the gossip guard
    /// consult it.
    pub fn gw_known_remote(&self, name: &str) -> bool {
        self.opts.gateway_remotes.iter().any(|(n, _)| n == name)
            || self.gw_implicit.read().unwrap().contains(name)
            || self.has_outbound_gateway(name)
    }

    // ---- raft transport (see jetstream::raft) ----

    /// Register a local raft endpoint and advertise its RPC subjects as
    /// cluster interest so peers route requests (and our own responses
    /// route back) through the normal fabric.
    pub fn register_raft_endpoint(
        &self,
        group: &str,
        node_id: u64,
        ep: Arc<dyn crate::jetstream::raft::RaftEndpoint>,
    ) {
        use crate::jetstream::raft::{raft_req_subject, raft_resp_wildcard};
        let key = format!("{}\u{0}{}", group, node_id);
        self.raft_endpoints.write().unwrap().insert(key, ep);
        self.update_cluster_interest(
            GLOBAL_ACCOUNT,
            &raft_req_subject(group, node_id),
            None,
            1,
            None,
        );
        self.update_cluster_interest(
            GLOBAL_ACCOUNT,
            &raft_resp_wildcard(group, node_id),
            None,
            1,
            None,
        );
    }

    /// Remove a local raft endpoint and withdraw its advertised interest.
    pub fn unregister_raft_endpoint(&self, group: &str, node_id: u64) {
        use crate::jetstream::raft::{raft_req_subject, raft_resp_wildcard};
        let key = format!("{}\u{0}{}", group, node_id);
        self.raft_endpoints.write().unwrap().remove(&key);
        self.update_cluster_interest(
            GLOBAL_ACCOUNT,
            &raft_req_subject(group, node_id),
            None,
            -1,
            None,
        );
        self.update_cluster_interest(
            GLOBAL_ACCOUNT,
            &raft_resp_wildcard(group, node_id),
            None,
            -1,
            None,
        );
    }

    /// The local endpoint for (group, node), when this server hosts it.
    pub fn local_raft_endpoint(
        &self,
        group: &str,
        node_id: u64,
    ) -> Option<Arc<dyn crate::jetstream::raft::RaftEndpoint>> {
        let key = format!("{}\u{0}{}", group, node_id);
        self.raft_endpoints.read().unwrap().get(&key).cloned()
    }

    /// Track an outstanding raft RPC by its reply subject.
    pub fn register_raft_pending(&self, reply: &str, tx: tokio::sync::oneshot::Sender<Vec<u8>>) {
        self.raft_pending
            .lock()
            .unwrap()
            .insert(reply.to_string(), tx);
    }

    /// Drop a pending raft RPC (timeout path).
    pub fn remove_raft_pending(&self, reply: &str) {
        self.raft_pending.lock().unwrap().remove(reply);
    }

    /// Deliver a raft RPC response: locally when the requester is on this
    /// server, otherwise routed back through the fabric (the requester
    /// advertised its resp-subject interest).
    pub fn route_raft_reply(&self, subject: &str, payload: &[u8]) {
        if let Some(tx) = self.raft_pending.lock().unwrap().remove(subject) {
            let _ = tx.send(payload.to_vec());
            return;
        }
        self.deliver_internal(GLOBAL_ACCOUNT, subject, None, None, payload);
    }

    /// Ingress handler for `$RNS.RAFT.*` subjects: responses complete the
    /// correlated pending RPC; requests dispatch to the local endpoint.
    fn handle_raft_subject(&self, subject: &str, reply: Option<&str>, payload: &[u8]) {
        // Response to one of our outstanding RPCs?
        if let Some(tx) = self.raft_pending.lock().unwrap().remove(subject) {
            let _ = tx.send(payload.to_vec());
            return;
        }
        // Otherwise a request: $RNS.RAFT.<group>.<node>.req
        let rest = &subject[crate::jetstream::raft::RAFT_PREFIX.len()..];
        let mut parts = rest.split('.');
        let (Some(group), Some(node)) = (parts.next(), parts.next()) else {
            return;
        };
        let Ok(node_id) = node.parse::<u64>() else {
            return;
        };
        if let Some(ep) = self.local_raft_endpoint(group, node_id) {
            ep.dispatch(reply.map(|r| r.to_string()), payload.to_vec());
        }
    }

    pub fn register_leaf(&self, leaf: Arc<Leaf>) {
        self.leaves.write().unwrap().insert(leaf.id, leaf);
        self.leaf_len.fetch_add(1, Ordering::Relaxed);
    }

    /// Remove a leaf connection and withdraw the interest it advertised
    /// (routes and other leaves get the resulting RS-/LS- updates).
    pub fn unregister_leaf(&self, leaf_id: u64) {
        let leaf = self.leaves.write().unwrap().remove(&leaf_id);
        if leaf.is_some() {
            self.leaf_len.fetch_sub(1, Ordering::Relaxed);
        }
        if let Some(l) = leaf {
            for (subject, queue, weight) in l.advertised() {
                self.update_cluster_interest(
                    &l.account,
                    &subject,
                    queue.as_deref(),
                    -(weight as i64),
                    Some(l.id),
                );
            }
            tracing::info!(leaf = leaf_id, remote = %l.remote_name, "leafnode disconnected");
        }
    }

    /// Register a new connection and return its shared state.
    pub fn register_client(
        &self,
        cid: u64,
        addr: SocketAddr,
        out: Arc<ClientOut>,
    ) -> Arc<ClientState> {
        let cs = Arc::new(ClientState {
            cid,
            addr,
            start: Instant::now(),
            account: RwLock::new(GLOBAL_ACCOUNT.to_string()),
            proto: std::sync::atomic::AtomicU8::new(0),
            acc_counters: RwLock::new(self.acc_counters(GLOBAL_ACCOUNT)),
            is_ws: std::sync::atomic::AtomicBool::new(false),
            meta: RwLock::new(ConnMeta::default()),
            start_wall: SystemTime::now(),
            last_activity_ms: AtomicU64::new(crate::route::now_ms()),
            auth_user: RwLock::new(String::new()),
            out,
            in_msgs: AtomicU64::new(0),
            out_msgs: AtomicU64::new(0),
            in_bytes: AtomicU64::new(0),
            out_bytes: AtomicU64::new(0),
            num_subs: AtomicU64::new(0),
            slow_consumers: AtomicU64::new(0),
        });
        self.clients.write().unwrap().insert(cid, Arc::clone(&cs));
        self.total_connections.fetch_add(1, Ordering::Relaxed);
        cs
    }

    pub fn unregister_client(&self, cid: u64) {
        self.clients.write().unwrap().remove(&cid);
    }

    // ---- routes ----

    /// Register a route. Go dedups per remote AND pool slot: a second
    /// connection for the same (server id, pool index) — or the same
    /// dedicated account — loses (pooling puts several conns per remote
    /// in play, keyed by their route_pool_idx).
    pub fn register_route(&self, route: Arc<Route>) -> Result<(), String> {
        let mut routes = self.routes.write().unwrap();
        for r in routes.values() {
            if r.remote_server_id == route.remote_server_id
                && r.dedicated_account == route.dedicated_account
                && (route.dedicated_account.is_some() || r.pool_idx == route.pool_idx)
            {
                return Err(route.remote_server_id.clone());
            }
        }
        routes.insert(route.id, route);
        self.route_len.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub fn unregister_route(&self, route_id: u64) {
        let r = self.routes.write().unwrap().remove(&route_id);
        if r.is_some() {
            self.route_len.fetch_sub(1, Ordering::Relaxed);
        }
        // The dying route's advertised interest fed the gateway
        // aggregation (route_gw_interest); withdraw exactly what it added.
        if let Some(r) = r {
            for (account, subject, queue, weight) in r.advertised() {
                self.update_route_gw_interest(
                    &account,
                    &subject,
                    queue.as_deref(),
                    -(weight as i64),
                );
            }
            // Forget the remote's pool size once its last conn is gone.
            if self.route_count_for(&r.remote_server_id) == 0 {
                self.remote_pool_sizes
                    .write()
                    .unwrap()
                    .remove(&r.remote_server_id);
            }
            // B25: withdraw the client URLs this conn contributed (Go:
            // removeRoute → removeConnectURLsAndSendINFOToClients; the
            // refcount keeps URLs other live conns also advertised).
            // Dedicated conns carry an empty list (their registration
            // never added any), mirroring Go's early return. B29: the
            // contributed ws URLs withdraw in the same call (Go removes
            // both sets together).
            self.remove_route_urls(&r.connect_urls, &r.ws_connect_urls);
        }
    }

    /// Record the pool size a route peer advertised in its INFO
    /// (Go: s.remoteRoutePoolSize).
    pub fn set_remote_pool_size(&self, remote_id: &str, size: u16) {
        self.remote_pool_sizes
            .write()
            .unwrap()
            .insert(remote_id.to_string(), size);
    }

    /// Non-dedicated route connections currently held for a remote
    /// (dedicated per-account conns never count toward the pool, Go's
    /// accRoutes live outside s.routes).
    pub fn route_count_for(&self, remote_id: &str) -> usize {
        self.routes
            .read()
            .unwrap()
            .values()
            .filter(|r| r.remote_server_id == remote_id && r.dedicated_account.is_none())
            .count()
    }

    /// Effective pool size toward a remote from its recorded INFO size
    /// (Go: max(ours, theirs); a peer that advertised none pins the pair
    /// to a single legacy connection).
    pub fn route_effective_pool(&self, remote_id: &str) -> u16 {
        let peer = self
            .remote_pool_sizes
            .read()
            .unwrap()
            .get(remote_id)
            .copied()
            .unwrap_or(0);
        crate::route::effective_pool(self.opts.cluster_pool_size, peer)
    }

    /// Lowest pool index not yet occupied for a remote (Go's free-slot
    /// scan in addRoute); None when the pool is full.
    pub fn route_free_idx(&self, remote_id: &str, effective: u16) -> Option<u16> {
        let routes = self.routes.read().unwrap();
        let mut used: HashSet<u16> = HashSet::new();
        for r in routes.values() {
            if r.remote_server_id == remote_id && r.dedicated_account.is_none() {
                used.insert(r.pool_idx);
            }
        }
        (0..effective).find(|i| !used.contains(i))
    }

    /// True when a dedicated per-account conn for `account` exists toward
    /// `remote_id` (solicited or accepted — Go's accRoutes membership).
    pub fn route_dedicated_exists(&self, remote_id: &str, account: &str) -> bool {
        self.routes.read().unwrap().values().any(|r| {
            r.remote_server_id == remote_id && r.dedicated_account.as_deref() == Some(account)
        })
    }

    /// Withdraw all aggregated interest for `account` from the pool/no-pool
    /// conns toward `remote_id` (RS-, full form). Run when the account's
    /// dedicated conn registers: Go keeps a pinned account's interest on
    /// exactly one conn class (accRoutes), and interest left behind on a
    /// pool conn would make the peer double-deliver the account's
    /// messages. Peers ignore RS- for subs they don't hold.
    pub(crate) fn retract_account_from_pool_conns(&self, remote_id: &str, account: &str) {
        let conns: Vec<Arc<Route>> = self
            .routes
            .read()
            .unwrap()
            .values()
            .filter(|r| r.remote_server_id == remote_id && r.dedicated_account.is_none())
            .cloned()
            .collect();
        if conns.is_empty() {
            return;
        }
        let send = |account: &str, subject: &str, queue: Option<&str>| {
            let f = Bytes::from(crate::route::rs_minus_frame(account, subject, queue));
            for c in &conns {
                c.send(f.clone());
            }
        };
        for (a, subject, queue, _w) in self.route_interest_snapshot() {
            if a == account {
                send(&a, &subject, queue.as_deref());
            }
        }
        for (a, subject, queue, _w) in self.gw_interest_snapshot() {
            if a == account {
                send(&a, &subject, queue.as_deref());
            }
        }
    }

    /// Any route conn (pool, no-pool, dedicated) toward `remote_id`?
    /// Go's processImplicitRoute skip check: `_, exists := s.routes[id]`.
    pub(crate) fn route_remote_known(&self, remote_id: &str) -> bool {
        self.routes
            .read()
            .unwrap()
            .values()
            .any(|r| r.remote_server_id == remote_id)
    }

    /// B25: the cluster-wide client connect_urls (own URL(s) first, then
    /// the learned remotes, sorted for stable INFO bytes) — Go builds
    /// info.ClientConnectURLs the same way (s.clientConnectURLs then the
    /// refcounted map).
    /// The full client-URL set (own first, then learned remotes,
    /// sorted) — what route INFOs carry regardless of activation (Go:
    /// route INFOs use s.clientConnectURLs; our B25 superset carries
    /// the merged set, verified compatible — transitive convergence).
    pub fn all_client_urls(&self) -> Vec<String> {
        let mut urls = self.own_client_urls.clone();
        let mut rem: Vec<String> = self
            .remote_client_urls
            .read()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        rem.sort_unstable();
        urls.extend(rem);
        urls
    }

    /// The CLIENT-INFO connect_urls (Go: s.info.ClientConnectURLs) —
    /// empty until a route event first changed the learned set, exactly
    /// like Go's updateInfo lifecycle (standalone servers advertise no
    /// connect_urls).
    pub fn client_connect_urls(&self) -> Vec<String> {
        if !self.client_urls_active.load(Ordering::Relaxed) {
            return Vec::new();
        }
        self.all_client_urls()
    }

    /// B29: the full ws-URL set for route INFOs (mirrors
    /// [`Self::all_client_urls`]).
    pub fn all_ws_urls(&self) -> Vec<String> {
        let mut urls = self.own_ws_urls.clone();
        let mut rem: Vec<String> = self
            .remote_ws_urls
            .read()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        rem.sort_unstable();
        urls.extend(rem);
        urls
    }

    /// B29: the ws-client connect_urls (Go: s.info.WSConnectURLs) —
    /// activation-gated like the plain set.
    pub fn ws_connect_urls(&self) -> Vec<String> {
        if !self.ws_urls_active.load(Ordering::Relaxed) {
            return Vec::new();
        }
        self.all_ws_urls()
    }

    /// B33: the parsed --websocket-allowed-origin entries for the ws
    /// handshake origin check (Go: s.websocket.allowedOrigins).
    pub fn ws_allowed_origins(&self) -> &[crate::websocket::WsOrigin] {
        &self.ws_allowed_origins
    }

    /// Refcount-add one contributed URL set; returns whether the SET
    /// changed (and flips the activation flag, Go's updateInfo side
    /// effect). No-op under --cluster-no-advertise.
    fn merge_add_urls(
        &self,
        map: &RwLock<HashMap<String, u32>>,
        own: &[String],
        urls: &[String],
        active: &std::sync::atomic::AtomicBool,
    ) -> bool {
        if urls.is_empty() || self.opts.cluster_no_advertise {
            return false;
        }
        let mut changed = false;
        {
            let mut m = map.write().unwrap();
            for u in urls {
                if u.is_empty() || own.iter().any(|o| o == u) {
                    continue;
                }
                let e = m.entry(u.clone()).or_insert(0);
                if *e == 0 {
                    changed = true;
                }
                *e += 1;
            }
        }
        if changed {
            active.store(true, Ordering::Relaxed);
        }
        changed
    }

    /// Drop one refcount per URL the dying route contributed; a URL
    /// leaves the set only when its last contributor is gone.
    fn merge_remove_urls(
        &self,
        map: &RwLock<HashMap<String, u32>>,
        urls: &[String],
        active: &std::sync::atomic::AtomicBool,
    ) -> bool {
        if urls.is_empty() {
            return false;
        }
        let mut changed = false;
        {
            let mut m = map.write().unwrap();
            for u in urls {
                if let Some(c) = m.get_mut(u) {
                    *c -= 1;
                    if *c == 0 {
                        m.remove(u);
                        changed = true;
                    }
                }
            }
        }
        if changed {
            active.store(true, Ordering::Relaxed);
        }
        changed
    }

    /// Go's addConnectURLsAndSendINFOToClients — combined for both URL
    /// sets (Go merges client + ws in one
    /// updateServerINFOAndSendINFOToClients call and pushes ONE async
    /// INFO when either changed).
    pub(crate) fn add_route_urls(&self, client_urls: &[String], ws_urls: &[String]) {
        let c = self.merge_add_urls(
            &self.remote_client_urls,
            &self.own_client_urls,
            client_urls,
            &self.client_urls_active,
        );
        let w = self.merge_add_urls(
            &self.remote_ws_urls,
            &self.own_ws_urls,
            ws_urls,
            &self.ws_urls_active,
        );
        if c || w {
            self.send_async_info_to_clients();
        }
    }

    /// Go's removeConnectURLsAndSendINFOToClients (combined, as above).
    pub(crate) fn remove_route_urls(&self, client_urls: &[String], ws_urls: &[String]) {
        let c = self.merge_remove_urls(
            &self.remote_client_urls,
            client_urls,
            &self.client_urls_active,
        );
        let w = self.merge_remove_urls(&self.remote_ws_urls, ws_urls, &self.ws_urls_active);
        if c || w {
            self.send_async_info_to_clients();
        }
    }

    /// Go's sendAsyncInfoToClients: push the current INFO to every
    /// client whose CONNECT announced proto >= 1 (ClientProtoInfo). No
    /// nonce — an async INFO never re-issues an auth challenge.
    /// Websocket clients get the ws view (Go regenerates the INFO per
    /// client through generateClientInfoJSON).
    fn send_async_info_to_clients(&self) {
        let clients = self.clients.read().unwrap();
        for cs in clients.values() {
            if cs.proto.load(Ordering::Relaxed) >= 1 {
                let json = if cs.is_ws.load(Ordering::Relaxed) {
                    self.info_json_ws(cs.cid, None)
                } else {
                    self.info_json(cs.cid, None)
                };
                let _ = cs.out.send(Bytes::from(format!("INFO {}\r\n", json)));
            }
        }
    }

    /// Get-or-create the per-account counter block (Go's acc.stats).
    pub fn acc_counters(&self, account: &str) -> Arc<AccountCounters> {
        if let Some(c) = self.account_stats.read().unwrap().get(account) {
            return Arc::clone(c);
        }
        let mut w = self.account_stats.write().unwrap();
        Arc::clone(
            w.entry(account.to_string())
                .or_insert_with(|| Arc::new(AccountCounters::default())),
        )
    }

    /// Count one RECEIVED message copy for `account` (Go: top-level
    /// stats.inMsgs increments for EVERY class; routes/leafs/gateways
    /// additionally feed their breakdown bucket; client PUBs have none).
    pub(crate) fn acc_note_in(&self, account: &str, bytes: u64, cls: AccClass) {
        let c = self.acc_counters(account);
        c.in_msgs.fetch_add(1, Ordering::Relaxed);
        c.in_bytes.fetch_add(bytes, Ordering::Relaxed);
        match cls {
            AccClass::Client => {}
            AccClass::Route => {
                c.rt_in_msgs.fetch_add(1, Ordering::Relaxed);
                c.rt_in_bytes.fetch_add(bytes, Ordering::Relaxed);
            }
            AccClass::Leaf => {
                c.ln_in_msgs.fetch_add(1, Ordering::Relaxed);
                c.ln_in_bytes.fetch_add(bytes, Ordering::Relaxed);
            }
            AccClass::Gateway => {
                c.gw_in_msgs.fetch_add(1, Ordering::Relaxed);
                c.gw_in_bytes.fetch_add(bytes, Ordering::Relaxed);
            }
        }
    }

    /// Count one SENT delivery copy (Go's dlvMsgs totals + the rt/ln/gw
    /// breakdowns; client deliveries feed only the totals).
    pub(crate) fn acc_note_out(&self, account: &str, bytes: u64, cls: AccClass) {
        let c = self.acc_counters(account);
        c.out_msgs.fetch_add(1, Ordering::Relaxed);
        c.out_bytes.fetch_add(bytes, Ordering::Relaxed);
        match cls {
            AccClass::Client => {}
            AccClass::Route => {
                c.rt_out_msgs.fetch_add(1, Ordering::Relaxed);
                c.rt_out_bytes.fetch_add(bytes, Ordering::Relaxed);
            }
            AccClass::Leaf => {
                c.ln_out_msgs.fetch_add(1, Ordering::Relaxed);
                c.ln_out_bytes.fetch_add(bytes, Ordering::Relaxed);
            }
            AccClass::Gateway => {
                c.gw_out_msgs.fetch_add(1, Ordering::Relaxed);
                c.gw_out_bytes.fetch_add(bytes, Ordering::Relaxed);
            }
        }
    }

    /// Go's hasThisRouteConfigured: the flooded INFO describes a remote
    /// whose host:port (info.host, or the `ip` URL's hostname, both
    /// paired with info.port) matches one of OUR configured route URLs.
    pub(crate) fn has_this_route_configured(&self, v: &serde_json::Value) -> bool {
        if self.opts.routes.is_empty() {
            return false;
        }
        let port = v.get("port").and_then(|p| p.as_i64()).unwrap_or(0);
        let host = v.get("host").and_then(|h| h.as_str()).unwrap_or("");
        let one = format!("{}:{}", host, port).to_lowercase();
        let two = v
            .get("ip")
            .and_then(|i| i.as_str())
            .and_then(crate::route::normalize_url)
            .map(|a| {
                let h = a.rsplit_once(':').map(|(h, _)| h).unwrap_or(&a);
                format!("{}:{}", h, port).to_lowercase()
            })
            .filter(|t| *t != one);
        self.opts.routes.iter().any(|r| {
            crate::route::normalize_url(r).is_some_and(|a| {
                let al = a.to_lowercase();
                al == one || two.as_deref() == Some(al.as_str())
            })
        })
    }

    /// Go's forwardNewRouteInfoToKnownServers: after a new route
    /// registers, flood ITS INFO to every other remote so they dial it
    /// implicitly. Loop safety is Go's: a conn we dialed FROM gossip is
    /// not re-forwarded unless its triggering INFO carried
    /// gossip_mode=override(2); the per-receiver mode follows Go's
    /// getJSON rules (new solicited configured route → override for
    /// everyone; ACCEPTED conn → override toward remotes we dial by
    /// config, disabled(1) for the rest; otherwise default(0), omitted).
    /// `ip` is filled from the conn's TCP peer address when the peer did
    /// not advertise one (Go builds it identically in processRouteInfo).
    pub(crate) fn forward_new_route_info(&self, new: &Route, info: &serde_json::Value) {
        const GOSSIP_DISABLED: u8 = 1;
        const GOSSIP_OVERRIDE: u8 = 2;
        if new.meta.did_solicit && new.meta.implicit && new.meta.gossip_mode != GOSSIP_OVERRIDE {
            return;
        }
        let mut fwd = info.clone();
        if let Some(obj) = fwd.as_object_mut() {
            obj.remove("nonce"); // Go clears it before forwarding
        }
        if fwd
            .get("ip")
            .and_then(|i| i.as_str())
            .is_none_or(|s| s.is_empty())
        {
            let port = fwd.get("port").and_then(|p| p.as_i64()).unwrap_or(0);
            fwd["ip"] = serde_json::json!(format!("nats-route://{}:{}/", new.meta.peer_ip, port));
        }
        let pinned = fwd
            .get("route_account")
            .and_then(|a| a.as_str())
            .filter(|s| !s.is_empty());
        let new_explicit = new.meta.did_solicit && new.meta.is_configured;
        let routes = self.routes.read().unwrap();
        // One conn per remote (Go's forEachRemote); pinned INFOs prefer
        // the account's dedicated conn and never go to no-pool remotes
        // (they cannot hold dedicated conns), matching Go's two-branch
        // flood (accRoutes first, pool fallback for the rest).
        let mut best: HashMap<&str, (u8, &Arc<Route>)> = HashMap::new();
        for r in routes.values() {
            if r.remote_server_id == new.remote_server_id {
                continue;
            }
            let prio: u8 = match pinned {
                Some(acc) => {
                    if r.no_pool
                        || (r.dedicated_account.is_some()
                            && r.dedicated_account.as_deref() != Some(acc))
                    {
                        0
                    } else if r.dedicated_account.is_some() {
                        3
                    } else if r.pool_idx == 0 {
                        2
                    } else {
                        1
                    }
                }
                None => {
                    if r.dedicated_account.is_some() {
                        0 // Go's forEachRemote spans pool conns only
                    } else if r.no_pool {
                        3
                    } else if r.pool_idx == 0 {
                        2
                    } else {
                        1
                    }
                }
            };
            if prio == 0 {
                continue;
            }
            match best.get(r.remote_server_id.as_str()) {
                Some((p, _)) if *p >= prio => {}
                _ => {
                    best.insert(r.remote_server_id.as_str(), (prio, r));
                }
            }
        }
        for (_, r) in best.into_values() {
            let mode = if (!new.meta.did_solicit && r.meta.is_configured)
                || (new.meta.did_solicit && new_explicit)
            {
                GOSSIP_OVERRIDE
            } else if !new.meta.did_solicit {
                GOSSIP_DISABLED
            } else {
                0
            };
            if mode == 0 {
                // omitempty: the default mode travels absent
                if let Some(obj) = fwd.as_object_mut() {
                    obj.remove("gossip_mode");
                }
            } else {
                fwd["gossip_mode"] = serde_json::json!(mode);
            }
            r.send(Bytes::from(format!("INFO {}\r\n", fwd)));
        }
    }

    /// True while the remote's pool still has free slots (Go chains the
    /// next dial while sz != effectivePoolSize).
    pub fn route_pool_wants_more(&self, remote_id: &str) -> bool {
        let eff = self.route_effective_pool(remote_id);
        eff > 1 && self.route_count_for(remote_id) < eff as usize
    }

    /// Snapshot of aggregated route interest: (account, subject, queue, weight).
    pub fn route_interest_snapshot(&self) -> Vec<(String, String, Option<String>, u64)> {
        self.route_interest
            .read()
            .unwrap()
            .iter()
            .map(|((a, s, q), c)| (a.clone(), s.clone(), q.clone(), *c))
            .collect()
    }

    /// Send a route frame. `Some(account)`: the frame belongs to that
    /// account and goes to the ONE conn per remote carrying it — the
    /// dedicated per-account conn when one exists for the account (Go:
    /// pinned accounts route via accRoutes, in the account-omitted wire
    /// form passed as `ded_frame`), else the pool conn at
    /// `FNV32a(account) % own_pool_size` (suppressed for accounts WE
    /// pin — their interest must never ride pool conns, Go's
    /// routePoolIdx < 0 invariant), else the remote's no-pool conn (Go's
    /// updateRouteSubscriptionMap selection incl. the noPool fallback).
    /// `None`: remote-level INFO floods (gateway gossip) go once per
    /// remote (Go's forEachRemote iterates pool conns only), preferring
    /// the no-pool/idx-0 conn. A pool conn still missing (chained dial in
    /// flight) simply misses the update — registration resync restores
    /// the full state, exactly like Go.
    pub(crate) fn broadcast_route_frame(
        &self,
        account: Option<&str>,
        frame: String,
        ded_frame: Option<String>,
    ) {
        let routes = self.routes.read().unwrap();
        if routes.is_empty() {
            return;
        }
        let b = Bytes::from(frame);
        let ded_b = ded_frame.map(Bytes::from);
        let idx = account.map(|a| crate::route::route_pool_idx(a, self.opts.cluster_pool_size));
        let pinned = account
            .map(|a| self.opts.cluster_pinned_accounts.iter().any(|p| p == a))
            .unwrap_or(false);
        let mut best: HashMap<&str, (u8, &Arc<Route>)> = HashMap::new();
        for r in routes.values() {
            let prio: u8 = match (account, idx) {
                (Some(a), Some(i)) => {
                    if r.dedicated_account.as_deref() == Some(a) {
                        3
                    } else if r.dedicated_account.is_some() {
                        // Dedicated to another account: never a target
                        // (frames on it would carry the wrong account,
                        // omitted-form).
                        0
                    } else if !r.no_pool && r.pool_idx == i && !pinned {
                        2
                    } else if r.no_pool {
                        1
                    } else {
                        0
                    }
                }
                (None, _) => {
                    if r.dedicated_account.is_some() {
                        0 // Go's forEachRemote spans pool conns only
                    } else if r.no_pool {
                        3
                    } else if r.pool_idx == 0 {
                        2
                    } else {
                        1
                    }
                }
                _ => 0,
            };
            if prio == 0 {
                continue;
            }
            match best.get(r.remote_server_id.as_str()) {
                Some((p, _)) if *p >= prio => {}
                _ => {
                    best.insert(r.remote_server_id.as_str(), (prio, r));
                }
            }
        }
        for (_, r) in best.into_values() {
            if r.dedicated_account.is_some() {
                // Unreachable for well-formed callers: a dedicated winner
                // implies Some(account) + a ded_frame.
                if let Some(d) = &ded_b {
                    r.send(d.clone());
                }
            } else {
                r.send(b.clone());
            }
        }
    }

    /// Broadcast an LS+/LS- frame to every leaf bound to `account`, except
    /// the leaf the interest change originated from (loop prevention).
    fn broadcast_leaf_frame(&self, account: &str, frame: String, origin_leaf: Option<u64>) {
        let leaves = self.leaves.read().unwrap();
        if leaves.is_empty() {
            return;
        }
        let b = Bytes::from(frame);
        for l in leaves.values() {
            if Some(l.id) == origin_leaf || l.account != account {
                continue;
            }
            l.send(b.clone());
        }
    }

    /// Update the aggregated (account, subject, queue) interest counter and
    /// broadcast the change to all routes (RS+/RS-), leaves (LS+/LS-) and
    /// inbound gateways (RS+/RS- for every account). Queue interest
    /// re-advertises its weight on every change (Go replaces the previous
    /// entry); plain interest only toggles.
    /// `origin_leaf`: when the change came from a leaf's LS±, that leaf is
    /// excluded from the LS± broadcast (its own interest echoed back).
    pub(crate) fn update_cluster_interest(
        &self,
        account: &str,
        subject: &str,
        queue: Option<&str>,
        delta: i64,
        origin_leaf: Option<u64>,
    ) {
        let (route_frame, leaf_frame) = {
            let key = (
                account.to_string(),
                subject.to_string(),
                queue.map(|q| q.to_string()),
            );
            let mut ri = self.route_interest.write().unwrap();
            let count = ri.entry(key.clone()).or_insert(0);
            let new = if delta >= 0 {
                *count + delta as u64
            } else {
                count.saturating_sub((-delta) as u64)
            };
            *count = new;
            let rf = if new == 0 {
                ri.remove(&key);
                Some((
                    rs_minus_frame(account, subject, queue),
                    rs_minus_frame_ded(subject, queue),
                ))
            } else if queue.is_some() {
                Some((
                    rs_plus_frame(account, subject, queue, new),
                    rs_plus_frame_ded(subject, queue, new),
                ))
            } else if new == 1 {
                Some((
                    rs_plus_frame(account, subject, None, 1),
                    rs_plus_frame_ded(subject, None, 1),
                ))
            } else {
                None // plain interest count changed; wire state unchanged
            };
            // Leaf frames mirror the route aggregation rules; LS± carries
            // no account (the leaf connection is bound to one).
            let lf = if new == 0 {
                Some(ls_minus_frame(subject, queue))
            } else if queue.is_some() {
                Some(ls_plus_frame(subject, queue, new))
            } else if new == 1 {
                Some(ls_plus_frame(subject, None, 1))
            } else {
                None
            };
            (rf, lf)
        };
        if let Some((frame, ded_frame)) = route_frame {
            // Gateway RS± uses the exact route syntax (account included)
            // and is sent for EVERY account. Sent on INBOUND connections —
            // the remote's outbound matches its sends against them.
            self.broadcast_gw_interest(account, &frame);
            self.broadcast_route_frame(Some(account), frame, Some(ded_frame));
        }
        if let Some(frame) = leaf_frame {
            self.broadcast_leaf_frame(account, frame, origin_leaf);
        }
    }

    /// Send an RS± frame to every inbound gateway connection. Go's
    /// interest-only mode silently drops a plain RS+ for an account that
    /// was never introduced with cmd(2)/cmd(3) AllSubs brackets, so each
    /// connection wraps the FIRST RS+ per account in those brackets and
    /// sends bare frames afterwards.
    fn broadcast_gw_interest(&self, account: &str, frame: &str) {
        let gws = self.gateways_in.read().unwrap();
        if gws.is_empty() {
            return;
        }
        let plain = Bytes::from(frame.to_string());
        let is_rs_plus = frame.starts_with("RS+");
        let wrapped = if is_rs_plus {
            Some(Bytes::from(crate::gateway::bracketed_batch(
                self.opts.gateway_name.as_deref().unwrap_or_default(),
                account,
                frame,
            )))
        } else {
            None
        };
        for g in gws.values() {
            if is_rs_plus && g.mark_bracketed(account) {
                g.send(wrapped.clone().unwrap());
            } else {
                g.send(plain.clone());
            }
        }
    }

    /// Snapshot of remote-gateway interest, used to resync freshly
    /// connected routes (they must know what remote clusters want).
    pub fn gw_interest_snapshot(&self) -> Vec<(String, String, Option<String>, u64)> {
        self.gw_interest
            .read()
            .unwrap()
            .iter()
            .map(|((a, s, q), c)| (a.clone(), s.clone(), q.clone(), *c))
            .collect()
    }

    /// Update the aggregated remote-gateway interest counter and propagate
    /// the change toward routes (RS±) and leaves (LS±) — never toward other
    /// gateways (Go: gateway interest is not transitive between remote
    /// clusters; super-clusters mesh directly).
    pub(crate) fn update_gw_interest(
        &self,
        account: &str,
        subject: &str,
        queue: Option<&str>,
        delta: i64,
    ) {
        let (route_frame, leaf_frame) = {
            let key = (
                account.to_string(),
                subject.to_string(),
                queue.map(|q| q.to_string()),
            );
            let mut gi = self.gw_interest.write().unwrap();
            let count = gi.entry(key.clone()).or_insert(0);
            let new = if delta >= 0 {
                *count + delta as u64
            } else {
                count.saturating_sub((-delta) as u64)
            };
            *count = new;
            let rf = if new == 0 {
                gi.remove(&key);
                Some((
                    rs_minus_frame(account, subject, queue),
                    rs_minus_frame_ded(subject, queue),
                ))
            } else if queue.is_some() {
                Some((
                    rs_plus_frame(account, subject, queue, new),
                    rs_plus_frame_ded(subject, queue, new),
                ))
            } else if new == 1 {
                Some((
                    rs_plus_frame(account, subject, None, 1),
                    rs_plus_frame_ded(subject, None, 1),
                ))
            } else {
                None
            };
            let lf = if new == 0 {
                Some(ls_minus_frame(subject, queue))
            } else if queue.is_some() {
                Some(ls_plus_frame(subject, queue, new))
            } else if new == 1 {
                Some(ls_plus_frame(subject, None, 1))
            } else {
                None
            };
            (rf, lf)
        };
        if let Some((frame, ded_frame)) = route_frame {
            self.broadcast_route_frame(Some(account), frame, Some(ded_frame));
        }
        if let Some(frame) = leaf_frame {
            self.broadcast_leaf_frame(account, frame, None);
        }
    }

    /// Update the aggregated ROUTE-received interest counter and
    /// re-advertise the change to inbound gateways ONLY (Go parity:
    /// route-received subs trigger maybeSendSubOrUnsubToGateways; other
    /// routes already heard the originator directly — full mesh — and
    /// leaves match their own conns' interest).
    pub(crate) fn update_route_gw_interest(
        &self,
        account: &str,
        subject: &str,
        queue: Option<&str>,
        delta: i64,
    ) {
        let frame = {
            let key = (
                account.to_string(),
                subject.to_string(),
                queue.map(|q| q.to_string()),
            );
            let mut rgi = self.route_gw_interest.write().unwrap();
            let count = rgi.entry(key.clone()).or_insert(0);
            let new = if delta >= 0 {
                *count + delta as u64
            } else {
                count.saturating_sub((-delta) as u64)
            };
            *count = new;
            if new == 0 {
                rgi.remove(&key);
                Some(rs_minus_frame(account, subject, queue))
            } else if queue.is_some() {
                Some(rs_plus_frame(account, subject, queue, new))
            } else if new == 1 {
                Some(rs_plus_frame(account, subject, None, 1))
            } else {
                None // plain count changed; wire state unchanged
            }
        };
        if let Some(frame) = frame {
            self.broadcast_gw_interest(account, &frame);
        }
    }

    /// Snapshot of route-received interest for gateway registration
    /// batches (the cluster-wide part of what a fresh inbound gateway
    /// conn must advertise).
    pub fn route_gw_interest_snapshot(&self) -> Vec<(String, String, Option<String>, u64)> {
        self.route_gw_interest
            .read()
            .unwrap()
            .iter()
            .map(|((a, s, q), c)| (a.clone(), s.clone(), q.clone(), *c))
            .collect()
    }

    // ---- subscriptions ----

    pub fn subscribe(&self, account: &str, sub: Subscription) -> Result<(), String> {
        self.subs
            .write()
            .unwrap()
            .entry(account.to_string())
            .or_default()
            .insert(sub.clone())?;
        let key = local_sub_key(account, sub.client_id, &sub.sid);
        self.local_subs.write().unwrap().insert(key, sub.clone());
        self.update_cluster_interest(account, &sub.subject, sub.queue.as_deref(), 1, None);
        Ok(())
    }

    pub fn unsubscribe(&self, account: &str, subject: &str, cid: u64, sid: &str) -> bool {
        let removed = {
            let mut subs = self.subs.write().unwrap();
            match subs.get_mut(account) {
                Some(sl) => sl.remove(subject, cid, sid),
                None => false,
            }
        };
        if removed {
            let key = local_sub_key(account, cid, sid);
            let old = self.local_subs.write().unwrap().remove(&key);
            if let Some(old) = old {
                self.update_cluster_interest(account, &old.subject, old.queue.as_deref(), -1, None);
            }
        }
        removed
    }

    // ---- publishing ----

    /// Route a client-published message: JetStream API/ack subjects are
    /// intercepted first; otherwise deliver locally + to routes, then
    /// capture into matching streams. Returns local deliveries.
    /// Route a client-published message within its account: JetStream
    /// API/ack subjects are intercepted first; otherwise deliver locally +
    /// to routes, then capture into matching streams. Returns local
    /// deliveries.
    /// Client-originated publish. `sender`: the publishing connection's
    /// state when it has one (B23: the session task holds the Arc
    /// directly — no clients-map lock per message); MQTT-originated
    /// publishes pass None.
    pub fn publish(
        &self,
        sender: Option<&ClientState>,
        account: &str,
        subject: &str,
        reply: Option<&str>,
        headers: Option<&[u8]>,
        payload: &[u8],
    ) -> u64 {
        self.in_msgs.fetch_add(1, Ordering::Relaxed);
        self.in_bytes
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        if let Some(sender) = sender {
            sender.in_msgs.fetch_add(1, Ordering::Relaxed);
            sender
                .in_bytes
                .fetch_add(payload.len() as u64, Ordering::Relaxed);
        }
        // B28: client publishes count through the sender's CACHED account
        // counters (no map lock/hash per message); internal publishers
        // (MQTT/JS, sender None) keep the map path.
        match sender {
            Some(cs) => {
                let g = cs.acc_counters.read().unwrap();
                g.in_msgs.fetch_add(1, Ordering::Relaxed);
                g.in_bytes
                    .fetch_add(payload.len() as u64, Ordering::Relaxed);
            }
            None => self.acc_note_in(account, payload.len() as u64, AccClass::Client),
        }

        // JetStream interception: API requests and acks are internal.
        // v0: JetStream lives in the global account only.
        if subject.starts_with(crate::jetstream::raft::RAFT_PREFIX) {
            self.handle_raft_subject(subject, reply, payload);
            return 0;
        }
        if let Some(js) = &self.js {
            if subject.starts_with("$JS.API.") {
                js.handle_api(self, account, subject, reply, payload);
                return 0;
            }
            if subject.starts_with("$JS.ACK.") {
                js.handle_ack(self, account, subject, payload);
                return 0;
            }
            if subject.starts_with("$JS.FC.") {
                // Push flow-control reply from a client.
                js.handle_fc_reply(self, account, subject);
                return 0;
            }
            if subject == crate::jetstream::CTL_SUBJECT {
                // Cluster metadata sync op (idempotent, never re-broadcast).
                js.handle_cluster_ctl(self, payload);
                return 0;
            }
            if subject.starts_with(crate::jetstream::CAPI_PREFIX) {
                // Replicated consumer lifecycle op (leader proposes here);
                // unlike CTL this FALLS THROUGH to route_message so a
                // follower-originated op reaches the leader via routes.
                js.handle_capi(subject, payload);
            }
        }

        let delivered = self.route_message(account, subject, None, reply, headers, payload, None);

        // Capture into JetStream streams (PubAcks the reply subject if set).
        if let Some(js) = &self.js {
            js.capture(self, account, subject, headers, payload, reply);
        }
        delivered
    }

    /// Local plain subscribers always get a copy; each queue group (local
    /// members + remote route weights + leaf weights) gets exactly ONE
    /// cluster-wide delivery via weighted selection, matching the Go
    /// server's semantics. Everything is scoped to one account. Route
    /// forwarding carries headers to peers that advertised `headers: true`
    /// (HMSG); others get RMSG with headers stripped, like the Go server.
    /// Leafnodes bound to the account get LMSG/HMSG (never back to the
    /// origin leaf of a leaf-published message).
    ///
    /// `display_subject`: JetStream deliveries route to the deliver subject
    /// but show the STORED message's subject in the client frame (Go parity;
    /// KV watchers parse the key from it). None = same as the route subject.
    #[allow(clippy::too_many_arguments)]
    fn route_message(
        &self,
        account: &str,
        subject: &str,
        display_subject: Option<&str>,
        reply: Option<&str>,
        headers: Option<&[u8]>,
        payload: &[u8],
        origin_leaf: Option<u64>,
    ) -> u64 {
        let frame_subject = display_subject.unwrap_or(subject);
        let m =
            crate::sublist::match_subject_scoped(self.subs.read().unwrap().get(account), subject);
        // B23 fast path: no local interest and no cluster links — skip
        // the routes/clients/leaves lock acquisitions entirely (the
        // atomic mirrors are maintained at the register/unregister
        // sites). Gateways and MQTT keep their own atomically-gated
        // fanouts below.
        if m.is_empty()
            && self.route_len.load(Ordering::Relaxed) == 0
            && self.leaf_len.load(Ordering::Relaxed) == 0
        {
            self.fanout_to_gateways(account, subject, reply, headers, payload, &[]);
            self.fanout_to_mqtt(account, subject, frame_subject, payload);
            return 0;
        }
        // B24: the routes/leaves locks are taken ONLY when the atomic
        // mirrors say the maps are non-empty, and the clients map left
        // this path entirely — subscriptions carry their conn state
        // (captured at SUB time), so a standalone pub→sub delivery takes
        // exactly ONE lock (the account sublist) per message.
        let routes =
            (self.route_len.load(Ordering::Relaxed) > 0).then(|| self.routes.read().unwrap());
        let leaves =
            (self.leaf_len.load(Ordering::Relaxed) > 0).then(|| self.leaves.read().unwrap());

        let mut delivered = 0u64;
        let mut out_bytes = 0u64;
        // Queue groups this message was delivered to (any target kind);
        // gateways exclude these (one delivery per cluster, Go parity).
        let mut delivered_q: Vec<String> = Vec::new();

        // Local plain subscribers always get a copy.
        for s in &m.plain {
            let n = deliver(self, account, s, frame_subject, reply, headers, payload);
            delivered += (n > 0) as u64;
            out_bytes += n;
        }

        if !m.queues.is_empty() || routes.is_some() || leaves.is_some() {
            // Per-route forwarding plan: (has_plain_interest, picked_queues).
            let mut plan: HashMap<u64, (bool, Vec<String>)> = HashMap::new();
            // Remote queue interest: queue name -> [(route_id, weight)].
            let mut remote_q: HashMap<String, Vec<(u64, u64)>> = HashMap::new();
            // Leaf interest for this account: plain senders and queue weights.
            let mut leaf_plain: HashMap<u64, Arc<Leaf>> = HashMap::new();
            let mut leaf_q: HashMap<String, Vec<(u64, u64)>> = HashMap::new();
            let mut qnames: Vec<String> = Vec::new();
            for r in routes.iter().flat_map(|rm| rm.values()) {
                let ri = r.match_interest(account, subject);
                if ri.has_plain {
                    plan.entry(r.id).or_insert((false, Vec::new())).0 = true;
                }
                for (qname, w) in ri.queues {
                    if !qnames.contains(&qname) {
                        qnames.push(qname.clone());
                    }
                    remote_q.entry(qname).or_default().push((r.id, w));
                }
            }
            for l in leaves.iter().flat_map(|lm| lm.values()) {
                if Some(l.id) == origin_leaf || l.account != account {
                    continue;
                }
                let li = l.match_interest(subject);
                if li.has_plain {
                    leaf_plain.insert(l.id, Arc::clone(l));
                }
                for (qname, w) in li.queues {
                    if !qnames.contains(&qname) {
                        qnames.push(qname.clone());
                    }
                    leaf_q.entry(qname).or_default().push((l.id, w));
                }
            }
            for qname in m.queues.keys() {
                if !qnames.contains(qname) {
                    qnames.push(qname.clone());
                }
            }

            // Weighted pick per queue group: local members weigh 1 each,
            // routes and leaves weigh their advertised member counts.
            let mut leaf_plan: HashMap<u64, Vec<String>> = HashMap::new();
            for qname in &qnames {
                let locals: &[Arc<Subscription>] =
                    m.queues.get(qname).map(|v| v.as_slice()).unwrap_or(&[]);
                let remotes = remote_q.get(qname).map(|v| v.as_slice()).unwrap_or(&[]);
                let leafs = leaf_q.get(qname).map(|v| v.as_slice()).unwrap_or(&[]);
                let total: u64 = locals.len() as u64
                    + remotes.iter().map(|(_, w)| *w).sum::<u64>()
                    + leafs.iter().map(|(_, w)| *w).sum::<u64>();
                if total == 0 {
                    continue;
                }
                let pick = self.rr.fetch_add(1, Ordering::Relaxed) % total;
                if (pick as usize) < locals.len() {
                    let n = deliver(
                        self,
                        account,
                        &locals[pick as usize],
                        frame_subject,
                        reply,
                        headers,
                        payload,
                    );
                    delivered += (n > 0) as u64;
                    out_bytes += n;
                    delivered_q.push(qname.clone());
                } else {
                    let mut acc = locals.len() as u64;
                    let mut hit = false;
                    for (rid, w) in remotes {
                        acc += *w;
                        if pick < acc {
                            plan.entry(*rid)
                                .or_insert((false, Vec::new()))
                                .1
                                .push(qname.clone());
                            hit = true;
                            delivered_q.push(qname.clone());
                            break;
                        }
                    }
                    if !hit {
                        for (lid, w) in leafs {
                            acc += *w;
                            if pick < acc {
                                leaf_plan.entry(*lid).or_default().push(qname.clone());
                                delivered_q.push(qname.clone());
                                break;
                            }
                        }
                    }
                }
            }

            let hdrs = headers.filter(|h| !h.is_empty());

            // One RMSG/HMSG per route with plain interest or a won queue
            // pick; picked queue names travel as directed delivery guidance.
            // Headers only travel to peers that advertised headers:true —
            // for others they are stripped, matching Go's fallback.
            for (rid, (_, queues)) in plan.iter() {
                if let Some(r) = routes.as_ref().and_then(|rm| rm.get(rid)) {
                    // Dedicated per-account conns omit the account token
                    // (Go: processMsgResults appends acc.Name only when
                    // the target route's accName is empty). Interest on
                    // such a conn is always for its own account, so a
                    // match here implies account == dedicated_account.
                    let frame = match (r.dedicated_account.is_some(), hdrs) {
                        (true, Some(h)) if r.peer_headers => {
                            hmsg_frame_ded(subject, reply, h, payload, queues)
                        }
                        (true, _) => rmsg_frame_ded(subject, reply, payload, queues),
                        (false, Some(h)) if r.peer_headers => {
                            hmsg_frame(account, subject, reply, h, payload, queues)
                        }
                        (false, _) => rmsg_frame(account, subject, reply, payload, queues),
                    };
                    r.note_out(frame.len() as u64);
                    self.acc_note_out(account, payload.len() as u64, AccClass::Route);
                    r.send(frame);
                }
            }

            // One LMSG/HMSG per leaf with plain interest or a won queue
            // pick. Leaves show the same frame subject as local clients
            // (Go delivers the stored subject across leaf links too).
            for (lid, l) in leaf_plain.iter() {
                let qs = leaf_plan.get(lid).cloned().unwrap_or_default();
                let frame = lmsg_frame(frame_subject, reply, hdrs, payload, &qs, l.peer_headers);
                l.note_out(frame.len() as u64);
                self.acc_note_out(account, payload.len() as u64, AccClass::Leaf);
                l.send(frame);
            }
            for (lid, qs) in leaf_plan.iter() {
                if leaf_plain.contains_key(lid) {
                    continue;
                }
                if let Some(l) = leaves.as_ref().and_then(|lm| lm.get(lid)) {
                    let frame = lmsg_frame(frame_subject, reply, hdrs, payload, qs, l.peer_headers);
                    l.note_out(frame.len() as u64);
                    self.acc_note_out(account, payload.len() as u64, AccClass::Leaf);
                    l.send(frame);
                }
            }
        }

        // Gateway fanout: remote clusters get the message when their
        // advertised interest matches; queue groups delivered above are
        // excluded so each remote cluster delivers its own single copy.
        self.fanout_to_gateways(account, subject, reply, headers, payload, &delivered_q);
        // MQTT subscribers on this server (plain subs, global account).
        self.fanout_to_mqtt(account, subject, frame_subject, payload);

        self.out_msgs.fetch_add(delivered, Ordering::Relaxed);
        self.out_bytes.fetch_add(out_bytes, Ordering::Relaxed);
        delivered
    }

    /// Delivery of internally generated messages (JetStream API responses,
    /// PubAcks, pull-fetch deliveries): full local + route + leaf delivery
    /// within one account, without in-stats or JetStream capture.
    pub fn deliver_internal(
        &self,
        account: &str,
        subject: &str,
        reply: Option<&str>,
        headers: Option<&[u8]>,
        payload: &[u8],
    ) -> u64 {
        self.route_message(account, subject, None, reply, headers, payload, None)
    }

    /// Like `deliver_internal`, but the delivered frame shows
    /// `display_subject` while routing matches on `subject` (JetStream
    /// consumer deliveries show the stored message's subject, Go parity).
    pub fn deliver_internal_as(
        &self,
        account: &str,
        subject: &str,
        display_subject: &str,
        reply: Option<&str>,
        headers: Option<&[u8]>,
        payload: &[u8],
    ) -> u64 {
        self.route_message(
            account,
            subject,
            Some(display_subject),
            reply,
            headers,
            payload,
            None,
        )
    }

    /// Handle a message received from a route: local delivery + fanout to
    /// leafnodes attached to this server, never re-forwarded to routes
    /// (full-mesh v0.1). `queue_filter` is the sender's directed guidance —
    /// queue groups receive the message only if named in it, exactly like
    /// the Go server's `pa.queues` filter.
    #[allow(clippy::too_many_arguments)]
    pub fn route_publish(
        &self,
        _route_id: u64,
        account: &str,
        subject: &str,
        reply: Option<&str>,
        headers: Option<&[u8]>,
        payload: &[u8],
        queue_filter: &[String],
    ) {
        self.in_msgs.fetch_add(1, Ordering::Relaxed);
        self.in_bytes
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        // /accstatz: routed receives count toward the account totals AND
        // the routes breakdown (Go: processInboundRoutedMsg; size covers
        // headers+payload for HMSG).
        self.acc_note_in(
            account,
            headers.map_or(0, |h| h.len()) as u64 + payload.len() as u64,
            AccClass::Route,
        );

        // Flow-control replies from clients on peer nodes (the FC subject
        // interest is advertised cluster-wide for FC-enabled consumers).
        if subject.starts_with("$JS.FC.") {
            if let Some(js) = &self.js {
                js.handle_fc_reply(self, account, subject);
            }
            return;
        }
        // Raft transport RPCs routed from a peer node.
        if subject.starts_with(crate::jetstream::raft::RAFT_PREFIX) {
            self.handle_raft_subject(subject, reply, payload);
            return;
        }
        // Cluster metadata sync from a peer (idempotent, never re-broadcast).
        if subject == crate::jetstream::CTL_SUBJECT {
            if let Some(js) = &self.js {
                js.handle_cluster_ctl(self, payload);
            }
            return;
        }
        // Replicated consumer lifecycle op forwarded from a peer: the
        // group leader (if this node is it) proposes; everyone else is
        // silent. Never re-forwarded (route-origin rule).
        if subject.starts_with(crate::jetstream::CAPI_PREFIX) {
            if let Some(js) = &self.js {
                js.handle_capi(subject, payload);
            }
            return;
        }

        // JetStream capture runs regardless of local interest: this node's
        // streams store routed publishes (Go parity for R1 streams). The
        // PubAck travels back through the reply subject's route interest.
        if let Some(js) = &self.js {
            js.capture(self, account, subject, headers, payload, reply);
        }

        let delivered_q =
            self.deliver_local_filtered(account, subject, reply, headers, payload, queue_filter);

        // Leaves attached to this server receive route-origin messages too
        // (Go parity: leafnodes hang off a server like local subscribers).
        self.fanout_to_leaves(
            account,
            subject,
            reply,
            headers,
            payload,
            queue_filter,
            None,
        );
        // Route-origin messages also cross gateways (Go: processMsgResults
        // feeds sendMsgToGateways); queue groups already delivered here are
        // excluded so each remote cluster gets its own single delivery.
        self.fanout_to_gateways(account, subject, reply, headers, payload, &delivered_q);
        self.fanout_to_mqtt(account, subject, subject, payload);
    }

    /// Handle a message received from a leafnode: local delivery, forward
    /// to routes (leaf-origin messages ARE routed, unlike route-origin) and
    /// to other leaves — never back to the origin leaf. `queue_filter` is
    /// the leaf's directed queue guidance from its weighted pick.
    #[allow(clippy::too_many_arguments)]
    pub fn leaf_publish(
        &self,
        origin_leaf: u64,
        account: &str,
        subject: &str,
        reply: Option<&str>,
        headers: Option<&[u8]>,
        payload: &[u8],
        queue_filter: &[String],
    ) {
        self.in_msgs.fetch_add(1, Ordering::Relaxed);
        self.in_bytes
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        // /accstatz: leaf receives count toward the totals AND the leafs
        // breakdown (Go's parser-level batch: kind == LEAF → ln bucket).
        self.acc_note_in(
            account,
            headers.map_or(0, |h| h.len()) as u64 + payload.len() as u64,
            AccClass::Leaf,
        );

        // Flow-control replies from clients behind a leaf.
        if subject.starts_with("$JS.FC.") {
            if let Some(js) = &self.js {
                js.handle_fc_reply(self, account, subject);
            }
            return;
        }
        // Raft transport RPCs arriving via a leafnode.
        if subject.starts_with(crate::jetstream::raft::RAFT_PREFIX) {
            self.handle_raft_subject(subject, reply, payload);
            return;
        }
        // Cluster metadata sync arriving via a leafnode.
        if subject == crate::jetstream::CTL_SUBJECT {
            if let Some(js) = &self.js {
                js.handle_cluster_ctl(self, payload);
            }
            return;
        }

        // JetStream capture: leaf-origin publishes feed this node's streams
        // (same R1 semantics as routed publishes).
        if let Some(js) = &self.js {
            js.capture(self, account, subject, headers, payload, reply);
        }

        // Local delivery with the sender's queue guidance.
        let delivered_q =
            self.deliver_local_filtered(account, subject, reply, headers, payload, queue_filter);

        // Forward to routes: plain interest gets the message; queue groups
        // only those named in the leaf's guidance that the route advertises.
        self.forward_to_routes(account, subject, reply, headers, payload, &delivered_q);

        // Forward to other leaves (origin excluded).
        self.fanout_to_leaves(
            account,
            subject,
            reply,
            headers,
            payload,
            queue_filter,
            Some(origin_leaf),
        );
        // Leaf-origin messages cross gateways too (Go: sendMsgToGateways
        // with the leaf's queue filter); groups delivered here are excluded.
        self.fanout_to_gateways(account, subject, reply, headers, payload, &delivered_q);
        self.fanout_to_mqtt(account, subject, subject, payload);
    }

    /// Fan a route/leaf-origin message out to leafnodes bound to `account`.
    /// Plain interest always receives; queue groups only those named in
    /// `queue_filter` that the leaf actually advertises (Go forwards the
    /// origin's pa.queues guidance, intersected with each target's subs).
    #[allow(clippy::too_many_arguments)]
    fn fanout_to_leaves(
        &self,
        account: &str,
        subject: &str,
        reply: Option<&str>,
        headers: Option<&[u8]>,
        payload: &[u8],
        queue_filter: &[String],
        origin_leaf: Option<u64>,
    ) {
        let leaves = self.leaves.read().unwrap();
        if leaves.is_empty() {
            return;
        }
        for l in leaves.values() {
            if Some(l.id) == origin_leaf || l.account != account {
                continue;
            }
            let li = l.match_interest(subject);
            if !li.has_plain && queue_filter.is_empty() {
                continue;
            }
            let qs: Vec<String> = if queue_filter.is_empty() {
                Vec::new()
            } else {
                queue_filter
                    .iter()
                    .filter(|q| li.queues.iter().any(|(qn, _)| qn == *q))
                    .cloned()
                    .collect()
            };
            if !li.has_plain && qs.is_empty() {
                continue;
            }
            let frame = lmsg_frame(subject, reply, headers, payload, &qs, l.peer_headers);
            l.note_out(frame.len() as u64);
            self.acc_note_out(account, payload.len() as u64, AccClass::Leaf);
            l.send(frame);
        }
    }

    /// Fan a message out to every OUTBOUND gateway whose remote cluster
    /// advertised matching interest. Queue semantics differ from routes
    /// and leaves (Go parity): a queue group is delivered once PER
    /// CLUSTER — groups already delivered locally/via route/via leaf
    /// (`delivered_queues`) are excluded, the rest ride along as directed
    /// guidance. Replies are mapped with our `_GR_` prefix so responses
    /// find their way back (Go: shouldMapReplyForGatewaySend; we always
    /// map, which is the safe superset).
    #[allow(clippy::too_many_arguments)]
    fn fanout_to_gateways(
        &self,
        account: &str,
        subject: &str,
        reply: Option<&str>,
        headers: Option<&[u8]>,
        payload: &[u8],
        delivered_queues: &[String],
    ) {
        // B23: atomic pre-gate — the common standalone case never takes
        // the map lock (same early-out as the is_empty check below, minus
        // the RwLock acquisition).
        if self.gw_out_len.load(Ordering::Relaxed) == 0 {
            return;
        }
        let gws = self.gateways_out.read().unwrap();
        // All accounts ride gateways (B11); the remote's per-account
        // interest (RS± with account tokens, A- markers) decides
        // delivery. Internal cluster subjects ($RNS.*, e.g. JetStream
        // metadata sync) never cross gateways — independent clusters keep
        // independent namespaces.
        if gws.is_empty() || subject.starts_with("$RNS.") {
            return;
        }
        let hdrs = headers.filter(|h| !h.is_empty());
        // Mapped gateway replies are DIRECT-SENT to the outbound connection
        // whose cluster hash matches (Go: isGWRoutedReply -> dstHash), never
        // interest-matched — the originator's inbox is unknown here.
        if let Some((chash, _, _)) = crate::gateway::split_gw_reply(subject) {
            for g in gws.values() {
                if crate::gateway::gw_hash(&g.name) == chash {
                    let frame = match hdrs {
                        Some(h) if g.peer_headers => {
                            hmsg_frame(account, subject, reply, h, payload, &[])
                        }
                        _ => rmsg_frame(account, subject, reply, payload, &[]),
                    };
                    g.note_out(frame.len() as u64);
                    self.acc_note_out(account, payload.len() as u64, AccClass::Gateway);
                    g.send(frame);
                    return;
                }
            }
            tracing::debug!(cluster = chash, "no outbound gateway for mapped reply hash");
            return;
        }
        let mapped: Option<String> = reply.map(|r| self.map_gw_reply(r));
        for g in gws.values() {
            let gi = g.match_interest(account, subject);
            if !gi.has_plain && gi.queues.is_empty() {
                continue;
            }
            let qs: Vec<String> = gi
                .queues
                .iter()
                .filter(|(qn, _)| !delivered_queues.iter().any(|d| d == qn))
                .map(|(qn, _)| qn.clone())
                .collect();
            if !gi.has_plain && qs.is_empty() {
                continue;
            }
            let frame = match hdrs {
                Some(h) if g.peer_headers => {
                    hmsg_frame(account, subject, mapped.as_deref(), h, payload, &qs)
                }
                _ => rmsg_frame(account, subject, mapped.as_deref(), payload, &qs),
            };
            g.note_out(frame.len() as u64);
            self.acc_note_out(account, payload.len() as u64, AccClass::Gateway);
            g.send(frame);
        }
    }

    /// Prefix a reply subject with `_GR_.<cluster>.<server>.` unless it is
    /// already a mapped gateway reply.
    fn map_gw_reply(&self, reply: &str) -> String {
        if reply.starts_with("_GR_.") {
            reply.to_string()
        } else {
            format!("{}{}", self.gw_reply_prefix, reply)
        }
    }

    /// Deliver to local plain subs + queue groups named in `queue_filter`
    /// (shared by route/leaf/gateway inbound paths). Returns the queue
    /// groups actually delivered (needed for gateway exclusion).
    fn deliver_local_filtered(
        &self,
        account: &str,
        subject: &str,
        reply: Option<&str>,
        headers: Option<&[u8]>,
        payload: &[u8],
        queue_filter: &[String],
    ) -> Vec<String> {
        let m =
            crate::sublist::match_subject_scoped(self.subs.read().unwrap().get(account), subject);
        if m.is_empty() {
            return Vec::new();
        }
        let mut delivered = 0u64;
        let mut out_bytes = 0u64;
        let mut delivered_q: Vec<String> = Vec::new();
        for s in &m.plain {
            let n = deliver(self, account, s, subject, reply, headers, payload);
            delivered += (n > 0) as u64;
            out_bytes += n;
        }
        if !queue_filter.is_empty() {
            for (qname, members) in &m.queues {
                if members.is_empty() || !queue_filter.iter().any(|q| q == qname) {
                    continue;
                }
                let idx = (self.rr.fetch_add(1, Ordering::Relaxed) as usize) % members.len();
                let n = deliver(
                    self,
                    account,
                    &members[idx],
                    subject,
                    reply,
                    headers,
                    payload,
                );
                delivered += (n > 0) as u64;
                out_bytes += n;
                delivered_q.push(qname.clone());
            }
        }
        self.out_msgs.fetch_add(delivered, Ordering::Relaxed);
        self.out_bytes.fetch_add(out_bytes, Ordering::Relaxed);
        delivered_q
    }

    /// Forward a leaf/gateway-origin message to routes with interest
    /// (plain interest always; queue groups only those named in
    /// `queue_filter` that the route advertises).
    #[allow(clippy::too_many_arguments)]
    fn forward_to_routes(
        &self,
        account: &str,
        subject: &str,
        reply: Option<&str>,
        headers: Option<&[u8]>,
        payload: &[u8],
        queue_filter: &[String],
    ) {
        let routes = self.routes.read().unwrap();
        if routes.is_empty() {
            return;
        }
        let hdrs = headers.filter(|h| !h.is_empty());
        for r in routes.values() {
            let ri = r.match_interest(account, subject);
            if !ri.has_plain && ri.queues.is_empty() {
                continue;
            }
            let qs: Vec<String> = if queue_filter.is_empty() {
                Vec::new()
            } else {
                queue_filter
                    .iter()
                    .filter(|q| ri.queues.iter().any(|(qn, _)| qn == *q))
                    .cloned()
                    .collect()
            };
            if !ri.has_plain && qs.is_empty() {
                continue;
            }
            let frame = match (r.dedicated_account.is_some(), hdrs) {
                (true, Some(h)) if r.peer_headers => {
                    hmsg_frame_ded(subject, reply, h, payload, &qs)
                }
                (true, _) => rmsg_frame_ded(subject, reply, payload, &qs),
                (false, Some(h)) if r.peer_headers => {
                    hmsg_frame(account, subject, reply, h, payload, &qs)
                }
                (false, _) => rmsg_frame(account, subject, reply, payload, &qs),
            };
            r.note_out(frame.len() as u64);
            self.acc_note_out(account, payload.len() as u64, AccClass::Route);
            r.send(frame);
        }
    }

    /// Handle a message received from an inbound gateway connection.
    /// `_GR_`-prefixed subjects are mapped replies routed back to their
    /// origin server (prefix stripped, delivered without re-entering the
    /// gateway). Normal subjects: JetStream capture, local delivery,
    /// forward to routes and leaves — never re-forwarded to gateways
    /// (super-cluster is point-to-point per pair, Go parity).
    #[allow(clippy::too_many_arguments)]
    pub fn gw_publish(
        &self,
        _gw_id: u64,
        account: &str,
        subject: &str,
        reply: Option<&str>,
        headers: Option<&[u8]>,
        payload: &[u8],
        queue_filter: &[String],
    ) {
        self.in_msgs.fetch_add(1, Ordering::Relaxed);
        self.in_bytes
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        // /accstatz: gateway receives count toward the totals AND the
        // gateways breakdown (Go: processInboundGatewayMsg).
        self.acc_note_in(
            account,
            headers.map_or(0, |h| h.len()) as u64 + payload.len() as u64,
            AccClass::Gateway,
        );

        // Mapped gateway reply: parse _GR_.<cluster hash>.<server hash>.<rest>
        if let Some((chash, shash, rest)) = crate::gateway::split_gw_reply(subject) {
            if chash == self.gw_cluster_hash && shash == self.gw_server_hash {
                // Ours: strip and deliver (local + leaves; never back to gw).
                self.deliver_local_filtered(account, rest, None, headers, payload, &[]);
                self.fanout_to_leaves(account, rest, None, headers, payload, &[], None);
            } else if chash == self.gw_cluster_hash {
                // Another server in our cluster: v0 clusters are single-node
                // for gateway purposes; route it and let interest decide.
                self.forward_to_routes(account, subject, None, headers, payload, &[]);
            } else {
                // Different cluster: hand to the outbound gateway whose
                // cluster hash matches (Go: directSend by dstHash).
                let gws = self.gateways_out.read().unwrap();
                for g in gws.values() {
                    if crate::gateway::gw_hash(&g.name) == chash {
                        let frame = match headers.filter(|h| !h.is_empty()) {
                            Some(h) if g.peer_headers => {
                                hmsg_frame(account, subject, reply, h, payload, &[])
                            }
                            _ => rmsg_frame(account, subject, reply, payload, &[]),
                        };
                        g.note_out(frame.len() as u64);
                        self.acc_note_out(account, payload.len() as u64, AccClass::Gateway);
                        g.send(frame);
                        break;
                    }
                }
            }
            return;
        }

        // Flow-control replies from clients behind the remote cluster.
        if subject.starts_with("$JS.FC.") {
            if let Some(js) = &self.js {
                js.handle_fc_reply(self, account, subject);
            }
            return;
        }
        // Raft RPCs never cross gateways (fanout excludes $RNS.*), but
        // intercept defensively like the other internal subjects.
        if subject.starts_with(crate::jetstream::raft::RAFT_PREFIX) {
            self.handle_raft_subject(subject, reply, payload);
            return;
        }
        // Cluster metadata sync never crosses gateways (independent
        // clusters keep independent stream namespaces), but intercept
        // defensively in case a remote runs an older build.
        if subject == crate::jetstream::CTL_SUBJECT {
            if let Some(js) = &self.js {
                js.handle_cluster_ctl(self, payload);
            }
            return;
        }

        // JetStream capture: gateway-origin publishes feed local streams.
        if let Some(js) = &self.js {
            js.capture(self, account, subject, headers, payload, reply);
        }

        let delivered_q =
            self.deliver_local_filtered(account, subject, reply, headers, payload, queue_filter);
        self.forward_to_routes(account, subject, reply, headers, payload, &delivered_q);
        self.fanout_to_leaves(
            account,
            subject,
            reply,
            headers,
            payload,
            queue_filter,
            None,
        );
        self.fanout_to_mqtt(account, subject, subject, payload);
    }

    pub async fn run(self: Arc<Self>) -> std::io::Result<()> {
        let addr = format!("{}:{}", self.opts.host, self.opts.port);
        let listener = TcpListener::bind(&addr).await?;
        self.serve(listener).await
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        let local = listener.local_addr()?;
        tracing::info!(
            version = env!("CARGO_PKG_VERSION"),
            server_id = %self.server_id,
            "Starting rust-nats-server"
        );
        tracing::info!(%local, "Listening for client connections");
        loop {
            let (stream, peer) = listener.accept().await?;
            let cid = self.next_client_id();
            let srv = Arc::clone(&self);
            tracing::debug!(%peer, cid, "client connected");
            tokio::spawn(async move {
                client::handle(srv, stream, cid).await;
            });
        }
    }

    // ---- monitoring (HTTP/JSON, mirrors the Go server's endpoints) ----

    // ------------------------------------------------------------------
    // MQTT session registry (protocol handling lives in crate::mqtt)
    // ------------------------------------------------------------------

    pub(crate) fn mqtt_subs_write(&self) -> std::sync::RwLockWriteGuard<'_, Sublist> {
        self.mqtt_subs.write().unwrap()
    }

    pub(crate) fn next_mqtt_id(&self) -> u64 {
        self.next_mqtt_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Register an MQTT session; returns the PREVIOUS session with the
    /// same client_id (takeover, Go parity) so the caller can close it.
    /// The displaced session's subscriptions are cleaned up by its own
    /// handler when it exits.
    pub fn register_mqtt_session(
        &self,
        sess: Arc<crate::mqtt::MqttSession>,
    ) -> Option<Arc<crate::mqtt::MqttSession>> {
        let mut byc = self.mqtt_by_client.write().unwrap();
        let mut sessions = self.mqtt_sessions.write().unwrap();
        let old = byc
            .insert(sess.client_id.clone(), sess.id)
            .and_then(|old_id| sessions.remove(&old_id));
        sessions.insert(sess.id, sess);
        // Net count: +1 for the new session, -1 when a takeover displaced
        // an old one.
        if old.is_none() {
            self.mqtt_clients_len.fetch_add(1, Ordering::Relaxed);
        }
        old
    }

    /// Remove the session and all of its subscriptions. Idempotent: safe
    /// for sessions displaced by a takeover (already out of the maps).
    pub fn unregister_mqtt_session(&self, sess: &crate::mqtt::MqttSession) {
        if self
            .mqtt_sessions
            .write()
            .unwrap()
            .remove(&sess.id)
            .is_some()
        {
            self.mqtt_clients_len.fetch_sub(1, Ordering::Relaxed);
        }
        {
            let mut byc = self.mqtt_by_client.write().unwrap();
            if byc.get(&sess.client_id) == Some(&sess.id) {
                byc.remove(&sess.client_id);
            }
        }
        let mut sl = self.mqtt_subs.write().unwrap();
        for (sid, subject) in sess.sub_snapshot() {
            sl.remove(&subject, sess.id, &sid);
        }
    }

    /// Deliver a message to matching MQTT subscribers as MQTT PUBLISH
    /// frames (topic = `display` converted back from the NATS subject;
    /// matching runs on `subject`). Global account only — MQTT v0 has no
    /// account mapping. Plain subscribers only; MQTT has no queue groups.
    pub(crate) fn fanout_to_mqtt(
        &self,
        account: &str,
        subject: &str,
        display: &str,
        payload: &[u8],
    ) {
        if account != GLOBAL_ACCOUNT {
            return;
        }
        // B23: atomic pre-gate — no MQTT clients means no MQTT subs;
        // skips the sublist lock AND its match walk per publish.
        if self.mqtt_clients_len.load(Ordering::Relaxed) == 0 {
            return;
        }
        let m =
            crate::sublist::match_subject_scoped(Some(&self.mqtt_subs.read().unwrap()), subject);
        if m.plain.is_empty() {
            return;
        }
        let sessions = self.mqtt_sessions.read().unwrap();
        let topic = crate::mqtt::subject_to_mqtt_topic(display);
        for s in &m.plain {
            let Some(sess) = sessions.get(&s.client_id) else {
                continue;
            };
            let qos = sess.granted_qos(&s.sid);
            let pid = (qos > 0).then(|| sess.next_packet_id());
            sess.send(crate::mqtt::publish_frame(
                topic.as_bytes(),
                payload,
                qos,
                false,
                pid,
            ));
            // Go counts MQTT deliveries in the account totals (dlvMsgs)
            // with no breakdown bucket (kind MQTT matches no rt/ln/gw).
            self.acc_note_out(account, payload.len() as u64, AccClass::Client);
        }
    }

    pub fn mqtt_set_retained(&self, subject: String, qos: u8, payload: Vec<u8>) {
        self.mqtt_retained
            .write()
            .unwrap()
            .insert(subject, (qos, payload));
    }

    pub fn mqtt_remove_retained(&self, subject: &str) {
        self.mqtt_retained.write().unwrap().remove(subject);
    }

    /// Retained messages whose subject matches the subscription pattern.
    pub fn mqtt_retained_matching(&self, pattern: &str) -> Vec<(String, u8, Vec<u8>)> {
        self.mqtt_retained
            .read()
            .unwrap()
            .iter()
            .filter(|(k, _)| crate::sublist::subject_matches(pattern, k))
            .map(|(k, (q, p))| (k.clone(), *q, p.clone()))
            .collect()
    }

    // --- saved MQTT sessions (clean_session=0), see crate::mqtt B10 ---

    pub fn mqtt_set_saved_session(&self, client_id: String, subs: Vec<(String, u8)>) {
        self.mqtt_saved_sessions
            .write()
            .unwrap()
            .insert(client_id, subs);
    }

    pub fn mqtt_remove_saved_session(&self, client_id: &str) {
        self.mqtt_saved_sessions.write().unwrap().remove(client_id);
    }

    pub fn mqtt_get_saved_session(&self, client_id: &str) -> Option<Vec<(String, u8)>> {
        self.mqtt_saved_sessions
            .read()
            .unwrap()
            .get(client_id)
            .cloned()
    }

    pub fn num_mqtt_clients(&self) -> usize {
        self.mqtt_sessions.read().unwrap().len()
    }

    pub fn varz_json(&self) -> String {
        // B32: Go's varz always carries config-echo blocks for its
        // optional listeners (struct fields — Go's omitempty does not
        // skip structs, so a disabled websocket/mqtt renders as {}).
        let mut ws = serde_json::Map::new();
        if self.opts.websocket_port != 0 {
            ws.insert("host".into(), serde_json::json!(self.opts.host));
            ws.insert("port".into(), serde_json::json!(self.opts.websocket_port));
            if self.opts.websocket_no_tls {
                ws.insert("no_tls".into(), serde_json::json!(true));
            }
            if self.opts.websocket_compression {
                ws.insert("compression".into(), serde_json::json!(true));
            }
            if let Some(a) = &self.opts.websocket_advertise {
                ws.insert("advertise".into(), serde_json::json!(a));
            }
        }
        let mut mqtt = serde_json::Map::new();
        if let Some(p) = self.opts.mqtt_listen {
            mqtt.insert("host".into(), serde_json::json!(self.opts.host));
            mqtt.insert("port".into(), serde_json::json!(p));
        }
        let mut v = serde_json::json!({
            "server_id": self.server_id,
            "server_name": self.opts.server_name,
            "version": env!("CARGO_PKG_VERSION"),
            "proto": 1,
            "host": self.opts.host,
            "port": self.opts.port,
            "http_port": self.opts.monitor_port,
            "cluster": self.opts.cluster_name,
            "jetstream": self.js.is_some(),
            "max_payload": self.opts.max_payload,
            "start": self.started_at,
            "now": rfc3339_utc(SystemTime::now()),
            "uptime": fmt_uptime(self.start.elapsed()),
            "connections": self.num_clients(),
            "total_connections": self.total_connections.load(Ordering::Relaxed),
            "routes": self.num_routes(),
            // Go's varz names: leafnodes / remotes (+ the gateway NAME).
            "leafnodes": self.num_leaves(),
            "remotes": self.num_gateways(),
            "mqtt_clients": self.num_mqtt_clients(),
            "subscriptions": self.num_subs(),
            "slow_consumers": self.slow_consumers.load(Ordering::Relaxed),
            "in_msgs": self.in_msgs.load(Ordering::Relaxed),
            "out_msgs": self.out_msgs.load(Ordering::Relaxed),
            "in_bytes": self.in_bytes.load(Ordering::Relaxed),
            "out_bytes": self.out_bytes.load(Ordering::Relaxed),
            "websocket": serde_json::Value::Object(ws),
            "mqtt": serde_json::Value::Object(mqtt),
        });
        if let Some(name) = &self.opts.gateway_name {
            v["gateway"] = serde_json::json!(name);
        }
        v.to_string()
    }

    /// `/connz` — Go's Connz shape (B32): server_id/now/num_connections/
    /// total/offset/limit envelope + cid-sorted ConnInfo entries with
    /// kind/type/ip/port/start/last_activity/uptime/idle/pending_bytes/
    /// counters/subscriptions and the CONNECT-declared name/lang/version
    /// (all three omitempty like Go). Query options: `subs=1` (subject
    /// list), `subs=detail` (newClientSubDetail fields: subject/qgroup/
    /// sid/msgs/max/cid — no account), `auth=1` (authorized_user +
    /// name_tag, plus account only when NOT `$G` — Go's rule), `acc`
    /// filter, `offset`/`limit` pagination (default 1024, Go's
    /// DefaultConnListSize). Documented divergences: no rtt (we don't
    /// run server-PING RTT probes), leafnode conns are not listed (Go's
    /// connz merges s.leafs in; ours live in /leafz), MQTT sessions are
    /// not listed, no jwt/issuer_key/tags auth fields (name_tag uses the
    /// account-name fallback), no sort/cid/state/user/mqtt_client
    /// filters.
    pub fn connz_json(
        &self,
        subs: u8, // 0 = off, 1 = list, 2 = detail (Go: subs=detail)
        auth: bool,
        acc: Option<&str>,
        offset: i64,
        limit: i64,
    ) -> String {
        let offset = offset.max(0) as usize;
        let limit = if limit <= 0 {
            1024usize
        } else {
            limit as usize
        };
        let now = SystemTime::now();
        let now_ms = crate::route::now_ms();
        let clients = self.clients.read().unwrap();
        let sublists = self.subs.read().unwrap();
        let mut conns: Vec<serde_json::Value> = clients
            .values()
            .filter(|c| match acc {
                Some(a) => *c.account.read().unwrap() == a,
                None => true,
            })
            .map(|c| {
                let account = c.account.read().unwrap().clone();
                let meta = c.meta.read().unwrap();
                let last_ms = c.last_activity_ms.load(Ordering::Relaxed);
                let last = SystemTime::UNIX_EPOCH + Duration::from_millis(last_ms);
                let idle = Duration::from_millis(now_ms.saturating_sub(last_ms));
                let pending = c.out.buf.try_lock().map(|b| b.len() as u64).unwrap_or(0);
                let mut j = serde_json::json!({
                    "cid": c.cid,
                    "kind": "Client",
                    "type": if c.is_ws.load(Ordering::Relaxed) {
                        "websocket"
                    } else {
                        "nats"
                    },
                    "ip": c.addr.ip().to_string(),
                    "port": c.addr.port(),
                    "start": rfc3339_utc(c.start_wall),
                    "last_activity": rfc3339_utc(last),
                    "uptime": fmt_uptime(c.start.elapsed()),
                    "idle": fmt_uptime(idle),
                    "pending_bytes": pending,
                    "in_msgs": c.in_msgs.load(Ordering::Relaxed),
                    "out_msgs": c.out_msgs.load(Ordering::Relaxed),
                    "in_bytes": c.in_bytes.load(Ordering::Relaxed),
                    "out_bytes": c.out_bytes.load(Ordering::Relaxed),
                    "subscriptions": c.num_subs.load(Ordering::Relaxed),
                });
                if !meta.name.is_empty() {
                    j["name"] = serde_json::json!(meta.name);
                }
                if !meta.lang.is_empty() {
                    j["lang"] = serde_json::json!(meta.lang);
                }
                if !meta.version.is_empty() {
                    j["version"] = serde_json::json!(meta.version);
                }
                if auth {
                    let u = c.auth_user.read().unwrap().clone();
                    if !u.is_empty() {
                        j["authorized_user"] = serde_json::json!(u);
                    }
                    // Go: the account field only appears under ?auth=1
                    // and only when it is NOT the global account.
                    if account != GLOBAL_ACCOUNT {
                        j["account"] = serde_json::json!(account);
                    }
                    // Go: name_tag = acc.getNameTag() (JWT tag with the
                    // account-name fallback; we have no tags → the name).
                    j["name_tag"] = serde_json::json!(account);
                }
                if subs > 0 && c.num_subs.load(Ordering::Relaxed) > 0 {
                    if let Some(sl) = sublists.get(&account) {
                        let mut all = Vec::new();
                        sl.collect_subs(&mut all);
                        let mut mine: Vec<&Arc<crate::sublist::Subscription>> =
                            all.iter().filter(|s| s.client_id == c.cid).collect();
                        mine.sort_by(|a, b| {
                            a.sid.cmp(&b.sid).then_with(|| a.subject.cmp(&b.subject))
                        });
                        if !mine.is_empty() {
                            if subs == 2 {
                                j["subscriptions_list_detail"] = serde_json::json!(mine
                                    .iter()
                                    .map(|s| {
                                        let mut d = serde_json::json!({
                                            "subject": s.subject,
                                            "sid": s.sid,
                                            "msgs": s.delivered.load(Ordering::Relaxed),
                                            "cid": s.client_id,
                                        });
                                        if let Some(q) =
                                            s.queue.as_deref().filter(|q| !q.is_empty())
                                        {
                                            d["qgroup"] = serde_json::json!(q);
                                        }
                                        if let Some(m) = s.max_msgs.filter(|m| *m > 0) {
                                            d["max"] = serde_json::json!(m);
                                        }
                                        d
                                    })
                                    .collect::<Vec<_>>());
                            } else {
                                j["subscriptions_list"] = serde_json::json!(mine
                                    .iter()
                                    .map(|s| s.subject.clone())
                                    .collect::<Vec<_>>());
                            }
                        }
                    }
                }
                j
            })
            .collect();
        conns.sort_by_key(|c| c["cid"].as_u64().unwrap_or(0));
        let total = conns.len();
        let minoff = std::cmp::min(offset, total);
        let maxoff = minoff + std::cmp::min(limit, total - minoff);
        serde_json::json!({
            "server_id": self.server_id,
            "now": rfc3339_utc(now),
            "num_connections": maxoff - minoff,
            "total": total,
            "offset": offset,
            "limit": limit,
            "connections": conns[minoff..maxoff].to_vec(),
        })
        .to_string()
    }

    /// `/healthz` — Go's healthz(): returns (status_code, JSON body) for
    /// the HealthStatus shape: `{"status":"ok"}` on success;
    /// `{"status":"error"|"unavailable","error":...}` on failure (bad
    /// parameter combos → 400 "error"; JS asset-not-found → 404 and
    /// service-level failures → 503, both with Go's `na` =
    /// "unavailable"); with `details=true` failures become
    /// `{"status":"error","errors":[...]}` where each entry's "type"
    /// marshals as the UPPERCASE name (BAD_REQUEST/ACCOUNT/STREAM/
    /// CONSUMER/JETSTREAM — Go's HealthZErrorType.MarshalJSON).
    /// Documented divergences: leaf-remotes-connected / operators-valid
    /// / js-meta-only are accepted (and their booleans decode-checked)
    /// but not enforced, and stream/consumer checks test EXISTENCE in
    /// the registry (Go additionally verifies on-disk recovery; our JS
    /// v0 keys streams by name in the global account only).
    pub fn healthz(&self, o: &HealthzOpts) -> (u16, String) {
        let ok = (200u16, "{\"status\":\"ok\"}".to_string());
        // Bodies are assembled BY HAND in Go's struct field order —
        // serde_json's default map sorts keys, which would reorder
        // "status"/"error"/"errors" and break byte parity.
        let q = |s: &str| serde_json::to_string(s).unwrap();
        let fail = |code: u16,
                    status: &str,
                    typ: &str,
                    msg: String,
                    acc: Option<&str>,
                    stream: Option<&str>,
                    consumer: Option<&str>|
         -> (u16, String) {
            let body = if o.details {
                let mut e = format!("{{\"type\":{}", q(typ));
                if let Some(a) = acc {
                    e.push_str(&format!(",\"account\":{}", q(a)));
                }
                if let Some(s) = stream {
                    e.push_str(&format!(",\"stream\":{}", q(s)));
                }
                if let Some(c) = consumer {
                    e.push_str(&format!(",\"consumer\":{}", q(c)));
                }
                e.push_str(&format!(",\"error\":{}}}", q(&msg)));
                format!("{{\"status\":\"error\",\"errors\":[{}]}}", e)
            } else {
                format!("{{\"status\":{},\"error\":{}}}", q(status), q(&msg))
            };
            (code, body)
        };

        let account = o.account.as_deref().unwrap_or("");
        let stream = o.stream.as_deref().unwrap_or("");
        let consumer = o.consumer.as_deref().unwrap_or("");

        // Go's parameter combination rules (400 BAD_REQUEST).
        if account.is_empty() && !stream.is_empty() {
            return fail(
                400,
                "error",
                "BAD_REQUEST",
                format!(
                    "{:?} must not be empty when checking stream health",
                    "account"
                ),
                None,
                None,
                None,
            );
        }
        if stream.is_empty() && !consumer.is_empty() {
            return fail(
                400,
                "error",
                "BAD_REQUEST",
                format!(
                    "{:?} must not be empty when checking consumer health",
                    "stream"
                ),
                None,
                None,
                None,
            );
        }
        // readyForConnections: the monitor runs inside the live server —
        // always ready. leaf-remotes-connected / operators-valid: no-ops
        // (documented).
        if o.js_server_only {
            return ok;
        }
        // Go: "If JS is not enabled in the config, we stop."
        let js = match &self.js {
            Some(js) => js,
            None => return ok,
        };
        // A configured JetStream is always enabled in our implementation
        // (Go's isEnabled() false → 503 "JetStream not enabled" is
        // unreachable here).
        if o.js_enabled_only || o.js_enabled {
            return ok;
        }
        // Go's single-server asset checks, reduced to registry existence
        // (Go answers these with 404 + status "unavailable").
        if !account.is_empty() && account != GLOBAL_ACCOUNT {
            return fail(
                404,
                "unavailable",
                "ACCOUNT",
                format!("JetStream account {:?} not found", account),
                Some(account),
                None,
                None,
            );
        }
        if !stream.is_empty() {
            let streams = js.streams.read().unwrap();
            let Some(st) = streams.get(stream) else {
                return fail(
                    404,
                    "unavailable",
                    "STREAM",
                    format!(
                        "JetStream stream {:?} not found on account {:?}",
                        stream, account
                    ),
                    Some(account),
                    Some(stream),
                    None,
                );
            };
            if !consumer.is_empty() && !st.consumers.read().unwrap().contains_key(consumer) {
                return fail(
                    404,
                    "unavailable",
                    "CONSUMER",
                    format!(
                        "JetStream consumer {:?} not found for stream {:?} on account {:?}",
                        consumer, stream, account
                    ),
                    Some(account),
                    Some(stream),
                    Some(consumer),
                );
            }
        }
        ok
    }

    /// `/subsz` — Go's Subsz shape: SublistStats fields at the top
    /// level (accumulated across the account sublists, honoring the
    /// `acc` filter), plus total/offset/limit and — with `subs=1` — the
    /// `subscriptions_list` detail array (Go: Subsz.Subs). Details are
    /// LOCAL client subs (Go: acc.sl.localSubs; our route/leaf interest
    /// lives in per-conn structures and MQTT in its own sublist, so
    /// those are not listed — documented divergence). Sort order and
    /// pagination follow Go: (cid, sid, subject), then [offset,
    /// offset+limit) with limit defaulting to 1024. The cache-derived
    /// stats (num_cache, cache_hit_rate, max/avg_fanout) are honest
    /// zeros: we compute matches fresh instead of caching result sets.
    pub fn subsz_json(
        &self,
        subs: bool,
        offset: i64,
        limit: i64,
        acc: Option<&str>,
        test: Option<&str>,
    ) -> Result<String, String> {
        // Go: opts.Test must be a valid literal publish subject.
        if let Some(t) = test {
            if !crate::sublist::is_valid_literal_subject(t) {
                return Err(format!(
                    "invalid test subject, must be valid publish subject: {}",
                    t
                ));
            }
        }
        let offset = offset.max(0) as usize;
        // Go: DefaultSubListSize.
        let limit = if limit <= 0 {
            1024usize
        } else {
            limit as usize
        };

        let sublists = self.subs.read().unwrap();
        let (mut num_subs, mut inserts, mut removes, mut matches) = (0u64, 0u64, 0u64, 0u64);
        // (cid, sid, subject, detail) — sorted for stable pagination.
        let mut rows: Vec<(u64, String, String, serde_json::Value)> = Vec::new();
        for (account, sl) in sublists.iter() {
            if acc.is_some_and(|a| a != account) {
                continue;
            }
            let st = sl.stats();
            num_subs += st.num_subs;
            inserts += st.num_inserts;
            removes += st.num_removes;
            matches += st.num_matches;
            if !subs {
                continue;
            }
            let mut collected = Vec::new();
            sl.collect_subs(&mut collected);
            for s in collected {
                // Go: subs without a client are skipped.
                if s.client.is_none() {
                    continue;
                }
                if let Some(t) = test {
                    // Go: matchLiteral(testSub, sub.subject) — keep only
                    // subs a publish on `t` would reach.
                    if !crate::sublist::subject_matches(&s.subject, t) {
                        continue;
                    }
                }
                let mut d = serde_json::json!({
                    "account": account,
                    // Go: acc.getNameTag() — the JWT tag with the
                    // account-name fallback (B20's accstatz convention).
                    "account_tag": account,
                    "subject": s.subject,
                    "sid": s.sid,
                    "msgs": s.delivered.load(Ordering::Relaxed),
                    "cid": s.client_id,
                });
                if let Some(q) = s.queue.as_deref().filter(|q| !q.is_empty()) {
                    d["qgroup"] = serde_json::json!(q);
                }
                if let Some(m) = s.max_msgs.filter(|m| *m > 0) {
                    d["max"] = serde_json::json!(m);
                }
                rows.push((s.client_id, s.sid.clone(), s.subject.clone(), d));
            }
        }
        rows.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        let total = rows.len();
        let minoff = std::cmp::min(offset, total);
        let maxoff = minoff + std::cmp::min(limit, total - minoff);
        let mut v = serde_json::json!({
            "server_id": self.server_id,
            "now": rfc3339_utc(SystemTime::now()),
            "num_subscriptions": num_subs,
            "num_cache": 0,
            "num_inserts": inserts,
            "num_removes": removes,
            "num_matches": matches,
            "cache_hit_rate": 0.0,
            "max_fanout": 0,
            "avg_fanout": 0.0,
            "total": total,
            // Go reports the REQUESTED offset/limit (offset clamped to
            // >= 0), not the slice bounds.
            "offset": offset,
            "limit": limit,
        });
        // Go's omitempty: the list is emitted only when non-empty.
        if subs && maxoff > minoff {
            v["subscriptions_list"] = serde_json::json!(rows[minoff..maxoff]
                .iter()
                .map(|r| r.3.clone())
                .collect::<Vec<_>>());
        }
        Ok(v.to_string())
    }

    /// /routez — Go's Routez shape: every route connection (pool conns
    /// and dedicated conns alike, like Go's numRoutes) with its per-conn
    /// stats. Field set mirrors Go's RouteInfo (sampled from a real
    /// server); `pool_idx` is included only when non-zero (Go's
    /// omitempty), rtt is omitted (not tracked).
    pub fn routez_json(&self) -> String {
        let routes = self.routes.read().unwrap();
        let now = SystemTime::now();
        let list: Vec<serde_json::Value> = routes
            .values()
            .map(|r| {
                let la = r.last_activity_ms.load(Ordering::Relaxed);
                let idle = now_ms().saturating_sub(la);
                let mut j = serde_json::json!({
                    "rid": r.id,
                    "remote_id": r.remote_server_id,
                    "remote_name": r.meta.remote_name,
                    "did_solicit": r.meta.did_solicit,
                    "is_configured": r.meta.is_configured,
                    "ip": r.meta.peer_ip,
                    "port": r.meta.peer_port,
                    "start": rfc3339_utc(r.start_wall),
                    "last_activity": rfc3339_utc(UNIX_EPOCH + std::time::Duration::from_millis(la)),
                    "uptime": fmt_uptime(r.start.elapsed()),
                    "idle": fmt_uptime(std::time::Duration::from_millis(idle)),
                    "pending_size": r.pending_bytes.load(Ordering::Relaxed).max(0),
                    "in_msgs": r.in_msgs.load(Ordering::Relaxed),
                    "out_msgs": r.out_msgs.load(Ordering::Relaxed),
                    "in_bytes": r.in_bytes.load(Ordering::Relaxed),
                    "out_bytes": r.out_bytes.load(Ordering::Relaxed),
                    "subscriptions": r.sub_count(),
                    "compression": r.meta.compression,
                });
                if r.pool_idx > 0 {
                    j["pool_idx"] = serde_json::json!(r.pool_idx);
                }
                j
            })
            .collect();
        serde_json::json!({
            "server_id": self.server_id,
            "server_name": self.opts.server_name,
            "now": rfc3339_utc(now),
            "num_routes": list.len(),
            "routes": list,
        })
        .to_string()
    }

    /// /gatewayz — Go's Gatewayz shape: outbound gateways keyed by remote
    /// gateway name, inbound gateways keyed by name with an ARRAY per
    /// name (one entry per remote server), each holding a `connection`
    /// object with Go's gateway ConnInfo fields (sampled from a real
    /// server: cid/kind/ip/port/start/last_activity/uptime/idle/
    /// pending_bytes/in-out msgs-bytes/subscriptions/name).
    pub fn gatewayz_json(&self) -> String {
        let now = SystemTime::now();
        let conn_json = |g: &crate::gateway::Gateway| {
            let la = g.last_activity_ms.load(Ordering::Relaxed);
            let idle = now_ms().saturating_sub(la);
            serde_json::json!({
                "cid": g.id,
                "kind": "Gateway",
                "ip": g.meta.peer_ip,
                "port": g.meta.peer_port,
                "start": rfc3339_utc(g.start_wall),
                "last_activity": rfc3339_utc(UNIX_EPOCH + std::time::Duration::from_millis(la)),
                "uptime": fmt_uptime(g.start.elapsed()),
                "idle": fmt_uptime(std::time::Duration::from_millis(idle)),
                "pending_bytes": g.pending_bytes.load(Ordering::Relaxed).max(0),
                "in_msgs": g.in_msgs.load(Ordering::Relaxed),
                "out_msgs": g.out_msgs.load(Ordering::Relaxed),
                "in_bytes": g.in_bytes.load(Ordering::Relaxed),
                "out_bytes": g.out_bytes.load(Ordering::Relaxed),
                "subscriptions": g.sub_count(),
                "name": g.remote_server_id,
            })
        };
        let mut outbound = serde_json::Map::new();
        for (name, g) in self.gateways_out.read().unwrap().iter() {
            outbound.insert(
                name.clone(),
                serde_json::json!({
                    "configured": g.meta.is_configured,
                    "connection": conn_json(g),
                }),
            );
        }
        let mut inbound: HashMap<String, Vec<serde_json::Value>> = HashMap::new();
        for g in self.gateways_in.read().unwrap().values() {
            inbound
                .entry(g.name.clone())
                .or_default()
                .push(serde_json::json!({
                    "configured": false,
                    "connection": conn_json(g),
                }));
        }
        serde_json::json!({
            "server_id": self.server_id,
            "now": rfc3339_utc(now),
            "name": self.opts.gateway_name.clone().unwrap_or_default(),
            "host": self.opts.host,
            "port": self.opts.gateway_listen.unwrap_or(0),
            "outbound_gateways": outbound,
            "inbound_gateways": inbound,
        })
        .to_string()
    }

    /// `/accstatz` — per-account traffic summary (Go's HandleAccountStatz
    /// shape: {server_id, now, account_statz: [AccountStat]}). Accounts
    /// with no local conns AND no local leafnodes are skipped unless
    /// `unused` (Go: `?unused=true`). Bytes follow Go's convention:
    /// message payload bytes; `name` mirrors Go's name-tag fallback (the
    /// account name); num_subscriptions aggregates local subs plus the
    /// remote interest advertised over leaf/route conns, matching Go's
    /// account-sublist count.
    pub fn accstatz_json(&self, unused: bool) -> String {
        let mut conns: HashMap<String, usize> = HashMap::new();
        for c in self.clients.read().unwrap().values() {
            *conns.entry(c.account.read().unwrap().clone()).or_default() += 1;
        }
        let mut leafs: HashMap<String, usize> = HashMap::new();
        for l in self.leaves.read().unwrap().values() {
            *leafs.entry(l.account.clone()).or_default() += 1;
        }
        let stats = self.account_stats.read().unwrap();
        let mut names: Vec<String> = stats.keys().cloned().collect();
        for n in conns.keys().chain(leafs.keys()) {
            if !names.iter().any(|x| x == n) {
                names.push(n.clone());
            }
        }
        names.sort();
        let subs = self.subs.read().unwrap();
        // Go's account sublist aggregates LOCAL subs plus the remote
        // interest advertised over leaf and route conns; ours keeps
        // remote interest in per-conn tables, so sum them per account
        // to match Go's num_subscriptions.
        let mut remote_subs: HashMap<String, u64> = HashMap::new();
        for l in self.leaves.read().unwrap().values() {
            *remote_subs.entry(l.account.clone()).or_default() += l.sub_count() as u64;
        }
        for r in self.routes.read().unwrap().values() {
            for (acc, _, _, _) in r.advertised() {
                *remote_subs.entry(acc).or_default() += 1;
            }
        }
        let data_stats = |st: &AccountCounters, out: bool| {
            let (m, b, gm, gb, rm, rb, lm, lb) = if out {
                (
                    &st.out_msgs,
                    &st.out_bytes,
                    &st.gw_out_msgs,
                    &st.gw_out_bytes,
                    &st.rt_out_msgs,
                    &st.rt_out_bytes,
                    &st.ln_out_msgs,
                    &st.ln_out_bytes,
                )
            } else {
                (
                    &st.in_msgs,
                    &st.in_bytes,
                    &st.gw_in_msgs,
                    &st.gw_in_bytes,
                    &st.rt_in_msgs,
                    &st.rt_in_bytes,
                    &st.ln_in_msgs,
                    &st.ln_in_bytes,
                )
            };
            serde_json::json!({
                "msgs": m.load(Ordering::Relaxed),
                "bytes": b.load(Ordering::Relaxed),
                "gateways": {
                    "msgs": gm.load(Ordering::Relaxed),
                    "bytes": gb.load(Ordering::Relaxed),
                },
                "routes": {
                    "msgs": rm.load(Ordering::Relaxed),
                    "bytes": rb.load(Ordering::Relaxed),
                },
                "leafs": {
                    "msgs": lm.load(Ordering::Relaxed),
                    "bytes": lb.load(Ordering::Relaxed),
                },
            })
        };
        let mut arr: Vec<serde_json::Value> = Vec::new();
        let zero = AccountCounters::default();
        for name in names {
            let c = conns.get(&name).copied().unwrap_or(0);
            let lf = leafs.get(&name).copied().unwrap_or(0);
            if !unused && c == 0 && lf == 0 {
                continue;
            }
            let st: &AccountCounters = stats.get(&name).map(|a| a.as_ref()).unwrap_or(&zero);
            arr.push(serde_json::json!({
                "acc": name,
                // Go's name tag falls back to the account name itself.
                "name": name,
                "conns": c,
                "leafnodes": lf,
                "total_conns": c + lf,
                "num_subscriptions": subs
                    .get(&name)
                    .map(|sl| sl.num_subs())
                    .unwrap_or(0)
                    + remote_subs.get(&name).copied().unwrap_or(0),
                "sent": data_stats(st, true),
                "received": data_stats(st, false),
                "slow_consumers": st.slow_consumers.load(Ordering::Relaxed),
            }));
        }
        serde_json::json!({
            "server_id": self.server_id,
            "now": rfc3339_utc(SystemTime::now()),
            "account_statz": arr,
        })
        .to_string()
    }

    /// `/leafz` — leafnode connections (Go's HandleLeafz shape:
    /// {server_id, now, leafnodes, leafs: [LeafInfo]}). `subs` includes
    /// the subscriptions_list (Go: `?subs=1`), `acc` filters by the bound
    /// account (Go: `?acc=NAME`). rtt/is_isolated/websocket/proxy are
    /// omitted (Go marks them omitempty; we track none of them).
    pub fn leafz_json(&self, subs: bool, acc: Option<&str>) -> String {
        let leaves = self.leaves.read().unwrap();
        let mut arr: Vec<serde_json::Value> = Vec::new();
        for l in leaves.values() {
            if let Some(a) = acc {
                if l.account != a {
                    continue;
                }
            }
            let mut o = serde_json::json!({
                "id": l.id,
                "name": l.remote_name,
                "is_spoke": l.is_spoke,
                "account": l.account,
                "ip": l.peer_ip,
                "port": l.peer_port,
                "in_msgs": l.in_msgs.load(Ordering::Relaxed),
                "out_msgs": l.out_msgs.load(Ordering::Relaxed),
                "in_bytes": l.in_bytes.load(Ordering::Relaxed),
                "out_bytes": l.out_bytes.load(Ordering::Relaxed),
                "subscriptions": l.sub_count(),
            });
            // Go: LeafInfo `compression,omitempty` — hubs always carry a
            // claim, an unconfigured spoke's own view is "" and the
            // field is omitted.
            if !l.compression.is_empty() {
                o["compression"] = serde_json::json!(l.compression);
            }
            if subs {
                o["subscriptions_list"] = serde_json::json!(l.subscription_list());
            }
            // Go: LeafInfo `websocket,omitempty` — present only for links
            // running over a websocket conn (B34 accept / B35 dial).
            if l.is_ws {
                o["websocket"] = serde_json::json!(true);
            }
            arr.push(o);
        }
        serde_json::json!({
            "server_id": self.server_id,
            "now": rfc3339_utc(SystemTime::now()),
            "leafnodes": arr.len(),
            "leafs": arr,
        })
        .to_string()
    }
}

/// RFC3339 UTC timestamp with nanosecond precision (Go's monitoring
/// endpoints render time.Time as RFC3339Nano).
fn rfc3339_utc(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let nanos = d.subsec_nanos();
    // Civil-from-days (Howard Hinnant's algorithm) — days since the Unix
    // epoch to y/m/d.
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y0 = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { y0 + 1 } else { y0 };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
        year,
        month,
        day,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        nanos
    )
}

/// Deliver one message frame. Returns the number of bytes written to the
/// outbound queue (0 if not delivered). With headers, an HMSG frame is
/// built (`HMSG subject sid [reply] hdrLen totalLen`), otherwise MSG.
/// B24: the target's ClientState rides the subscription itself (captured
/// at SUB time) — the clients map is only a defensive fallback, so the
/// hot path takes no lock and does no hash lookup here.
#[allow(clippy::too_many_arguments)]
fn deliver(
    server: &Server,
    _account: &str,
    sub: &Subscription,
    subject: &str,
    reply: Option<&str>,
    headers: Option<&[u8]>,
    payload: &[u8],
) -> u64 {
    if let Some(max) = sub.max_msgs {
        if sub.delivered.load(Ordering::Relaxed) >= max {
            return 0;
        }
    }
    let cs: Arc<ClientState> = match &sub.client {
        Some(cs) => Arc::clone(cs),
        None => match server.clients.read().unwrap().get(&sub.client_id) {
            Some(cs) => Arc::clone(cs),
            None => return 0,
        },
    };
    if cs.out.is_closed() {
        return 0;
    }
    // B27: build the frame IN PLACE in the client's staging buffer — no
    // intermediate Vec/Bytes allocation, one uncontended mutex section,
    // and the writer task wakes at most once per batch. Overflow beyond
    // CLIENT_MAX_PENDING drops the message and counts a slow consumer
    // (the old bounded-queue semantics, now byte-based).
    let n = {
        let mut out = cs.out.buf.lock().unwrap();
        if out.len() > CLIENT_MAX_PENDING {
            drop(out);
            cs.slow_consumers.fetch_add(1, Ordering::Relaxed);
            // B28: cached account counters (the subscriber's account IS
            // the delivery account — sublists are account-scoped).
            cs.acc_counters
                .read()
                .unwrap()
                .slow_consumers
                .fetch_add(1, Ordering::Relaxed);
            tracing::warn!(cid = sub.client_id, "slow consumer, dropping message");
            return 0;
        }
        let before = out.len();
        let hlen = headers.map(|h| h.len()).unwrap_or(0);
        out.reserve(subject.len() + sub.sid.len() + hlen + payload.len() + 32);
        match headers {
            Some(h) => {
                out.extend_from_slice(b"HMSG ");
                out.extend_from_slice(subject.as_bytes());
                out.put_u8(b' ');
                out.extend_from_slice(sub.sid.as_bytes());
                if let Some(r) = reply {
                    out.put_u8(b' ');
                    out.extend_from_slice(r.as_bytes());
                }
                out.put_u8(b' ');
                push_u64(&mut out, hlen as u64);
                out.put_u8(b' ');
                push_u64(&mut out, (hlen + payload.len()) as u64);
                out.extend_from_slice(b"\r\n");
                out.extend_from_slice(h);
                out.extend_from_slice(payload);
            }
            None => {
                out.extend_from_slice(b"MSG ");
                out.extend_from_slice(subject.as_bytes());
                out.put_u8(b' ');
                out.extend_from_slice(sub.sid.as_bytes());
                if let Some(r) = reply {
                    out.put_u8(b' ');
                    out.extend_from_slice(r.as_bytes());
                }
                out.put_u8(b' ');
                push_u64(&mut out, payload.len() as u64);
                out.extend_from_slice(b"\r\n");
                out.extend_from_slice(payload);
            }
        }
        out.extend_from_slice(b"\r\n");
        (out.len() - before) as u64
    };
    cs.out.notify.notify_one();
    cs.out_msgs.fetch_add(1, Ordering::Relaxed);
    cs.out_bytes.fetch_add(n, Ordering::Relaxed);
    // B30: count EVERY delivery (Go: sub.nm feeds both the max_msgs
    // auto-unsubscribe check and /subsz's per-sub msgs field).
    sub.delivered.fetch_add(1, Ordering::Relaxed);
    // /accstatz: client deliveries feed the account totals (Go: dlvMsgs++
    // with no breakdown bucket for CLIENT) — via the cached counters (B28).
    {
        let g = cs.acc_counters.read().unwrap();
        g.out_msgs.fetch_add(1, Ordering::Relaxed);
        g.out_bytes
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
    }
    n
}

/// Fast u64 -> decimal ASCII, avoiding the formatting machinery on the
/// per-delivery hot path.
/// Key for the local subscription registry: account-scoped `cid:sid`.
fn local_sub_key(account: &str, cid: u64, sid: &str) -> String {
    format!("{}\u{0}{}:{}", account, cid, sid)
}

/// FNV-1a 64-bit hash — stable raft node identity from the server id
/// (every node computes the same id for the same server, no coordination).
fn fnv1a64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    if h == 0 {
        1
    } else {
        h
    }
}

fn push_u64(out: &mut BytesMut, mut v: u64) {
    if v == 0 {
        out.put_u8(b'0');
        return;
    }
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    while v > 0 {
        i -= 1;
        tmp[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    out.extend_from_slice(&tmp[i..]);
}

/// NATS-style human uptime, e.g. "1h2m3s".
fn fmt_uptime(d: Duration) -> String {
    let s = d.as_secs();
    let (h, m, sec) = (s / 3600, (s % 3600) / 60, s % 60);
    if h > 0 {
        format!("{}h{}m{}s", h, m, sec)
    } else if m > 0 {
        format!("{}m{}s", m, sec)
    } else {
        format!("{}s", sec)
    }
}

/// Load and verify preloaded account JWTs (`--account-jwt` files or
/// directories of `*.jwt`) against the trusted operator keys. Fails fast
/// at startup on any invalid token, matching Go's preload resolver.
fn load_jwt_accounts(opts: &Options) -> RwLock<HashMap<String, Arc<crate::jwt::JwtAccount>>> {
    let mut map = HashMap::new();
    if !opts.account_jwt_paths.is_empty() && opts.trusted_operators.is_empty() {
        panic!("--account-jwt requires at least one --trusted operator key");
    }
    if opts.trusted_operators.is_empty() {
        return RwLock::new(map);
    }
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    for path in &opts.account_jwt_paths {
        let p = std::path::Path::new(path);
        let is_dir = p.is_dir();
        let files: Vec<std::path::PathBuf> = if is_dir {
            let mut v: Vec<std::path::PathBuf> = std::fs::read_dir(p)
                .unwrap_or_else(|e| panic!("cannot read account jwt dir {}: {}", path, e))
                .flatten()
                .map(|e| e.path())
                .filter(|f| f.extension().is_some_and(|x| x == "jwt"))
                .collect();
            v.sort();
            v
        } else {
            vec![p.to_path_buf()]
        };
        for f in files {
            let token = std::fs::read_to_string(&f)
                .unwrap_or_else(|e| panic!("cannot read account jwt {}: {}", f.display(), e));
            // Directory scans may contain operator/user tokens alongside
            // account tokens: skip anything that is not an account claim.
            if is_dir {
                if let Ok(d) = crate::jwt::DecodedJwt::decode(&token) {
                    if d.nats_type() != Some("account") {
                        tracing::debug!(file = %f.display(), "skipping non-account JWT");
                        continue;
                    }
                }
            }
            match crate::jwt::decode_account(&token, &opts.trusted_operators, now_unix) {
                Ok(acct) => {
                    tracing::info!(
                        account = %acct.name,
                        key = %acct.public_key,
                        "loaded JWT account"
                    );
                    map.insert(acct.public_key.clone(), acct);
                }
                Err(e) => panic!("invalid account JWT {}: {}", f.display(), e),
            }
        }
    }
    RwLock::new(map)
}

/// Build the client TLS acceptor from PEM cert/key paths, if configured.
/// Fails fast at startup on invalid configuration.
fn build_tls_acceptor(opts: &Options) -> Option<tokio_rustls::TlsAcceptor> {
    let (cert_path, key_path) = match (&opts.tls_cert, &opts.tls_key) {
        (Some(c), Some(k)) => (c, k),
        (None, None) => return None,
        _ => panic!("--tls-cert and --tls-key must be specified together"),
    };
    let cert_file = std::fs::File::open(cert_path)
        .unwrap_or_else(|e| panic!("cannot open TLS cert file {}: {}", cert_path, e));
    let key_file = std::fs::File::open(key_path)
        .unwrap_or_else(|e| panic!("cannot open TLS key file {}: {}", key_path, e));
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut std::io::BufReader::new(cert_file))
            .collect::<Result<Vec<_>, _>>()
            .unwrap_or_else(|e| panic!("invalid certificate PEM: {}", e));
    if certs.is_empty() {
        panic!("no certificates found in {}", cert_path);
    }
    let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(key_file))
        .unwrap_or_else(|e| panic!("invalid private key PEM: {}", e))
        .unwrap_or_else(|| panic!("no private key found in {}", key_path));
    // The ring provider is deprecated in recent rustls 0.23.x (it lacks
    // post-quantum algorithms), but unlike aws-lc-rs it builds cleanly on
    // every toolchain we target — notably windows-gnu without cmake/nasm.
    // Revisit when rustls offers a pure-Rust PQ provider.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("rustls protocol versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap_or_else(|e| panic!("invalid TLS cert/key pair: {}", e));
    tracing::info!(cert = %cert_path, "client TLS enabled");
    Some(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

/// Route TLS client verifier used ONLY when `--cluster-tls-ca` is absent:
/// encryption-only — any server certificate is accepted. With a CA
/// configured, standard rustls validation applies instead (Go parity).
/// Encryption-only mode assumes a trusted network (VPN/private subnet).
#[derive(Debug)]
struct RouteNoVerifier;

impl rustls::client::danger::ServerCertVerifier for RouteNoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        use rustls::SignatureScheme::*;
        vec![
            RSA_PKCS1_SHA256,
            RSA_PKCS1_SHA384,
            RSA_PKCS1_SHA512,
            RSA_PSS_SHA256,
            RSA_PSS_SHA384,
            RSA_PSS_SHA512,
            ECDSA_NISTP256_SHA256,
            ECDSA_NISTP384_SHA384,
            ED25519,
        ]
    }
}

/// Build the route TLS acceptor (server side) and connector (dial side)
/// from `cluster_tls_cert`/`cluster_tls_key`. Both are None when cluster
/// TLS is not configured; cert and key must be configured together.
/// With a CA path, peers are fully validated (Go's `ca_file` behavior on
/// server-to-server links: RequireAndVerifyClientCert mirrored both ways);
/// without it, the pair is encryption-only.
fn build_pair_tls(
    cert_path: &str,
    key_path: &str,
    ca_path: Option<&str>,
    label: &str,
) -> (
    Option<tokio_rustls::TlsAcceptor>,
    Option<tokio_rustls::TlsConnector>,
) {
    let cert_file = std::fs::File::open(cert_path)
        .unwrap_or_else(|e| panic!("cannot open {} TLS cert file {}: {}", label, cert_path, e));
    let key_file = std::fs::File::open(key_path)
        .unwrap_or_else(|e| panic!("cannot open {} TLS key file {}: {}", label, key_path, e));
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut std::io::BufReader::new(cert_file))
            .collect::<Result<Vec<_>, _>>()
            .unwrap_or_else(|e| panic!("invalid {} certificate PEM: {}", label, e));
    if certs.is_empty() {
        panic!("no certificates found in {}", cert_path);
    }
    let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(key_file))
        .unwrap_or_else(|e| panic!("invalid {} private key PEM: {}", label, e))
        .unwrap_or_else(|| panic!("no private key found in {}", key_path));

    // Optional trust anchors for peer validation (Go: ca_file, mirrored
    // into both the root and client-cert pools).
    let roots = match ca_path {
        Some(ca_path) => {
            let ca_file = std::fs::File::open(ca_path)
                .unwrap_or_else(|e| panic!("cannot open {} TLS CA file {}: {}", label, ca_path, e));
            let mut roots = rustls::RootCertStore::empty();
            let mut added = 0usize;
            for c in rustls_pemfile::certs(&mut std::io::BufReader::new(ca_file)) {
                let c = c.unwrap_or_else(|e| panic!("invalid {} CA PEM: {}", label, e));
                added += 1;
                roots
                    .add(c)
                    .unwrap_or_else(|e| panic!("unusable {} CA certificate: {}", label, e));
            }
            if added == 0 {
                panic!("no certificates found in {}", ca_path);
            }
            Some(roots)
        }
        None => None,
    };

    // Same ring-provider rationale as build_tls_acceptor.
    #[allow(deprecated)]
    let provider = || Arc::new(rustls::crypto::ring::default_provider());
    let server_config = match &roots {
        // Go forces RequireAndVerifyClientCert on server-to-server links;
        // mirror it when trust anchors are configured.
        Some(r) => {
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(r.clone()),
                provider(),
            )
            .build()
            .unwrap_or_else(|e| panic!("cannot build {} client-cert verifier: {}", label, e));
            rustls::ServerConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .expect("rustls protocol versions")
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs.clone(), key.clone_key())
                .unwrap_or_else(|e| panic!("invalid {} TLS cert/key pair: {}", label, e))
        }
        None => rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("rustls protocol versions")
            .with_no_client_auth()
            .with_single_cert(certs.clone(), key.clone_key())
            .unwrap_or_else(|e| panic!("invalid {} TLS cert/key pair: {}", label, e)),
    };
    // Go's server-to-server TLS rejects dialers without a client
    // certificate, so the connector always presents ours.
    let client_config = match &roots {
        Some(r) => rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("rustls protocol versions")
            .with_root_certificates(r.clone())
            .with_client_auth_cert(certs, key)
            .unwrap_or_else(|e| panic!("invalid {} TLS client cert/key: {}", label, e)),
        None => rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("rustls protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(RouteNoVerifier))
            .with_client_auth_cert(certs, key)
            .unwrap_or_else(|e| panic!("invalid {} TLS client cert/key: {}", label, e)),
    };
    tracing::info!(
        cert = %cert_path,
        ca = ca_path.unwrap_or("<none: encryption-only>"),
        "{} TLS enabled",
        label
    );
    (
        Some(tokio_rustls::TlsAcceptor::from(Arc::new(server_config))),
        Some(tokio_rustls::TlsConnector::from(Arc::new(client_config))),
    )
}

/// B25: this server's own client-facing URL(s) for cluster discovery
/// (Go's getConnectURLs): `client_advertise` when set (scheme stripped,
/// missing port filled from opts.port), else `host:port` when the bind
/// host is not a wildcard, else the machine's primary IP resolved via
/// the UDP-route trick (a single-IP approximation of Go's interface
/// enumeration). Empty when nothing usable can be derived — Go logs
/// "can not be resolved properly" and advertises nothing for wildcard
/// hosts it cannot resolve either.
fn own_client_urls(opts: &Options) -> Vec<String> {
    own_urls_for(
        opts.client_advertise.as_deref(),
        &opts.host,
        opts.port,
        &["nats://", "tls://"],
    )
}

/// B29: the same resolution for the websocket URL set (Go calls
/// getConnectURLs with Websocket.{Advertise,Host,Port}).
fn own_ws_urls_for(opts: &Options) -> Vec<String> {
    if opts.websocket_port == 0 {
        return Vec::new();
    }
    own_urls_for(
        opts.websocket_advertise.as_deref(),
        &opts.host,
        opts.websocket_port,
        &["ws://", "wss://"],
    )
}

fn own_urls_for(advertise: Option<&str>, host: &str, port: u16, schemes: &[&str]) -> Vec<String> {
    if let Some(adv) = advertise {
        let mut a = adv.trim();
        for s in schemes {
            a = a.strip_prefix(s).unwrap_or(a);
        }
        let a = a.trim_end_matches('/');
        if !a.is_empty() {
            return vec![if a.contains(':') {
                a.to_string()
            } else {
                format!("{}:{}", a, port)
            }];
        }
    }
    let h = host.trim();
    if !h.is_empty() && h != "0.0.0.0" && h != "::" && h != "[::]" {
        return vec![format!("{}:{}", h, port)];
    }
    primary_local_ip()
        .map(|ip| vec![format!("{}:{}", ip, port)])
        .unwrap_or_default()
}

/// The local IP the OS would use to reach the internet — no packet is
/// sent, `connect` on a UDP socket only selects the egress route.
fn primary_local_ip() -> Option<String> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("8.8.8.8:53").ok()?;
    let ip = s.local_addr().ok()?.ip();
    match ip {
        std::net::IpAddr::V4(_) => Some(ip.to_string()),
        _ => None,
    }
}

fn build_route_tls(
    opts: &Options,
) -> (
    Option<tokio_rustls::TlsAcceptor>,
    Option<tokio_rustls::TlsConnector>,
) {
    let (cert, key) = match (&opts.cluster_tls_cert, &opts.cluster_tls_key) {
        (Some(c), Some(k)) => (c.as_str(), k.as_str()),
        (None, None) => return (None, None),
        _ => panic!("--cluster-tls-cert and --cluster-tls-key must be specified together"),
    };
    build_pair_tls(cert, key, opts.cluster_tls_ca.as_deref(), "route (cluster)")
}

/// Leafnode TLS: like route TLS a matched acceptor+connector pair, but the
/// handshake is client-style — plaintext INFO first (carrying
/// `tls_required: true`), then the upgrade (Go: leafnode.go sends INFO via
/// sendProtoNow before doTLSServerHandshake).
fn build_leaf_tls(
    opts: &Options,
) -> (
    Option<tokio_rustls::TlsAcceptor>,
    Option<tokio_rustls::TlsConnector>,
) {
    let (cert, key) = match (&opts.leaf_tls_cert, &opts.leaf_tls_key) {
        (Some(c), Some(k)) => (c.as_str(), k.as_str()),
        (None, None) => return (None, None),
        _ => panic!("--leaf-tls-cert and --leaf-tls-key must be specified together"),
    };
    build_pair_tls(cert, key, opts.leaf_tls_ca.as_deref(), "leafnode")
}

/// Gateway TLS: like route TLS the handshake precedes ALL protocol bytes
/// (Go: createGateway runs doTLSHandshake before any INFO is enqueued).
fn build_gw_tls(
    opts: &Options,
) -> (
    Option<tokio_rustls::TlsAcceptor>,
    Option<tokio_rustls::TlsConnector>,
) {
    let (cert, key) = match (&opts.gw_tls_cert, &opts.gw_tls_key) {
        (Some(c), Some(k)) => (c.as_str(), k.as_str()),
        (None, None) => return (None, None),
        _ => panic!("--gw-tls-cert and --gw-tls-key must be specified together"),
    };
    build_pair_tls(cert, key, opts.gw_tls_ca.as_deref(), "gateway")
}
