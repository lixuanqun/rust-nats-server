//! Raft consensus for replicated JetStream streams (Phase B1).
//!
//! This module integrates `openraft` 0.10 with the JetStream engine:
//!
//! * [`JsTypeConfig`] — the raft type configuration. The replicated request
//!   ([`JsRequest`]) is a stream message append; the response carries the
//!   assigned stream sequence.
//! * [`LogStore`] — in-memory raft log (the openraft `log-mem` example
//!   pattern; a durable log store replaces it in a later phase).
//! * [`StateMachineStore`] — applies committed appends, assigning strictly
//!   ordered per-stream sequence numbers on EVERY replica (that identical
//!   ordering is the point of replication).
//! * [`MemNetworkFactory`] — in-process transport for tests: raft RPCs are
//!   delivered by direct method call through a shared registry. Phase B2
//!   swaps in a NATS-subject transport ($RNS.RAFT.<group>.<node>.req/resp)
//!   riding the existing route/leaf interest fabric.
//!
//! Membership: one raft group per replicated stream. Node ids are u64s
//! assigned by the cluster (Phase B2 derives them deterministically from
//! the member servers' ids so every node computes the same group).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::io::{self, Cursor};
use std::ops::RangeBounds;
use std::sync::Arc;

use futures::lock::Mutex;
use futures::{Stream, TryStreamExt};
use openraft::alias::{
    DefaultEntryOf, EntryPayloadOf, LogIdOf, SnapshotMetaOf, SnapshotOf, StoredMembershipOf, VoteOf,
};
use openraft::entry::RaftEntry;
use openraft::errors::{RPCError, RaftError, ReplicationClosed, StreamingError, Unreachable};
use openraft::network::v2::RaftNetworkV2;
use openraft::network::{RPCOption, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendError, AppendResult, ConflictHint, SnapshotResponse,
    TransferLeaderRequest, TransferLeaderResponse, VoteRequest, VoteResponse,
};
use openraft::storage::{
    EntryResponder, IOFlushed, RaftLogReader, RaftLogStorage, RaftSnapshotBuilder, RaftStateMachine,
};
use openraft::{BasicNode, EntryPayload, LogState, OptionalSend, RaftTypeConfig};
use serde::{Deserialize, Serialize};

use crate::server::Server;

// ---------------------------------------------------------------------------
// Type configuration
// ---------------------------------------------------------------------------

/// One replicated stream write. Phase B2 wraps every captured stream
/// message (on the group's leader) into `AppendMsg`; commit assigns the
/// sequence number identically on all replicas.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum JsRequest {
    AppendMsg {
        stream: String,
        subject: String,
        /// Raw MIME header block (empty when the message has no headers).
        hdrs: Vec<u8>,
        body: Vec<u8>,
        /// Publish timestamp (ns since epoch), assigned once by the leader.
        ts_ns: u64,
    },
}

impl std::fmt::Display for JsRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JsRequest::AppendMsg {
                stream, subject, ..
            } => {
                write!(f, "AppendMsg({}/{})", stream, subject)
            }
        }
    }
}

/// Response to a committed [`JsRequest`].
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct JsResponse {
    /// Stream sequence assigned by the state machine (0 for non-appends).
    pub seq: u64,
}

impl std::fmt::Display for JsResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "seq={}", self.seq)
    }
}

openraft::declare_raft_types!(
    /// Raft type configuration for JetStream stream groups.
    pub JsTypeConfig:
        D = JsRequest,
        R = JsResponse,
        Node = BasicNode,
);

pub type NodeId = u64;
pub type JsRaft = openraft::Raft<JsTypeConfig, StateMachineStore<JsTypeConfig>>;

/// Fast test timing: elections settle in well under a second.
pub fn test_config() -> openraft::Config {
    openraft::Config {
        heartbeat_interval: 100,
        election_timeout_min: 300,
        election_timeout_max: 600,
        enable_pre_vote: Some(true),
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// In-memory raft log (openraft log-mem example pattern)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct LogStore<C: RaftTypeConfig> {
    inner: Arc<Mutex<LogStoreInner<C>>>,
}

#[derive(Debug)]
pub struct LogStoreInner<C: RaftTypeConfig> {
    last_purged_log_id: Option<LogIdOf<C>>,
    log: BTreeMap<u64, C::Entry>,
    committed: Option<LogIdOf<C>>,
    vote: Option<VoteOf<C>>,
}

impl<C: RaftTypeConfig> Default for LogStoreInner<C> {
    fn default() -> Self {
        Self {
            last_purged_log_id: None,
            log: BTreeMap::new(),
            committed: None,
            vote: None,
        }
    }
}

impl<C: RaftTypeConfig> RaftLogReader<C> for LogStore<C>
where
    C::Entry: Clone,
{
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug>(
        &mut self,
        range: RB,
    ) -> Result<Vec<C::Entry>, io::Error> {
        let inner = self.inner.lock().await;
        Ok(inner.log.range(range).map(|(_, v)| v.clone()).collect())
    }

    async fn read_vote(&mut self) -> Result<Option<VoteOf<C>>, io::Error> {
        Ok(self.inner.lock().await.vote.clone())
    }
}

impl<C: RaftTypeConfig> RaftLogStorage<C> for LogStore<C>
where
    C::Entry: Clone,
{
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<C>, io::Error> {
        let inner = self.inner.lock().await;
        let last = inner
            .log
            .iter()
            .next_back()
            .map(|(_, ent)| ent.log_id())
            .or(inner.last_purged_log_id.clone());
        Ok(LogState {
            last_purged_log_id: inner.last_purged_log_id.clone(),
            last_log_id: last,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &VoteOf<C>) -> Result<(), io::Error> {
        self.inner.lock().await.vote = Some(vote.clone());
        Ok(())
    }

    async fn save_committed(&mut self, committed: Option<LogIdOf<C>>) -> Result<(), io::Error> {
        self.inner.lock().await.committed = committed;
        Ok(())
    }

    async fn read_committed(&mut self) -> Result<Option<LogIdOf<C>>, io::Error> {
        Ok(self.inner.lock().await.committed.clone())
    }

    async fn append<I>(&mut self, entries: I, callback: IOFlushed<C>) -> Result<(), io::Error>
    where
        I: IntoIterator<Item = C::Entry> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        use openraft::entry::RaftEntry;
        let mut inner = self.inner.lock().await;
        for entry in entries {
            inner.log.insert(entry.index(), entry);
        }
        // In-memory: the flush completes synchronously.
        callback.io_completed(Ok(()));
        Ok(())
    }

    async fn truncate_after(&mut self, last_log_id: Option<LogIdOf<C>>) -> Result<(), io::Error> {
        let start = match last_log_id {
            Some(id) => id.index() + 1,
            None => 0,
        };
        let mut inner = self.inner.lock().await;
        let keys: Vec<u64> = inner.log.range(start..).map(|(k, _)| *k).collect();
        for k in keys {
            inner.log.remove(&k);
        }
        Ok(())
    }

    async fn purge(&mut self, log_id: LogIdOf<C>) -> Result<(), io::Error> {
        let mut inner = self.inner.lock().await;
        inner.last_purged_log_id = Some(log_id.clone());
        let keys: Vec<u64> = inner
            .log
            .range(..=log_id.index())
            .map(|(k, _)| *k)
            .collect();
        for k in keys {
            inner.log.remove(&k);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// State machine
// ---------------------------------------------------------------------------

/// Replicated application state: per-stream sequence counters and the
/// applied-entry count. Phase B2 replays committed appends into the
/// stream's FileStore instead of keeping them here.
#[derive(Serialize, Deserialize, Debug, Default, Clone)]
pub struct SmData {
    /// stream name -> last assigned sequence.
    pub stream_seqs: BTreeMap<String, u64>,
    /// Number of applied normal entries (test observability).
    pub applied_count: u64,
}

#[derive(Debug)]
pub struct StoredSnapshot<C: RaftTypeConfig> {
    pub meta: SnapshotMetaOf<C>,
    pub data: Vec<u8>,
}

#[derive(Debug)]
pub struct StateMachineStoreInner<C: RaftTypeConfig> {
    pub last_applied_log: Option<LogIdOf<C>>,
    pub last_membership: StoredMembershipOf<C>,
    pub sm: SmData,
    pub current_snapshot: Option<StoredSnapshot<C>>,
    /// Business hook: when set, committed appends go through it (the JS
    /// engine appends to the stream's FileStore and pumps consumers)
    /// instead of the built-in in-memory counters.
    pub hook: Option<ApplyHook>,
}

/// Applied-entry hook: takes one committed request, returns its response
/// (the stream sequence assigned by the local store). Every replica runs
/// it in commit order, so stores converge identically.
#[derive(Clone)]
pub struct ApplyHook(Arc<dyn Fn(&JsRequest) -> JsResponse + Send + Sync>);

impl ApplyHook {
    pub fn new<F>(f: F) -> Self
    where
        F: Fn(&JsRequest) -> JsResponse + Send + Sync + 'static,
    {
        Self(Arc::new(f))
    }
    pub fn call(&self, req: &JsRequest) -> JsResponse {
        (self.0)(req)
    }
}

impl std::fmt::Debug for ApplyHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApplyHook(..)")
    }
}

impl<C: RaftTypeConfig> Default for StateMachineStoreInner<C> {
    fn default() -> Self {
        Self {
            last_applied_log: None,
            last_membership: StoredMembershipOf::<C>::default(),
            sm: SmData::default(),
            current_snapshot: None,
            hook: None,
        }
    }
}

/// Newtype over `Arc<Mutex<...>>` (orphan rules), cloneable so the app can
/// hold a read handle while raft applies entries.
#[derive(Clone, Debug)]
pub struct StateMachineStore<C: RaftTypeConfig>(Arc<Mutex<StateMachineStoreInner<C>>>);

impl<C: RaftTypeConfig> Default for StateMachineStore<C> {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(StateMachineStoreInner::default())))
    }
}

impl<C: RaftTypeConfig> StateMachineStore<C> {
    /// Snapshot of the replicated data for assertions/reads.
    pub async fn data(&self) -> SmData {
        self.0.lock().await.sm.clone()
    }
}

impl StateMachineStore<JsTypeConfig> {
    /// Install the business apply hook (before the group starts serving).
    pub async fn set_apply_hook(&self, hook: ApplyHook) {
        self.0.lock().await.hook = Some(hook);
    }
}

impl<C> RaftSnapshotBuilder<C> for StateMachineStore<C>
where
    C: RaftTypeConfig<
        D = JsRequest,
        R = JsResponse,
        Payload = EntryPayloadOf<C>,
        Entry = DefaultEntryOf<C>,
    >,
{
    type SnapshotData = Cursor<Vec<u8>>;

    async fn build_snapshot(&mut self) -> Result<SnapshotOf<C, Cursor<Vec<u8>>>, io::Error> {
        let mut inner = self.0.lock().await;
        let data = serde_json::to_vec(&inner.sm)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let meta = SnapshotMetaOf::<C> {
            last_log_id: inner.last_applied_log.clone(),
            last_membership: inner.last_membership.clone(),
        };
        inner.current_snapshot = Some(StoredSnapshot {
            meta: meta.clone(),
            data: data.clone(),
        });
        Ok(SnapshotOf::<C, Cursor<Vec<u8>>> {
            meta,
            snapshot: Cursor::new(data),
        })
    }
}

impl<C> RaftStateMachine<C> for StateMachineStore<C>
where
    C: RaftTypeConfig<
        D = JsRequest,
        R = JsResponse,
        Payload = EntryPayloadOf<C>,
        Entry = DefaultEntryOf<C>,
    >,
{
    type SnapshotData = Cursor<Vec<u8>>;
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogIdOf<C>>, StoredMembershipOf<C>), io::Error> {
        let inner = self.0.lock().await;
        Ok((
            inner.last_applied_log.clone(),
            inner.last_membership.clone(),
        ))
    }

    async fn apply<Strm>(&mut self, mut entries: Strm) -> Result<(), io::Error>
    where
        Strm: Stream<Item = Result<EntryResponder<C>, io::Error>> + Unpin + OptionalSend,
    {
        let mut inner = self.0.lock().await;
        while let Some((entry, responder)) = entries.try_next().await? {
            inner.last_applied_log = Some(entry.log_id().clone());
            let response = match &entry.payload {
                EntryPayload::Blank => JsResponse::default(),
                EntryPayload::Normal(req) => {
                    let resp = match &inner.hook {
                        // Business path: append to the stream's store.
                        Some(hook) => hook.call(req),
                        // Built-in path (tests without a store attached).
                        None => match req {
                            JsRequest::AppendMsg { stream, .. } => {
                                let next = {
                                    let seq =
                                        inner.sm.stream_seqs.entry(stream.clone()).or_insert(0);
                                    *seq += 1;
                                    *seq
                                };
                                JsResponse { seq: next }
                            }
                        },
                    };
                    inner.sm.applied_count += 1;
                    resp
                }
                EntryPayload::Membership(mem) => {
                    inner.last_membership =
                        StoredMembershipOf::<C>::new(Some(entry.log_id().clone()), mem.clone());
                    JsResponse::default()
                }
            };
            if let Some(responder) = responder {
                responder.send(response);
            }
        }
        Ok(())
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMetaOf<C>,
        snapshot: Self::SnapshotData,
    ) -> Result<(), io::Error> {
        let sm: SmData = serde_json::from_slice(snapshot.into_inner().as_slice())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mut inner = self.0.lock().await;
        inner.last_applied_log = meta.last_log_id.clone();
        inner.last_membership = meta.last_membership.clone();
        inner.sm = sm;
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<SnapshotOf<C, Self::SnapshotData>>, io::Error> {
        let inner = self.0.lock().await;
        Ok(inner
            .current_snapshot
            .as_ref()
            .map(|s| SnapshotOf::<C, Cursor<Vec<u8>>> {
                meta: s.meta.clone(),
                snapshot: Cursor::new(s.data.clone()),
            }))
    }
}

// ---------------------------------------------------------------------------
// In-process transport (B1). B2 replaces this with NATS-subject RPCs.
// ---------------------------------------------------------------------------

pub type RaftRegistry = Arc<std::sync::RwLock<BTreeMap<NodeId, JsRaft>>>;

#[derive(Clone)]
pub struct MemNetworkFactory {
    pub registry: RaftRegistry,
}

impl RaftNetworkFactory<JsTypeConfig> for MemNetworkFactory {
    type Network = MemNetwork;

    async fn new_client(&mut self, target: NodeId, _node: &BasicNode) -> Self::Network {
        MemNetwork {
            target,
            registry: self.registry.clone(),
        }
    }
}

pub struct MemNetwork {
    target: NodeId,
    registry: RaftRegistry,
}

impl MemNetwork {
    /// Look up the target raft instance; missing peers surface as
    /// `Unreachable` (openraft backs off and retries, exactly like a
    /// refused connection would).
    fn peer(&self) -> Result<JsRaft, Unreachable<JsTypeConfig>> {
        self.registry
            .read()
            .unwrap()
            .get(&self.target)
            .cloned()
            .ok_or_else(|| {
                Unreachable::from_string(format!("no raft node {} in registry", self.target))
            })
    }
}

impl RaftNetworkV2<JsTypeConfig> for MemNetwork {
    type SnapshotData = Cursor<Vec<u8>>;

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<JsTypeConfig>,
        _option: RPCOption,
    ) -> Result<AppendResult<JsTypeConfig>, RPCError<JsTypeConfig>> {
        let raft = self.peer().map_err(RPCError::Unreachable)?;
        raft.append_entries(rpc)
            .await
            .map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<JsTypeConfig>,
        _option: RPCOption,
    ) -> Result<VoteResponse<JsTypeConfig>, RPCError<JsTypeConfig>> {
        let raft = self.peer().map_err(RPCError::Unreachable)?;
        raft.vote(rpc)
            .await
            .map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))
    }

    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<JsTypeConfig>,
        _option: RPCOption,
    ) -> Result<VoteResponse<JsTypeConfig>, RPCError<JsTypeConfig>> {
        let raft = self.peer().map_err(RPCError::Unreachable)?;
        raft.pre_vote(rpc)
            .await
            .map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))
    }

    async fn full_snapshot(
        &mut self,
        vote: VoteOf<JsTypeConfig>,
        snapshot: SnapshotOf<JsTypeConfig, Self::SnapshotData>,
        cancel: impl std::future::Future<Output = ReplicationClosed> + OptionalSend + 'static,
        _option: RPCOption,
    ) -> Result<SnapshotResponse<JsTypeConfig>, StreamingError<JsTypeConfig>> {
        let raft = self.peer().map_err(StreamingError::Unreachable)?;
        tokio::pin!(cancel);
        tokio::select! {
            closed = &mut cancel => Err(StreamingError::Closed(closed)),
            res = raft.install_full_snapshot(vote, snapshot) => res
                .map_err(|f| StreamingError::Unreachable(Unreachable::from_string(f))),
        }
    }

    async fn transfer_leader(
        &mut self,
        rpc: TransferLeaderRequest<JsTypeConfig>,
        _option: RPCOption,
    ) -> Result<TransferLeaderResponse<JsTypeConfig>, RPCError<JsTypeConfig>> {
        let raft = self.peer().map_err(RPCError::Unreachable)?;
        raft.handle_transfer_leader(rpc)
            .await
            .map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))
    }
}

// ---------------------------------------------------------------------------
// Cluster bootstrap helpers (used by tests now, by the JS engine in B2)
// ---------------------------------------------------------------------------

/// One raft node plus the handles the application needs.
pub struct RaftNode {
    pub id: NodeId,
    pub raft: JsRaft,
    pub sm: StateMachineStore<JsTypeConfig>,
}

/// Spawn `n` in-process raft nodes wired through a shared registry. The
/// caller initializes membership on one node (see [`init_membership`]).
pub async fn spawn_mem_cluster(n: u64) -> (RaftRegistry, Vec<RaftNode>) {
    let registry: RaftRegistry = Arc::new(std::sync::RwLock::new(BTreeMap::new()));
    let mut nodes = Vec::new();
    for id in 1..=n {
        let config = Arc::new(test_config().validate().unwrap());
        let sm = StateMachineStore::<JsTypeConfig>::default();
        let raft = openraft::Raft::new(
            id,
            config,
            MemNetworkFactory {
                registry: registry.clone(),
            },
            LogStore::<JsTypeConfig>::default(),
            sm.clone(),
        )
        .await
        .expect("raft node construction");
        registry.write().unwrap().insert(id, raft.clone());
        nodes.push(RaftNode { id, raft, sm });
    }
    (registry, nodes)
}

/// Spawn one raft node whose RPCs travel over the server's NATS fabric
/// (routes/leaves). The caller registers it with [`register_raft_node`]
/// so inbound RPC subjects are advertised and dispatched.
pub async fn spawn_raft_node(
    server: Arc<Server>,
    group: String,
    node_id: NodeId,
    config: openraft::Config,
) -> RaftNode {
    let config = Arc::new(config.validate().unwrap());
    let sm = StateMachineStore::<JsTypeConfig>::default();
    let network = NatsNetworkFactory {
        server,
        group,
        node_id,
    };
    let raft = openraft::Raft::new(
        node_id,
        config,
        network,
        LogStore::<JsTypeConfig>::default(),
        sm.clone(),
    )
    .await
    .expect("raft node construction");
    RaftNode {
        id: node_id,
        raft,
        sm,
    }
}

/// Initialize a single-group membership (all voters known up front).
pub async fn init_membership(
    raft: &JsRaft,
    members: BTreeSet<NodeId>,
) -> Result<(), RaftError<JsTypeConfig, openraft::error::InitializeError<JsTypeConfig>>> {
    let m: BTreeMap<NodeId, BasicNode> = members
        .into_iter()
        .map(|id| (id, BasicNode::default()))
        .collect();
    raft.initialize(m).await
}

/// One replicated-stream raft group as tracked by the JS engine: the raft
/// handle, its state machine, the deterministic member list, and a cached
/// leader id (0 = unknown) refreshed by [`spawn_leader_watcher`].
pub struct RaftGroupHandle {
    pub group: String,
    pub node_id: NodeId,
    pub members: Vec<NodeId>,
    pub raft: JsRaft,
    #[allow(dead_code)] // read by the JS engine for INFO/diagnostics
    pub sm: StateMachineStore<JsTypeConfig>,
    pub leader: std::sync::atomic::AtomicU64,
}

impl RaftGroupHandle {
    pub fn is_leader(&self) -> bool {
        self.leader.load(std::sync::atomic::Ordering::Relaxed) == self.node_id
    }

    pub fn leader_id(&self) -> Option<NodeId> {
        match self.leader.load(std::sync::atomic::Ordering::Relaxed) {
            0 => None,
            l => Some(l),
        }
    }
}

/// Track the group's leader view in the background so the capture path can
/// answer "am I leader / who is" without touching openraft's watch API.
pub fn spawn_leader_watcher(h: &Arc<RaftGroupHandle>) {
    use openraft_rt::watch::WatchReceiver;
    let mut rx = h.raft.metrics();
    let weak = Arc::downgrade(h);
    tokio::spawn(async move {
        loop {
            let leader = {
                let m = rx.borrow_watched();
                m.current_leader.unwrap_or(0)
            };
            let Some(h) = weak.upgrade() else { break };
            h.leader.store(leader, std::sync::atomic::Ordering::Relaxed);
            if rx.changed().await.is_err() {
                break;
            }
        }
    });
}

/// Wait until some node reports a leader; returns its id. Uses the raft
/// `wait()` API with short slices across all nodes so any member's view
/// can unblock the wait.
pub async fn wait_leader(nodes: &[RaftNode], timeout: std::time::Duration) -> Option<NodeId> {
    wait_leader_inner(nodes, None, timeout).await
}

/// Like [`wait_leader`] but ignores a specific node (failover: wait for a
/// NEW leader different from `exclude`).
pub async fn wait_new_leader(
    nodes: &[&RaftNode],
    exclude: NodeId,
    timeout: std::time::Duration,
) -> Option<NodeId> {
    wait_leader_inner_ref(nodes, Some(exclude), timeout).await
}

async fn wait_leader_inner(
    nodes: &[RaftNode],
    exclude: Option<NodeId>,
    timeout: std::time::Duration,
) -> Option<NodeId> {
    let refs: Vec<&RaftNode> = nodes.iter().collect();
    wait_leader_inner_ref(&refs, exclude, timeout).await
}

async fn wait_leader_inner_ref(
    nodes: &[&RaftNode],
    exclude: Option<NodeId>,
    timeout: std::time::Duration,
) -> Option<NodeId> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        for n in nodes {
            if Some(n.id) == exclude {
                continue;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let slice = remaining.min(std::time::Duration::from_millis(250));
            // leader_with_quorum_acked: THIS node is the leader AND a
            // quorum has acknowledged its heartbeats (lease established)
            // — a plain current_leader check races the transient
            // leadership initialize() grants before the real election.
            if n.raft
                .wait(Some(slice))
                .leader_with_quorum_acked(None, "leader")
                .await
                .is_ok()
            {
                return Some(n.id);
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
    }
}

// ---------------------------------------------------------------------------
// NATS-subject transport (Phase B2a)
//
// Raft RPCs ride the existing cluster fabric as internal messages:
//   request:  $RNS.RAFT.<group>.<node>.req   (reply-to = resp subject)
//   response: $RNS.RAFT.<group>.<node>.resp.<corr>
// Each registered raft node advertises both subjects as cluster interest
// (RS+ to routes, LS+ to leaves), so requests/responses route through the
// normal path and are intercepted at every ingress. Same-node RPCs take a
// local shortcut but still round-trip through serde so both paths stay
// wire-identical.
// ---------------------------------------------------------------------------

/// Internal subject prefix for all raft transport traffic. Never captured
/// by streams, never forwarded across gateways.
pub const RAFT_PREFIX: &str = "$RNS.RAFT.";

/// `AppendResult` does not implement serde (openraft leaves the wire format
/// to the application), so replies travel in this serializable form — the
/// openraft examples' `AppendReply` verbatim: it preserves the accepted log
/// id and the conflict hint so the leader's backoff/binary-search behavior
/// is identical to the in-process transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound = "")]
pub enum AppendReply<C>
where
    C: RaftTypeConfig,
{
    /// The follower accepted the entries up to this log id.
    Accepted(Option<LogIdOf<C>>),
    /// The follower's log does not hold the request's `prev_log_id`.
    Conflict {
        log_id: LogIdOf<C>,
        hint: Option<Vec<LogIdOf<C>>>,
    },
    /// The follower has a higher vote than the leader.
    HigherVote(VoteOf<C>),
}

impl<C> From<AppendResult<C>> for AppendReply<C>
where
    C: RaftTypeConfig,
{
    fn from(result: AppendResult<C>) -> Self {
        match result {
            Ok(log_id) => AppendReply::Accepted(log_id),
            Err(AppendError::Conflict { log_id, hint }) => AppendReply::Conflict {
                log_id,
                hint: hint.map(|hint| hint.log_ids),
            },
            Err(AppendError::HigherVote(vote)) => AppendReply::HigherVote(vote),
        }
    }
}

impl<C> From<AppendReply<C>> for AppendResult<C>
where
    C: RaftTypeConfig,
{
    fn from(reply: AppendReply<C>) -> Self {
        match reply {
            AppendReply::Accepted(log_id) => Ok(log_id),
            AppendReply::Conflict { log_id, hint } => Err(AppendError::Conflict {
                log_id,
                hint: hint.map(ConflictHint::new),
            }),
            AppendReply::HigherVote(vote) => Err(AppendError::HigherVote(vote)),
        }
    }
}

pub fn raft_req_subject(group: &str, node: NodeId) -> String {
    format!("{}{}.{}.req", RAFT_PREFIX, group, node)
}

pub fn raft_resp_wildcard(group: &str, node: NodeId) -> String {
    format!("{}{}.{}.resp.>", RAFT_PREFIX, group, node)
}

pub fn raft_resp_subject(group: &str, node: NodeId, corr: u64) -> String {
    format!("{}{}.{}.resp.{}", RAFT_PREFIX, group, node, corr)
}

/// A local raft node that can receive dispatched RPCs. Server-side
/// interception stays transport-agnostic through this trait (keeps
/// openraft generics out of server.rs).
pub trait RaftEndpoint: Send + Sync {
    /// Handle one inbound RPC envelope; the implementation must arrange
    /// for the response bytes to reach `reply` (via
    /// `Server::route_raft_reply`) when present.
    fn dispatch(&self, reply: Option<String>, payload: Vec<u8>);
}

/// Endpoint bridging NATS-subject RPCs to a local openraft instance.
pub struct JsRaftEndpoint {
    raft: JsRaft,
    server: std::sync::Weak<Server>,
}

impl RaftEndpoint for JsRaftEndpoint {
    fn dispatch(&self, reply: Option<String>, payload: Vec<u8>) {
        let Some(server) = self.server.upgrade() else {
            return;
        };
        let raft = self.raft.clone();
        tokio::spawn(async move {
            let resp = handle_rpc_envelope(&raft, &payload).await;
            if let (Some(reply), Some(resp)) = (reply, resp) {
                server.route_raft_reply(&reply, &resp);
            }
        });
    }
}

/// Decode one RPC envelope, invoke the local raft instance, and encode the
/// response. Snapshot RPCs travel as (vote, meta, bytes) — the Snapshot
/// struct itself is not serde (the openraft HTTP example does the same).
async fn handle_rpc_envelope(raft: &JsRaft, payload: &[u8]) -> Option<Vec<u8>> {
    let env = serde_json::from_slice::<serde_json::Value>(payload).ok()?;
    let kind = env.get("kind").and_then(|k| k.as_str())?;
    let p = env.get("payload").cloned()?;
    match kind {
        "append_entries" => {
            let rpc: AppendEntriesRequest<JsTypeConfig> = serde_json::from_value(p).ok()?;
            // AppendResult isn't serde; travel as AppendReply.
            let wire = raft.append_entries(rpc).await.map(AppendReply::from);
            serde_json::to_vec(&wire).ok()
        }
        "vote" => {
            let rpc: VoteRequest<JsTypeConfig> = serde_json::from_value(p).ok()?;
            serde_json::to_vec(&raft.vote(rpc).await).ok()
        }
        "pre_vote" => {
            let rpc: VoteRequest<JsTypeConfig> = serde_json::from_value(p).ok()?;
            serde_json::to_vec(&raft.pre_vote(rpc).await).ok()
        }
        "transfer_leader" => {
            let rpc: TransferLeaderRequest<JsTypeConfig> = serde_json::from_value(p).ok()?;
            serde_json::to_vec(&raft.handle_transfer_leader(rpc).await).ok()
        }
        "snapshot" => {
            let vote: VoteOf<JsTypeConfig> = serde_json::from_value(p.get("vote")?.clone()).ok()?;
            let meta: SnapshotMetaOf<JsTypeConfig> =
                serde_json::from_value(p.get("meta")?.clone()).ok()?;
            let data: Vec<u8> = serde_json::from_value(p.get("data")?.clone()).ok()?;
            let snap = SnapshotOf::<JsTypeConfig, Cursor<Vec<u8>>> {
                meta,
                snapshot: Cursor::new(data),
            };
            let r: Result<SnapshotResponse<JsTypeConfig>, RaftError<JsTypeConfig>> = raft
                .install_full_snapshot(vote, snap)
                .await
                .map_err(RaftError::Fatal);
            serde_json::to_vec(&r).ok()
        }
        _ => None,
    }
}

/// Register a raft node on this server: installs the dispatch endpoint and
/// advertises its request/response subjects as cluster interest.
pub fn register_raft_node(
    server: &Arc<Server>,
    group: &str,
    node_id: NodeId,
    raft: JsRaft,
) -> Arc<JsRaftEndpoint> {
    let ep = Arc::new(JsRaftEndpoint {
        raft,
        server: Arc::downgrade(server),
    });
    server.register_raft_endpoint(group, node_id, Arc::clone(&ep) as Arc<dyn RaftEndpoint>);
    ep
}

/// Network factory routing raft RPCs over the server's NATS fabric.
#[derive(Clone)]
pub struct NatsNetworkFactory {
    pub server: Arc<Server>,
    pub group: String,
    pub node_id: NodeId,
}

impl RaftNetworkFactory<JsTypeConfig> for NatsNetworkFactory {
    type Network = NatsNetwork;

    async fn new_client(&mut self, target: NodeId, _node: &BasicNode) -> Self::Network {
        NatsNetwork {
            server: self.server.clone(),
            group: self.group.clone(),
            from: self.node_id,
            target,
        }
    }
}

pub struct NatsNetwork {
    server: Arc<Server>,
    group: String,
    from: NodeId,
    target: NodeId,
}

/// PROCESS-WIDE correlation counter. openraft creates a fresh network
/// client per replication stream, so a per-client counter would repeat
/// correlation ids across concurrent RPCs of the same node — reply
/// subjects would collide and responses cross (observed as openraft
/// debug_asserts firing during leader failover). A global counter makes
/// every reply subject unique for the process lifetime.
static CORR_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl NatsNetwork {
    fn next_reply(&self) -> String {
        let corr = CORR_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        raft_resp_subject(&self.group, self.from, corr)
    }

    /// Send one RPC envelope and await the correlated response.
    async fn request<Req, Resp>(
        &self,
        kind: &str,
        req: &Req,
        option: &RPCOption,
    ) -> Result<Resp, RPCError<JsTypeConfig>>
    where
        Req: Serialize,
        Resp: serde::de::DeserializeOwned,
    {
        let reply = self.next_reply();
        let env = serde_json::json!({ "kind": kind, "payload": req });
        let bytes =
            serde_json::to_vec(&env).map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))?;

        let (tx, rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
        self.server.register_raft_pending(&reply, tx);

        // Local shortcut when the target lives on this server; otherwise
        // route over the fabric (peers advertise the req subject).
        if let Some(ep) = self.server.local_raft_endpoint(&self.group, self.target) {
            ep.dispatch(Some(reply.clone()), bytes);
        } else {
            let req_subj = raft_req_subject(&self.group, self.target);
            self.server.deliver_internal(
                crate::opts::GLOBAL_ACCOUNT,
                &req_subj,
                Some(&reply),
                None,
                &bytes,
            );
        }

        let ttl = option.soft_ttl().max(std::time::Duration::from_millis(50));
        match tokio::time::timeout(ttl, rx).await {
            Ok(Ok(resp_bytes)) => serde_json::from_slice(&resp_bytes)
                .map_err(|e| RPCError::Network(openraft::errors::NetworkError::new(&e))),
            Ok(Err(_)) => Err(RPCError::Unreachable(Unreachable::from_string(
                "raft rpc response channel closed",
            ))),
            Err(_) => {
                self.server.remove_raft_pending(&reply);
                Err(RPCError::Unreachable(Unreachable::from_string(format!(
                    "raft rpc {} to node {} timed out",
                    kind, self.target
                ))))
            }
        }
    }
}

impl RaftNetworkV2<JsTypeConfig> for NatsNetwork {
    type SnapshotData = Cursor<Vec<u8>>;

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<JsTypeConfig>,
        option: RPCOption,
    ) -> Result<AppendResult<JsTypeConfig>, RPCError<JsTypeConfig>> {
        let resp: Result<AppendReply<JsTypeConfig>, RaftError<JsTypeConfig>> =
            self.request("append_entries", &rpc, &option).await?;
        match resp {
            Ok(reply) => Ok(reply.into()),
            Err(e) => Err(RPCError::Unreachable(Unreachable::new(&e))),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<JsTypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<JsTypeConfig>, RPCError<JsTypeConfig>> {
        let resp: Result<VoteResponse<JsTypeConfig>, RaftError<JsTypeConfig>> =
            self.request("vote", &rpc, &option).await?;
        resp.map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))
    }

    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<JsTypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<JsTypeConfig>, RPCError<JsTypeConfig>> {
        let resp: Result<VoteResponse<JsTypeConfig>, RaftError<JsTypeConfig>> =
            self.request("pre_vote", &rpc, &option).await?;
        resp.map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))
    }

    async fn full_snapshot(
        &mut self,
        vote: VoteOf<JsTypeConfig>,
        snapshot: SnapshotOf<JsTypeConfig, Self::SnapshotData>,
        cancel: impl std::future::Future<Output = ReplicationClosed> + OptionalSend + 'static,
        option: RPCOption,
    ) -> Result<SnapshotResponse<JsTypeConfig>, StreamingError<JsTypeConfig>> {
        // Snapshot travels as (vote, meta, bytes) — the Snapshot struct
        // itself is not serde (same encoding as the openraft HTTP example).
        let req = serde_json::json!({
            "vote": vote,
            "meta": snapshot.meta,
            "data": snapshot.snapshot.into_inner(),
        });
        tokio::pin!(cancel);
        let fut = async {
            let resp: Result<SnapshotResponse<JsTypeConfig>, RaftError<JsTypeConfig>> =
                self.request("snapshot", &req, &option).await?;
            resp.map_err(|e| StreamingError::Unreachable(Unreachable::new(&e)))
        };
        tokio::select! {
            closed = &mut cancel => Err(StreamingError::Closed(closed)),
            res = fut => res,
        }
    }

    async fn transfer_leader(
        &mut self,
        rpc: TransferLeaderRequest<JsTypeConfig>,
        option: RPCOption,
    ) -> Result<TransferLeaderResponse<JsTypeConfig>, RPCError<JsTypeConfig>> {
        let resp: Result<TransferLeaderResponse<JsTypeConfig>, RaftError<JsTypeConfig>> =
            self.request("transfer_leader", &rpc, &option).await?;
        resp.map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn append_req(stream: &str, body: &[u8]) -> JsRequest {
        JsRequest::AppendMsg {
            stream: stream.to_string(),
            subject: format!("{}.x", stream),
            hdrs: Vec::new(),
            body: body.to_vec(),
            ts_ns: 1,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn elects_leader_and_replicates_writes() {
        let (_reg, nodes) = spawn_mem_cluster(3).await;
        init_membership(&nodes[0].raft, BTreeSet::from([1, 2, 3]))
            .await
            .unwrap();

        let leader_id = wait_leader(&nodes, std::time::Duration::from_secs(10))
            .await
            .expect("no leader elected");
        let leader = nodes.iter().find(|n| n.id == leader_id).unwrap();

        // Three committed writes get consecutive sequences.
        for i in 1..=3u64 {
            let resp = leader
                .raft
                .client_write(append_req("s1", format!("m{}", i).as_bytes()))
                .await
                .expect("client_write on leader");
            assert_eq!(resp.data.seq, i, "sequence must advance per commit");
        }

        // Every replica converges to the same applied state.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let counts: Vec<u64> = futures::future::join_all(
                nodes
                    .iter()
                    .map(|n| async { n.sm.data().await.applied_count }),
            )
            .await;
            if counts.iter().all(|c| *c == 3) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "replicas did not converge: {:?}",
                counts
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        for n in &nodes {
            let d = n.sm.data().await;
            assert_eq!(d.stream_seqs.get("s1"), Some(&3));
        }

        for n in &nodes {
            n.raft.shutdown().await.ok();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn follower_rejects_writes() {
        let (_reg, nodes) = spawn_mem_cluster(3).await;
        init_membership(&nodes[0].raft, BTreeSet::from([1, 2, 3]))
            .await
            .unwrap();
        let leader_id = wait_leader(&nodes, std::time::Duration::from_secs(10))
            .await
            .expect("no leader elected");
        let follower = nodes.iter().find(|n| n.id != leader_id).unwrap();

        let err = follower
            .raft
            .client_write(append_req("s1", b"nope"))
            .await
            .expect_err("followers must reject writes");
        // The error must point clients at the current leader.
        let rendered = format!("{:?}", err);
        assert!(
            rendered.contains("ForwardToLeader") || rendered.contains("NotLeader"),
            "unexpected rejection: {}",
            rendered
        );
        for n in &nodes {
            n.raft.shutdown().await.ok();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn leader_failover_keeps_replicating() {
        // Kill the first leader; a new one must emerge and keep the
        // sequence space monotonic (the core Raft promise Phase B relies on).
        let (_reg, nodes) = spawn_mem_cluster(3).await;
        init_membership(&nodes[0].raft, BTreeSet::from([1, 2, 3]))
            .await
            .unwrap();
        let l1 = wait_leader(&nodes, std::time::Duration::from_secs(10))
            .await
            .expect("leader 1");
        {
            let leader = nodes.iter().find(|n| n.id == l1).unwrap();
            leader
                .raft
                .client_write(append_req("s2", b"before"))
                .await
                .unwrap();
            leader.raft.shutdown().await.ok();
        }
        let survivors: Vec<&RaftNode> = nodes.iter().filter(|n| n.id != l1).collect();
        let l2 = wait_new_leader(&survivors, l1, std::time::Duration::from_secs(15))
            .await
            .expect("no failover leader elected");
        let leader2 = survivors.iter().find(|n| n.id == l2).unwrap();
        let resp = leader2
            .raft
            .client_write(append_req("s2", b"after"))
            .await
            .expect("write on new leader");
        assert!(resp.data.seq >= 2, "sequence must not rewind: {:?}", resp);
        for n in &survivors {
            n.raft.shutdown().await.ok();
        }
    }
}
