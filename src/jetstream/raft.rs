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
    AppendEntriesRequest, AppendResult, SnapshotResponse, TransferLeaderRequest,
    TransferLeaderResponse, VoteRequest, VoteResponse,
};
use openraft::storage::{
    EntryResponder, IOFlushed, RaftLogReader, RaftLogStorage, RaftSnapshotBuilder, RaftStateMachine,
};
use openraft::{BasicNode, EntryPayload, LogState, OptionalSend, RaftTypeConfig};
use serde::{Deserialize, Serialize};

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
}

impl<C: RaftTypeConfig> Default for StateMachineStoreInner<C> {
    fn default() -> Self {
        Self {
            last_applied_log: None,
            last_membership: StoredMembershipOf::<C>::default(),
            sm: SmData::default(),
            current_snapshot: None,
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
                EntryPayload::Normal(req) => match req {
                    JsRequest::AppendMsg { stream, .. } => {
                        let next = {
                            let seq = inner.sm.stream_seqs.entry(stream.clone()).or_insert(0);
                            *seq += 1;
                            *seq
                        };
                        inner.sm.applied_count += 1;
                        JsResponse { seq: next }
                    }
                },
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
