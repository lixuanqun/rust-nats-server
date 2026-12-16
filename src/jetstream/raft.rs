//! Raft consensus for replicated JetStream streams (Phase B1).
//!
//! This module integrates `openraft` 0.10 with the JetStream engine:
//!
//! * [`JsTypeConfig`] — the raft type configuration. The replicated request
//!   ([`JsRequest`]) is a stream message append; the response carries the
//!   assigned stream sequence.
//! * [`LogStore`] — raft log: in-memory by default, or durable via
//!   [`LogStore::persistent`] (append-only CRC-framed journal replayed on
//!   restart, compacted on purge; votes are fsynced for safety).
//! * [`StateMachineStore`] — applies committed appends, assigning strictly
//!   ordered per-stream sequence numbers on EVERY replica (that identical
//!   ordering is the point of replication). With a directory attached it
//!   persists `sm.json` (last applied + membership + counters) after every
//!   apply batch and `snapshot.json` on snapshot build/install, so a
//!   restart resumes without re-applying committed entries.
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
use std::io::{self, Cursor, Write as _};
use std::ops::RangeBounds;
use std::path::{Path, PathBuf};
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
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::jetstream::store::crc32;
use crate::server::Server;

// ---------------------------------------------------------------------------
// Type configuration
// ---------------------------------------------------------------------------

/// One replicated stream operation. Phase B2 wraps every captured stream
/// message (on the group's leader) into `AppendMsg`; commit assigns the
/// sequence number identically on all replicas. B4 adds consumer
/// lifecycle ops so durable consumers exist on every replica and survive
/// restarts; the raw API body is replicated so every replica runs the
/// same deterministic create/validate path.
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
    CreateConsumer {
        stream: String,
        /// Resolved consumer name (ephemeral names are generated ONCE by
        /// the proposing node so all replicas agree).
        name: String,
        path_filter: Option<String>,
        legacy_durable: Option<String>,
        /// Raw CONSUMER.CREATE request payload.
        body: Vec<u8>,
    },
    DeleteConsumer {
        stream: String,
        name: String,
    },
    /// A settled ack (+ACK/+TERM/empty) for one in-flight message (B5).
    /// Replicated so EVERY member clears the pending entry: a message
    /// delivered by node A and acked on node B must not be redelivered
    /// by A when its ack_wait expires. NAK/WPI stay node-local (they
    /// only affect redelivery timing on the delivering member).
    ConsumerAck {
        stream: String,
        consumer: String,
        sseq: u64,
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
            JsRequest::CreateConsumer { stream, name, .. } => {
                write!(f, "CreateConsumer({}/{})", stream, name)
            }
            JsRequest::DeleteConsumer { stream, name } => {
                write!(f, "DeleteConsumer({}/{})", stream, name)
            }
            JsRequest::ConsumerAck {
                stream,
                consumer,
                sseq,
            } => {
                write!(f, "ConsumerAck({}/{}/{})", stream, consumer, sseq)
            }
        }
    }
}

/// Response to a committed [`JsRequest`].
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct JsResponse {
    /// Stream sequence assigned by the state machine (0 for non-appends).
    pub seq: u64,
    /// Rendered JsError JSON when the applied op failed (e.g. an invalid
    /// consumer config): the proposer relays it to the client. None on
    /// success; `#[serde(default)]` keeps old journal records readable.
    #[serde(default)]
    pub err: Option<String>,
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
    /// Durable write-ahead journal (None = pure in-memory store).
    journal: Option<Journal>,
}

impl<C: RaftTypeConfig> Default for LogStoreInner<C> {
    fn default() -> Self {
        Self {
            last_purged_log_id: None,
            log: BTreeMap::new(),
            committed: None,
            vote: None,
            journal: None,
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

// ---------------------------------------------------------------------------
// Durable journal (B3): append-only CRC-framed record file
// ---------------------------------------------------------------------------

/// Journal record kinds.
pub const J_ENTRY: u8 = 1;
pub const J_TRUNCATE: u8 = 2;
pub const J_PURGE: u8 = 3;
pub const J_VOTE: u8 = 4;
pub const J_COMMITTED: u8 = 5;

/// Append-only journal: every record is
/// `[u8 kind][u32 payload_len][payload][u32 crc32(kind||len||payload)]`
/// (little-endian, the stream store's CRC-32). Replay stops at the first
/// torn or corrupt record, so a crash mid-write only loses the tail —
/// everything before the last clean record boundary is intact.
#[derive(Debug)]
pub struct Journal {
    file: std::fs::File,
    path: PathBuf,
}

fn journal_record(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut rec = Vec::with_capacity(payload.len() + 9);
    rec.push(kind);
    rec.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    rec.extend_from_slice(payload);
    let crc = crc32(&rec);
    rec.extend_from_slice(&crc.to_le_bytes());
    rec
}

impl Journal {
    /// Open `<dir>/journal.log` (creating the directory), replaying every
    /// intact record through `replay` in write order.
    pub fn open(dir: &Path, mut replay: impl FnMut(u8, &[u8])) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("journal.log");
        if let Ok(data) = std::fs::read(&path) {
            let mut i = 0usize;
            while i + 5 <= data.len() {
                let kind = data[i];
                let len = u32::from_le_bytes(data[i + 1..i + 5].try_into().unwrap()) as usize;
                let end = i + 5 + len + 4;
                if end > data.len() {
                    break; // torn tail: partial length/payload
                }
                let crc = u32::from_le_bytes(data[end - 4..end].try_into().unwrap());
                if crc32(&data[i..end - 4]) != crc {
                    break; // corrupt tail: partial write landed
                }
                replay(kind, &data[i + 5..i + 5 + len]);
                i = end;
            }
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        Ok(Self { file, path })
    }

    /// Append one record; `sync` forces an fsync (votes: a lost vote could
    /// double-vote in the same term, breaking safety).
    fn append(&mut self, kind: u8, payload: &[u8], sync: bool) -> io::Result<()> {
        let rec = journal_record(kind, payload);
        self.file.write_all(&rec)?;
        self.file.flush()?;
        if sync {
            self.file.sync_all()?;
        }
        Ok(())
    }

    /// Rewrite the journal with exactly `records` (compaction after purge).
    fn compact(&mut self, records: &[(u8, Vec<u8>)]) -> io::Result<()> {
        let tmp = self.path.with_extension("tmp");
        {
            let mut f = std::fs::File::create(&tmp)?;
            for (kind, payload) in records {
                f.write_all(&journal_record(*kind, payload))?;
            }
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)?;
        self.file = std::fs::OpenOptions::new().append(true).open(&self.path)?;
        Ok(())
    }
}

fn json_io_err(e: serde_json::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

/// Atomic replace: write + fsync a temp file, then rename over the target.
fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

impl<C> LogStore<C>
where
    C: RaftTypeConfig,
    C::Entry: Clone + Serialize + DeserializeOwned,
    LogIdOf<C>: Clone + Serialize + DeserializeOwned,
    VoteOf<C>: Clone + Serialize + DeserializeOwned,
{
    /// Durable log store rooted at `dir`: replays the journal into the
    /// working set, then journals every mutation before acknowledging it
    /// to raft. `recovered` is true when the journal carried real state
    /// (vote, entries or a purge marker) — i.e. this node RESTARTED into an
    /// existing group and membership must NOT be re-initialized.
    pub fn persistent(dir: &Path) -> io::Result<(Self, bool)> {
        let mut inner = LogStoreInner::<C>::default();
        let journal = Journal::open(dir, |kind, payload| match kind {
            J_ENTRY => {
                if let Ok(e) = serde_json::from_slice::<C::Entry>(payload) {
                    inner.log.insert(e.index(), e);
                }
            }
            J_TRUNCATE => {
                if let Ok(id) = serde_json::from_slice::<Option<LogIdOf<C>>>(payload) {
                    let start = id.map(|i| i.index() + 1).unwrap_or(0);
                    let keys: Vec<u64> = inner.log.range(start..).map(|(k, _)| *k).collect();
                    for k in keys {
                        inner.log.remove(&k);
                    }
                }
            }
            J_PURGE => {
                if let Ok(id) = serde_json::from_slice::<LogIdOf<C>>(payload) {
                    inner.last_purged_log_id = Some(id.clone());
                    let keys: Vec<u64> = inner.log.range(..=id.index()).map(|(k, _)| *k).collect();
                    for k in keys {
                        inner.log.remove(&k);
                    }
                }
            }
            J_VOTE => {
                if let Ok(v) = serde_json::from_slice::<VoteOf<C>>(payload) {
                    inner.vote = Some(v);
                }
            }
            J_COMMITTED => {
                if let Ok(c) = serde_json::from_slice::<Option<LogIdOf<C>>>(payload) {
                    inner.committed = c;
                }
            }
            _ => {}
        })?;
        let recovered =
            inner.vote.is_some() || !inner.log.is_empty() || inner.last_purged_log_id.is_some();
        inner.journal = Some(journal);
        Ok((
            Self {
                inner: Arc::new(Mutex::new(inner)),
            },
            recovered,
        ))
    }

    /// Rewrite the journal down to the live records (purge compaction).
    fn compact(inner: &mut LogStoreInner<C>) -> io::Result<()> {
        let Some(j) = inner.journal.as_mut() else {
            return Ok(());
        };
        let mut records: Vec<(u8, Vec<u8>)> = Vec::new();
        if let Some(p) = &inner.last_purged_log_id {
            records.push((J_PURGE, serde_json::to_vec(p).map_err(json_io_err)?));
        }
        if let Some(v) = &inner.vote {
            records.push((J_VOTE, serde_json::to_vec(v).map_err(json_io_err)?));
        }
        records.push((
            J_COMMITTED,
            serde_json::to_vec(&inner.committed).map_err(json_io_err)?,
        ));
        for e in inner.log.values() {
            records.push((J_ENTRY, serde_json::to_vec(e).map_err(json_io_err)?));
        }
        j.compact(&records)
    }
}

impl<C> RaftLogStorage<C> for LogStore<C>
where
    C: RaftTypeConfig,
    C::Entry: Clone + Serialize + DeserializeOwned,
    LogIdOf<C>: Clone + Serialize + DeserializeOwned,
    VoteOf<C>: Clone + Serialize + DeserializeOwned,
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
        let mut inner = self.inner.lock().await;
        if let Some(j) = inner.journal.as_mut() {
            let bytes = serde_json::to_vec(vote).map_err(json_io_err)?;
            // Durability BEFORE the ack: raft relies on votes surviving
            // crashes to keep the one-vote-per-term guarantee.
            j.append(J_VOTE, &bytes, true)?;
        }
        inner.vote = Some(vote.clone());
        Ok(())
    }

    async fn save_committed(&mut self, committed: Option<LogIdOf<C>>) -> Result<(), io::Error> {
        let mut inner = self.inner.lock().await;
        if let Some(j) = inner.journal.as_mut() {
            let bytes = serde_json::to_vec(&committed).map_err(json_io_err)?;
            j.append(J_COMMITTED, &bytes, false)?;
        }
        inner.committed = committed;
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
        let entries: Vec<C::Entry> = entries.into_iter().collect();
        let mut inner = self.inner.lock().await;
        // Journal first: an entry acknowledged to raft must be on disk.
        if let Some(j) = inner.journal.as_mut() {
            for e in &entries {
                let bytes = serde_json::to_vec(e).map_err(json_io_err)?;
                j.append(J_ENTRY, &bytes, false)?;
            }
        }
        for entry in entries {
            inner.log.insert(entry.index(), entry);
        }
        callback.io_completed(Ok(()));
        Ok(())
    }

    async fn truncate_after(&mut self, last_log_id: Option<LogIdOf<C>>) -> Result<(), io::Error> {
        let start = last_log_id.as_ref().map(|id| id.index() + 1).unwrap_or(0);
        let mut inner = self.inner.lock().await;
        if let Some(j) = inner.journal.as_mut() {
            let bytes = serde_json::to_vec(&last_log_id).map_err(json_io_err)?;
            j.append(J_TRUNCATE, &bytes, false)?;
        }
        let keys: Vec<u64> = inner.log.range(start..).map(|(k, _)| *k).collect();
        for k in keys {
            inner.log.remove(&k);
        }
        Ok(())
    }

    async fn purge(&mut self, log_id: LogIdOf<C>) -> Result<(), io::Error> {
        let mut inner = self.inner.lock().await;
        if let Some(j) = inner.journal.as_mut() {
            let bytes = serde_json::to_vec(&log_id).map_err(json_io_err)?;
            j.append(J_PURGE, &bytes, false)?;
        }
        inner.last_purged_log_id = Some(log_id.clone());
        let keys: Vec<u64> = inner
            .log
            .range(..=log_id.index())
            .map(|(k, _)| *k)
            .collect();
        for k in keys {
            inner.log.remove(&k);
        }
        // Purge follows a snapshot: fold the journal down to live state so
        // replay stays bounded.
        Self::compact(&mut inner)?;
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
    /// Persistence directory (None = pure in-memory state machine).
    pub dir: Option<PathBuf>,
}

/// Applied-entry hook: takes the raft log index (for crash-replay
/// de-duplication in the stream store) and one committed request, returns
/// its response (the stream sequence assigned by the local store). Every
/// replica runs it in commit order, so stores converge identically.
type ApplyFn = Arc<dyn Fn(u64, &JsRequest) -> JsResponse + Send + Sync>;

#[derive(Clone)]
pub struct ApplyHook(ApplyFn);

impl ApplyHook {
    pub fn new<F>(f: F) -> Self
    where
        F: Fn(u64, &JsRequest) -> JsResponse + Send + Sync + 'static,
    {
        Self(Arc::new(f))
    }
    pub fn call(&self, index: u64, req: &JsRequest) -> JsResponse {
        (self.0)(index, req)
    }
}

impl std::fmt::Debug for ApplyHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApplyHook(..)")
    }
}

/// On-disk form of the applied state (`sm.json`): everything needed to
/// resume applying without re-running committed entries.
#[derive(Serialize, Deserialize)]
#[serde(bound(
    serialize = "LogIdOf<C>: Serialize, StoredMembershipOf<C>: Serialize",
    deserialize = "LogIdOf<C>: DeserializeOwned, StoredMembershipOf<C>: DeserializeOwned",
))]
struct SmStateFile<C: RaftTypeConfig> {
    last_applied_log: Option<LogIdOf<C>>,
    last_membership: StoredMembershipOf<C>,
    sm: SmData,
}

/// On-disk form of the latest snapshot (`snapshot.json`).
#[derive(Serialize, Deserialize)]
#[serde(bound(
    serialize = "SnapshotMetaOf<C>: Serialize",
    deserialize = "SnapshotMetaOf<C>: DeserializeOwned",
))]
struct SnapshotFile<C: RaftTypeConfig> {
    meta: SnapshotMetaOf<C>,
    data: Vec<u8>,
}

fn persist_sm_state<C>(inner: &StateMachineStoreInner<C>) -> io::Result<()>
where
    C: RaftTypeConfig,
    LogIdOf<C>: Clone + Serialize,
    StoredMembershipOf<C>: Clone + Serialize,
{
    let Some(dir) = &inner.dir else {
        return Ok(());
    };
    let st = SmStateFile::<C> {
        last_applied_log: inner.last_applied_log.clone(),
        last_membership: inner.last_membership.clone(),
        sm: inner.sm.clone(),
    };
    atomic_write(
        &dir.join("sm.json"),
        &serde_json::to_vec(&st).map_err(json_io_err)?,
    )
}

fn persist_snapshot_file<C>(inner: &StateMachineStoreInner<C>) -> io::Result<()>
where
    C: RaftTypeConfig,
    SnapshotMetaOf<C>: Clone + Serialize,
{
    let (Some(dir), Some(snap)) = (&inner.dir, &inner.current_snapshot) else {
        return Ok(());
    };
    let sf = SnapshotFile::<C> {
        meta: snap.meta.clone(),
        data: snap.data.clone(),
    };
    atomic_write(
        &dir.join("snapshot.json"),
        &serde_json::to_vec(&sf).map_err(json_io_err)?,
    )
}

impl<C: RaftTypeConfig> Default for StateMachineStoreInner<C> {
    fn default() -> Self {
        Self {
            last_applied_log: None,
            last_membership: StoredMembershipOf::<C>::default(),
            sm: SmData::default(),
            current_snapshot: None,
            hook: None,
            dir: None,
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

    /// Durable state machine rooted at `dir`: resumes from `sm.json`
    /// (last applied + membership + counters) and `snapshot.json` when
    /// present. A missing/corrupt `sm.json` degrades to full journal
    /// replay, which the stream store's raft-index marker de-duplicates.
    pub fn persistent(dir: &Path) -> io::Result<Self>
    where
        C: RaftTypeConfig<D = JsRequest, R = JsResponse>,
        LogIdOf<C>: Clone + Serialize + DeserializeOwned,
        StoredMembershipOf<C>: Clone + Serialize + DeserializeOwned,
        SnapshotMetaOf<C>: Clone + Serialize + DeserializeOwned,
    {
        std::fs::create_dir_all(dir)?;
        let mut inner = StateMachineStoreInner::<C> {
            dir: Some(dir.to_path_buf()),
            ..Default::default()
        };
        if let Ok(b) = std::fs::read(dir.join("sm.json")) {
            match serde_json::from_slice::<SmStateFile<C>>(&b) {
                Ok(st) => {
                    inner.last_applied_log = st.last_applied_log;
                    inner.last_membership = st.last_membership;
                    inner.sm = st.sm;
                }
                Err(e) => {
                    tracing::error!("corrupt sm.json in {}: {} (replaying)", dir.display(), e)
                }
            }
        }
        if let Ok(b) = std::fs::read(dir.join("snapshot.json")) {
            if let Ok(sf) = serde_json::from_slice::<SnapshotFile<C>>(&b) {
                inner.current_snapshot = Some(StoredSnapshot {
                    meta: sf.meta,
                    data: sf.data,
                });
            }
        }
        Ok(Self(Arc::new(Mutex::new(inner))))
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
    SnapshotMetaOf<C>: Clone + Serialize,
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
        persist_snapshot_file(&inner)?;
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
    LogIdOf<C>: Clone + Serialize,
    StoredMembershipOf<C>: Clone + Serialize,
    SnapshotMetaOf<C>: Clone + Serialize + DeserializeOwned,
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
                        // Business path: append to the stream's store
                        // (de-duplicated by the raft log index so crash
                        // replay cannot append twice).
                        Some(hook) => hook.call(entry.log_id().index, req),
                        // Built-in path (tests without a store attached).
                        None => match req {
                            JsRequest::AppendMsg { stream, .. } => {
                                let next = {
                                    let seq =
                                        inner.sm.stream_seqs.entry(stream.clone()).or_insert(0);
                                    *seq += 1;
                                    *seq
                                };
                                JsResponse {
                                    seq: next,
                                    err: None,
                                }
                            }
                            // Consumer ops need the business hook; the
                            // built-in path only counts them.
                            _ => JsResponse::default(),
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
        // Persist the applied watermark once per batch: on restart raft
        // resumes after it (best-effort — a lost sm.json only costs a
        // journal replay, which the stream markers de-duplicate).
        if let Err(e) = persist_sm_state::<C>(&inner) {
            tracing::error!("failed to persist raft sm state: {}", e);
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
        let bytes = snapshot.into_inner();
        let sm: SmData = serde_json::from_slice(bytes.as_slice())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mut inner = self.0.lock().await;
        inner.last_applied_log = meta.last_log_id.clone();
        inner.last_membership = meta.last_membership.clone();
        inner.sm = sm;
        inner.current_snapshot = Some(StoredSnapshot {
            meta: meta.clone(),
            data: bytes,
        });
        persist_sm_state::<C>(&inner)?;
        persist_snapshot_file(&inner)?;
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

/// Durable variant: the raft log journal, applied state (`sm.json`) and
/// snapshot live under `dir` (per group, per node). `recovered` is true
/// when the journal carried real state — the node RESTARTED into an
/// existing group, so membership must not be re-initialized.
pub async fn spawn_raft_node_persistent(
    server: Arc<Server>,
    group: String,
    node_id: NodeId,
    config: openraft::Config,
    dir: PathBuf,
) -> io::Result<(RaftNode, bool)> {
    let config = Arc::new(config.validate().unwrap());
    let (log_store, recovered) = LogStore::<JsTypeConfig>::persistent(&dir)?;
    let sm = StateMachineStore::<JsTypeConfig>::persistent(&dir)?;
    let network = NatsNetworkFactory {
        server,
        group,
        node_id,
    };
    let raft = openraft::Raft::new(node_id, config, network, log_store, sm.clone())
        .await
        .expect("raft node construction");
    Ok((
        RaftNode {
            id: node_id,
            raft,
            sm,
        },
        recovered,
    ))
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

    // -------------------------------------------------------------------
    // B3: durable journal, persistent log store, restart recovery
    // -------------------------------------------------------------------

    fn test_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("rns-raft-{}-{}-{}", tag, std::process::id(), nanos))
    }

    /// LogId of JsTypeConfig (CLID = leader_id_adv::LeaderId{term,node_id}).
    fn lid(term: u64, index: u64) -> LogIdOf<JsTypeConfig> {
        openraft::LogId::new(
            openraft::impls::leader_id_adv::LeaderId { term, node_id: 1 },
            index,
        )
    }

    #[tokio::test]
    async fn journal_roundtrip_and_torn_tail() {
        let dir = test_dir("journal");
        {
            let mut j = Journal::open(&dir, |_, _| {}).unwrap();
            j.append(J_ENTRY, b"first", false).unwrap();
            j.append(J_VOTE, b"second", true).unwrap();
            j.append(J_COMMITTED, b"third", false).unwrap();
        }
        // Torn tail: a partial record after the last clean boundary.
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(dir.join("journal.log"))
                .unwrap();
            f.write_all(&[J_ENTRY, 0x09, 0x00]).unwrap();
        }
        let mut seen: Vec<(u8, Vec<u8>)> = Vec::new();
        let _j = Journal::open(&dir, |k, p| seen.push((k, p.to_vec()))).unwrap();
        assert_eq!(
            seen,
            vec![
                (J_ENTRY, b"first".to_vec()),
                (J_VOTE, b"second".to_vec()),
                (J_COMMITTED, b"third".to_vec()),
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn logstore_vote_committed_purge_persist() {
        let dir = test_dir("logstore");
        let vote = openraft::vote::Vote::new(3, 7);
        let committed = lid(2, 9);
        {
            let (mut ls, recovered) = LogStore::<JsTypeConfig>::persistent(&dir).unwrap();
            assert!(!recovered, "fresh dir is not a restart");
            ls.save_vote(&vote).await.unwrap();
            ls.save_committed(Some(committed)).await.unwrap();
            // Purge exercises the compaction rewrite path.
            ls.purge(lid(1, 4)).await.unwrap();
        }
        let (mut ls2, recovered) = LogStore::<JsTypeConfig>::persistent(&dir).unwrap();
        assert!(recovered, "journal state must mark a restart");
        assert_eq!(ls2.read_vote().await.unwrap(), Some(vote));
        assert_eq!(ls2.read_committed().await.unwrap(), Some(committed));
        let st = ls2.get_log_state().await.unwrap();
        assert_eq!(st.last_purged_log_id, Some(lid(1, 4)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sm_state_persists_across_reopen() {
        let dir = test_dir("smstate");
        {
            let sm = StateMachineStore::<JsTypeConfig>::persistent(&dir).unwrap();
            let mut inner = sm.0.lock().await;
            inner.last_applied_log = Some(lid(1, 5));
            inner.sm.applied_count = 7;
            inner.sm.stream_seqs.insert("s1".into(), 7);
            persist_sm_state(&inner).unwrap();
        }
        let sm2 = StateMachineStore::<JsTypeConfig>::persistent(&dir).unwrap();
        let d = sm2.data().await;
        assert_eq!(d.applied_count, 7);
        assert_eq!(d.stream_seqs.get("s1"), Some(&7));
        let inner = sm2.0.lock().await;
        assert_eq!(inner.last_applied_log, Some(lid(1, 5)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Mem-transport cluster backed by persistent log/SM stores, one
    /// directory per node. Returns the nodes plus each node's `recovered`
    /// flag from journal replay.
    async fn spawn_persistent_cluster(
        dirs: &[PathBuf],
    ) -> (RaftRegistry, Vec<RaftNode>, Vec<bool>) {
        let registry: RaftRegistry = Arc::new(std::sync::RwLock::new(BTreeMap::new()));
        let mut nodes = Vec::new();
        let mut recovered = Vec::new();
        for (i, dir) in dirs.iter().enumerate() {
            let id = (i + 1) as u64;
            let config = Arc::new(test_config().validate().unwrap());
            let (ls, rec) = LogStore::<JsTypeConfig>::persistent(dir).unwrap();
            let sm = StateMachineStore::<JsTypeConfig>::persistent(dir).unwrap();
            let raft = openraft::Raft::new(
                id,
                config,
                MemNetworkFactory {
                    registry: registry.clone(),
                },
                ls,
                sm.clone(),
            )
            .await
            .expect("raft node construction");
            registry.write().unwrap().insert(id, raft.clone());
            nodes.push(RaftNode { id, raft, sm });
            recovered.push(rec);
        }
        (registry, nodes, recovered)
    }

    async fn wait_applied(nodes: &[RaftNode], n: u64) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            let counts: Vec<u64> = futures::future::join_all(
                nodes
                    .iter()
                    .map(|x| async { x.sm.data().await.applied_count }),
            )
            .await;
            if counts.iter().all(|c| *c >= n) {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "applied counts never reached {}: {:?}",
                n,
                counts
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn persistent_cluster_survives_full_restart() {
        let root = test_dir("restart");
        let dirs: Vec<PathBuf> = (1..=3).map(|i| root.join(format!("n{}", i))).collect();

        // Phase 1: fresh cluster, three committed writes.
        let (reg1, nodes1, rec1) = spawn_persistent_cluster(&dirs).await;
        assert!(
            rec1.iter().all(|r| !*r),
            "fresh dirs must not look recovered"
        );
        init_membership(&nodes1[0].raft, BTreeSet::from([1, 2, 3]))
            .await
            .unwrap();
        let leader1 = wait_leader(&nodes1, std::time::Duration::from_secs(10))
            .await
            .expect("leader");
        let l = nodes1.iter().find(|n| n.id == leader1).unwrap();
        for i in 1..=3u64 {
            let resp = l
                .raft
                .client_write(append_req("s1", format!("m{}", i).as_bytes()))
                .await
                .expect("write");
            assert_eq!(resp.data.seq, i);
        }
        wait_applied(&nodes1, 3).await;
        for n in &nodes1 {
            n.raft.shutdown().await.ok();
        }
        drop(nodes1);
        drop(reg1);

        // Phase 2: restart all three from the same dirs — no membership
        // re-init; the SM resumes from sm.json, the log from the journal,
        // and the next write continues the sequence (no re-apply, no gap).
        let (_reg2, nodes2, rec2) = spawn_persistent_cluster(&dirs).await;
        assert!(
            rec2.iter().all(|r| *r),
            "restart must be detected as recovered"
        );
        let leader2 = wait_leader(&nodes2, std::time::Duration::from_secs(15))
            .await
            .expect("leader after restart");
        let l2 = nodes2.iter().find(|n| n.id == leader2).unwrap();
        let resp = l2
            .raft
            .client_write(append_req("s1", b"m4"))
            .await
            .expect("write after restart");
        assert_eq!(resp.data.seq, 4, "sequence must continue across restart");
        wait_applied(&nodes2, 4).await;
        for n in &nodes2 {
            n.raft.shutdown().await.ok();
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
