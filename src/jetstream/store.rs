//! JetStream message storage.
//!
//! Two backends share the `MsgStore` trait:
//! - `MemStore`: messages in a VecDeque (storage: "memory").
//! - `FileStore`: a single append-only log file with length-prefixed,
//!   CRC-32 protected records and an in-memory (seq -> offset) index that
//!   is rebuilt by replaying the log on startup (a torn tail record from
//!   a crash mid-append is detected by CRC/length checks and truncated).
//!   Eviction (max_msgs/max_bytes) soft-deletes index entries; file space
//!   is reclaimed on the next restart/replay.
//!
//! Synchronous I/O behind a Mutex — acceptable for v0 scale; a production
//! engine would batch writes and use io_uring/IOCP.

use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::sublist::subject_matches;

/// CRC-32 (IEEE, reflected) — same polynomial as gzip/zip.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// One stored message.
#[derive(Clone, Debug)]
pub struct StoredMsg {
    pub seq: u64,
    pub ts_ns: u64,
    pub subject: String,
    pub headers: Vec<u8>,
    pub body: Vec<u8>,
}

impl StoredMsg {
    /// Accounted storage size (subject + headers + body).
    pub fn stored_size(&self) -> u64 {
        (self.subject.len() + self.headers.len() + self.body.len()) as u64
    }
}

pub trait MsgStore: Send {
    /// Append and return the assigned stream sequence (1-based).
    fn append(&mut self, subject: &str, headers: &[u8], body: &[u8], ts_ns: u64) -> u64;
    fn get(&mut self, seq: u64) -> Option<StoredMsg>;
    /// Oldest live sequence (0 when empty).
    fn first_seq(&self) -> u64;
    /// Newest assigned sequence (0 when none yet).
    fn last_seq(&self) -> u64;
    /// Timestamp (unix ns) of the oldest live message (0 when empty).
    fn first_ts(&self) -> u64;
    /// Timestamp (unix ns) of the newest live message (0 when empty).
    fn last_ts(&self) -> u64;
    fn count(&self) -> u64;
    fn bytes(&self) -> u64;
    /// Soft-delete the oldest live message (retention limits).
    fn drop_first(&mut self);
    /// Soft-delete one specific sequence (filtered stream purge).
    fn drop_seq(&mut self, seq: u64) -> bool;
    /// Live messages stored for one exact subject.
    fn count_for_subject(&mut self, subject: &str) -> u64;
    /// Soft-delete the oldest live message for one exact subject
    /// (max_msgs_per_subject retention). True when one was removed.
    fn drop_oldest_for_subject(&mut self, subject: &str) -> bool;
    /// Newest live message matching the subject filter — exact subjects
    /// and wildcards (`*`/`>`), mirroring Go's LoadLastMsg used by
    /// DIRECT.GET / STREAM.MSG.GET and ObjectStore.watch.
    fn last_for_subject(&mut self, subject: &str) -> Option<StoredMsg>;
    /// Remove everything (STREAM.PURGE); sequences keep advancing.
    fn purge(&mut self) -> std::io::Result<()>;
    /// Iterate live messages from `from_seq` ascending; `f` returns false
    /// to stop. Messages are materialized one at a time.
    /// (dyn-compatible: closures passed as `&mut dyn FnMut`.)
    fn for_each_from(
        &mut self,
        from_seq: u64,
        f: &mut dyn FnMut(StoredMsg) -> bool,
    ) -> std::io::Result<()>;
    /// First live message with seq >= from_seq (efficient single lookup).
    fn next_from(&mut self, from_seq: u64) -> Option<StoredMsg>;
    /// Count live messages from `from_seq` whose subject passes `matches`.
    fn count_from(
        &mut self,
        from_seq: u64,
        matches: &mut dyn FnMut(&str) -> bool,
    ) -> std::io::Result<u64>;
}

// ---------------------------------------------------------------------------
// Memory store
// ---------------------------------------------------------------------------

pub struct MemStore {
    msgs: VecDeque<StoredMsg>,
    next_seq: u64,
    bytes: u64,
}

impl MemStore {
    pub fn new() -> Self {
        Self {
            msgs: VecDeque::new(),
            next_seq: 1,
            bytes: 0,
        }
    }
}

impl Default for MemStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MsgStore for MemStore {
    fn append(&mut self, subject: &str, headers: &[u8], body: &[u8], ts_ns: u64) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        let m = StoredMsg {
            seq,
            ts_ns,
            subject: subject.to_string(),
            headers: headers.to_vec(),
            body: body.to_vec(),
        };
        self.bytes += m.stored_size();
        self.msgs.push_back(m);
        seq
    }

    fn get(&mut self, seq: u64) -> Option<StoredMsg> {
        self.msgs.iter().find(|m| m.seq == seq).cloned()
    }

    fn first_seq(&self) -> u64 {
        self.msgs.front().map(|m| m.seq).unwrap_or(0)
    }

    fn last_seq(&self) -> u64 {
        if self.msgs.is_empty() {
            self.next_seq.saturating_sub(1)
        } else {
            self.msgs.back().map(|m| m.seq).unwrap_or(0)
        }
    }

    fn first_ts(&self) -> u64 {
        self.msgs.front().map(|m| m.ts_ns).unwrap_or(0)
    }

    fn last_ts(&self) -> u64 {
        self.msgs.back().map(|m| m.ts_ns).unwrap_or(0)
    }

    fn count(&self) -> u64 {
        self.msgs.len() as u64
    }

    fn bytes(&self) -> u64 {
        self.bytes
    }

    fn drop_first(&mut self) {
        if let Some(m) = self.msgs.pop_front() {
            self.bytes -= m.stored_size();
        }
    }

    fn drop_seq(&mut self, seq: u64) -> bool {
        match self.msgs.iter().position(|m| m.seq == seq) {
            Some(pos) => {
                if let Some(m) = self.msgs.remove(pos) {
                    self.bytes -= m.stored_size();
                }
                true
            }
            None => false,
        }
    }

    fn count_for_subject(&mut self, subject: &str) -> u64 {
        self.msgs.iter().filter(|m| m.subject == subject).count() as u64
    }

    fn drop_oldest_for_subject(&mut self, subject: &str) -> bool {
        match self.msgs.iter().position(|m| m.subject == subject) {
            Some(pos) => {
                if let Some(m) = self.msgs.remove(pos) {
                    self.bytes -= m.stored_size();
                }
                true
            }
            None => false,
        }
    }

    fn last_for_subject(&mut self, subject: &str) -> Option<StoredMsg> {
        self.msgs
            .iter()
            .rev()
            .find(|m| subject_matches(subject, &m.subject))
            .cloned()
    }

    fn purge(&mut self) -> std::io::Result<()> {
        self.msgs.clear();
        self.bytes = 0;
        Ok(())
    }

    fn for_each_from(
        &mut self,
        from_seq: u64,
        f: &mut dyn FnMut(StoredMsg) -> bool,
    ) -> std::io::Result<()> {
        for m in self
            .msgs
            .iter()
            .filter(|m| m.seq >= from_seq)
            .cloned()
            .collect::<Vec<_>>()
        {
            if !f(m) {
                break;
            }
        }
        Ok(())
    }

    fn next_from(&mut self, from_seq: u64) -> Option<StoredMsg> {
        self.msgs.iter().find(|m| m.seq >= from_seq).cloned()
    }

    fn count_from(
        &mut self,
        from_seq: u64,
        matches: &mut dyn FnMut(&str) -> bool,
    ) -> std::io::Result<u64> {
        Ok(self
            .msgs
            .iter()
            .filter(|m| m.seq >= from_seq && matches(&m.subject))
            .count() as u64)
    }
}

// ---------------------------------------------------------------------------
// File store
// ---------------------------------------------------------------------------
//
// Record layout (all little-endian):
//   [u64 seq][u64 ts_ns][u32 subj_len][u32 hdr_len][u64 body_len]
//   [subject][headers][body][u32 crc32 over everything before it]
// Header is 32 bytes.

const REC_HEAD: usize = 32;
const REC_CRC: usize = 4;
/// Sanity cap for a single record field (64 MiB) to reject garbage.
const MAX_FIELD: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
struct IndexEntry {
    seq: u64,
    offset: u64,
    ts_ns: u64,
    subj_len: u32,
    hdr_len: u32,
    body_len: u64,
}

impl IndexEntry {
    fn stored_size(&self) -> u64 {
        self.subj_len as u64 + self.hdr_len as u64 + self.body_len
    }
    fn total_len(&self) -> u64 {
        REC_HEAD as u64 + self.stored_size() + REC_CRC as u64
    }
}

pub struct FileStore {
    file: File,
    index: VecDeque<IndexEntry>,
    /// subject -> live sequences (ascending). Fronts below the index's
    /// first live seq are stale (dropped by global drop_first) and get
    /// pruned lazily.
    subject_seqs: HashMap<String, VecDeque<u64>>,
    next_seq: u64,
    write_offset: u64,
    bytes: u64,
}

fn read_at(file: &mut File, buf: &mut [u8], offset: u64) -> std::io::Result<bool> {
    file.seek(SeekFrom::Start(offset))?;
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => return Ok(false),
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

impl FileStore {
    /// Open (or create) `<dir>/msgs.log` and replay the index.
    pub fn open(dir: &Path) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("msgs.log");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;

        let mut index: VecDeque<IndexEntry> = VecDeque::new();
        let mut subject_seqs: HashMap<String, VecDeque<u64>> = HashMap::new();
        let mut offset = 0u64;
        let mut next_seq = 1u64;
        let mut bytes = 0u64;
        let file_len = file.metadata()?.len();

        loop {
            if offset + REC_HEAD as u64 > file_len {
                break;
            }
            let mut head = [0u8; REC_HEAD];
            if !read_at(&mut file, &mut head, offset)? {
                break;
            }
            let seq = u64::from_le_bytes(head[0..8].try_into().unwrap());
            let ts_ns = u64::from_le_bytes(head[8..16].try_into().unwrap());
            let subj_len = u32::from_le_bytes(head[16..20].try_into().unwrap());
            let hdr_len = u32::from_le_bytes(head[20..24].try_into().unwrap());
            let body_len = u64::from_le_bytes(head[24..32].try_into().unwrap());

            // Sanity: reject corrupt lengths, then verify the record CRC.
            if subj_len as u64 > MAX_FIELD || hdr_len as u64 > MAX_FIELD || body_len > MAX_FIELD {
                break;
            }
            let entry = IndexEntry {
                seq,
                offset,
                ts_ns,
                subj_len,
                hdr_len,
                body_len,
            };
            let total = entry.total_len();
            if offset + total > file_len {
                break; // torn tail record
            }
            let mut rec = vec![0u8; total as usize];
            if !read_at(&mut file, &mut rec, offset)? {
                break;
            }
            let stored_crc =
                u32::from_le_bytes(rec[total as usize - 4..total as usize].try_into().unwrap());
            if crc32(&rec[..total as usize - 4]) != stored_crc {
                break; // corrupt tail: truncate from here
            }

            bytes += entry.stored_size();
            next_seq = next_seq.max(seq + 1);
            offset += total;
            // Track the subject for per-subject retention (KV history).
            if let Ok(s) = std::str::from_utf8(&rec[REC_HEAD..REC_HEAD + subj_len as usize]) {
                subject_seqs
                    .entry(s.to_string())
                    .or_default()
                    .push_back(seq);
            }
            index.push_back(entry);
        }

        // Truncate any torn/corrupt tail so future appends stay sequential.
        if offset < file_len {
            file.set_len(offset)?;
        }
        file.seek(SeekFrom::Start(offset))?;

        Ok(Self {
            file,
            index,
            subject_seqs,
            next_seq,
            write_offset: offset,
            bytes,
        })
    }

    /// Drop queue fronts made stale by global drop_first (they sit below
    /// the index's first live seq). Mid-queue entries are never stale:
    /// per-subject drops come from the front of their own queue.
    fn prune_subject_front(&mut self, subject: &str) {
        let first_live = self.index.front().map(|e| e.seq).unwrap_or(u64::MAX);
        if let Some(q) = self.subject_seqs.get_mut(subject) {
            while q.front().is_some_and(|&s| s < first_live) {
                q.pop_front();
            }
        }
    }

    fn read_entry(&mut self, e: &IndexEntry) -> std::io::Result<StoredMsg> {
        let total = e.total_len() as usize;
        let mut rec = vec![0u8; total];
        read_at(&mut self.file, &mut rec, e.offset)?;
        let subj =
            String::from_utf8_lossy(&rec[REC_HEAD..REC_HEAD + e.subj_len as usize]).to_string();
        let hs = REC_HEAD + e.subj_len as usize;
        let he = hs + e.hdr_len as usize;
        let be = he + e.body_len as usize;
        Ok(StoredMsg {
            seq: e.seq,
            ts_ns: e.ts_ns,
            subject: subj,
            headers: rec[hs..he].to_vec(),
            body: rec[he..be].to_vec(),
        })
    }
}

impl MsgStore for FileStore {
    fn append(&mut self, subject: &str, headers: &[u8], body: &[u8], ts_ns: u64) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;

        let subj = subject.as_bytes();
        let mut rec =
            Vec::with_capacity(REC_HEAD + subj.len() + headers.len() + body.len() + REC_CRC);
        rec.extend_from_slice(&seq.to_le_bytes());
        rec.extend_from_slice(&ts_ns.to_le_bytes());
        rec.extend_from_slice(&(subj.len() as u32).to_le_bytes());
        rec.extend_from_slice(&(headers.len() as u32).to_le_bytes());
        rec.extend_from_slice(&(body.len() as u64).to_le_bytes());
        rec.extend_from_slice(subj);
        rec.extend_from_slice(headers);
        rec.extend_from_slice(body);
        let crc = crc32(&rec);
        rec.extend_from_slice(&crc.to_le_bytes());

        // Sequential append at the tracked offset.
        let offset = self.write_offset;
        if self.file.seek(SeekFrom::Start(offset)).is_err() {
            return seq;
        }
        if self.file.write_all(&rec).is_ok() {
            let _ = self.file.flush();
            self.write_offset = offset + rec.len() as u64;
            self.index.push_back(IndexEntry {
                seq,
                offset,
                ts_ns,
                subj_len: subj.len() as u32,
                hdr_len: headers.len() as u32,
                body_len: body.len() as u64,
            });
            self.subject_seqs
                .entry(subject.to_string())
                .or_default()
                .push_back(seq);
            self.bytes += subj.len() as u64 + headers.len() as u64 + body.len() as u64;
        }
        seq
    }

    fn get(&mut self, seq: u64) -> Option<StoredMsg> {
        let e = self
            .index
            .binary_search_by_key(&seq, |e| e.seq)
            .ok()
            .map(|i| self.index[i])?;
        self.read_entry(&e).ok()
    }

    fn first_seq(&self) -> u64 {
        self.index.front().map(|e| e.seq).unwrap_or(0)
    }

    fn last_seq(&self) -> u64 {
        if self.index.is_empty() {
            self.next_seq.saturating_sub(1)
        } else {
            self.index.back().map(|e| e.seq).unwrap_or(0)
        }
    }

    fn first_ts(&self) -> u64 {
        self.index.front().map(|e| e.ts_ns).unwrap_or(0)
    }

    fn last_ts(&self) -> u64 {
        self.index.back().map(|e| e.ts_ns).unwrap_or(0)
    }

    fn count(&self) -> u64 {
        self.index.len() as u64
    }

    fn bytes(&self) -> u64 {
        self.bytes
    }

    fn drop_first(&mut self) {
        if let Some(e) = self.index.pop_front() {
            self.bytes -= e.stored_size();
        }
    }

    fn drop_seq(&mut self, seq: u64) -> bool {
        let Ok(i) = self.index.binary_search_by_key(&seq, |e| e.seq) else {
            return false;
        };
        let Some(e) = self.index.remove(i) else {
            return false;
        };
        // Keep the per-subject index consistent: recover the subject from
        // the log record and remove this seq from its queue.
        if let Ok(m) = self.read_entry(&e) {
            if let Some(q) = self.subject_seqs.get_mut(&m.subject) {
                if let Some(pos) = q.iter().position(|s| *s == seq) {
                    q.remove(pos);
                }
            }
        }
        self.bytes -= e.stored_size();
        true
    }

    fn count_for_subject(&mut self, subject: &str) -> u64 {
        self.prune_subject_front(subject);
        self.subject_seqs
            .get(subject)
            .map(|q| q.len() as u64)
            .unwrap_or(0)
    }

    fn drop_oldest_for_subject(&mut self, subject: &str) -> bool {
        self.prune_subject_front(subject);
        let Some(seq) = self
            .subject_seqs
            .get_mut(subject)
            .and_then(|q| q.pop_front())
        else {
            return false;
        };
        if let Ok(i) = self.index.binary_search_by_key(&seq, |e| e.seq) {
            if let Some(e) = self.index.remove(i) {
                self.bytes -= e.stored_size();
            }
        }
        true
    }

    fn last_for_subject(&mut self, subject: &str) -> Option<StoredMsg> {
        if !subject.contains('*') && !subject.contains('>') {
            self.prune_subject_front(subject);
            let seq = self.subject_seqs.get(subject).and_then(|q| q.back())?;
            return self.get(*seq);
        }
        // Wildcard filter: newest across every matching subject queue.
        let keys: Vec<String> = self
            .subject_seqs
            .keys()
            .filter(|s| subject_matches(subject, s))
            .cloned()
            .collect();
        let mut best: Option<u64> = None;
        for k in keys {
            self.prune_subject_front(&k);
            if let Some(seq) = self.subject_seqs.get(&k).and_then(|q| q.back()).copied() {
                let better = match best {
                    None => true,
                    Some(b) => seq > b,
                };
                if better {
                    best = Some(seq);
                }
            }
        }
        self.get(best?)
    }

    fn purge(&mut self) -> std::io::Result<()> {
        self.index.clear();
        self.subject_seqs.clear();
        self.bytes = 0;
        self.file.set_len(0)?;
        self.write_offset = 0;
        self.file.seek(SeekFrom::Start(0))?;
        Ok(())
    }

    fn for_each_from(
        &mut self,
        from_seq: u64,
        f: &mut dyn FnMut(StoredMsg) -> bool,
    ) -> std::io::Result<()> {
        let entries: Vec<IndexEntry> = self
            .index
            .iter()
            .filter(|e| e.seq >= from_seq)
            .copied()
            .collect();
        for e in entries {
            let m = self.read_entry(&e)?;
            if !f(m) {
                break;
            }
        }
        Ok(())
    }

    fn next_from(&mut self, from_seq: u64) -> Option<StoredMsg> {
        let e = match self.index.binary_search_by_key(&from_seq, |e| e.seq) {
            Ok(i) => self.index[i],
            Err(i) => {
                if i >= self.index.len() {
                    return None;
                }
                self.index[i]
            }
        };
        self.read_entry(&e).ok()
    }

    fn count_from(
        &mut self,
        from_seq: u64,
        matches: &mut dyn FnMut(&str) -> bool,
    ) -> std::io::Result<u64> {
        let entries: Vec<IndexEntry> = self
            .index
            .iter()
            .filter(|e| e.seq >= from_seq)
            .copied()
            .collect();
        let mut n = 0;
        for e in entries {
            let m = self.read_entry(&e)?;
            if matches(&m.subject) {
                n += 1;
            }
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn tmpdir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "rns-store-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn crc32_known_value() {
        // Standard check value for CRC-32/ISO-HDLC of "123456789".
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn mem_store_roundtrip() {
        let mut s = MemStore::new();
        assert_eq!(s.append("a.b", b"", b"one", 100), 1);
        assert_eq!(s.append("a.c", b"H\r\n", b"two", 200), 2);
        assert_eq!(s.count(), 2);
        assert_eq!(s.first_seq(), 1);
        assert_eq!(s.last_seq(), 2);
        let m = s.get(2).unwrap();
        assert_eq!(m.subject, "a.c");
        assert_eq!(m.headers, b"H\r\n");
        assert_eq!(m.body, b"two");
        s.drop_first();
        assert_eq!(s.first_seq(), 2);
        assert_eq!(s.count(), 1);
        s.purge().unwrap();
        assert_eq!(s.count(), 0);
        // Sequences keep advancing after purge.
        assert_eq!(s.append("z", b"", b"3", 300), 3);
    }

    #[test]
    fn file_store_roundtrip_and_replay() {
        let dir = tmpdir("rt");
        {
            let mut s = FileStore::open(&dir).unwrap();
            assert_eq!(s.append("a.b", b"", b"one", 100), 1);
            assert_eq!(s.append("a.c", b"hdr\r\n", b"two", 200), 2);
            assert_eq!(s.append("a.d", b"", b"", 300), 3);
            assert_eq!(s.count(), 3);
            // (3+0+3) + (3+5+3) + (3+0+0) = 20
            assert_eq!(s.bytes(), 20);
            let m = s.get(2).unwrap();
            assert_eq!(
                (m.subject.as_str(), &m.headers[..], &m.body[..]),
                ("a.c", &b"hdr\r\n"[..], &b"two"[..])
            );
            let mut seen = Vec::new();
            s.for_each_from(2, &mut |m| {
                seen.push(m.seq);
                true
            })
            .unwrap();
            assert_eq!(seen, vec![2, 3]);
            let n = s.count_from(1, &mut |subj| subj.starts_with("a.")).unwrap();
            assert_eq!(n, 3);
        }
        // Reopen: index replayed from the log.
        {
            let mut s = FileStore::open(&dir).unwrap();
            assert_eq!(s.count(), 3);
            assert_eq!(s.first_seq(), 1);
            assert_eq!(s.last_seq(), 3);
            assert_eq!(s.get(1).unwrap().body, b"one");
            // New appends continue the sequence.
            assert_eq!(s.append("a.e", b"", b"four", 400), 4);
            assert_eq!(s.count(), 4);
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn file_store_truncates_torn_tail() {
        let dir = tmpdir("torn");
        {
            let mut s = FileStore::open(&dir).unwrap();
            s.append("a", b"", b"one", 1);
            s.append("b", b"", b"two", 2);
        }
        // Simulate a crash mid-append: scribble a partial record at the end.
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(dir.join("msgs.log"))
                .unwrap();
            f.write_all(&[0xAA; 37]).unwrap();
        }
        let mut s = FileStore::open(&dir).unwrap();
        assert_eq!(s.count(), 2, "torn tail must be truncated away");
        assert_eq!(s.last_seq(), 2);
        assert_eq!(s.append("c", b"", b"three", 3), 3);
        assert_eq!(s.get(3).unwrap().body, b"three");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn file_store_eviction_and_purge() {
        let dir = tmpdir("evict");
        let mut s = FileStore::open(&dir).unwrap();
        for i in 0..5 {
            s.append("x", b"", format!("{}", i).as_bytes(), i);
        }
        s.drop_first();
        s.drop_first();
        assert_eq!(s.count(), 3);
        assert_eq!(s.first_seq(), 3);
        s.purge().unwrap();
        assert_eq!(s.count(), 0);
        assert_eq!(s.bytes(), 0);
        assert_eq!(s.append("x", b"", b"after", 9), 6, "seq keeps advancing");
        drop(s);
        let s2 = FileStore::open(&dir).unwrap();
        assert_eq!(s2.count(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn per_subject_count_and_drop() {
        // Same coverage for both backends: counts track per subject, and
        // dropping the oldest of one subject leaves the others intact.
        fn check<S: MsgStore>(mut s: S) {
            s.append("a", b"", b"a1", 1);
            s.append("b", b"", b"b1", 2);
            s.append("a", b"", b"a2", 3);
            s.append("a", b"", b"a3", 4);
            assert_eq!(s.count_for_subject("a"), 3);
            assert_eq!(s.count_for_subject("b"), 1);
            assert_eq!(s.count_for_subject("zzz"), 0);
            // Drop oldest "a" (seq 1); next oldest "a" is now seq 3.
            assert!(s.drop_oldest_for_subject("a"));
            assert_eq!(s.count_for_subject("a"), 2);
            assert!(s.get(1).is_none(), "dropped message must be gone");
            assert_eq!(s.get(3).unwrap().body, b"a2");
            assert!(!s.drop_oldest_for_subject("zzz"), "unknown subject: no-op");
        }
        check(MemStore::new());
        let dir = tmpdir("persubj");
        check(FileStore::open(&dir).unwrap());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn per_subject_survives_restart_and_global_eviction() {
        let dir = tmpdir("persubj2");
        {
            let mut s = FileStore::open(&dir).unwrap();
            s.append("a", b"", b"a1", 1);
            s.append("a", b"", b"a2", 2);
            s.append("b", b"", b"b1", 3);
        }
        // Reopen: subject index is rebuilt from the log replay.
        let mut s = FileStore::open(&dir).unwrap();
        assert_eq!(s.count_for_subject("a"), 2);
        assert_eq!(s.count_for_subject("b"), 1);
        // Global drop_first evicts seq 1 ("a"); the per-subject count for
        // "a" must lazily prune the stale front down to 1.
        s.drop_first();
        assert_eq!(s.count_for_subject("a"), 1);
        assert_eq!(s.count_for_subject("b"), 1);
        assert!(s.drop_oldest_for_subject("a"));
        assert_eq!(s.count_for_subject("a"), 0);
        assert!(!s.drop_oldest_for_subject("a"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn drop_seq_removes_specific_message() {
        fn check<S: MsgStore>(mut s: S) {
            s.append("a", b"", b"1", 1);
            s.append("a", b"", b"2", 2);
            s.append("b", b"", b"3", 3);
            assert!(s.drop_seq(2));
            assert!(!s.drop_seq(2), "second drop must miss");
            assert_eq!(s.count(), 2);
            assert!(s.get(2).is_none());
            assert_eq!(
                s.count_for_subject("a"),
                1,
                "subject index must stay in sync"
            );
            assert_eq!(s.next_from(1).unwrap().seq, 1);
            assert_eq!(s.next_from(2).unwrap().seq, 3, "holes are skipped");
        }
        check(MemStore::new());
        let dir = tmpdir("dropseq");
        check(FileStore::open(&dir).unwrap());
        std::fs::remove_dir_all(&dir).ok();
    }
}
