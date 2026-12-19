//! Subject-tree routing (the NATS "sublist").
//!
//! Subjects are dot-delimited token trees supporting two wildcards:
//! - `*` matches exactly one token (`orders.*` matches `orders.created`)
//! - `>` matches one or more remaining tokens (`orders.>` matches `orders.created.us`)
//!
//! Subscriptions may belong to a queue group; on publish, every plain
//! subscriber receives the message while each queue group receives it
//! exactly once (load balanced across its members).

use std::collections::HashMap;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

/// A single subscription registered in the tree.
#[derive(Clone, Debug)]
pub struct Subscription {
    pub client_id: u64,
    pub sid: String,
    pub subject: String,
    pub queue: Option<String>,
    /// Optional auto-unsubscribe threshold (set by `UNSUB sid max_msgs`).
    pub max_msgs: Option<u64>,
    /// Shared delivery counter so clones of a subscription observe updates.
    pub delivered: Arc<AtomicU64>,
    /// Queue-group weight. Always 1 for client subscriptions; route
    /// interest entries carry the peer's advertised member count.
    pub weight: u64,
    /// B24: the owning client's state, captured at SUB time so delivery
    /// never touches the clients map (one less RwLock + hash lookup per
    /// delivered message). None for remote-interest entries (route/leaf/
    /// gateway/MQTT sublists) — those never reach the client deliver path;
    /// deliver() falls back to a map lookup if it is ever None on a
    /// client sub (defensive, keeps correctness independent of capture).
    pub client: Option<Arc<crate::server::ClientState>>,
}

impl Subscription {
    pub fn new(client_id: u64, sid: String, subject: String, queue: Option<String>) -> Self {
        Self {
            client_id,
            sid,
            subject,
            queue,
            max_msgs: None,
            delivered: Arc::new(AtomicU64::new(0)),
            weight: 1,
            client: None,
        }
    }
}

/// Split and validate a subject, returning its tokens.
pub fn subject_tokens(subject: &str) -> Result<Vec<&str>, String> {
    if subject.is_empty() || subject.len() > 65536 {
        return Err("Invalid Subject".to_string());
    }
    if subject.contains(char::is_whitespace) {
        return Err("Invalid Subject".to_string());
    }
    let tokens: Vec<&str> = subject.split('.').collect();
    for (i, t) in tokens.iter().enumerate() {
        if t.is_empty() {
            return Err("Invalid Subject".to_string());
        }
        if *t == ">" && i != tokens.len() - 1 {
            return Err("Invalid Subject".to_string());
        }
    }
    Ok(tokens)
}

pub fn subject_is_valid(subject: &str) -> bool {
    subject_tokens(subject).is_ok()
}

/// Go's IsValidLiteralSubject: a valid publish subject with NO
/// wildcards (used by /subsz?test=).
pub fn is_valid_literal_subject(subject: &str) -> bool {
    !subject.contains('*') && !subject.contains('>') && subject_is_valid(subject)
}

/// Match a concrete subject against a filter pattern that may contain
/// `*` (one token) and a trailing `>` (one or more remaining tokens —
/// `foo.>` does NOT match `foo` alone, verified against the Go server).
pub fn subject_matches(filter: &str, subject: &str) -> bool {
    let mut ft = filter.split('.');
    let mut st = subject.split('.');
    loop {
        match (ft.next(), st.next()) {
            (None, None) => return true,
            (Some(">"), Some(_)) => return true,
            (Some(f), Some(s)) => {
                if f != "*" && f != s {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// Result of matching a concrete subject against the tree.
/// Subscriptions are shared via `Arc` so matching costs an atomic
/// refcount bump instead of cloning strings (hot path: every publish).
#[derive(Debug, Default)]
pub struct Match {
    pub plain: Vec<Arc<Subscription>>,
    pub queues: HashMap<String, Vec<Arc<Subscription>>>,
}

impl Match {
    pub fn is_empty(&self) -> bool {
        self.plain.is_empty() && self.queues.is_empty()
    }

    pub fn num_subs(&self) -> usize {
        self.plain.len() + self.queues.values().map(|v| v.len()).sum::<usize>()
    }

    /// Empty the buffers but KEEP their allocations (thread-local reuse).
    pub fn clear(&mut self) {
        self.plain.clear();
        self.queues.clear();
    }
}

// B23: thread-local Match reuse for the publish hot path. take/put (not
// a held RefCell borrow) so nested matching — e.g. fanout_to_mqtt inside
// route_message — degrades to a fresh Match instead of panicking; the
// Drop guard returns the buffers on every exit path (early returns and
// unwinding included).
thread_local! {
    static MATCH_POOL: std::cell::RefCell<Option<Match>> =
        const { std::cell::RefCell::new(None) };
}

/// A Match whose buffers came from (and return to) the thread-local pool.
pub struct MatchGuard(Option<Match>);

impl std::ops::Deref for MatchGuard {
    type Target = Match;
    fn deref(&self) -> &Match {
        self.0.as_ref().expect("MatchGuard already taken")
    }
}

impl Drop for MatchGuard {
    fn drop(&mut self) {
        if let Some(mut m) = self.0.take() {
            m.clear();
            MATCH_POOL.with(|p| {
                let mut p = p.borrow_mut();
                if p.is_none() {
                    *p = Some(m);
                }
            });
        }
    }
}

/// match_subject with thread-local buffer reuse (hot path: every
/// publish); `None` sublist yields an empty match. The guard derefs to
/// [`Match`].
pub fn match_subject_scoped(sl: Option<&Sublist>, subject: &str) -> MatchGuard {
    let mut m = MATCH_POOL
        .with(|p| p.borrow_mut().take())
        .unwrap_or_default();
    if let Some(sl) = sl {
        sl.matches
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        match_str(&sl.root, subject, &mut m);
    }
    MatchGuard(Some(m))
}

#[derive(Debug, Default)]
struct Level {
    nodes: HashMap<String, Level>,
    pwc: Option<Box<Level>>,
    fwc: Option<Box<Level>>,
    subs: Vec<Arc<Subscription>>,
}

/// The subscription tree.
#[derive(Debug, Default)]
pub struct Sublist {
    root: Level,
    count: u64,
    /// B30: lifetime counters for /subsz (Go: Sublist.inserts/removes
    /// under the tree lock, matches as a relaxed atomic in Match()).
    inserts: u64,
    removes: u64,
    matches: std::sync::atomic::AtomicU64,
}

/// B30: /subsz stats snapshot of one account's sublist (Go:
/// Sublist.Stats()). The cache-derived fields (num_cache, cache_hit_rate,
/// max/avg_fanout) are honest zeros for us: we compute matches fresh
/// (thread-local buffer reuse) instead of caching result sets, so there
/// is no cache to count — a documented architectural difference.
pub struct SublistStatsSnap {
    pub num_subs: u64,
    pub num_inserts: u64,
    pub num_removes: u64,
    pub num_matches: u64,
}

impl Sublist {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, sub: Subscription) -> Result<(), String> {
        let tokens = subject_tokens(&sub.subject)?;
        let mut level = &mut self.root;
        for tok in tokens {
            level = match tok {
                ">" => level.fwc.get_or_insert_with(Default::default),
                "*" => level.pwc.get_or_insert_with(Default::default),
                t => level.nodes.entry(t.to_string()).or_default(),
            };
        }
        level.subs.push(Arc::new(sub));
        self.count += 1;
        self.inserts += 1;
        Ok(())
    }

    /// Remove the subscription identified by `(client_id, sid)` stored under
    /// the exact subject it was inserted with.
    pub fn remove(&mut self, subject: &str, client_id: u64, sid: &str) -> bool {
        let tokens = match subject_tokens(subject) {
            Ok(t) => t,
            Err(_) => return false,
        };
        let mut level = &mut self.root;
        for tok in tokens {
            level = match tok {
                ">" => match level.fwc.as_deref_mut() {
                    Some(l) => l,
                    None => return false,
                },
                "*" => match level.pwc.as_deref_mut() {
                    Some(l) => l,
                    None => return false,
                },
                t => match level.nodes.get_mut(t) {
                    Some(l) => l,
                    None => return false,
                },
            };
        }
        let before = level.subs.len();
        level
            .subs
            .retain(|s| !(s.client_id == client_id && s.sid == sid));
        let removed = before != level.subs.len();
        if removed {
            self.count -= 1;
            self.removes += 1;
        }
        removed
    }

    /// Match a concrete (wildcard-free) publish subject against the tree.
    /// Zero-allocation on the subject side: validation is a character scan
    /// and the tree walk splits tokens in place (hot path: every publish).
    pub fn match_subject(&self, subject: &str) -> Match {
        let mut m = Match::default();
        if subject.is_empty()
            || subject.starts_with('.')
            || subject.ends_with('.')
            || subject.contains("..")
        {
            return m;
        }
        self.matches
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        match_str(&self.root, subject, &mut m);
        m
    }

    pub fn num_subs(&self) -> u64 {
        self.count
    }

    /// B30: /subsz stats snapshot (Go: Sublist.Stats() minus the
    /// cache-derived fields — see [`SublistStatsSnap`]).
    pub fn stats(&self) -> SublistStatsSnap {
        SublistStatsSnap {
            num_subs: self.count,
            num_inserts: self.inserts,
            num_removes: self.removes,
            num_matches: self.matches.load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    /// B30: every subscription in the tree (Go: Sublist.localSubs) for
    /// the /subsz?subs=1 detail list.
    pub fn collect_subs(&self, out: &mut Vec<Arc<Subscription>>) {
        fn walk(level: &Level, out: &mut Vec<Arc<Subscription>>) {
            out.extend(level.subs.iter().cloned());
            for n in level.nodes.values() {
                walk(n, out);
            }
            if let Some(p) = &level.pwc {
                walk(p, out);
            }
            if let Some(f) = &level.fwc {
                walk(f, out);
            }
        }
        walk(&self.root, out);
    }
}

/// Recursive token walk over `subject` without allocating a token vector.
/// Invariant: `subject` is non-empty and contains no empty tokens.
fn match_str(level: &Level, subject: &str, m: &mut Match) {
    let (tok, rest) = match subject.find('.') {
        Some(i) => (&subject[..i], Some(&subject[i + 1..])),
        None => (subject, None),
    };
    if let Some(n) = level.nodes.get(tok) {
        match rest {
            Some(r) => match_str(n, r, m),
            // Subject ends here: only exact subs on this node match. The
            // node's fwc child (`foo.>`) requires at least one more token
            // — verified against the Go server, which does NOT deliver a
            // publish on `foo` to `foo.>` subscribers.
            None => add_subs(n, m),
        }
    }
    if let Some(p) = &level.pwc {
        match rest {
            Some(r) => match_str(p, r, m),
            // Same rule for the pwc node's fwc child (`foo.*.>` needs at
            // least one token after the `*`).
            None => add_subs(p, m),
        }
    }
    if let Some(f) = &level.fwc {
        collect_all(f, m);
    }
}

fn add_subs(level: &Level, m: &mut Match) {
    for s in &level.subs {
        match &s.queue {
            Some(q) => m.queues.entry(q.clone()).or_default().push(Arc::clone(s)),
            None => m.plain.push(Arc::clone(s)),
        }
    }
}

fn collect_all(level: &Level, m: &mut Match) {
    add_subs(level, m);
    for n in level.nodes.values() {
        collect_all(n, m);
    }
    if let Some(p) = &level.pwc {
        collect_all(p, m);
    }
    if let Some(f) = &level.fwc {
        collect_all(f, m);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sub(cid: u64, sid: &str, subject: &str) -> Subscription {
        Subscription::new(cid, sid.to_string(), subject.to_string(), None)
    }

    fn qsub(cid: u64, sid: &str, subject: &str, queue: &str) -> Subscription {
        let mut s = sub(cid, sid, subject);
        s.queue = Some(queue.to_string());
        s
    }

    #[test]
    fn literal_match() {
        let mut sl = Sublist::new();
        sl.insert(sub(1, "a", "foo.bar")).unwrap();
        let m = sl.match_subject("foo.bar");
        assert_eq!(m.plain.len(), 1);
        assert!(sl.match_subject("foo.baz").is_empty());
        assert!(sl.match_subject("foo").is_empty());
    }

    #[test]
    fn partial_wildcard() {
        let mut sl = Sublist::new();
        sl.insert(sub(1, "a", "foo.*")).unwrap();
        assert_eq!(sl.match_subject("foo.bar").plain.len(), 1);
        assert!(sl.match_subject("foo.bar.baz").is_empty());
        assert!(sl.match_subject("foo").is_empty());
    }

    #[test]
    fn full_wildcard() {
        let mut sl = Sublist::new();
        sl.insert(sub(1, "a", "foo.>")).unwrap();
        assert_eq!(sl.match_subject("foo.bar").plain.len(), 1);
        assert_eq!(sl.match_subject("foo.bar.baz").plain.len(), 1);
        assert!(sl.match_subject("baz").is_empty());
        // `>` consumes one or more tokens: "foo.>" must NOT match "foo"
        // (Go server parity, verified empirically).
        assert!(sl.match_subject("foo").is_empty());
    }

    #[test]
    fn full_wildcard_needs_a_token_after_pwc() {
        let mut sl = Sublist::new();
        sl.insert(sub(1, "a", "foo.*.>")).unwrap();
        assert!(sl.match_subject("foo.bar").is_empty());
        assert_eq!(sl.match_subject("foo.bar.baz").plain.len(), 1);
    }

    #[test]
    fn subject_matches_fwc_semantics() {
        assert!(subject_matches("foo.>", "foo.bar"));
        assert!(!subject_matches("foo.>", "foo"));
        assert!(!subject_matches("foo.*.>", "foo.bar"));
        assert!(subject_matches("foo.*.>", "foo.bar.baz"));
        assert!(subject_matches(">", "anything"));
    }

    #[test]
    fn wildcard_only_subjects() {
        let mut sl = Sublist::new();
        sl.insert(sub(1, "a", ">")).unwrap();
        sl.insert(sub(2, "b", "*")).unwrap();
        sl.insert(sub(3, "c", "*.*")).unwrap();
        assert_eq!(sl.match_subject("any.thing.here").plain.len(), 1); // only `>`
        let m = sl.match_subject("one.two");
        assert_eq!(m.plain.len(), 2); // `>` and `*.*`
        let m = sl.match_subject("one");
        assert_eq!(m.plain.len(), 2); // `>` and `*`
    }

    #[test]
    fn queue_groups_separate_from_plain() {
        let mut sl = Sublist::new();
        sl.insert(sub(1, "a", "foo")).unwrap();
        sl.insert(qsub(2, "b", "foo", "workers")).unwrap();
        sl.insert(qsub(3, "c", "foo", "workers")).unwrap();
        sl.insert(qsub(4, "d", "foo", "others")).unwrap();
        let m = sl.match_subject("foo");
        assert_eq!(m.plain.len(), 1);
        assert_eq!(m.queues.len(), 2);
        assert_eq!(m.queues["workers"].len(), 2);
        assert_eq!(m.queues["others"].len(), 1);
        assert_eq!(m.num_subs(), 4);
    }

    #[test]
    fn remove_sub() {
        let mut sl = Sublist::new();
        sl.insert(sub(1, "a", "foo.*.baz")).unwrap();
        assert_eq!(sl.match_subject("foo.bar.baz").plain.len(), 1);
        assert!(sl.remove("foo.*.baz", 1, "a"));
        assert!(sl.match_subject("foo.bar.baz").is_empty());
        assert!(!sl.remove("foo.*.baz", 1, "a"));
        assert_eq!(sl.num_subs(), 0);
    }

    #[test]
    fn invalid_subjects_rejected() {
        assert!(!subject_is_valid(""));
        assert!(!subject_is_valid("foo..bar"));
        assert!(!subject_is_valid(".foo"));
        assert!(!subject_is_valid("foo."));
        assert!(!subject_is_valid("foo.>.bar"));
        assert!(!subject_is_valid("foo bar"));
        assert!(subject_is_valid("foo.>"));
        assert!(subject_is_valid(">"));
        assert!(subject_is_valid("*.bar"));
    }
}
