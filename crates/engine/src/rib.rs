//! Observed RIB state: per (source, collector, prefix) the set of
//! peers currently announcing it, with origin + AS path.
//!
//! Only prefixes covered by watches (or announced by monitored ASNs)
//! are tracked -- the watch trie bounds memory.

use dashmap::{DashMap, DashSet};
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use xbgpmon_core::{AsPath, BgpEvent, Prefix};
use xbgpmon_stream::SnapshotPhase;

/// Identity of one observing peer. Hash of a display label.
pub type PeerKey = u64;

#[derive(Debug, Clone)]
pub struct PeerPath {
    pub origin: Option<u32>,
    pub path: AsPath,
    pub peer_asn: Option<u32>,
    /// Display label (peer ip / collector / feed name).
    pub label: String,
    pub ts: i64,
}

#[derive(Debug, Default)]
pub struct PrefixObs {
    /// peer_key -> current path from that peer
    pub peers: HashMap<PeerKey, PeerPath>,
}

/// Slot key: (source, collector, prefix). Source/collector are
/// interned `Arc<str>` so per-event key construction is a refcount
/// bump instead of fresh String allocations.
pub type SlotKey = (Arc<str>, Arc<str>, Prefix);

/// (source, collector) pair used in by_prefix index.
pub type SlotId = (Arc<str>, Arc<str>);

#[derive(Debug, Default)]
pub struct Rib {
    /// slot -> observed peers
    slots: DashMap<SlotKey, PrefixObs>,
    /// prefix -> set of (source, collector) slots announcing it
    by_prefix: DashMap<Prefix, HashSet<SlotId>>,
    /// sources currently mid-snapshot (excluded from peer counts)
    syncing: DashMap<Arc<str>, bool>,
    /// every prefix with at least one live slot (for is_tracked)
    tracked_set: DashSet<Prefix>,
    /// source/collector name -> shared allocation. The set of names
    /// is tiny (one per connector config + peer labels), so entries
    /// are never evicted.
    names: DashMap<String, Arc<str>>,
}

fn peer_key(label: &str, peer_asn: Option<u32>, collector: &str) -> PeerKey {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    label.hash(&mut h);
    peer_asn.hash(&mut h);
    collector.hash(&mut h);
    h.finish()
}

impl Rib {
    pub fn new() -> Self {
        Self::default()
    }

    /// Shared `Arc<str>` for a source/collector name; repeat lookups
    /// cost one hash + refcount bump.
    fn intern(&self, s: &str) -> Arc<str> {
        if let Some(a) = self.names.get(s) {
            return a.value().clone();
        }
        let a: Arc<str> = Arc::from(s);
        self.names.insert(s.to_string(), a.clone());
        a
    }

    /// (source, collector) interned pair for an event.
    fn slot_id(&self, ev: &BgpEvent) -> SlotId {
        (
            self.intern(&ev.source),
            self.intern(ev.collector.as_deref().unwrap_or("")),
        )
    }

    fn peer_label(ev: &BgpEvent) -> String {
        ev.peer
            .clone()
            .or_else(|| ev.collector.clone())
            .unwrap_or_else(|| ev.source.clone())
    }

    /// Apply an announce: upsert this peer's path for the prefix.
    /// Returns true if the slot was newly created.
    pub fn announce(&self, ev: &BgpEvent) -> bool {
        let sid = self.slot_id(ev);
        let key = (sid.0.clone(), sid.1.clone(), ev.prefix);
        let label = Self::peer_label(ev);
        let pk = peer_key(&label, ev.peer_asn, &sid.1);
        let mut created = false;
        {
            let mut slot = self.slots.entry(key).or_insert_with(|| {
                created = true;
                PrefixObs::default()
            });
            slot.peers.insert(
                pk,
                PeerPath {
                    origin: ev.origin,
                    path: ev.path.clone(),
                    peer_asn: ev.peer_asn,
                    label,
                    ts: ev.ts,
                },
            );
        }
        if created {
            self.by_prefix
                .entry(ev.prefix)
                .or_default()
                .insert(sid);
            self.tracked_set.insert(ev.prefix);
        }
        created
    }

    /// Apply a withdraw: remove this peer's entry for the prefix.
    /// Returns (slot_now_empty, peers_remaining_for_prefix).
    pub fn withdraw(&self, ev: &BgpEvent) -> (bool, usize) {
        let sid = self.slot_id(ev);
        let key = (sid.0.clone(), sid.1.clone(), ev.prefix);
        let mut empty = false;
        if let Some(mut slot) = self.slots.get_mut(&key) {
            // label/pk only matter when the slot exists; ghost
            // withdraws skip the String alloc entirely
            let label = Self::peer_label(ev);
            let pk = peer_key(&label, ev.peer_asn, &sid.1);
            slot.peers.remove(&pk);
            empty = slot.peers.is_empty();
        }
        if empty {
            self.slots.remove(&key);
            if let Some(mut set) = self.by_prefix.get_mut(&ev.prefix) {
                set.remove(&sid);
                if set.is_empty() {
                    drop(set);
                    self.by_prefix.remove(&ev.prefix);
                    self.tracked_set.remove(&ev.prefix);
                }
            }
        }
        (empty, self.peer_count(ev.prefix, None, &[]))
    }

    /// Distinct peers currently announcing `prefix`, optionally
   /// filtered to one origin ASN. `skip_sources` excludes peers from
    /// those sources (snapshot-syncing).
    pub fn peer_count(&self, prefix: Prefix, origin: Option<u32>, skip_sources: &[Arc<str>]) -> usize {
        let Some(set) = self.by_prefix.get(&prefix) else {
            return 0;
        };
        let mut n = 0usize;
        for (src, coll) in set.iter() {
            if skip_sources.iter().any(|s| s == src) {
                continue;
            }
            let key = (src.clone(), coll.clone(), prefix);
            if let Some(slot) = self.slots.get(&key) {
                for p in slot.peers.values() {
                    if origin.map(|o| p.origin == Some(o)).unwrap_or(true) {
                        n += 1;
                    }
                }
            }
        }
        n
    }

    /// All peer paths for `prefix` (for alert details / UI).
    pub fn paths_for(&self, prefix: Prefix, limit: usize) -> Vec<PeerPath> {
        let mut out = Vec::new();
        if let Some(set) = self.by_prefix.get(&prefix) {
            'outer: for (src, coll) in set.iter() {
                let key = (src.clone(), coll.clone(), prefix);
                if let Some(slot) = self.slots.get(&key) {
                    for p in slot.peers.values() {
                        out.push(p.clone());
                        if out.len() >= limit {
                            break 'outer;
                        }
                    }
                }
            }
        }
        out
    }

    /// Origins currently seen for `prefix` -> peer count.
    pub fn origins_for(&self, prefix: Prefix) -> HashMap<u32, usize> {
        self.origins_for_filtered(prefix, &[])
    }

    /// origins_for skipping sources currently in snapshot-sync (same
    /// exclusion semantics as peer_count).
    pub fn origins_for_filtered(
        &self,
        prefix: Prefix,
        skip_sources: &[Arc<str>],
    ) -> HashMap<u32, usize> {
        let mut m: HashMap<u32, usize> = HashMap::new();
        if let Some(set) = self.by_prefix.get(&prefix) {
            for (src, coll) in set.iter() {
                if skip_sources.iter().any(|s| s == src) {
                    continue;
                }
                let key = (src.clone(), coll.clone(), prefix);
                if let Some(slot) = self.slots.get(&key) {
                    for p in slot.peers.values() {
                        if let Some(o) = p.origin {
                            *m.entry(o).or_default() += 1;
                        }
                    }
                }
            }
        }
        m
    }

    /// Drop every slot for `source` (all collectors/prefixes) and
    /// fix the indexes. Used on snapshot Begin, source removal, and
    /// stale-source expiry.
    pub fn clear_source(&self, source: &str) {
        let doomed: Vec<SlotKey> = self
            .slots
            .iter()
            .filter(|e| &*e.key().0 == source)
            .map(|e| e.key().clone())
            .collect();
        for k in doomed {
            self.slots.remove(&k);
            if let Some(mut set) = self.by_prefix.get_mut(&k.2) {
                set.remove(&(k.0.clone(), k.1.clone()));
                if set.is_empty() {
                    drop(set);
                    self.by_prefix.remove(&k.2);
                    self.tracked_set.remove(&k.2);
                }
            }
        }
    }

    /// Mark a source as snapshot-syncing (Begin) or done (End).
    pub fn snapshot(&self, source: &str, _collector: &str, phase: SnapshotPhase) {
        match phase {
            SnapshotPhase::Begin => {
                self.syncing.insert(self.intern(source), true);
                // wipe this source's slots: they will be repopulated
                // by the incoming snapshot rows
                self.clear_source(source);
            }
            SnapshotPhase::End => {
                self.syncing.remove(source);
            }
        }
    }

    /// Sources currently syncing (for peer-count exclusions).
    pub fn syncing_sources(&self) -> Vec<Arc<str>> {
        self.syncing.iter().map(|e| e.key().clone()).collect()
    }

    /// Is any slot currently tracking this prefix?
    pub fn is_tracked(&self, prefix: &Prefix) -> bool {
        self.tracked_set.contains(prefix)
    }

    /// Number of distinct tracked prefixes.
    pub fn tracked_count(&self) -> usize {
        self.tracked_set.len()
    }

    /// All tracked prefixes (sorted, capped at `limit`).
    pub fn tracked_prefixes(&self, limit: usize) -> Vec<String> {
        let mut v: Vec<String> = self
            .tracked_set
            .iter()
            .map(|p| p.text())
            .collect();
        v.sort();
        v.truncate(limit);
        v
    }

    /// Drop every slot for `prefix`: used when the last watch covering
    /// it is removed/disabled so peer paths don't linger as ghosts.
    /// ASN-monitored traffic simply re-tracks on the next announce.
    pub fn remove_prefix(&self, prefix: &Prefix) {
        let sids: Vec<SlotId> = self
            .by_prefix
            .get(prefix)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default();
        for (src, coll) in sids {
            self.slots.remove(&(src, coll, *prefix));
        }
        self.by_prefix.remove(prefix);
        self.tracked_set.remove(prefix);
    }

    /// All tracked prefixes as Prefix values (uncapped; for sweeps).
    pub fn tracked_vec(&self) -> Vec<Prefix> {
        self.tracked_set.iter().map(|p| *p).collect()
    }

    /// Distinct origins for `prefix` with one representative AS path
    /// each, skipping `skip_sources` (snapshot-syncing). Bounded by the
    /// number of origins, not peers.
    pub fn origin_paths(&self, prefix: Prefix, skip_sources: &[Arc<str>]) -> Vec<(u32, AsPath)> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        if let Some(set) = self.by_prefix.get(&prefix) {
            for (src, coll) in set.iter() {
                if skip_sources.iter().any(|s| s == src) {
                    continue;
                }
                let key = (src.clone(), coll.clone(), prefix);
                if let Some(slot) = self.slots.get(&key) {
                    for p in slot.peers.values() {
                        if let Some(o) = p.origin {
                            if seen.insert(o) {
                                out.push((o, p.path.clone()));
                            }
                        }
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xbgpmon_core::EventKind;

    fn ev(
        kind: EventKind,
        source: &str,
        collector: Option<&str>,
        peer: &str,
        peer_asn: Option<u32>,
        prefix: &str,
        path: Vec<u32>,
    ) -> BgpEvent {
        BgpEvent {
            kind,
            source: source.into(),
            collector: collector.map(|c| c.into()),
            peer: Some(peer.into()),
            peer_asn,
            prefix: Prefix::parse(prefix).unwrap(),
            origin: path.last().copied(),
            path: AsPath::new(path),
            next_hop: None,
            communities: vec![],
            ts: 0,
            possible_ris: false,
        }
    }

    /// Announce/withdraw pair sharing peer identity (peer_key must
    /// match for the withdraw to find the announce's slot entry).
    fn ann(
        source: &str,
        collector: Option<&str>,
        peer: &str,
        peer_asn: u32,
        prefix: &str,
        path: Vec<u32>,
    ) -> BgpEvent {
        ev(EventKind::Announce, source, collector, peer, Some(peer_asn), prefix, path)
    }

    fn wd(
        source: &str,
        collector: Option<&str>,
        peer: &str,
        peer_asn: u32,
        prefix: &str,
    ) -> BgpEvent {
        ev(EventKind::Withdraw, source, collector, peer, Some(peer_asn), prefix, vec![])
    }

    #[test]
    fn announce_withdraw_lifecycle() {
        let rib = Rib::new();
        let pfx = Prefix::parse("203.0.113.0/24").unwrap();

        // two peers on one collector slot + one on another source
        assert!(rib.announce(&ann(
            "ris", Some("rrc00"), "10.0.0.1", 64512,
            "203.0.113.0/24", vec![64512, 3356],
        )));
        assert!(!rib.announce(&ann(
            "ris", Some("rrc00"), "10.0.0.2", 64512,
            "203.0.113.0/24", vec![64512, 3356],
        )));
        assert!(rib.announce(&ann(
            "feed", Some("f1"), "10.0.0.3", 64600,
            "203.0.113.0/24", vec![64600],
        )));

        assert!(rib.is_tracked(&pfx));
        assert_eq!(rib.peer_count(pfx, None, &[]), 3);
        // origin = rightmost path AS: ris paths end in 3356
        assert_eq!(rib.peer_count(pfx, Some(3356), &[]), 2);
        assert_eq!(rib.peer_count(pfx, Some(64600), &[]), 1);
        let origins = rib.origins_for(pfx);
        assert_eq!(origins.get(&3356), Some(&2));
        assert_eq!(origins.get(&64600), Some(&1));

        // same peer re-announces with a new path: replaces, no dup
        // (peer_asn is the peer router's own ASN -- stable per peer)
        rib.announce(&ann(
            "ris", Some("rrc00"), "10.0.0.1", 64512,
            "203.0.113.0/24", vec![64513, 3356],
        ));
        assert_eq!(rib.peer_count(pfx, None, &[]), 3);
        assert_eq!(rib.peer_count(pfx, Some(3356), &[]), 2);

        // withdraw one peer; slot survives while peers remain
        let (empty, left) = rib.withdraw(&wd(
            "ris", Some("rrc00"), "10.0.0.1", 64512,
            "203.0.113.0/24",
        ));
        assert!(!empty);
        assert_eq!(left, 2);
        // ghost withdraw for an unknown peer changes nothing
        let (empty2, left2) = rib.withdraw(&wd(
            "ris", Some("rrc00"), "10.9.9.9", 64512,
            "203.0.113.0/24",
        ));
        assert!(!empty2);
        assert_eq!(left2, 2);

        // drain the rest -> prefix untracked
        rib.withdraw(&wd(
            "ris", Some("rrc00"), "10.0.0.2", 64512,
            "203.0.113.0/24",
        ));
        rib.withdraw(&wd(
            "feed", Some("f1"), "10.0.0.3", 64600,
            "203.0.113.0/24",
        ));
        assert!(!rib.is_tracked(&pfx));
        assert_eq!(rib.peer_count(pfx, None, &[]), 0);
    }

    #[test]
    fn snapshot_begin_wipes_and_syncing_excludes() {
        let rib = Rib::new();
        let pfx = Prefix::parse("203.0.113.0/24").unwrap();
        rib.announce(&ann(
            "mrt", Some("dump"), "10.0.0.1", 64512,
            "203.0.113.0/24", vec![64512],
        ));
        assert_eq!(rib.peer_count(pfx, None, &[]), 1);

        rib.snapshot("mrt", "dump", SnapshotPhase::Begin);
        // source slots wiped; syncing list excludes it from counts
        assert_eq!(rib.peer_count(pfx, None, &rib.syncing_sources()), 0);
        assert_eq!(rib.syncing_sources().len(), 1);

        rib.snapshot("mrt", "dump", SnapshotPhase::End);
        assert!(rib.syncing_sources().is_empty());
    }

    #[test]
    fn remove_prefix_drops_tracking() {
        let rib = Rib::new();
        let pfx = Prefix::parse("203.0.113.0/24").unwrap();
        rib.announce(&ann(
            "ris", Some("rrc00"), "10.0.0.1", 64512,
            "203.0.113.0/24", vec![64512],
        ));
        rib.remove_prefix(&pfx);
        assert!(!rib.is_tracked(&pfx));
        assert_eq!(rib.peer_count(pfx, None, &[]), 0);
        assert!(rib.paths_for(pfx, 10).is_empty());
    }

    #[test]
    fn origin_paths_dedupes_origins() {
        let rib = Rib::new();
        let pfx = Prefix::parse("203.0.113.0/24").unwrap();
        for peer in ["10.0.0.1", "10.0.0.2", "10.0.0.3"] {
            rib.announce(&ann(
                "ris", Some("rrc00"), peer, 64512,
                "203.0.113.0/24", vec![64512, 3356],
            ));
        }
        rib.announce(&ann(
            "ris", Some("rrc00"), "10.0.0.9", 64600,
            "203.0.113.0/24", vec![64600],
        ));
        let paths = rib.origin_paths(pfx, &[]);
        assert_eq!(paths.len(), 2);
        assert!(paths.iter().any(|(o, _)| *o == 3356));
        assert!(paths.iter().any(|(o, _)| *o == 64600));
    }
}
