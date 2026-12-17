//! Observed RIB state: per (source, collector, prefix) the set of
//! peers currently announcing it, with origin + AS path.
//!
//! Only prefixes covered by watches (or announced by monitored ASNs)
//! are tracked -- the watch trie bounds memory.

use dashmap::{DashMap, DashSet};
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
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

/// Slot key: (source, collector, prefix).
pub type SlotKey = (String, String, Prefix);

/// (source, collector) pair used in by_prefix index.
pub type SlotId = (String, String);

#[derive(Debug, Default)]
pub struct Rib {
    /// slot -> observed peers
    slots: DashMap<SlotKey, PrefixObs>,
    /// prefix -> set of (source, collector) slots announcing it
    by_prefix: DashMap<Prefix, HashSet<SlotId>>,
    /// sources currently mid-snapshot (excluded from peer counts)
    syncing: DashMap<String, bool>,
    /// every prefix with at least one live slot (for is_tracked)
    tracked_set: DashSet<Prefix>,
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

    fn slot_id(ev: &BgpEvent) -> SlotId {
        (
            ev.source.clone(),
            ev.collector.clone().unwrap_or_default(),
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
        let sid = Self::slot_id(ev);
        let key = (ev.source.clone(), sid.1.clone(), ev.prefix);
        let pk = peer_key(&Self::peer_label(ev), ev.peer_asn, &sid.1);
        let mut created = false;
        {
            let mut slot = self.slots.entry(key.clone()).or_insert_with(|| {
                created = true;
                PrefixObs::default()
            });
            slot.peers.insert(
                pk,
                PeerPath {
                    origin: ev.origin,
                    path: ev.path.clone(),
                    peer_asn: ev.peer_asn,
                    label: Self::peer_label(ev),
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
        let sid = Self::slot_id(ev);
        let key = (ev.source.clone(), sid.1.clone(), ev.prefix);
        let pk = peer_key(&Self::peer_label(ev), ev.peer_asn, &sid.1);
        let mut empty = false;
        if let Some(mut slot) = self.slots.get_mut(&key) {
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
    pub fn peer_count(&self, prefix: Prefix, origin: Option<u32>, skip_sources: &[String]) -> usize {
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
        skip_sources: &[String],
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

    /// Mark a source as snapshot-syncing (Begin) or done (End).
    pub fn snapshot(&self, source: &str, _collector: &str, phase: SnapshotPhase) {
        match phase {
            SnapshotPhase::Begin => {
                self.syncing.insert(source.to_string(), true);
                // wipe this source's slots: they will be repopulated
                // by the incoming snapshot rows
                let doomed: Vec<SlotKey> = self
                    .slots
                    .iter()
                    .filter(|e| e.key().0 == source)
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
            SnapshotPhase::End => {
                self.syncing.remove(source);
            }
        }
    }

    /// Sources currently syncing (for peer-count exclusions).
    pub fn syncing_sources(&self) -> Vec<String> {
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

    /// All tracked prefixes as Prefix values (uncapped; for sweeps).
    pub fn tracked_vec(&self) -> Vec<Prefix> {
        self.tracked_set.iter().map(|p| *p).collect()
    }

    /// Distinct origins for `prefix` with one representative AS path
    /// each, skipping `skip_sources` (snapshot-syncing). Bounded by the
    /// number of origins, not peers.
    pub fn origin_paths(&self, prefix: Prefix, skip_sources: &[String]) -> Vec<(u32, AsPath)> {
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
