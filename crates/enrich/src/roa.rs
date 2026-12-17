//! RPKI ROA set + Route Origin Validation (RFC 6483).
//!
//! ROAs arrive from the RTR client (or the irrd3 HTTP fallback) and
//! are stored in a `RoaSet`: a per-AFI binary trie over prefix bits
//! for fast covering lookups on the BGP hot path, plus flat vectors
//! for iteration. Withdrawals tombstone entries; the trie is rebuilt
//! when dead entries exceed a threshold.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use xbgpmon_core::Prefix;
use xbgpmon_pfx as pfx;

/// One ROA: `asn` may originate `prefix` with lengths up to `max_len`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Roa {
    pub afi: u8,
    /// Canonical "a.b.c.d/n" text.
    pub prefix: String,
    /// Parsed prefix (start masked, len = prefix len).
    #[serde(skip)]
    pub pfx: Option<Prefix>,
    /// Maximum announced length authorized by this ROA.
    pub max_len: u8,
    pub asn: u32,
    /// Trust anchor name when known ("APNIC", "RIPE", ...).
    pub ta: Option<String>,
    /// RTR serial this ROA was learned/changed at.
    pub serial: i64,
    /// Tombstone: withdrawn but not yet compacted away.
    #[serde(skip)]
    pub dead: bool,
}

/// RFC 6483 result for an (prefix, ASN) announcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Rov {
    Valid,
    Invalid,
    NotFound,
}

impl Rov {
    pub fn as_str(&self) -> &'static str {
        match self {
            Rov::Valid => "valid",
            Rov::Invalid => "invalid",
            Rov::NotFound => "not-found",
        }
    }
}

/// ASPA provider set for an ASN (RFC 9230), used by ASPA path checks.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Aspa {
    pub customer: u32,
    pub providers: Vec<u32>,
}

// ---------------- trie ----------------

/// Compact binary trie node arena. child[0/1] = node index or NONE.
const NONE: u32 = u32::MAX;

#[derive(Debug)]
struct TNode {
    child: [u32; 2],
    /// indices into the flat roa vec terminating at this node
    roas: Vec<u32>,
}

#[derive(Debug, Default)]
struct RoaTrie {
    nodes: Vec<TNode>,
}

impl RoaTrie {
    fn new() -> Self {
        Self {
            nodes: vec![TNode { child: [NONE; 2], roas: Vec::new() }],
        }
    }

    fn bit(addr: &[u8; 16], afi: u8, i: u8) -> u8 {
        // v4 bits live at offset 12; v6 at offset 0
        let off = if afi == 4 { 12usize } else { 0usize };
        let bit_idx = i as usize;
        let byte = addr[off + bit_idx / 8];
        (byte >> (7 - (bit_idx % 8))) & 1
    }

    fn insert(&mut self, afi: u8, start: &[u8; 16], len: u8, idx: u32) {
        let mut node = 0u32;
        for i in 0..len {
            let b = Self::bit(start, afi, i) as usize;
            if self.nodes[node as usize].child[b] == NONE {
                let ni = self.nodes.len() as u32;
                self.nodes.push(TNode { child: [NONE; 2], roas: Vec::new() });
                self.nodes[node as usize].child[b] = ni;
            }
            node = self.nodes[node as usize].child[b];
        }
        self.nodes[node as usize].roas.push(idx);
    }

    /// Visit every ROA index stored at depths <= `len` along `start`'s
    /// bit path -- i.e. every ROA prefix that covers (start,len).
    fn for_each_covering<F: FnMut(u32)>(&self, afi: u8, start: &[u8; 16], len: u8, mut f: F) {
        let mut node = 0u32;
        // depth-0 ROAs (/0) cover everything
        for &idx in &self.nodes[0].roas {
            f(idx);
        }
        for i in 0..len {
            let b = Self::bit(start, afi, i) as usize;
            let next = self.nodes[node as usize].child[b];
            if next == NONE {
                return;
            }
            node = next;
            for &idx in &self.nodes[node as usize].roas {
                f(idx);
            }
        }
    }
}

// ---------------- set ----------------

/// The full RPKI view.
#[derive(Debug)]
pub struct RoaSet {
    /// Flat ROA store; trie nodes reference indices here.
    roas: Vec<Roa>,
    trie4: RoaTrie,
    trie6: RoaTrie,
    /// (afi,start,len,asn) -> roas index, for withdraw lookups.
    index: BTreeMap<(u8, [u8; 16], u8, u32), u32>,
    aspas: BTreeMap<u32, Aspa>,
    /// RTR session serial this snapshot corresponds to.
    pub serial: i64,
    /// Wall-clock of last successful sync.
    pub synced_at: Option<chrono::DateTime<chrono::Utc>>,
    dead_count: usize,
}

impl Default for RoaSet {
    fn default() -> Self {
        Self::new()
    }
}

impl RoaSet {
    pub fn new() -> Self {
        Self {
            roas: Vec::new(),
            trie4: RoaTrie::new(),
            trie6: RoaTrie::new(),
            index: BTreeMap::new(),
            aspas: BTreeMap::new(),
            serial: 0,
            synced_at: None,
            dead_count: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.roas.len() - self.dead_count
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Insert/replace a ROA (announce).
    pub fn add_roa(&mut self, mut roa: Roa) {
        let Some(p) = roa.pfx else { return };
        roa.dead = false;
        let k = (roa.afi, p.start, p.len, roa.asn);
        if let Some(&old) = self.index.get(&k) {
            // replace in place: update fields, keep index/trie entry
            self.roas[old as usize] = roa;
            return;
        }
        let idx = self.roas.len() as u32;
        let trie = if roa.afi == 4 { &mut self.trie4 } else { &mut self.trie6 };
        trie.insert(roa.afi, &p.start, p.len, idx);
        self.index.insert(k, idx);
        self.roas.push(roa);
    }

    /// Withdraw the ROA for (prefix, asn).
    pub fn remove_roa(&mut self, prefix: &Prefix, asn: u32) {
        let k = (prefix.afi, prefix.start, prefix.len, asn);
        if let Some(idx) = self.index.remove(&k) {
            self.roas[idx as usize].dead = true;
            self.dead_count += 1;
        }
    }

    /// Withdraw by exact ROA match fields (used by RTR deltas where
    /// the PDU carries prefix+len+maxlen+asn).
    pub fn remove_roa_full(&mut self, afi: u8, start: &[u8; 16], len: u8, asn: u32) {
        let p = Prefix { afi, len, start: *start };
        self.remove_roa(&p, asn);
    }

    pub fn add_aspa(&mut self, customer: u32, providers: Vec<u32>) {
        self.aspas.insert(customer, Aspa { customer, providers });
    }

    pub fn remove_aspa(&mut self, customer: u32) {
        self.aspas.remove(&customer);
    }

    pub fn aspa(&self, customer: u32) -> Option<&Aspa> {
        self.aspas.get(&customer)
    }

    /// All live ROAs.
    pub fn all_roas(&self) -> impl Iterator<Item = &Roa> {
        self.roas.iter().filter(|r| !r.dead)
    }

    /// Live ROAs authored by `asn`.
    pub fn roas_by_asn(&self, asn: u32) -> Vec<&Roa> {
        self.roas.iter().filter(|r| !r.dead && r.asn == asn).collect()
    }

    /// Live ROAs whose prefix covers `prefix` (trie walk, O(len)).
    pub fn covering_roas(&self, prefix: &Prefix) -> Vec<&Roa> {
        let trie = if prefix.afi == 4 { &self.trie4 } else { &self.trie6 };
        let mut out = Vec::new();
        trie.for_each_covering(prefix.afi, &prefix.start, prefix.len, |idx| {
            let r = &self.roas[idx as usize];
            if !r.dead {
                out.push(r);
            }
        });
        out
    }

    /// RFC 6483 route origin validation.
    pub fn rov(&self, prefix: &Prefix, asn: u32) -> Rov {
        let covering = self.covering_roas(prefix);
        if covering.is_empty() {
            return Rov::NotFound;
        }
        for r in covering {
            // covering_roas guarantees r.pfx covers `prefix`; the
            // announced length must additionally be <= max_len.
            if prefix.len <= r.max_len && r.asn == asn {
                return Rov::Valid;
            }
        }
        Rov::Invalid
    }

    /// Rebuild tries/index after many withdrawals (call on sync end
    /// when dead_count is high).
    pub fn compact(&mut self) {
        if self.dead_count * 5 < self.roas.len() {
            return; // <20% dead -- not worth it
        }
        let mut fresh = RoaSet::new();
        fresh.serial = self.serial;
        fresh.synced_at = self.synced_at;
        fresh.aspas = std::mem::take(&mut self.aspas);
        for r in self.roas.drain(..).filter(|r| !r.dead) {
            fresh.add_roa(r);
        }
        *self = fresh;
    }
}

/// Parse an ROA from irrd3's `/api/rov` vrps entries or `/api/roas`
/// rows: {afi, prefix, max_len, asn} (+ optional ta, serial).
pub fn roa_from_json(v: &serde_json::Value) -> Option<Roa> {
    let afi = v.get("afi").and_then(|x| x.as_u64())? as u8;
    let prefix_text = v.get("prefix").and_then(|x| x.as_str())?;
    let pr = pfx::range(prefix_text)?;
    Some(Roa {
        afi,
        prefix: pr.text,
        pfx: Some(Prefix { afi: pr.afi, len: pr.len, start: pr.start }),
        max_len: v
            .get("max_len")
            .and_then(|x| x.as_u64())
            .map(|n| n as u8)
            .unwrap_or(pr.len),
        asn: v.get("asn").and_then(|x| x.as_u64())? as u32,
        ta: v.get("ta").and_then(|x| x.as_str()).map(String::from),
        serial: v.get("serial").and_then(|x| x.as_i64()).unwrap_or(0),
        dead: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roa(prefix: &str, max_len: u8, asn: u32) -> Roa {
        let pr = pfx::range(prefix).unwrap();
        Roa {
            afi: pr.afi,
            prefix: pr.text.clone(),
            pfx: Some(Prefix { afi: pr.afi, len: pr.len, start: pr.start }),
            max_len,
            asn,
            ta: None,
            serial: 0,
            dead: false,
        }
    }

    #[test]
    fn rov_states() {
        let mut set = RoaSet::new();
        set.add_roa(roa("1.1.1.0/24", 24, 13335));
        set.add_roa(roa("2.0.0.0/8", 16, 3356));

        let p = Prefix::parse("1.1.1.0/24").unwrap();
        assert_eq!(set.rov(&p, 13335), Rov::Valid);
        assert_eq!(set.rov(&p, 64496), Rov::Invalid);

        let p25 = Prefix::parse("1.1.1.128/25").unwrap();
        assert_eq!(set.rov(&p25, 13335), Rov::Invalid);

        let p9 = Prefix::parse("9.9.9.0/24").unwrap();
        assert_eq!(set.rov(&p9, 13335), Rov::NotFound);

        let p16 = Prefix::parse("2.1.0.0/16").unwrap();
        assert_eq!(set.rov(&p16, 3356), Rov::Valid);
        let p17 = Prefix::parse("2.1.0.0/17").unwrap();
        assert_eq!(set.rov(&p17, 3356), Rov::Invalid);
    }

    #[test]
    fn withdraw_and_covering() {
        let mut set = RoaSet::new();
        set.add_roa(roa("10.0.0.0/8", 24, 64500));
        set.add_roa(roa("10.1.0.0/16", 24, 64501));

        let p = Prefix::parse("10.1.2.0/24").unwrap();
        assert_eq!(set.covering_roas(&p).len(), 2);
        assert_eq!(set.rov(&p, 64501), Rov::Valid);
        assert_eq!(set.rov(&p, 64500), Rov::Valid); // /8 max_len 24 covers /24

        set.remove_roa(&Prefix::parse("10.1.0.0/16").unwrap(), 64501);
        assert_eq!(set.covering_roas(&p).len(), 1);
        assert_eq!(set.rov(&p, 64501), Rov::Invalid);
        assert_eq!(set.rov(&p, 64500), Rov::Valid);
    }
}
