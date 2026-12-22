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
        // Clamp to the address space: callers are expected to
        // validate, but a len > bits would index out of bounds.
        let len = len.min(if afi == 4 { 32 } else { 128 });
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
        let len = len.min(if afi == 4 { 32 } else { 128 });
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
    /// RTR session serial this snapshot corresponds to (legacy
    /// single-source field; mirrors the most recent write).
    pub serial: i64,
    /// Per-source RTR session serials keyed by configured endpoint
    /// ("host:port"). Empty on single-source/v1 snapshots; readers
    /// fall back to `serial` in that case.
    pub serials: BTreeMap<String, i64>,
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
            serials: BTreeMap::new(),
            synced_at: None,
            dead_count: 0,
        }
    }

    /// Session serial for one RTR endpoint. Falls back to the legacy
    /// `serial` field when no per-source map exists (v1 snapshots or
    /// pre-multi-RTR state).
    pub fn serial_for(&self, key: &str) -> i64 {
        if let Some(s) = self.serials.get(key) {
            return *s;
        }
        if self.serials.is_empty() {
            self.serial
        } else {
            0
        }
    }

    /// Record an EOD serial for one RTR endpoint. `serial` mirrors
    /// the latest write so single-source readers keep working.
    pub fn set_serial_for(&mut self, key: &str, s: i64) {
        self.serials.insert(key.to_string(), s);
        self.serial = s;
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
        // Reject lengths outside the address space: pfx::mask no-ops
        // on len > bits and the trie would index out of bounds.
        let bits = if p.afi == 4 { 32 } else { 128 };
        if p.len > bits || roa.max_len > bits {
            return;
        }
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
        fresh.serials = self.serials.clone();
        fresh.synced_at = self.synced_at;
        fresh.aspas = std::mem::take(&mut self.aspas);
        for r in self.roas.drain(..).filter(|r| !r.dead) {
            fresh.add_roa(r);
        }
        *self = fresh;
    }

    // ---------------- restart snapshot ----------------
    //
    // Compact binary dump of the live set + RTR session serial so a
    // restart can resume with a Serial Query (deltas only) instead of
    // a full ~1M-PDU table sync. Format:
    //   magic "XBROA1" (6B) | version u16 | serial i64 | n_roas u32
    //   per ROA: afi u8 | pfx_len u8 | max_len u8 | asn u32 |
    //            start[16] | ta_len u8 | ta bytes
    //   n_aspas u32 | per ASPA: customer u32 | n_prov u16 | prov u32..
    //   checksum u32 (FNV-1a over all preceding bytes)

    /// Serialize live ROAs + ASPAs + serial. ~25 bytes per ROA.
    pub fn export_snapshot(&self) -> Vec<u8> {
        let live: Vec<&Roa> = self
            .roas
            .iter()
            .filter(|r| !r.dead && r.pfx.is_some())
            .collect();
        let mut out = Vec::with_capacity(live.len() * 26 + self.aspas.len() * 16 + 32);
        out.extend_from_slice(b"XBROA1");
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&self.serial.to_be_bytes());
        out.extend_from_slice(&(live.len() as u32).to_be_bytes());
        for r in live {
            let p = r.pfx.unwrap();
            out.push(r.afi);
            out.push(p.len);
            out.push(r.max_len);
            out.extend_from_slice(&r.asn.to_be_bytes());
            out.extend_from_slice(&p.start);
            let ta = r.ta.as_deref().unwrap_or("");
            out.push(ta.len().min(255) as u8);
            out.extend_from_slice(&ta.as_bytes()[..ta.len().min(255)]);
        }
        out.extend_from_slice(&(self.aspas.len() as u32).to_be_bytes());
        for a in self.aspas.values() {
            out.extend_from_slice(&a.customer.to_be_bytes());
            out.extend_from_slice(&(a.providers.len().min(u16::MAX as usize) as u16).to_be_bytes());
            for pr in a.providers.iter().take(u16::MAX as usize) {
                out.extend_from_slice(&pr.to_be_bytes());
            }
        }
        // Per-source RTR serials, appended after ASPAs. v1 readers
        // stop after the ASPA block and ignore this trailer; the
        // checksum still covers it.
        out.extend_from_slice(&(self.serials.len() as u32).to_be_bytes());
        for (key, s) in &self.serials {
            let kb = key.as_bytes();
            out.push(kb.len().min(255) as u8);
            out.extend_from_slice(&kb[..kb.len().min(255)]);
            out.extend_from_slice(&s.to_be_bytes());
        }
        let sum = snapshot_checksum(&out);
        out.extend_from_slice(&sum.to_be_bytes());
        out
    }

    /// Parse a snapshot produced by `export_snapshot`. Returns None on
    /// checksum mismatch, truncation, or invalid fields (caller falls
    /// back to full sync). Tries/index are rebuilt via `add_roa`.
    pub fn import_snapshot(data: &[u8]) -> Option<Self> {
        fn take<'a>(d: &'a [u8], o: &mut usize, n: usize) -> Option<&'a [u8]> {
            if *o + n > d.len() {
                return None;
            }
            let s = &d[*o..*o + n];
            *o += n;
            Some(s)
        }
        if data.len() < 12 || &data[..6] != b"XBROA1" {
            return None;
        }
        // Trailing u32 is the FNV-1a checksum of everything before it.
        let body_len = data.len() - 4;
        let expect = u32::from_be_bytes(data[body_len..].try_into().ok()?);
        if snapshot_checksum(&data[..body_len]) != expect {
            return None;
        }
        let data = &data[..body_len];
        if u16::from_be_bytes(data[6..8].try_into().ok()?) != 1 {
            return None;
        }
        let mut o = 8usize;
        let serial = i64::from_be_bytes(take(data, &mut o, 8)?.try_into().ok()?);
        let n_roas = u32::from_be_bytes(take(data, &mut o, 4)?.try_into().ok()?) as usize;
        let mut set = RoaSet::new();
        set.serial = serial;
        set.synced_at = Some(chrono::Utc::now());
        for _ in 0..n_roas {
            let hdr = take(data, &mut o, 24)?;
            let afi = hdr[0];
            let len = hdr[1];
            let max_len = hdr[2];
            let bits = match afi {
                4 => 32u8,
                6 => 128,
                _ => return None,
            };
            if len > bits || max_len > bits {
                return None;
            }
            let asn = u32::from_be_bytes(hdr[3..7].try_into().ok()?);
            let mut start = [0u8; 16];
            start.copy_from_slice(&hdr[7..23]);
            // Host bits must be zero for a canonical prefix; mask
            // anyway so a hand-edited/corrupt file can't smuggle a
            // non-canonical start into the trie.
            let start = pfx::mask(&start, len, bits);
            let ta_len = hdr[23] as usize;
            let ta_bytes = take(data, &mut o, ta_len)?;
            let ta = if ta_len > 0 {
                Some(String::from_utf8_lossy(ta_bytes).into_owned())
            } else {
                None
            };
            set.add_roa(Roa {
                afi,
                prefix: pfx::text(&start, afi, len),
                pfx: Some(Prefix { afi, len, start }),
                max_len,
                asn,
                ta,
                serial,
                dead: false,
            });
        }
        let n_aspas = u32::from_be_bytes(take(data, &mut o, 4)?.try_into().ok()?) as usize;
        for _ in 0..n_aspas {
            let cust = take(data, &mut o, 4)?;
            let customer = u32::from_be_bytes(cust.try_into().ok()?);
            let np = take(data, &mut o, 2)?;
            let n_prov = u16::from_be_bytes(np.try_into().ok()?) as usize;
            let mut providers = Vec::with_capacity(n_prov);
            for _ in 0..n_prov {
                let pb = take(data, &mut o, 4)?;
                providers.push(u32::from_be_bytes(pb.try_into().ok()?));
            }
            set.add_aspa(customer, providers);
        }
        // Optional per-source serial trailer (absent in v1 files).
        // A truncated/malformed trailer just yields an empty map --
        // serial_for then falls back to the header serial.
        if o + 4 <= data.len() {
            let n_ser = u32::from_be_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]) as usize;
            o += 4;
            for _ in 0..n_ser.min(64) {
                let Some(&klen) = data.get(o) else { break };
                o += 1;
                let Some(kb) = take(data, &mut o, klen as usize) else { break };
                let Some(sb) = take(data, &mut o, 8) else { break };
                let key = String::from_utf8_lossy(kb).into_owned();
                let s = i64::from_be_bytes(sb.try_into().ok()?);
                set.serials.insert(key, s);
            }
        }
        Some(set)
    }
}

/// FNV-1a 32 checksum for snapshot integrity.
fn snapshot_checksum(data: &[u8]) -> u32 {
    let mut h = 0x811c9dc5u32;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    h
}

/// Parse an ROA from irrd3's `/api/rov` vrps entries or `/api/roas`
/// rows: {afi, prefix, max_len, asn} (+ optional ta, serial).
pub fn roa_from_json(v: &serde_json::Value) -> Option<Roa> {
    let prefix_text = v.get("prefix").and_then(|x| x.as_str())?;
    let pr = pfx::range(prefix_text)?;
    // The prefix text is authoritative for the address family; a
    // JSON "afi" field that disagrees with it is ignored rather than
    // allowed to mix families.
    let afi = pr.afi;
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
    fn snapshot_roundtrip() {
        let mut set = RoaSet::new();
        set.serial = 424242;
        set.add_roa(roa("1.1.1.0/24", 24, 13335));
        set.add_roa(roa("2001:db8::/32", 48, 64496));
        set.add_aspa(13335, vec![3356, 1299]);
        set.add_roa(roa("9.9.9.0/24", 24, 19281));
        set.remove_roa(&Prefix::parse("9.9.9.0/24").unwrap(), 19281);

        let bytes = set.export_snapshot();
        let loaded = RoaSet::import_snapshot(&bytes).expect("snapshot parses");
        assert_eq!(loaded.serial, 424242);
        assert_eq!(loaded.len(), 2);
        let p = Prefix::parse("1.1.1.0/24").unwrap();
        assert_eq!(loaded.rov(&p, 13335), Rov::Valid);
        assert_eq!(loaded.rov(&p, 64496), Rov::Invalid);
        let p6 = Prefix::parse("2001:db8:1::/48").unwrap();
        assert_eq!(loaded.rov(&p6, 64496), Rov::Valid);
        assert_eq!(loaded.aspa(13335).unwrap().providers, vec![3356, 1299]);

        // corrupt/truncated input -> None, never panic
        assert!(RoaSet::import_snapshot(&[]).is_none());
        assert!(RoaSet::import_snapshot(&bytes[..20]).is_none());
        let mut bad = bytes.clone();
        bad[1] = b'Y';
        assert!(RoaSet::import_snapshot(&bad).is_none());
    }

    #[test]
    fn snapshot_serials_roundtrip() {
        let mut set = RoaSet::new();
        set.add_roa(roa("1.1.1.0/24", 24, 13335));
        set.set_serial_for("irrd3.net:3323", 700);
        set.set_serial_for("rpki.example.com:3323", 42);

        let loaded = RoaSet::import_snapshot(&set.export_snapshot()).unwrap();
        assert_eq!(loaded.serial_for("irrd3.net:3323"), 700);
        assert_eq!(loaded.serial_for("rpki.example.com:3323"), 42);
        // unknown source on a multi-source snapshot -> 0 (full resync)
        assert_eq!(loaded.serial_for("new.example.com:3323"), 0);
        // header serial mirrors the latest write for legacy readers
        assert_eq!(loaded.serial, 42);

        // true v1 file: no serials section at all. An empty-map
        // export ends its body with a 4-byte zero count; strip it
        // and re-checksum to reproduce a pre-trailer snapshot.
        let mut legacy = RoaSet::new();
        legacy.serial = 999;
        legacy.add_roa(roa("2.2.2.0/24", 24, 3356));
        let v2 = legacy.export_snapshot();
        let body_len = v2.len() - 4; // drop checksum
        let mut v1 = v2[..body_len - 4].to_vec(); // drop serials count
        let sum = snapshot_checksum(&v1);
        v1.extend_from_slice(&sum.to_be_bytes());
        let loaded = RoaSet::import_snapshot(&v1).unwrap();
        assert_eq!(loaded.serial_for("anything:3323"), 999);
        assert!(loaded.serials.is_empty());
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
