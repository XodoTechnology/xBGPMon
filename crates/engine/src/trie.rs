//! Binary radix trie over prefix bits, mapping covering prefixes to
//! watch ids. Two arenas (v4/v6) inside one struct.

use std::collections::HashSet;
use xbgpmon_core::Prefix;

const NONE: u32 = u32::MAX;

#[derive(Debug, Default)]
struct Node {
    child: [u32; 2],
    /// watch ids terminating exactly at this node
    watches: Vec<i64>,
}

#[derive(Debug)]
struct Trie {
    nodes: Vec<Node>,
}

impl Default for Trie {
    fn default() -> Self {
        Self::new()
    }
}

impl Trie {
    fn new() -> Self {
        Self {
            nodes: vec![Node { child: [NONE; 2], watches: Vec::new() }],
        }
    }

    fn bit(start: &[u8; 16], afi: u8, i: u8) -> usize {
        let off = if afi == 4 { 12usize } else { 0usize };
        let idx = i as usize;
        ((start[off + idx / 8] >> (7 - (idx % 8))) & 1) as usize
    }

    fn node_for(&mut self, afi: u8, start: &[u8; 16], len: u8, create: bool) -> Option<u32> {
        let mut node = 0u32;
        for i in 0..len {
            let b = Self::bit(start, afi, i);
            let next = self.nodes[node as usize].child[b];
            if next == NONE {
                if !create {
                    return None;
                }
                let ni = self.nodes.len() as u32;
                self.nodes.push(Node { child: [NONE; 2], watches: Vec::new() });
                self.nodes[node as usize].child[b] = ni;
                node = ni;
            } else {
                node = next;
            }
        }
        Some(node)
    }

    fn insert(&mut self, afi: u8, start: &[u8; 16], len: u8, id: i64) {
        if let Some(n) = self.node_for(afi, start, len, true) {
            let v = &mut self.nodes[n as usize].watches;
            if !v.contains(&id) {
                v.push(id);
            }
        }
    }

    fn remove(&mut self, afi: u8, start: &[u8; 16], len: u8, id: i64) {
        if let Some(n) = self.node_for(afi, start, len, false) {
            let v = &mut self.nodes[n as usize].watches;
            v.retain(|&x| x != id);
        }
    }

    /// All watch ids stored at depths 0..=len along `start`'s path --
    /// i.e. every watch prefix covering (start,len).
    fn collect<F: FnMut(i64)>(&self, afi: u8, start: &[u8; 16], len: u8, mut f: F) {
        for &id in &self.nodes[0].watches {
            f(id);
        }
        let mut node = 0u32;
        for i in 0..len {
            let b = Self::bit(start, afi, i);
            let next = self.nodes[node as usize].child[b];
            if next == NONE {
                return;
            }
            node = next;
            for &id in &self.nodes[node as usize].watches {
                f(id);
            }
        }
    }
}

/// Watch index: insert/remove watches, query covering watches for an
/// update prefix.
#[derive(Debug, Default)]
pub struct WatchTrie {
    v4: Trie,
    v6: Trie,
}

impl WatchTrie {
    pub fn new() -> Self {
        Self { v4: Trie::new(), v6: Trie::new() }
    }

    fn trie(&mut self, afi: u8) -> &mut Trie {
        if afi == 4 { &mut self.v4 } else { &mut self.v6 }
    }
    fn trie_ref(&self, afi: u8) -> &Trie {
        if afi == 4 { &self.v4 } else { &self.v6 }
    }

    /// Insert `id` for watch prefix `p`.
    pub fn insert(&mut self, p: &Prefix, id: i64) {
        self.trie(p.afi).insert(p.afi, &p.start, p.len, id);
    }

    /// Remove `id` from watch prefix `p`.
    pub fn remove(&mut self, p: &Prefix, id: i64) {
        self.trie(p.afi).remove(p.afi, &p.start, p.len, id);
    }

    /// All watch ids whose prefix covers `p` (equal or less-specific).
    pub fn covering(&self, p: &Prefix) -> Vec<i64> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        self.trie_ref(p.afi).collect(p.afi, &p.start, p.len, |id| {
            if seen.insert(id) {
                out.push(id);
            }
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covering_lookup() {
        let mut t = WatchTrie::new();
        let w1 = Prefix::parse("1.0.0.0/8").unwrap();
        let w2 = Prefix::parse("1.2.3.0/24").unwrap();
        let w3 = Prefix::parse("5.0.0.0/8").unwrap();
        t.insert(&w1, 1);
        t.insert(&w2, 2);
        t.insert(&w3, 3);

        // update for 1.2.3.4/32 -> covered by /8 and /24
        let u = Prefix::parse("1.2.3.4/32").unwrap();
        let mut ids = t.covering(&u);
        ids.sort();
        assert_eq!(ids, vec![1, 2]);

        // update for 1.2.3.0/24 exact -> /8 + /24
        let u2 = Prefix::parse("1.2.3.0/24").unwrap();
        let mut ids2 = t.covering(&u2);
        ids2.sort();
        assert_eq!(ids2, vec![1, 2]);

        // less-specific update 1.0.0.0/8 -> only /8 watch (w2 /24 can't cover)
        let u3 = Prefix::parse("1.0.0.0/8").unwrap();
        assert_eq!(t.covering(&u3), vec![1]);

        // unrelated
        let u4 = Prefix::parse("9.9.9.0/24").unwrap();
        assert!(t.covering(&u4).is_empty());

        // remove
        t.remove(&w2, 2);
        assert_eq!(t.covering(&u), vec![1]);
    }

    #[test]
    fn v6_works() {
        let mut t = WatchTrie::new();
        let w = Prefix::parse("2001:db8::/32").unwrap();
        t.insert(&w, 7);
        let u = Prefix::parse("2001:db8:1::/48").unwrap();
        assert_eq!(t.covering(&u), vec![7]);
        let u4 = Prefix::parse("2001:db9::/32").unwrap();
        assert!(t.covering(&u4).is_empty());
    }
}
