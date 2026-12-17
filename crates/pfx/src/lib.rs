//! Prefix math for xBGPMon.
//!
//! Vendored and adapted from irrdb3's `irrpfx` crate (itself a port of
//! `app/Libraries/Pfx.php`). Addresses are stored as 16-byte arrays
//! (v4 right-aligned into the last 4 bytes), fixed-length big-endian
//! so lexicographic comparisons equal numeric order.
//!
//! The PHP-compatibility shims from the original (php_int, mariadb_str,
//! php_trim) are intentionally dropped; parsing here is strict.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Result of parsing a CIDR/bare address into its canonical range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixRange {
    /// 4 or 6
    pub afi: u8,
    /// masked network start (16-byte form)
    pub start: [u8; 16],
    /// broadcast end (16-byte form)
    pub end: [u8; 16],
    /// prefix length in bits (0..=32 / 0..=128)
    pub len: u8,
    /// canonical "addr/len" text
    pub text: String,
}

fn bits_for(afi: u8) -> u8 {
    if afi == 4 { 32 } else { 128 }
}

/// inet_pton equivalent: parse an IP literal to raw bytes (4 or 16).
fn pton(addr: &str) -> Option<(u8, Vec<u8>)> {
    let ip = IpAddr::from_str(addr.trim()).ok()?;
    match ip {
        IpAddr::V4(v4) => Some((4, v4.octets().to_vec())),
        IpAddr::V6(v6) => Some((6, v6.octets().to_vec())),
    }
}

fn v4_str(b: &[u8]) -> String {
    Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string()
}

fn v6_str(b: &[u8; 16]) -> String {
    Ipv6Addr::from(*b).to_string()
}

/// Pad raw inet_pton output to 16 bytes (v4 -> last 4 bytes).
pub fn normalize(bin: &[u8], afi: u8) -> [u8; 16] {
    let mut out = [0u8; 16];
    if afi == 4 {
        out[12..].copy_from_slice(bin);
    } else {
        out.copy_from_slice(bin);
    }
    out
}

/// Mask a 16-byte address to `len` bits (v4 mask applies at byte offset 12).
pub fn mask(start16: &[u8; 16], len: u8, bits: u8) -> [u8; 16] {
    let mut out = *start16;
    let off = if bits == 32 { 12usize } else { 0usize };
    let mut bit = len;
    while bit < bits {
        let byte = (bit / 8) as usize + off;
        out[byte] &= !(0x80u8 >> (bit % 8));
        bit += 1;
    }
    out
}

/// Broadcast (all host bits set) of a masked start.
fn broadcast(start16: &[u8; 16], len: u8, bits: u8) -> [u8; 16] {
    let mut out = *start16;
    let off = if bits == 32 { 12usize } else { 0usize };
    let mut bit = len;
    while bit < bits {
        let byte = (bit / 8) as usize + off;
        out[byte] |= 0x80u8 >> (bit % 8);
        bit += 1;
    }
    out
}

/// mask() on a raw 16-byte slice. Returns the masked bytes as a Vec.
pub fn mask_vec(start: &[u8], len: u8, bits: u8) -> Vec<u8> {
    let mut arr = [0u8; 16];
    let n = start.len().min(16);
    arr[..n].copy_from_slice(&start[..n]);
    mask(&arr, len, bits).to_vec()
}

/// [start,end] bins of the /p ancestor block containing `start16`.
pub fn ancestor(start16: &[u8; 16], bits: u8, p: u8) -> ([u8; 16], [u8; 16]) {
    let s = mask(start16, p, bits);
    (s, broadcast(&s, p, bits))
}

/// Parse a CIDR ("1.2.3.0/24") or bare address (host route) into a range.
pub fn range(cidr: &str) -> Option<PrefixRange> {
    let cidr = cidr.trim();
    let owned;
    let cidr = if cidr.contains('/') {
        cidr
    } else {
        let (afi, _bin) = pton(cidr)?;
        let bits = bits_for(afi);
        owned = format!("{}/{}", cidr, bits);
        &owned
    };
    let (addr, len_s) = cidr.split_once('/')?;
    if len_s.is_empty() || !len_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let len: u8 = len_s.parse().ok()?;
    let (afi, bin) = pton(addr.trim())?;
    let bits = bits_for(afi);
    if len > bits {
        return None;
    }
    let mut start = normalize(&bin, afi);
    start = mask(&start, len, bits);
    let end = broadcast(&start, len, bits);
    let iptext = if afi == 4 {
        v4_str(&start[12..])
    } else {
        v6_str(&start)
    };
    Some(PrefixRange {
        afi,
        start,
        end,
        len,
        text: format!("{}/{}", iptext, len),
    })
}

/// True when the address part of a CIDR has bits set beyond the prefix
/// length. Bare addresses are host routes by definition -> false.
pub fn host_bits_set(cidr: &str) -> bool {
    let cidr = cidr.trim();
    let Some((addr, len_s)) = cidr.split_once('/') else {
        return false;
    };
    let len_s = len_s.trim();
    if len_s.is_empty() || !len_s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(len) = len_s.parse::<u8>() else { return false };
    let Some((afi, bin)) = pton(addr.trim()) else { return false };
    let bits = bits_for(afi);
    if len > bits {
        return false;
    }
    let n = normalize(&bin, afi);
    mask(&n, len, bits) != n
}

/// DFZ-accepted max prefix length: /24 v4, /48 v6.
pub fn dfz_ok(afi: u8, len: u8) -> bool {
    if afi == 4 { len <= 24 } else { len <= 48 }
}

/// Reconstruct canonical prefix text from stored binary + len.
pub fn text(start_bin: &[u8; 16], afi: u8, len: u8) -> String {
    let ip = if afi == 4 {
        v4_str(&start_bin[12..])
    } else {
        v6_str(start_bin)
    };
    format!("{}/{}", ip, len)
}

/// Parse "AS123"/"as123"/"123"/asdot "1.10" to ASN, or None.
pub fn asn(token: &str) -> Option<u32> {
    let token = token.trim().to_ascii_uppercase();
    let digits = token.strip_prefix("AS").unwrap_or(&token);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(n) = digits.parse::<u64>() {
            if n <= 4294967295 {
                return Some(n as u32);
            }
        }
        return None;
    }
    if let Some((hi, lo)) = digits.split_once('.') {
        if !hi.is_empty()
            && !lo.is_empty()
            && hi.bytes().all(|b| b.is_ascii_digit())
            && lo.bytes().all(|b| b.is_ascii_digit())
        {
            let h: u64 = hi.parse().ok()?;
            let l: u64 = lo.parse().ok()?;
            return h.checked_mul(65536).and_then(|x| x.checked_add(l)).and_then(|v| u32::try_from(v).ok());
        }
    }
    None
}

/// Does `outer` (a range) fully contain `inner`? Both must share afi.
pub fn covers(outer: &PrefixRange, inner: &PrefixRange) -> bool {
    outer.afi == inner.afi && outer.len <= inner.len && prefix_eq_masked(outer, inner)
}

fn prefix_eq_masked(outer: &PrefixRange, inner: &PrefixRange) -> bool {
    let bits = bits_for(outer.afi);
    let m = mask(&inner.start, outer.len, bits);
    m == outer.start
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_v4() {
        let r = range("1.2.3.0/24").unwrap();
        assert_eq!(r.afi, 4);
        assert_eq!(r.len, 24);
        assert_eq!(r.text, "1.2.3.0/24");
        let r2 = range("1.2.3.99/24").unwrap();
        assert_eq!(r2.text, "1.2.3.0/24");
    }

    #[test]
    fn range_bare_is_host() {
        let r = range("10.0.0.1").unwrap();
        assert_eq!(r.len, 32);
        assert_eq!(r.text, "10.0.0.1/32");
    }

    #[test]
    fn covers_works() {
        let a = range("1.0.0.0/8").unwrap();
        let b = range("1.2.3.0/24").unwrap();
        let c = range("2.0.0.0/8").unwrap();
        assert!(covers(&a, &b));
        assert!(!covers(&b, &a));
        assert!(!covers(&a, &c));
    }

    #[test]
    fn asn_parse() {
        assert_eq!(asn("AS64512"), Some(64512));
        assert_eq!(asn("64512"), Some(64512));
        assert_eq!(asn("AS1.10"), Some((1 << 16) + 10));
        assert_eq!(asn("4294967296"), None);
        assert_eq!(asn("foo"), None);
    }
}
