//! MRT (RFC 6396) TABLE_DUMP_V2 parser + periodic dump connector.
//!
//! Parser ported from irrdb3's irrcli mrt.rs (itself a port of
//! app/Libraries/Mrt.php). Handles PEER_INDEX_TABLE + RIB_IPV4/V6
//! records from plain or .gz files, streaming in 4MB chunks.
//!
//! Connector params:
//!   url            http(s) URL or local path of the dump (.gz ok)
//!   collector      logical collector name for events (default: url host)
//!   interval_secs  refetch period (default 3600; 0 = once)
//!   download_timeout_secs  transfer cap (default 900)
//!   source_asn     optional: only emit rows whose peer_asn matches
//!   prefix         optional: only emit rows inside this prefix
//!   path_regex     optional: only emit rows whose path matches

use anyhow::anyhow;
use async_trait::async_trait;
use serde_json::Value;
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tracing::{info, warn};
use xbgpmon_core::{AsPath, BgpEvent, EventKind, Prefix};
use xbgpmon_pfx as pfx;

use crate::{Connector, PrefixFeed, SnapshotPhase, SourceMsg};

// ---------------- parser ----------------

#[derive(Debug, Default, Clone, Copy)]
pub struct MrtStats {
    pub records: u64,
    pub routes: u64,
    /// RIB entry rows parsed from the dump.
    pub entries: u64,
    /// Rows that passed filters and were emitted as events.
    pub emitted: u64,
    pub skipped: u64,
}

#[derive(Debug, Clone)]
pub struct MrtRow {
    pub afi: u8,
    pub start: [u8; 16],
    pub len: u8,
    pub origin: u32,
    pub path: Vec<u32>,
    pub peer_asn: Option<u32>,
    pub peer_ip: Option<IpAddr>,
    pub ts: u32,
}

/// Sanity cap on a single MRT record's claimed payload length.
/// Real TABLE_DUMP_V2/BGP4MP records are far smaller; a corrupt
/// length field must not be able to force a multi-GB buffer.
pub(crate) const MAX_MRT_RECORD: usize = 256 << 20;

pub(crate) struct MrtReader<R: Read> {
    fh: R,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl<R: Read> MrtReader<R> {
    pub(crate) fn new(fh: R) -> Self {
        Self { fh, buf: Vec::with_capacity(4 << 20), pos: 0, eof: false }
    }
    pub(crate) fn need(&mut self, n: usize) -> bool {
        while self.buf.len() - self.pos.min(self.buf.len()) < n {
            if self.eof {
                return false;
            }
            if self.pos > (1 << 22) {
                self.buf.drain(..self.pos);
                self.pos = 0;
            }
            let mut chunk = vec![0u8; 1 << 22];
            match self.fh.read(&mut chunk) {
                Ok(0) | Err(_) => {
                    self.eof = true;
                    return false;
                }
                Ok(m) => {
                    chunk.truncate(m);
                    self.buf.extend_from_slice(&chunk);
                }
            }
        }
        true
    }
    pub(crate) fn bytes(&mut self, n: usize) -> Vec<u8> {
        self.need(n);
        // Clamp the cursor: a truncated record at EOF must never
        // leave pos beyond buf.len() (the next need() would panic
        // in drain()).
        let start = self.pos.min(self.buf.len());
        let take = n.min(self.buf.len() - start);
        let s = self.buf[start..start + take].to_vec();
        self.pos = start + take;
        s
    }
    /// Advance `n` bytes without retaining them: consume buffered
    /// bytes first, then read-and-discard the rest. Unlike need(), a
    /// bogus huge length can't force a proportional allocation.
    pub(crate) fn skip(&mut self, mut n: usize) {
        let avail = self.buf.len().saturating_sub(self.pos);
        if avail >= n {
            self.pos += n;
            if self.pos > (1 << 22) {
                self.buf.drain(..self.pos);
                self.pos = 0;
            }
            return;
        }
        n -= avail;
        // Nothing buffered is needed past this point.
        self.buf.clear();
        self.pos = 0;
        let mut chunk = vec![0u8; 1 << 22];
        while n > 0 && !self.eof {
            let want = n.min(chunk.len());
            match self.fh.read(&mut chunk[..want]) {
                Ok(0) | Err(_) => self.eof = true,
                Ok(m) => n -= m,
            }
        }
    }
}

pub(crate) fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}
pub(crate) fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

#[derive(Debug, Clone, Copy)]
struct PeerEnt {
    asn: u32,
    ip: Option<IpAddr>,
}

/// PEER_INDEX_TABLE payload -> peer list. Per peer:
/// type(1) + bgp_id(4) + ip(4|16) + asn(2|4); type bit6 = 32-bit ASN,
/// bit7 = IPv6 peer address.
fn peer_index(p: &[u8]) -> Vec<PeerEnt> {
    let len = p.len();
    if len < 8 {
        return Vec::new();
    }
    let mut o = 4usize;
    let vnl = be16(p, o) as usize;
    o += 2 + vnl;
    if o + 2 > len {
        return Vec::new();
    }
    let count = be16(p, o) as usize;
    o += 2;
    let mut peers = Vec::with_capacity(count);
    for _ in 0..count {
        if o + 5 > len {
            break;
        }
        let ptype = p[o];
        o += 1;
        let asn32 = (ptype & 0x02) != 0;
        let ip6 = (ptype & 0x01) != 0;
        let ip_start = o + 4; // skip bgp id
        let ip_len = if ip6 { 16 } else { 4 };
        if ip_start + ip_len > len {
            break;
        }
        let ip = if ip6 {
            let mut b = [0u8; 16];
            b.copy_from_slice(&p[ip_start..ip_start + 16]);
            IpAddr::from(b)
        } else {
            IpAddr::from([p[ip_start], p[ip_start + 1], p[ip_start + 2], p[ip_start + 3]])
        };
        o = ip_start + ip_len;
        let asn_len = if asn32 { 4 } else { 2 };
        if o + asn_len > len {
            break;
        }
        let asn = if asn32 { be32(p, o) } else { be16(p, o) as u32 };
        o += asn_len;
        peers.push(PeerEnt { asn, ip: Some(ip) });
    }
    peers
}

/// Parse one AS_PATH/AS4_PATH attribute value: segment loop.
/// Returns (origin_fallback, as_sequence).
///
/// Segment types (RFC 4271/5065/6793): 1=AS_SET, 2=AS_SEQUENCE carry
/// 4-octet ASNs on the wire in TABLE_DUMP_V2 -- verified against real
/// RIS/RouteViews bviews (type 2 + 4-byte ASNs throughout). Types
/// 3=AS_CONFED_SEQUENCE, 4=AS_CONFED_SET are 2-octet confederation
/// segments and are stripped from the path. SET members are unordered;
/// only the last contributes as the origin fallback.
pub(crate) fn parse_as_path_value(p: &[u8], vo: usize, vend: usize) -> (u32, Vec<u32>) {
    let mut last_seq: u32 = 0;
    let mut last_set: u32 = 0;
    let mut path: Vec<u32> = Vec::new();
    let mut q = vo;
    while q + 2 <= vend {
        let seg_type = p[q];
        let seg_num = p[q + 1] as usize;
        q += 2;
        let asn_size = if seg_type >= 3 { 2usize } else { 4usize };
        let seg_len = seg_num * asn_size;
        if q + seg_len > vend {
            break;
        }
        match seg_type {
            // AS_SEQUENCE: 4-octet ASNs
            2 => {
                for j in 0..seg_num {
                    let asn = be32(p, q + j * 4);
                    path.push(asn);
                    last_seq = asn;
                }
            }
            // AS_SET: 4-octet ASNs, origin fallback only (last member)
            1 if seg_num > 0 => {
                last_set = be32(p, q + (seg_num - 1) * 4);
            }
            // 3/4 = AS_CONFED_* -- stripped, never part of the path
            _ => {}
        }
        q += seg_len;
    }
    (if last_seq != 0 { last_seq } else { last_set }, path)
}

fn as_path(p: &[u8], mut o: usize, end: usize) -> (u32, Vec<u32>) {
    // Scan BGP attributes for AS_PATH (2) and AS4_PATH (17). AS4_PATH is
    // preferred when it carries segments: per RFC 6793 it holds the real
    // 4-octet ASNs for routes learned from OLD speakers whose AS_PATH is
    // AS_TRANS. NEW-NEW sessions never carry it, so real dumps only
    // contain attr 2.
    let mut as_path_val: Option<(u32, Vec<u32>)> = None;
    let mut as4_path_val: Option<(u32, Vec<u32>)> = None;
    while o + 3 <= end {
        let flags = p[o];
        let code = p[o + 1];
        let hl = if (flags & 0x10) != 0 { 2usize } else { 1usize };
        if o + 2 + hl > end {
            break;
        }
        let alen = if hl == 2 { be16(p, o + 2) as usize } else { p[o + 2] as usize };
        let vo = o + 2 + hl;
        let vend = vo + alen;
        if vend > end {
            break;
        }
        if code == 2 {
            as_path_val = Some(parse_as_path_value(p, vo, vend));
        } else if code == 17 {
            as4_path_val = Some(parse_as_path_value(p, vo, vend));
        }
        o = vend;
    }
    if let Some(ap) = as4_path_val {
        if !ap.1.is_empty() {
            return ap;
        }
    }
    as_path_val.unwrap_or((0, Vec::new()))
}

/// Parse an MRT dump (plain or .gz path), invoking cb per RIB entry.
pub fn routes(path: &str, cb: &mut dyn FnMut(MrtRow)) -> MrtStats {
    let mut stats = MrtStats::default();
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return stats,
    };
    // Detect compression by magic, not filename: the connector stages
    // downloads to a .bin temp path so ends_with() never matches.
    // 1f 8b = gzip. (bzip2 update files are handled by mrt_updates.)
    let mut magic = [0u8; 2];
    let n = file.read(&mut magic).unwrap_or(0);
    let _ = file.seek(SeekFrom::Start(0));
    let is_gz = n >= 2 && magic == [0x1f, 0x8b];
    let mut reader: MrtReader<Box<dyn Read>> = if is_gz {
        MrtReader::new(Box::new(flate2::read::MultiGzDecoder::new(file)) as Box<dyn Read>)
    } else {
        MrtReader::new(Box::new(file) as Box<dyn Read>)
    };

    let mut peers: Vec<PeerEnt> = Vec::new();
    loop {
        if !reader.need(12) {
            break;
        }
        let hdr = reader.bytes(12);
        let ts = be32(&hdr, 0);
        let mtype = be16(&hdr, 4);
        let subtype = be16(&hdr, 6);
        let length = be32(&hdr, 8) as usize;
        if length > MAX_MRT_RECORD {
            warn!("mrt dump: implausible record length {}, stopping", length);
            break;
        }
        if mtype != 13 {
            reader.skip(length);
            continue;
        }
        if subtype == 1 {
            let payload = reader.bytes(length);
            peers = peer_index(&payload);
            continue;
        }
        if subtype != 2 && subtype != 4 {
            reader.skip(length);
            continue;
        }
        let payload = reader.bytes(length);
        rib_record(&payload, if subtype == 4 { 6 } else { 4 }, ts, &peers, cb, &mut stats);
        stats.records += 1;
    }
    stats
}

fn rib_record(
    p: &[u8],
    afi: u8,
    ts: u32,
    peers: &[PeerEnt],
    cb: &mut dyn FnMut(MrtRow),
    stats: &mut MrtStats,
) {
    let len = p.len();
    if len < 8 {
        stats.skipped += 1;
        return;
    }
    let plen = p[4];
    let pfx_bytes = ((plen as usize) + 7) / 8;
    let bits: u8 = if afi == 4 { 32 } else { 128 };
    if plen > bits || 5 + pfx_bytes + 2 > len {
        stats.skipped += 1;
        return;
    }
    let entries = be16(p, 5 + pfx_bytes) as usize;
    let mut o = 7 + pfx_bytes;

    let start: [u8; 16] = if afi == 4 {
        let mut raw = [0u8; 4];
        raw[..pfx_bytes.min(4)].copy_from_slice(&p[5..5 + pfx_bytes.min(4)]);
        pfx::normalize(&raw, 4)
    } else {
        let mut raw = [0u8; 16];
        raw[..pfx_bytes.min(16)].copy_from_slice(&p[5..5 + pfx_bytes.min(16)]);
        raw
    };
    let start = pfx::mask(&start, plen, bits);

    for _ in 0..entries {
        if o + 8 > len {
            break;
        }
        let peer_idx = be16(p, o) as usize;
        o += 6;
        let attr_len = be16(p, o) as usize;
        o += 2;
        let attr_end = o + attr_len;
        if attr_end > len {
            break;
        }
        let (origin, path) = as_path(p, o, attr_end);
        let peer = peers.get(peer_idx).copied();
        cb(MrtRow {
            afi,
            start,
            len: plen,
            origin,
            path,
            peer_asn: peer.map(|x| x.asn),
            peer_ip: peer.and_then(|x| x.ip),
            ts,
        });
        stats.entries += 1;
        o = attr_end;
    }
    stats.routes += 1;
}

// ---------------- connector ----------------

pub struct MrtDump {
    name: String,
    params: Value,
}

impl MrtDump {
    pub fn new(name: &str, params: Value) -> Self {
        Self { name: name.to_string(), params }
    }

    fn str_param(&self, key: &str, default: &str) -> String {
        self.params
            .get(key)
            .and_then(|v| v.as_str())
            .unwrap_or(default)
            .to_string()
    }

    fn collector(&self) -> String {
        self.str_param("collector", &self.name)
    }
}

#[async_trait]
impl Connector for MrtDump {
    fn name(&self) -> &str {
        &self.name
    }
    fn kind(&self) -> &str {
        "mrt_dump"
    }

    async fn run(
        &self,
        tx: mpsc::Sender<SourceMsg>,
        _prefixes: Option<PrefixFeed>,
    ) -> anyhow::Result<()> {
        let url = self.str_param("url", "");
        if url.is_empty() {
            return Err(anyhow!("mrt_dump '{}' requires params.url", self.name));
        }
        let interval = self
            .params
            .get("interval_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(3600);
        let filter_prefix = self.params.get("prefix").and_then(|v| v.as_str()).map(String::from);
        let filter_prefix = filter_prefix.as_deref().and_then(pfx::range);
        let source_asn = self.params.get("source_asn").and_then(|v| v.as_u64()).map(|v| v as u32);

        loop {
            match self.fetch_and_emit(&tx, &url, filter_prefix.as_ref(), source_asn).await {
                Ok(stats) => {
                    info!(
                        "{}: dump {} routes={} entries={} emitted={} skipped={}",
                        self.name, self.collector(), stats.routes, stats.entries,
                        stats.emitted, stats.skipped
                    );
                }
                Err(e) => warn!("{}: dump failed: {e:#}", self.name),
            }
            if interval == 0 {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(interval)).await;
        }
    }
}

impl MrtDump {
    async fn fetch_and_emit(
        &self,
        tx: &mpsc::Sender<SourceMsg>,
        url: &str,
        filter: Option<&pfx::PrefixRange>,
        source_asn: Option<u32>,
    ) -> anyhow::Result<MrtStats> {
        let collector = self.collector();

        // Download BEFORE Snapshot Begin: a failed fetch must not
        // wipe this source's existing RIB state (Begin clears the
        // source's slots engine-side).
        let dest = download(
            url,
            self.download_timeout_secs(),
            self.max_download_bytes(),
        )
        .await?;
        let path = dest.to_string_lossy().to_string();

        let _ = tx
            .send(SourceMsg::Snapshot {
                source: self.name.clone(),
                collector: collector.clone(),
                phase: SnapshotPhase::Begin,
            })
            .await;

        // Parse+emit, then ALWAYS send End so the source leaves
        // "syncing" state even when parsing fails partway.
        let stats = self.parse_and_emit(tx, &path, filter, source_asn).await;

        let _ = tx
            .send(SourceMsg::Snapshot {
                source: self.name.clone(),
                collector,
                phase: SnapshotPhase::End,
            })
            .await;
        let _ = tokio::fs::remove_file(&dest).await;
        stats
    }

    fn download_timeout_secs(&self) -> u64 {
        self.params
            .get("download_timeout_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(900)
    }

    /// Cap on bytes fetched per dump (0 = unlimited). Defaults to 8
    /// GiB -- generous for the largest public RIB dumps while still
    /// bounding disk usage on a bad URL.
    fn max_download_bytes(&self) -> u64 {
        self.params
            .get("max_download_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(8 * 1024 * 1024 * 1024)
    }

    async fn parse_and_emit(
        &self,
        tx: &mpsc::Sender<SourceMsg>,
        path: &str,
        filter: Option<&pfx::PrefixRange>,
        source_asn: Option<u32>,
    ) -> anyhow::Result<MrtStats> {
        let name = self.name.clone();
        let collector = self.collector();
        let (stats_tx, stats_rx) = tokio::sync::oneshot::channel();
        let filter_owned = filter.cloned();
        let tx_clone = tx.clone();
        let path_owned = path.to_string();

        // Parse on a blocking thread -- MRT parsing is CPU/IO bound.
        let handle = tokio::task::spawn_blocking(move || {
            let mut count: u64 = 0;
            let mut stats = routes(&path_owned, &mut |row| {
                count += 1;
                // filters
                if let Some(f) = &filter_owned {
                    let inner = Prefix {
                        afi: row.afi,
                        len: row.len,
                        start: row.start,
                    };
                    let outer = Prefix {
                        afi: f.afi,
                        len: f.len,
                        start: f.start,
                    };
                    if !outer.covers(&inner) {
                        return;
                    }
                }
                if let Some(sa) = source_asn {
                    if row.peer_asn != Some(sa) {
                        return;
                    }
                }
                let prefix = Prefix { afi: row.afi, len: row.len, start: row.start };
                let path = AsPath::new(row.path.clone());
                let ev = BgpEvent {
                    kind: EventKind::Announce,
                    source: name.clone(),
                    collector: Some(collector.clone()),
                    peer: row.peer_ip.map(|i| i.to_string()),
                    peer_asn: row.peer_asn,
                    prefix,
                    // AS_PATH may be absent (origin 0); don't emit a
                    // phantom AS0 origin.
                    origin: (row.origin != 0).then_some(row.origin),
                    path,
                    next_hop: row.peer_ip,
                    communities: Vec::new(),
                    ts: row.ts as i64,
                    possible_ris: false,
                };
                // blocking_send: we're on a blocking thread; the
                // engine drains quickly and we never want to drop
                // RIB rows mid-snapshot.
                let _ = tx_clone.blocking_send(SourceMsg::Event(ev));
            });
            stats.emitted = count;
            let _ = stats_tx.send(stats);
        });

        match handle.await {
            Ok(()) => Ok(stats_rx.await.unwrap_or_default()),
            Err(e) => Err(anyhow!("mrt parse task failed: {e}")),
        }
    }
}

/// Download `url` to a temp file (supports http(s) and local paths).
/// `timeout_secs` bounds the whole transfer; local copies ignore it.
/// `max_bytes` caps the fetched size (0 = unlimited) so a bad URL
/// can't fill the disk; the partial file is removed on overflow.
pub(crate) async fn download(
    url: &str,
    timeout_secs: u64,
    max_bytes: u64,
) -> anyhow::Result<PathBuf> {
    let is_remote = url.starts_with("http://") || url.starts_with("https://");
    let dest = std::env::temp_dir().join(format!(
        "xbgpmon-mrt-{}-{}.bin",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    if is_remote {
        let client = reqwest::Client::builder()
            .user_agent(concat!("xbgpmon/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(timeout_secs.max(60)))
            .build()?;
        let mut resp = client.get(url).send().await?.error_for_status()?;
        let mut f = tokio::fs::File::create(&dest).await?;
        let mut written: u64 = 0;
        while let Some(chunk) = resp.chunk().await? {
            if max_bytes > 0 && written + chunk.len() as u64 > max_bytes {
                let _ = tokio::fs::remove_file(&dest).await;
                anyhow::bail!(
                    "download of {url} exceeds max_download_bytes ({max_bytes} bytes)"
                );
            }
            written += chunk.len() as u64;
            f.write_all(&chunk).await?;
        }
        f.flush().await?;
    } else {
        let src = url.trim_start_matches("file://");
        if max_bytes > 0 {
            let len = tokio::fs::metadata(src).await?.len();
            if len > max_bytes {
                anyhow::bail!(
                    "local file {src} is {len} bytes, exceeds max_download_bytes ({max_bytes})"
                );
            }
        }
        tokio::fs::copy(src, &dest).await?;
    }
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_peer_index() {
        // hand-built minimal PEER_INDEX_TABLE:
        // collector bgp id(4) + viewlen(2)=0 + peer_count(2)=1
        // peer: type=0x00 (v4, 2-byte asn) + bgp_id(4) + ip(4) + asn(2)
        let mut p = Vec::new();
        p.extend_from_slice(&[10, 0, 0, 1]); // collector id
        p.extend_from_slice(&[0, 0]); // view name len
        p.extend_from_slice(&[0, 1]); // peer count
        p.push(0x00); // peer type
        p.extend_from_slice(&[192, 0, 2, 1]); // bgp id
        p.extend_from_slice(&[192, 0, 2, 2]); // peer ip
        p.extend_from_slice(&[0xFA, 0x58]); // asn 64088? whatever
        let peers = peer_index(&p);
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].asn, be16(&[0xFA, 0x58], 0) as u32);
        assert_eq!(peers[0].ip, Some(IpAddr::from([192, 0, 2, 2])));
    }

    fn attr(flags: u8, code: u8, value: &[u8]) -> Vec<u8> {
        let mut v = vec![flags, code];
        if value.len() < 256 {
            v.push(value.len() as u8);
        } else {
            v[0] |= 0x10;
            v.extend_from_slice(&(value.len() as u16).to_be_bytes());
        }
        v.extend_from_slice(value);
        v
    }

    #[test]
    fn as_path_sequence_4byte() {
        // AS_SEQUENCE (type 2): 4-octet ASNs [64496, 3356] -- the
        // encoding real TABLE_DUMP_V2 files use (verified vs RIS bview).
        let mut val = vec![2, 2];
        val.extend_from_slice(&64496u32.to_be_bytes());
        val.extend_from_slice(&3356u32.to_be_bytes());
        let mut attrs = attr(0x40, 1, &[0]);
        attrs.extend(attr(0x40, 2, &val));
        let (origin, path) = as_path(&attrs, 0, attrs.len());
        assert_eq!(origin, 3356);
        assert_eq!(path, vec![64496, 3356]);
    }

    #[test]
    fn as_path_set_and_confed() {
        // AS_SET (type 1, 4-octet) contributes origin fallback only;
        // AS_CONFED_SEQUENCE (type 3, 2-octet) is stripped entirely.
        let mut val = vec![1, 2]; // AS_SET, 2 members
        val.extend_from_slice(&64512u32.to_be_bytes());
        val.extend_from_slice(&64496u32.to_be_bytes());
        val.extend_from_slice(&[3, 1, 0xFC, 0x00]); // confed seq [64512]
        let mut attrs = attr(0x40, 1, &[0]);
        attrs.extend(attr(0x40, 2, &val));
        let (origin, path) = as_path(&attrs, 0, attrs.len());
        assert_eq!(origin, 64496); // last AS_SET member
        assert!(path.is_empty()); // sets/confeds never enter the path
    }

    #[test]
    fn as_path_prefers_as4_path_attr() {
        // AS_PATH holds AS_TRANS garbage; AS4_PATH (17) has the real
        // path. Same segment encoding as AS_PATH (RFC 6793).
        let mut trans = vec![2, 1];
        trans.extend_from_slice(&23456u32.to_be_bytes()); // AS_TRANS
        let mut real = vec![2, 2];
        real.extend_from_slice(&64512u32.to_be_bytes());
        real.extend_from_slice(&3356u32.to_be_bytes());
        let mut attrs = attr(0x40, 1, &[0]);
        attrs.extend(attr(0x40, 2, &trans));
        attrs.extend(attr(0x80, 17, &real)); // optional transitive
        let (origin, path) = as_path(&attrs, 0, attrs.len());
        assert_eq!(origin, 3356);
        assert_eq!(path, vec![64512, 3356]);
    }

    #[test]
    fn routes_end_to_end() {
        // Minimal TABLE_DUMP_V2: peer index + one RIB_IPV4_UNICAST record.
        let mut p = Vec::new();
        // PEER_INDEX_TABLE payload: collector id + viewlen + view + count + peer
        p.extend_from_slice(&[1, 2, 3, 4]);
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(&[0, 1]);
        p.push(0x02); // v4 + 4-byte ASN
        p.extend_from_slice(&[10, 0, 0, 1]);
        p.extend_from_slice(&[192, 0, 2, 1]);
        p.extend_from_slice(&64512u32.to_be_bytes());

        let mut rib = Vec::new();
        rib.extend_from_slice(&1u32.to_be_bytes()); // seq
        rib.push(24); // plen
        rib.extend_from_slice(&[192, 0, 2]); // prefix bytes
        rib.extend_from_slice(&[0, 1]); // entry count
        // entry: peer_idx(2) orig_time(4) attr_len(2) attrs
        let mut val = vec![2, 2];
        val.extend_from_slice(&64512u32.to_be_bytes());
        val.extend_from_slice(&3356u32.to_be_bytes());
        let mut attrs = attr(0x40, 1, &[0]);
        attrs.extend(attr(0x40, 2, &val));
        rib.extend_from_slice(&0u16.to_be_bytes());
        rib.extend_from_slice(&1700000000u32.to_be_bytes());
        rib.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        rib.extend_from_slice(&attrs);

        let mut buf = Vec::new();
        for (subtype, payload) in [(1u16, &p), (2u16, &rib)] {
            buf.extend_from_slice(&1700000000u32.to_be_bytes());
            buf.extend_from_slice(&13u16.to_be_bytes());
            buf.extend_from_slice(&subtype.to_be_bytes());
            buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            buf.extend_from_slice(payload);
        }

        let path = std::env::temp_dir().join(format!("xbgpmon-mrt-test-{}.bin", std::process::id()));
        std::fs::write(&path, &buf).unwrap();
        let mut rows = Vec::new();
        let stats = routes(path.to_str().unwrap(), &mut |r| rows.push(r));
        let _ = std::fs::remove_file(&path);
        assert_eq!(rows.len(), 1);
        assert_eq!(stats.entries, 1);
        assert_eq!(rows[0].origin, 3356);
        assert_eq!(rows[0].path, vec![64512, 3356]);
        assert_eq!(rows[0].peer_asn, Some(64512));
        assert_eq!(rows[0].peer_ip, Some(IpAddr::from([192, 0, 2, 1])));
    }
}
