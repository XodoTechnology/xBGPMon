//! MRT update-file connector: polls a collector archive's update-file
//! directory (RouteViews `/bgpdata/{YYYY.MM}/UPDATES/`, RIPE RIS
//! `/{rrcNN}/{YYYY.MM}/`), downloads new `*.bz2` files, and emits
//! `BgpEvent`s parsed from BGP4MP/BGP4MP_ET records.
//!
//! Wire format verified against real RouteViews rrc00 (route-views2)
//! updates files (2026-12): every record is type 17 (BGP4MP_ET) +
//! subtype 4 (BGP4MP_MESSAGE_AS4): Extended-Timestamp header (4B
//! microseconds, inside Length), then peer-as(4) local-as(4)
//! ifindex(2) afi(2) peer-ip(4|16) local-ip(4|16), then a BGP UPDATE
//! whose AS_PATH uses 4-byte ASNs (same segment encoding as
//! TABLE_DUMP_V2). RIS bview files use the same layout.
//!
//! Params:
//!   listing_url    directory URL template; "{month}" -> YYYY.MM (required)
//!   file_regex     filename filter regex (default updates./bview. stamps)
//!   collector      RIB/peer label (default: first path segment of listing_url)
//!   poll_secs      listing poll period (default 300)
//!   max_files      files processed per poll, oldest first (default 8)
//!   start_mode     "latest" = skip backlog (default) | "all" = drain it
//!   prefix         only emit events inside this prefix
//!   peer_asn       only emit events from this BGP peer ASN
//!   download_timeout_secs  per-file transfer cap (default 300)

use anyhow::anyhow;
use async_trait::async_trait;
use chrono::Datelike;
use regex::Regex;
use serde_json::Value;
use std::io::Read;
use std::net::IpAddr;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{info, warn};
use xbgpmon_core::{AsPath, BgpEvent, EventKind, Prefix, SourceStatus};
use xbgpmon_pfx as pfx;

use crate::mrt::{be16, be32, download, parse_as_path_value, MrtReader, MAX_MRT_RECORD};
use crate::{Connector, PrefixFeed, SourceMsg};

// ---------------- parser ----------------

#[derive(Debug, Default)]
pub struct UpdStats {
    pub records: u64,
    pub updates: u64,
    pub announces: u64,
    pub withdrawals: u64,
    pub skipped: u64,
}

/// One normalized update row (pre-BgpEvent).
#[derive(Debug)]
pub struct UpdRow {
    pub kind: EventKind,
    pub prefix: Prefix,
    pub path: Vec<u32>,
    pub peer_asn: u32,
    pub peer_ip: Option<IpAddr>,
    pub next_hop: Option<IpAddr>,
    pub communities: Vec<String>,
    pub ts: i64,
}

/// Parse an MRT update stream (plain or .bz2 via caller's decoder),
/// invoking cb per NLRI prefix found in each BGP UPDATE.
pub fn updates<R: Read>(reader: R, cb: &mut dyn FnMut(UpdRow)) -> UpdStats {
    let mut stats = UpdStats::default();
    let mut r = MrtReader::new(reader);
    loop {
        if !r.need(12) {
            break;
        }
        let hdr = r.bytes(12);
        let ts = be32(&hdr, 0) as i64;
        let mtype = be16(&hdr, 4);
        let subtype = be16(&hdr, 6);
        let length = be32(&hdr, 8) as usize;
        if length > MAX_MRT_RECORD {
            warn!("mrt updates: implausible record length {}, stopping", length);
            break;
        }
        // BGP4MP_ET (17) and the other _ET types carry a 4-byte
        // microsecond timestamp inside Length, before the message.
        let et = matches!(mtype, 17 | 33 | 49);
        let msg_len = if et { length.saturating_sub(4) } else { length };
        if mtype != 16 && mtype != 17 {
            r.skip(length);
            continue;
        }
        if et {
            r.skip(4);
        }
        // subtypes: 0/5 = state change (skip); 1/6 = MESSAGE(_LOCAL)
        // with 2-byte AS fields; 4/7 = MESSAGE(_AS4)(_LOCAL), 4-byte.
        let asn32 = matches!(subtype, 4 | 7);
        let is_msg = matches!(subtype, 1 | 4 | 6 | 7);
        let payload = r.bytes(msg_len);
        if !is_msg {
            stats.skipped += 1;
            continue;
        }
        stats.records += 1;
        if let Some((peer_asn, peer_ip)) = bgp4mp_header(&payload, asn32) {
            bgp_update(&payload, peer_asn, peer_ip, asn32, ts, cb, &mut stats);
        } else {
            stats.skipped += 1;
        }
    }
    stats
}

/// BGP4MP peer header -> (peer_asn, peer_ip). Returns None when the
/// payload is too short or the AFI is unsupported.
fn bgp4mp_header(p: &[u8], asn32: bool) -> Option<(u32, Option<IpAddr>)> {
    let asn_len = if asn32 { 4 } else { 2 };
    // peer_as + local_as + ifindex(2) + afi(2); peer ip follows.
    let o = asn_len * 2 + 4;
    if p.len() < o {
        return None;
    }
    let peer_asn = if asn32 { be32(p, 0) } else { be16(p, 0) as u32 };
    let afi = be16(p, o - 2);
    let ip_len = match afi {
        1 => 4,
        2 => 16,
        _ => return None,
    };
    // peer ip + local ip
    if p.len() < o + ip_len * 2 {
        return None;
    }
    let peer_ip = if afi == 1 {
        Some(IpAddr::from([p[o], p[o + 1], p[o + 2], p[o + 3]]))
    } else {
        let mut b = [0u8; 16];
        b.copy_from_slice(&p[o..o + 16]);
        Some(IpAddr::from(b))
    };
    Some((peer_asn, peer_ip))
}

/// Offset of the BGP message inside a BGP4MP payload (peer header len).
fn bgp_msg_offset(p: &[u8], asn32: bool) -> Option<usize> {
    let asn_len = if asn32 { 4 } else { 2 };
    let mut o = asn_len * 2 + 4;
    if p.len() < o {
        return None;
    }
    let afi = be16(p, o - 2);
    let ip_len = match afi { 1 => 4, 2 => 16, _ => return None };
    o += ip_len * 2;
    (p.len() >= o).then_some(o)
}

/// Parse one BGP UPDATE (marker..end) and emit rows via cb.
/// `asn32` = AS4 record subtype: AS_PATH segments carry 4-byte ASNs.
fn bgp_update(
    p: &[u8],
    peer_asn: u32,
    peer_ip: Option<IpAddr>,
    asn32: bool,
    ts: i64,
    cb: &mut dyn FnMut(UpdRow),
    stats: &mut UpdStats,
) {
    let mo = match bgp_msg_offset(p, asn32) {
        Some(m) => m,
        None => {
            stats.skipped += 1;
            return;
        }
    };
    let msg = &p[mo..];
    if msg.len() < 19 || msg[..16].iter().any(|&b| b != 0xff) {
        stats.skipped += 1;
        return;
    }
    let mlen = be16(msg, 16) as usize;
    if mlen < 19 || msg.len() < mlen || msg[18] != 2 {
        stats.skipped += 1;
        return;
    }
    let body = &msg[19..mlen];
    if body.len() < 4 {
        stats.skipped += 1;
        return;
    }
    let wlen = be16(body, 0) as usize;
    if 2 + wlen + 2 > body.len() {
        stats.skipped += 1;
        return;
    }
    let withdrawn = &body[2..2 + wlen];
    let alen = be16(body, 2 + wlen) as usize;
    let aend = 2 + wlen + 2 + alen;
    if aend > body.len() {
        stats.skipped += 1;
        return;
    }
    let attrs = &body[2 + wlen + 2..aend];
    let nlri = &body[aend..];

    // Single attribute walk: AS path(s), next hop, communities,
    // MP_REACH/MP_UNREACH (v6 and AFI-scoped v4).
    let mut as_path: Option<&[u8]> = None;
    let mut as4_path: Option<&[u8]> = None;
    let mut next_hop: Option<IpAddr> = None;
    let mut communities: Vec<String> = Vec::new();
    let mut mp_reach: Vec<(u16, u8, &[u8], Option<IpAddr>)> = Vec::new();
    let mut mp_unreach: Vec<(u16, u8, &[u8])> = Vec::new();

    let mut o = 0usize;
    while o + 3 <= attrs.len() {
        let flags = attrs[o];
        let code = attrs[o + 1];
        let hl = if flags & 0x10 != 0 { 2 } else { 1 };
        if o + 2 + hl > attrs.len() {
            break;
        }
        let al = if hl == 2 {
            be16(attrs, o + 2) as usize
        } else {
            attrs[o + 2] as usize
        };
        let vo = o + 2 + hl;
        let vend = vo + al;
        if vend > attrs.len() {
            break;
        }
        let v = &attrs[vo..vend];
        match code {
            2 => as_path = Some(v),
            17 => as4_path = Some(v),
            3 if v.len() >= 4 => {
                next_hop = Some(IpAddr::from([v[0], v[1], v[2], v[3]]));
            }
            8 => {
                for c in v.chunks_exact(4) {
                    let n = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
                    communities.push(format!("{}:{}", n >> 16, n & 0xffff));
                }
            }
            14 => {
                // MP_REACH_NLRI: AFI(2) SAFI(1) NHLen(1) NH SNPA(1) NLRI(2+)
                if v.len() >= 5 {
                    let afi = be16(v, 0);
                    let safi = v[2];
                    let nhlen = v[3] as usize;
                    let nh_off = 4;
                    if nh_off + nhlen + 1 + 2 <= v.len() {
                        let nh = mp_nexthop(afi, &v[nh_off..nh_off + nhlen]);
                        let snpa = v[nh_off + nhlen] as usize;
                        let nlri_off = nh_off + nhlen + 1 + snpa;
                        if nlri_off + 2 <= v.len() {
                            let nlen = be16(v, nlri_off) as usize;
                            if nlri_off + 2 + nlen <= v.len() {
                                mp_reach.push((afi, safi, &v[nlri_off + 2..nlri_off + 2 + nlen], nh));
                            }
                        }
                    }
                }
            }
            15 => {
                // MP_UNREACH_NLRI: AFI(2) SAFI(1) WithdrawnLen(2) NLRI
                if v.len() >= 5 {
                    let afi = be16(v, 0);
                    let safi = v[2];
                    let nlen = be16(v, 3) as usize;
                    if 5 + nlen <= v.len() {
                        mp_unreach.push((afi, safi, &v[5..5 + nlen]));
                    }
                }
            }
            _ => {}
        }
        o = vend;
    }

    // AS path: prefer AS4_PATH (4-byte segments); else AS_PATH with
    // the record's native ASN width (4 for AS4 subtypes, 2 else).
    let mut path = Vec::new();
    if let Some(v) = as4_path {
        let (_, p) = parse_as_path_value(v, 0, v.len());
        path = p;
    }
    if path.is_empty() {
        path = as_path_fallback(as_path, asn32).1;
    }

    let mut emit = |kind: EventKind, prefix: Prefix, path: Vec<u32>, nh: Option<IpAddr>| {
        cb(UpdRow {
            kind,
            prefix,
            path: path.clone(),
            peer_asn,
            peer_ip,
            next_hop: nh,
            communities: communities.clone(),
            ts,
        });
        stats.updates += 1;
        match kind {
            EventKind::Announce => stats.announces += 1,
            EventKind::Withdraw => stats.withdrawals += 1,
        }
    };

    // v4 withdrawn + v4 NLRI announces.
    nlri_rows(4, withdrawn, |p| emit(EventKind::Withdraw, p, Vec::new(), None));
    nlri_rows(4, nlri, |p| {
        emit(EventKind::Announce, p, path.clone(), next_hop)
    });
    // MP_REACH / MP_UNREACH for afi 1 (v4) and 2 (v6), safi 1 only.
    for (afi, safi, bytes, nh) in &mp_reach {
        if *safi != 1 {
            continue;
        }
        let pafi = match *afi {
            1 => 4u8,
            2 => 6u8,
            _ => continue,
        };
        nlri_rows(pafi, bytes, |p| emit(EventKind::Announce, p, path.clone(), *nh));
    }
    for (afi, safi, bytes) in &mp_unreach {
        if *safi != 1 {
            continue;
        }
        let pafi = match *afi {
            1 => 4u8,
            2 => 6u8,
            _ => continue,
        };
        nlri_rows(pafi, bytes, |p| emit(EventKind::Withdraw, p, Vec::new(), None));
    }
}

fn as_path_fallback(v: Option<&[u8]>, asn32: bool) -> (u32, Vec<u32>) {
    let Some(v) = v else { return (0, Vec::new()) };
    if asn32 {
        // AS4 subtype: same 4-byte segment encoding as TABLE_DUMP_V2.
        parse_as_path_value(v, 0, v.len())
    } else {
        parse_as_path_2byte(v)
    }
}

/// AS_PATH for 2-byte-ASN records (subtype MESSAGE/LOCAL): segment
/// types 1/2 carry 2-byte ASNs; confed segments (3/4) are stripped.
fn parse_as_path_2byte(p: &[u8]) -> (u32, Vec<u32>) {
    let mut last_seq = 0u32;
    let mut last_set = 0u32;
    let mut path = Vec::new();
    let mut q = 0usize;
    while q + 2 <= p.len() {
        let seg_type = p[q];
        let seg_num = p[q + 1] as usize;
        q += 2;
        match seg_type {
            1 | 2 => {
                let need = seg_num * 2;
                if q + need > p.len() {
                    break;
                }
                for j in 0..seg_num {
                    let asn = be16(p, q + j * 2) as u32;
                    if seg_type == 2 {
                        path.push(asn);
                        last_seq = asn;
                    } else if seg_num > 0 && j == seg_num - 1 {
                        last_set = asn;
                    }
                }
                q += need;
            }
            _ => {
                // confed segments: 2-byte ASNs, stripped
                let need = seg_num * 2;
                if q + need > p.len() {
                    break;
                }
                q += need;
            }
        }
    }
    (if last_seq != 0 { last_seq } else { last_set }, path)
}

/// MP_REACH next-hop -> IpAddr (v4: 4B; v6: first 16B of 16/32B field).
fn mp_nexthop(afi: u16, nh: &[u8]) -> Option<IpAddr> {
    match afi {
        1 if nh.len() >= 4 => Some(IpAddr::from([nh[0], nh[1], nh[2], nh[3]])),
        2 if nh.len() >= 16 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(&nh[..16]);
            Some(IpAddr::from(b))
        }
        _ => None,
    }
}

/// Decode an NLRI blob (1-byte length + prefix bytes per entry) into
/// Prefix rows. `pafi` is the internal afi: 4 or 6.
fn nlri_rows(pafi: u8, bytes: &[u8], mut f: impl FnMut(Prefix)) {
    let bits: u8 = if pafi == 4 { 32 } else { 128 };
    let addr_len = if pafi == 4 { 4usize } else { 16usize };
    let mut o = 0usize;
    while o < bytes.len() {
        let plen = bytes[o];
        o += 1;
        if plen > bits {
            return;
        }
        let nbytes = ((plen as usize) + 7) / 8;
        if o + nbytes > bytes.len() {
            return;
        }
        let mut raw = vec![0u8; addr_len];
        raw[..nbytes.min(addr_len)].copy_from_slice(&bytes[o..o + nbytes.min(addr_len)]);
        o += nbytes;
        let start = if pafi == 4 {
            pfx::normalize(&raw[..4], 4)
        } else {
            let mut b = [0u8; 16];
            b.copy_from_slice(&raw[..16]);
            b
        };
        let start = pfx::mask(&start, plen, bits);
        f(Prefix::new(pafi, plen, start));
    }
}

// ---------------- connector ----------------

pub struct MrtUpdates {
    name: String,
    params: Value,
}

impl MrtUpdates {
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
        let c = self.str_param("collector", "");
        if !c.is_empty() {
            return c;
        }
        // Derive from the listing URL's first path segment:
        // archive.routeviews.org/route-views2/... -> "route-views2",
        // data.ris.ripe.net/rrc00/... -> "rrc00".
        let url = self.str_param("listing_url", "");
        let after_scheme = url.split_once("://").map(|x| x.1).unwrap_or("");
        // drop the authority (host[:port]) before taking path segments
        let path = after_scheme
            .split_once('/')
            .map(|x| x.1)
            .unwrap_or("")
            .split('/')
            .find(|s| !s.is_empty());
        path.unwrap_or("mrt-updates").to_string()
    }
}

#[async_trait]
impl Connector for MrtUpdates {
    fn name(&self) -> &str {
        &self.name
    }
    fn kind(&self) -> &str {
        "mrt_updates"
    }

    async fn run(
        &self,
        tx: mpsc::Sender<SourceMsg>,
        _prefixes: Option<PrefixFeed>,
    ) -> anyhow::Result<()> {
        let listing_tpl = self.str_param("listing_url", "");
        if listing_tpl.is_empty() {
            return Err(anyhow!("mrt_updates '{}' requires params.listing_url", self.name));
        }
        let file_re = Regex::new(&self.str_param(
            "file_regex",
            r"[A-Za-z0-9_-]+\.\d{8}\.\d{4}\.bz2",
        ))?;
        let stamp_re = Regex::new(r"(\d{8}\.\d{4})")?;
        let collector = self.collector();
        let poll = self
            .params
            .get("poll_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(300)
            .max(30);
        let max_files = self
            .params
            .get("max_files")
            .and_then(|v| v.as_u64())
            .unwrap_or(8)
            .max(1) as usize;
        let start_all = self.str_param("start_mode", "latest") == "all";
        let filter_prefix = self
            .params
            .get("prefix")
            .and_then(|v| v.as_str())
            .and_then(pfx::range);
        let peer_asn_filter = self.params.get("peer_asn").and_then(|v| v.as_u64()).map(|v| v as u32);

        // Sort key: the embedded YYYYMMDD.HHMM stamp (chronological
        // across month boundaries), filename as tiebreak. Files
        // without a stamp sort by name.
        let key_of = |name: &str| -> (String, String) {
            stamp_re
                .find(name)
                .map(|m| (m.as_str().to_string(), name.to_string()))
                .unwrap_or_else(|| (name.to_string(), name.to_string()))
        };

        let mut last_key: Option<(String, String)> = None;
        let mut updates_total: u64 = 0;
        let mut first = true;

        loop {
            // Poll the current month AND the previous one: files
            // stamped late on the last day of a month can be uploaded
            // after midnight and would otherwise be missed forever.
            let now = chrono::Utc::now();
            let month = now.format("%Y.%m").to_string();
            let prev_month = (now
                .date_naive()
                .with_day(1)
                .unwrap_or_else(|| now.date_naive())
                - chrono::Duration::days(1))
            .format("%Y.%m")
            .to_string();
            let mut month_urls = vec![listing_tpl.replace("{month}", &month)];
            if prev_month != month {
                month_urls.push(listing_tpl.replace("{month}", &prev_month));
            }

            // (sort key, filename, listing base url) merged across
            // months; a failed month listing doesn't sink the poll,
            // but if EVERY listing fails the source is disconnected.
            let mut found: Vec<((String, String), String, String)> = Vec::new();
            let mut any_ok = false;
            let mut last_err: Option<String> = None;
            for url in &month_urls {
                match self.poll_listing(url, &file_re).await {
                    Ok(files) => {
                        any_ok = true;
                        for f in files {
                            found.push((key_of(&f), f, url.trim_end_matches('/').to_string()));
                        }
                    }
                    Err(e) => {
                        warn!("{}: listing {} failed: {e:#}", self.name, url);
                        last_err = Some(format!("{e}"));
                    }
                }
            }
            if !any_ok {
                let _ = tx
                    .send(SourceMsg::Status(SourceStatus {
                        name: self.name.clone(),
                        kind: self.kind().to_string(),
                        connected: false,
                        detail: Some(format!(
                            "listing failed: {}",
                            last_err.unwrap_or_else(|| "unknown".into())
                        )),
                        updates: updates_total,
                        last_update_at: None,
                    }))
                    .await;
                tokio::time::sleep(Duration::from_secs(poll)).await;
                continue;
            }
            found.sort_by(|a, b| a.0.cmp(&b.0));
            // Same filename in both month dirs: keep the first (the
            // current month's listing was fetched first).
            found.dedup_by(|a, b| a.1 == b.1);

            if first {
                first = false;
                if !start_all {
                    if let Some(latest) = found.last() {
                        info!(
                            "{}: starting at latest update file {} (set start_mode=\"all\" to drain backlog)",
                            self.name, latest.1
                        );
                        last_key = Some(latest.0.clone());
                    }
                }
            }
            let fresh: Vec<((String, String), String, String)> = match &last_key {
                None => found,
                Some(lk) => found.into_iter().filter(|(k, _, _)| k > lk).collect(),
            };
            let mut did = 0usize;
            for (_key, fname, base) in fresh.into_iter().take(max_files) {
                let file_url = format!("{}/{}", base, fname);
                match self
                    .process_file(&tx, &file_url, &collector, filter_prefix.as_ref(), peer_asn_filter)
                    .await
                {
                    Ok(stats) => {
                        updates_total += stats.updates;
                        info!(
                            "{}: {} records={} ann={} wdr={} skipped={}",
                            self.name, fname, stats.records, stats.announces,
                            stats.withdrawals, stats.skipped
                        );
                        let _ = tx
                            .send(SourceMsg::Status(SourceStatus {
                                name: self.name.clone(),
                                kind: self.kind().to_string(),
                                connected: true,
                                detail: Some(format!("{} updates", updates_total)),
                                updates: updates_total,
                                last_update_at: Some(
                                    chrono::Utc::now().to_rfc3339(),
                                ),
                            }))
                            .await;
                    }
                    Err(e) => warn!("{}: {} failed: {e:#}", self.name, fname),
                }
                last_key = Some(key_of(&fname));
                did += 1;
            }
            if did == 0 {
                let _ = tx
                    .send(SourceMsg::Status(SourceStatus {
                        name: self.name.clone(),
                        kind: self.kind().to_string(),
                        connected: true,
                        detail: Some(format!("polling {} ({} updates)", collector, updates_total)),
                        updates: updates_total,
                        last_update_at: None,
                    }))
                    .await;
            }
            tokio::time::sleep(Duration::from_secs(poll)).await;
        }
    }
}

impl MrtUpdates {
    /// Fetch the directory listing, return matching filenames.
    async fn poll_listing(&self, url: &str, re: &Regex) -> anyhow::Result<Vec<String>> {
        let client = reqwest::Client::builder()
            .user_agent(concat!("xbgpmon/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(30))
            .build()?;
        let html = client.get(url).send().await?.error_for_status()?.text().await?;
        // Apache-style index: href="name"; also tolerate plain lists.
        let mut out = Vec::new();
        for cap in re.captures_iter(&html) {
            if let Some(m) = cap.get(0) {
                out.push(m.as_str().to_string());
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    async fn process_file(
        &self,
        tx: &mpsc::Sender<SourceMsg>,
        url: &str,
        collector: &str,
        filter: Option<&pfx::PrefixRange>,
        peer_asn_filter: Option<u32>,
    ) -> anyhow::Result<UpdStats> {
        let dest = download(
            url,
            self.download_timeout_secs(),
            self.max_download_bytes(),
        )
        .await?;
        let path = dest.to_string_lossy().to_string();
        let name = self.name.clone();
        let collector = collector.to_string();
        let filter = filter.cloned();
        let (stats_tx, stats_rx) = tokio::sync::oneshot::channel();
        let tx = tx.clone();

        let handle = tokio::task::spawn_blocking(move || {
            let mut f = match std::fs::File::open(&path) {
                Ok(f) => f,
                Err(e) => {
                    let _ = stats_tx.send(Err(anyhow!("open {path}: {e}")));
                    return;
                }
            };
            // Detect compression by magic, not filename: download()
            // always stages to a .bin temp path. BZh=bzip2, 1f8b=gzip.
            use std::io::{Read as _, Seek, SeekFrom};
            let mut magic = [0u8; 4];
            let n = f.read(&mut magic).unwrap_or(0);
            let _ = f.seek(SeekFrom::Start(0));
            let reader: Box<dyn Read> = if n >= 3 && magic[..3] == *b"BZh" {
                Box::new(bzip2::read::BzDecoder::new(f))
            } else if n >= 2 && magic[..2] == [0x1f, 0x8b] {
                Box::new(flate2::read::MultiGzDecoder::new(f))
            } else {
                Box::new(f)
            };
            let stats = updates(reader, &mut |row| {
                if let Some(pa) = peer_asn_filter {
                    if row.peer_asn != pa {
                        return;
                    }
                }
                if let Some(f) = &filter {
                    let inner = Prefix { afi: row.prefix.afi, len: row.prefix.len, start: row.prefix.start };
                    let outer = Prefix { afi: f.afi, len: f.len, start: f.start };
                    if !outer.covers(&inner) {
                        return;
                    }
                }
                let path = AsPath::new(row.path);
                let ev = BgpEvent {
                    kind: row.kind,
                    source: name.clone(),
                    collector: Some(collector.clone()),
                    peer: row.peer_ip.map(|i| i.to_string()),
                    peer_asn: Some(row.peer_asn),
                    prefix: row.prefix,
                    origin: path.origin(),
                    path,
                    next_hop: row.next_hop,
                    communities: row.communities,
                    ts: row.ts,
                    possible_ris: false,
                };
                let _ = tx.blocking_send(SourceMsg::Event(ev));
            });
            let _ = stats_tx.send(Ok(stats));
        });
        let _ = handle.await;
        let _ = tokio::fs::remove_file(&dest).await;
        stats_rx.await.unwrap_or_else(|_| Err(anyhow!("parse task dropped")))
    }

    fn download_timeout_secs(&self) -> u64 {
        self.params
            .get("download_timeout_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(300)
    }

    /// Cap on bytes fetched per update file (0 = unlimited). Defaults
    /// to 8 GiB -- update files are far smaller, but the same bound
    /// guards against a bad listing_url.
    fn max_download_bytes(&self) -> u64 {
        self.params
            .get("max_download_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(8 * 1024 * 1024 * 1024)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a BGP4MP_ET/MESSAGE_AS4 record wrapping a BGP UPDATE.
    fn rec(peer_asn: u32, peer_ip: [u8; 4], bgp_msg: &[u8]) -> Vec<u8> {
        let mut payload = Vec::new();
        // microsecond timestamp (inside Length for _ET)
        payload.extend_from_slice(&12345u32.to_be_bytes());
        // peer header: peer_as(4) local_as(4) ifindex(2) afi(2) peer_ip local_ip
        payload.extend_from_slice(&peer_asn.to_be_bytes());
        payload.extend_from_slice(&6447u32.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes()); // afi ipv4
        payload.extend_from_slice(&peer_ip);
        payload.extend_from_slice(&[128, 223, 51, 102]);
        payload.extend_from_slice(bgp_msg);
        let mut out = Vec::new();
        out.extend_from_slice(&1_700_000_000u32.to_be_bytes()); // ts
        out.extend_from_slice(&17u16.to_be_bytes()); // BGP4MP_ET
        out.extend_from_slice(&4u16.to_be_bytes()); // MESSAGE_AS4
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&payload);
        out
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

    fn update_msg(withdrawn: &[u8], attrs: &[u8], nlri: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&(withdrawn.len() as u16).to_be_bytes());
        body.extend_from_slice(withdrawn);
        body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        body.extend_from_slice(attrs);
        body.extend_from_slice(nlri);
        let mut msg = vec![0xffu8; 16];
        msg.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
        msg.push(2);
        msg.extend_from_slice(&body);
        msg
    }

    fn as_path_4byte(asns: &[u32]) -> Vec<u8> {
        // AS_SEQUENCE, 4-byte ASNs (AS4 subtype wire format)
        let mut v = vec![2u8, asns.len() as u8];
        for a in asns {
            v.extend_from_slice(&a.to_be_bytes());
        }
        v
    }

    #[test]
    fn parses_announce_with_as4_path() {
        let attrs = [
            attr(0x40, 1, &[0]),                    // ORIGIN igp
            attr(0x40, 2, &as_path_4byte(&[64512, 3356, 13335])),
            attr(0x40, 3, &[192, 0, 2, 1]),          // NEXT_HOP
            attr(0x40, 8, &[0x00, 0x01, 0x00, 0x02]), // COMMUNITY 1:2
        ]
        .concat();
        // NLRI: 10.0.0.0/8 -> len 8 + 1 byte
        let nlri = [8u8, 10];
        let msg = update_msg(&[], &attrs, &nlri);
        let mut stream = rec(64512, [192, 0, 2, 2], &msg);
        // second record: withdraw 10.1.0.0/16
        let wnlri = [16u8, 10, 1];
        let msg2 = update_msg(&wnlri, &[], &[]);
        stream.extend_from_slice(&rec(64512, [192, 0, 2, 2], &msg2));

        let mut rows = Vec::new();
        let stats = updates(stream.as_slice(), &mut |r| rows.push(r));
        assert_eq!(stats.records, 2);
        assert_eq!(stats.announces, 1);
        assert_eq!(stats.withdrawals, 1);
        assert_eq!(rows[0].kind, EventKind::Announce);
        assert_eq!(rows[0].peer_asn, 64512);
        assert_eq!(rows[0].path, vec![64512, 3356, 13335]);
        assert_eq!(rows[0].prefix.text(), "10.0.0.0/8");
        assert_eq!(rows[0].next_hop, Some(IpAddr::from([192, 0, 2, 1])));
        assert_eq!(rows[0].communities, vec!["1:2".to_string()]);
        assert_eq!(rows[1].kind, EventKind::Withdraw);
        assert_eq!(rows[1].prefix.text(), "10.1.0.0/16");
        assert!(rows[1].path.is_empty());
    }

    #[test]
    fn parses_v6_mp_reach_and_unreach() {
        // MP_REACH afi=2 safi=1 nhlen=16 nh=2001:db8::1 snpa=0 nlen nlri
        let mut mp_reach = vec![0, 2, 1, 16];
        mp_reach.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        mp_reach.push(0); // snpa
        // NLRI: single entry 2001:db8::/32 -> len 32 + 4 bytes
        let nlri_field = vec![32u8, 0x20, 0x01, 0x0d, 0xb8];
        mp_reach.extend_from_slice(&(nlri_field.len() as u16).to_be_bytes());
        mp_reach.extend_from_slice(&nlri_field);
        let attrs = attr(0x80, 14, &mp_reach);
        // MP_UNREACH afi=2 safi=1: withdrawn len + NLRI entry
        // 2001:db8:1::/48 -> len 48 + 6 bytes (20 01 0d b8 00 01)
        let mp_unreach = vec![0, 2, 1, 0, 7, 48, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01];
        let attrs = [attrs, attr(0x80, 15, &mp_unreach)].concat();
        let msg = update_msg(&[], &attrs, &[]);
        let mut stream = rec(65551, [10, 0, 0, 1], &msg);

        let mut rows = Vec::new();
        updates(stream.as_slice(), &mut |r| rows.push(r));
        assert_eq!(rows.len(), 2);
        let ann = rows.iter().find(|r| r.kind == EventKind::Announce).unwrap();
        assert_eq!(ann.prefix.afi, 6);
        assert_eq!(ann.prefix.len, 32);
        assert_eq!(ann.prefix.text(), "2001:db8::/32");
        assert_eq!(ann.next_hop.unwrap().to_string(), "2001:db8::1");
        let wdr = rows.iter().find(|r| r.kind == EventKind::Withdraw).unwrap();
        assert_eq!(wdr.prefix.text(), "2001:db8:1::/48");
    }

    #[test]
    fn skips_non_update_and_state_records() {
        // state change subtype 0 payload (tiny) + keepalive type 3? just
        // verify a subtype-0 record is skipped without panic.
        let mut stream = Vec::new();
        stream.extend_from_slice(&1_700_000_000u32.to_be_bytes());
        stream.extend_from_slice(&16u16.to_be_bytes()); // BGP4MP (no ET)
        stream.extend_from_slice(&0u16.to_be_bytes()); // STATE_CHANGE
        stream.extend_from_slice(&20u32.to_be_bytes());
        stream.extend_from_slice(&[0u8; 20]);
        let mut rows = Vec::new();
        let stats = updates(stream.as_slice(), &mut |r| rows.push(r));
        assert_eq!(stats.records, 0);
        assert_eq!(rows.len(), 0);
    }
}
