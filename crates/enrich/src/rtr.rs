//! RFC 8210/9230 RTR (RPKI-to-Router) client.
//!
//! Connects to an RTR cache (e.g. irrd3.net:3323), performs version
//! negotiation, pulls the full ROA/ASPA table, then follows Serial
//! Notify hints with incremental Serial Queries. The resulting
//! `RoaSet` is shared with the engine via `Arc<RwLock<RoaSet>>`.
//!
//! Wire format (IANA rpki-rtr-pdu registry):
//!   header: version(1) type(1) session_id(2 BE) length(4 BE)
//!   Length counts the WHOLE PDU including the 8-byte header.
//!   types: 0 SerialNotify(S>C) 1 SerialQuery(C>S) 2 ResetQuery(C>S)
//!          3 CacheResponse(S>C) 4 IPv4Prefix 6 IPv6Prefix
//!          7 EndOfData 8 CacheReset 9 RouterKey(v1) 10 ErrorReport
//!          11 ASPA(v2)

use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};
use xbgpmon_core::Prefix;
use xbgpmon_pfx as pfx;

use crate::roa::{Roa, RoaSet};

const T_SERIAL_NOTIFY: u8 = 0;
const T_SERIAL_QUERY: u8 = 1;
const T_RESET_QUERY: u8 = 2;
const T_CACHE_RESPONSE: u8 = 3;
const T_IPV4_PREFIX: u8 = 4;
const T_IPV6_PREFIX: u8 = 6;
const T_END_OF_DATA: u8 = 7;
const T_CACHE_RESET: u8 = 8;
const T_ERROR_REPORT: u8 = 10;
const T_ASPA: u8 = 11;

/// Shared ROA set handle handed to the engine.
pub type SharedRoaSet = Arc<RwLock<RoaSet>>;

pub struct RtrClient {
    addr: String,
    roas: SharedRoaSet,
    /// Key under which this endpoint's session serial is tracked in
    /// `RoaSet.serials` (defaults to `addr`).
    serial_key: String,
    /// Persisted serial for restart continuity (kv store key).
    serial_kv: Option<Arc<dyn Fn() -> i64 + Send + Sync>>,
    save_serial: Option<Arc<dyn Fn(i64) + Send + Sync>>,
}

impl RtrClient {
    pub fn new(addr: impl Into<String>, roas: SharedRoaSet) -> Self {
        let addr = addr.into();
        Self {
            serial_key: addr.clone(),
            addr,
            roas,
            serial_kv: None,
            save_serial: None,
        }
    }

    /// Override the serial-map key (e.g. configured endpoint string
    /// when `addr` is a resolved SocketAddr).
    pub fn with_serial_key(mut self, key: impl Into<String>) -> Self {
        self.serial_key = key.into();
        self
    }

    pub fn with_serial_persistence(
        mut self,
        get: Arc<dyn Fn() -> i64 + Send + Sync>,
        set: Arc<dyn Fn(i64) + Send + Sync>,
    ) -> Self {
        self.serial_kv = Some(get);
        self.save_serial = Some(set);
        self
    }

    /// Run forever; reconnects with backoff on failure. Falls back
    /// from RTR v2 (RFC 9230 ASPA) to v1 (RFC 8210) when the server
    /// rejects the version.
    pub async fn run(&self) {
        let mut backoff = Duration::from_secs(2);
        let mut version = 2u8;
        loop {
            match self.session(version).await {
                Ok(()) => {
                    backoff = Duration::from_secs(2);
                    info!("rtr: session ended, reconnecting");
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    if version == 2 && msg.contains("version rejected") {
                        warn!("rtr: {} -- retrying as v1", msg);
                        version = 1;
                        continue;
                    }
                    warn!("rtr: session error: {}", msg);
                }
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(300));
        }
    }

    fn last_serial(&self) -> u32 {
        self.serial_kv.as_ref().map(|f| f() as u32).unwrap_or(0)
    }

    async fn session(&self, version: u8) -> anyhow::Result<()> {
        let mut stream = TcpStream::connect(self.addr.as_str()).await?;
        stream.set_nodelay(true)?;
        debug!("rtr: connected to {} (v{})", self.addr, version);

        let mut session_id = 0u16;
        let mut serial = self.last_serial();
        let mut buf: Vec<u8> = Vec::with_capacity(1 << 20);

        // initial: Reset Query for full table if no usable serial,
        // else Serial Query for incremental.
        let have_serial = serial != 0;
        self.send_query(&mut stream, version, session_id, serial, have_serial).await?;

        let mut refresh = Duration::from_secs(600);
        let mut retry = Duration::from_secs(30);
        let mut expire = Duration::from_secs(7200);
        let mut next_poll = tokio::time::Instant::now() + refresh;
        let mut eod_deadline = tokio::time::Instant::now() + expire;
        let mut rxbuf = vec![0u8; 1 << 16];
        // Data PDUs are applied in batches: taking the RoaSet write
        // lock once per PDU would serialize ~1M lock acquisitions on
        // a full-table sync. Order is preserved -- batches flush in
        // stream order.
        let mut pending: Vec<(u8, Vec<u8>)> = Vec::with_capacity(8192);

        loop {
            let pdu = tokio::select! {
                // periodic Serial Query / retry
                _ = tokio::time::sleep_until(next_poll) => {
                    debug!("rtr: refresh poll serial={}", serial);
                    self.send_query(&mut stream, version, session_id, serial, true).await?;
                    next_poll = tokio::time::Instant::now() + retry;
                    continue;
                }
                // no EOD within expire -> session is stale, reconnect
                _ = tokio::time::sleep_until(eod_deadline) => {
                    return Err(anyhow::anyhow!("rtr: no EOD within expire interval"));
                }
                p = self.read_pdu(&mut stream, &mut buf, &mut rxbuf) => p?,
            };
            // `pdu` here is Option<Vec<u8>>: None = clean EOF
            let Some(pdu) = pdu else { return Ok(()) };
            if pdu.len() < 8 {
                continue;
            }
            let ptype = pdu[1];
            let sess = u16::from_be_bytes([pdu[2], pdu[3]]);
            if session_id == 0 {
                session_id = sess;
            }
            match ptype {
                T_SERIAL_NOTIFY => {
                    if pdu.len() >= 12 {
                        serial = u32::from_be_bytes([pdu[8], pdu[9], pdu[10], pdu[11]]);
                        debug!("rtr: serial notify {}", serial);
                        self.send_query(&mut stream, version, session_id, serial, true).await?;
                        next_poll = tokio::time::Instant::now() + refresh;
                    }
                }
                T_CACHE_RESPONSE | T_CACHE_RESET => {
                    if ptype == T_CACHE_RESET {
                        info!("rtr: cache reset, full resync");
                    }
                }
                T_IPV4_PREFIX | T_IPV6_PREFIX | T_ASPA => {
                    pending.push((ptype, pdu));
                    if pending.len() >= 8192 {
                        self.apply_pdu_batch(&mut pending).await;
                    }
                }
                T_END_OF_DATA => {
                    // Apply everything received before recording the
                    // new serial, so a crash between the two can't
                    // skip PDUs.
                    self.apply_pdu_batch(&mut pending).await;
                    if pdu.len() >= 12 {
                        serial = u32::from_be_bytes([pdu[8], pdu[9], pdu[10], pdu[11]]);
                    }
                    if pdu.len() >= 24 {
                        let r = u32::from_be_bytes([pdu[12], pdu[13], pdu[14], pdu[15]]);
                        let t = u32::from_be_bytes([pdu[16], pdu[17], pdu[18], pdu[19]]);
                        let e = u32::from_be_bytes([pdu[20], pdu[21], pdu[22], pdu[23]]);
                        if r > 0 {
                            refresh = Duration::from_secs(r as u64);
                        }
                        if t > 0 {
                            retry = Duration::from_secs(t as u64);
                        }
                        if e > 0 {
                            expire = Duration::from_secs(e as u64);
                        }
                    }
                    {
                        let mut set = self.roas.write().await;
                        set.set_serial_for(&self.serial_key, serial as i64);
                        set.synced_at = Some(chrono::Utc::now());
                        set.compact();
                    }
                    if let Some(save) = &self.save_serial {
                        save(serial as i64);
                    }
                    debug!("rtr: EOD serial={} refresh={:?}", serial, refresh);
                    next_poll = tokio::time::Instant::now() + refresh;
                    eod_deadline = tokio::time::Instant::now() + expire;
                }
                T_ERROR_REPORT => {
                    let text = error_text(&pdu);
                    warn!("rtr: error report: {}", text);
                    if text.contains("version") || text.contains("Version") {
                        return Err(anyhow::anyhow!("rtr version rejected: {}", text));
                    }
                }
                other => {
                    debug!("rtr: unhandled pdu type {}", other);
                }
            }
        }
    }

    async fn send_query(
        &self,
        stream: &mut TcpStream,
        version: u8,
        session_id: u16,
        serial: u32,
        incremental: bool,
    ) -> anyhow::Result<()> {
        let pdu: Vec<u8> = if incremental {
            // Serial Query: ver,1,session,len=12,serial
            let mut v = vec![version, T_SERIAL_QUERY];
            v.extend_from_slice(&session_id.to_be_bytes());
            v.extend_from_slice(&12u32.to_be_bytes());
            v.extend_from_slice(&serial.to_be_bytes());
            v
        } else {
            // Reset Query: ver,2,0,len=8
            let mut v = vec![version, T_RESET_QUERY, 0, 0];
            v.extend_from_slice(&8u32.to_be_bytes());
            v
        };
        stream.write_all(&pdu).await?;
        Ok(())
    }

    /// Read exactly one PDU (header declares total length).
    async fn read_pdu(
        &self,
        stream: &mut TcpStream,
        buf: &mut Vec<u8>,
        rxbuf: &mut [u8],
    ) -> anyhow::Result<Option<Vec<u8>>> {
        buf.clear();
        // read 8-byte header first
        let mut hdr = [0u8; 8];
        if stream.read_exact(&mut hdr).await.is_err() {
            return Ok(None);
        }
        let len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        if len < 8 || len > (1 << 22) {
            return Err(anyhow::anyhow!("rtr: bad pdu length {}", len));
        }
        buf.extend_from_slice(&hdr);
        let mut remaining = len - 8;
        while remaining > 0 {
            let take = remaining.min(rxbuf.len());
            let n = stream.read(&mut rxbuf[..take]).await?;
            if n == 0 {
                return Ok(None);
            }
            buf.extend_from_slice(&rxbuf[..n]);
            remaining -= n;
        }
        Ok(Some(std::mem::take(buf)))
    }

    /// Apply a batch of queued PDUs under a single write lock.
    async fn apply_pdu_batch(&self, pending: &mut Vec<(u8, Vec<u8>)>) {
        if pending.is_empty() {
            return;
        }
        let mut set = self.roas.write().await;
        for (ptype, pdu) in pending.drain(..) {
            // A malformed PDU must never kill the session task:
            // contain any panic to this single PDU.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                Self::apply_pdu_to(&mut set, ptype, &pdu);
            }));
        }
    }

    fn apply_pdu_to(set: &mut RoaSet, ptype: u8, pdu: &[u8]) {
        // Minimum body length per PDU type, checked before ANY
        // indexing: read_pdu only guarantees the 8-byte header, so a
        // truncated PDU must never reach the pdu[8..] reads below.
        let min_len = match ptype {
            T_IPV4_PREFIX => 20, // hdr + flags/plen/mlen/reserved + addr4 + asn4
            T_IPV6_PREFIX => 32, // hdr + flags/plen/mlen/reserved + addr16 + asn4
            T_ASPA => 12,         // hdr + customer-asn (+ providers)
            _ => return,
        };
        if pdu.len() < min_len {
            return;
        }
        let flags = pdu[8];
        let announce = (flags & 1) != 0;
        match ptype {
            T_IPV4_PREFIX | T_IPV6_PREFIX => {
                let is_v4 = ptype == T_IPV4_PREFIX;
                let plen = pdu[9];
                let mlen = pdu[10];
                let addr_len = if is_v4 { 4 } else { 16 };
                // layout: hdr8 + flags,plen,mlen,zero(4) + addr + asn(4)
                let addr_off = 12;
                let asn_off = addr_off + addr_len;
                let mut start = [0u8; 16];
                if is_v4 {
                    start[12..].copy_from_slice(&pdu[addr_off..addr_off + 4]);
                } else {
                    start.copy_from_slice(&pdu[addr_off..addr_off + 16]);
                }
                let asn = u32::from_be_bytes([
                    pdu[asn_off],
                    pdu[asn_off + 1],
                    pdu[asn_off + 2],
                    pdu[asn_off + 3],
                ]);
                let afi = if is_v4 { 4 } else { 6 };
                let bits = if is_v4 { 32 } else { 128 };
                // plen/mlen beyond the address space are malformed;
                // pfx::mask would no-op and the ROA trie would index
                // out of bounds.
                if plen > bits || mlen > bits {
                    return;
                }
                let masked = pfx::mask(&start, plen, bits);
                let prefix = Prefix { afi, len: plen, start: masked };
                if announce {
                    set.add_roa(Roa {
                        afi,
                        prefix: prefix.text(),
                        pfx: Some(prefix),
                        max_len: mlen,
                        asn,
                        ta: None,
                        serial: 0,
                        dead: false,
                    });
                } else {
                    set.remove_roa(&prefix, asn);
                }
            }
            T_ASPA => {
                // v2 ASPA: hdr8 + flags,ver_flags? layout per RFC9230bis:
                // flags(1) customer(4) providers(n*4); provider count =
                // (len - 12) / 4 ... actual: len=8+4+4*n? irrdb3:
                // len = 8 + body(4 + 4n). customer at offset 12? Their
                // pack: ver,type,flag,0 + len + customer + providers.
                // bytes: [0]ver [1]type [2]flag [3]0 [4..8]len [8..12]customer [12..]providers
                let customer = u32::from_be_bytes([pdu[8], pdu[9], pdu[10], pdu[11]]);
                let mut providers = Vec::new();
                let mut o = 12;
                while o + 4 <= pdu.len() {
                    providers.push(u32::from_be_bytes([
                        pdu[o], pdu[o + 1], pdu[o + 2], pdu[o + 3],
                    ]));
                    o += 4;
                }
                if announce {
                    set.add_aspa(customer, providers);
                } else {
                    set.remove_aspa(customer);
                }
            }
            _ => {}
        }
    }
}

fn error_text(pdu: &[u8]) -> String {
    // Error Report: hdr8 + badPdu(len?) + textLen(4) + text
    // irrdb3: len = 12 + badPdu + textLen(4) + text ; badPdu is the
    // offending PDU echoed back. We can't know badPdu len; the text
    // length is the last 4 bytes before text -- heuristic: read last
    // 4-byte-aligned tail. Simpler: try to find printable tail.
    if pdu.len() <= 12 {
        return String::new();
    }
    // The PHP layout: badPdu bytes then pack('N', textlen) then text.
    // badPdu is a full PDU (>=8 bytes). Try offset = len-4-textlen.
    // We don't know textlen without parsing; scan for a plausible
    // (textlen, text) tail: textlen = remaining after badPdu.
    // Heuristic used by other clients: text starts after badPdu which
    // is itself a valid PDU; skip that complexity -- take last N bytes
    // that look like UTF-8 text.
    let tail = &pdu[12..];
    // find last occurrence of a 4-byte length that fits
    for off in (0..tail.len().saturating_sub(4)).rev().take(64) {
        let tl = u32::from_be_bytes([
            tail[off],
            tail[off + 1],
            tail[off + 2],
            tail[off + 3],
        ]) as usize;
        if off + 4 + tl == tail.len() && tl < 4096 {
            return String::from_utf8_lossy(&tail[off + 4..]).to_string();
        }
    }
    String::from_utf8_lossy(tail).chars().take(200).collect()
}

/// Validate an RTR endpoint string ("host:port"; DNS resolved by
/// TcpStream::connect at dial time).
pub fn parse_addr(s: &str) -> anyhow::Result<String> {
    let s = s.trim();
    if s.is_empty() {
        return Err(anyhow::anyhow!("empty rtr addr"));
    }
    if !s.contains(':') {
        return Err(anyhow::anyhow!("rtr addr '{s}' missing port"));
    }
    Ok(s.to_string())
}

/// Fetch ROAs for a set of ASNs via irrd3 `/api/roas?asn=` -- the
/// HTTP fallback when RTR is unavailable. Returns count added.
pub async fn fetch_roas_http(
    client: &reqwest::Client,
    base: &str,
    asns: &[u32],
    set: &SharedRoaSet,
) -> usize {
    let mut n = 0;
    for asn in asns {
        let url = format!("{}/api/roas?asn={}", base.trim_end_matches('/'), asn);
        let Ok(v) = client.get(&url).send().await else { continue };
        let Ok(v) = v.json::<Value>().await else { continue };
        let mut set = set.write().await;
        if let Some(roas) = v.get("roas").and_then(|r| r.as_array()) {
            for r in roas {
                if let Some(roa) = crate::roa::roa_from_json(r) {
                    set.add_roa(roa);
                    n += 1;
                }
            }
        }
    }
    n
}
