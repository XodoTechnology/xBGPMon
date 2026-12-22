//! bgproutes.io live WebSocket connector.
//!
//! Protocol (https://www.bgproutes.io/data_realtime, pybgprouteslive):
//!   connect  wss://websocket.bgproutes.io/?api_key=<KEY>
//!   prefixes GET {live_manager}/update_live_prefixes?api_key=<KEY>&new_pfxs=<csv>
//!            (associations lapse after ~4h without a call; we re-assert
//!            on feed changes and every 3h while connected)
//!   recv     JSON: {"record_type":"update"|"bmp_update", "vp":"asn_ip",
//!            "bmp_peer":"asn_ip" (bmp only), "sec":.., "Usec":..,
//!            "prefixes":"a.b.c.d/n,..." (announce), withdraw carries no
//!            "prefixes" key and lists prefixes under "withdraws" et al,
//!            "as-path":"...", "communities":"...", "nexthop":"...",
//!            "origin":"..."}
//!
//! Peer mapping: for "update" the vp IS the BGP peer session, so
//! peer_asn/peer come from vp. For "bmp_update" bmp_peer is the real
//! peer and vp is the parent BMP exporter (kept as collector). Peer
//! asn/ip are present on announces and withdraws alike, so RIB
//! peer keys stay consistent.
//!
//! Limits: one API key may be associated with ~10 prefixes (their
//! docs); larger watch sets need multiple keys or their sales contact.

use anyhow::{anyhow, Context};
use async_trait::async_trait;
use futures::{SinkExt, StreamExt};
use serde_json::Value;
use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, info, warn};
use url::Url;
use xbgpmon_core::{AsPath, BgpEvent, EventKind, Prefix, SourceStatus};
use xbgpmon_pfx as pfx;

use crate::{Connector, PrefixFeed, SourceMsg};

const DEFAULT_WS_URL: &str = "wss://websocket.bgproutes.io";
const DEFAULT_MANAGER_URL: &str = "https://live-manager-api.bgproutes.io";
/// Re-assert prefix associations well inside their ~4h lapse window.
const PREFIX_REFRESH: Duration = Duration::from_secs(3 * 3600);

pub struct BgproutesLive {
    name: String,
    params: Value,
}

impl BgproutesLive {
    pub fn new(name: &str, params: Value) -> Self {
        Self { name: name.to_string(), params }
    }

    fn api_key(&self) -> anyhow::Result<String> {
        self.params
            .get("api_key")
            .and_then(|v| v.as_str())
            .map(String::from)
            .or_else(|| std::env::var("BGP_API_KEY").ok())
            .filter(|k| !k.is_empty())
            .ok_or_else(|| anyhow!("bgproutes source '{}' requires params.api_key (or BGP_API_KEY env)", self.name))
    }

    fn url(&self) -> String {
        self.params
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or(DEFAULT_WS_URL)
            .to_string()
    }

    fn manager_url(&self) -> String {
        self.params
            .get("live_manager_url")
            .and_then(|v| v.as_str())
            .unwrap_or(DEFAULT_MANAGER_URL)
            .to_string()
    }

    /// "prefixes" = push the watch feed through the live-manager API
    /// (default). "key" = passive: stream whatever prefixes are already
    /// associated with the API key, no manager calls.
    fn subscription_mode(&self) -> String {
        self.params
            .get("subscription_mode")
            .and_then(|v| v.as_str())
            .unwrap_or("prefixes")
            .to_string()
    }

    async fn push_prefixes(&self, client: &reqwest::Client, prefixes: &[String]) {
        let key = match self.api_key() {
            Ok(k) => k,
            Err(e) => {
                warn!("{}: {e:#}", self.name);
                return;
            }
        };
        let url = format!(
            "{}/update_live_prefixes?api_key={}&new_pfxs={}",
            self.manager_url(),
            urlencoding(&key),
            urlencoding(&prefixes.join(","))
        );
        match client.get(&url).send().await {
            Ok(r) if r.status().is_success() => {
                debug!("{}: associated {} prefixes with API key", self.name, prefixes.len());
            }
            Ok(r) => {
                let status = r.status();
                let body = r.text().await.unwrap_or_default();
                warn!("{}: update_live_prefixes HTTP {}: {}", self.name, status, body);
            }
            Err(e) => warn!("{}: update_live_prefixes failed: {e}", self.name),
        }
    }
}

/// Minimal percent-encoding for query values (keys/prefix lists are
/// already URL-safe in practice; this just guards odd characters).
fn urlencoding(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b',' | b':' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[async_trait]
impl Connector for BgproutesLive {
    fn name(&self) -> &str {
        &self.name
    }
    fn kind(&self) -> &str {
        "bgproutes_live"
    }

    async fn run(
        &self,
        tx: mpsc::Sender<SourceMsg>,
        prefixes: Option<PrefixFeed>,
    ) -> anyhow::Result<()> {
        let mut backoff = Duration::from_secs(1);
        let mut prefix_rx = prefixes;
        loop {
            let session_start = tokio::time::Instant::now();
            match self.session(&tx, &mut prefix_rx).await {
                Ok(()) => info!("{}: connection closed, reconnecting", self.name),
                Err(e) => warn!("{}: session error: {e:#}", self.name),
            }
            if session_start.elapsed() > Duration::from_secs(300) {
                backoff = Duration::from_secs(1);
            }
            let _ = tx
                .send(SourceMsg::Status(SourceStatus {
                    name: self.name.clone(),
                    kind: self.kind().into(),
                    connected: false,
                    detail: Some("reconnecting".into()),
                    updates: 0,
                    last_update_at: None,
                }))
                .await;
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(60));
        }
    }
}

impl BgproutesLive {
    async fn session(
        &self,
        tx: &mpsc::Sender<SourceMsg>,
        prefix_rx: &mut Option<PrefixFeed>,
    ) -> anyhow::Result<()> {
        let key = self.api_key()?;
        let mut url = Url::parse(&self.url()).context("bad bgproutes url")?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("api_key", &key);
        }

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .context("reqwest client")?;

        // "prefixes" mode: assert the current watch set before we
        // connect so the stream is scoped from the first message.
        let mode = self.subscription_mode();
        let mut associated: HashSet<String> = HashSet::new();
        if mode == "prefixes" {
            if let Some(rx) = prefix_rx.as_mut() {
                // borrow_and_update marks the value seen so the
                // select-loop changed() doesn't wakeup spuriously.
                let list = rx.borrow_and_update().clone();
                if !list.is_empty() {
                    self.push_prefixes(&client, &list).await;
                    associated = list.iter().cloned().collect();
                }
            } else {
                warn!("{}: subscription_mode=prefixes but no prefix feed; source will be idle", self.name);
            }
        }

        let (ws, _resp) = tokio::time::timeout(
            Duration::from_secs(30),
            connect_async(url.as_str()),
        )
        .await
        .context("bgproutes websocket connect timeout")?
        .context("bgproutes websocket connect")?;
        let (mut sink, mut stream) = ws.split();

        let _ = tx
            .send(SourceMsg::Status(SourceStatus {
                name: self.name.clone(),
                kind: self.kind().into(),
                connected: true,
                detail: None,
                updates: 0,
                last_update_at: None,
            }))
            .await;
        info!("{}: connected to {}", self.name, self.url());

        let mut updates: u64 = 0;
        let mut last_status = tokio::time::Instant::now();
        let mut last_prefix_push = tokio::time::Instant::now();

        loop {
            // Prefix feed changes trigger a manager API call (debounced
            // by the watch channel itself -- changed() only fires on
            // actual diffs). A periodic refresh guards the ~4h lapse.
            let msg = tokio::select! {
                m = stream.next() => m,
                ch = async {
                    match prefix_rx.as_mut() {
                        Some(rx) if mode == "prefixes" => {
                            rx.changed().await.ok();
                            Some(())
                        }
                        _ => std::future::pending::<Option<()>>().await,
                    }
                } => {
                    if ch.is_some() {
                        debug!("{}: prefix feed wakeup", self.name);
                        if let Some(rx) = prefix_rx.as_ref() {
                            let list = rx.borrow().clone();
                            debug!("{}: feed now has {} prefixes", self.name, list.len());
                            let want: HashSet<String> = list.iter().cloned().collect();
                            if want != associated {
                                self.push_prefixes(&client, &list).await;
                                associated = want;
                            }
                        }
                    }
                    continue;
                }
                _ = tokio::time::sleep_until(last_prefix_push + PREFIX_REFRESH) => {
                    last_prefix_push = tokio::time::Instant::now();
                    if mode == "prefixes" {
                        if let Some(rx) = prefix_rx.as_ref() {
                            let list = rx.borrow().clone();
                            if !list.is_empty() {
                                self.push_prefixes(&client, &list).await;
                                associated = list.iter().cloned().collect();
                            }
                        }
                    }
                    continue;
                }
            };

            let Some(msg) = msg else { break };
            let msg = match msg {
                Ok(Message::Text(t)) => t,
                Ok(Message::Binary(b)) => match String::from_utf8(b.to_vec()) {
                    Ok(s) => s.into(),
                    Err(_) => continue,
                },
                Ok(Message::Ping(p)) => {
                    let _ = sink.send(Message::Pong(p)).await;
                    continue;
                }
                Ok(Message::Close(_)) | Err(_) => break,
                _ => continue,
            };

            let v: Value = match serde_json::from_str(&msg) {
                Ok(v) => v,
                Err(_) => continue,
            };

            if let Some(err) = v.get("error") {
                warn!("{}: server error: {}", self.name, err);
                continue;
            }

            match v.get("record_type").and_then(|t| t.as_str()) {
                Some("update") | Some("bmp_update") => {
                    updates += 1;
                    for ev in parse_bgproutes_message(&v, &self.name) {
                        let _ = tx.send(SourceMsg::Event(ev)).await;
                    }
                }
                _ => {}
            }

            if last_status.elapsed() > Duration::from_secs(15) {
                last_status = tokio::time::Instant::now();
                let _ = tx
                    .send(SourceMsg::Status(SourceStatus {
                        name: self.name.clone(),
                        kind: self.kind().into(),
                        connected: true,
                        detail: None,
                        updates,
                        last_update_at: Some(chrono::Utc::now().to_rfc3339()),
                    }))
                    .await;
            }
        }
        Ok(())
    }
}

/// Parse one bgproutes JSON message into zero or more BgpEvents
/// (one per prefix carried by the message).
fn parse_bgproutes_message(v: &Value, source: &str) -> Vec<BgpEvent> {
    let mut out = Vec::new();
    let is_bmp = v.get("record_type").and_then(|t| t.as_str()) == Some("bmp_update");

    // Peer identity: bmp_peer for BMP, vp for plain BGP sessions.
    let peer_field = if is_bmp {
        v.get("bmp_peer").and_then(|p| p.as_str())
    } else {
        v.get("vp").and_then(|p| p.as_str())
    };
    let Some(peer_field) = peer_field else { return out };
    let (peer_asn, peer_ip) = split_asn_ip(peer_field);

    // collector = the vantage point string ("asn_ip"); for BMP this is
    // the parent exporter, for BGP the peer session itself.
    let collector = v.get("vp").and_then(|p| p.as_str()).map(String::from);

    // Announce iff "prefixes" is present; withdraws list theirs under
    // a different key ("withdraws" mirrors their MRT API naming).
    // NOTE: "prefix" (singular) is deliberately NOT a fallback -- if
    // bgproutes ever announces under that key we would invert it
    // into a withdraw. Unknown shapes are skipped instead.
    let (kind, pfx_list) = match v.get("prefixes").and_then(|p| p.as_str()) {
        Some(list) => (EventKind::Announce, list),
        None => {
            let mut found = None;
            for key in ["withdraws", "withdrawn_prefixes", "withdrawn"] {
                if let Some(s) = v.get(key).and_then(|p| p.as_str()) {
                    found = Some(s);
                    break;
                }
            }
            match found {
                Some(s) => (EventKind::Withdraw, s),
                None => {
                    debug!("{}: bgproutes message with no prefix field, skipping", source);
                    return out;
                }
            }
        }
    };

    // Withdrawals carry no attributes; match ris_live convention.
    let (path, msg_origin, next_hop, communities) = if kind == EventKind::Announce {
        (
            v.get("as-path")
                .and_then(|p| p.as_str())
                .and_then(parse_as_path_lenient)
                .unwrap_or_default(),
            v.get("origin")
                .and_then(|o| {
                    o.as_str()
                        .and_then(|s| s.parse::<u32>().ok())
                        .or_else(|| o.as_u64().map(|n| n as u32))
                }),
            v.get("nexthop")
                .and_then(|n| n.as_str())
                .and_then(|s| s.parse::<IpAddr>().ok()),
            v.get("communities")
                .and_then(|c| c.as_str())
                .map(|s| {
                    s.split(|ch: char| ch == ',' || ch.is_whitespace())
                        .filter(|t| !t.is_empty())
                        .map(String::from)
                        .collect::<Vec<String>>()
                })
                .unwrap_or_default(),
        )
    } else {
        (AsPath::default(), None, None, Vec::new())
    };
    let origin = msg_origin.or_else(|| path.origin());
    let ts = v
        .get("sec")
        .and_then(|t| t.as_i64())
        .or_else(|| v.get("sec").and_then(|t| t.as_str()).and_then(|s| s.parse().ok()))
        .unwrap_or_else(|| chrono::Utc::now().timestamp());

    for pfx_str in pfx_list.split(',') {
        let pfx_str = pfx_str.trim();
        if pfx_str.is_empty() {
            continue;
        }
        let Some(pr) = pfx::range(pfx_str) else { continue };
        let prefix = Prefix::new(pr.afi, pr.len, pr.start);
        out.push(BgpEvent {
            kind,
            source: source.to_string(),
            collector: collector.clone(),
            peer: peer_ip.clone(),
            peer_asn,
            prefix,
            path: path.clone(),
            origin,
            next_hop,
            communities: communities.clone(),
            ts,
            possible_ris: false,
        });
    }
    out
}

/// "65000_192.0.2.1" -> (Some(65000), Some("192.0.2.1"))
fn split_asn_ip(s: &str) -> (Option<u32>, Option<String>) {
    match s.split_once('_') {
        Some((asn, ip)) => (asn.parse::<u32>().ok(), Some(ip.to_string())),
        None => (None, None),
    }
}

/// Tolerant AS-path parse: handles "13335 3356", comma-separated
/// lists, and AS_SET braces "{123,456}" (flattened, matching how the
/// RIB treats sets elsewhere). Returns None when nothing parses.
fn parse_as_path_lenient(s: &str) -> Option<AsPath> {
    let cleaned: String = s.chars().filter(|c| *c != '{' && *c != '}').collect();
    let v: Vec<u32> = cleaned
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter_map(|t| t.parse::<u32>().ok())
        .collect();
    if v.is_empty() {
        None
    } else {
        Some(AsPath::new(v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn announce_update_full() {
        let v = json!({
            "record_type": "update",
            "vp": "3356_192.0.2.1",
            "sec": 1700000000, "Usec": 123456,
            "prefixes": "1.1.1.0/24,1.1.1.128/25",
            "as-path": "13335 3356",
            "communities": "65535:65281 65000:100",
            "nexthop": "192.0.2.1",
            "origin": "13335"
        });
        let evs = parse_bgproutes_message(&v, "bgpr");
        assert_eq!(evs.len(), 2);
        let e = &evs[0];
        assert_eq!(e.kind, EventKind::Announce);
        assert_eq!(e.source, "bgpr");
        assert_eq!(e.peer_asn, Some(3356));
        assert_eq!(e.peer.as_deref(), Some("192.0.2.1"));
        assert_eq!(e.collector.as_deref(), Some("3356_192.0.2.1"));
        assert_eq!(e.path.0, vec![13335, 3356]);
        assert_eq!(e.origin, Some(13335));
        assert_eq!(e.next_hop, Some("192.0.2.1".parse().unwrap()));
        assert_eq!(e.communities, vec!["65535:65281", "65000:100"]);
        assert_eq!(e.ts, 1700000000);
        assert_eq!(evs[1].prefix.to_string(), "1.1.1.128/25");
    }

    #[test]
    fn announce_bmp_uses_bmp_peer() {
        let v = json!({
            "record_type": "bmp_update",
            "vp": "65551_10.0.0.1",
            "bmp_peer": "13335_192.0.2.99",
            "sec": 1700000001,
            "prefixes": "8.8.8.0/24",
            "as-path": "3356 13335"
        });
        let evs = parse_bgproutes_message(&v, "bgpr");
        assert_eq!(evs.len(), 1);
        let e = &evs[0];
        assert_eq!(e.peer_asn, Some(13335));
        assert_eq!(e.peer.as_deref(), Some("192.0.2.99"));
        // collector stays the parent exporter
        assert_eq!(e.collector.as_deref(), Some("65551_10.0.0.1"));
        assert_eq!(e.origin, Some(13335));
    }

    #[test]
    fn withdraw_uses_withdraws_key() {
        let v = json!({
            "record_type": "update",
            "vp": "3356_192.0.2.1",
            "sec": 1700000002,
            "withdraws": "1.1.1.0/24",
            "bmp_peer": "3356_192.0.2.1"
        });
        let evs = parse_bgproutes_message(&v, "bgpr");
        assert_eq!(evs.len(), 1);
        let e = &evs[0];
        assert_eq!(e.kind, EventKind::Withdraw);
        // peer identity still populated so RIB peer_key matches the announce
        assert_eq!(e.peer_asn, Some(3356));
        assert_eq!(e.peer.as_deref(), Some("192.0.2.1"));
        assert!(e.path.is_empty());
        assert_eq!(e.next_hop, None);
        assert!(e.communities.is_empty());
    }

    #[test]
    fn withdraw_fallback_keys() {
        for key in ["withdrawn_prefixes", "withdrawn"] {
            let v = json!({
                "record_type": "bmp_update",
                "vp": "65000_10.0.0.1",
                "bmp_peer": "64512_10.0.0.2",
                "sec": 1700000003,
                key: "2001:db8::/32"
            });
            let evs = parse_bgproutes_message(&v, "bgpr");
            assert_eq!(evs.len(), 1, "key {key} should parse");
            assert_eq!(evs[0].kind, EventKind::Withdraw);
            assert_eq!(evs[0].peer_asn, Some(64512));
        }
    }

    #[test]
    fn as_path_lenient_variants() {
        assert_eq!(
            parse_as_path_lenient("13335 3356").unwrap().0,
            vec![13335, 3356]
        );
        assert_eq!(
            parse_as_path_lenient("{13335,3356} 174").unwrap().0,
            vec![13335, 3356, 174]
        );
        assert_eq!(
            parse_as_path_lenient("13335,3356").unwrap().0,
            vec![13335, 3356]
        );
        assert!(parse_as_path_lenient("").is_none());
        assert!(parse_as_path_lenient("not-an-as").is_none());
    }

    #[test]
    fn skips_unparseable() {
        // no vp -> no peer identity -> drop
        let v = json!({"record_type": "update", "prefixes": "1.1.1.0/24"});
        assert!(parse_bgproutes_message(&v, "bgpr").is_empty());
        // bmp without bmp_peer -> drop
        let v = json!({
            "record_type": "bmp_update",
            "vp": "65000_10.0.0.1",
            "prefixes": "1.1.1.0/24"
        });
        assert!(parse_bgproutes_message(&v, "bgpr").is_empty());
        // withdraw with no recognizable prefix key -> drop
        let v = json!({
            "record_type": "update",
            "vp": "3356_192.0.2.1",
            "sec": 1
        });
        assert!(parse_bgproutes_message(&v, "bgpr").is_empty());
        // bogus prefix inside list is skipped, good ones still emit
        let v = json!({
            "record_type": "update",
            "vp": "3356_192.0.2.1",
            "sec": 1,
            "prefixes": "garbage,1.1.1.0/24"
        });
        let evs = parse_bgproutes_message(&v, "bgpr");
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].prefix.to_string(), "1.1.1.0/24");
    }
}
