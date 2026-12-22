//! RIPE RIS Live websocket connector.
//!
//! Protocol (https://ris-live.ripe.net/docs/):
//!   connect  wss://ris-live.ripe.net/v1/ws/?client_version=..&client=..&instance=..
//!   send     {"type":"ris_subscribe","data":{<subscription>}}
//!   recv     {"type":"ris_message","data":{...}} | {"type":"ris_error","data":{...}}
//!
//! Subscription fields used: type=UPDATE, moreSpecific, lessSpecific,
//! host (collector list, "" = all), prefix (single prefix; sent once
//! per watched prefix when subscription_mode="prefixes"), path (regex).
//!
//! RIS beacon prefixes are filtered unless the message is flagged
//! possibleRIS (path ends in AS12654), matching bgpalerter behaviour.

use anyhow::{anyhow, Context};
use async_trait::async_trait;
use futures::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, info, warn};
use url::Url;
use xbgpmon_core::{AsPath, BgpEvent, EventKind, Prefix, SourceStatus};
use xbgpmon_pfx as pfx;

use crate::{Connector, PrefixFeed, SourceMsg};

/// A pending subscribe/unsubscribe for one watched prefix.
#[derive(Debug)]
struct SubMsg {
    add: bool,
    prefix: String,
}

/// RIS anycast beacon prefixes -- filtered from normal monitoring.
const BEACONS_V4: &[&str] = &[
    "84.205.64.0/24", "84.205.65.0/24", "84.205.67.0/24", "84.205.68.0/24",
    "84.205.69.0/24", "84.205.70.0/24", "84.205.71.0/24", "84.205.74.0/24",
    "84.205.75.0/24", "84.205.76.0/24", "84.205.77.0/24", "84.205.78.0/24",
    "84.205.79.0/24", "84.205.73.0/24", "84.205.82.0/24", "93.175.149.0/24",
    "93.175.151.0/24", "93.175.153.0/24",
];
const BEACONS_V6: &[&str] = &[
    "2001:7fb:fe00::/48", "2001:7fb:fe01::/48", "2001:7fb:fe03::/48",
    "2001:7fb:fe04::/48", "2001:7fb:fe05::/48", "2001:7fb:fe06::/48",
    "2001:7fb:fe07::/48", "2001:7fb:fe0a::/48", "2001:7fb:fe0b::/48",
    "2001:7fb:fe0c::/48", "2001:7fb:fe0d::/48", "2001:7fb:fe0e::/48",
    "2001:7fb:fe0f::/48", "2001:7fb:fe10::/48", "2001:7fb:fe12::/48",
    "2001:7fb:fe13::/48", "2001:7fb:fe14::/48", "2001:7fb:fe15::/48",
    "2001:7fb:fe16::/48", "2001:7fb:fe17::/48", "2001:7fb:fe18::/48",
];

fn beacon_prefixes() -> Vec<Prefix> {
    BEACONS_V4.iter().chain(BEACONS_V6.iter())
        .filter_map(|s| Prefix::parse(s))
        .collect()
}

fn is_beacon(p: &Prefix, beacons: &[Prefix]) -> bool {
    beacons.iter().any(|b| b.covers(p) || p.covers(b))
}

pub struct RisLive {
    name: String,
    params: Value,
}

impl RisLive {
    pub fn new(name: &str, params: Value) -> Self {
        Self { name: name.to_string(), params }
    }

    fn url(&self) -> String {
        self.params
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or("wss://ris-live.ripe.net/v1/ws/")
            .to_string()
    }

    /// Base subscription object from params (type/moreSpecific/...).
    fn base_subscription(&self) -> Value {
        let mut sub = json!({
            "type": "UPDATE",
            "moreSpecific": true,
            "lessSpecific": false,
            "socketOptions": { "includeRaw": false, "acknowledge": true }
        });
        if let (Some(dst), Some(src)) = (sub.as_object_mut(), self.params.as_object()) {
            for (k, v) in src {
                if k == "url" || k == "subscription_mode" {
                    continue;
                }
                // Accept snake_case aliases for the RIS camelCase
                // fields so TOML params read naturally.
                let key = match k.as_str() {
                    "more_specific" => "moreSpecific",
                    "less_specific" => "lessSpecific",
                    other => other,
                };
                dst.insert(key.to_string(), v.clone());
            }
        }
        sub
    }

    fn subscription_mode(&self) -> String {
        self.params
            .get("subscription_mode")
            .and_then(|v| v.as_str())
            .unwrap_or("all")
            .to_string()
    }
}

#[async_trait]
impl Connector for RisLive {
    fn name(&self) -> &str {
        &self.name
    }
    fn kind(&self) -> &str {
        "ris_live"
    }

    async fn run(
        &self,
        tx: mpsc::Sender<SourceMsg>,
        prefixes: Option<PrefixFeed>,
    ) -> anyhow::Result<()> {
        let beacons = beacon_prefixes();
        let mut backoff = Duration::from_secs(1);
        let mut sub_prefixes: HashSet<String> = HashSet::new();
        let mut pending: VecDeque<SubMsg> = VecDeque::new();
        let mut prefix_rx = prefixes;

        loop {
            let session_start = tokio::time::Instant::now();
            match self.session(&tx, &beacons, &mut sub_prefixes, &mut pending, &mut prefix_rx).await {
                Ok(()) => {
                    info!("{}: connection closed, reconnecting", self.name);
                }
                Err(e) => {
                    warn!("{}: session error: {e:#}", self.name);
                }
            }
            // A session that stayed up resets the backoff: only rapid
            // flapping should escalate to the 60s ceiling.
            if session_start.elapsed() > Duration::from_secs(300) {
                backoff = Duration::from_secs(1);
            }
            // status: disconnected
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

impl RisLive {
    /// One websocket session: connect, subscribe, pump messages until
    /// the socket dies. Returns Ok on clean close.
    async fn session(
        &self,
        tx: &mpsc::Sender<SourceMsg>,
        beacons: &[Prefix],
        sent: &mut HashSet<String>,
        pending: &mut VecDeque<SubMsg>,
        prefix_rx: &mut Option<PrefixFeed>,
    ) -> anyhow::Result<()> {
        // New socket = fresh subscription state on the RIS side; the
        // `sent` set and pending queue must be cleared or reconnects
        // never re-subscribe.
        sent.clear();
        pending.clear();

        let mut url = Url::parse(&self.url()).context("bad RIS url")?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("client_version", env!("CARGO_PKG_VERSION"));
            q.append_pair("client", "xbgpmon");
            q.append_pair("instance", &self.name);
        }

        let (ws, _resp) = tokio::time::timeout(
            Duration::from_secs(30),
            connect_async(url.as_str()),
        )
        .await
        .context("ris websocket connect timeout")?
        .context("ris websocket connect")?;
        let (mut sink, mut stream) = ws.split();

        // Initial subscription. In "prefixes" mode we must NOT send an
        // unfiltered subscribe -- RIS treats a bare UPDATE subscription
        // (or an empty prefix) as the full table. Per-prefix subs are
        // sent by sync_prefix_subscriptions from the watch feed.
        let base = self.base_subscription();
        let mode = self.subscription_mode();
        if mode != "prefixes" {
            sink.send(Message::Text(
                json!({"type": "ris_subscribe", "data": base}).to_string().into(),
            ))
            .await?;
        } else if prefix_rx.is_none() {
            warn!("{}: subscription_mode=prefixes but no prefix feed; source will be idle", self.name);
        }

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
        // Subscription messages are paced (~7/s, RIS rate limit) and
        // drained one per tick so a large watch set never stalls
        // message processing.
        let mut next_sub_tick = tokio::time::Instant::now();

        // If a prefix feed exists and mode is "prefixes", queue the
        // current set now and reconcile on every change.
        if mode == "prefixes" {
            if let Some(rx) = prefix_rx.as_mut() {
                self.reconcile_subscriptions(rx.borrow().as_slice(), sent, pending);
            }
        }

        loop {
            // Watch for prefix feed changes and pending sub/unsub
            // sends without starving the socket.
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
                        if let Some(rx) = prefix_rx.as_mut() {
                            self.reconcile_subscriptions(rx.borrow().as_slice(), sent, pending);
                        }
                    }
                    continue;
                }
                _ = tokio::time::sleep_until(next_sub_tick) => {
                    next_sub_tick = tokio::time::Instant::now()
                        + Duration::from_millis(140);
                    if let Some(sm) = pending.pop_front() {
                        if let Err(e) = self.send_sub_msg(&mut sink, &base, &sm).await {
                            warn!("{}: sub msg send failed: {e:#}", self.name);
                            return Err(e);
                        }
                        if sm.add {
                            sent.insert(sm.prefix.clone());
                        } else {
                            sent.remove(&sm.prefix);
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

            match v.get("type").and_then(|t| t.as_str()) {
                Some("ris_message") => {
                    if let Some(data) = v.get("data") {
                        updates += 1;
                        for ev in parse_ris_message(data, &self.name, beacons) {
                            let _ = tx.send(SourceMsg::Event(ev)).await;
                        }
                    }
                }
                Some("ris_subscribe_ok") => {
                    debug!("{}: subscription acknowledged: {}", self.name,
                        v.pointer("/data/filters").map(|f| f.to_string()).unwrap_or_default());
                }
                Some("ris_error") => {
                    let m = v
                        .pointer("/data/message")
                        .and_then(|x| x.as_str())
                        .unwrap_or("unknown");
                    warn!("{}: RIS error: {}", self.name, m);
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

    /// Reconcile the wanted prefix set against `sent` + `pending`:
    /// queue subscribes for additions and unsubscribes for removals.
    /// Pending entries for a prefix are replaced, so a prefix that
    /// flips between polls only ever has one queued message.
    fn reconcile_subscriptions(
        &self,
        list: &[String],
        sent: &mut HashSet<String>,
        pending: &mut VecDeque<SubMsg>,
    ) {
        let want: HashSet<&str> = list.iter().map(|s| s.as_str()).collect();
        for p in list {
            if !sent.contains(p.as_str()) {
                self.queue_sub(pending, true, p.clone());
            }
        }
        let removed: Vec<String> = sent
            .iter()
            .filter(|p| !want.contains(p.as_str()))
            .cloned()
            .collect();
        for p in removed {
            self.queue_sub(pending, false, p.clone());
            sent.remove(&p);
        }
        // Drop queued adds for prefixes no longer wanted, and queued
        // unsubs for prefixes that are wanted again.
        pending.retain(|m| {
            let wanted = want.contains(m.prefix.as_str());
            wanted == m.add
        });
        if !pending.is_empty() {
            debug!("{}: {} prefix sub msgs queued", self.name, pending.len());
        }
    }

    /// Queue a subscribe/unsubscribe, replacing any pending message
    /// for the same prefix (latest state wins).
    fn queue_sub(&self, pending: &mut VecDeque<SubMsg>, add: bool, prefix: String) {
        pending.retain(|m| m.prefix != prefix);
        pending.push_back(SubMsg { add, prefix });
    }

    /// Send one queued subscribe/unsubscribe message (~140ms pacing
    /// is applied by the caller's tick).
    async fn send_sub_msg<S>(
        &self,
        sink: &mut S,
        base: &Value,
        sm: &SubMsg,
    ) -> anyhow::Result<()>
    where
        S: futures::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
    {
        let mut sub = base.clone();
        sub["prefix"] = json!(sm.prefix);
        let kind = if sm.add { "ris_subscribe" } else { "ris_unsubscribe" };
        sink.send(Message::Text(
            json!({"type": kind, "data": sub}).to_string().into(),
        ))
        .await
        .map_err(|e| anyhow!("{kind} send: {e}"))?;
        Ok(())
    }
}

/// Parse one `ris_message.data` payload into zero or more BgpEvents.
fn parse_ris_message(data: &Value, source: &str, beacons: &[Prefix]) -> Vec<BgpEvent> {
    let mut out = Vec::new();
    let ts = data
        .get("timestamp")
        .and_then(|t| t.as_i64())
        .unwrap_or_else(|| chrono::Utc::now().timestamp());
    let peer = data.get("peer").and_then(|p| p.as_str()).map(String::from);
    let peer_asn = data.get("peer_asn").and_then(|a| a.as_u64()).map(|v| v as u32);
    let collector = data.get("host").and_then(|h| h.as_str()).map(String::from);

    // path: array of ints or "123 456" string
    let path = match data.get("path") {
        Some(Value::Array(arr)) => {
            let v: Vec<u32> = arr
                .iter()
                .filter_map(|x| x.as_u64().map(|n| n as u32).or_else(|| x.as_str().and_then(|s| s.parse().ok())))
                .collect();
            AsPath::new(v)
        }
        Some(Value::String(s)) => AsPath::parse_space(s).unwrap_or_default(),
        _ => AsPath::default(),
    };
    // possibleRIS heuristic from bgpalerter: path ends with AS12654
    let possible_ris = path.0.last() == Some(&12654);

    let communities: Vec<String> = data
        .get("community")
        .and_then(|c| c.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let mut emit = |kind: EventKind,
                    prefix_str: &str,
                    path: &AsPath,
                    next_hop: Option<std::net::IpAddr>| {
        let Some(pr) = pfx::range(prefix_str) else { return };
        let prefix = Prefix::new(pr.afi, pr.len, pr.start);
        // Beacon prefixes are filtered on ANNOUNCE only. Dropping the
        // matching withdraw would leave a phantom RIB entry for any
        // beacon route that did get through (possibleRIS path); a
        // withdraw for an untracked prefix is a harmless no-op.
        if kind == EventKind::Announce && !possible_ris && is_beacon(&prefix, beacons) {
            return;
        }
        out.push(BgpEvent {
            kind,
            source: source.to_string(),
            collector: collector.clone(),
            peer: peer.clone(),
            peer_asn,
            prefix,
            path: path.clone(),
            origin: path.origin(),
            next_hop,
            communities: communities.clone(),
            ts,
            possible_ris,
        });
    };

    // announcements: [{next_hop, prefixes:[...]}]
    if let Some(anns) = data.get("announcements").and_then(|a| a.as_array()) {
        for ann in anns {
            let nh = ann
                .get("next_hop")
                .and_then(|n| n.as_str())
                .and_then(|s| s.parse().ok());
            if let Some(prefixes) = ann.get("prefixes").and_then(|p| p.as_array()) {
                for p in prefixes {
                    if let Some(s) = p.as_str() {
                        emit(EventKind::Announce, s, &path, nh);
                    }
                }
            }
        }
    }

    // withdrawals: ["1.2.3.0/24", ...]
    if let Some(wds) = data.get("withdrawals").and_then(|w| w.as_array()) {
        for w in wds {
            if let Some(s) = w.as_str() {
                emit(EventKind::Withdraw, s, &AsPath::default(), None);
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_announcement() {
        let data = json!({
            "timestamp": 1700000000,
            "peer": "192.0.2.1",
            "peer_asn": 64496,
            "host": "rrc00",
            "path": [3356, 1299, 13335],
            "community": ["3356:100"],
            "announcements": [{"next_hop": "192.0.2.2", "prefixes": ["1.1.1.0/24"]}],
            "withdrawals": []
        });
        let evs = parse_ris_message(&data, "ris", &beacon_prefixes());
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].kind, EventKind::Announce);
        assert_eq!(evs[0].prefix.text(), "1.1.1.0/24");
        assert_eq!(evs[0].origin, Some(13335));
        assert_eq!(evs[0].collector.as_deref(), Some("rrc00"));
    }

    #[test]
    fn parses_withdrawal_and_string_path() {
        let data = json!({
            "timestamp": 1700000000,
            "peer": "192.0.2.1",
            "path": "3356 1299 13335",
            "announcements": [],
            "withdrawals": ["1.1.1.0/24"]
        });
        let evs = parse_ris_message(&data, "ris", &beacon_prefixes());
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].kind, EventKind::Withdraw);
    }

    #[test]
    fn filters_beacons() {
        let data = json!({
            "timestamp": 1700000000,
            "peer": "192.0.2.1",
            "path": [12654],
            "announcements": [{"next_hop": "192.0.2.2", "prefixes": ["84.205.64.0/24"]}],
            "withdrawals": []
        });
        // ends with 12654 -> possibleRIS -> kept
        let evs = parse_ris_message(&data, "ris", &beacon_prefixes());
        assert_eq!(evs.len(), 1);
        assert!(evs[0].possible_ris);

        let data2 = json!({
            "timestamp": 1700000000,
            "peer": "192.0.2.1",
            "path": [3356],
            "announcements": [{"next_hop": "192.0.2.2", "prefixes": ["84.205.64.0/24"]}],
            "withdrawals": []
        });
        let evs2 = parse_ris_message(&data2, "ris", &beacon_prefixes());
        assert!(evs2.is_empty());
    }
}
