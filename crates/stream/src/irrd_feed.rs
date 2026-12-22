//! IRRd3 observed-BGP feed connector.
//!
//! Polls `<base>/api/bgp/prefix?prefix=<p>` for every watched prefix
//! on an interval and diffs the returned per-collector paths into
//! announce/withdraw events. This consumes irrd3.net's own RIS-ingest
//! pipeline (bgp_routes), giving snapshot-resolution (hours) coverage
//! of collectors we don't subscribe to live -- a complement to the
//! real-time RIS Live stream, not a replacement.
//!
//! Params:
//!   base_url       default https://irrd3.net
//!   interval_secs  poll period (default 300)
//!   max_prefixes   cap on watched prefixes polled (default 500)

use anyhow::Context;
use async_trait::async_trait;
use serde_json::Value;
use std::collections::HashMap;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, info};
use xbgpmon_core::{AsPath, BgpEvent, EventKind, Prefix, SourceStatus};
use xbgpmon_pfx as pfx;

use crate::{Connector, PrefixFeed, SourceMsg};

pub struct IrrdFeed {
    name: String,
    params: Value,
}

impl IrrdFeed {
    pub fn new(name: &str, params: Value) -> Self {
        Self { name: name.to_string(), params }
    }
    fn base(&self) -> String {
        self.params
            .get("base_url")
            .and_then(|v| v.as_str())
            .unwrap_or("https://irrd3.net")
            .trim_end_matches('/')
            .to_string()
    }
    fn interval(&self) -> u64 {
        // floor: interval_secs=0 would poll back-to-back forever
        self.params
            .get("interval_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(300)
            .max(30)
    }
    fn max_prefixes(&self) -> usize {
        self.params
            .get("max_prefixes")
            .and_then(|v| v.as_u64())
            .map(|v| v as usize)
            .unwrap_or(500)
    }
}

/// prefix -> collector -> (origin, path) last seen.
type Seen = HashMap<String, HashMap<String, (Option<u32>, Vec<u32>)>>;

#[async_trait]
impl Connector for IrrdFeed {
    fn name(&self) -> &str {
        &self.name
    }
    fn kind(&self) -> &str {
        "irrd3_feed"
    }

    async fn run(
        &self,
        tx: mpsc::Sender<SourceMsg>,
        prefixes: Option<PrefixFeed>,
    ) -> anyhow::Result<()> {
        let Some(rx) = prefixes else {
            return Err(anyhow::anyhow!("irrd3_feed requires the watch prefix feed"));
        };
        let client = reqwest::Client::builder()
            .user_agent(concat!("xbgpmon/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(30))
            .build()?;
        let base = self.base();
        let mut seen: Seen = HashMap::new();
        let mut updates: u64 = 0;
        let mut last_poll_at: Option<String> = None;

        loop {
            let list = rx.borrow().clone();
            if list.is_empty() {
                // idle: re-check soon so newly added watches are picked
                // up quickly instead of waiting a full interval
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
            let _ = tx
                .send(SourceMsg::Status(SourceStatus {
                    name: self.name.clone(),
                    kind: self.kind().into(),
                    connected: true,
                    detail: Some(format!("polling {} prefixes", list.len())),
                    updates,
                    last_update_at: last_poll_at.clone(),
                }))
                .await;

            let mut round_updates = 0u64;
            let mut polled: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            for pfx_text in list.iter().take(self.max_prefixes()) {
                polled.insert(pfx_text.clone());
                match self.poll_prefix(&client, &base, pfx_text).await {
                    Ok(rows) => {
                        round_updates += self.diff_and_emit(&tx, pfx_text, rows, &mut seen).await;
                    }
                    Err(e) => {
                        debug!("{}: poll {} failed: {e:#}", self.name, pfx_text);
                    }
                }
                // be polite: ~10 req/s max
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            // Drop `seen` entries for prefixes no longer polled
            // (watch removed or beyond max_prefixes) so the map can't
            // grow without bound and stale withdrawals can't fire.
            seen.retain(|p, _| polled.contains(p.as_str()));
            updates += round_updates;
            last_poll_at = Some(chrono::Utc::now().to_rfc3339());
            info!("{}: poll round done, {} updates", self.name, round_updates);
            tokio::time::sleep(Duration::from_secs(self.interval())).await;
        }
    }
}

impl IrrdFeed {
    /// Fetch /api/bgp/prefix and normalize to (collector -> (origin,path)).
    async fn poll_prefix(
        &self,
        client: &reqwest::Client,
        base: &str,
        prefix: &str,
    ) -> anyhow::Result<Vec<(String, Option<u32>, Vec<u32>)>> {
        let url = format!("{}/api/bgp/prefix", base);
        let v: Value = client
            .get(&url)
            .query(&[("prefix", prefix)])
            .send()
            .await
            .context("irrd3 bgp/prefix request")?
            .error_for_status()?
            .json()
            .await
            .context("irrd3 bgp/prefix json")?;
        let mut out = Vec::new();
        if let Some(paths) = v.get("paths").and_then(|p| p.as_array()) {
            for p in paths {
                let collector = p
                    .get("peer")
                    .and_then(|x| x.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                let path: Vec<u32> = p
                    .get("path")
                    .and_then(|x| x.as_array())
                    .map(|a| a.iter().filter_map(|n| n.as_u64().map(|v| v as u32)).collect())
                    .unwrap_or_default();
                let origin = p
                    .get("origin")
                    .and_then(|x| x.as_u64())
                    .map(|v| v as u32)
                    .or_else(|| path.last().copied());
                out.push((collector, origin, path));
            }
        }
        Ok(out)
    }

    /// Diff polled rows against `seen`, emit events for changes.
    /// Returns number of events emitted.
    async fn diff_and_emit(
        &self,
        tx: &mpsc::Sender<SourceMsg>,
        prefix_text: &str,
        rows: Vec<(String, Option<u32>, Vec<u32>)>,
        seen: &mut Seen,
    ) -> u64 {
        let Some(pr) = pfx::range(prefix_text) else { return 0 };
        let prefix = Prefix { afi: pr.afi, len: pr.len, start: pr.start };
        let ts = chrono::Utc::now().timestamp();

        let prev = seen.entry(prefix_text.to_string()).or_default();
        // Collectors absent from this poll's rows get withdrawals.
        // Computed up front while `prev` still holds last poll's
        // state; borrows row strings so nothing is cloned.
        let incoming: std::collections::HashSet<&str> =
            rows.iter().map(|r| r.0.as_str()).collect();
        let gone: Vec<String> = prev
            .keys()
            .filter(|c| !incoming.contains(c.as_str()))
            .cloned()
            .collect();
        let mut emitted = 0u64;

        for (collector, origin, path) in rows {
            let changed = prev
                .get(&collector)
                .map(|(o, p)| *o != origin || p != &path)
                .unwrap_or(true);
            // Emit an announce only when this collector's observed
            // (origin, path) actually changed. Steady-state routes are
            // re-evaluated by the engine's periodic sweeps, so
            // re-announcing every row every poll would just flood the
            // event pipeline.
            if changed {
                let ev = BgpEvent {
                    kind: EventKind::Announce,
                    source: self.name.clone(),
                    collector: Some(collector.clone()),
                    peer: None,
                    peer_asn: None,
                    prefix,
                    path: AsPath::new(path.clone()),
                    origin,
                    next_hop: None,
                    communities: Vec::new(),
                    ts,
                    possible_ris: false,
                };
                if tx.send(SourceMsg::Event(ev)).await.is_ok() {
                    emitted += 1;
                }
            }
            prev.insert(collector, (origin, path));
        }

        for c in gone {
            let ev = BgpEvent {
                kind: EventKind::Withdraw,
                source: self.name.clone(),
                collector: Some(c.clone()),
                peer: None,
                peer_asn: None,
                prefix,
                path: AsPath::default(),
                origin: None,
                next_hop: None,
                communities: Vec::new(),
                ts,
                possible_ris: false,
            };
            if tx.send(SourceMsg::Event(ev)).await.is_ok() {
                emitted += 1;
            }
            prev.remove(&c);
        }
        emitted
    }
}

