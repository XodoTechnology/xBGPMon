//! xBGPMon monitoring engine.
//!
//! Owns: the watch trie, observed-RIB state, monitor evaluation,
//! the alert pipeline (dedup/fade-off/persist/broadcast), BGP source
//! connectors, and periodic sweeps (visibility, resolves, ROA diffs,
//! alert re-notification).

pub mod irrwatch;
pub mod monitors;
pub mod notify;
pub mod rib;
pub mod trie;

use crate::monitors::{MonCtx, MonitorState};
use crate::rib::Rib;
use crate::trie::WatchTrie;
use dashmap::{DashMap, DashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, watch};
use tracing::{info, warn};
use xbgpmon_core::*;
use xbgpmon_enrich::{IrrdClient, RtrClient, SharedRoaSet};
use xbgpmon_store::Store;
use xbgpmon_stream::{self, SharedConnector, SnapshotPhase, SourceMsg};

const EVENT_CHANNEL: usize = 65_536;
const BROADCAST_CHANNEL: usize = 256;

/// Counters: lifetime totals + per-second window (rotated by ticker).
#[derive(Default)]
struct Counters {
    total: AtomicU64,
    ann: AtomicU64,
    wd: AtomicU64,
    w_total: AtomicU64,
    w_ann: AtomicU64,
    w_wd: AtomicU64,
}

impl Counters {
    fn event(&self, kind: EventKind) {
        self.total.fetch_add(1, Ordering::Relaxed);
        self.w_total.fetch_add(1, Ordering::Relaxed);
        match kind {
            EventKind::Announce => {
                self.ann.fetch_add(1, Ordering::Relaxed);
                self.w_ann.fetch_add(1, Ordering::Relaxed);
            }
            EventKind::Withdraw => {
                self.wd.fetch_add(1, Ordering::Relaxed);
                self.w_wd.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    fn take_window(&self) -> (u64, u64, u64) {
        (
            self.w_total.swap(0, Ordering::Relaxed),
            self.w_ann.swap(0, Ordering::Relaxed),
            self.w_wd.swap(0, Ordering::Relaxed),
        )
    }
}

/// Rolling event-rate state, rotated once per ticker second.
#[derive(Default)]
struct Rates {
    per_sec: (f64, f64, f64),
    /// Last ~60 per-second (total, announce, withdraw) counts.
    window: std::collections::VecDeque<(u64, u64, u64)>,
    last_event_at: Option<String>,
}

struct SourceRt {
    status: SourceStatus,
    #[allow(dead_code)]
    connector: SharedConnector,
}

pub struct Engine {
    inner: Arc<Inner>,
}

struct Inner {
    cfg: Config,
    store: Arc<Store>,
    irrd: IrrdClient,
    roas: SharedRoaSet,
    watches: DashMap<i64, Watch>,
    trie: tokio::sync::RwLock<WatchTrie>,
    rib: Rib,
    state: MonitorState,
    monitored_asns: DashSet<u32>,
    sources: DashMap<String, SourceRt>,
    counters: Counters,
    /// Rolling event stats: instantaneous per-second rates plus a
    /// ~60s count window and the last event timestamp. Per-second
    /// rates alone read as zero on quiet feeds.
    rates: Mutex<Rates>,
    /// visibility "bad since" timestamps keyed by watch id
    vis_bad: DashMap<i64, i64>,
    /// last ROA signature per watch for roa-diff alerts
    last_roa_sig: DashMap<i64, String>,
    broadcast: broadcast::Sender<LiveEvent>,
    prefix_tx: watch::Sender<Arc<Vec<String>>>,
    /// Outbound webhook notifier hub (list reloaded periodically).
    notifiers: notify::NotifierHub,
    started: Instant,
    started_at: String,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

/// Extract monitored ASNs from enabled asn-monitor instances.
fn asn_monitor_asns(monitors: &[MonitorInstance]) -> DashSet<u32> {
    let set = DashSet::new();
    for m in monitors.iter().filter(|m| m.enabled) {
        if !matches!(m.kind.as_str(), "asn" | "asn_monitor" | "misconfiguration") {
            continue;
        }
        if let Some(arr) = m.params.get("asns").and_then(|x| x.as_array()) {
            for v in arr.iter().filter_map(|x| x.as_u64()) {
                set.insert(v as u32);
            }
        }
        if let Some(one) = m.params.get("asn").and_then(|x| x.as_u64()) {
            set.insert(one as u32);
        }
    }
    set
}

impl Engine {
    /// Build the engine: load persisted watches/monitors, prepare
    /// enrichment clients. Does not start connectors -- call start().
    pub fn new(store: Arc<Store>, cfg: Config) -> anyhow::Result<Self> {
        let irrd = IrrdClient::new(&cfg.irrd3_url)?;
        let roas: SharedRoaSet =
            Arc::new(tokio::sync::RwLock::new(xbgpmon_enrich::roa::RoaSet::new()));

        // ROA restart snapshot: a previous run may have left
        // "{database}.roas". Loading it + seeding the RTR serial kv
        // lets the client resume with a Serial Query (deltas only)
        // instead of a full ~1M-PDU table sync. The snapshot is only
        // as fresh as the last periodic write, but serial continuity
        // keeps it correct: the server replays every delta since.
        if cfg.database != ":memory:" {
            let snap = format!("{}.roas", cfg.database);
            match std::fs::read(&snap) {
                Ok(bytes) => match xbgpmon_enrich::roa::RoaSet::import_snapshot(&bytes) {
                    Some(set) if set.serial > 0 => {
                        info!(
                            "loaded ROA snapshot {} ({} ROAs, serial {})",
                            snap,
                            set.len(),
                            set.serial
                        );
                        let serial = set.serial;
                        match roas.try_write() {
                            Ok(mut g) => *g = set,
                            Err(_) => warn!("roa snapshot load skipped: lock contended"),
                        }
                        let _ = store.kv_set("rtr:last_serial", &serial.to_string());
                    }
                    _ => warn!("roa snapshot {} unreadable, will full-sync", snap),
                },
                Err(_) => {}
            }
        }

        let monitors = store.list_monitors()?;
        let state = MonitorState::new();
        let mut trie = WatchTrie::new();
        let watches = DashMap::new();
        for w in store.list_watches(true)? {
            if w.enabled {
                if let Some(p) = w.pfx {
                    trie.insert(&p, w.id);
                }
            }
            watches.insert(w.id, w);
        }

        let (broadcast, _) = broadcast::channel(BROADCAST_CHANNEL);
        let (prefix_tx, _) = watch::channel(Arc::new(Vec::new()));

        let inner = Arc::new(Inner {
            cfg,
            store: Arc::clone(&store),
            irrd,
            roas,
            watches,
            trie: tokio::sync::RwLock::new(trie),
            rib: Rib::new(),
            state,
            monitored_asns: asn_monitor_asns(&monitors),
            sources: DashMap::new(),
            counters: Counters::default(),
            rates: Mutex::new(Rates::default()),
            vis_bad: DashMap::new(),
            last_roa_sig: DashMap::new(),
            broadcast,
            prefix_tx,
            notifiers: notify::NotifierHub::new(Arc::clone(&store)),
            started: Instant::now(),
            started_at: chrono::Utc::now().to_rfc3339(),
            tasks: Mutex::new(Vec::new()),
        });

        // initial monitor params (sync context: params lock is a
        // tokio RwLock, so defer the write to first tick if needed --
        // try_write almost always succeeds here)
        let params = Arc::new(monitors::MonitorParams::from_instances(&monitors));
        match inner.state.params.try_write() {
            Ok(mut g) => *g = params,
            Err(_) => {
                let st = Arc::clone(&inner);
                tokio::spawn(async move {
                    *st.state.params.write().await = params;
                });
            }
        }

        // initial notifier list (same try_write dance)
        let notifier_list = inner.store.list_notifiers().unwrap_or_default();
        match inner.notifiers.list.try_write() {
            Ok(mut g) => *g = notifier_list,
            Err(_) => {
                let hub = inner.notifiers.clone();
                tokio::spawn(async move {
                    hub.reload(notifier_list).await;
                });
            }
        }

        Ok(Self { inner })
    }

    /// Start all configured BGP source connectors + background tasks.
    /// Returns an Arc handle for the API layer.
    pub fn start(self) -> Arc<Self> {
        let engine = Arc::new(self);
        Inner::start_tasks(&engine.inner);
        engine.publish_prefixes();
        engine
    }

    /// Subscribe to live events (alerts, stats, source status).
    pub fn subscribe(&self) -> broadcast::Receiver<LiveEvent> {
        self.inner.broadcast.subscribe()
    }

    /// Watch channel carrying the current watched-prefix list
    /// (canonical texts) for connectors that support server-side
    /// subscription filtering.
    pub fn prefix_feed(&self) -> watch::Receiver<Arc<Vec<String>>> {
        self.inner.prefix_tx.subscribe()
    }

    pub async fn stats(&self) -> EngineStats {
        let rates = self.inner.rates.lock().unwrap();
        let (u, a, w) = rates.per_sec;
        let min = rates.window.iter().fold((0u64, 0u64, 0u64), |acc, x| {
            (acc.0 + x.0, acc.1 + x.1, acc.2 + x.2)
        });
        let (open, total) = self.inner.store.count_alerts(None).unwrap_or((0, 0));
        let mut sources: Vec<SourceStatus> = self
            .inner
            .sources
            .iter()
            .map(|e| e.value().status.clone())
            .collect();
        sources.sort_by(|a, b| a.name.cmp(&b.name));
        EngineStats {
            updates_per_sec: u,
            announces_per_sec: a,
            withdrawals_per_sec: w,
            updates_total: self.inner.counters.total.load(Ordering::Relaxed),
            announces_total: self.inner.counters.ann.load(Ordering::Relaxed),
            withdrawals_total: self.inner.counters.wd.load(Ordering::Relaxed),
            updates_last_min: min.0,
            announces_last_min: min.1,
            withdrawals_last_min: min.2,
            last_event_at: rates.last_event_at.clone(),
            prefixes_tracked: self.inner.rib.tracked_count(),
            watches: self.inner.watches.len(),
            alerts_open: open as usize,
            alerts_total: total as usize,
            sources,
            started_at: Some(self.inner.started_at.clone()),
            uptime_secs: self.inner.started.elapsed().as_secs(),
        }
    }

    // ---------- watch CRUD ----------

    /// Create or update a watch (id==0 -> create, or upsert by prefix
    /// when the store matches an existing row). Rebuilds trie entries
    /// and republishes the prefix feed.
    pub async fn upsert_watch(&self, mut w: Watch) -> anyhow::Result<i64> {
        let id = self.inner.store.upsert_watch(&mut w)?;
        // Snapshot the previous in-memory watch (if any) before
        // mutating the trie. Keying off the RETURNED id covers both
        // the id-update path and the prefix-upsert path where w.id
        // was 0 on entry.
        let old = self.inner.watches.get(&id).map(|e| e.value().clone());
        if let Some(old) = &old {
            if let Some(p) = old.pfx {
                if Some(p) != w.pfx {
                    self.inner.trie.write().await.remove(&p, id);
                }
            }
        }
        if w.enabled {
            if let Some(p) = w.pfx {
                self.inner.trie.write().await.insert(&p, id);
            }
        }
        // maybe_untrack self-checks trie coverage, so it is safe to
        // call on every update: same-prefix enables no-op, disables
        // and prefix moves drop ghost RIB state when uncovered.
        if let Some(p) = old.and_then(|o| o.pfx) {
            self.maybe_untrack(p).await;
        }
        self.inner.watches.insert(id, w);
        self.publish_prefixes();
        Ok(id)
    }

    /// Drop RIB state for `p` when no enabled watch still covers it.
    /// Prevents ghost peer paths after unwatch/disable.
    async fn maybe_untrack(&self, p: Prefix) {
        if self.inner.trie.read().await.covering(&p).is_empty() {
            self.inner.rib.remove_prefix(&p);
        }
    }

    pub async fn delete_watch(&self, id: i64) -> anyhow::Result<bool> {
        if !self.inner.store.delete_watch(id)? {
            return Ok(false);
        }
        if let Some((_, w)) = self.inner.watches.remove(&id) {
            if let Some(p) = w.pfx {
                self.inner.trie.write().await.remove(&p, id);
                self.maybe_untrack(p).await;
            }
        }
        if let Ok(ids) = self.inner.store.resolve_alerts_for_watch(id) {
            let ids2 = ids.clone();
            for aid in ids {
                let _ = self
                    .inner
                    .broadcast
                    .send(LiveEvent::AlertUpdate { id: aid, state: AlertState::Resolved });
            }
            self.dispatch_resolved(ids2).await;
        }
        self.publish_prefixes();
        Ok(true)
    }

    /// Full reload of watches from the store.
    pub async fn reload_watches(&self) -> anyhow::Result<()> {
        self.inner.watches.clear();
        let mut trie = WatchTrie::new();
        for w in self.inner.store.list_watches(true)? {
            if w.enabled {
                if let Some(p) = w.pfx {
                    trie.insert(&p, w.id);
                }
            }
            self.inner.watches.insert(w.id, w);
        }
        *self.inner.trie.write().await = trie;
        self.publish_prefixes();
        Ok(())
    }

    // ---------- monitor CRUD ----------

    pub async fn upsert_monitor(&self, mut m: MonitorInstance) -> anyhow::Result<i64> {
        let id = self.inner.store.upsert_monitor(&mut m)?;
        self.reload_monitors().await?;
        let _ = id;
        Ok(id)
    }

    pub async fn delete_monitor(&self, id: i64) -> anyhow::Result<bool> {
        let ok = self.inner.store.delete_monitor(id)?;
        if ok {
            self.reload_monitors().await?;
        }
        Ok(ok)
    }

    async fn reload_monitors(&self) -> anyhow::Result<()> {
        let monitors = self.inner.store.list_monitors()?;
        self.inner.monitored_asns.clear();
        for v in asn_monitor_asns(&monitors).iter() {
            self.inner.monitored_asns.insert(*v);
        }
        *self.inner.state.params.write().await = Arc::new(
            monitors::MonitorParams::from_instances(&monitors),
        );
        Ok(())
    }

    // ---------- internals ----------

    fn publish_prefixes(&self) {
        let mut v: Vec<String> = self
            .inner
            .watches
            .iter()
            .filter(|e| e.enabled)
            .filter_map(|e| e.pfx.map(|p| p.text()))
            .collect();
        v.sort();
        v.dedup();
        v.truncate(10_000); // RIS Live practical subscription cap
        let _ = self.inner.prefix_tx.send(Arc::new(v));
    }

    async fn raise(&self, mut a: Alert) {
        if a.group.is_none() {
            a.group = Some(self.inner.cfg.default_group.clone());
        }
        let (stored, bumped) = match self.inner.store.raise_alert(&a) {
            Ok(x) => x,
            Err(e) => {
                warn!("alert persist failed: {e}");
                return;
            }
        };
        a = stored;

        // A silenced alert stays quiet: no UI broadcast, no webhook.
        // The row still bumps (count/last_seen) so the condition's
        // activity is recorded.
        if Self::is_silenced(&a) {
            return;
        }

        // fade-off: suppress repeat broadcasts for the same condition
        let key = a.dedup_key.clone();
        let now = Instant::now();
        let fade = Duration::from_secs(self.inner.cfg.fadeoff_secs.max(0) as u64);
        let suppressed = self
            .inner
            .state
            .last_fired
            .get(&key)
            .map(|t| now.duration_since(*t) < fade)
            .unwrap_or(false);
        self.inner.state.last_fired.insert(key, now);
        if suppressed {
            return;
        }
        let _ = self.inner.broadcast.send(LiveEvent::Alert(Box::new(a.clone())));
        self.inner.notifiers.dispatch(
            &a,
            if bumped {
                notify::NotifyEvent::Renotify
            } else {
                notify::NotifyEvent::Open
            },
        );
    }

    /// Dispatch a Resolved notification for each transitioned alert id.
    async fn dispatch_resolved(&self, ids: Vec<i64>) {
        for id in ids {
            if let Ok(Some(a)) = self.inner.store.get_alert(id) {
                self.inner.notifiers.dispatch(&a, notify::NotifyEvent::Resolved);
            }
        }
    }

    /// Public dispatch hook for API-side state changes (manual resolve).
    pub fn notify_alert(&self, alert: &Alert, ev: notify::NotifyEvent) {
        self.inner.notifiers.dispatch(alert, ev);
    }

    /// Reload notifier definitions from the store (API CRUD + ticker).
    pub async fn reload_notifiers(&self) -> anyhow::Result<()> {
        let list = self.inner.store.list_notifiers()?;
        self.inner.notifiers.reload(list).await;
        Ok(())
    }

    async fn resolve_keys(&self, keys: Vec<String>) {
        if keys.is_empty() {
            return;
        }
        match self.inner.store.resolve_alerts_by_keys(&keys) {
            Ok(ids) => {
                let ids2 = ids.clone();
                for id in ids {
                    let _ = self.inner.broadcast.send(LiveEvent::AlertUpdate {
                        id,
                        state: AlertState::Resolved,
                    });
                }
                self.dispatch_resolved(ids2).await;
            }
            Err(e) => warn!("resolve failed: {e}"),
        }
    }

    /// Process one normalized BGP event through trie -> rib -> monitors.
    async fn process_event(&self, ev: &BgpEvent) {
        self.inner.counters.event(ev.kind);

        let matching = self.inner.trie.read().await.covering(&ev.prefix);
        let monitored_asn = ev
            .origin
            .map(|o| self.inner.monitored_asns.contains(&o))
            .unwrap_or(false);

        // RIB tracking: anything under a watch, monitored-ASN
        // traffic, or an already-tracked prefix (peer path updates).
        let track = !matching.is_empty()
            || monitored_asn
            || self.inner.rib.is_tracked(&ev.prefix);
        if track {
            match ev.kind {
                EventKind::Announce => {
                    self.inner.rib.announce(ev);
                }
                EventKind::Withdraw => {
                    self.inner.rib.withdraw(ev);
                }
            }
        }

        if matching.is_empty() && !monitored_asn {
            return;
        }

        let roas = self.inner.roas.read().await;
        let ctx = MonCtx {
            rib: &self.inner.rib,
            roas: &roas,
            state: &self.inner.state,
            default_group: self.inner.cfg.default_group.as_str(),
            watches: &self.inner.watches,
            monitored_asns: &self.inner.monitored_asns,
        };
        let alerts = monitors::on_event(&ctx, ev, &matching).await;
        for a in alerts {
            self.raise(a).await;
        }
    }

    /// Snapshot boundary from a snapshot-style source.
    fn snapshot(&self, source: &str, collector: &str, phase: SnapshotPhase) {
        self.inner.rib.snapshot(source, collector, phase);
        if phase == SnapshotPhase::End {
            let inner = Arc::clone(&self.inner);
            tokio::spawn(async move {
                let eng = Engine { inner };
                eng.visibility_sweep().await;
                eng.post_snapshot_sweep().await;
            });
        }
    }

    /// Re-evaluate peer-count-gated monitors after a snapshot completes.
    ///
    /// While a snapshot source is syncing, its peers are excluded from
    /// peer_count/origins_for_filtered, so hijack/moas checks see zero
    /// corroboration and can never fire on snapshot feeds (mrt_dump).
    /// Once the snapshot ends we synthesize one announce per distinct
    /// (prefix, origin) in the RIB and run the normal monitor path with
    /// complete state. Event-driven checks (rpki, path_match, ...)
    /// already ran per-event; their dedup/baseline state makes re-runs
    /// idempotent.
    async fn post_snapshot_sweep(&self) {
        let prefixes = self.inner.rib.tracked_vec();
        if prefixes.is_empty() {
            return;
        }
        let syncing = self.inner.rib.syncing_sources();
        let roas = self.inner.roas.read().await;
        let ctx = MonCtx {
            rib: &self.inner.rib,
            roas: &roas,
            state: &self.inner.state,
            default_group: self.inner.cfg.default_group.as_str(),
            watches: &self.inner.watches,
            monitored_asns: &self.inner.monitored_asns,
        };
        let now = chrono::Utc::now().timestamp();
        let mut seen_dedup: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut raised = 0usize;
        for p in prefixes {
            let matching = self.inner.trie.read().await.covering(&p);
            if matching.is_empty() {
                continue;
            }
            for (origin, path) in self.inner.rib.origin_paths(p, &syncing) {
                let ev = BgpEvent {
                    kind: EventKind::Announce,
                    source: "snapshot-sweep".to_string(),
                    collector: None,
                    peer: None,
                    peer_asn: None,
                    prefix: p,
                    origin: Some(origin),
                    path,
                    next_hop: None,
                    communities: Vec::new(),
                    ts: now,
                    possible_ris: false,
                };
                for a in monitors::on_event(&ctx, &ev, &matching).await {
                    if seen_dedup.insert(a.dedup_key.clone()) {
                        self.raise(a).await;
                        raised += 1;
                    }
                }
            }
        }
        if raised > 0 {
            info!("post-snapshot sweep raised {raised} alert(s)");
        }
    }

    async fn visibility_sweep(&self) {
        let roas = self.inner.roas.read().await;
        let ctx = MonCtx {
            rib: &self.inner.rib,
            roas: &roas,
            state: &self.inner.state,
            default_group: self.inner.cfg.default_group.as_str(),
            watches: &self.inner.watches,
            monitored_asns: &self.inner.monitored_asns,
        };
        let (raise, resolve) =
            monitors::visibility_sweep(&ctx, &self.inner.vis_bad).await;
        for a in raise {
            self.raise(a).await;
        }
        self.resolve_keys(resolve).await;
    }

    async fn resolve_sweep(&self) {
        // gather open hijack/rpki/path/moas dedup keys and test conditions
        let open = match self.inner.store.list_alerts(Some("open"), None, None, 1000, None) {
            Ok(v) => v,
            Err(_) => return,
        };
        let keys: Vec<(String, String)> = open
            .iter()
            .filter(|a| {
                matches!(
                    a.kind.as_str(),
                    "hijack" | "rpki" | "path" | "moas" | "visibility" | "aspa" | "misconfiguration" | "setmem"
                )
            })
            .map(|a| (a.dedup_key.clone(), a.prefix.clone().unwrap_or_default()))
            .collect();
        if keys.is_empty() {
            return;
        }
        let roas = self.inner.roas.read().await;
        let ctx = MonCtx {
            rib: &self.inner.rib,
            roas: &roas,
            state: &self.inner.state,
            default_group: self.inner.cfg.default_group.as_str(),
            watches: &self.inner.watches,
            monitored_asns: &self.inner.monitored_asns,
        };
        let resolved = monitors::resolve_sweep(&ctx, &keys).await;
        self.resolve_keys(resolved).await;
    }

    async fn roa_diff_sweep(&self) {
        let roas = self.inner.roas.read().await;
        let ctx = MonCtx {
            rib: &self.inner.rib,
            roas: &roas,
            state: &self.inner.state,
            default_group: self.inner.cfg.default_group.as_str(),
            watches: &self.inner.watches,
            monitored_asns: &self.inner.monitored_asns,
        };
        let alerts = monitors::roa_diff_sweep(&ctx, &self.inner.last_roa_sig).await;
        for a in alerts {
            self.raise(a).await;
        }
    }

    /// True while an alert's silence window is still open. A
    /// silenced alert with no expiry (or an unparseable timestamp)
    /// counts as silenced indefinitely.
    fn is_silenced(a: &Alert) -> bool {
        if a.state != AlertState::Silenced {
            return false;
        }
        match &a.silenced_until {
            Some(until) => match chrono::DateTime::parse_from_rfc3339(until) {
                Ok(t) => t > chrono::Utc::now(),
                Err(_) => true,
            },
            None => true,
        }
    }

    /// Re-broadcast open alerts whose last notification is older than
    /// notify_interval_secs (bgpalerter notificationInterval).
    /// Renotify timing is tracked per dedup_key in MonitorState --
    /// keying off last_seen alone re-notified every sweep once an
    /// alert went quiet, regardless of the configured interval.
    async fn notify_sweep(&self) {
        let interval = Duration::from_secs(self.inner.cfg.notify_interval_secs.max(60) as u64);
        let cutoff = chrono::Utc::now()
            - chrono::Duration::seconds(self.inner.cfg.notify_interval_secs.max(60));
        let cutoff_s = cutoff.to_rfc3339();
        let open = match self
            .inner
            .store
            .list_alerts(Some("open"), None, None, 1000, None)
        {
            Ok(v) => v,
            Err(_) => return,
        };
        let now = Instant::now();
        for a in open {
            // only quiet alerts: actively-firing ones already
            // renotify through the raise() path
            if Self::is_silenced(&a) || a.last_seen >= cutoff_s {
                continue;
            }
            let key = a.dedup_key.clone();
            let due = self
                .inner
                .state
                .renotify_at
                .get(&key)
                .map(|t| now.duration_since(*t) >= interval)
                .unwrap_or(true);
            if due {
                self.inner.state.renotify_at.insert(key, now);
                self.inner.notifiers.dispatch(&a, notify::NotifyEvent::Renotify);
            }
        }
    }

    /// Periodic IRR route-object checks for monitored ASNs. Runs off
    /// the event path so IRRD latency can't stall BGP processing.
    async fn irr_sweep(&self) {
        let refresh = self.inner.cfg.irr_refresh_secs.max(60) as i64;
        let (raise, resolve) = monitors::asn_irr_sweep(
            &self.inner.irrd,
            &self.inner.state,
            100,
            refresh,
        )
        .await;
        for a in raise {
            self.raise(a).await;
        }
        self.resolve_keys(resolve).await;
    }

    /// Periodic IRR set-membership checks for "setmem" monitor
    /// targets (ASNs via member-of, set names via expansion).
    async fn setmem_sweep(&self) {
        let (targets, interval) = {
            let p = self.inner.state.params.read().await;
            (p.setmem_targets.clone(), p.setmem_interval_secs as i64)
        };
        if targets.is_empty() {
            return;
        }
        let raise =
            monitors::setmem_sweep(&self.inner.irrd, &self.inner.state, &targets, interval).await;
        for a in raise {
            self.raise(a).await;
        }
    }

    /// Per-prefix observed state for the UI detail view.
    pub async fn prefix_state(&self, prefix: &str) -> Option<serde_json::Value> {
        let p = Prefix::parse(prefix)?;
        let paths = self.inner.rib.paths_for(p, 200);
        let origins = self.inner.rib.origins_for(p);
        let roas = self.inner.roas.read().await;
        Some(serde_json::json!({
            "prefix": p.text(),
            "peers": paths.len(),
            "origins": origins,
            "paths": paths.iter().take(50).map(|pp| serde_json::json!({
                "origin": pp.origin,
                "path": pp.path.to_space_string(),
                "peer": pp.label,
                "peer_asn": pp.peer_asn,
                "ts": pp.ts,
            })).collect::<Vec<_>>(),
            "roa_count": roas.covering_roas(&p).len(),
        }))
    }

    /// Number of prefixes currently tracked in the RIB.
    pub async fn tracked_count(&self) -> usize {
        self.inner.rib.tracked_count()
    }

    /// Prefixes currently tracked in the RIB (sorted, capped).
    pub async fn tracked_prefixes(&self, limit: usize) -> Vec<String> {
        self.inner.rib.tracked_prefixes(limit)
    }
}

impl Inner {
    /// Spawn connectors + background tasks. Called once from
    /// Engine::start while we still hold Arc<Inner>.
    fn start_tasks(self: &Arc<Self>) {
        let mut handles = self.tasks.lock().unwrap();

        // 1s ticker: per-second rates + periodic sweeps
        {
            let inner = Arc::clone(self);
            handles.push(tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(1));
                let mut last_stats = Instant::now();
                let mut last_vis = Instant::now() - Duration::from_secs(3600);
                let mut last_resolve = Instant::now() - Duration::from_secs(3600);
                let mut last_roa = Instant::now() - Duration::from_secs(3600);
                let mut last_notify = Instant::now() - Duration::from_secs(3600);
                let mut last_irr = Instant::now() - Duration::from_secs(3600);
                let mut last_setmem = Instant::now() - Duration::from_secs(3600);
                let mut last_notifiers = Instant::now() - Duration::from_secs(120);
                let mut last_webhooks = Instant::now() - Duration::from_secs(3600);
                let mut last_roa_snap = Instant::now() - Duration::from_secs(3600);
                let mut last_purge = Instant::now() - Duration::from_secs(3600);
                let mut stat_ticks = 0u64;
                loop {
                    tick.tick().await;
                    let dt = last_stats.elapsed().as_secs_f64().max(0.001);
                    last_stats = Instant::now();
                    let (t, a, w) = inner.counters.take_window();
                    {
                        let mut rates = inner.rates.lock().unwrap();
                        rates.per_sec = (t as f64 / dt, a as f64 / dt, w as f64 / dt);
                        rates.window.push_back((t, a, w));
                        while rates.window.len() > 60 {
                            rates.window.pop_front();
                        }
                        if t > 0 {
                            rates.last_event_at =
                                Some(chrono::Utc::now().to_rfc3339());
                        }
                    }

                    stat_ticks += 1;
                    if stat_ticks % 5 == 0 {
                        let engine = Engine { inner: Arc::clone(&inner) };
                        let stats = engine.stats().await;
                        let _ = inner.broadcast.send(LiveEvent::Stats(stats));
                    }

                    let vis_interval = inner
                        .state
                        .params
                        .try_read()
                        .map(|p| p.visibility_interval_secs)
                        .unwrap_or(60);
                    if last_vis.elapsed() >= Duration::from_secs(vis_interval) {
                        last_vis = Instant::now();
                        Engine { inner: Arc::clone(&inner) }.visibility_sweep().await;
                    }
                    if last_resolve.elapsed() >= Duration::from_secs(120) {
                        last_resolve = Instant::now();
                        Engine { inner: Arc::clone(&inner) }.resolve_sweep().await;
                    }
                    if last_roa.elapsed() >= Duration::from_secs(900) {
                        last_roa = Instant::now();
                        Engine { inner: Arc::clone(&inner) }.roa_diff_sweep().await;
                    }
                    if last_notify.elapsed() >= Duration::from_secs(300) {
                        last_notify = Instant::now();
                        Engine { inner: Arc::clone(&inner) }.notify_sweep().await;
                    }
                    if last_irr.elapsed() >= Duration::from_secs(60) {
                        last_irr = Instant::now();
                        Engine { inner: Arc::clone(&inner) }.irr_sweep().await;
                    }
                    let setmem_interval = inner
                        .state
                        .params
                        .try_read()
                        .map(|p| p.setmem_interval_secs)
                        .unwrap_or(900);
                    if last_setmem.elapsed() >= Duration::from_secs(setmem_interval) {
                        last_setmem = Instant::now();
                        Engine { inner: Arc::clone(&inner) }.setmem_sweep().await;
                    }
                    if last_notifiers.elapsed() >= Duration::from_secs(60) {
                        last_notifiers = Instant::now();
                        let _ = Engine { inner: Arc::clone(&inner) }
                            .reload_notifiers()
                            .await;
                    }
                    if last_webhooks.elapsed() >= Duration::from_secs(30) {
                        last_webhooks = Instant::now();
                        let n = inner.notifiers.drain_queue().await;
                        if n > 0 {
                            info!("webhook queue: delivered {n} retry(s)");
                        }
                    }
                    if last_purge.elapsed() >= Duration::from_secs(3600) {
                        last_purge = Instant::now();
                        let days = inner.cfg.alert_retention_days;
                        if days > 0 {
                            match inner.store.purge_resolved_alerts_older_than(days) {
                                Ok(n) if n > 0 => {
                                    info!("alert retention: purged {n} resolved alert(s)")
                                }
                                Err(e) => warn!("alert purge failed: {e}"),
                                _ => {}
                            }
                        }
                        if let Err(e) = inner.store.purge_expired_sessions() {
                            warn!("session purge failed: {e}");
                        }
                        // delivered rows kept 7d, dead-lettered 30d
                        if let Err(e) = inner.store.purge_webhook_queue(7, 30) {
                            warn!("webhook queue purge failed: {e}");
                        }
                        // per-condition monitor state + watch-keyed
                        // sweep maps: bounded by watch count / alert
                        // volume otherwise, but the condition maps
                        // grow with distinct prefixes seen
                        monitors::prune_state(&inner.state, 30 * 24 * 3600);
                        inner
                            .vis_bad
                            .retain(|id, _| inner.watches.contains_key(id));
                        inner
                            .last_roa_sig
                            .retain(|id, _| inner.watches.contains_key(id));
                    }
                    let snap_secs = inner.cfg.roa_snapshot_secs;
                    if snap_secs > 0 && last_roa_snap.elapsed() >= Duration::from_secs(snap_secs) {
                        last_roa_snap = Instant::now();
                        let db = inner.cfg.database.clone();
                        if db != ":memory:" {
                            let roas = Arc::clone(&inner.roas);
                            let path = format!("{db}.roas");
                            tokio::spawn(async move {
                                let bytes = {
                                    let g = roas.read().await;
                                    if g.len() == 0 || g.serial <= 0 {
                                        return;
                                    }
                                    g.export_snapshot()
                                };
                                let tmp = format!("{path}.tmp");
                                if tokio::fs::write(&tmp, &bytes).await.is_ok() {
                                    let _ = tokio::fs::rename(&tmp, &path).await;
                                }
                            });
                        }
                    }
                }
            }));
        }

        // source aggregator: connectors -> process_event
        {
            let (tx, mut rx) = mpsc::channel::<SourceMsg>(EVENT_CHANNEL);
            let prefix_rx = self.prefix_tx.subscribe();
            for sc in self.cfg.sources.iter().filter(|s| s.enabled) {
                match xbgpmon_stream::build(&sc.name, &sc.kind, &sc.params) {
                    Ok(conn) => {
                        info!("starting source {} ({})", sc.name, sc.kind);
                        let tx2 = tx.clone();
                        let prx = prefix_rx.clone();
                        let name = sc.name.clone();
                        let conn2 = Arc::clone(&conn);
                        handles.push(tokio::spawn(async move {
                            if let Err(e) = conn2.run(tx2, Some(prx)).await {
                                warn!("source {name} exited: {e:#}");
                            }
                        }));
                        self.sources.insert(
                            sc.name.clone(),
                            SourceRt {
                                status: SourceStatus {
                                    name: sc.name.clone(),
                                    kind: sc.kind.clone(),
                                    connected: false,
                                    detail: Some("starting".into()),
                                    updates: 0,
                                    last_update_at: None,
                                },
                                connector: conn,
                            },
                        );
                    }
                    Err(e) => {
                        warn!("source {} ({}) failed to build: {e:#}", sc.name, sc.kind);
                    }
                }
            }
            drop(tx);

            let inner = Arc::clone(self);
            handles.push(tokio::spawn(async move {
                while let Some(msg) = rx.recv().await {
                    match msg {
                        SourceMsg::Event(ev) => {
                            Engine { inner: Arc::clone(&inner) }.process_event(&ev).await;
                        }
                        SourceMsg::Status(s) => {
                            if let Some(mut e) = inner.sources.get_mut(&s.name) {
                                e.status = s.clone();
                            }
                            let _ = inner.broadcast.send(LiveEvent::Source(s));
                        }
                        SourceMsg::Snapshot { source, collector, phase } => {
                            Engine { inner: Arc::clone(&inner) }.snapshot(&source, &collector, phase);
                        }
                    }
                }
            }));
        }

        // IRR journal watcher: route-object change alerts for `irr`
        // watches. Cursor persists in kv so restarts resume cleanly.
        {
            let inner = Arc::clone(self);
            handles.push(tokio::spawn(async move {
                irrwatch::run(inner).await;
            }));
        }

        // RTR clients for RPKI ROA/ASPA sync (rtr_addr + rtr_addrs,
        // deduped). Each source's resume serial lives in the ROA set
        // itself under its configured endpoint key (populated by the
        // "{db}.roas" snapshot at boot, rewritten every
        // roa_snapshot_secs), so a missing or corrupt snapshot yields
        // serial 0 and a full resync -- a bare kv serial without the
        // set would resume deltas against an empty table.
        let mut rtr_addrs: Vec<String> = Vec::new();
        if let Some(a) = self.cfg.rtr_addr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            rtr_addrs.push(a.to_string());
        }
        for a in &self.cfg.rtr_addrs {
            let a = a.trim();
            if !a.is_empty() && !rtr_addrs.iter().any(|x| x == a) {
                rtr_addrs.push(a.to_string());
            }
        }
        for addr_s in rtr_addrs {
            match xbgpmon_enrich::parse_addr(&addr_s) {
                Ok(addr) => {
                    let roas_src = Arc::clone(&self.roas);
                    let store_set = Arc::clone(&self.store);
                    let serial_key = addr_s.clone();
                    let client = RtrClient::new(addr, Arc::clone(&self.roas))
                        .with_serial_key(serial_key.clone())
                        .with_serial_persistence(
                            {
                                let key = serial_key.clone();
                                Arc::new(move || {
                                    // Only the RTR client writes the
                                    // set, and never between sessions,
                                    // so this try_read cannot contend
                                    // in practice. len>0 keeps an
                                    // empty/rejected set from
                                    // resuming deltas it never loaded.
                                    roas_src
                                        .try_read()
                                        .map(|g| {
                                            if g.len() > 0 {
                                                g.serial_for(&key)
                                            } else {
                                                0
                                            }
                                        })
                                        .unwrap_or(0)
                                })
                            },
                            {
                                let key = serial_key.clone();
                                Arc::new(move |s: i64| {
                                    let _ = store_set
                                        .kv_set(&format!("rtr:serial:{key}"), &s.to_string());
                                })
                            },
                        );
                    handles.push(tokio::spawn(async move { client.run().await }));
                    info!("RTR client started for {addr_s}");
                }
                Err(e) => warn!("bad rtr addr {addr_s}: {e}"),
            }
        }
    }
}
