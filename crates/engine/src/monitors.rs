//! Per-event monitor evaluation. Produces candidate alerts; the
//! engine's alert pipeline handles dedup/fade-off/persistence.

use crate::rib::Rib;
use dashmap::{DashMap, DashSet};
use regex::Regex;
use serde_json::json;
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::RwLock;
use xbgpmon_core::*;
use xbgpmon_enrich::{RoaSet, Rov};
use xbgpmon_pfx as pfx;

/// Runtime monitor parameters merged from enabled monitor instances.
#[derive(Debug, Clone, Default)]
pub struct MonitorParams {
    /// hijack: distinct peers needed before alerting
    pub hijack_min_peers: u32,
    /// visibility: distinct peers below which we alert
    pub visibility_min_peers: u32,
    /// visibility: peers needed to auto-resolve
    pub visibility_resolve_peers: u32,
    /// visibility: seconds a bad state must persist before alerting
    pub visibility_confirm_secs: i64,
    /// newprefix / rpki / path thresholds
    pub default_min_peers: u32,
    /// rpki: also alert on not-found (uncovered) announcements
    pub rpki_check_uncovered: bool,
    /// asn monitor: ASNs to watch for IRR coverage
    pub asn_monitor_asns: Vec<u32>,
    /// path neighbors: peers needed to confirm a new neighbor
    pub path_min_peers: u32,
    /// moas: peers each extra origin needs before alerting
    pub moas_min_peers: u32,
    /// visibility sweep interval (seconds)
    pub visibility_interval_secs: u64,
    /// setmem: IRR targets to track (ASNs and/or set names)
    pub setmem_targets: Vec<String>,
    /// setmem sweep interval (seconds); upstream responses are
    /// cached ~15-30min so shorter cadences mostly hit cache
    pub setmem_interval_secs: u64,
}

impl MonitorParams {
    pub fn from_instances(instances: &[MonitorInstance]) -> Self {
        let mut p = MonitorParams {
            hijack_min_peers: 3,
            visibility_min_peers: 10,
            visibility_resolve_peers: 15,
            visibility_confirm_secs: 120,
            default_min_peers: 3,
            rpki_check_uncovered: false,
            asn_monitor_asns: Vec::new(),
            path_min_peers: 3,
            moas_min_peers: 2,
            visibility_interval_secs: 60,
            setmem_targets: Vec::new(),
            setmem_interval_secs: 900,
        };
        for m in instances.iter().filter(|m| m.enabled) {
            let g = |k: &str| m.params.get(k).and_then(|v| v.as_u64());
            match m.kind.as_str() {
                "hijack" => {
                    if let Some(v) = g("threshold_min_peers").or(g("min_peers")) {
                        p.hijack_min_peers = v as u32;
                    }
                }
                "visibility" => {
                    if let Some(v) = g("threshold_min_peers").or(g("min_peers")) {
                        p.visibility_min_peers = v as u32;
                    }
                    if let Some(v) = g("resolve_min_peers") {
                        p.visibility_resolve_peers = v as u32;
                    }
                    if let Some(v) = g("confirm_seconds") {
                        p.visibility_confirm_secs = v as i64;
                    }
                    if let Some(v) = g("interval_seconds") {
                        p.visibility_interval_secs = v.clamp(10, 3600);
                    }
                }
                "rpki" => {
                    if let Some(v) = m.params.get("check_uncovered").and_then(|x| x.as_bool()) {
                        p.rpki_check_uncovered = v;
                    }
                    if let Some(v) = g("threshold_min_peers") {
                        p.default_min_peers = v as u32;
                    }
                }
                "asn" | "asn_monitor" | "misconfiguration" => {
                    if let Some(arr) = m.params.get("asns").and_then(|x| x.as_array()) {
                        p.asn_monitor_asns.extend(
                            arr.iter().filter_map(|x| x.as_u64().map(|v| v as u32)),
                        );
                    }
                    if let Some(one) = m.params.get("asn").and_then(|x| x.as_u64()) {
                        p.asn_monitor_asns.push(one as u32);
                    }
                }
                "path_neighbors" => {
                    if let Some(v) = g("threshold_min_peers").or(g("min_peers")) {
                        p.path_min_peers = v as u32;
                    }
                }
                "moas" => {
                    if let Some(v) = g("threshold_min_peers").or(g("min_peers")) {
                        p.moas_min_peers = v as u32;
                    }
                }
                "setmem" | "set_membership" => {
                    if let Some(arr) = m.params.get("targets").and_then(|x| x.as_array()) {
                        p.setmem_targets.extend(arr.iter().filter_map(|x| {
                            x.as_str()
                                .map(|s| s.trim().to_string())
                                .or_else(|| x.as_u64().map(|n| n.to_string()))
                                .filter(|s| !s.is_empty())
                        }));
                    }
                    if let Some(one) = m.params.get("target") {
                        if let Some(s) = one.as_str() {
                            let s = s.trim();
                            if !s.is_empty() {
                                p.setmem_targets.push(s.to_string());
                            }
                        } else if let Some(n) = one.as_u64() {
                            p.setmem_targets.push(n.to_string());
                        }
                    }
                    if let Some(v) = g("interval_seconds").or(g("interval_secs")) {
                        p.setmem_interval_secs = v.clamp(300, 86400);
                    }
                }
                _ => {}
            }
        }
        p.asn_monitor_asns.sort_unstable();
        p.asn_monitor_asns.dedup();
        p.setmem_targets.sort();
        p.setmem_targets.dedup();
        p
    }
}

/// Mutable per-engine monitor state.
pub struct MonitorState {
    /// Shared params snapshot: readers clone an Arc (one refcount
    /// bump) instead of deep-copying the struct per event.
    pub params: RwLock<Arc<MonitorParams>>,
    /// dedup_key -> unix ts of first fire (for one-shot alerts)
    pub fired_once: DashMap<String, i64>,
    /// alert dedup_key -> Instant of last alert broadcast (fade-off)
    pub last_fired: DashMap<String, std::time::Instant>,
    /// (watch_id, prefix, origin) -> (learned penultimate AS set,
    /// unix ts of last touch). The ts lets the periodic prune drop
    /// entries for prefixes that went quiet.
    pub path_baseline: DashMap<(i64, Prefix, u32), (HashSet<u32>, i64)>,
    /// regexes compiled per watch for path_match, keyed by the
    /// pattern they were built from so edits recompile
    pub path_regex: DashMap<i64, (String, Option<Regex>)>,
    /// (asn, prefix) pairs awaiting an IRR route-object check.
    /// Drained by the periodic sweep so IRR HTTP latency never sits
    /// on the BGP event path.
    pub irr_pending: DashSet<(u32, String)>,
    /// asnmon dedup_key -> unix ts of last completed IRR check
    /// (re-check cadence = cfg.irr_refresh_secs).
    pub irr_checked: DashMap<String, i64>,
    /// alert dedup_key -> Instant of last renotify dispatch
    pub renotify_at: DashMap<String, std::time::Instant>,
    /// setmem target -> last observed membership set + check time
    pub setmem_state: DashMap<String, SetmemEntry>,
}

/// Last-seen IRR membership for one setmem target. `members` holds
/// the canonical signature entries ("SRC:class:pk" for ASN targets,
/// raw member strings for set targets); `checked_at` paces the sweep.
pub struct SetmemEntry {
    pub members: std::collections::BTreeSet<String>,
    pub checked_at: i64,
}

impl MonitorState {
    pub fn new() -> Self {
        Self {
            params: RwLock::new(Arc::new(MonitorParams::default())),
            fired_once: DashMap::new(),
            last_fired: DashMap::new(),
            path_baseline: DashMap::new(),
            path_regex: DashMap::new(),
            irr_pending: DashSet::new(),
            irr_checked: DashMap::new(),
            renotify_at: DashMap::new(),
            setmem_state: DashMap::new(),
        }
    }
}

/// Context passed to monitor evaluation.
pub struct MonCtx<'a> {
    pub rib: &'a Rib,
    pub roas: &'a RoaSet,
    pub state: &'a MonitorState,
    pub default_group: &'a str,
    pub watches: &'a DashMap<i64, Watch>,
    pub monitored_asns: &'a dashmap::DashSet<u32>,
}

fn alert(
    kind: &str,
    severity: Severity,
    watch: Option<&Watch>,
    prefix: Option<String>,
    asn: Option<u32>,
    summary: String,
    detail: serde_json::Value,
    dedup: String,
) -> Alert {
    let now = chrono::Utc::now().to_rfc3339();
    Alert {
        id: 0,
        kind: kind.into(),
        severity,
        state: AlertState::Open,
        watch_id: watch.map(|w| w.id),
        prefix,
        asn,
        summary,
        detail,
        group: watch.and_then(|w| w.group.clone()),
        dedup_key: dedup,
        first_seen: now.clone(),
        last_seen: now,
        count: 1,
        acked_by: None,
        acked_at: None,
        silenced_until: None,
    }
}

/// Cached path_match regex for watch `wid`. Recompiles when the
/// watch's pattern changed -- a plain or_insert cache would keep
/// the first-compiled pattern forever.
fn cached_path_regex<'a>(
    state: &'a MonitorState,
    wid: i64,
    pat: &str,
) -> dashmap::mapref::one::RefMut<'a, i64, (String, Option<Regex>)> {
    let mut e = state
        .path_regex
        .entry(wid)
        .or_insert_with(|| (pat.to_string(), Regex::new(pat).ok()));
    if e.0 != pat {
        *e = (pat.to_string(), Regex::new(pat).ok());
    }
    e
}

/// Evaluate all per-watch monitors for one BGP event.
/// Returns alerts to raise (already dedup-keyed).
pub async fn on_event(ctx: &MonCtx<'_>, ev: &BgpEvent, matching: &[i64]) -> Vec<Alert> {
    let mut out = Vec::new();
    let params = ctx.state.params.read().await.clone();
    let syncing = ctx.rib.syncing_sources();
    // One prefix render per event; every monitor below reuses it
    // (previously each check re-formatted the same prefix).
    let pfx_text = ev.prefix.text();

    for &wid in matching {
        let Some(watch) = ctx.watches.get(&wid) else { continue };
        let w = watch.value();
        if !w.enabled || w.pfx.is_none() {
            continue;
        }
        // watch covers ev.prefix by construction (trie lookup)

        // ---------- hijack ----------
        if w.monitors.hijack {
            if let Some(expected) = w.asn {
                if let Some(origin) = ev.origin {
                    if origin != expected && ev.kind == EventKind::Announce {
                        // count peers announcing (ev.prefix, origin)
                        let peers = ctx.rib.peer_count(ev.prefix, Some(origin), &syncing);
                        if peers >= params.hijack_min_peers as usize {
                            let dedup = format!("hijack:{}:{}:{}", w.id, pfx_text, origin);
                            let paths = ctx.rib.paths_for(ev.prefix, 5);
                            let path_strs: Vec<String> = paths
                                .iter()
                                .map(|p| p.path.to_space_string())
                                .collect();
                            out.push(alert(
                                "hijack",
                                Severity::High,
                                Some(w),
                                Some(pfx_text.clone()),
                                Some(origin),
                                format!(
                                    "Possible hijack of {}: origin AS{} (expected AS{}) seen by {} peers",
                                    pfx_text, origin, expected, peers
                                ),
                                json!({
                                    "expected_asn": expected,
                                    "origin_asn": origin,
                                    "peers": peers,
                                    "paths": path_strs,
                                    "watch_prefix": w.prefix,
                                }),
                                dedup,
                            ));
                        }
                    }
                }
            }
        }

        // ---------- moas ----------
        // Multiple origin ASNs for the same prefix, each corroborated
        // by >= moas_min_peers peers (syncing sources excluded).
        if w.monitors.moas && ev.kind == EventKind::Announce {
            let origins = ctx.rib.origins_for_filtered(ev.prefix, &syncing);
            let minp = params.moas_min_peers as usize;
            let mut qualifying: Vec<(u32, usize)> = origins
                .into_iter()
                .filter(|(_, c)| *c >= minp)
                .collect();
            qualifying.sort_by_key(|(o, _)| *o);
            if qualifying.len() >= 2 {
                let expected = w.asn.filter(|e| qualifying.iter().any(|(o, _)| o == e));
                let others: Vec<u32> = qualifying
                    .iter()
                    .map(|(o, _)| *o)
                    .filter(|o| Some(*o) != expected)
                    .collect();
                let origin_list: Vec<String> =
                    qualifying.iter().map(|(o, c)| format!("AS{o}({c}p)")).collect();
                out.push(alert(
                    "moas",
                    Severity::Medium,
                    Some(w),
                    Some(pfx_text.clone()),
                    others.first().copied(),
                    format!(
                        "Multiple origins for {}: {}",
                        pfx_text,
                        origin_list.join(", ")
                    ),
                    json!({
                        "origins": qualifying.iter().map(|(o,c)| json!({"asn":o,"peers":c})).collect::<Vec<_>>(),
                        "expected_asn": expected,
                        "watch_prefix": w.prefix,
                    }),
                    format!("moas:{}:{}", w.id, pfx_text),
                ));
            }
        }

        // ---------- newprefix ----------
        if w.monitors.newprefix && ev.kind == EventKind::Announce {
            if let (Some(origin), Some(expected)) = (ev.origin, w.asn) {
                if origin == expected {
                    // only alert for the *watched* prefix family: the
                    // announced prefix must be covered by the watch
                    let seen_key = format!("np:{}:{}:{}", w.id, pfx_text, origin);
                    // seen_announcements is global; scope per watch via
                    // the seen_key in fired_once style -- we use a
                    // dedicated set stored in state.fired_once with np:
                    // NOTE: fired_once is committed by Engine::raise()
                    // only after the alert row persists, so a store
                    // failure retries on the next announce instead of
                    // losing the alert.
                    if !ctx.state.fired_once.contains_key(&seen_key) {
                        out.push(alert(
                            "newprefix",
                            Severity::Low,
                            Some(w),
                            Some(pfx_text.clone()),
                            Some(origin),
                            format!(
                                "New prefix {} announced by AS{} (watched {})",
                                pfx_text, origin, w.prefix
                            ),
                            json!({
                                "path": ev.path.to_space_string(),
                                "peer": ev.peer,
                                "collector": ev.collector,
                            }),
                            format!("newprefix:{}", seen_key),
                        ));
                    }
                }
            }
        }

        // ---------- rpki ----------
        if w.monitors.rpki && ev.kind == EventKind::Announce {
            if let (Some(origin), true) = (ev.origin, !ctx.roas.is_empty()) {
                let rov = ctx.roas.rov(&ev.prefix, origin);
                match rov {
                    Rov::Invalid => {
                        let dedup = format!("rpki:{}:{}:invalid", pfx_text, origin);
                        out.push(alert(
                            "rpki",
                            Severity::High,
                            Some(w),
                            Some(pfx_text.clone()),
                            Some(origin),
                            format!(
                                "RPKI invalid: {} originated by AS{} has no covering ROA",
                                pfx_text, origin
                            ),
                            json!({"rov": "invalid", "roa_serial": ctx.roas.serial}),
                            dedup,
                        ));
                    }
                    Rov::NotFound if params.rpki_check_uncovered => {
                        let dedup = format!("rpki:{}:{}:uncovered", pfx_text, origin);
                        out.push(alert(
                            "rpki",
                            Severity::Low,
                            Some(w),
                            Some(pfx_text.clone()),
                            Some(origin),
                            format!(
                                "RPKI uncovered: {} by AS{} has no ROA",
                                pfx_text, origin
                            ),
                            json!({"rov": "not-found"}),
                            dedup,
                        ));
                    }
                    _ => {}
                }
            }
        }

        // ---------- aspa ----------
        // RFC 9230 path validation: for each AS in the sequence that
        // has an ASPA object, its immediate upstream neighbor (the
        // next AS to the left, or the peer ASN for the leftmost) must
        // be a declared provider.
        if w.monitors.aspa && ev.kind == EventKind::Announce && !ev.path.is_empty() {
            for (i, &asn) in ev.path.0.iter().enumerate() {
                let Some(aspa) = ctx.roas.aspa(asn) else {
                    continue;
                };
                let upstream = if i > 0 {
                    Some(ev.path.0[i - 1])
                } else {
                    ev.peer_asn
                };
                let Some(u) = upstream else { continue };
                if !aspa.providers.contains(&u) {
                    let dedup = format!(
                        "aspa:{}:{}:{}",
                        w.id,
                        pfx_text,
                        asn
                    );
                    out.push(alert(
                        "aspa",
                        Severity::High,
                        Some(w),
                        Some(pfx_text.clone()),
                        Some(asn),
                        format!(
                            "ASPA violation for {}: AS{} reached via AS{} not in declared providers",
                            pfx_text, asn, u
                        ),
                        json!({
                            "customer_asn": asn,
                            "upstream_asn": u,
                            "providers": aspa.providers,
                            "path": ev.path.to_space_string(),
                            "peer": ev.peer,
                            "watch_prefix": w.prefix,
                        }),
                        dedup,
                    ));
                }
            }
        }

        // ---------- path_match ----------
        if let Some(pat) = &w.monitors.path_match {
            if ev.kind == EventKind::Announce && !ev.path.is_empty() {
                let re = cached_path_regex(ctx.state, w.id, pat);
                if let Some(re) = re.1.as_ref() {
                    let path_str = ev.path.to_space_string();
                    if re.is_match(&path_str) {
                        let dedup = format!(
                            "pathmatch:{}:{}:{}",
                            w.id,
                            pfx_text,
                            path_str
                        );
                        out.push(alert(
                            "path",
                            Severity::Medium,
                            Some(w),
                            Some(pfx_text.clone()),
                            ev.origin,
                            format!(
                                "AS path match for {}: {}",
                                pfx_text,
                                path_str
                            ),
                            json!({"path": path_str, "peer": ev.peer}),
                            dedup,
                        ));
                    }
                }
            }
        }

        // ---------- path_neighbors ----------
        if w.monitors.path_neighbors && ev.kind == EventKind::Announce {
            if let Some(origin) = ev.origin {
                if ev.path.len() >= 2 {
                    // penultimate AS = origin's direct upstream neighbor
                    let penult = ev.path.0[ev.path.len() - 2];
                    let key = (w.id, ev.prefix, origin);
                    let mut baseline = ctx
                        .state
                        .path_baseline
                        .entry(key)
                        .or_default();
                    baseline.1 = chrono::Utc::now().timestamp();
                    if baseline.0.is_empty() {
                        // warmup: learn silently
                        baseline.0.insert(penult);
                    } else if !baseline.0.contains(&penult) {
                        // count peers seeing this new neighbor
                        let peers = ctx
                            .rib
                            .paths_for(ev.prefix, 50)
                            .iter()
                            .filter(|p| {
                                p.origin == Some(origin)
                                    && p.path.len() >= 2
                                    && p.path.0[p.path.len() - 2] == penult
                            })
                            .count();
                        if peers >= params.path_min_peers as usize {
                            let dedup = format!(
                                "pathnbr:{}:{}:{}:{}",
                                w.id,
                                pfx_text,
                                origin,
                                penult
                            );
                            out.push(alert(
                                "path",
                                Severity::Medium,
                                Some(w),
                                Some(pfx_text.clone()),
                                Some(origin),
                                format!(
                                    "New upstream neighbor AS{} for {} (origin AS{})",
                                    penult, pfx_text, origin
                                ),
                                json!({
                                    "new_neighbor": penult,
                                    "path": ev.path.to_space_string(),
                                    "peers": peers,
                                    "known_neighbors": baseline.0.iter().collect::<Vec<_>>(),
                                }),
                                dedup,
                            ));
                        }
                    }
                }
            }
        }
    }

    // ---------- asn monitor (IRR coverage) ----------
    // Queue (asn, prefix) for the periodic IRR sweep. The HTTP
    // lookup must never sit on the BGP event path: one slow IRRD
    // response would stall every source behind it.
    if ev.kind == EventKind::Announce {
        if let Some(origin) = ev.origin {
            if ctx.monitored_asns.contains(&origin)
                && ctx.state.irr_pending.len() < 20_000
            {
                ctx.state.irr_pending.insert((origin, pfx_text.clone()));
            }
        }
    }

    out
}

/// Drain pending (asn, prefix) IRR-coverage checks, at most `batch`
/// per call. Runs on the engine's periodic task, off the event path.
///
/// Returns (alerts_to_raise, dedup_keys_to_resolve): a pair resolves
/// when a covering route object has since appeared.
pub async fn asn_irr_sweep(
    irrd: &xbgpmon_enrich::IrrdClient,
    state: &MonitorState,
    batch: usize,
    refresh_secs: i64,
) -> (Vec<Alert>, Vec<String>) {
    let mut raise = Vec::new();
    let mut resolve = Vec::new();
    let now = chrono::Utc::now().timestamp();
    let items: Vec<(u32, String)> = state
        .irr_pending
        .iter()
        .take(batch)
        .map(|r| r.key().clone())
        .collect();
    for (asn, prefix_text) in items {
        state.irr_pending.remove(&(asn, prefix_text.clone()));
        let dedup = format!("asnmon:{}:{}", asn, prefix_text);
        let checked_recently = state
            .irr_checked
            .get(&dedup)
            .map(|t| now - *t < refresh_secs)
            .unwrap_or(false);
        if checked_recently {
            continue;
        }
        let Some(routes) = irrd.route_covering(&prefix_text).await else {
            // upstream down/error: leave unchecked, retry next sweep
            state.irr_pending.insert((asn, prefix_text));
            continue;
        };
        state.irr_checked.insert(dedup.clone(), now);
        let Some(p) = Prefix::parse(&prefix_text) else { continue };
        let authorized = routes.iter().any(|r| {
            if r.origin_asn != Some(asn) {
                return false;
            }
            match pfx::range(&r.prefix) {
                Some(rr) => {
                    let outer = Prefix { afi: rr.afi, len: rr.len, start: rr.start };
                    outer.covers(&p)
                }
                None => false,
            }
        });
        if authorized {
            resolve.push(dedup);
        } else {
            let sources: Vec<String> = routes.iter().map(|r| r.source.clone()).collect();
            raise.push(alert(
                "misconfiguration",
                Severity::Medium,
                None,
                Some(prefix_text.clone()),
                Some(asn),
                format!(
                    "AS{} announcing {} with no covering IRR route object",
                    asn, prefix_text
                ),
                json!({
                    "prefix": prefix_text,
                    "origin": asn,
                    "irr_objects_seen": sources.len(),
                    "irr_sources": sources,
                }),
                dedup,
            ));
        }
    }
    (raise, resolve)
}

/// Periodic IRR set-membership checks ("setmem" monitor). ASN
/// targets are reverse-looked-up -- which sets contain them -- via
/// /api/member-of; set-name targets are expanded -- who they
/// contain -- via /api/set-expansion. Membership diffs raise
/// "setmem" alerts; the first observation only records a baseline.
pub async fn setmem_sweep(
    irrd: &xbgpmon_enrich::IrrdClient,
    state: &MonitorState,
    targets: &[String],
    interval_secs: i64,
) -> Vec<Alert> {
    let mut out = Vec::new();
    let now = chrono::Utc::now().timestamp();
    // forget state for targets no longer configured
    {
        let keep: HashSet<&str> = targets.iter().map(|s| s.as_str()).collect();
        state.setmem_state.retain(|k, _| keep.contains(k.as_str()));
    }
    for raw in targets.iter().take(200) {
        let target = raw.trim();
        if target.is_empty() {
            continue;
        }
        let recent = state
            .setmem_state
            .get(target)
            .map(|e| now - e.checked_at < interval_secs)
            .unwrap_or(false);
        if recent {
            continue;
        }

        // "AS13335"/"as13335"/"13335" -> member-of; anything else ->
        // expansion. pfx::asn is case-insensitive and also accepts
        // asdot notation.
        let asn = pfx::asn(target);
        let fetched = match asn {
            Some(n) => irrd
                .member_of(&format!("AS{n}"))
                .await
                .map(|v| memberof_signature(&v)),
            None => irrd.set_expansion(target).await.map(|v| expansion_signature(&v)),
        };
        // upstream error: leave checked_at stale so the next sweep retries
        let Some(members) = fetched else { continue };

        let (added, removed, baseline) = {
            let mut entry = state
                .setmem_state
                .entry(target.to_string())
                .or_insert_with(|| SetmemEntry {
                    members: Default::default(),
                    checked_at: 0,
                });
            let baseline = entry.checked_at == 0;
            let added: Vec<String> =
                members.difference(&entry.members).cloned().collect();
            let removed: Vec<String> =
                entry.members.difference(&members).cloned().collect();
            entry.members = members;
            entry.checked_at = now;
            (added, removed, baseline)
        };
        if baseline || (added.is_empty() && removed.is_empty()) {
            continue;
        }

        let is_asn = asn.is_some();
        let direction = if is_asn { "sets-containing" } else { "members" };
        let subject = match asn {
            Some(n) => format!("AS{n}"),
            None => target.to_string(),
        };
        out.push(alert(
            "setmem",
            if is_asn { Severity::Medium } else { Severity::Low },
            None,
            None,
            asn,
            format!(
                "{} IRR {} changed: +{} / -{}",
                subject,
                if is_asn { "set membership" } else { "member list" },
                added.len(),
                removed.len()
            ),
            json!({
                "target": target,
                "direction": direction,
                "added": added.iter().take(50).collect::<Vec<_>>(),
                "removed": removed.iter().take(50).collect::<Vec<_>>(),
                "added_count": added.len(),
                "removed_count": removed.len(),
            }),
            format!("setmem:{target}"),
        ));
    }
    out
}

/// Canonical membership signature for /api/member-of responses:
/// "SOURCE:class:pk" per set entry plus aut-num mentions.
fn memberof_signature(v: &serde_json::Value) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    if let Some(sets) = v.get("sets").and_then(|s| s.as_object()) {
        for (src, classes) in sets {
            if let Some(cls) = classes.as_object() {
                for (class, items) in cls {
                    if let Some(arr) = items.as_array() {
                        for it in arr {
                            if let Some(pk) = it.get("pk").and_then(|p| p.as_str()) {
                                out.insert(format!("{src}:{class}:{pk}"));
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(arr) = v.get("autnums").and_then(|a| a.as_array()) {
        for it in arr {
            if let Some(pk) = it.get("pk").and_then(|p| p.as_str()) {
                let src = it
                    .get("source")
                    .and_then(|s| s.as_str())
                    .unwrap_or("?");
                out.insert(format!("{src}:aut-num:{pk}"));
            }
        }
    }
    out
}

/// Canonical member signature for /api/set-expansion responses:
/// "source:member" per member across all source variants.
fn expansion_signature(v: &serde_json::Value) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    if let Some(rows) = v.get("rows").and_then(|r| r.as_array()) {
        for row in rows {
            let src = row.get("source").and_then(|s| s.as_str()).unwrap_or("?");
            if let Some(members) = row.get("members").and_then(|m| m.as_array()) {
                for m in members.iter().filter_map(|x| x.as_str()) {
                    out.insert(format!("{src}:{m}"));
                }
            }
        }
    }
    out
}

/// Periodic visibility evaluation for all watches.
/// Returns (alerts_to_raise, dedup_keys_to_resolve).
pub async fn visibility_sweep(
    ctx: &MonCtx<'_>,
    vis_bad: &DashMap<i64, i64>,
) -> (Vec<Alert>, Vec<String>) {
    let params = ctx.state.params.read().await.clone();
    let syncing = ctx.rib.syncing_sources();
    let now = chrono::Utc::now().timestamp();
    let mut raise = Vec::new();
    let mut resolve = Vec::new();

    for entry in ctx.watches.iter() {
        let w = entry.value();
        if !w.enabled || !w.monitors.visibility {
            continue;
        }
        let Some(wp) = w.pfx else { continue };
        // count peers announcing the exact watched prefix; if the
        // watch has an owner ASN, count only that origin's peers
        let peers = ctx.rib.peer_count(wp, w.asn, &syncing);
        let dedup = format!("visibility:{}", w.id);

        if peers < params.visibility_min_peers as usize {
            // confirm period
            let since = *vis_bad
                .entry(w.id)
                .or_insert_with(|| now);
            if now - since >= params.visibility_confirm_secs {
                let paths = ctx.rib.paths_for(wp, 3);
                raise.push(alert(
                    "visibility",
                    Severity::Medium,
                    Some(&w),
                    Some(w.prefix.clone()),
                    w.asn,
                    format!(
                        "Visibility loss for {}: {} peers (expected >= {})",
                        w.prefix, peers, params.visibility_min_peers
                    ),
                    json!({
                        "peers": peers,
                        "min_peers": params.visibility_min_peers,
                        "origins": ctx.rib.origins_for(wp),
                        "sample_paths": paths.iter().map(|p| p.path.to_space_string()).collect::<Vec<_>>(),
                    }),
                    dedup.clone(),
                ));
            }
        } else {
            vis_bad.remove(&w.id);
            if peers >= params.visibility_resolve_peers as usize {
                resolve.push(dedup);
            }
        }
    }
    (raise, resolve)
}

/// Resolve hijack/rpki/path alerts whose condition cleared.
/// Called periodically; checks current rib/roa state for open dedup
/// prefixes. Cheap approximation: resolve hijack alerts when the bad
/// (prefix,origin) peer count drops to 0.
pub async fn resolve_sweep(ctx: &MonCtx<'_>, open_keys: &[(String, String)]) -> Vec<String> {
    let syncing = ctx.rib.syncing_sources();
    let (moas_min_peers, setmem_targets) = {
        let p = ctx.state.params.read().await;
        (p.moas_min_peers as usize, p.setmem_targets.clone())
    };
    let mut out = Vec::new();
    for (dedup, prefix_text) in open_keys {
        // dedup formats embed the prefix text verbatim, and IPv6
        // prefixes contain ':' -- positional split(':') parsing loses
        // the prefix entirely. The alert's stored prefix column is
        // authoritative; fields after the prefix (asn, origin,
        // penultimate) never contain colons, so they are read
        // relative to the END of the key.
        //   hijack:{wid}:{prefix}:{origin}   rpki:{prefix}:{origin}:{state}
        //   moas:{wid}:{prefix}              asnmon:{asn}:{prefix}
        //   pathnbr:{wid}:{prefix}:{origin}:{penult}
        //   pathmatch:{wid}:{prefix}:{path}  aspa:{wid}:{prefix}:{asn}
        //   visibility:{wid}                 setmem:{target}
        let pfx = xbgpmon_core::Prefix::parse(prefix_text);
        let parts: Vec<&str> = dedup.split(':').collect();
        let n = parts.len();
        let tail1 = if n >= 1 { parts[n - 1] } else { "" };
        let tail2 = if n >= 2 { parts[n - 2] } else { "" };
        if parts.first() == Some(&"hijack") && parts.len() >= 4 {
            if let (Some(p), Some(o)) = (pfx, tail1.parse::<u32>().ok()) {
                // watch id is parts[1]; resolve when the watch is gone,
                // disabled, now expects this origin, or the origin
                // stopped being announced
                let wid: i64 = parts[1].parse().unwrap_or(0);
                let watch_ok = ctx
                    .watches
                    .get(&wid)
                    .map(|w| {
                        let w = w.value();
                        w.enabled && w.asn != Some(o)
                    })
                    .unwrap_or(false);
                if !watch_ok || ctx.rib.peer_count(p, Some(o), &syncing) == 0 {
                    out.push(dedup.clone());
                }
            }
        } else if parts.first() == Some(&"rpki") && parts.len() >= 3 {
            if let (Some(p), Some(o)) = (pfx, tail2.parse::<u32>().ok()) {
                if ctx.roas.rov(&p, o) == Rov::Valid {
                    out.push(dedup.clone());
                }
            }
        } else if parts.first() == Some(&"moas") && parts.len() >= 3 {
            // dedup "moas:{wid}:{prefix}" -- resolve when the watch is
            // gone/disabled/moas-off, or qualifying origins drop < 2
            if let Some(p) = pfx {
                let wid: i64 = parts[1].parse().unwrap_or(0);
                let watch_ok = ctx
                    .watches
                    .get(&wid)
                    .map(|w| {
                        let w = w.value();
                        w.enabled && w.monitors.moas
                    })
                    .unwrap_or(false);
                let qualifying = if watch_ok {
                    ctx.rib
                        .origins_for_filtered(p, &syncing)
                        .values()
                        .filter(|c| **c >= moas_min_peers)
                        .count()
                } else {
                    0
                };
                if qualifying < 2 {
                    out.push(dedup.clone());
                }
            }
        } else if parts.first() == Some(&"visibility") {
            // dedup "visibility:{wid}" -- the visibility sweep only
            // iterates enabled watches, so a disabled/deleted watch
            // would leave its alert open forever without this branch
            if let Ok(wid) = parts.get(1).unwrap_or(&"").parse::<i64>() {
                let ok = ctx
                    .watches
                    .get(&wid)
                    .map(|w| {
                        let w = w.value();
                        w.enabled && w.monitors.visibility
                    })
                    .unwrap_or(false);
                if !ok {
                    out.push(dedup.clone());
                }
            }
        } else if parts.first() == Some(&"asnmon") && parts.len() >= 3 {
            // dedup "asnmon:{asn}:{prefix}" -- resolve when the origin
            // stopped announcing; the IRR sweep resolves the
            // "route object appeared" case itself
            if let (Some(p), Some(o)) = (pfx, parts[1].parse::<u32>().ok()) {
                if ctx.rib.peer_count(p, Some(o), &syncing) == 0 {
                    out.push(dedup.clone());
                }
            }
        } else if parts.first() == Some(&"pathnbr") && parts.len() >= 5 {
            // dedup "pathnbr:{wid}:{prefix}:{origin}:{penult}" --
            // resolve when the watch/monitor is gone or no current
            // path still shows that neighbor for the origin
            if let (Ok(wid), Some(p), Ok(o), Ok(pen)) = (
                parts[1].parse::<i64>(),
                pfx,
                tail2.parse::<u32>(),
                tail1.parse::<u32>(),
            ) {
                let watch_ok = ctx
                    .watches
                    .get(&wid)
                    .map(|w| {
                        let w = w.value();
                        w.enabled && w.monitors.path_neighbors
                    })
                    .unwrap_or(false);
                let still_seen = watch_ok
                    && ctx.rib.paths_for(p, 50).iter().any(|pp| {
                        pp.origin == Some(o)
                            && pp.path.len() >= 2
                            && pp.path.0[pp.path.len() - 2] == pen
                    });
                if !still_seen {
                    out.push(dedup.clone());
                }
            }
        } else if parts.first() == Some(&"pathmatch") && parts.len() >= 4 {
            // dedup "pathmatch:{wid}:{prefix}:{path}" -- resolve when
            // the watch/monitor is gone or no current path still
            // matches the watch's regex
            if let Ok(wid) = parts[1].parse::<i64>() {
                let watch = ctx.watches.get(&wid);
                let pat = watch
                    .as_ref()
                    .and_then(|w| {
                        let w = w.value();
                        if w.enabled {
                            w.monitors.path_match.clone()
                        } else {
                            None
                        }
                    });
                let still_matching = match (pat, pfx) {
                    (Some(pat), Some(p)) => {
                        let re = cached_path_regex(ctx.state, wid, &pat);
                        re.1.as_ref().is_some_and(|re| {
                            ctx.rib.paths_for(p, 50).iter().any(|pp| {
                                re.is_match(&pp.path.to_space_string())
                            })
                        })
                    }
                    _ => false,
                };
                if !still_matching {
                    out.push(dedup.clone());
                }
            }
        } else if parts.first() == Some(&"aspa") && parts.len() >= 4 {
            // dedup "aspa:{wid}:{prefix}:{asn}" -- resolve when the
            // watch/monitor is gone, the ASPA object vanished, or no
            // current path still violates it
            if let (Ok(wid), Some(p), Ok(asn)) = (
                parts[1].parse::<i64>(),
                pfx,
                tail1.parse::<u32>(),
            ) {
                let watch_ok = ctx
                    .watches
                    .get(&wid)
                    .map(|w| {
                        let w = w.value();
                        w.enabled && w.monitors.aspa
                    })
                    .unwrap_or(false);
                let still_violating = watch_ok
                    && ctx.roas.aspa(asn).is_some_and(|aspa| {
                        ctx.rib.paths_for(p, 50).iter().any(|pp| {
                            pp.path.0.iter().enumerate().any(|(i, &a)| {
                                if a != asn {
                                    return false;
                                }
                                let upstream = if i > 0 {
                                    Some(pp.path.0[i - 1])
                                } else {
                                    pp.peer_asn
                                };
                                upstream.is_some_and(|u| !aspa.providers.contains(&u))
                            })
                        })
                    });
                if !still_violating {
                    out.push(dedup.clone());
                }
            }
        } else if parts.first() == Some(&"setmem") {
            // dedup "setmem:{target}" -- target can itself contain
            // ':' (set names do), so rejoin the tail. Resolve when
            // the target was dropped from the monitor params.
            let target = parts[1..].join(":");
            if !setmem_targets.iter().any(|t| t == &target) {
                out.push(dedup.clone());
            }
        }
    }
    out
}

/// Drop per-condition monitor state older than `horizon_secs`.
/// These maps key on (watch, prefix, origin, dedup) tuples that are
/// unbounded over long uptimes -- a broad watch with newprefix or
/// path_neighbors enabled would otherwise grow them forever. Every
/// entry is safe to forget: the worst case is one silent re-warm or
/// a dedup-bumped re-fire, never a wrong alert.
pub fn prune_state(state: &MonitorState, horizon_secs: i64) {
    let now = chrono::Utc::now().timestamp();
    state.fired_once.retain(|_, ts| now - *ts < horizon_secs);
    state.irr_checked.retain(|_, ts| now - *ts < horizon_secs);
    state
        .path_baseline
        .retain(|_, (_, ts)| now - *ts < horizon_secs);
    let horizon = std::time::Duration::from_secs(horizon_secs.max(0) as u64);
    state.last_fired.retain(|_, t| t.elapsed() < horizon);
    state.renotify_at.retain(|_, t| t.elapsed() < horizon);
}

/// ROA-diff monitor: for each watch, diff covering ROAs vs last seen;
/// alert on changes affecting the watched prefix+expected origin.
pub async fn roa_diff_sweep(
    ctx: &MonCtx<'_>,
    last_roa_sig: &DashMap<i64, String>,
) -> Vec<Alert> {
    let mut out = Vec::new();
    for entry in ctx.watches.iter() {
        let w = entry.value();
        if !w.enabled {
            continue;
        }
        let Some(wp) = w.pfx else { continue };
        let covering = ctx.roas.covering_roas(&wp);
        // signature: sorted "prefix/maxlen/asn" list
        let mut sigs: Vec<String> = covering
            .iter()
            .map(|r| format!("{}:{}:{}", r.prefix, r.max_len, r.asn))
            .collect();
        sigs.sort();
        let sig = sigs.join("|");
        let prev = last_roa_sig.insert(w.id, sig.clone());
        if let Some(prev) = prev {
            if prev != sig {
                out.push(alert(
                    "roa",
                    Severity::Low,
                    Some(&w),
                    Some(w.prefix.clone()),
                    w.asn,
                    format!("ROA set changed for {}", w.prefix),
                    json!({"roas": sigs.iter().take(20).collect::<Vec<_>>(), "count": sigs.len()}),
                    format!("roadiff:{}:{}", w.id, ctx.roas.serial),
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use dashmap::DashSet;

    fn watch() -> Watch {
        let mut m = WatchMonitors::default();
        m.hijack = false;
        m.visibility = false;
        m.rpki = false;
        m.aspa = true;
        Watch {
            id: 1,
            prefix: "203.0.113.0/24".into(),
            pfx: Prefix::parse("203.0.113.0/24"),
            asn: Some(65000),
            label: None,
            group: None,
            monitors: m,
            enabled: true,
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    fn ev(path: Vec<u32>, peer_asn: Option<u32>) -> BgpEvent {
        BgpEvent {
            kind: EventKind::Announce,
            source: "test".into(),
            collector: None,
            peer: Some("1.2.3.4".into()),
            peer_asn,
            prefix: Prefix::parse("203.0.113.0/24").unwrap(),
            path: AsPath::new(path.clone()),
            origin: path.last().copied(),
            next_hop: None,
            communities: vec![],
            possible_ris: false,
            ts: 0,
        }
    }

    async fn ctx<'a>(
        rib: &'a Rib,
        roas: &'a RoaSet,
        state: &'a MonitorState,
        watches: &'a DashMap<i64, Watch>,
        asns: &'a DashSet<u32>,
        group: &'a str,
    ) -> MonCtx<'a> {
        MonCtx {
            rib,
            roas,
            state,
            default_group: group,
            watches,
            monitored_asns: asns,
        }
    }

    #[tokio::test]
    async fn aspa_provider_ok_and_violation() {
        let rib = Rib::new();
        let mut roas = RoaSet::default();
        roas.add_aspa(65000, vec![64512]);
        let state = MonitorState::new();
        let watches: DashMap<i64, Watch> = DashMap::new();
        watches.insert(1, watch());
        let asns = DashSet::new();
        let group = "default".to_string();

        // Compliant: 65000 reached via declared provider 64512.
        let c = ctx(&rib, &roas, &state, &watches, &asns, &group).await;
        let ok = on_event(&c, &ev(vec![64512, 65000], Some(64512)), &[1]).await;
        assert!(ok.iter().all(|a| a.kind != "aspa"), "unexpected aspa alert: {ok:?}");

        // Violation: upstream 64496 not in providers.
        let bad = on_event(&c, &ev(vec![64496, 65000], Some(64496)), &[1]).await;
        let hit = bad.iter().find(|a| a.kind == "aspa").expect("expected aspa alert");
        assert_eq!(hit.severity, Severity::High);
        assert_eq!(hit.dedup_key, "aspa:1:203.0.113.0/24:65000");
        assert_eq!(hit.detail["customer_asn"], 65000);
        assert_eq!(hit.detail["upstream_asn"], 64496);

        // Leftmost position: single-AS path, upstream is the peer ASN.
        let c2 = ctx(&rib, &roas, &state, &watches, &asns, &group).await;
        let peer_ok = on_event(&c2, &ev(vec![65000], Some(64512)), &[1]).await;
        assert!(peer_ok.iter().all(|a| a.kind != "aspa"));
        let peer_bad = on_event(&c2, &ev(vec![65000], Some(64496)), &[1]).await;
        assert!(peer_bad.iter().any(|a| a.kind == "aspa"));

        // AS without ASPA object never alerts.
        let c3 = ctx(&rib, &roas, &state, &watches, &asns, &group).await;
        let other = on_event(&c3, &ev(vec![64512, 64497], Some(64512)), &[1]).await;
        assert!(other.iter().all(|a| a.kind != "aspa"));
    }

    #[test]
    fn setmem_signatures() {
        // Shapes verified against live irrd3.net responses.
        let memberof = serde_json::json!({
            "kind": "member-of",
            "sets": {
                "AFRINIC": {"as-set": [{"pk": "AS-FOO", "member_kind": "asn"}]},
                "RADB": {"route-set": [{"pk": "RS-BAR"}]}
            },
            "autnums": [{"pk": "AS13335", "source": "RIPE"}]
        });
        let sig = memberof_signature(&memberof);
        assert!(sig.contains("AFRINIC:as-set:AS-FOO"));
        assert!(sig.contains("RADB:route-set:RS-BAR"));
        assert!(sig.contains("RIPE:aut-num:AS13335"));
        assert_eq!(sig.len(), 3);

        let expansion = serde_json::json!({
            "rows": [
                {"source": "ARIN", "members": ["AS13335:AS-CF", "AS174"]},
                {"source": "RIPE", "members": ["AS2914"]}
            ]
        });
        let sig = expansion_signature(&expansion);
        assert!(sig.contains("ARIN:AS13335:AS-CF"));
        assert!(sig.contains("ARIN:AS174"));
        assert!(sig.contains("RIPE:AS2914"));
        assert_eq!(sig.len(), 3);

        // missing/odd fields degrade to empty, never panic
        assert!(memberof_signature(&serde_json::json!({})).is_empty());
        assert!(expansion_signature(&serde_json::json!({"rows": "x"})).is_empty());
    }
}
