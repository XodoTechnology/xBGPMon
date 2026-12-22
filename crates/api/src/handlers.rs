//! REST handlers.

use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use xbgpmon_core::*;
use xbgpmon_pfx as pfx;
use xbgpmon_store::{Store, User};

use crate::auth::{self, SESSION_COOKIE, SESSION_TTL_SECS};
use crate::AppState;

fn err(e: impl std::fmt::Display) -> Response {
    let msg = e.to_string();
    // UNIQUE violations (watch prefix, monitor/notifier name) are
    // client conflicts, not server faults.
    let code = if msg.contains("UNIQUE constraint failed") {
        StatusCode::CONFLICT
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    (code, Json(json!({"error": msg}))).into_response()
}

fn bad_request(msg: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response()
}

fn not_found(what: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({"error": format!("{what} not found")})),
    )
        .into_response()
}

// ---------- misc ----------

pub async fn health(State(_s): State<AppState>) -> Json<Value> {
    Json(json!({"ok": true, "version": env!("CARGO_PKG_VERSION")}))
}

pub async fn stats(State(s): State<AppState>) -> Json<EngineStats> {
    Json(s.engine.stats().await)
}

/// Running version + newest GitHub release for `update_repo`
/// (cached 1h; failures degrade to version-only, never an error).
pub async fn version_info(State(s): State<AppState>) -> Response {
    let mut out = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "git_sha": env!("XBM_GIT_SHA"),
        "repo": s.cfg.update_repo,
    });
    // update_repo is interpolated into the GitHub API path; only
    // accept a strict owner/repo shape so config typos (or worse)
    // can't reshape the request.
    let repo_ok = |r: &str| {
        let mut parts = r.split('/');
        matches!((parts.next(), parts.next(), parts.next()), (Some(a), Some(b), None)
            if !a.is_empty() && !b.is_empty()
                && a.chars().chain(b.chars()).all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')
                }))
    };
    if let Some(repo) = s
        .cfg
        .update_repo
        .as_deref()
        .filter(|r| !r.is_empty() && repo_ok(r))
    {
        if let Some(latest) = latest_release(repo).await {
            out["latest_version"] = json!(latest.tag);
            out["release_url"] = json!(latest.url);
            out["update_available"] = json!(version_newer(&latest.tag, env!("CARGO_PKG_VERSION")));
        }
    }
    Json(out).into_response()
}

#[derive(Clone)]
struct LatestRelease {
    tag: String,
    url: String,
}

fn version_cache() -> &'static tokio::sync::Mutex<Option<(std::time::Instant, Option<LatestRelease>)>> {
    static C: std::sync::OnceLock<
        tokio::sync::Mutex<Option<(std::time::Instant, Option<LatestRelease>)>>,
    > = std::sync::OnceLock::new();
    C.get_or_init(|| tokio::sync::Mutex::new(None))
}

async fn latest_release(repo: &str) -> Option<LatestRelease> {
    // Hold the lock across the fetch so concurrent callers share one
    // upstream request; the result (incl. failures) is cached for an
    // hour so an outage can't hammer GitHub.
    let mut g = version_cache().lock().await;
    if let Some((at, v)) = g.as_ref() {
        if at.elapsed() < std::time::Duration::from_secs(3600) {
            return v.clone();
        }
    }
    let rel = fetch_latest_release(repo).await;
    *g = Some((std::time::Instant::now(), rel.clone()));
    rel
}

async fn fetch_latest_release(repo: &str) -> Option<LatestRelease> {
    let client = reqwest::Client::builder()
        .user_agent(concat!("xbgpmon/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .ok()?;
    let v: Value = client
        .get(format!("https://api.github.com/repos/{repo}/releases/latest"))
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json()
        .await
        .ok()?;
    Some(LatestRelease {
        tag: v.get("tag_name")?.as_str()?.to_string(),
        url: v
            .get("html_url")
            .and_then(|u| u.as_str())
            .unwrap_or("")
            .to_string(),
    })
}

/// Numeric dotted-version compare; "v" prefixes and pre-release
/// suffixes are ignored. True when `latest` > `current`.
fn version_newer(latest: &str, current: &str) -> bool {
    fn parts(v: &str) -> Vec<u64> {
        v.trim_start_matches('v')
            .split(|c| c == '-' || c == '+' || c == '.')
            .filter_map(|p| p.parse().ok())
            .collect()
    }
    let (a, b) = (parts(latest), parts(current));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return x > y;
        }
    }
    false
}

pub async fn sources(State(s): State<AppState>) -> Json<Vec<SourceStatus>> {
    Json(s.engine.stats().await.sources)
}

/// Prometheus label escaping: backslash, quote and newline are the
/// only bytes that can break out of a `label="value"` pair.
fn metric_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// GET /metrics -- Prometheus text exposition of engine stats.
pub async fn metrics(State(s): State<AppState>) -> Response {
    let st = s.engine.stats().await;
    let mut o = String::with_capacity(2048);
    o.push_str("# HELP xbgpmon_updates_per_sec BGP updates per second (all sources)\n");
    o.push_str("# TYPE xbgpmon_updates_per_sec gauge\n");
    o.push_str(&format!("xbgpmon_updates_per_sec {:.3}\n", st.updates_per_sec));
    o.push_str("# HELP xbgpmon_announces_per_sec Announcements per second\n");
    o.push_str("# TYPE xbgpmon_announces_per_sec gauge\n");
    o.push_str(&format!("xbgpmon_announces_per_sec {:.3}\n", st.announces_per_sec));
    o.push_str("# HELP xbgpmon_withdrawals_per_sec Withdrawals per second\n");
    o.push_str("# TYPE xbgpmon_withdrawals_per_sec gauge\n");
    o.push_str(&format!("xbgpmon_withdrawals_per_sec {:.3}\n", st.withdrawals_per_sec));
    o.push_str("# HELP xbgpmon_prefixes_tracked Prefixes currently in the RIB\n");
    o.push_str("# TYPE xbgpmon_prefixes_tracked gauge\n");
    o.push_str(&format!("xbgpmon_prefixes_tracked {}\n", st.prefixes_tracked));
    o.push_str("# HELP xbgpmon_watches Configured watches\n");
    o.push_str("# TYPE xbgpmon_watches gauge\n");
    o.push_str(&format!("xbgpmon_watches {}\n", st.watches));
    o.push_str("# HELP xbgpmon_alerts Alerts by state\n");
    o.push_str("# TYPE xbgpmon_alerts gauge\n");
    o.push_str(&format!("xbgpmon_alerts{{state=\"open\"}} {}\n", st.alerts_open));
    o.push_str(&format!("xbgpmon_alerts{{state=\"total\"}} {}\n", st.alerts_total));
    o.push_str("# HELP xbgpmon_uptime_seconds Process uptime\n");
    o.push_str("# TYPE xbgpmon_uptime_seconds gauge\n");
    o.push_str(&format!("xbgpmon_uptime_seconds {}\n", st.uptime_secs));
    o.push_str("# HELP xbgpmon_source_connected Source connection state (1=connected)\n");
    o.push_str("# TYPE xbgpmon_source_connected gauge\n");
    o.push_str("# HELP xbgpmon_source_updates_total Updates received per source\n");
    o.push_str("# TYPE xbgpmon_source_updates_total counter\n");
    for src in &st.sources {
        let name = metric_escape(&src.name);
        let kind = metric_escape(&src.kind);
        o.push_str(&format!(
            "xbgpmon_source_connected{{name=\"{}\",kind=\"{}\"}} {}\n",
            name, kind, src.connected as u8
        ));
        o.push_str(&format!(
            "xbgpmon_source_updates_total{{name=\"{}\"}} {}\n",
            name, src.updates
        ));
    }
    if let Ok((pending, dead)) = s.store.webhook_queue_stats() {
        o.push_str("# HELP xbgpmon_webhook_queue_pending Webhook deliveries awaiting retry\n");
        o.push_str("# TYPE xbgpmon_webhook_queue_pending gauge\n");
        o.push_str(&format!("xbgpmon_webhook_queue_pending {pending}\n"));
        o.push_str("# HELP xbgpmon_webhook_queue_dead Webhook deliveries dead-lettered\n");
        o.push_str("# TYPE xbgpmon_webhook_queue_dead gauge\n");
        o.push_str(&format!("xbgpmon_webhook_queue_dead {dead}\n"));
    }
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        o,
    )
        .into_response()
}

// ---------- watches ----------

#[derive(Deserialize)]
pub struct WatchBody {
    pub prefix: String,
    pub asn: Option<u32>,
    pub label: Option<String>,
    pub group: Option<String>,
    pub enabled: Option<bool>,
    pub monitors: Option<WatchMonitors>,
}

fn watch_from_body(id: i64, b: WatchBody) -> Watch {
    Watch {
        id,
        prefix: b.prefix,
        pfx: None,
        asn: b.asn,
        label: b.label,
        group: b.group,
        monitors: b.monitors.unwrap_or_default(),
        enabled: b.enabled.unwrap_or(true),
        created_at: String::new(),
        updated_at: String::new(),
    }
}

pub async fn list_watches(State(s): State<AppState>) -> Response {
    match s.store.list_watches(true) {
        Ok(v) => Json(json!({"watches": v})).into_response(),
        Err(e) => err(e),
    }
}

pub async fn get_watch(State(s): State<AppState>, Path(id): Path<i64>) -> Response {
    match s.store.get_watch(id) {
        Ok(Some(w)) => Json(w).into_response(),
        Ok(None) => not_found("watch"),
        Err(e) => err(e),
    }
}

pub async fn create_watch(
    State(s): State<AppState>,
    Json(b): Json<WatchBody>,
) -> Response {
    let mut w = watch_from_body(0, b);
    match s.engine.upsert_watch(w.clone()).await {
        Ok(id) => {
            w.id = id;
            (StatusCode::CREATED, Json(w)).into_response()
        }
        Err(e) => bad_request(&e.to_string()),
    }
}

pub async fn update_watch(
    State(s): State<AppState>,
    Path(id): Path<i64>,
    Json(b): Json<WatchBody>,
) -> Response {
    let mut w = watch_from_body(id, b);
    match s.engine.upsert_watch(w.clone()).await {
        Ok(_) => {
            w.id = id;
            Json(w).into_response()
        }
        Err(e) => bad_request(&e.to_string()),
    }
}

pub async fn delete_watch(State(s): State<AppState>, Path(id): Path<i64>) -> Response {
    match s.engine.delete_watch(id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => not_found("watch"),
        Err(e) => err(e),
    }
}

// ---------- bulk watch import ----------

const MAX_BULK_WATCHES: usize = 1000;

#[derive(Deserialize)]
pub struct BulkWatchBody {
    /// Structured items, same shape as POST /api/watches.
    pub items: Option<Vec<WatchBody>>,
    /// Free-form text, one watch per line:
    ///   "prefix [asn] [label words...]"   ('#' starts a comment)
    pub text: Option<String>,
}

/// Parse one bulk-import text line. Second token becomes the ASN only
/// when it is a bare u32; everything after is the label.
fn parse_watch_line(line: &str) -> Option<WatchBody> {
    let clean = line.split('#').next().unwrap_or("").trim();
    if clean.is_empty() {
        return None;
    }
    let mut toks = clean.split_whitespace();
    let prefix = toks.next()?.to_string();
    let rest: Vec<&str> = toks.collect();
    let (asn, label_at) = match rest.first().and_then(|t| t.parse::<u32>().ok()) {
        Some(a) => (Some(a), 1usize),
        None => (None, 0usize),
    };
    let label = rest[label_at.min(rest.len())..].join(" ");
    Some(WatchBody {
        prefix,
        asn,
        label: if label.is_empty() { None } else { Some(label) },
        group: None,
        enabled: None,
        monitors: None,
    })
}

/// POST /api/watches/bulk -- upsert many watches at once. Existing
/// prefixes are updated in place (same semantics as POST /watches).
/// Per-item failures are reported, never abort the batch.
pub async fn bulk_import_watches(
    State(s): State<AppState>,
    Json(b): Json<BulkWatchBody>,
) -> Response {
    let mut bodies: Vec<WatchBody> = Vec::new();
    if let Some(items) = b.items {
        bodies.extend(items);
    }
    if let Some(text) = b.text {
        bodies.extend(text.lines().filter_map(parse_watch_line));
    }
    if bodies.is_empty() {
        return bad_request("nothing to import (provide items[] or text)");
    }
    if bodies.len() > MAX_BULK_WATCHES {
        return bad_request(&format!("too many watches (max {MAX_BULK_WATCHES})"));
    }
    let mut seen: HashSet<String> = s
        .store
        .list_watches(true)
        .map(|ws| ws.into_iter().map(|w| w.prefix).collect())
        .unwrap_or_default();

    let mut results = Vec::with_capacity(bodies.len());
    let (mut created, mut updated, mut failed) = (0u32, 0u32, 0u32);
    for wb in bodies {
        let canon = pfx::range(&wb.prefix).map(|r| r.text);
        let mut w = watch_from_body(0, wb);
        let orig_prefix = w.prefix.clone();
        match s.engine.upsert_watch(w.clone()).await {
            Ok(id) => {
                w.id = id;
                let is_update = canon.as_deref().is_some_and(|c| seen.contains(c));
                if let Some(c) = canon {
                    seen.insert(c);
                }
                if is_update {
                    updated += 1;
                } else {
                    created += 1;
                }
                results.push(json!({
                    "prefix": w.prefix, "id": id,
                    "action": if is_update { "updated" } else { "created" },
                }));
            }
            Err(e) => {
                failed += 1;
                results.push(json!({
                    "prefix": orig_prefix, "action": "error",
                    "error": e.to_string(),
                }));
            }
        }
    }
    Json(json!({
        "results": results,
        "created": created,
        "updated": updated,
        "failed": failed,
    }))
    .into_response()
}

// ---------- monitors ----------

#[derive(Deserialize)]
pub struct MonitorBody {
    pub name: String,
    pub kind: String,
    pub channel: Option<String>,
    pub enabled: Option<bool>,
    pub params: Option<Value>,
}

pub async fn list_monitors(State(s): State<AppState>) -> Response {
    match s.store.list_monitors() {
        Ok(v) => Json(json!({"monitors": v})).into_response(),
        Err(e) => err(e),
    }
}

pub async fn create_monitor(
    State(s): State<AppState>,
    Json(b): Json<MonitorBody>,
) -> Response {
    let mut m = MonitorInstance {
        id: 0,
        name: b.name,
        kind: b.kind,
        channel: b.channel.unwrap_or_else(|| "default".into()),
        enabled: b.enabled.unwrap_or(true),
        params: b.params.unwrap_or_else(|| json!({})),
        created_at: String::new(),
        updated_at: String::new(),
    };
    match s.engine.upsert_monitor(m.clone()).await {
        Ok(id) => {
            m.id = id;
            (StatusCode::CREATED, Json(m)).into_response()
        }
        Err(e) => err(e),
    }
}

pub async fn get_monitor(State(s): State<AppState>, Path(id): Path<i64>) -> Response {
    match s.store.list_monitors() {
        Ok(v) => match v.into_iter().find(|m| m.id == id) {
            Some(m) => Json(m).into_response(),
            None => not_found("monitor"),
        },
        Err(e) => err(e),
    }
}

pub async fn update_monitor(
    State(s): State<AppState>,
    Path(id): Path<i64>,
    Json(b): Json<MonitorBody>,
) -> Response {
    let mut m = MonitorInstance {
        id,
        name: b.name,
        kind: b.kind,
        channel: b.channel.unwrap_or_else(|| "default".into()),
        enabled: b.enabled.unwrap_or(true),
        params: b.params.unwrap_or_else(|| json!({})),
        created_at: String::new(),
        updated_at: String::new(),
    };
    match s.engine.upsert_monitor(m.clone()).await {
        Ok(_) => {
            m.id = id;
            Json(m).into_response()
        }
        Err(e) => err(e),
    }
}

pub async fn delete_monitor(State(s): State<AppState>, Path(id): Path<i64>) -> Response {
    match s.engine.delete_monitor(id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => not_found("monitor"),
        Err(e) => err(e),
    }
}

// ---------- notifiers ----------

#[derive(Deserialize)]
pub struct NotifierBody {
    pub name: String,
    pub url: String,
    pub secret: Option<String>,
    pub format: Option<String>,
    pub min_severity: Option<String>,
    pub groups: Option<Vec<String>>,
    pub config: Option<serde_json::Value>,
    pub enabled: Option<bool>,
}

fn notifier_from_body(id: i64, created_at: String, name: String, b: NotifierBody) -> Result<Notifier, String> {
    if !b.url.starts_with("http://") && !b.url.starts_with("https://") {
        return Err("url must be http(s)".into());
    }
    let format = b.format.unwrap_or_else(|| "json".into());
    if !matches!(format.as_str(), "json" | "slack" | "discord" | "telegram" | "text") {
        return Err("format must be json|slack|discord|telegram|text".into());
    }
    let config = b.config.unwrap_or_else(|| serde_json::json!({}));
    if !config.is_object() {
        return Err("config must be a JSON object".into());
    }
    if format == "telegram" {
        // url is the bot endpoint; chat_id lives in config (string or
        // bare number both accepted).
        let chat = config.get("chat_id").is_some_and(|c| {
            c.is_string() || c.is_number()
        });
        if !chat {
            return Err("telegram format requires config.chat_id".into());
        }
        // The bot token lives in the URL path, so the host must be
        // exactly api.telegram.org -- a substring check would accept
        // lookalike hosts like evil.example/api.telegram.org/botX.
        let telegram_ok = reqwest::Url::parse(&b.url)
            .map(|u| {
                u.scheme() == "https"
                    && u.host_str() == Some("api.telegram.org")
                    && u.path().starts_with("/bot")
            })
            .unwrap_or(false);
        if !telegram_ok {
            return Err("telegram url must be https://api.telegram.org/bot<TOKEN>".into());
        }
    }
    let min_severity = match b.min_severity.as_deref() {
        Some(s) => Severity::parse(s).ok_or_else(|| format!("bad min_severity '{s}'"))?,
        None => Severity::Info,
    };
    Ok(Notifier {
        id,
        name,
        url: b.url,
        secret: b.secret.filter(|s| !s.is_empty()),
        format,
        min_severity,
        groups: b
            .groups
            .unwrap_or_default()
            .into_iter()
            .map(|g| g.trim().to_string())
            .filter(|g| !g.is_empty())
            .collect(),
        config,
        enabled: b.enabled.unwrap_or(true),
        created_at,
    })
}

/// Notifier formats whose URL embeds credentials (slack/discord
/// webhook tokens, telegram bot token). Masked in API responses;
/// json/text endpoints are returned verbatim.
fn url_is_secret(format: &str) -> bool {
    matches!(format, "slack" | "discord" | "telegram")
}

/// Clone of `n` safe to return from the API: `secret` and
/// credential-bearing URLs are replaced by the MASK sentinel.
/// Sending MASK back on PUT keeps the stored value.
fn mask_notifier(n: &Notifier) -> Notifier {
    let mut m = n.clone();
    if m.secret.is_some() {
        m.secret = Some(MASK.into());
    }
    if url_is_secret(&m.format) {
        m.url = MASK.into();
    }
    m
}

/// Restore MASK sentinels in a PUT body from the stored notifier.
/// Must run before notifier_from_body validation (masked URLs fail
/// the http(s) and telegram checks).
fn unmask_notifier_body(b: &mut NotifierBody, existing: &Notifier) {
    if b.secret.as_deref() == Some(MASK) {
        b.secret = existing.secret.clone();
    }
    if b.url == MASK {
        b.url = existing.url.clone();
    }
}

pub async fn list_notifiers(State(s): State<AppState>) -> Response {
    match s.store.list_notifiers() {
        Ok(v) => Json(v.iter().map(mask_notifier).collect::<Vec<_>>()).into_response(),
        Err(e) => err(e),
    }
}

pub async fn create_notifier(
    State(s): State<AppState>,
    Json(b): Json<NotifierBody>,
) -> Response {
    let n = match notifier_from_body(0, String::new(), b.name.clone(), b) {
        Ok(n) => n,
        Err(m) => return bad_request(&m),
    };
    let mut n = n;
    match s.store.upsert_notifier(&mut n) {
        Ok(id) => {
            let _ = s.engine.reload_notifiers().await;
            n.id = id;
            (StatusCode::CREATED, Json(mask_notifier(&n))).into_response()
        }
        Err(e) => err(e),
    }
}

pub async fn get_notifier(State(s): State<AppState>, Path(id): Path<i64>) -> Response {
    match s.store.get_notifier(id) {
        Ok(Some(n)) => Json(mask_notifier(&n)).into_response(),
        Ok(None) => not_found("notifier"),
        Err(e) => err(e),
    }
}

pub async fn update_notifier(
    State(s): State<AppState>,
    Path(id): Path<i64>,
    Json(b): Json<NotifierBody>,
) -> Response {
    // name is the upsert key and immutable via PUT (delete+create to rename)
    let existing = match s.store.get_notifier(id) {
        Ok(Some(n)) => n,
        Ok(None) => return not_found("notifier"),
        Err(e) => return err(e),
    };
    let mut b = b;
    unmask_notifier_body(&mut b, &existing);
    let n = match notifier_from_body(id, existing.created_at, existing.name, b) {
        Ok(n) => n,
        Err(m) => return bad_request(&m),
    };
    let mut n = n;
    match s.store.upsert_notifier(&mut n) {
        Ok(_) => {
            let _ = s.engine.reload_notifiers().await;
            Json(mask_notifier(&n)).into_response()
        }
        Err(e) => err(e),
    }
}

pub async fn delete_notifier(State(s): State<AppState>, Path(id): Path<i64>) -> Response {
    match s.store.delete_notifier(id) {
        Ok(true) => {
            let _ = s.engine.reload_notifiers().await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => not_found("notifier"),
        Err(e) => err(e),
    }
}

// ---------- source configs (UI-managed BGP sources) ----------

/// Sentinel substituted for secret-looking param values on reads;
/// sending it back on write keeps the stored value.
const MASK: &str = "********";

fn is_secret_key(k: &str) -> bool {
    let k = k.to_lowercase();
    k.contains("key") || k.contains("secret") || k.contains("token") || k.contains("pass")
}

/// Mask secret-looking top-level param values for API responses.
fn mask_params(params: &Value) -> Value {
    match params {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                out.insert(
                    k.clone(),
                    if is_secret_key(k) && v.is_string() {
                        Value::String(MASK.into())
                    } else {
                        v.clone()
                    },
                );
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Restore MASK sentinels from `old` (the currently effective params)
/// into `new`. Returns true if any masked value was restored.
fn unmask_params(new: &mut Value, old: &Value) -> bool {
    let (Some(n), Some(o)) = (new.as_object_mut(), old.as_object()) else {
        return false;
    };
    let mut restored = false;
    for (k, v) in n.iter_mut() {
        if is_secret_key(k)
            && v.as_str() == Some(MASK)
            && o.get(k).map(|x| !x.is_null()).unwrap_or(false)
        {
            *v = o.get(k).cloned().unwrap();
            restored = true;
        }
    }
    restored
}

#[derive(Serialize)]
struct SourceView {
    name: String,
    kind: String,
    enabled: bool,
    /// Secret-looking values masked; send MASK back to keep stored.
    params: Value,
    /// "db" = UI-managed row (shadows config if same-named),
    /// "config" = TOML sources[] only.
    origin: &'static str,
    status: Option<SourceStatus>,
}

fn source_view(s: &AppState, sc: &SourceConfig, db_names: &HashSet<String>) -> SourceView {
    SourceView {
        name: sc.name.clone(),
        kind: sc.kind.clone(),
        enabled: sc.enabled,
        params: mask_params(&sc.params),
        origin: if db_names.contains(&sc.name) { "db" } else { "config" },
        status: s.engine.source_status(&sc.name),
    }
}

#[derive(Deserialize)]
pub struct SourceBody {
    pub name: Option<String>,
    pub kind: String,
    pub enabled: Option<bool>,
    pub params: Option<Value>,
}

// valid_source_name comes from xbgpmon_core (glob import above);
// the engine applies the same rule to TOML sources[].

pub async fn list_source_configs(State(s): State<AppState>) -> Response {
    let db_names: HashSet<String> = match s.store.list_sources() {
        Ok(v) => v.iter().map(|x| x.name.clone()).collect(),
        Err(e) => return err(e),
    };
    let views: Vec<SourceView> = s
        .engine
        .effective_sources()
        .iter()
        .map(|sc| source_view(&s, sc, &db_names))
        .collect();
    Json(views).into_response()
}

pub async fn create_source_config(
    State(s): State<AppState>,
    Json(b): Json<SourceBody>,
) -> Response {
    let name = match b.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        Some(n) => n.to_string(),
        None => return bad_request("name is required"),
    };
    if !valid_source_name(&name) {
        return bad_request("name must be 1-64 chars of [a-zA-Z0-9_-]");
    }
    let params = b.params.unwrap_or_else(|| json!({}));
    // No stored value exists yet, so a MASK sentinel would be stored
    // literally -- reject it.
    if params.to_string().contains(MASK) {
        return bad_request("secret fields cannot use the mask placeholder on create");
    }
    let sc = SourceConfig {
        name: name.clone(),
        kind: b.kind,
        enabled: b.enabled.unwrap_or(true),
        params,
    };
    // Eager build catches unknown kinds/param shape before persisting.
    if let Err(e) = xbgpmon_stream::build(&sc.name, &sc.kind, &sc.params) {
        return bad_request(&format!("invalid source: {e}"));
    }
    if let Err(e) = s.store.upsert_source(&sc) {
        return err(e);
    }
    s.engine.reload_sources();
    let db_names: HashSet<String> = [name.clone()].into_iter().collect();
    (StatusCode::CREATED, Json(source_view(&s, &sc, &db_names))).into_response()
}

pub async fn update_source_config(
    State(s): State<AppState>,
    Path(name): Path<String>,
    Json(b): Json<SourceBody>,
) -> Response {
    if !valid_source_name(&name) {
        return bad_request("invalid source name");
    }
    // Old effective params for MASK restore: DB row wins over config.
    let old_params = match s.store.get_source(&name) {
        Ok(Some(row)) => row.params,
        _ => s
            .engine
            .effective_sources()
            .into_iter()
            .find(|x| x.name == name)
            .map(|x| x.params)
            .unwrap_or_else(|| json!({})),
    };
    let mut params = b.params.unwrap_or_else(|| json!({}));
    unmask_params(&mut params, &old_params);
    let sc = SourceConfig {
        name: name.clone(),
        kind: b.kind,
        enabled: b.enabled.unwrap_or(true),
        params,
    };
    if let Err(e) = xbgpmon_stream::build(&sc.name, &sc.kind, &sc.params) {
        return bad_request(&format!("invalid source: {e}"));
    }
    if let Err(e) = s.store.upsert_source(&sc) {
        return err(e);
    }
    s.engine.reload_sources();
    let db_names: HashSet<String> = [name.clone()].into_iter().collect();
    Json(source_view(&s, &sc, &db_names)).into_response()
}

pub async fn delete_source_config(
    State(s): State<AppState>,
    Path(name): Path<String>,
) -> Response {
    match s.store.delete_source(&name) {
        Ok(true) => {
            s.engine.reload_sources();
            StatusCode::NO_CONTENT.into_response()
        }
        // Config-only sources have no DB row: they can't be deleted,
        // only shadowed with enabled=false via PUT.
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "no UI-managed source by that name (config-file sources can be disabled via PUT enabled=false)"})),
        )
            .into_response(),
        Err(e) => err(e),
    }
}

// ---------- alerts ----------

#[derive(Deserialize)]
pub struct AlertQuery {
    pub state: Option<String>,
    pub kind: Option<String>,
    pub prefix: Option<String>,
    pub limit: Option<u32>,
    pub before_id: Option<i64>,
}

pub async fn list_alerts(
    State(s): State<AppState>,
    Query(q): Query<AlertQuery>,
) -> Response {
    match s.store.list_alerts(
        q.state.as_deref(),
        q.kind.as_deref(),
        q.prefix.as_deref(),
        q.limit.unwrap_or(100),
        q.before_id,
    ) {
        Ok(v) => Json(json!({"alerts": v})).into_response(),
        Err(e) => err(e),
    }
}

pub async fn alert_counts(State(s): State<AppState>) -> Response {
    match s.store.count_alerts(None) {
        Ok((open, total)) => Json(json!({"open": open, "total": total})).into_response(),
        Err(e) => err(e),
    }
}

#[derive(Deserialize)]
pub struct PurgeAlertsBody {
    /// Retention in days; defaults to the configured
    /// alert_retention_days. Must be > 0.
    pub days: Option<i64>,
}

/// Manually purge resolved alerts older than the retention window.
pub async fn purge_alerts(
    State(s): State<AppState>,
    body: Option<Json<PurgeAlertsBody>>,
) -> Response {
    let days = body
        .and_then(|b| b.days)
        .unwrap_or(s.cfg.alert_retention_days);
    if days <= 0 {
        return bad_request("retention must be > 0 days");
    }
    match s.store.purge_resolved_alerts_older_than(days) {
        Ok(n) => {
            let remaining = s.store.count_purgeable_alerts(days).unwrap_or(0);
            Json(json!({"purged": n, "days": days, "still_eligible": remaining}))
                .into_response()
        }
        Err(e) => err(e),
    }
}

pub async fn get_alert(State(s): State<AppState>, Path(id): Path<i64>) -> Response {
    match s.store.get_alert(id) {
        Ok(Some(a)) => Json(a).into_response(),
        Ok(None) => not_found("alert"),
        Err(e) => err(e),
    }
}

#[derive(Deserialize)]
pub struct AlertStateBody {
    pub state: String,
    pub actor: Option<String>,
    pub silenced_until: Option<String>,
}

pub async fn set_alert_state(
    State(s): State<AppState>,
    Path(id): Path<i64>,
    Json(b): Json<AlertStateBody>,
) -> Response {
    let state = match b.state.as_str() {
        "open" => AlertState::Open,
        "acked" => AlertState::Acked,
        "silenced" => AlertState::Silenced,
        "resolved" => AlertState::Resolved,
        other => return bad_request(&format!("bad state '{other}'")),
    };
    match s.store.set_alert_state(id, state, b.actor.as_deref(), b.silenced_until.as_deref()) {
        Ok(Some(a)) => {
            if state == AlertState::Resolved {
                s.engine
                    .notify_alert(&a, xbgpmon_engine::notify::NotifyEvent::Resolved);
            }
            Json(a).into_response()
        }
        Ok(None) => not_found("alert"),
        Err(e) => err(e),
    }
}

pub async fn delete_alert(State(s): State<AppState>, Path(id): Path<i64>) -> Response {
    // treat delete as resolve (keeps history semantics clean)
    match s.store.set_alert_state(id, AlertState::Resolved, None, None) {
        Ok(Some(a)) => {
            s.engine
                .notify_alert(&a, xbgpmon_engine::notify::NotifyEvent::Resolved);
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(None) => not_found("alert"),
        Err(e) => err(e),
    }
}

// ---------- prefix state ----------

pub async fn prefix_state(
    State(s): State<AppState>,
    Path(prefix): Path<String>,
) -> Response {
    match s.engine.prefix_state(&prefix).await {
        Some(v) => Json(v).into_response(),
        None => bad_request("invalid prefix"),
    }
}

/// GET /api/rib/prefixes?limit=N -- prefixes currently tracked in the RIB.
pub async fn rib_prefixes(
    State(s): State<AppState>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(500)
        .min(10_000);
    let total = s.engine.tracked_count().await;
    Json(serde_json::json!({
        "count": total,
        "truncated": total > limit,
        "prefixes": s.engine.tracked_prefixes(limit).await,
    }))
    .into_response()
}

// ---------- irrd3 proxy ----------

#[derive(Deserialize)]
pub struct Q1 {
    pub prefix: Option<String>,
    pub asn: Option<u32>,
    pub q: Option<String>,
    pub src: Option<String>,
    pub pk: Option<String>,
    pub class: Option<String>,
    pub name: Option<String>,
}

async fn irrd_json(
    _s: &AppState,
    f: impl std::future::Future<Output = Option<Value>>,
) -> Response {
    match f.await {
        Some(v) => Json(v).into_response(),
        None => (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": "irrd3 upstream error or missing params"})),
        )
            .into_response(),
    }
}

pub async fn irrd_rov(State(s): State<AppState>, Query(q): Query<Q1>) -> Response {
    let (Some(p), Some(a)) = (q.prefix, q.asn) else {
        return bad_request("prefix and asn required");
    };
    if a == 0 {
        return bad_request("asn must be >= 1");
    }
    irrd_json(&s, async {
        s.irrd.rov(&p, a).await.map(|r| json!({"state": r.state, "vrps": r.vrps}))
    })
    .await
}

pub async fn irrd_route(State(s): State<AppState>, Query(q): Query<Q1>) -> Response {
    let Some(p) = q.prefix else { return bad_request("prefix required") };
    irrd_json(&s, async {
        s.irrd
            .route_covering(&p)
            .await
            .map(|routes| json!({"prefix": p, "routes": routes.iter().map(|r| json!({
                "class": r.class, "pk": r.pk, "source": r.source,
                "prefix": r.prefix, "origin_asn": r.origin_asn,
            })).collect::<Vec<_>>()}))
    })
    .await
}

pub async fn irrd_whois(State(s): State<AppState>, Query(q): Query<Q1>) -> Response {
    let Some(query) = q.q else { return bad_request("q required") };
    match s.irrd.whois(&query).await {
        Some(text) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            text,
        )
            .into_response(),
        None => (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": "irrd3 upstream error"})),
        )
            .into_response(),
    }
}

pub async fn irrd_bgp_prefix(State(s): State<AppState>, Query(q): Query<Q1>) -> Response {
    let Some(p) = q.prefix else { return bad_request("prefix required") };
    irrd_json(&s, s.irrd.bgp_prefix(&p)).await
}

pub async fn irrd_bgp_asn(State(s): State<AppState>, Query(q): Query<Q1>) -> Response {
    let Some(a) = q.asn else { return bad_request("asn required") };
    irrd_json(&s, s.irrd.bgp_asn(a)).await
}

pub async fn irrd_bgp_origins(State(s): State<AppState>, Query(q): Query<Q1>) -> Response {
    let Some(p) = q.prefix else { return bad_request("prefix required") };
    irrd_json(&s, s.irrd.bgp_origins(&p)).await
}

pub async fn irrd_roas(State(s): State<AppState>, Query(q): Query<Q1>) -> Response {
    let Some(a) = q.asn else { return bad_request("asn required") };
    irrd_json(&s, s.irrd.roas(a)).await
}

pub async fn irrd_trust(State(s): State<AppState>, Query(q): Query<Q1>) -> Response {
    let (Some(src), Some(pk), Some(class)) = (q.src, q.pk, q.class) else {
        return bad_request("src, pk and class required");
    };
    irrd_json(&s, s.irrd.trust(&src, &pk, &class)).await
}

pub async fn irrd_member_of(
    State(s): State<AppState>,
    Path(target): Path<String>,
) -> Response {
    irrd_json(&s, s.irrd.member_of(&target)).await
}

pub async fn irrd_set_expansion(State(s): State<AppState>, Query(q): Query<Q1>) -> Response {
    let Some(n) = q.name else { return bad_request("name required") };
    irrd_json(&s, s.irrd.set_expansion(&n)).await
}

// ---------- auth ----------

#[derive(Deserialize)]
pub struct LoginBody {
    pub username: String,
    pub password: String,
}

pub async fn login(
    State(s): State<AppState>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Json(b): Json<LoginBody>,
) -> Response {
    // Brute-force throttle: failures are counted per (IP, username)
    // in a sliding window; tripping the threshold locks the pair out
    // for login_lockout_secs. login_max_attempts=0 disables it.
    let key = format!("{}|{}", peer.ip(), b.username.to_lowercase());
    let now = chrono::Utc::now().timestamp();
    if s.cfg.login_max_attempts > 0 {
        if let Some(secs) = s.login_guard.locked_for(&key, now) {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({"error": format!("too many failed attempts; retry in {secs}s")})),
            )
                .into_response();
        }
    }
    let record_failure = |s: &AppState| {
        s.login_guard.record_failure(
            &key,
            now,
            s.cfg.login_max_attempts,
            s.cfg.login_window_secs as i64,
            s.cfg.login_lockout_secs as i64,
        );
    };
    let user = match s.store.get_user_by_name(&b.username) {
        Ok(Some(u)) => u,
        _ => {
            record_failure(&s);
            return (StatusCode::UNAUTHORIZED, Json(json!({"error": "bad credentials"}))).into_response();
        }
    };
    if !Store::verify_password(&user.pass_hash, &b.password) {
        record_failure(&s);
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "bad credentials"}))).into_response();
    }
    s.login_guard.clear(&key);
    let token = xbgpmon_store::random_token(32);
    if let Err(e) = s.store.create_session(&token, user.id, SESSION_TTL_SECS) {
        return err(e);
    }
    let _ = s.store.touch_login(user.id);
    let cookie = format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
        SESSION_TTL_SECS
    );
    let secure = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| v == "https")
        .unwrap_or(false);
    let cookie = if secure { format!("{cookie}; Secure") } else { cookie };
    (
        StatusCode::OK,
        [(header::SET_COOKIE, cookie)],
        Json(json!({"token": token, "user": public_user(&user)})),
    )
        .into_response()
}

pub async fn logout(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(t) = auth::credential(&headers) {
        let _ = s.store.delete_session(&t);
    }
    (
        StatusCode::OK,
        [(header::SET_COOKIE, format!("{SESSION_COOKIE}=; Path=/; HttpOnly; Max-Age=0"))],
        Json(json!({"ok": true})),
    )
        .into_response()
}

pub fn public_user(u: &User) -> Value {
    json!({"id": u.id, "username": u.username, "role": u.role, "created_at": u.created_at})
}

pub async fn me(State(s): State<AppState>, headers: HeaderMap) -> Response {
    match auth::current_user(&s, &headers) {
        Some(u) => Json(json!({"user": public_user(&u)})).into_response(),
        None => Json(json!({"user": null})).into_response(),
    }
}

/// Public auth state for the UI boot: whether first-run setup is
/// still possible and whether reads require a login.
pub async fn auth_status(State(s): State<AppState>) -> Response {
    let users = s.store.user_count().unwrap_or(0);
    Json(json!({
        "needs_setup": users == 0,
        "require_auth": s.cfg.require_auth,
        "token_required": s.cfg.bootstrap_admin_token.is_some(),
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct BootstrapBody {
    pub username: String,
    pub password: String,
    pub token: Option<String>,
}

pub async fn bootstrap(
    State(s): State<AppState>,
    Json(b): Json<BootstrapBody>,
) -> Response {
    match s.store.user_count() {
        Ok(0) => {}
        Ok(_) => return (StatusCode::CONFLICT, Json(json!({"error": "already bootstrapped"}))).into_response(),
        Err(e) => return err(e),
    }
    if let Some(expected) = &s.cfg.bootstrap_admin_token {
        if b.token.as_deref() != Some(expected.as_str()) {
            return (StatusCode::FORBIDDEN, Json(json!({"error": "bad bootstrap token"}))).into_response();
        }
    }
    if b.username.is_empty() || b.password.len() < 8 {
        return bad_request("username required, password >= 8 chars");
    }
    let hash = Store::hash_password(&b.password);
    match s.store.create_user(&b.username, &hash, "admin") {
        Ok(id) => (StatusCode::CREATED, Json(json!({"id": id}))).into_response(),
        Err(e) => err(e),
    }
}

#[derive(Deserialize)]
pub struct PasswordBody {
    pub current_password: String,
    pub new_password: String,
}

/// Self-service password change. Any authenticated user (including
/// read-only "user" role) may change their own password.
pub async fn change_password(
    State(s): State<AppState>,
    headers: HeaderMap,
    Json(b): Json<PasswordBody>,
) -> Response {
    let user = match require_user(&s, &headers) { Ok(u) => u, Err(r) => return r };
    if b.new_password.len() < 8 {
        return bad_request("new password must be >= 8 chars");
    }
    let ok = s
        .store
        .get_user(user.id)
        .ok()
        .flatten()
        .map(|u| Store::verify_password(&u.pass_hash, &b.current_password))
        .unwrap_or(false);
    if !ok {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "current password incorrect"}))).into_response();
    }
    let hash = Store::hash_password(&b.new_password);
    match s.store.set_user_password(user.id, &hash) {
        Ok(()) => {
            // Credential rotation: kill every other session so a
            // stolen cookie can't outlive the password change. The
            // caller's own token is kept; API keys aren't sessions
            // and are unaffected.
            let keep = auth::credential(&headers);
            let _ = s.store.delete_user_sessions(user.id, keep.as_deref());
            Json(json!({"ok": true})).into_response()
        }
        Err(e) => err(e),
    }
}

fn require_admin(s: &AppState, headers: &HeaderMap) -> Result<User, Response> {
    let u = require_user(s, headers)?;
    if u.role == "admin" {
        Ok(u)
    } else {
        Err((
            StatusCode::FORBIDDEN,
            Json(json!({"error": "admin role required"})),
        )
            .into_response())
    }
}

// ---------- users (admin) ----------

pub async fn list_users(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&s, &headers) { return r; }
    match s.store.list_users() {
        Ok(users) => Json(json!({
            "users": users.iter().map(|u| json!({
                "id": u.id, "username": u.username, "role": u.role,
                "created_at": u.created_at, "last_login": u.last_login,
            })).collect::<Vec<_>>()
        }))
        .into_response(),
        Err(e) => err(e),
    }
}

#[derive(Deserialize)]
pub struct UserBody {
    pub username: String,
    pub password: Option<String>,
    pub role: Option<String>,
}

pub async fn create_user(
    State(s): State<AppState>,
    headers: HeaderMap,
    Json(b): Json<UserBody>,
) -> Response {
    if let Err(r) = require_admin(&s, &headers) { return r; }
    let username = b.username.trim();
    if username.is_empty() {
        return bad_request("username required");
    }
    let role = b.role.as_deref().unwrap_or("user");
    if !matches!(role, "admin" | "user") {
        return bad_request("role must be admin or user");
    }
    let password = b.password.clone().unwrap_or_default();
    if password.len() < 8 {
        return bad_request("password >= 8 chars required");
    }
    if s.store.get_user_by_name(username).ok().flatten().is_some() {
        return (StatusCode::CONFLICT, Json(json!({"error": "username taken"}))).into_response();
    }
    let hash = Store::hash_password(&password);
    match s.store.create_user(username, &hash, role) {
        Ok(id) => (StatusCode::CREATED, Json(json!({"id": id}))).into_response(),
        Err(e) => err(e),
    }
}

#[derive(Deserialize)]
pub struct UserPatch {
    pub role: Option<String>,
    pub password: Option<String>,
}

pub async fn update_user(
    State(s): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(b): Json<UserPatch>,
) -> Response {
    let me = match require_admin(&s, &headers) { Ok(u) => u, Err(r) => return r };
    match s.store.get_user(id) {
        Ok(Some(_)) => {}
        Ok(None) => return not_found("user"),
        Err(e) => return err(e),
    }
    // never let the last admin demote themselves
    if id == me.id && b.role.as_deref() == Some("user") {
        let admins = s.store.list_users().map(|v| {
            v.iter().filter(|u| u.role == "admin").count()
        }).unwrap_or(0);
        if admins <= 1 {
            return (StatusCode::CONFLICT, Json(json!({"error": "cannot demote the last admin"}))).into_response();
        }
    }
    if let Some(role) = &b.role {
        if !matches!(role.as_str(), "admin" | "user") {
            return bad_request("role must be admin or user");
        }
        if let Err(e) = s.store.set_user_role(id, role) { return err(e); }
    }
    if let Some(pw) = &b.password {
        if pw.len() < 8 {
            return bad_request("password >= 8 chars");
        }
        let hash = Store::hash_password(pw);
        if let Err(e) = s.store.set_user_password(id, &hash) { return err(e); }
        // Admin-forced reset: drop all of the target's sessions.
        let _ = s.store.delete_user_sessions(id, None);
    }
    Json(json!({"ok": true})).into_response()
}

pub async fn delete_user(
    State(s): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let me = match require_admin(&s, &headers) { Ok(u) => u, Err(r) => return r };
    if id == me.id {
        return (StatusCode::CONFLICT, Json(json!({"error": "cannot delete yourself"}))).into_response();
    }
    let target = match s.store.get_user(id) {
        Ok(Some(u)) => u,
        Ok(None) => return not_found("user"),
        Err(e) => return err(e),
    };
    if target.role == "admin" {
        let admins = s.store.list_users().map(|v| {
            v.iter().filter(|u| u.role == "admin").count()
        }).unwrap_or(0);
        if admins <= 1 {
            return (StatusCode::CONFLICT, Json(json!({"error": "cannot delete the last admin"}))).into_response();
        }
    }
    match s.store.delete_user(id) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => not_found("user"),
        Err(e) => err(e),
    }
}

// ---------- api keys ----------

#[derive(Deserialize)]
pub struct KeyBody {
    pub name: Option<String>,
}

fn require_user(s: &AppState, headers: &HeaderMap) -> Result<User, Response> {
    auth::current_user(s, headers).ok_or_else(|| {
        (StatusCode::UNAUTHORIZED, Json(json!({"error": "auth required"}))).into_response()
    })
}

pub async fn list_keys(State(s): State<AppState>, headers: HeaderMap) -> Response {
    let user = match require_user(&s, &headers) { Ok(u) => u, Err(r) => return r };
    match s.store.list_api_keys(user.id) {
        Ok(keys) => Json(json!({"keys": keys})).into_response(),
        Err(e) => err(e),
    }
}

pub async fn create_key(
    State(s): State<AppState>,
    headers: HeaderMap,
    Json(b): Json<KeyBody>,
) -> Response {
    let user = match require_user(&s, &headers) { Ok(u) => u, Err(r) => return r };
    let key = xbgpmon_store::random_token(24);
    let name = b.name.unwrap_or_else(|| "default".into());
    match s.store.create_api_key(&key, user.id, &name) {
        Ok(()) => (StatusCode::CREATED, Json(json!({"key": key, "name": name}))).into_response(),
        Err(e) => err(e),
    }
}

pub async fn delete_key(
    State(s): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let user = match require_user(&s, &headers) { Ok(u) => u, Err(r) => return r };
    match s.store.delete_api_key(id, user.id) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => not_found("key"),
        Err(e) => err(e),
    }
}

// ---------- layouts ----------

#[derive(Deserialize)]
pub struct LayoutQuery {
    pub user: Option<i64>,
}

/// Resolve which user's layouts a request touches. `?user=` is an
/// admin-only override: without the gate any anonymous GET could read
/// (and any logged-in user could write) another user's layouts.
fn layout_uid(s: &AppState, headers: &HeaderMap, q: Option<i64>) -> Result<i64, Response> {
    let me = auth::current_user(s, headers);
    if let Some(u) = q {
        return match me {
            Some(ref mu) if mu.role == "admin" => Ok(u),
            Some(_) => Err((
                StatusCode::FORBIDDEN,
                Json(json!({"error": "admin required for ?user="})),
            )
                .into_response()),
            None => Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "authentication required"})),
            )
                .into_response()),
        };
    }
    Ok(me.map(|u| u.id).unwrap_or(0))
}

pub async fn list_layouts(State(s): State<AppState>, headers: HeaderMap) -> Response {
    let uid = match layout_uid(&s, &headers, None) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match s.store.list_layouts(uid) {
        Ok(v) => Json(json!({"layouts": v})).into_response(),
        Err(e) => err(e),
    }
}

pub async fn get_layout(
    State(s): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<LayoutQuery>,
) -> Response {
    let uid = match layout_uid(&s, &headers, q.user) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match s.store.get_layout(uid, &name) {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => not_found("layout"),
        Err(e) => err(e),
    }
}

pub async fn put_layout(
    State(s): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<LayoutQuery>,
    Json(data): Json<Value>,
) -> Response {
    let uid = match layout_uid(&s, &headers, q.user) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match s.store.put_layout(uid, &name, &data) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => err(e),
    }
}

pub async fn delete_layout(
    State(s): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<LayoutQuery>,
) -> Response {
    let uid = match layout_uid(&s, &headers, q.user) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match s.store.delete_layout(uid, &name) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => not_found("layout"),
        Err(e) => err(e),
    }
}

