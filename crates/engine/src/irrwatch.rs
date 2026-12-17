//! IRR journal watcher: polls an IRRd3-compatible `/api/events`
//! feed and raises `irr` alerts for route/route6 object changes that
//! fall under watches with the `irr` monitor flag enabled.
//!
//! The journal id cursor persists in the kv table
//! (`irrwatch:last_id`) so restarts resume where they left off; the
//! very first poll snaps to `latest_id` without replaying history.

use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};
use xbgpmon_core::{Alert, AlertState, Prefix, Severity};

use crate::{Engine, Inner};

const CURSOR_KEY: &str = "irrwatch:last_id";
const PAGE: usize = 500;
/// Hard cap on journal events consumed per poll; the cursor only
/// advances past processed events so a huge backlog drains over
/// successive polls instead of in one burst.
const MAX_EVENTS_PER_POLL: usize = 5000;
/// Cap on alerts raised per poll (matched events beyond this are
/// dropped with a warning -- dedup keys are per-event so they would
/// never collapse anyway).
const MAX_ALERTS_PER_POLL: usize = 200;

#[derive(Debug, Deserialize)]
struct EventsPage {
    #[serde(default)]
    events: Vec<IrrEvent>,
    latest_id: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct IrrEvent {
    id: i64,
    #[serde(default)]
    source: String,
    #[serde(default)]
    op: String,
    #[serde(default)]
    class: String,
    #[serde(default)]
    pk: String,
    #[serde(default)]
    ts: String,
    #[serde(default)]
    serial: Option<i64>,
    #[serde(default)]
    trivial: bool,
}

/// Background loop spawned once from `Inner::start_tasks`.
pub(crate) async fn run(inner: Arc<Inner>) {
    let client = reqwest::Client::builder()
        .user_agent(concat!("xbgpmon/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let base = inner.cfg.irrd3_url.trim_end_matches('/').to_string();
    let interval = Duration::from_secs(inner.cfg.irr_poll_secs.max(10));
    loop {
        if let Err(e) = poll_once(&inner, &client, &base).await {
            warn!("irr watch poll failed: {e:#}");
        }
        tokio::time::sleep(interval).await;
    }
}

async fn poll_once(
    inner: &Arc<Inner>,
    client: &reqwest::Client,
    base: &str,
) -> anyhow::Result<()> {
    // Fast path: nothing to match against. We still advance the cursor
    // cheaply (latest_id only) so enabling an irr watch later doesn't
    // replay history.
    let irr_watch_ids: Vec<i64> = inner
        .watches
        .iter()
        .filter(|w| {
            let w = w.value();
            w.enabled && w.monitors.irr
        })
        .map(|w| w.key().to_owned())
        .collect();

    let cursor = inner
        .store
        .kv_get(CURSOR_KEY)?
        .and_then(|s| s.parse::<i64>().ok());

    let Some(mut since) = cursor else {
        // First ever poll: snap cursor to head, alert nothing.
        if let Some(head) = fetch_head(client, base).await? {
            inner.store.kv_set(CURSOR_KEY, &head.to_string())?;
            info!("irr watch: cursor initialized at {head}");
        }
        return Ok(());
    };

    if irr_watch_ids.is_empty() {
        // No irr watches: keep the cursor fresh with a minimal request
        // so a later-enabled watch only sees new events.
        if let Some(head) = fetch_head(client, base).await? {
            if head > since {
                inner.store.kv_set(CURSOR_KEY, &head.to_string())?;
            }
        }
        return Ok(());
    }

    let engine = Engine {
        inner: Arc::clone(inner),
    };
    let mut processed = 0usize;
    let mut raised = 0usize;
    let mut capped = false;

    'pages: for _ in 0..16 {
        let page = fetch_page(client, base, since, PAGE).await?;
        if page.events.is_empty() {
            break;
        }
        for ev in &page.events {
            if processed >= MAX_EVENTS_PER_POLL {
                capped = true;
                break 'pages;
            }
            since = ev.id.max(since);
            processed += 1;
            if ev.trivial || !matches!(ev.class.as_str(), "route" | "route6") {
                continue;
            }
            let Some((pfx, asn)) = parse_route_pk(&ev.pk) else {
                continue;
            };
            let matching = inner.trie.read().await.covering(&pfx);
            if matching.is_empty() {
                continue;
            }
            // One detail fetch per event, shared by every matching
            // watch (previously each watch triggered its own request
            // and a fresh HTTP client).
            let detail = event_detail(client, base, ev).await;
            for wid in matching {
                if raised >= MAX_ALERTS_PER_POLL {
                    capped = true;
                    break 'pages;
                }
                let Some(alert) = build_alert(inner, ev, &pfx, asn, wid, &detail) else {
                    continue;
                };
                engine.raise(alert).await;
                raised += 1;
            }
        }
        if page.events.len() < PAGE {
            break;
        }
    }

    inner.store.kv_set(CURSOR_KEY, &since.to_string())?;
    if raised > 0 || capped {
        info!(
            "irr watch: processed {processed} events, raised {raised} alert(s){}",
            if capped { " (capped)" } else { "" }
        );
    }
    Ok(())
}

/// Latest journal head without pulling events (`limit=1`).
async fn fetch_head(client: &reqwest::Client, base: &str) -> anyhow::Result<Option<i64>> {
    let url = format!("{base}/api/events?limit=1");
    let page: EventsPage = client.get(&url).send().await?.error_for_status()?.json().await?;
    Ok(page.latest_id)
}

async fn fetch_page(
    client: &reqwest::Client,
    base: &str,
    since: i64,
    limit: usize,
) -> anyhow::Result<EventsPage> {
    let url = format!("{base}/api/events?since_id={since}&limit={limit}");
    let page: EventsPage = client.get(&url).send().await?.error_for_status()?.json().await?;
    Ok(page)
}

/// route/route6 pk format: "<prefix>AS<asn>" (e.g. "1.2.3.0/24AS13335").
fn parse_route_pk(pk: &str) -> Option<(Prefix, Option<u32>)> {
    let (pfx_s, asn_s) = pk.rsplit_once("AS")?;
    let pfx = Prefix::parse(pfx_s.trim())?;
    let asn = asn_s.trim().parse::<u32>().ok();
    Some((pfx, asn))
}

fn op_word(op: &str) -> &'static str {
    match op {
        "A" => "added",
        "M" => "modified",
        "D" => "deleted",
        _ => "changed",
    }
}

/// Build the alert `detail` object for one journal event: journal
/// metadata plus the before/after object text fetched once per event
/// (best-effort; failures yield a slimmer detail).
async fn event_detail(
    client: &reqwest::Client,
    base: &str,
    ev: &IrrEvent,
) -> serde_json::Value {
    let mut detail = serde_json::json!({
        "source": ev.source,
        "op": ev.op,
        "class": ev.class,
        "pk": ev.pk,
        "serial": ev.serial,
        "ts": ev.ts,
        "journal_id": ev.id,
    });
    if let Some(obj) = fetch_event_detail(client, base, ev.id).await {
        detail["before"] = serde_json::Value::String(truncate(&obj.before, 1500));
        detail["after"] = serde_json::Value::String(truncate(&obj.after, 1500));
        if let Some(ch) = obj.changed_attrs {
            detail["changed_attrs"] = ch;
        }
    }
    detail
}

/// Build an alert for one journal event against one watch, reusing
/// the shared `detail` object built by `event_detail`.
fn build_alert(
    inner: &Arc<Inner>,
    ev: &IrrEvent,
    pfx: &Prefix,
    asn: Option<u32>,
    wid: i64,
    detail: &serde_json::Value,
) -> Option<Alert> {
    let w = inner.watches.get(&wid)?;
    let w = w.value();
    if !w.enabled || !w.monitors.irr {
        return None;
    }
    let group = w.group.clone();

    let now = chrono::Utc::now().to_rfc3339();
    Some(Alert {
        id: 0,
        kind: "irr".into(),
        severity: Severity::Low,
        state: AlertState::Open,
        watch_id: Some(wid),
        prefix: Some(pfx.text()),
        asn,
        summary: format!(
            "IRR {} {} in {}: {}",
            ev.class,
            op_word(&ev.op),
            ev.source,
            ev.pk
        ),
        detail: detail.clone(),
        group,
        dedup_key: format!("irr:{}:{}:{}", wid, ev.source, ev.id),
        first_seen: now.clone(),
        last_seen: now,
        count: 1,
        acked_by: None,
        acked_at: None,
        silenced_until: None,
    })
}

#[derive(Debug, Deserialize)]
struct EventDetail {
    #[serde(default)]
    before: String,
    #[serde(default)]
    after: String,
    changed_attrs: Option<serde_json::Value>,
}

/// GET /api/events/{id} for the object text around the change.
/// Best-effort: failures just yield a slimmer alert. `before`/`after`
/// are null on add/delete so they deserialize as Option.
async fn fetch_event_detail(
    client: &reqwest::Client,
    base: &str,
    id: i64,
) -> Option<EventDetail> {
    #[derive(Deserialize)]
    struct Wrap {
        #[serde(default)]
        before: Option<String>,
        #[serde(default)]
        after: Option<String>,
        changed_attrs: Option<serde_json::Value>,
    }
    let w: Wrap = client
        .get(format!("{base}/api/events/{id}"))
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json()
        .await
        .ok()?;
    Some(EventDetail {
        before: w.before.unwrap_or_default(),
        after: w.after.unwrap_or_default(),
        changed_attrs: w.changed_attrs,
    })
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push_str("\n... (truncated)");
        out
    }
}
