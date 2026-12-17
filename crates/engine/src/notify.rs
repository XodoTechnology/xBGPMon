//! Outbound webhook notifications for alerts.
//!
//! Each enabled `Notifier` row gets an HTTP POST when an alert opens,
//! re-notifies, or resolves (subject to its `min_severity` floor).
//! Payload formats: `json` (full envelope), `slack`/`discord`
//! (chat-webhook compatible), `telegram` (Bot API sendMessage; url is
//! the bot endpoint e.g. https://api.telegram.org/bot<TOKEN>, chat_id
//! comes from config), `text` (plain summary). When `secret`
//! is set the body is signed: `X-Xbgpmon-Signature: sha256=<hmac>`
//! over "<unix_ts>.<body>" with `X-Xbgpmon-Timestamp` (irrdb3-style).

use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::sync::Arc;
use xbgpmon_core::{Alert, Notifier};
use xbgpmon_store::Store;

/// What happened to the alert -- drives `event` in json payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyEvent {
    Open,
    Renotify,
    Resolved,
}

impl NotifyEvent {
    fn as_str(&self) -> &'static str {
        match self {
            NotifyEvent::Open => "alert.open",
            NotifyEvent::Renotify => "alert.renotify",
            NotifyEvent::Resolved => "alert.resolved",
        }
    }
}

/// Retry backoff (seconds) for failed webhook deliveries, indexed by
/// attempt count. After the last entry the delivery is dead-lettered.
/// Mirrors irrdb3's webhook_queue schedule (shorter tail for a
/// monitoring tool where stale alerts matter less).
const RETRY_BACKOFF: [i64; 7] = [30, 120, 600, 1800, 7200, 21600, 86400];

/// Loaded notifier set + shared HTTP client + delivery queue store.
/// Cheap to clone the client; the notifier list itself is swapped
/// atomically by the engine's reload tick.
#[derive(Clone)]
pub struct NotifierHub {
    pub client: reqwest::Client,
    pub list: std::sync::Arc<tokio::sync::RwLock<Vec<Notifier>>>,
    pub store: Arc<Store>,
}

impl NotifierHub {
    pub fn new(store: Arc<Store>) -> Self {
        Self {
            client: reqwest::Client::builder()
                .user_agent(concat!("xbgpmon/", env!("CARGO_PKG_VERSION")))
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            list: std::sync::Arc::new(tokio::sync::RwLock::new(Vec::new())),
            store,
        }
    }

    /// Fire-and-forget dispatch to every matching notifier. Never
    /// blocks the caller: each POST runs on its own task. Failed
    /// deliveries are queued in SQLite for `drain_queue` retries.
    pub fn dispatch(&self, alert: &Alert, ev: NotifyEvent) {
        let client = self.client.clone();
        let list = self.list.clone();
        let store = self.store.clone();
        let alert = alert.clone();
        tokio::spawn(async move {
            let notifiers = list.read().await.clone();
            for n in notifiers.into_iter().filter(|n| {
                if !n.enabled || alert.severity.rank() < n.min_severity.rank() {
                    return false;
                }
                // group routing: empty list = all groups; otherwise the
                // alert's group must be listed.
                n.groups.is_empty()
                    || alert
                        .group
                        .as_ref()
                        .map(|g| n.groups.iter().any(|x| x == g))
                        .unwrap_or(false)
            }) {
                let client = client.clone();
                let store = store.clone();
                let alert = alert.clone();
                tokio::spawn(async move {
                    let (body, ct) = match payload(&n, &alert, ev) {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::warn!("notifier '{}': payload: {e:#}", n.name);
                            return;
                        }
                    };
                    if let Err(e) = deliver(&client, &n, &body, ct).await {
                        tracing::warn!("notifier '{}': {e:#}", n.name);
                        if n.id > 0 {
                            if let Err(qe) = store.enqueue_webhook(
                                n.id,
                                &body,
                                ct,
                                RETRY_BACKOFF[0],
                            ) {
                                tracing::warn!("notifier '{}': queue failed: {qe}", n.name);
                            }
                        }
                    }
                });
            }
        });
    }

    /// Retry queued deliveries whose next_attempt has passed.
    /// Returns the number delivered this pass. Called on the engine
    /// ticker; deliveries run with bounded concurrency so a batch of
    /// dead endpoints can't stall the ticker for minutes.
    pub async fn drain_queue(&self) -> usize {
        let now = chrono::Utc::now().timestamp();
        let due = match self.store.due_webhooks(now, 50) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("webhook queue read failed: {e}");
                return 0;
            }
        };
        let mut delivered = 0usize;
        for chunk in due.chunks(8) {
            let mut handles = Vec::with_capacity(chunk.len());
            for d in chunk {
                let hub = self.clone();
                let d = d.clone();
                handles.push(tokio::spawn(async move { hub.deliver_one(d).await }));
            }
            for h in handles {
                if h.await.unwrap_or(false) {
                    delivered += 1;
                }
            }
        }
        delivered
    }

    /// Deliver one queued webhook, updating its row on success or
    /// scheduling the next retry. Returns true when delivered.
    async fn deliver_one(&self, d: xbgpmon_store::WebhookDelivery) -> bool {
        // Re-read the notifier: url/secret/enabled may have changed
        // since enqueue. Missing or disabled -> drop the delivery.
        let n = match self.store.get_notifier(d.notifier_id) {
            Ok(Some(n)) if n.enabled => n,
            _ => {
                let _ = self.store.webhook_delivered(d.id);
                return false;
            }
        };
        let now = chrono::Utc::now().timestamp();
        match deliver(&self.client, &n, &d.body, &d.content_type).await {
            Ok(()) => {
                let _ = self.store.webhook_delivered(d.id);
                true
            }
            Err(e) => {
                let attempts = d.attempts + 1;
                let dead = attempts as usize > RETRY_BACKOFF.len();
                let next = if dead {
                    now
                } else {
                    now + RETRY_BACKOFF[(attempts - 1) as usize]
                };
                if dead {
                    tracing::warn!(
                        "webhook #{id} to notifier {nid} dead-lettered after {attempts} attempts: {e}",
                        id = d.id,
                        nid = d.notifier_id
                    );
                }
                let _ = self.store.webhook_retry(
                    d.id,
                    attempts,
                    next,
                    &e.to_string(),
                    dead,
                );
                false
            }
        }
    }

    /// Replace the active notifier list (engine reload tick).
    pub async fn reload(&self, list: Vec<Notifier>) {
        *self.list.write().await = list;
    }
}

/// POST an already-rendered payload with fresh HMAC headers.
/// Telegram notifiers post to "<bot url>/sendMessage" instead.
async fn deliver(
    client: &reqwest::Client,
    n: &Notifier,
    body: &str,
    content_type: &str,
) -> anyhow::Result<()> {
    let url = if n.format == "telegram" {
        format!("{}/sendMessage", n.url.trim_end_matches('/'))
    } else {
        n.url.clone()
    };
    let mut req = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, content_type)
        .body(body.to_string());
    if let Some(secret) = n.secret.as_deref().filter(|s| !s.is_empty()) {
        let ts = chrono::Utc::now().timestamp().to_string();
        let sig = sign(secret, &format!("{ts}.{body}"));
        req = req
            .header("X-Xbgpmon-Timestamp", ts)
            .header("X-Xbgpmon-Signature", format!("sha256={sig}"));
    }
    let resp = req.send().await?;
    if !resp.status().is_success() {
        anyhow::bail!("HTTP {}", resp.status());
    }
    Ok(())
}

fn payload(
    n: &Notifier,
    alert: &Alert,
    ev: NotifyEvent,
) -> anyhow::Result<(String, &'static str)> {
    let text = render_text(n, alert, ev);
    Ok(match n.format.as_str() {
        "slack" => (
            serde_json::json!({ "text": text }).to_string(),
            "application/json",
        ),
        "discord" => (
            serde_json::json!({ "content": text }).to_string(),
            "application/json",
        ),
        "telegram" => {
            // chat_id may be a string ("@channel" or "-100...") or a
            // bare number depending on how the user copied it.
            let chat_id = match n.config.get("chat_id") {
                Some(serde_json::Value::String(s)) => s.clone(),
                Some(serde_json::Value::Number(v)) => v.to_string(),
                _ => {
                    return Err(anyhow::anyhow!(
                        "telegram notifier missing config.chat_id"
                    ))
                }
            };
            // Bot API caps messages at 4096 chars; summaries are one
            // line so this is just a safety bound.
            let text: String = text.chars().take(4000).collect();
            // Numeric ids go out as numbers, @channel/-100... as strings.
            let chat = chat_id
                .parse::<i64>()
                .map(serde_json::Value::from)
                .unwrap_or_else(|_| serde_json::Value::from(chat_id));
            (
                serde_json::json!({
                    "chat_id": chat,
                    "text": text,
                    "disable_webpage_preview": true,
                })
                .to_string(),
                "application/json",
            )
        }
        "text" => (format!("{text}\n"), "text/plain"),
        _ => (
            serde_json::json!({
                "event": ev.as_str(),
                "alert": alert,
            })
            .to_string(),
            "application/json",
        ),
    })
}

/// Text body for chat-style formats. `config.template` (when set)
/// overrides the default one-liner; supports {var} placeholders.
fn render_text(n: &Notifier, alert: &Alert, ev: NotifyEvent) -> String {
    if let Some(t) = n.config.get("template").and_then(|v| v.as_str()) {
        if !t.trim().is_empty() {
            return substitute(t, alert, ev);
        }
    }
    summary_line(alert, ev)
}

/// {var} substitution for notifier templates. Unknown placeholders
/// are left untouched so typos stay visible.
fn substitute(tpl: &str, alert: &Alert, ev: NotifyEvent) -> String {
    let state = match ev {
        NotifyEvent::Resolved => "resolved".to_string(),
        _ => format!("{:?}", alert.state).to_lowercase(),
    };
    let vars: [(&str, String); 12] = [
        ("severity", alert.severity.as_str().to_string()),
        ("kind", alert.kind.clone()),
        ("state", state),
        ("event", ev.as_str().to_string()),
        ("prefix", alert.prefix.clone().unwrap_or_default()),
        ("asn", alert.asn.map(|a| format!("AS{a}")).unwrap_or_default()),
        ("summary", alert.summary.clone()),
        ("count", alert.count.to_string()),
        ("group", alert.group.clone().unwrap_or_default()),
        ("dedup_key", alert.dedup_key.clone()),
        ("first_seen", alert.first_seen.clone()),
        ("last_seen", alert.last_seen.clone()),
    ];
    let mut out = tpl.to_string();
    for (k, v) in vars {
        out = out.replace(&format!("{{{k}}}"), &v);
    }
    out
}

fn summary_line(alert: &Alert, ev: NotifyEvent) -> String {
    let state = match ev {
        NotifyEvent::Resolved => "resolved".to_string(),
        _ => format!("{:?}", alert.state).to_lowercase(),
    };
    let where_ = alert
        .prefix
        .as_deref()
        .map(|p| format!(" {p}"))
        .unwrap_or_default();
    let asn = alert
        .asn
        .map(|a| format!(" AS{a}"))
        .unwrap_or_default();
    format!(
        "[xbgpmon] {} {} {}{}{}: {}",
        alert.severity.as_str().to_uppercase(),
        alert.kind,
        state,
        where_,
        asn,
        alert.summary
    )
}

fn sign(secret: &str, msg: &str) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac any key size");
    mac.update(msg.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn alert() -> Alert {
        Alert {
            id: 7,
            kind: "hijack".into(),
            severity: xbgpmon_core::Severity::High,
            state: xbgpmon_core::AlertState::Open,
            watch_id: Some(1),
            prefix: Some("1.1.1.0/24".into()),
            asn: Some(13335),
            summary: "unexpected origin".into(),
            detail: json!({}),
            group: Some("default".into()),
            dedup_key: "hijack:1".into(),
            first_seen: "2026-01-01T00:00:00Z".into(),
            last_seen: "2026-01-01T00:00:00Z".into(),
            count: 1,
            acked_by: None,
            acked_at: None,
            silenced_until: None,
        }
    }

    fn notifier(fmt: &str) -> Notifier {
        Notifier {
            id: 1,
            name: "t".into(),
            url: "http://127.0.0.1:9/".into(),
            secret: None,
            format: fmt.into(),
            min_severity: xbgpmon_core::Severity::Info,
            groups: Vec::new(),
            config: serde_json::json!({}),
            enabled: true,
            created_at: String::new(),
        }
    }

    #[test]
    fn payload_formats() {
        let a = alert();
        let (body, ct) = payload(&notifier("json"), &a, NotifyEvent::Open).unwrap();
        assert_eq!(ct, "application/json");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["event"], "alert.open");
        assert_eq!(v["alert"]["kind"], "hijack");

        let (body, _) = payload(&notifier("slack"), &a, NotifyEvent::Open).unwrap();
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(v["text"].as_str().unwrap().contains("1.1.1.0/24"));

        let (body, _) = payload(&notifier("discord"), &a, NotifyEvent::Resolved).unwrap();
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(v["content"].as_str().unwrap().contains("resolved"));

        let (body, ct) = payload(&notifier("text"), &a, NotifyEvent::Renotify).unwrap();
        assert_eq!(ct, "text/plain");
        assert!(body.contains("HIGH"));
    }

    #[test]
    fn hmac_sign() {
        // RFC 4231-ish sanity: deterministic + correct length
        let s1 = sign("secret", "1700000000.{}");
        let s2 = sign("secret", "1700000000.{}");
        assert_eq!(s1, s2);
        assert_eq!(s1.len(), 64);
        assert_ne!(s1, sign("other", "1700000000.{}"));
    }
}
