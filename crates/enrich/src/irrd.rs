//! IRRd3 HTTP API client (https://irrd3.net and compatible instances).
//!
//! Wraps the public JSON API with a small TTL cache. All methods are
//! advisory/enrichment -- callers must tolerate `None` on upstream
//! failure. Endpoints used:
//!   GET /api/rov?prefix=&asn=        -> RPKI validation state
//!   GET /api/route?prefix=           -> covering IRR route objects
//!   GET /api/bgp/prefix?prefix=      -> observed paths per collector
//!   GET /api/bgp/asn?asn=            -> prefixes an ASN announces
//!   GET /api/bgp/origins?prefix=     -> observed origins for prefix
//!   GET /api/roas?asn=               -> ROAs authored by an ASN
//!   GET /api/trust?src=&pk=&class=   -> object corroboration score
//!   GET /v1/whois?q=                 -> RPSL objects (IRRD + RIPE !)
//!   GET /api/member-of/{target}      -> reverse set membership
//!   GET /api/set-expansion?name=     -> AS-SET expansion tree

use serde_json::Value;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tracing::debug;

#[derive(Debug, Clone)]
pub struct CacheEntry {
    pub at: Instant,
    pub ttl: Duration,
    pub value: Value,
}

/// Simple TTL cache keyed by arbitrary string.
#[derive(Debug, Default)]
pub struct TtlCache {
    inner: Mutex<std::collections::HashMap<String, CacheEntry>>,
}

impl TtlCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn get(&self, key: &str, ttl: Duration) -> Option<Value> {
        let g = self.inner.lock().await;
        let e = g.get(key)?;
        if e.at.elapsed() < ttl {
            Some(e.value.clone())
        } else {
            None
        }
    }

    pub async fn put(&self, key: &str, value: Value, ttl: Duration) {
        let mut g = self.inner.lock().await;
        // Opportunistic sweep: while the map is large, drop entries
        // past their own TTL every 256 inserts so expired lookups
        // don't accumulate forever.
        if g.len() > 2048 && g.len() % 256 == 0 {
            g.retain(|_, e| e.at.elapsed() < e.ttl);
        }
        g.insert(
            key.to_string(),
            CacheEntry { at: Instant::now(), ttl, value },
        );
    }
}

#[derive(Debug, Clone)]
pub struct IrrdClient {
    pub base: String,
    client: reqwest::Client,
    cache: Arc<TtlCache>,
}

/// RPKI validation result as reported by /api/rov.
#[derive(Debug, Clone)]
pub struct RovInfo {
    pub state: String,
    pub vrps: Vec<Value>,
}

/// Covering IRR route object row from /api/route.
#[derive(Debug, Clone)]
pub struct RouteObj {
    pub class: String,
    pub pk: String,
    pub source: String,
    pub prefix: String,
    pub origin_asn: Option<u32>,
}

impl IrrdClient {
    pub fn new(base: &str) -> anyhow::Result<Self> {
        let client = reqwest::Client::builder()
            .user_agent(concat!("xbgpmon/", env!("CARGO_PKG_VERSION"), " (+https://github.com/XodoTechnology/xBGPMon)"))
            .timeout(Duration::from_secs(20))
            .build()?;
        Ok(Self {
            base: base.trim_end_matches('/').to_string(),
            client,
            cache: Arc::new(TtlCache::new()),
        })
    }

    async fn get(&self, path: &str, cache_key: &str, ttl: Duration) -> Option<Value> {
        if let Some(v) = self.cache.get(cache_key, ttl).await {
            return Some(v);
        }
        let url = format!("{}{}", self.base, path);
        let v = match self.client.get(&url).send().await {
            Ok(r) => match r.error_for_status() {
                Ok(r) => match r.json::<Value>().await {
                    Ok(v) => v,
                    Err(e) => {
                        debug!("irrd {} json error: {}", path, e);
                        return None;
                    }
                },
                Err(e) => {
                    debug!("irrd {} http error: {}", path, e);
                    return None;
                }
            },
            Err(e) => {
                debug!("irrd {} request error: {}", path, e);
                return None;
            }
        };
        self.cache.put(cache_key, v.clone(), ttl).await;
        Some(v)
    }

    /// /api/rov?prefix=&asn= -- local-first RPKI validation.
    pub async fn rov(&self, prefix: &str, asn: u32) -> Option<RovInfo> {
        let key = format!("rov:{}:{}", prefix, asn);
        let v = self
            .get(
                &format!("/api/rov?prefix={}&asn={}", urlencoding(prefix), asn),
                &key,
                Duration::from_secs(300),
            )
            .await?;
        Some(RovInfo {
            state: v.get("state").and_then(|s| s.as_str()).unwrap_or("unknown").to_string(),
            vrps: v.get("vrps").and_then(|x| x.as_array()).cloned().unwrap_or_default(),
        })
    }

    /// /api/route?prefix= -- covering route/route6 objects.
    pub async fn route_covering(&self, prefix: &str) -> Option<Vec<RouteObj>> {
        let key = format!("route:{}", prefix);
        let v = self
            .get(&format!("/api/route?prefix={}", urlencoding(prefix)), &key, Duration::from_secs(600))
            .await?;
        let rows = v.get("routes").and_then(|r| r.as_array())?;
        Some(
            rows.iter()
                .map(|r| RouteObj {
                    class: r.get("class").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    pk: r.get("pk").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    source: r.get("source").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    prefix: r.get("prefix").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    origin_asn: r
                        .get("origin_asn")
                        .and_then(|x| x.as_u64())
                        .map(|n| n as u32),
                })
                .collect(),
        )
    }

    /// /api/bgp/prefix?prefix= -- observed paths per collector.
    pub async fn bgp_prefix(&self, prefix: &str) -> Option<Value> {
        let key = format!("bgpp:{}", prefix);
        self.get(&format!("/api/bgp/prefix?prefix={}", urlencoding(prefix)), &key, Duration::from_secs(600))
            .await
    }

    /// /api/bgp/asn?asn= -- prefixes an ASN is observed announcing.
    pub async fn bgp_asn(&self, asn: u32) -> Option<Value> {
        let key = format!("bgpa:{}", asn);
        self.get(&format!("/api/bgp/asn?asn={}", asn), &key, Duration::from_secs(600))
            .await
    }

    /// /api/bgp/origins?prefix= -- observed origin ASNs.
    pub async fn bgp_origins(&self, prefix: &str) -> Option<Value> {
        let key = format!("bgpo:{}", prefix);
        self.get(
            &format!("/api/bgp/origins?prefix={}", urlencoding(prefix)),
            &key,
            Duration::from_secs(600),
        )
        .await
    }

    /// /api/roas?asn= -- ROAs authored by an ASN (raw JSON).
    pub async fn roas(&self, asn: u32) -> Option<Value> {
        let key = format!("roas:{}", asn);
        self.get(&format!("/api/roas?asn={}", asn), &key, Duration::from_secs(900))
            .await
    }

    /// /api/trust?src=&pk=&class= -- corroboration score.
    pub async fn trust(&self, src: &str, pk: &str, class: &str) -> Option<Value> {
        let key = format!("trust:{}:{}:{}", src, pk, class);
        self.get(
            &format!("/api/trust?src={}&pk={}&class={}", urlencoding(src), urlencoding(pk), urlencoding(class)),
            &key,
            Duration::from_secs(3600),
        )
        .await
    }

    /// /v1/whois?q= -- RPSL lookup; returns concatenated object text.
    pub async fn whois(&self, q: &str) -> Option<String> {
        let key = format!("whois:{}", q);
        if let Some(v) = self.cache.get(&key, Duration::from_secs(900)).await {
            return v.as_str().map(String::from);
        }
        let url = format!("{}/v1/whois?q={}", self.base, urlencoding(q));
        let text = self
            .client
            .get(&url)
            .send()
            .await
            .ok()?
            .error_for_status()
            .ok()?
            .text()
            .await
            .ok()?;
        self.cache
            .put(&key, Value::String(text.clone()), Duration::from_secs(900))
            .await;
        Some(text)
    }

    /// /api/member-of?target= -- reverse set membership. The public
    /// API takes the target as a query param; the path form 404s.
    pub async fn member_of(&self, target: &str) -> Option<Value> {
        let key = format!("memberof:{}", target);
        self.get(
            &format!("/api/member-of?target={}", urlencoding(target)),
            &key,
            Duration::from_secs(900),
        )
        .await
    }

    /// /api/set-expansion?name= -- expand an AS-SET (bounded upstream).
    pub async fn set_expansion(&self, name: &str) -> Option<Value> {
        let key = format!("setexp:{}", name);
        self.get(
            &format!("/api/set-expansion?name={}", urlencoding(name)),
            &key,
            Duration::from_secs(1800),
        )
        .await
    }
}

/// Minimal percent-encoding for query values (RFC 3986 unreserved kept).
fn urlencoding(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}
