//! Core data model for xBGPMon: prefixes, AS paths, BGP events,
//! watches, monitor configuration and alerts.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use xbgpmon_pfx as pfx;

/// Compact, hashable prefix key. `start` is the masked 16-byte form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Prefix {
    pub afi: u8,
    pub len: u8,
    pub start: [u8; 16],
}

impl Prefix {
    pub fn new(afi: u8, len: u8, start: [u8; 16]) -> Self {
        Self { afi, len, start }
    }

    pub fn parse(text: &str) -> Option<Self> {
        let r = pfx::range(text)?;
        Some(Self {
            afi: r.afi,
            len: r.len,
            start: r.start,
        })
    }

    pub fn text(&self) -> String {
        pfx::text(&self.start, self.afi, self.len)
    }

    pub fn bits(&self) -> u8 {
        if self.afi == 4 { 32 } else { 128 }
    }

    /// True if `self` covers `other` (same AFI, shorter-or-equal len,
    /// matching high bits).
    pub fn covers(&self, other: &Prefix) -> bool {
        if self.afi != other.afi || self.len > other.len {
            return false;
        }
        let bits = self.bits();
        let m = pfx::mask(&other.start, self.len, bits);
        m == self.start
    }

    /// The ancestor of `self` at length `len` (len <= self.len).
    pub fn ancestor(&self, len: u8) -> Prefix {
        let bits = self.bits();
        let s = pfx::mask(&self.start, len.min(self.len), bits);
        Prefix { afi: self.afi, len: len.min(self.len), start: s }
    }

    /// True when `self` is a strict more-specific of `other`.
    pub fn more_specific_of(&self, other: &Prefix) -> bool {
        self.len > other.len && other.covers(self)
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text())
    }
}

impl FromStr for Prefix {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or(())
    }
}

/// Ordered AS path (AS_SEQUENCE members only; confederations and
/// AS_SETs are stripped at ingest).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsPath(pub Vec<u32>);

impl AsPath {
    pub fn new(v: Vec<u32>) -> Self {
        Self(v)
    }

    pub fn origin(&self) -> Option<u32> {
        self.0.last().copied()
    }

    pub fn first(&self) -> Option<u32> {
        self.0.first().copied()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, asn: u32) -> bool {
        self.0.contains(&asn)
    }

    /// Path with the origin AS removed (for upstream-side checks).
    pub fn without_origin(&self) -> &[u32] {
        if self.0.is_empty() { &[] } else { &self.0[..self.0.len() - 1] }
    }

    /// Path with the leftmost (upstream-most) AS removed.
    pub fn without_first(&self) -> &[u32] {
        if self.0.is_empty() { &[] } else { &self.0[1..] }
    }

    /// Serialize to the "123 456 789" RIS-style string.
    pub fn to_space_string(&self) -> String {
        self.0.iter().map(u32::to_string).collect::<Vec<_>>().join(" ")
    }

    /// Parse a RIS path string ("13335 3356 1299") or a leading-
    /// space-separated list. Returns None on bad tokens.
    pub fn parse_space(s: &str) -> Option<Self> {
        let mut out = Vec::new();
        for tok in s.split_whitespace() {
            out.push(tok.parse::<u32>().ok()?);
        }
        Some(Self(out))
    }
}

impl fmt::Display for AsPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_space_string())
    }
}

/// Normalized BGP event produced by every connector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BgpEvent {
    /// "announce" or "withdraw"
    pub kind: EventKind,
    /// Logical source name ("ris", "rv", "irrd3", ...)
    pub source: String,
    /// RIS collector id when known ("rrc00")
    pub collector: Option<String>,
    /// Peer router id / ip as reported by the source
    pub peer: Option<String>,
    pub peer_asn: Option<u32>,
    pub prefix: Prefix,
    /// Empty for withdrawals.
    pub path: AsPath,
    /// Rightmost AS_SEQUENCE member == origin; mirrors path.origin().
    pub origin: Option<u32>,
    /// Next-hop address when announced.
    pub next_hop: Option<IpAddr>,
    /// BGP communities (numeric "asn:val" strings preserved verbatim).
    pub communities: Vec<String>,
    /// Source-reported timestamp (unix seconds).
    pub ts: i64,
    /// True when the source flagged this as RIS beacon traffic.
    pub possible_ris: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventKind {
    Announce,
    Withdraw,
}

/// A monitored prefix entry (the thing users CRUD in the UI).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Watch {
    pub id: i64,
    /// Canonical "a.b.c.d/n" text.
    pub prefix: String,
    /// Parsed form (kept in sync with `prefix`).
    #[serde(skip)]
    pub pfx: Option<Prefix>,
    /// ASN allowed to originate this prefix (None = any origin is
    /// "expected" for hijack purposes; still monitored for visibility).
    pub asn: Option<u32>,
    /// Human label / notes.
    pub label: Option<String>,
    /// User group for routing alerts (matches bgpalerter groups).
    pub group: Option<String>,
    /// Per-kind enable flags.
    pub monitors: WatchMonitors,
    pub enabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WatchMonitors {
    pub hijack: bool,
    pub visibility: bool,
    pub newprefix: bool,
    pub rpki: bool,
    pub path_neighbors: bool,
    /// MOAS: alert when a watched prefix shows >=2 qualifying origins.
    #[serde(default)]
    pub moas: bool,
    /// IRR journal watch: alert on route/route6 object changes under
    /// this watch (polled from the IRRd3 /api/events feed).
    #[serde(default)]
    pub irr: bool,
    /// ASPA path validation (RFC 9230): alert when an AS in the path
    /// has an ASPA object and its upstream neighbor is not a declared
    /// provider.
    #[serde(default)]
    pub aspa: bool,
    /// Custom AS-path regex (monitorPath equivalent).
    pub path_match: Option<String>,
}

impl Default for WatchMonitors {
    fn default() -> Self {
        Self {
            hijack: true,
            visibility: true,
            newprefix: false,
            rpki: true,
            path_neighbors: false,
            moas: false,
            irr: false,
            aspa: false,
            path_match: None,
        }
    }
}

/// A configured monitor instance (kind + params + channel routing).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorInstance {
    pub id: i64,
    pub name: String,
    pub kind: String,
    /// Alert channel this monitor emits to ("default", "noc", ...).
    pub channel: String,
    pub enabled: bool,
    /// Kind-specific parameters (thresholds, intervals, toggles).
    pub params: serde_json::Value,
    pub created_at: String,
    pub updated_at: String,
}

/// Alert severities, ordered low->high for display sorting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// Ordering rank for threshold comparisons (higher = more severe).
    pub fn rank(&self) -> u8 {
        match self {
            Severity::Info => 0,
            Severity::Low => 1,
            Severity::Medium => 2,
            Severity::High => 3,
            Severity::Critical => 4,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "info" => Severity::Info,
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => return None,
        })
    }
}

/// Alert lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertState {
    /// Newly fired, not yet seen by anyone.
    Open,
    /// A human acknowledged it.
    Acked,
    /// Automatically silenced for a period.
    Silenced,
    /// Condition cleared / manually resolved.
    Resolved,
}

/// A fired alert. `dedup_key` groups repeats of the same condition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub id: i64,
    /// Monitor kind that fired ("hijack", "visibility", "newprefix",
    /// "rpki", "roa", "path", "misconfiguration", ...).
    pub kind: String,
    pub severity: Severity,
    pub state: AlertState,
    /// Watch id when the alert is tied to a monitored prefix.
    pub watch_id: Option<i64>,
    pub prefix: Option<String>,
    pub asn: Option<u32>,
    /// One-line human summary.
    pub summary: String,
    /// Structured detail (paths, peers, vrps, ...).
    pub detail: serde_json::Value,
    /// Group routing key (matches watch.group / monitor channel).
    pub group: Option<String>,
    /// Stable key for dedup/fade-off: same condition -> same key.
    pub dedup_key: String,
    pub first_seen: String,
    pub last_seen: String,
    /// How many times this condition re-fired inside the window.
    pub count: u32,
    /// Optional assignee / ack note.
    pub acked_by: Option<String>,
    pub acked_at: Option<String>,
    /// Silence-until timestamp (RFC3339) when state==Silenced.
    pub silenced_until: Option<String>,
}

/// Live stats snapshot for dashboards / status API.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EngineStats {
    pub updates_per_sec: f64,
    pub announces_per_sec: f64,
    pub withdrawals_per_sec: f64,
    /// Lifetime event totals since engine start.
    pub updates_total: u64,
    pub announces_total: u64,
    pub withdrawals_total: u64,
    /// Events observed in the trailing ~60s window (per-second
    /// rates are meaningless on quiet feeds).
    pub updates_last_min: u64,
    pub announces_last_min: u64,
    pub withdrawals_last_min: u64,
    /// Timestamp of the most recent BGP event (any source).
    pub last_event_at: Option<String>,
    pub prefixes_tracked: usize,
    pub watches: usize,
    pub alerts_open: usize,
    pub alerts_total: usize,
    pub sources: Vec<SourceStatus>,
    pub started_at: Option<String>,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceStatus {
    pub name: String,
    pub kind: String,
    pub connected: bool,
    pub detail: Option<String>,
    /// Updates received since connect.
    pub updates: u64,
    pub last_update_at: Option<String>,
}

/// An outbound notification endpoint (webhook). `format` selects the
/// payload shape: "json" (raw alert envelope), "slack" ({"text":...}),
/// "discord" ({"content":...}), or "text" (plain summary body).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notifier {
    pub id: i64,
    pub name: String,
    pub url: String,
    /// Optional HMAC secret: sends X-Xbgpmon-Signature: sha256=<hmac>
    /// over "<unix_ts>.<body>" plus X-Xbgpmon-Timestamp.
    pub secret: Option<String>,
    /// json | slack | discord | telegram | text
    pub format: String,
    /// Minimum severity that triggers this notifier.
    pub min_severity: Severity,
    /// Alert groups this notifier accepts; empty = all groups.
    #[serde(default)]
    pub groups: Vec<String>,
    /// Format-specific extras as a JSON object. Telegram uses
    /// {"chat_id": "..."}; other formats ignore it.
    #[serde(default)]
    pub config: serde_json::Value,
    pub enabled: bool,
    pub created_at: String,
}

/// Global runtime configuration (file + env overrides).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// HTTP listen address.
    pub bind: String,
    /// SQLite database path (":memory:" allowed for tests).
    pub database: String,
    /// Public base URL of an IRRd3 instance (whois/API/RTR host).
    pub irrd3_url: String,
    /// RTR endpoint host:port for ROA/ASPAs (None = use HTTP API
    /// only). Combined with `rtr_addrs`; duplicates are ignored.
    pub rtr_addr: Option<String>,
    /// Additional RTR endpoints host:port. Each runs its own client
    /// against the shared ROA set; per-source session serials are
    /// tracked separately for restart resume.
    pub rtr_addrs: Vec<String>,
    /// Directory containing the built UI (index.html + assets).
    pub ui_dir: String,
    /// Static admin token used to bootstrap the first user when the
    /// users table is empty (X-Admin-Token header or config).
    pub bootstrap_admin_token: Option<String>,
    /// When true, every /api route except auth/health/metrics
    /// requires a session or API key -- including GETs and the
    /// events WebSocket. Default false keeps reads open.
    pub require_auth: bool,
    /// GitHub "owner/repo" slug used by /api/version to check for
    /// newer releases (cached 1h upstream-side). Empty disables the
    /// update check; the response still reports the running version.
    pub update_repo: Option<String>,
    /// Default alert grouping when a watch has no group.
    pub default_group: String,
    /// How often (seconds) watched prefixes' IRR covering sets are
    /// refreshed for the asn-monitor.
    pub irr_refresh_secs: u64,
    /// How often (seconds) the IRR journal watcher polls /api/events
    /// for route-object changes under `irr` watches.
    pub irr_poll_secs: u64,
    /// How often (seconds) the ROA set + RTR serial is snapshotted to
    /// "{database}.roas" for restart continuity (0 disables).
    pub roa_snapshot_secs: u64,
    /// Notification repeat interval for unresolved alerts (seconds).
    pub notify_interval_secs: i64,
    /// Seconds a source may stay disconnected (or its connector task
    /// dead) before its observed RIB state is expired. Event-driven
    /// feeds only emit on change, so staleness is a property of the
    /// observing source, not individual paths. 0 disables.
    pub source_stale_secs: u64,
    /// Seconds between auto-respawn attempts for connector tasks that
    /// exited or failed to build. Covers crashes the operator didn't
    /// configure for (network blips, upstream restarts). 0 disables.
    pub source_respawn_secs: u64,
    /// CORS allowed origins for browser API access. Empty = no CORS
    /// headers (same-origin only, the secure default). A single "*"
    /// restores the old permissive behavior; otherwise list exact
    /// origins like "https://dash.example.com" (credentials allowed).
    pub cors_origins: Vec<String>,
    /// Require a session/API key on the /api/irrd/* proxy endpoints
    /// even when require_auth=false. They forward to an upstream HTTP
    /// service, so anonymous callers could amplify requests to it and
    /// pollute the client cache.
    pub irrd_proxy_require_auth: bool,
    /// Failed-login throttle: after this many failures for one
    /// (IP, username) pair inside login_window_secs, further attempts
    /// are refused for login_lockout_secs. 0 disables.
    pub login_max_attempts: u32,
    /// Sliding window for login_max_attempts (seconds).
    pub login_window_secs: u64,
    /// Lockout duration once login_max_attempts is exceeded (seconds).
    pub login_lockout_secs: u64,
    /// Emit baseline security headers (CSP, X-Frame-Options,
    /// nosniff, Referrer-Policy) on every response.
    pub security_headers: bool,
    /// Extra response headers "Name" -> "value" applied to every
    /// response after the baseline set, so they can also override it.
    pub custom_headers: BTreeMap<String, String>,
    /// Max prefixes post_snapshot_sweep re-evaluates per snapshot
    /// end; the sweep rotates through the tracked set so large RIBs
    /// are still fully covered over successive snapshots.
    pub post_snapshot_sweep_max: usize,
    /// Fade-off: minimum seconds between repeats of the same dedup key.
    pub fadeoff_secs: i64,
    /// Delete resolved alerts older than this many days (0 keeps all).
    /// Open alerts are never purged.
    pub alert_retention_days: i64,
    /// BGP sources to enable at boot.
    pub sources: Vec<SourceConfig>,
    /// RTR refresh hint is handled inside enrich; keep a clone of the
    /// last known serial here for restart continuity.
    #[serde(default)]
    pub kv: BTreeMap<String, String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8080".into(),
            database: "xbgpmon.db".into(),
            irrd3_url: "https://irrd3.net".into(),
            rtr_addr: Some("irrd3.net:3323".into()),
            rtr_addrs: Vec::new(),
            ui_dir: "ui".into(),
            bootstrap_admin_token: None,
            require_auth: false,
            update_repo: Some("XodoTechnology/xBGPMon".into()),
            default_group: "default".into(),
            irr_refresh_secs: 900,
            irr_poll_secs: 60,
            roa_snapshot_secs: 600,
            notify_interval_secs: 86400,
            source_stale_secs: 900,
            source_respawn_secs: 60,
            cors_origins: Vec::new(),
            irrd_proxy_require_auth: true,
            login_max_attempts: 10,
            login_window_secs: 300,
            login_lockout_secs: 900,
            security_headers: true,
            custom_headers: BTreeMap::new(),
            post_snapshot_sweep_max: 100_000,
            fadeoff_secs: 360,
            alert_retention_days: 30,
            sources: vec![SourceConfig {
                name: "ris".into(),
                kind: "ris_live".into(),
                params: serde_json::json!({
                    "url": "wss://ris-live.ripe.net/v1/ws/",
                    "more_specific": true,
                    "type": "UPDATE",
                    "host": ""
                }),
                enabled: true,
            }],
            kv: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceConfig {
    pub name: String,
    /// "ris_live" | "mrt_dump" | "irrd3_feed" | "bgproutes_live" |
    /// "mrt_updates"
    pub kind: String,
    pub enabled: bool,
    pub params: serde_json::Value,
}

/// Source names end up as Prometheus label values and map keys;
/// restrict them to a safe charset. TOML `sources[]` bypasses the
/// API-side check, so the engine filters on this too.
pub fn valid_source_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// A live event pushed to API/WS subscribers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LiveEvent {
    Alert(Box<Alert>),
    AlertUpdate { id: i64, state: AlertState },
    Stats(EngineStats),
    Source(SourceStatus),
    /// Raw-ish BGP event for the live monitor view (rate-limited).
    Bgp(Box<BgpEvent>),
}
