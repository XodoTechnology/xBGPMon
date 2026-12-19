<p align="center">
  <img src="ui/logo.svg" alt="xBGPMon" width="72">
</p>

<h1 align="center">xBGPMon</h1>

<p align="center">
  A fast, self-hosted BGP monitoring service with a live, customizable
  dashboard -- by <a href="https://github.com/XodoTechnology">Xodo Technology</a>.
</p>

<p align="center">
  Inspired by
  <a href="https://github.com/nttgin/bgpalerter">bgpalerter</a>, rebuilt in Rust on
  top of the <a href="https://irrd3.net">irrd3.net</a> ecosystem: real-time BGP
  updates, RTR-synced RPKI (ROA/ASPA), IRR route-object lookups, and
  observed-BGP data -- all behind a pluggable source layer and a
  single-binary HTTP+WebSocket API.
</p>

## Features

- **Pluggable BGP sources** (`BgpSource` connectors, normalized into one
  event stream):
  - `ris_live` -- RIPE RIS Live websocket, real-time UPDATE stream with
    per-prefix server-side subscriptions (dynamic as watches change)
  - `mrt_dump` -- periodic MRT TABLE_DUMP_V2 RIB snapshots (RouteViews /
    RIS archives)
  - `irrd3_feed` -- polls an IRRd3 instance's observed-BGP API
    (`/api/bgp/prefix`) for watched prefixes; snapshot-resolution
    coverage of collectors you don't subscribe to live
  - `bgproutes_live` -- bgproutes.io live WebSocket (API-key auth,
    prefix-scoped; aggregates bgproutes/ris/routeviews vantage points,
    plain BGP + BMP peers)
  - `mrt_updates` -- polls route-collector update archives
    (RouteViews `route-viewsN`, RIPE RIS `rrcNN`) for `.bz2` BGP4MP
    update files; real collector BGP updates on the archive's publish
    cadence, no API key needed
- **Monitors** (per-watch flags + configurable instances):
  - `hijack` -- unexpected origin ASN above a peer threshold
  - `visibility` -- watched prefix losing peer coverage (confirm +
    hysteresis + auto-resolve)
  - `newprefix` -- first-seen (prefix, origin) announcements
  - `rpki` -- RFC 6483 invalid / uncovered announcements via live RTR
  - `roa` -- ROA-set diffs affecting watched prefixes
  - `path` -- AS-path regex match and new upstream-neighbor detection
  - `moas` -- multiple origin ASNs for one prefix, each corroborated
    by `moas_min_peers` peers (default 2; set via a `moas` monitor
    instance's `threshold_min_peers`)
  - `irr` -- IRR journal watch: alerts (kind `irr`, low severity) when
    route/route6 objects under the watch are added, modified, or
    deleted. Polled from the IRRd3 `/api/events` feed every
    `irr_poll_secs` (default 60); the journal cursor persists across
    restarts and matched alerts embed the before/after object text.
  - `aspa` -- ASPA path validation (RFC 9230): alerts (kind `aspa`,
    high severity) when an AS in the announced path has an ASPA
    object and its immediate upstream neighbor (next AS left in the
    path, or the peer ASN for the leftmost) is not a declared
    provider. Uses ASPA objects synced from the RTR endpoint.
  - `misconfiguration` (asn monitor) -- monitored ASNs announcing
    prefixes with no covering IRR route object (`/api/route`)
- **Alert pipeline**: dedup keys, severity, ack/silence/resolve,
  fade-off, periodic re-notification, WebSocket push, SQLite history.
- **Notifications**: outbound webhooks (`/api/notifiers` CRUD, UI in
  Settings) fired on alert open / re-notify / resolve. Payload formats:
  `json` (full envelope), `slack`, `discord`, `telegram` (Bot API
  `sendMessage`; url = `https://api.telegram.org/bot<TOKEN>`,
  `config.chat_id` = target chat), `text`; optional
  `min_severity` floor, per-notifier `groups` routing (empty = all),
  and HMAC-SHA256 body signing (`X-Xbgpmon-Signature`/
  `X-Xbgpmon-Timestamp`, irrdb3-style). Failed deliveries persist in a
  SQLite `webhook_queue` and retry with backoff
  (30s/2m/10m/30m/2h/6h/24h, dead-letter after 8 attempts); queue depth
  is exported as `xbgpmon_webhook_queue_{pending,dead}` metrics.
- **Metrics**: `GET /api/metrics` Prometheus text exposition
  (rates, tracked prefixes, watches, alerts, per-source status).
- **Web dashboard**: overview stats, watch CRUD, alert feed with
  filters, monitor management, prefix/ASN lookup, IRR enrichment
  panels, theme editor, per-user widget layouts (REST + WS, no build
  step -- vanilla JS SPA).
- **Auth**: argon2 password users, session cookies, API keys. Reads
  open by default; `require_auth = true` gates every API route
  (GETs + WebSocket included) behind login. First run shows a setup
  screen in the UI; `bootstrap_admin_token` optionally requires a
  config token before the admin account can be created.
- **IRRd3 integration**: `/api/rov`, `/api/route`, `/api/whois`,
  `/api/bgp/*`, `/api/roas`, `/api/trust`, `/api/member-of`,
  `/api/set-expansion`, `/api/events` proxied through the API for the
  UI and the IRR journal watcher.
- **RPKI persistence**: the ROA/ASPA set snapshots to
  `{database}.roas` every `roa_snapshot_secs` (default 600) together
  with the RTR session serial, so restarts resume with an incremental
  Serial Query instead of a full table sync.
- **Bulk watch import**: `POST /api/watches/bulk` accepts `items[]`
  (same shape as `POST /api/watches`) or free-form `text` lines
  (`prefix [asn] [label...]`, `#` comments, max 1000). Upserts by
  prefix and reports per-item created/updated/error; the Watches page
  has an Import dialog.

## Quick start

```bash
cp xbgpmon.toml.example xbgpmon.toml   # adjust as needed
cargo build --release
./target/release/xbgpmon --config xbgpmon.toml
# open http://127.0.0.1:8080
```

First run: open the UI -- a setup wizard walks you through creating
the admin account, picking BGP data sources (RIS Live, irrd3.net
feed, bgproutes.io), and optionally adding your first prefix watch.
Everything lands in the database and can be changed later under
Settings; `bootstrap_admin_token` optionally requires a config token
before the admin account can be created. Equivalent API:

```bash
curl -X POST localhost:8080/api/auth/bootstrap \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"a-strong-password","token":"<bootstrap_admin_token if set>"}'
```

Then log in via the UI or `POST /api/auth/login`. For offsite hosting
set `require_auth = true` so every API route needs the session.

Environment overrides: `XBGPMON_BIND`, `XBGPMON_DATABASE`,
`XBGPMON_IRRD3_URL`, `XBGPMON_RTR_ADDR`.

## Configuration

See `xbgpmon.toml.example`. Key knobs:

- `sources[]` -- one or more BGP feeds (see file for per-kind params)
- `irrd3_url` / `rtr_addr` / `rtr_addrs` -- enrichment endpoints
  (defaults target irrd3.net; multiple RTR endpoints get parallel
  clients, each tracking its own session serial)
- `fadeoff_secs`, `notify_interval_secs` -- alert throttling
- `alert_retention_days` -- resolved-alert retention (default 30, 0 =
  keep forever; `POST /api/alerts/purge` for manual runs)
- `bootstrap_admin_token` -- optional token gating first-run bootstrap
- `require_auth` -- require login for all API routes incl. GETs/WS
  (default false = reads open; `/health` + `/metrics` + `/version`
  always public)
- `update_repo` -- GitHub `owner/repo` slug for the `/api/version`
  update check (default `XodoTechnology/xBGPMon`, empty disables)

## Monitor semantics (vs bgpalerter)

| bgpalerter | xBGPMon |
|---|---|
| monitors.yml prefixes+monitors | `watches` rows with per-kind flags |
| thresholdMinPeers | `threshold_min_peers` monitor param |
| fadeOffSeconds / notificationIntervalSeconds | `fadeoff_secs` / `notify_interval_secs` |
| connectorRIS | `ris_live` source |
| connectorRISBeacons | beacon prefix filter in `ris_live` |
| monitorHijack | `hijack` watch flag |
| monitorVisibility | `visibility` watch flag (+ confirm/hysteresis) |
| monitorNewPrefix | `newprefix` watch flag |
| monitorAS | `asn` monitor instance (`asns[]`) |
| monitorPath / path-neighbors | `path_match` / `path_neighbors` watch flags |
| monitorMOAS | `moas` watch flag |
| -- (irrdb3 ObjWatch equivalent) | `irr` watch flag |
| -- (RFC 9230 ASPA validation) | `aspa` watch flag |
| monitorRPIC/RPKI | `rpki` watch flag over live RTR ROA set |
| monitorROAS | `roa` monitor instance (periodic ROA diff) |

## Development

```bash
cargo test --workspace     # unit tests
cargo run --bin xbgpmon    # dev server on 127.0.0.1:8080
```

Layout: `crates/{pfx,core,store,stream,enrich,engine,api,xbgpmon}`,
`ui/` (static SPA served by the API crate).

## Docker

```bash
docker build -t xbgpmon .
docker run -p 8080:8080 -v xbgpmon-data:/app/data xbgpmon
```

## License

MIT
