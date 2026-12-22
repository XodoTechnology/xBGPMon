# xBGPMon -- agent notes

Standalone Rust BGP monitoring service (bgpalerter-inspired) consuming
irrd3.net services. Cargo workspace, `crates/*`.

## Dev

```bash
cargo build --workspace          # or --bin xbgpmon
cargo test --workspace           # unit tests (trie, mrt, ris parse, roa/rov)
cargo run --bin xbgpmon -- --config xbgpmon.toml
```

Run a smoke instance:

```bash
./target/debug/xbgpmon --config /tmp/xbm-live.toml   # see /tmp examples
# UI: http://127.0.0.1:PORT ; first run: POST /api/auth/bootstrap
```

Env overrides: `XBGPMON_BIND`, `XBGPMON_DATABASE`, `XBGPMON_IRRD3_URL`,
`XBGPMON_RTR_ADDR` (empty string disables RTR).

## Layout

- `crates/pfx` -- prefix math vendored from irrdb3 `irrpfx`
- `crates/core` -- shared types (Prefix, AsPath, BgpEvent, Alert, Watch,
  Config, LiveEvent)
- `crates/store` -- SQLite DAO (rusqlite): watches/alerts/monitors/
  users/sessions/api_keys/layouts/kv. `resolve_*` return transitioned ids.
- `crates/stream` -- `Connector` trait; `SourceMsg` = Event|Status|
  Snapshot{Begin,End}. Connectors: `ris_live` (RIPE RIS Live WS),
  `mrt_dump` (TABLE_DUMP_V2), `irrd3_feed` (/api/bgp/prefix poller),
  `bgproutes_live` (bgproutes.io WS, API-key auth),
  `mrt_updates` (RouteViews/RIS update-file archives).
- **UI-managed sources**: `sources` table (name PK, kind, enabled,
  params JSON) + `/api/source-configs` CRUD (Settings > BGP sources).
  `Engine::effective_sources()` merges TOML `sources[]` (base) with DB
  rows -- a DB row with the same name fully shadows the config entry
  (kind/enabled/params replace); DELETE only removes DB rows (config
  sources 404 with a hint to PUT enabled=false instead). Secret-looking
  params (key|secret|token|pass in the name) are masked as `********`
  in GET responses; sending the sentinel back on PUT restores the
  stored value (unmask_params). `Engine::reload_sources()` reconciles
  running connector tasks against the effective set -- aborts removed/
  changed specs, spawns new ones; spec equality = kind+params+enabled.
  Failed builds leave a status row ("build failed: ...") and retry on
  the next reload. Connector event channel lives in Inner
  (event_tx/event_rx taken by start_tasks) so runtime spawns work.
- `crates/enrich` -- `IrrdClient` (HTTP API+cache), `RtrClient`
  (RFC 8210 vs irrd3.net:3323), `RoaSet` (ROV trie + ASPA).
- `crates/engine` -- watch trie, RIB (per source/collector/prefix peer
  paths, interned Arc<str> slot keys), monitors, alert pipeline
  (dedup/fadeoff/confirm/resolve), 1s ticker driving sweeps
  (visibility, resolve 120s, roa-diff 900s, notify 300s, stale-source
  60s, hourly purges incl. monitor-state prune). Network-bound sweeps
  run on dedicated tasks, NOT the ticker: irr_sweep (60s), setmem_sweep
  (monitor interval), webhook drain (30s) -- a hanging irrd3/webhook
  endpoint must never stall stats or the other sweeps.
  `stale_source_sweep` expires a source's RIB slots after
  `source_stale_secs` (default 900, 0=off) of disconnect/dead task;
  per-path TTL would be wrong since event feeds only emit on change.
  The same 60s sweep auto-respawns dead connector tasks and retries
  build failures, gated by `source_respawn_secs` (default 60, 0=off;
  effective granularity is the sweep interval) via `respawn_at`
  cooldowns -- only sources still wanted+enabled are respawned.
- `crates/api` -- axum REST + `/api/ws/events` + auth middleware +
  ServeDir UI. NOTE: axum `nest("/api")` strips prefix before
  middleware -- public paths are "/auth/login" etc. Useful debug
  endpoint: `GET /api/rib/prefixes?limit=N` lists tracked RIB prefixes.
- `crates/xbgpmon` -- binary: TOML config (`#[serde(default)]` on
  Config), env overrides, graceful shutdown.
- `ui/` -- vanilla-JS SPA (no build). theme via CSS vars persisted in
  localStorage + `/api/layouts`.

## Gotchas (learned)

- **Cargo target-dir**: project `.cargo/config.toml` pins
  `target-dir = "target"` (global config pointed at t0rm3nt's dir).
- **ris_live `subscription_mode`**: "prefixes" sends NO initial
  subscribe (bare UPDATE sub = full table flood); per-watch subs come
  from the engine prefix feed. "all" = full table (needed for asn
  monitor of arbitrary ASNs). `sub_prefixes` is cleared per session so
  reconnects re-subscribe.
- **irrd3_feed diffs per (prefix, collector)**: `seen` is
  prefix -> collector -> (origin,path); only actual changes emit
  announces, collectors absent from a poll get withdrawals, and
  unpolled prefixes are retained out. Steady-state routes are
  re-evaluated by the engine's periodic sweeps instead.
  `interval_secs` is floored at 30s (0 would poll back-to-back
  forever).
- **RTR serial + ROA persistence**: ROA set snapshots to
  `{database}.roas` every `roa_snapshot_secs` (default 600, 0=off;
  skipped for `:memory:`) via `RoaSet::export_snapshot`/`import_snapshot`
  (binary codec, ~25B/ROA, versioned magic "XBROA1" + checksum).
  On boot the snapshot loads into the SharedRoaSet; each RTR client's
  resume serial is read FROM THE SET under its configured endpoint key
  (`try_read` at session start -- only the client writes it, never
  between sessions), so a missing or corrupt snapshot yields serial 0
  and a full resync. Multiple endpoints (`rtr_addr` + `rtr_addrs`)
  each get their own client + `serials[addr]` entry; the snapshot
  carries a per-source serial trailer (old readers ignore trailing
  bytes, old files simply lack the trailer and fall back to the
  header serial). kv `rtr:serial:{addr}` is still written per EOD.
  Verified: 1,047,802 ROAs resume to EOD in ~0.4s vs ~21s full sync;
  a rejected old-format snapshot correctly forced full resync.
  Snapshot races are safe (ROA ops idempotent; serial only bumps at EOD).
- **parse_addr** accepts "host:port" (DNS resolved by TcpStream::connect).
- **Auth**: GETs open; mutations need session cookie or Bearer
  (session token or API key). `require_auth = true` flips this:
  every /api route incl. GETs + /ws/events needs a credential;
  only /auth/*, /health, /metrics stay public (paths arrive
  WITHOUT the /api prefix in middleware -- is_public matches both
  forms anyway). `/api/irrd/*` is the exception to open GETs:
  `irrd_proxy_require_auth` (default true) keeps the upstream proxy
  authenticated even when require_auth=false, since anonymous
  callers could amplify requests to irrd3 and pollute its cache.
  Login is throttled per (client IP, username) by `login_max_attempts`
  (default 10, 0=off) inside `login_window_secs` (300) -> locked out
  for `login_lockout_secs` (900); in-memory `LoginGuard`, resets on
  restart. Password changes (`POST /auth/password` self-service and
  admin `PUT /users/{id}`) delete the user's OTHER sessions via
  `Store::delete_user_sessions` -- the caller's own session is kept
  on self-service; API keys are unaffected (not sessions).
  `serve()` uses `into_make_service_with_connect_info` so handlers
  see the peer address (login throttle key). API keys are stored
  as `sha256:<hex>`
  + last-4 hint (plaintext shown once at creation); `migrate_api_keys`
  rewrites legacy plaintext rows on open. `/api/auth/bootstrap` only
  while users table empty; `bootstrap_admin_token` config optionally
  gates it. `/api/layouts?user=N` is an admin-only override (anon or
  non-admin gets 401/403); without it layouts resolve to the caller's
  uid (0 = anonymous bucket). `GET /api/auth/status` (always public)
  returns {needs_setup, require_auth, token_required}; the SPA boot
  renders a 3-step setup wizard on first run (admin account ->
  BGP source presets via /api/source-configs -> optional first
  watch; token field iff token_required, presets already present as
  config sources get disabled to avoid shadowing) or a login gate
  (require_auth && anonymous), both ending in
  location.reload(). Roles: `admin` full access, `user` read-only
  (mutations 403 via require_admin middleware; users CRUD +
  change-password are the only user-facing write paths a `user`
  role can still hit). `POST /auth/password` self-service change,
  `GET/PUT/DELETE /auth/users/{id}` admin user management.
- **Notifiers**: `notifiers` table + `/api/notifiers` CRUD; engine
  `notify::NotifierHub` dispatches alert.open/renotify/resolved on a
  spawned task (never blocks alert path). Formats json|slack|discord|
  telegram|text; `config` JSON column carries format extras
  (telegram: {"chat_id": "..."}, url = https://api.telegram.org/bot
  <TOKEN>, posts to <url>/sendMessage; chat_id string or number).
  `secret` and credential-bearing urls (slack/discord/telegram) are
  masked as `********` in GET/POST/PUT responses (url_is_secret);
  sending MASK back on PUT restores the stored value
  (unmask_notifier_body runs before notifier_from_body validation).
  HMAC `X-Xbgpmon-Signature: sha256=<hmac("<ts>.<body>")>` when
  secret set (hyper lowercases header names on the wire). List reloads
  at boot, on CRUD via `engine.reload_notifiers()`, and every 60s.
  Manual API resolves dispatch via `engine.notify_alert`.
  `groups[]` routes by alert.group (empty = all). Failed POSTs enqueue
  into `webhook_queue` (body+ctype snapshot, attempts/next_attempt/
  dead); `NotifierHub::drain_queue` runs on a dedicated 30s task
  (moved off the 1s ticker -- HTTP must never stall sweeps),
  re-reads the notifier (url/secret may have changed), retries with
  RETRY_BACKOFF [30,120,600,1800,7200,21600,86400]s, dead-letters after
  8. Queue depth -> `xbgpmon_webhook_queue_{pending,dead}` metrics.
- **`/api/metrics`**: Prometheus text (public GET); label values are
  escaped (`\`, `"`, newline) and source names/kinds are filtered by
  `xbgpmon_core::valid_source_name` in `Engine::effective_sources`
  (TOML `sources[]` bypasses the API check, so the engine enforces
  it too). `/api/rib/prefixes` lists tracked RIB prefixes.
  `/api/version` reports running version + latest GitHub release for
  `update_repo` (strict owner/repo charset, 1h cache, failures
  degrade to version-only); `/health` also carries `version`.
- **HTTP hardening**: `cors_origins` config drives CORS -- empty =
  no CORS headers (same-origin only, secure default), "*" =
  permissive, otherwise an explicit allowlist with credentials.
  `security_headers` (default true) emits CSP (script-src 'self',
  style-src 'unsafe-inline' -- the SPA uses inline style attrs),
  X-Frame-Options SAMEORIGIN, nosniff, Referrer-Policy no-referrer,
  Permissions-Policy; `custom_headers` (TOML table) adds/overrides
  arbitrary response headers. Telegram notifier URLs must parse as
  https://api.telegram.org/bot<TOKEN> exactly (host checked, not
  substring).
- **Peer-count semantics**: RIB peers are (source,collector,peer)
  identities; irrd3_feed contributes one pseudo-peer per RIS collector
  (~3-20), RIS Live hundreds of real peers. Set
  `threshold_min_peers`/`visibility` thresholds with the source mix in
  mind (feed-only deployments see small counts).
- **Snapshot-sync exclusion + post_snapshot_sweep**: while a
  Snapshot{Begin..End} source is syncing, its peers are excluded from
  peer_count/origins_for_filtered, so hijack/moas can never fire
  mid-snapshot (mrt_dump emits every announce inside the window).
  `Engine::post_snapshot_sweep` runs at Snapshot End: for each tracked
  prefix covered by a watch it synthesizes one Announce per distinct
  (prefix, origin) via `Rib::origin_paths` and re-runs `on_event` with
  full state. Event-driven checks (rpki/path_match/newprefix) already
  ran per-event; dedup keys + fired_once keep re-runs idempotent.
  Each pass is bounded by `post_snapshot_sweep_max` (default 100k,
  0 treated as 1) and rotates through the tracked set via
  `post_snap_cursor`, so huge watches can't make one sweep run
  unboundedly.
- **MOAS monitor**: `moas` watch flag; alerts when >=2 origins each
  have >= `moas_min_peers` peers (default 2, `moas` monitor instance
  `threshold_min_peers`). Dedup `moas:{wid}:{prefix}`, resolves when
  qualifying origins drop <2 or watch disables moas.
- **IRR journal watcher** (`engine/src/irrwatch.rs`): polls
  `{irrd3_url}/api/events?since_id=N&limit=500` every `irr_poll_secs`
  (default 60). Cursor in kv `irrwatch:last_id`; first poll snaps to
  `latest_id` (no history replay); when zero `irr` watches exist it
  still advances the cursor via `limit=1` head fetches so enabling a
  watch later sees only new events. Matches class route/route6,
  pk format `<prefix>AS<asn>` (rsplit_once "AS"), watch trie covering.
  Alerts kind=`irr` sev=low, dedup `irr:{wid}:{src}:{journal_id}`
  (per-event, never auto-resolves -- event semantics like newprefix).
  Detail fetches `/api/events/{id}` for before/after object text
  (null-safe Option<String>: deletes have after=null). Caps:
  MAX_EVENTS_PER_POLL=5000 (cursor only passes processed ids),
  MAX_ALERTS_PER_POLL=200.
- **ASPA monitor**: `aspa` watch flag; per-AS in path with an ASPA
  object (`RoaSet::aspa`), the immediate upstream neighbor (path[i-1],
  or `peer_asn` for i==0) must be in `providers`. Kind=`aspa`
  sev=high, dedup `aspa:{wid}:{prefix}:{customer_asn}`. irrd3.net's
  RTR currently serves 0 ASPA objects -- coverage depends on the
  configured RTR publishing them (snapshot codec already round-trips
  them).
- **setmem monitor** (IRR set membership): monitor kind `setmem`,
  params `targets[]` (ASNs parsed via `pfx::asn` -- "13335"/"AS13335"/
  "as13335"/asdot "1.10" -> reverse lookup
  via `/api/member-of?target=`; anything else -> `/api/set-expansion?name=`)
  + `interval_seconds` (clamped 300..86400, default 900). Periodic
  `setmem_sweep` diffs canonical membership signatures
  (`src:class:pk` for member-of, `src:member` for expansion);
  first observation only baselines, later diffs raise kind=`setmem`
  sev=medium (ASN targets) / low (set targets), dedup
  `setmem:{target}` (bumps count per change, resolves only when the
  target leaves the monitor params). State lives in
  `MonitorState.setmem_state`, bounded by configured targets.
- **newprefix/asn-monitor one-shot state is in-memory** -- re-fires
  after restart (by design for v1). All per-condition maps
  (fired_once, last_fired, irr_checked, path_baseline, renotify_at)
  are pruned hourly at 30d via `monitors::prune_state`; worst case is
  a silent re-warm or dedup-bumped re-fire. newprefix's fired_once
  marker is committed inside `Engine::raise()` only AFTER the alert
  row persists (dedup_key `newprefix:` prefix is stripped to recover
  the `np:` seen_key) -- a store error retries on the next announce
  instead of losing the alert permanently.
- RIS Live practical sub cap ~10k prefixes (engine truncates feed).
- **bgproutes_live**: WS `wss://websocket.bgproutes.io/?api_key=K`;
  prefix association via GET `{live_manager}/update_live_prefixes?
  api_key=K&new_pfxs=csv` (params `live_manager_url`, default
  live-manager-api.bgproutes.io). Re-asserted on watch-feed change and
  every 3h (server lapses associations after ~4h idle). `subscription_
  mode`="prefixes" (default, pushes feed) | "key" (passive, uses
  dashboard-bound prefixes). Wire: announce iff `prefixes` key present
  (comma-sep); withdraw prefix key still unverified -- parser tries
  "withdraws" then withdrawn_prefixes/withdrawn fallbacks only.
  "prefix" (singular) was REMOVED from the fallback list: if bgproutes
  ever announces under that key it would invert into a withdraw;
  unknown shapes are skipped instead. `vp`="asn_ip" is the peer for `update`,
  parent exporter for `bmp_update` (then `bmp_peer`="asn_ip" is the
  real peer -> peer/peer_asn, vp stays collector). peer_asn comes from
  those fields (NOT as-path) so announce/withdraw peer_keys match.
  API keys cap at ~10 associated prefixes (their docs).
- **mrt_updates**: polls `{listing_url}` (template, `{month}` ->
  YYYY.MM) for files matching `file_regex` (default
  `[A-Za-z0-9_-]+\.\d{8}\.\d{4}\.bz2`), sorted by embedded
  YYYYMMDD.HHMM stamp; `start_mode`="latest" seeds last_key at newest
  (in-memory only, no backlog on restart), "all" drains up to
  `max_files`/poll oldest-first. Each poll fetches BOTH the current
  and previous month listings (files stamped late on a month's last
  day can upload after midnight); a failed month listing doesn't sink
  the poll, but if EVERY listing fails the source reports
  disconnected. `collector` defaults to the listing URL's first path
  segment (authority stripped first -- archive.routeviews.org/
  route-views2/... -> "route-views2"). Records are MRT type 16/17
  (BGP4MP/BGP4MP_ET): ET carries a 4B microsecond ts INSIDE Length;
  subtypes 1/6 = MESSAGE(_LOCAL) 2-byte AS fields, 4/7 =
  MESSAGE(_AS4)(_LOCAL) 4-byte; peer hdr = peer_as local_as ifindex(2)
  afi(2) peer_ip local_ip (afi 1=v4 4B, 2=v6 16B). AS4 subtype AS_PATH
  uses 4-byte ASNs (same seg encoding as TABLE_DUMP_V2 -- reuse
  mrt::parse_as_path_value); 2-byte subtype gets a local parser +
  prefers AS4_PATH attr(17). MP_REACH(14)/MP_UNREACH(15) handled for
  afi 1/2 safi 1 (v6 updates ONLY come via MP attrs). Verified vs real
  route-views2 file: ~109k records -> ~300k prefix events/file.
- **MRT record length cap**: `MAX_MRT_RECORD` (256MiB) in mrt.rs
  rejects implausible record lengths in both parsers (mrt_dump
  `routes()` and mrt_updates `updates()`). `MrtReader::skip()`
  streams-discards instead of buffering, so a corrupt length can't
  force a multi-GB allocation; `need()`/`bytes()` still cap implicit
  buffering at the record cap.
- **RTR panic containment**: `RtrClient` validates per-PDU-type
  minimum lengths and `plen`/`mlen <= address bits` before indexing
  (plen>bits made pfx::mask a no-op -> ROA trie OOB panic), and each
  PDU is applied under `catch_unwind` so one malformed PDU can't kill
  the sync task. `RoaSet::add_roa`/`RoaTrie::{insert,
  for_each_covering}` also clamp/reject out-of-range lengths.
- **resolve_sweep parses the alert's `prefix` column**, not the dedup
  key: dedup keys embed the prefix verbatim and IPv6 prefixes contain
  ':', so split(':') parsing could never resolve v6 alerts. Fields
  after the prefix (asn/origin/penult) never contain ':' and are read
  relative to the key's END (tail1/tail2).
- **path_match regex cache invalidates on pattern change**:
  `MonitorState.path_regex` stores `(pattern, Option<Regex>)` per
  watch; `cached_path_regex` recompiles when the stored pattern
  differs (plain or_insert kept the first-compiled regex forever).
- **RIS Live beacon filter is announce-only**: beacon withdrawals are
  never filtered -- dropping one would leave a phantom RIB entry for
  any beacon announce that got through via possibleRIS; a withdraw
  for an untracked prefix is a harmless no-op.
- **Compression is detected by magic bytes** (BZh=bzip2, 1f8b=gzip),
  NOT filename: `download()` stages to `.bin` temp paths so
  `ends_with(".gz"/".bz2")` never matches. mrt_dump had this latent
  bug too (would parse gz dumps as raw) -- fixed same way.
  `download(url, timeout, max_bytes)` caps fetched bytes per source
  param `max_download_bytes` (default 8 GiB, 0=unlimited) so a bad
  URL can't fill the disk; partial files are removed on overflow.
- **Graceful shutdown** handles SIGINT AND SIGTERM (unix); the doc
  previously claimed SIGTERM but only ctrl_c was wired.
- **MRT AS_PATH wire format (verified vs real RIS bview 2026-12)**:
  TABLE_DUMP_V2 stores AS_SEQUENCE(2)/AS_SET(1) with 4-octet ASNs;
  types 3/4 are AS_CONFED_* (2-octet, stripped). AS4_PATH attr (17)
  preferred when present (RFC 6793: same segment encoding, real ASNs
  for OLD-speaker routes; never appears NEW-NEW). irrdb3's PHP Mrt.php
  and rust irrcli/mrt.rs already had correct semantics -- an earlier
  "fix" here briefly inverted asn_size; corrected + tests added both
  places.
- Verified live: ris_live WS subs acked + updates flow (2026-12);
  mrt_dump verified vs spec-correct synthetic dump + real bview byte
  inspection; irrd3_feed + RTR ROA sync verified; mrt_updates verified
  end-to-end vs real route-views2 archive (2.3M events ingested,
  watched prefixes tracked in RIB, visibility alerts with correct
  4-byte AS paths).

## Reference

- bgpalerter semantics: /tmp/bgpalerter (cloned reference, may be gone)
- irrdb3 crates reused: /root/vscode/irrdb3/rust/crates/{irrpfx,...}
- RTR wire format: RFC 8210 + irrdb3 rust/crates/irrrtrd/src/main.rs
