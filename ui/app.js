/* xBGPMon SPA -- vanilla JS, hash-routed, WebSocket live updates. */
"use strict";

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtTime = (s) => {
  if (!s) return "-";
  const d = new Date(s);
  return isNaN(d) ? s : d.toLocaleString();
};
const ago = (s) => {
  if (!s) return "-";
  const t = (Date.now() - new Date(s)) / 1000;
  if (t < 60) return `${Math.floor(t)}s ago`;
  if (t < 3600) return `${Math.floor(t / 60)}m ago`;
  if (t < 86400) return `${Math.floor(t / 3600)}h ago`;
  return `${Math.floor(t / 86400)}d ago`;
};

/* ---------------- API client ---------------- */
const state = {
  user: null,
  auth: null,
  version: null,
  stats: null,
  ws: null,
  route: "dash",
  theme: loadTheme(),
};

async function api(path, opts = {}) {
  const res = await fetch("/api" + path, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    credentials: "same-origin",
    ...opts,
    body: opts.body && typeof opts.body !== "string" ? JSON.stringify(opts.body) : opts.body,
  });
  if (res.status === 204) return null;
  const ct = res.headers.get("content-type") || "";
  const data = ct.includes("json") ? await res.json() : await res.text();
  if (res.status === 401 && !path.startsWith("/auth/")) {
    // session died mid-use: drop to the login wall like a fresh
    // anonymous visit instead of leaving every page erroring out
    state.user = null;
    if (state.auth?.require_auth) renderAuth("login");
    throw new Error("session expired, please log in again");
  }
  if (!res.ok) throw new Error(data?.error || `HTTP ${res.status}`);
  return data;
}

function toast(msg, isErr = false) {
  const el = document.createElement("div");
  el.className = "toast" + (isErr ? " err" : "");
  el.textContent = msg;
  $("#toast-root").appendChild(el);
  setTimeout(() => el.remove(), 5000);
}

/* ---------------- theme ---------------- */
const THEME_VARS = ["bg", "bg2", "bg3", "panel", "border", "text", "muted",
  "accent", "accent2", "ok", "warn", "bad", "crit", "radius", "font", "mono"];
const THEMES = {
  "Midnight": {},
  "Slate": { bg: "#0f172a", bg2: "#1e293b", bg3: "#334155", panel: "#1e293b",
    border: "#475569", text: "#e2e8f0", muted: "#94a3b8", accent: "#38bdf8" },
  "Forest": { bg: "#0a1410", bg2: "#10201a", bg3: "#1a3327", panel: "#12251c",
    border: "#2d5a44", text: "#d7f0e3", muted: "#8fb8a4", accent: "#4ade80" },
  "Sunset": { bg: "#1a1210", bg2: "#241a16", bg3: "#3a2a22", panel: "#2a1f1a",
    border: "#57402f", text: "#f5e6d8", muted: "#c4a88f", accent: "#fb923c" },
  "Mono": { bg: "#111", bg2: "#181818", bg3: "#222", panel: "#1a1a1a",
    border: "#333", text: "#eee", muted: "#999", accent: "#eee",
    accent2: "#ccc", ok: "#ccc", warn: "#ccc", bad: "#fff", crit: "#fff" },
};

function loadTheme() {
  try { return JSON.parse(localStorage.getItem("xbm-theme") || "{}"); }
  catch { return {}; }
}
function applyTheme() {
  const r = document.documentElement.style;
  for (const k of THEME_VARS) {
    if (state.theme[k]) r.setProperty(`--${k}`, state.theme[k]);
    else r.removeProperty(`--${k}`);
  }
  localStorage.setItem("xbm-theme", JSON.stringify(state.theme));
}

/* ---------------- modal ---------------- */
function openModal(title, bodyHtml, onSubmit) {
  const root = $("#modal-root");
  root.innerHTML = `
    <div class="modal-backdrop"><div class="modal">
      <h2>${esc(title)}</h2>${bodyHtml}
      <div class="actions">
        ${onSubmit
          ? `<button class="ghost" id="m-cancel">Cancel</button><button id="m-ok">Save</button>`
          : `<button class="ghost" id="m-ok">Close</button>`}
      </div>
    </div></div>`;
  const cancel = $("#m-cancel");
  if (cancel) cancel.onclick = () => (root.innerHTML = "");
  $("#m-ok").onclick = async () => {
    try { if (onSubmit) await onSubmit(); root.innerHTML = ""; }
    catch (e) { toast(e.message, true); }
  };
}

/* ---------------- shared bits ---------------- */
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
function severityChip(s) { return `<span class="chip ${esc(s)}">${esc(s)}</span>`; }
function stateChip(s) { return `<span class="chip state-${esc(s)}">${esc(s)}</span>`; }

async function refreshBadge() {
  try {
    const c = await api("/alerts/counts");
    const b = $("#alert-badge");
    if (c.open > 0) { b.textContent = c.open; b.classList.remove("hidden"); }
    else b.classList.add("hidden");
  } catch {}
}

/* ---------------- pages ---------------- */
const pages = {};

pages.dash = async (main) => {
  main.innerHTML = `
    <div class="grid cols-4" id="stat-cards"></div>
    <div class="grid cols-2" style="margin-top:14px">
      <div class="card"><h3>Sources</h3><div id="sources"></div></div>
      <div class="card"><h3>Recent alerts</h3><div class="feed" id="feed"></div></div>
    </div>
    <div class="card" style="margin-top:14px"><h3>Tracked prefixes <span id="rib-count" class="sub"></span></h3>
      <div id="rib-list" class="mono" style="max-height:220px;overflow:auto;font-size:12px"></div></div>`;
  renderStats();
  renderSources();
  loadFeed();
  loadRib();
};

async function renderStats() {
  const el = $("#stat-cards");
  if (!el) return;
  const st = state.stats || (await api("/stats").catch(() => null));
  if (!st) { el.innerHTML = `<div class="card">stats unavailable</div>`; return; }
  state.stats = st;
  const cards = [
    ["Updates (60s)", String(st.updates_last_min ?? Math.round((st.updates_per_sec || 0) * 60)),
      `${st.announces_last_min ?? "-"} announces, ${st.withdrawals_last_min ?? "-"} withdrawals`],
    ["Events total", fmtNum(st.updates_total ?? 0),
      st.last_event_at ? `last event ${ago(st.last_event_at)}` : "no events yet"],
    ["Tracked prefixes", st.prefixes_tracked, "in observed RIB"],
    ["Open alerts", st.alerts_open, `${st.alerts_total} total`],
    ["Watches", st.watches, "monitored prefixes"],
    ["Uptime", fmtUptime(st.uptime_secs), st.started_at ? `since ${fmtTime(st.started_at)}` : ""],
  ];
  el.innerHTML = cards.map(([k, v, sub]) => `
    <div class="card"><div class="sub">${esc(k)}</div>
      <div class="stat">${esc(v)}</div><div class="sub">${esc(sub)}</div></div>`).join("") +
    (st.updates_last_min === 0 && (st.uptime_secs || 0) > 300
      ? `<div class="sub" style="grid-column:1/-1;margin-top:6px">all feeds quiet right now -- stable prefixes emit few updates. Try a busier watch (e.g. a /8 or a frequently-changing anycast prefix) or check the Sources table for last-seen times.</div>`
      : "");
}
function fmtNum(n) {
  n = Number(n) || 0;
  if (n >= 1e6) return (n / 1e6).toFixed(1) + "M";
  if (n >= 1e3) return (n / 1e3).toFixed(1) + "k";
  return String(n);
}
function fmtUptime(s) {
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
}

async function renderSources() {
  const el = $("#sources");
  if (!el) return;
  // stats arrive over the WS every second and already embed the
  // per-source rows -- no need for a separate /sources fetch.
  const srcs = state.stats?.sources || (await api("/sources").catch(() => []));
  el.innerHTML = srcs.length ? `<table><tr><th>Source</th><th>Kind</th><th>State</th><th>Updates</th><th>Last data</th></tr>` +
    srcs.map((s) => `<tr>
      <td class="mono">${esc(s.name)}</td><td>${esc(s.kind)}</td>
      <td>${s.connected ? '<span class="chip low" style="background:#123524;color:#86efac">connected</span>'
        : `<span class="chip medium">${esc(s.detail || "down")}</span>`}</td>
      <td class="mono">${s.updates}</td>
      <td class="sub">${s.last_update_at ? esc(fmtTime(s.last_update_at)) : "-"}</td></tr>`).join("") + `</table>`
    : `<div class="sub">no sources configured</div>`;
}

async function loadRib() {
  const el = $("#rib-list");
  if (!el) return;
  const d = await api("/rib/prefixes?limit=500").catch(() => null);
  if (!d) { el.innerHTML = `<div class="sub">unavailable</div>`; return; }
  $("#rib-count").textContent = `(${d.count}${d.truncated ? "+" : ""})`;
  el.innerHTML = d.prefixes.length
    ? d.prefixes.map((p) => `<div>${esc(p)}</div>`).join("")
    : `<div class="sub">none tracked yet</div>`;
}

async function loadFeed() {
  const el = $("#feed");
  if (!el) return;
  const d = await api("/alerts?state=open&limit=25").catch(() => ({ alerts: [] }));
  el.innerHTML = d.alerts.length ? d.alerts.map(alertRow).join("") :
    `<div class="sub">no open alerts</div>`;
}
function alertRow(a) {
  return `<div class="feed-item">
    <div>${severityChip(a.severity)} <span class="chip kind">${esc(a.kind)}</span>
      <span class="t">${ago(a.last_seen)}</span></div>
    <div class="sum">${esc(a.summary)}</div></div>`;
}

/* ---------- watches ---------- */
pages.watches = async (main) => {
  main.innerHTML = `
    <div class="toolbar">
      <button id="w-add">+ Add watch</button>
      <button id="w-import" class="ghost">Import</button>
      <span class="spacer"></span>
      <input type="search" id="w-filter" placeholder="filter prefix/label/asn">
    </div>
    <div class="card"><table id="w-table">
      <tr><th>Prefix</th><th>ASN</th><th>Label</th><th>Group</th><th>Monitors</th><th>State</th><th></th></tr>
    </table></div>`;
  $("#w-add").onclick = () => watchForm(null, () => route());
  $("#w-import").onclick = () => watchImport(() => route());
  $("#w-filter").oninput = renderWatchRows;
  await renderWatchRows();
};

let watchCache = [];
async function renderWatchRows() {
  const d = await api("/watches").catch(() => ({ watches: [] }));
  watchCache = d.watches || [];
  const f = ($("#w-filter")?.value || "").toLowerCase();
  const rows = watchCache.filter((w) =>
    !f || w.prefix.includes(f) || (w.label || "").toLowerCase().includes(f) ||
    String(w.asn || "").includes(f));
  $("#w-table").innerHTML =
    `<tr><th>Prefix</th><th>ASN</th><th>Label</th><th>Group</th><th>Monitors</th><th>State</th><th></th></tr>` +
    rows.map((w) => {
      const mons = Object.entries(w.monitors || {}).filter(([k, v]) => v && k !== "path_match")
        .map(([k]) => k).join(", ");
      return `<tr>
        <td class="mono">${esc(w.prefix)}</td>
        <td class="mono">${w.asn ? "AS" + w.asn : "-"}</td>
        <td>${esc(w.label || "")}</td>
        <td>${esc(w.group || "")}</td>
        <td class="sub">${esc(mons || "-")}</td>
        <td>${w.enabled ? '<span class="pill" style="color:var(--ok)">on</span>' : '<span class="pill">off</span>'}</td>
        <td style="white-space:nowrap">
          <button class="ghost small" data-edit="${w.id}">edit</button>
          <button class="danger small" data-del="${w.id}">del</button>
        </td></tr>`;
    }).join("");
  $$("#w-table [data-edit]").forEach((b) => (b.onclick = () => {
    const w = watchCache.find((x) => x.id == b.dataset.edit);
    if (w) watchForm(w, () => route());
  }));
  $$("#w-table [data-del]").forEach((b) => (b.onclick = async () => {
    if (!confirm("Delete this watch? Its alerts will be resolved.")) return;
    try { await api(`/watches/${b.dataset.del}`, { method: "DELETE" }); toast("watch deleted"); route(); }
    catch (e) { toast(e.message, true); }
  }));
}

function watchForm(w, done) {
  const isNew = !w;
  w = w || { prefix: "", asn: null, label: "", group: "", enabled: true,
    monitors: { hijack: true, visibility: true, newprefix: false, rpki: true,
      path_neighbors: false, moas: false, irr: false, aspa: false, path_match: null } };
  const m = w.monitors || {};
  openModal(isNew ? "Add watch" : `Edit ${w.prefix}`, `
    <div class="form-row">
      <div><label>Prefix (CIDR)</label><input id="f-prefix" value="${esc(w.prefix)}" placeholder="1.2.3.0/24"></div>
      <div><label>Origin ASN</label><input id="f-asn" value="${w.asn ?? ""}" placeholder="13335"></div>
    </div>
    <div class="form-row">
      <div><label>Label</label><input id="f-label" value="${esc(w.label || "")}"></div>
      <div><label>Group</label><input id="f-group" value="${esc(w.group || "")}" placeholder="default"></div>
    </div>
    <label><input type="checkbox" id="f-enabled" ${w.enabled ? "checked" : ""} style="width:auto"> enabled</label>
    <label>Monitors</label>
    <div class="form-row" style="grid-template-columns:1fr">
      <div><label>Preset</label><select id="f-preset">
        <option value="recommended">Recommended -- hijack + visibility + rpki</option>
        <option value="security">Security -- recommended + moas + aspa + irr</option>
        <option value="full">Everything -- all checks incl. newprefix + path_neighbors</option>
        <option value="rpki">RPKI only</option>
        <option value="visibility">Visibility & path -- visibility + newprefix + path_neighbors</option>
        <option value="custom">Custom</option>
      </select></div>
    </div>
    <div class="checks">
      ${["hijack", "visibility", "newprefix", "rpki", "path_neighbors", "moas", "irr", "aspa"].map((k) => `
        <label><input type="checkbox" class="f-mon" data-k="${k}" ${m[k] ? "checked" : ""}> ${k}</label>`).join("")}
    </div>
    <label>AS-path regex (optional)</label>
    <input id="f-pathre" value="${esc(m.path_match || "")}" placeholder="e.g. 13335$|3549 3356">
  `, async () => {
    const monitors = {};
    $$(".f-mon").forEach((c) => (monitors[c.dataset.k] = c.checked));
    const pathre = $("#f-pathre").value.trim();
    monitors.path_match = pathre || null;
    const body = {
      prefix: $("#f-prefix").value.trim(),
      asn: $("#f-asn").value.trim() ? parseInt($("#f-asn").value, 10) : null,
      label: $("#f-label").value.trim() || null,
      group: $("#f-group").value.trim() || null,
      enabled: $("#f-enabled").checked,
      monitors,
    };
    if (isNew) await api("/watches", { method: "POST", body });
    else await api(`/watches/${w.id}`, { method: "PUT", body });
    toast("watch saved"); done();
  });

  // preset -> checkbox map; "custom" never auto-applies. Wired after
  // openModal since it renders synchronously and has no post-render
  // hook of its own.
  const PRESETS = {
    recommended: { hijack: 1, visibility: 1, rpki: 1 },
    security: { hijack: 1, visibility: 1, rpki: 1, moas: 1, aspa: 1, irr: 1 },
    full: { hijack: 1, visibility: 1, newprefix: 1, rpki: 1, path_neighbors: 1, moas: 1, irr: 1, aspa: 1 },
    rpki: { rpki: 1 },
    visibility: { visibility: 1, newprefix: 1, path_neighbors: 1 },
  };
  const presetSel = $("#f-preset");
  if (isNew) {
    presetSel.value = "recommended";
    presetSel.onchange();
  } else {
    const flags = Object.keys(m).filter((k) => m[k]);
    const match = Object.keys(PRESETS).find((k) =>
      Object.keys(PRESETS[k]).length === flags.length &&
      Object.entries(PRESETS[k]).every(([a, v]) => !!m[a] === !!v));
    presetSel.value = match || "custom";
  }
  presetSel.onchange = () => {
    const p = PRESETS[presetSel.value];
    if (!p) return;
    $$(".f-mon").forEach((c) => (c.checked = !!p[c.dataset.k]));
  };
}

function watchImport(done) {
  openModal("Import watches", `
    <p class="sub">One watch per line: <code>prefix [asn] [label...]</code>.
    '#' starts a comment. Existing prefixes are updated in place.
    Max 1000 per import.</p>
    <textarea id="f-import" rows="12" style="width:100%" placeholder="1.1.1.0/24 13335 cloudflare&#10;9.9.9.0/24 quad9&#10;# comment line"></textarea>
    <div id="f-import-result"></div>
  `, async () => {
    const text = $("#f-import").value;
    const r = await api("/watches/bulk", { method: "POST", body: { text } });
    const errs = (r.results || []).filter((x) => x.action === "error");
    if (errs.length) {
      // throw keeps the modal open (openModal only clears on success)
      $("#f-import-result").innerHTML = errs.slice(0, 10).map((e) =>
        `<div class="sub">${esc(e.prefix)}: ${esc(e.error)}</div>`).join("") +
        (errs.length > 10 ? `<div class="sub">...and ${errs.length - 10} more</div>` : "");
      throw new Error(`${r.created} created, ${r.updated} updated, ${r.failed} failed -- fix and retry`);
    }
    toast(`imported: ${r.created} new, ${r.updated} updated`);
    done();
  });
}

/* ---------- alerts ---------- */
pages.alerts = async (main) => {
  main.innerHTML = `
    <div class="toolbar">
      <select id="a-state"><option value="">all states</option>
        <option value="open" selected>open</option><option value="acked">acked</option>
        <option value="silenced">silenced</option><option value="resolved">resolved</option></select>
      <select id="a-kind"><option value="">all kinds</option>
        ${["hijack","visibility","newprefix","rpki","roa","path","moas","irr","aspa","misconfiguration","setmem"].map((k) => `<option>${k}</option>`).join("")}</select>
      <input type="search" id="a-prefix" placeholder="prefix filter">
      <span class="spacer"></span>
      <button class="ghost" id="a-refresh">refresh</button>
    </div>
    <div class="card"><table id="a-table">
      <tr><th>Time</th><th>Sev</th><th>Kind</th><th>Summary</th><th>Prefix</th><th>Count</th><th>State</th><th></th></tr>
    </table></div>`;
  const load = async () => {
    const p = new URLSearchParams();
    const st = $("#a-state").value, kd = $("#a-kind").value, pf = $("#a-prefix").value.trim();
    if (st) p.set("state", st); if (kd) p.set("kind", kd); if (pf) p.set("prefix", pf);
    p.set("limit", "300");
    const d = await api(`/alerts?${p}`).catch(() => ({ alerts: [] }));
    const rows = (d.alerts || []).sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || b.id - a.id);
    $("#a-table").innerHTML =
      `<tr><th>Time</th><th>Sev</th><th>Kind</th><th>Summary</th><th>Prefix</th><th>Count</th><th>State</th><th></th></tr>` +
      rows.map((a) => `<tr>
        <td class="sub">${ago(a.last_seen)}</td>
        <td>${severityChip(a.severity)}</td>
        <td><span class="chip kind">${esc(a.kind)}</span></td>
        <td style="max-width:420px">${esc(a.summary)}
          <div class="sub mono" style="font-size:11px">${esc(JSON.stringify(a.detail).slice(0, 140))}</div></td>
        <td class="mono">${esc(a.prefix || "-")}</td>
        <td class="mono">${a.count}</td>
        <td>${stateChip(a.state)}</td>
        <td style="white-space:nowrap">
          ${a.state === "open" ? `<button class="ghost small" data-ack="${a.id}">ack</button>` : ""}
          ${a.state !== "resolved" ? `<button class="ghost small" data-res="${a.id}">resolve</button>` : ""}
          ${a.state !== "resolved" && a.state !== "silenced" ? `<button class="ghost small" data-sil="${a.id}">silence 1h</button>` : ""}
        </td></tr>`).join("");
    $$("#a-table [data-ack]").forEach((b) => (b.onclick = () => setAlert(b.dataset.ack, "acked")));
    $$("#a-table [data-res]").forEach((b) => (b.onclick = () => setAlert(b.dataset.res, "resolved")));
    $$("#a-table [data-sil]").forEach((b) => (b.onclick = async () => {
      const until = new Date(Date.now() + 3600e3).toISOString();
      try {
        await api(`/alerts/${b.dataset.sil}/state`, { method: "POST",
          body: { state: "silenced", silenced_until: until } });
        toast("alert silenced 1h"); route();
      } catch (e) { toast(e.message, true); }
    }));
  };
  $("#a-refresh").onclick = load;
  for (const id of ["a-state", "a-kind"]) $("#" + id).onchange = load;
  $("#a-prefix").oninput = debounce(load, 350);
  await load();
};

async function setAlert(id, state) {
  try {
    await api(`/alerts/${id}/state`, { method: "POST", body: { state } });
    toast(`alert ${state}`); route();
  } catch (e) { toast(e.message, true); }
}
function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }

/* ---------- monitors ---------- */
pages.monitors = async (main) => {
  main.innerHTML = `
    <div class="toolbar">
      <button id="m-add">+ Add monitor</button>
      <button id="m-preset" class="ghost">Load recommended set</button>
      <span class="sub">monitor instances tune the global thresholds; watch presets pick which checks run per prefix</span>
    </div>
    <div class="card"><table id="m-table">
      <tr><th>Name</th><th>Kind</th><th>Channel</th><th>Enabled</th><th>Params</th><th></th></tr>
    </table></div>`;
  $("#m-add").onclick = () => monitorForm(null, () => route());
  $("#m-preset").onclick = async () => {
    const PRESET = [
      ["hijack", { threshold_min_peers: 3 }],
      ["visibility", { threshold_min_peers: 10, resolve_min_peers: 15, confirm_seconds: 120 }],
      ["rpki", { check_uncovered: false }],
      ["moas", { threshold_min_peers: 2 }],
    ];
    try {
      const d = await api("/monitors");
      const have = new Set((d.monitors || []).map((m) => m.kind));
      const made = [];
      for (const [kind, params] of PRESET) {
        if (have.has(kind)) continue;
        await api("/monitors", { method: "POST", body: {
          name: `${kind}-default`, kind, channel: "default",
          enabled: true, params } });
        made.push(kind);
      }
      toast(made.length ? `created: ${made.join(", ")}` : "recommended set already present");
      route();
    } catch (e) { toast(e.message, true); }
  };
  const d = await api("/monitors").catch(() => ({ monitors: [] }));
  $("#m-table").innerHTML += (d.monitors || []).map((m) => `<tr>
    <td>${esc(m.name)}</td><td><span class="chip kind">${esc(m.kind)}</span></td>
    <td>${esc(m.channel)}</td>
    <td>${m.enabled ? '<span style="color:var(--ok)">on</span>' : '<span class="sub">off</span>'}</td>
    <td class="mono sub" style="font-size:11px">${esc(JSON.stringify(m.params))}</td>
    <td style="white-space:nowrap"><button class="ghost small" data-edit='${esc(JSON.stringify(m))}'>edit</button>
      <button class="danger small" data-del="${m.id}">del</button></td></tr>`).join("");
  $$("#m-table [data-edit]").forEach((b) => (b.onclick = () => {
    try { monitorForm(JSON.parse(b.dataset.edit), () => route()); }
    catch (e) { toast(e.message, true); }
  }));
  $$("#m-table [data-del]").forEach((b) => (b.onclick = async () => {
    if (!confirm("Delete monitor?")) return;
    try { await api(`/monitors/${b.dataset.del}`, { method: "DELETE" }); route(); }
    catch (e) { toast(e.message, true); }
  }));
};

function monitorForm(m, done) {
  const isNew = !m;
  m = m || { name: "", kind: "hijack", channel: "default", enabled: true, params: {} };
  window.__editingMonitor = m;
  openModal(isNew ? "Add monitor" : `Edit ${m.name}`, `
    <div class="form-row">
      <div><label>Name</label><input id="f-name" value="${esc(m.name)}"></div>
      <div><label>Kind</label>
        <select id="f-kind">${(() => {
          const kinds = ["hijack","visibility","rpki","path_neighbors","asn","moas","setmem"];
          if (m.kind && !kinds.includes(m.kind)) kinds.push(m.kind);
          return kinds.map((k) => `<option ${m.kind === k ? "selected" : ""}>${k}</option>`).join("");
        })()}</select></div>
    </div>
    <div class="form-row">
      <div><label>Channel</label><input id="f-channel" value="${esc(m.channel || "default")}"></div>
      <div><label>&nbsp;</label><label style="color:var(--text)"><input type="checkbox" id="f-enabled" ${m.enabled ? "checked" : ""} style="width:auto"> enabled</label></div>
    </div>
    <label>Params</label>
    <div id="f-params-zone"></div>
    <div class="sub" id="f-kind-hint"></div>
  `, async () => {
    const kind = $("#f-kind").value;
    let params;
    const zone = $("#f-params-zone");
    if (kind === "setmem") {
      // dedicated fields: targets (comma-separated ASNs or set names)
      // + check interval; everything else setmem needs is built here.
      const targets = ($("#f-targets").value || "")
        .split(",").map((s) => s.trim()).filter(Boolean);
      const interval = parseInt($("#f-interval").value, 10);
      if (!targets.length) throw new Error("at least one target required");
      params = { targets };
      if (Number.isFinite(interval) && interval > 0) params.interval_seconds = interval;
    } else {
      const raw = zone.querySelector("#f-params")?.value ?? "{}";
      try { params = JSON.parse(raw || "{}"); }
      catch { throw new Error("params must be valid JSON"); }
    }
    const body = {
      name: $("#f-name").value.trim(), kind,
      channel: $("#f-channel").value.trim() || "default",
      enabled: $("#f-enabled").checked, params,
    };
    if (isNew) await api("/monitors", { method: "POST", body });
    else await api(`/monitors/${m.id}`, { method: "PUT", body });
    toast("monitor saved"); done();
  });
  renderMonitorParams();
  const kindSel = $("#f-kind");
  if (kindSel) kindSel.onchange = renderMonitorParams;
}

/// Kind-aware params editor: setmem gets friendly fields, everything
/// else keeps the raw JSON textarea. Also shows a per-kind hint.
function renderMonitorParams() {
  const kind = $("#f-kind")?.value;
  const zone = $("#f-params-zone");
  const hint = $("#f-kind-hint");
  if (!zone || !hint) return;
  const m = window.__editingMonitor;
  const HINTS = {
    hijack: "threshold_min_peers (default 3): peers needed before an origin mismatch alerts",
    visibility: "threshold_min_peers, resolve_min_peers, confirm_seconds, interval_seconds",
    rpki: "check_uncovered (bool): also alert when no ROA covers the prefix",
    path_neighbors: "threshold_min_peers: min peers per path neighbor before tracking",
    asn: "asns: [13335, ...] or asn: 13335 -- watch these ASNs wherever they appear",
    moas: "threshold_min_peers (default 2): peers each origin needs to count as MOAS",
    setmem: "IRR set membership: targets = ASNs (\"13335\") or set names (\"AS-CLOUDFLARE\"), interval_seconds (default 900, min 300)",
  };
  hint.textContent = HINTS[kind] || "params are passed through as JSON";
  if (kind === "setmem") {
    const p = m?.params || {};
    zone.innerHTML = `
      <label>Targets <span class="sub">(comma-separated: ASNs or IRR set names)</span></label>
      <input id="f-targets" class="mono" placeholder="13335, AS-CLOUDFLARE, AS-PEER-STL" value="${esc((p.targets || []).join(", "))}">
      <div class="form-row" style="margin-top:8px">
        <div><label>Check interval (seconds, min 300)</label>
          <input id="f-interval" type="number" min="300" value="${esc(p.interval_seconds || 900)}"></div>
      </div>
      <div class="sub" style="margin-top:6px">Alerts when an ASN joins/leaves IRR sets, or a set's member list changes. First check only records a baseline.</div>`;
  } else {
    zone.innerHTML = `<textarea id="f-params" rows="5" class="mono">${esc(JSON.stringify(m?.params || {}, null, 2))}</textarea>`;
  }
}

/* ---------- lookup ---------- */
pages.lookup = async (main) => {
  main.innerHTML = `
    <div class="toolbar">
      <input type="search" id="l-pfx" placeholder="prefix e.g. 1.1.1.0/24 or 2001:4860::/32" style="min-width:280px">
      <button id="l-go">Lookup</button>
      <input type="search" id="l-asn" placeholder="ASN for RPKI check e.g. 13335" style="min-width:180px">
      <button class="ghost" id="l-asn-go" title="observed BGP for ASN">ASN</button>
    </div>
    <div class="sub" style="margin:6px 0">prefix lookup shows collector-observed paths, RPKI, IRR objects and local monitor state</div>
    <div id="l-out"></div>`;
  const asnChip = (a) => `AS${a}`;
  const go = async () => {
    const p = $("#l-pfx").value.trim();
    if (!p) return;
    const asn = $("#l-asn").value.trim();
    const out = $("#l-out");
    out.innerHTML = `<div class="card sub">loading...</div>`;
    const enc = encodeURIComponent(p);
    const [st, bgp, irr, rov] = await Promise.all([
      api(`/prefix/${enc}/state`).catch(() => null),
      api(`/irrd/bgp/prefix?prefix=${enc}`).catch(() => null),
      api(`/irrd/route?prefix=${enc}`).catch(() => null),
      asn ? api(`/irrd/rov?prefix=${enc}&asn=${encodeURIComponent(asn)}`).catch((e) => ({ error: e.message })) : null,
    ]);
    const asnLink = (a) => `<a href="#" class="asnlink" data-asn="${esc(a)}" style="color:var(--accent);text-decoration:none">AS${esc(a)}</a>`;
    const pathsRows = (bgp?.paths || []).map((pp) => `<tr>
      <td class="mono sub">${esc(pp.peer)}</td>
      <td class="mono">${(pp.path || []).map(asnLink).join(" &rsaquo; ") || "-"}</td>
      <td class="mono">${esc(asnChip(pp.origin))}</td>
      <td>${pp.aspa && pp.aspa !== "none" ? esc(pp.aspa) : '<span class="sub">-</span>'}</td></tr>`).join("");
    const aspa = bgp?.aspa || {};
    out.innerHTML = `
      <div class="grid cols-2">
        <div class="card"><h3>Observed BGP ${bgp?.moas ? '<span class="chip high">MOAS</span>' : ""}</h3>
          ${bgp ? `<div class="kv">
            <dt>origins</dt><dd>${(bgp.origins || []).map(asnChip).join(", ") || "-"}</dd>
            <dt>peers</dt><dd>${bgp.peers ?? "-"} &middot; ${bgp.routes_seen ?? "-"} routes &middot; ${bgp.paths_total ?? (bgp.paths || []).length} paths</dd>
            ${aspa.checked ? `<dt>ASPA</dt><dd>${aspa.valid ?? 0} valid, ${aspa.invalid ?? 0} invalid, ${aspa.none ?? 0} none${aspa.unknown ? `, ${aspa.unknown} unknown` : ""}</dd>` : ""}
            <dt>seen</dt><dd class="sub">${esc(bgp.observed_at || "-")}</dd></div>
          ${(aspa.violations || []).length ? `<div class="sub" style="color:var(--bad,#f66);margin-top:6px">ASPA violations: ${esc(JSON.stringify(aspa.violations).slice(0, 400))}</div>` : ""}
          <h3 style="margin-top:14px">Paths</h3>
          <table><tr><th>Collector</th><th>AS path</th><th>Origin</th><th>ASPA</th></tr>${pathsRows || `<tr><td colspan="4" class="sub">no observed paths</td></tr>`}</table>`
          : `<div class="sub">no observed BGP data${bgp === null ? " (irrd3 unreachable)" : ""}</div>`}
        </div>
        <div>
          <div class="card"><h3>RPKI validation ${asn ? `for ${asnChip(asn)}` : '<span class="sub">(enter ASN for check)</span>'}</h3>
            ${rov ? (rov.error ? `<div class="sub" style="color:var(--bad,#f66)">${esc(rov.error)}</div>`
              : `<div class="kv"><dt>state</dt><dd><span class="chip ${esc(rov.state)}">${esc(rov.state)}</span></dd>
                <dt>VRPs</dt><dd>${(rov.vrps || []).map((v) => `<div class="mono sub">${esc(v.prefix)}${v.max_len && v.max_len !== v.prefix_len ? ` (max ${v.max_len})` : ""} origin AS${v.asn}</div>`).join("") || "-"}</dd></div>`)
              : `<div class="sub">-</div>`}
          </div>
          <div class="card" style="margin-top:12px"><h3>IRR route objects</h3>
            ${irr?.routes?.length ? `<table><tr><th>Source</th><th>Prefix</th><th>Origin</th><th>Class</th></tr>` +
              irr.routes.slice(0, 40).map((r) => `<tr><td>${esc(r.source)}</td>
                <td class="mono">${esc(r.prefix)}</td><td class="mono">AS${r.origin_asn ?? "?"}</td>
                <td>${esc(r.class)}</td></tr>`).join("") + `</table>`
              : `<div class="sub">none found${irr ? "" : " (irrd3 unreachable)"}</div>`}
          </div>
          <div class="card" style="margin-top:12px"><h3>Local monitor state</h3>
            ${st ? `<div class="kv">
              <dt>prefix</dt><dd>${esc(st.prefix)}</dd>
              <dt>peers</dt><dd>${st.peers}</dd>
              <dt>origins</dt><dd>${Object.entries(st.origins || {}).map(([a, n]) => `AS${a} (${n})`).join(", ") || "-"}</dd>
              <dt>ROAs</dt><dd>${st.roa_count}</dd></div>
            <h3 style="margin-top:14px">Paths (sample)</h3>
            <table>${(st.paths || []).slice(0, 25).map((pp) => `<tr>
              <td class="mono sub">${esc(pp.peer)}</td><td class="mono">${esc(pp.path)}</td></tr>`).join("")}</table>`
            : `<div class="sub">invalid prefix</div>`}
            ${st && !st.peers ? `<div class="sub" style="margin-top:6px">prefix not tracked by any watch -- observed data above comes from irrd3 collectors</div>` : ""}
          </div>
        </div>
      </div>`;
    bindAsnLinks();
  };
  $("#l-go").onclick = go;
  $("#l-pfx").onkeydown = (e) => e.key === "Enter" && go();
  // AS hops in observed paths open the explorer modal
  const bindAsnLinks = () => {
    $("#l-out")?.querySelectorAll(".asnlink").forEach((a) => {
      a.onclick = (e) => { e.preventDefault(); asnExplorer(a.dataset.asn); };
    });
  };
  $("#l-asn-go").onclick = async () => {
    const a = $("#l-asn").value.trim();
    if (!a) return;
    asnExplorer(a.replace(/^AS/i, ""));
  };

  /// Drill into one ASN: observed-BGP summary + IRR set membership.
  async function asnExplorer(asn) {
    const num = String(asn).replace(/^AS/i, "");
    if (!num) return;
    openModal(`AS${num}`, `<div class="sub">loading...</div>`);
    const [bgp, mo] = await Promise.all([
      api(`/irrd/bgp/asn?asn=${encodeURIComponent(num)}`).catch(() => null),
      api(`/irrd/member-of/${encodeURIComponent("AS" + num)}`).catch(() => null),
    ]);
    // flatten member-of: {sets:{SRC:{class:[{pk}]}}} -> "SRC class pk"
    const setRows = [];
    let setTotal = 0;
    if (mo?.sets) {
      for (const [src, classes] of Object.entries(mo.sets)) {
        for (const [cls, items] of Object.entries(classes)) {
          for (const it of items || []) {
            setTotal++;
            if (setRows.length < 40) setRows.push(`${src} ${cls} ${it.pk || it}`);
          }
        }
      }
    }
    const bgpHtml = bgp
      ? `<div class="kv">
          <dt>origins seen</dt><dd>${(bgp.origins || []).map(asnChip).join(", ") || "-"}</dd>
          <dt>peers</dt><dd>${bgp.peers ?? "-"} &middot; ${bgp.routes_seen ?? "-"} routes</dd>
          <dt>prefixes</dt><dd>${bgp.prefixes_total ?? (bgp.prefixes || []).length ?? "-"}</dd></div>
        ${(bgp.prefixes || []).length ? `<div class="mono sub" style="max-height:180px;overflow:auto">${bgp.prefixes.slice(0, 60).map((p) => `<div>${esc(typeof p === "string" ? p : p.prefix || JSON.stringify(p))}</div>`).join("")}</div>` : ""}`
      : `<div class="sub">no observed-BGP data</div>`;
    const moHtml = mo
      ? `<div class="kv"><dt>IRR sets</dt><dd>${setTotal} set(s) contain AS${num}</dd></div>
        ${setRows.length ? `<div class="mono sub" style="max-height:200px;overflow:auto">${setRows.map((r) => `<div>${esc(r)}</div>`).join("")}${setTotal > setRows.length ? `<div>... ${setTotal - setRows.length} more</div>` : ""}</div>` : ""}`
      : `<div class="sub">member-of lookup unavailable</div>`;
    const body = $("#modal-root .modal");
    if (body) {
      const loading = body.querySelector(".sub");
      const html = `<h3 style="margin-top:4px">Observed BGP</h3>${bgpHtml}<h3>IRR set membership</h3>${moHtml}`;
      if (loading) loading.outerHTML = html; else body.insertAdjacentHTML("beforeend", html);
    }
  };
};

/* ---------- settings ---------- */
pages.settings = async (main) => {
  const isAdmin = state.user?.role === "admin";
  const [stats, keys, layouts, notifiers, users, sources] = await Promise.all([
    api("/stats").catch(() => null),
    state.user ? api("/keys").catch(() => ({ keys: [] })) : Promise.resolve({ keys: [] }),
    api("/layouts").catch(() => ({ layouts: [] })),
    api("/notifiers").catch(() => []),
    isAdmin ? api("/users").catch(() => ({ users: [] })) : Promise.resolve({ users: [] }),
    api("/source-configs").catch(() => []),
  ]);
  main.innerHTML = `
    <div class="grid cols-2">
      <div class="card"><h3>Engine</h3>
        <dl class="kv">
          <dt>version</dt><dd>${esc(stats?.started_at ? "running" : "-")}</dd>
          <dt>uptime</dt><dd>${fmtUptime(stats?.uptime_secs || 0)}</dd>
          <dt>tracked prefixes</dt><dd>${stats?.prefixes_tracked ?? "-"}</dd>
          <dt>updates (60s)</dt><dd>${stats?.updates_last_min ?? "-"} (${stats?.updates_total ?? "-"} total)</dd>
          <dt>last event</dt><dd>${stats?.last_event_at ? ago(stats.last_event_at) : "never"}</dd>
          <dt>sources</dt><dd>${(stats?.sources || []).map((s) => `${esc(s.name)}:${s.connected ? "up" : "down"}`).join(", ") || "-"}</dd>
        </dl></div>
      <div class="card"><h3>BGP sources</h3><div id="sources"></div></div>
      <div class="card"><h3>Account</h3><div id="acct"></div></div>
      ${isAdmin ? `<div class="card"><h3>Users</h3><div id="users"></div></div>` : ""}
      <div class="card"><h3>Theme</h3>
        <label>Preset</label>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          ${Object.keys(THEMES).map((t) => `<button class="ghost small" data-theme="${t}">${t}</button>`).join("")}
        </div>
        <label>Custom CSS variables</label>
        <div class="form-row">
          <div><label>Accent</label><input type="color" id="th-accent" value="${state.theme.accent || "#38bdf8"}"></div>
          <div><label>Background</label><input type="color" id="th-bg" value="${state.theme.bg || "#0b1220"}"></div>
        </div>
        <div style="margin-top:10px"><button class="ghost small" id="th-reset">Reset theme</button></div>
      </div>
      <div class="card"><h3>API keys</h3><div id="keys"></div></div>
      <div class="card"><h3>Notifications</h3><div id="notifiers"></div></div>
      <div class="card"><h3>Saved layouts</h3><div id="layouts"></div></div>
    </div>`;

  // account
  const acct = $("#acct");
  if (state.user) {
    acct.innerHTML = `
      <dl class="kv"><dt>user</dt><dd>${esc(state.user.username)} (${esc(state.user.role)})</dd></dl>
      <div style="margin-top:10px"><button class="ghost small" id="logout">Log out</button></div>
      <div style="margin-top:14px;border-top:1px solid var(--border,#333);padding-top:10px">
        <label>Change password</label>
        <div class="form-row">
          <div><label>Current</label><input id="pw-cur" type="password" autocomplete="current-password"></div>
          <div><label>New (min 8)</label><input id="pw-new" type="password" autocomplete="new-password"></div>
        </div>
        <div style="margin-top:8px"><button class="ghost small" id="pw-save">Update password</button></div>
      </div>`;
    $("#logout").onclick = async () => {
      await api("/auth/logout", { method: "POST", body: "{}" }).catch(() => {});
      state.user = null; renderUserBox(); route();
    };
    $("#pw-save").onclick = async () => {
      try {
        await api("/auth/password", { method: "POST", body: {
          current_password: $("#pw-cur").value, new_password: $("#pw-new").value } });
        toast("password updated"); $("#pw-cur").value = ""; $("#pw-new").value = "";
      } catch (e) { toast(e.message, true); }
    };
  } else {
    acct.innerHTML = `
      <div class="sub">Not logged in. Writes require auth; reads are open.</div>
      <div id="login-form" style="margin-top:10px">
        <div class="form-row">
          <div><label>Username</label><input id="lu"></div>
          <div><label>Password</label><input id="lp" type="password"></div>
        </div>
        <div style="margin-top:8px"><button id="li">Log in</button></div>
      </div>
      <div class="sub" style="margin-top:10px">First run? Create admin via
        <code>POST /api/auth/bootstrap</code>.</div>`;
    $("#li").onclick = async () => {
      try {
        const d = await api("/auth/login", { method: "POST",
          body: { username: $("#lu").value, password: $("#lp").value } });
        state.user = d.user; renderUserBox(); toast("logged in"); route();
      } catch (e) { toast(e.message, true); }
    };
  }

  // users (admin only)
  if (isAdmin) {
    const uEl = $("#users");
    uEl.innerHTML = (users.users || []).map((u) => `
      <div class="feed-item" style="display:flex;justify-content:space-between;align-items:center">
        <span><b>${esc(u.username)}</b> <span class="chip kind">${esc(u.role)}</span>
          <span class="sub">${u.last_login ? "last login " + esc(fmtTime(u.last_login)) : "never logged in"}</span></span>
        <span>
          ${u.id !== state.user.id ? `<button class="ghost small" data-urole="${u.id}" data-role="${u.role === "admin" ? "user" : "admin"}">${u.role === "admin" ? "make read-only" : "make admin"}</button>` : ""}
          <button class="ghost small" data-upw="${u.id}">reset pw</button>
          ${u.id !== state.user.id ? `<button class="danger small" data-udel="${u.id}">del</button>` : ""}
        </span></div>`).join("") || `<div class="sub">none</div>`;
    uEl.innerHTML += `
      <div style="margin-top:10px;border-top:1px solid var(--border,#333);padding-top:10px">
        <div class="form-row">
          <div><label>Username</label><input id="nu-name"></div>
          <div><label>Password</label><input id="nu-pass" type="password"></div>
          <div><label>Role</label><select id="nu-role"><option value="user">user (read-only)</option><option value="admin">admin</option></select></div>
        </div>
        <div style="margin-top:8px"><button class="ghost small" id="nu-add">+ Add user</button></div>
      </div>`;
    $("#nu-add").onclick = async () => {
      try {
        await api("/users", { method: "POST", body: {
          username: $("#nu-name").value.trim(), password: $("#nu-pass").value,
          role: $("#nu-role").value } });
        toast("user created"); route();
      } catch (e) { toast(e.message, true); }
    };
    $$("#users [data-udel]").forEach((b) => (b.onclick = async () => {
      if (!confirm("Delete this user? Their sessions and API keys are removed.")) return;
      await api(`/users/${b.dataset.udel}`, { method: "DELETE" }).catch((e) => toast(e.message, true));
      route();
    }));
    $$("#users [data-urole]").forEach((b) => (b.onclick = async () => {
      try {
        await api(`/users/${b.dataset.urole}`, { method: "PUT", body: { role: b.dataset.role } });
        toast("role updated"); route();
      } catch (e) { toast(e.message, true); }
    }));
    $$("#users [data-upw]").forEach((b) => (b.onclick = async () => {
      const pw = prompt("New password (min 8 chars):");
      if (!pw) return;
      try {
        await api(`/users/${b.dataset.upw}`, { method: "PUT", body: { password: pw } });
        toast("password reset");
      } catch (e) { toast(e.message, true); }
    }));
  }

  // theme presets
  $$("[data-theme]").forEach((b) => (b.onclick = () => {
    state.theme = { ...THEMES[b.dataset.theme] }; applyTheme(); route();
  }));
  $("#th-accent").oninput = (e) => { state.theme.accent = e.target.value; applyTheme(); };
  $("#th-bg").oninput = (e) => { state.theme.bg = e.target.value; applyTheme(); };
  $("#th-reset").onclick = () => { state.theme = {}; applyTheme(); route(); };

  // keys
  const kEl = $("#keys");
  if (state.user) {
    kEl.innerHTML = (keys.keys || []).map((k) =>
      `<div class="feed-item" style="display:flex;justify-content:space-between">
        <span class="mono">${esc(k.name)} <span class="sub">…${esc(k.hint || "")}</span></span>
        <button class="danger small" data-kdel="${k.id}">revoke</button></div>`).join("") +
      `<div style="margin-top:10px"><button class="ghost small" id="k-new">+ New API key</button></div>`;
    $("#k-new").onclick = async () => {
      const d = await api("/keys", { method: "POST", body: { name: "key-" + Date.now() } });
      toast(`API key: ${d.key} (copy now, shown once)`, false);
      navigator.clipboard?.writeText(d.key).catch(() => {});
      route();
    };
    $$("#keys [data-kdel]").forEach((b) => (b.onclick = async () => {
      await api(`/keys/${encodeURIComponent(b.dataset.kdel)}`, { method: "DELETE" }).catch((e) => toast(e.message, true));
      route();
    }));
  } else kEl.innerHTML = `<div class="sub">log in to manage keys</div>`;

  // notifiers
  const nEl = $("#notifiers");
  const SEV = ["info", "low", "medium", "high", "critical"];
  const list = Array.isArray(notifiers) ? notifiers : (notifiers.notifiers || []);
  nEl.innerHTML = list.map((n) => `
    <div class="feed-item" style="display:flex;justify-content:space-between;align-items:center">
      <span><b>${esc(n.name)}</b> <span class="sub">${esc(n.format)} &ge; ${esc(n.min_severity)}${n.groups?.length ? " [" + esc(n.groups.join(",")) + "]" : ""}${n.secret ? " +sig" : ""}${n.config?.template ? " +tpl" : ""}</span><br>
      <span class="mono sub">${esc(n.url)}</span></span>
      <span>
        <button class="ghost small" data-n tog="${n.id}" data-en="${n.enabled ? 0 : 1}">${n.enabled ? "disable" : "enable"}</button>
        <button class="danger small" data-ndel="${n.id}">del</button>
      </span></div>`).join("") || `<div class="sub">none configured</div>`;
  if (state.user) {
    nEl.innerHTML += `
      <div style="margin-top:10px;border-top:1px solid var(--border,#333);padding-top:10px">
        <div class="form-row">
          <div><label>Name</label><input id="nn-name" placeholder="slack-main"></div>
          <div><label>Endpoint URL</label><input id="nn-url" placeholder="https://hooks.slack.com/..."></div>
        </div>
        <div class="form-row">
          <div><label>Format</label><select id="nn-fmt">
            <option value="json">json</option><option value="slack">slack</option>
            <option value="discord">discord</option><option value="telegram">telegram</option>
            <option value="text">text</option></select></div>
          <div><label>Min severity</label><select id="nn-sev">${SEV.map((s) => `<option${s === "info" ? " selected" : ""}>${s}</option>`).join("")}</select></div>
          <div><label>Secret (optional)</label><input id="nn-secret" type="password" placeholder="hmac key"></div>
          <div><label>Groups (comma-sep, empty=all)</label><input id="nn-groups" placeholder="default, noc"></div>
        </div>
        <div class="form-row" id="nn-chatrow" style="display:none">
          <div><label>Chat ID</label><input id="nn-chat" placeholder="123456789 or @channel or -100..."></div>
        </div>
        <div class="form-row">
          <div><label>Template (optional)</label><input id="nn-tpl" placeholder="{severity} {kind} {prefix}: {summary}"></div>
        </div>
        <div class="sub" id="nn-hint" style="margin:4px 0 8px"></div>
        <div style="margin-top:8px"><button class="ghost small" id="nn-add">+ Add notifier</button></div>
      </div>`;
    const NN_HINTS = {
      json: "any HTTP endpoint; receives the full alert JSON envelope",
      slack: "Slack incoming webhook URL (https://hooks.slack.com/services/...)",
      discord: "Discord channel webhook URL (https://discord.com/api/webhooks/...)",
      telegram: "Bot API endpoint: https://api.telegram.org/bot<BOT_TOKEN> -- token from @BotFather; chat_id from @userinfobot or the target group",
      text: "any HTTP endpoint; receives a plain-text summary",
    };
    const nnHint = () => {
      const f = $("#nn-fmt").value;
      $("#nn-hint").textContent = NN_HINTS[f] || "";
      $("#nn-chatrow").style.display = f === "telegram" ? "" : "none";
      $("#nn-url").placeholder = f === "telegram"
        ? "https://api.telegram.org/bot123456:ABC..."
        : "https://hooks.slack.com/...";
    };
    $("#nn-fmt").onchange = nnHint;
    nnHint();
    $("#nn-add").onclick = async () => {
      try {
        const fmt = $("#nn-fmt").value;
        const chat = $("#nn-chat").value.trim();
        const tpl = $("#nn-tpl").value.trim();
        const config = {};
        if (fmt === "telegram") config.chat_id = chat;
        if (tpl) config.template = tpl;
        await api("/notifiers", { method: "POST", body: {
          name: $("#nn-name").value.trim(), url: $("#nn-url").value.trim(),
          format: fmt, min_severity: $("#nn-sev").value,
          secret: $("#nn-secret").value || null, enabled: true,
          groups: $("#nn-groups").value.split(",").map((s) => s.trim()).filter(Boolean),
          config } });
        toast("notifier added"); route();
      } catch (e) { toast(e.message, true); }
    };
    $$("#notifiers [data-n]").forEach((b) => (b.onclick = async () => {
      const id = b.dataset.n;
      const cur = list.find((x) => String(x.id) === id);
      if (!cur) return;
      try {
        await api(`/notifiers/${id}`, { method: "PUT", body: {
          name: cur.name, url: cur.url, format: cur.format,
          min_severity: cur.min_severity, secret: cur.secret,
          groups: cur.groups || [], config: cur.config || {},
          enabled: b.dataset.en === "1" } });
        route();
      } catch (e) { toast(e.message, true); }
    }));
    $$("#notifiers [data-ndel]").forEach((b) => (b.onclick = async () => {
      await api(`/notifiers/${b.dataset.ndel}`, { method: "DELETE" }).catch((e) => toast(e.message, true));
      route();
    }));
  } else {
    nEl.innerHTML += `<div class="sub" style="margin-top:8px">log in to manage notifiers</div>`;
  }

  // BGP sources (config-file sources[] + UI-managed rows; DB rows
  // shadow same-named config entries)
  const srcEl = $("#sources");
  const SRC_KINDS = {
    ris_live: [
      { k: "url", label: "Websocket URL", ph: "wss://ris-live.ripe.net/v1/ws/", def: "wss://ris-live.ripe.net/v1/ws/" },
      { k: "subscription_mode", label: "Subscription mode", type: "select", opts: ["prefixes", "all"], def: "prefixes" },
      { k: "host", label: "Collector filter", ph: "rrc00 (empty = all)" },
      { k: "moreSpecific", label: "More-specifics", type: "bool", def: true },
    ],
    irrd3_feed: [
      { k: "base_url", label: "IRRd3 base URL", ph: "https://irrd3.net", def: "https://irrd3.net" },
      { k: "interval_secs", label: "Poll interval (s)", type: "num", def: 300 },
      { k: "max_prefixes", label: "Max prefixes", type: "num", def: 500 },
    ],
    mrt_dump: [
      { k: "url", label: "MRT dump URL/path", ph: "https://.../bview.latest.gz or /path/file.gz" },
      { k: "interval_secs", label: "Refetch (s)", type: "num", def: 21600 },
      { k: "collector", label: "Collector label", ph: "rv (default: source name)" },
      { k: "prefix", label: "Only this prefix", ph: "optional filter" },
      { k: "source_asn", label: "Only this origin ASN", type: "num" },
    ],
    bgproutes_live: [
      { k: "api_key", label: "API key", type: "password", secret: true, ph: "bgproutes.io -> API Key section" },
      { k: "url", label: "Websocket URL", ph: "wss://websocket.bgproutes.io", def: "wss://websocket.bgproutes.io" },
      { k: "live_manager_url", label: "Live manager URL", ph: "https://live-manager-api.bgproutes.io", def: "https://live-manager-api.bgproutes.io" },
      { k: "subscription_mode", label: "Subscription mode", type: "select", opts: ["prefixes", "key"], def: "prefixes" },
    ],
    mrt_updates: [
      { k: "listing_url", label: "Listing URL", ph: "https://archive.routeviews.org/route-views2/bgpdata/{month}/UPDATES/", def: "https://archive.routeviews.org/route-views2/bgpdata/{month}/UPDATES/" },
      { k: "collector", label: "Collector label", ph: "route-views2 (default: first URL path segment)" },
      { k: "poll_secs", label: "Poll interval (s)", type: "num", def: 300 },
      { k: "max_files", label: "Max files per poll", type: "num", def: 8 },
      { k: "start_mode", label: "Start mode", type: "select", opts: ["latest", "all"], def: "latest" },
      { k: "prefix", label: "Only this prefix", ph: "optional filter" },
      { k: "peer_asn", label: "Only this peer ASN", type: "num" },
    ],
  };
  const SRC_KIND_HINTS = {
    ris_live: "RIPE RIS Live websocket. 'prefixes' mode subscribes per watched prefix (~10k cap); 'all' streams the full table (needed for ASN monitors).",
    irrd3_feed: "Polls an IRRd3 instance's observed-BGP API for watched prefixes. Snapshot-resolution coverage, complements live feeds.",
    mrt_dump: "Periodic MRT TABLE_DUMP_V2 RIB snapshot (RouteViews/RIS archives). Full-table baseline, hours resolution.",
    bgproutes_live: "bgproutes.io live stream (bgproutes/ris/routeviews VPs, BGP+BMP). API key from bgproutes.io; ~10 prefixes per key.",
    mrt_updates: "Polls a route-collector archive's update files (RouteViews, RIPE RIS .bz2 BGP4MP). Real collector BGP updates, ~15min file cadence. 'latest' start skips backlog; 'all' drains it.",
  };
  const srcList = Array.isArray(sources) ? sources : [];
  const statusDot = (st) => !st ? `<span class="sub">no status</span>`
    : st.connected ? `<span style="color:var(--ok,#4ade80)">up</span>` : `<span style="color:var(--err,#f87171)">down</span>`;
  srcEl.innerHTML = srcList.map((sc) => `
    <div class="feed-item" style="display:flex;justify-content:space-between;align-items:center">
      <span><b>${esc(sc.name)}</b> <span class="sub">${esc(sc.kind)}${sc.origin === "db" ? " · ui" : ""}${sc.status?.detail ? " · " + esc(sc.status.detail) : ""}</span><br>
      <span class="sub">${statusDot(sc.status)}${sc.status ? ` ${sc.status.updates} msgs` : ""}${sc.status?.last_update_at ? ` · last ${ago(sc.status.last_update_at)}` : ""}</span></span>
      <span>
        <button class="ghost small" data-src-en="${esc(sc.name)}" data-en="${sc.enabled ? 0 : 1}">${sc.enabled ? "disable" : "enable"}</button>
        <button class="ghost small" data-src-edit="${esc(sc.name)}">edit</button>
        ${sc.origin === "db" ? `<button class="danger small" data-src-del="${esc(sc.name)}">del</button>` : ""}
      </span></div>`).join("") || `<div class="sub">no sources configured</div>`;

  // add/edit form (doubles as editor: pick a row's edit button to load it)
  const formHtml = `
    <div style="margin-top:10px;border-top:1px solid var(--border,#333);padding-top:10px" id="src-form-wrap">
      <div class="form-row">
        <div><label>Name</label><input id="sc-name" placeholder="bgpr" ${srcList.length ? "" : ""}></div>
        <div><label>Kind</label><select id="sc-kind">${Object.keys(SRC_KINDS).map((k) => `<option value="${k}">${k}</option>`).join("")}</select></div>
        <div><label>&nbsp;</label><label style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="sc-enabled" checked> enabled</label></div>
      </div>
      <div id="sc-params"></div>
      <div class="sub" id="sc-hint" style="margin:4px 0 8px"></div>
      <div style="margin-top:8px;display:flex;gap:8px">
        <button class="ghost small" id="sc-save">+ Add source</button>
        <button class="ghost small" id="sc-cancel" style="display:none">cancel edit</button>
      </div>
      <div class="sub" style="margin-top:6px">config-file sources can be edited here too (creates a UI override); delete only applies to UI-managed rows.</div>
    </div>`;
  if (state.user) srcEl.innerHTML += formHtml;
  else srcEl.innerHTML += `<div class="sub" style="margin-top:8px">log in to manage sources</div>`;

  let editingName = null;
  const scParamsEl = $("#sc-params");
  const scHintEl = $("#sc-hint");
  const renderScParams = () => {
    const kind = $("#sc-kind").value;
    scHintEl.textContent = SRC_KIND_HINTS[kind] || "";
    scParamsEl.innerHTML = (SRC_KINDS[kind] || []).map((f) => {
      const id = `scp-${f.k}`;
      if (f.type === "select") {
        return `<div class="form-row"><div><label>${esc(f.label)}</label><select id="${id}">${f.opts.map((o) => `<option value="${o}"${o === f.def ? " selected" : ""}>${o}</option>`).join("")}</select></div></div>`;
      }
      if (f.type === "bool") {
        return `<div class="form-row"><div><label>${esc(f.label)}</label><select id="${id}"><option value="true"${f.def !== false ? " selected" : ""}>true</option><option value="false"${f.def === false ? " selected" : ""}>false</option></select></div></div>`;
      }
      if (f.type === "num") {
        return `<div class="form-row"><div><label>${esc(f.label)}</label><input id="${id}" type="number" placeholder="${f.def ?? ""}"></div></div>`;
      }
      if (f.type === "password") {
        return `<div class="form-row"><div><label>${esc(f.label)}</label><input id="${id}" type="password" placeholder="${esc(f.ph || "")}" autocomplete="off"></div></div>`;
      }
      return `<div class="form-row"><div><label>${esc(f.label)}</label><input id="${id}" placeholder="${esc(f.ph || "")}"></div></div>`;
    }).join("");
  };
  const collectScParams = () => {
    const kind = $("#sc-kind").value;
    const params = {};
    for (const f of (SRC_KINDS[kind] || [])) {
      const el = $(`#scp-${f.k}`);
      if (!el) continue;
      if (f.type === "select") { params[f.k] = el.value; continue; }
      if (f.type === "bool") { params[f.k] = el.value === "true"; continue; }
      if (f.type === "num") { const v = el.value.trim(); if (v !== "") params[f.k] = parseInt(v, 10); continue; }
      const v = el.value.trim();
      if (v === "") continue;
      params[f.k] = v;
    }
    return params;
  };
  const loadScIntoForm = (sc) => {
    editingName = sc.name;
    $("#sc-name").value = sc.name;
    $("#sc-name").disabled = true; // name is the key; delete+create to rename
    $("#sc-kind").value = sc.kind;
    $("#sc-enabled").checked = !!sc.enabled;
    renderScParams();
    for (const f of (SRC_KINDS[sc.kind] || [])) {
      const el = $(`#scp-${f.k}`);
      if (!el) continue;
      const v = sc.params?.[f.k];
      if (v === undefined || v === null) continue;
      if (f.secret) { el.value = ""; el.placeholder = v === "********" ? "******** (saved -- leave blank to keep)" : "(set)"; continue; }
      el.value = v;
    }
    $("#sc-save").textContent = "Save changes";
    $("#sc-cancel").style.display = "";
    scHintEl.textContent = `editing ${sc.name} (${sc.origin === "db" ? "ui-managed" : "config override"})`;
  };
  const resetScForm = () => {
    editingName = null;
    $("#sc-name").value = ""; $("#sc-name").disabled = false;
    $("#sc-kind").value = "ris_live";
    $("#sc-enabled").checked = true;
    renderScParams();
    $("#sc-save").textContent = "+ Add source";
    $("#sc-cancel").style.display = "none";
  };
  if (state.user && scParamsEl) {
    $("#sc-kind").onchange = renderScParams;
    renderScParams();
    $("#sc-cancel").onclick = resetScForm;
    $("#sc-save").onclick = async () => {
      try {
        const name = editingName || $("#sc-name").value.trim();
        if (!name) { toast("name required", true); return; }
        const kind = $("#sc-kind").value;
        const params = collectScParams();
        // keep stored secrets when the field was left blank/masked
        if (editingName) {
          const cur = srcList.find((x) => x.name === editingName);
          for (const f of (SRC_KINDS[kind] || [])) {
            if (!f.secret) continue;
            const pv = cur?.params?.[f.k];
            if (pv === "********" && (params[f.k] === undefined || params[f.k] === "")) params[f.k] = "********";
          }
        }
        const body = { kind, enabled: $("#sc-enabled").checked, params };
        if (editingName) {
          await api(`/source-configs/${encodeURIComponent(editingName)}`, { method: "PUT", body });
          toast("source updated");
        } else {
          await api("/source-configs", { method: "POST", body: { name, ...body } });
          toast("source added");
        }
        route();
      } catch (e) { toast(e.message, true); }
    };
    $$("#sources [data-src-en]").forEach((b) => (b.onclick = async () => {
      const name = b.dataset.srcEn;
      const cur = srcList.find((x) => x.name === name);
      if (!cur) return;
      const params = { ...(cur.params || {}) };
      // masked secrets round-trip as MASK -> server keeps stored value
      try {
        await api(`/source-configs/${encodeURIComponent(name)}`, { method: "PUT", body: {
          kind: cur.kind, enabled: b.dataset.en === "1", params } });
        route();
      } catch (e) { toast(e.message, true); }
    }));
    $$("#sources [data-src-edit]").forEach((b) => (b.onclick = () => {
      const cur = srcList.find((x) => x.name === b.dataset.srcEdit);
      if (cur) loadScIntoForm(cur);
    }));
    $$("#sources [data-src-del]").forEach((b) => (b.onclick = async () => {
      if (!confirm(`Delete UI-managed source "${b.dataset.srcDel}"?`)) return;
      await api(`/source-configs/${encodeURIComponent(b.dataset.srcDel)}`, { method: "DELETE" }).catch((e) => toast(e.message, true));
      route();
    }));
  }

  // layouts
  const lEl = $("#layouts");
  lEl.innerHTML = (layouts.layouts || []).map(([name, data]) =>
    `<div class="feed-item" style="display:flex;justify-content:space-between">
      <span class="mono">${esc(name)}</span>
      <span><button class="ghost small" data-lget="${esc(name)}">load</button>
      <button class="danger small" data-ldel="${esc(name)}">del</button></span></div>`).join("") ||
    `<div class="sub">none saved</div>`;
  const saveLayout = async () => {
    const name = prompt("Layout name:");
    if (!name) return;
    const data = { theme: state.theme, widgets: $("#main").dataset.widgets || [] };
    try { await api(`/layouts/${encodeURIComponent(name)}`, { method: "PUT", body: data }); toast("layout saved"); route(); }
    catch (e) { toast(e.message, true); }
  };
  lEl.innerHTML += `<div style="margin-top:8px"><button class="ghost small" id="l-save">Save current as layout</button></div>`;
  $("#l-save").onclick = saveLayout;
  $$("#layouts [data-lget]").forEach((b) => (b.onclick = async () => {
    const d = await api(`/layouts/${encodeURIComponent(b.dataset.lget)}`).catch(() => null);
    if (d?.theme) { state.theme = d.theme; applyTheme(); toast("layout loaded"); route(); }
  }));
  $$("#layouts [data-ldel]").forEach((b) => (b.onclick = async () => {
    await api(`/layouts/${encodeURIComponent(b.dataset.ldel)}`, { method: "DELETE" }).catch(() => {});
    route();
  }));
};

/* ---------------- auth screens ---------------- */
// Full-page setup (first run) or login gate (require_auth). Both
// end in location.reload() so boot() re-runs with the new session.
function renderAuth(mode) {
  if (mode === "setup") { renderSetupWizard(); return; }
  $("#main").innerHTML = `
    <div class="card" style="max-width:420px;margin:40px auto">
      <h2>Log in</h2>
      <div class="sub" style="margin-bottom:12px">This instance requires authentication for all API access.</div>
      <div class="form-row"><div><label>Username</label><input id="au-name" autocomplete="username"></div></div>
      <div class="form-row"><div><label>Password</label><input id="au-pass" type="password" autocomplete="current-password"></div></div>
      <div id="au-err" class="sub" style="color:var(--bad,#f66);min-height:1.2em"></div>
      <div style="margin-top:8px"><button id="au-go">Log in</button></div>
    </div>`;
  $("#au-go").onclick = async () => {
    const err = $("#au-err");
    err.textContent = "";
    try {
      await api("/auth/login", { method: "POST", body: {
        username: $("#au-name").value.trim(), password: $("#au-pass").value } });
      location.reload();
    } catch (e) { err.textContent = e.message; }
  };
  $("#au-pass")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") $("#au-go").click();
  });
}

// First-run wizard: admin account -> pick BGP sources -> optional
// first watch -> done. Sources go through /api/source-configs so they
// land in the DB (Settings -> BGP sources can edit them later).
function renderSetupWizard() {
  const needTok = !!state.auth?.token_required;
  const STEPS = ["Admin account", "Data sources", "First watch"];
  let step = 0;
  const card = document.createElement("div");
  card.className = "card";
  card.style.cssText = "max-width:560px;margin:40px auto";
  $("#main").innerHTML = "";
  $("#main").appendChild(card);

  const paint = () => {
    card.innerHTML = `
      <h2>Initial setup</h2>
      <div class="sub" style="margin-bottom:10px">Step ${step + 1} of ${STEPS.length} -- ${STEPS[step]}</div>
      <div id="wz-body"></div>
      <div id="wz-err" class="sub" style="color:var(--bad,#f66);min-height:1.2em"></div>
      <div style="margin-top:10px;display:flex;gap:8px;justify-content:space-between">
        <button class="ghost small" id="wz-back" ${step === 0 ? "disabled style='opacity:.4'" : ""}>back</button>
        <button id="wz-next"></button>
      </div>`;
    $("#wz-back").onclick = () => { if (step > 0) { step--; paint(); } };
    if (step === 0) paintAdmin();
    else if (step === 1) paintSources();
    else paintWatch();
  };
  const err = (m) => { $("#wz-err").textContent = m || ""; };

  const finish = () => location.reload();

  // ---- step 1: admin ----
  const paintAdmin = () => {
    $("#wz-body").innerHTML = `
      <div class="form-row"><div><label>Username</label><input id="wz-name" autocomplete="username"></div></div>
      <div class="form-row"><div><label>Password</label><input id="wz-pass" type="password" autocomplete="new-password"></div></div>
      <div class="form-row"><div><label>Confirm password</label><input id="wz-pass2" type="password" autocomplete="new-password"></div></div>
      ${needTok ? `<div class="form-row"><div><label>Setup token</label><input id="wz-token" type="password" placeholder="bootstrap_admin_token from config"></div></div>` : ""}
      <div class="sub">This admin can manage everything. You can add read-only users later under Settings.</div>`;
    $("#wz-next").textContent = "Create admin";
    $("#wz-next").onclick = async () => {
      err("");
      const username = $("#wz-name").value.trim();
      const password = $("#wz-pass").value;
      if (!username || !password) { err("username and password required"); return; }
      if (password !== $("#wz-pass2").value) { err("passwords do not match"); return; }
      if (password.length < 8) { err("password must be at least 8 characters"); return; }
      try {
        await api("/auth/bootstrap", { method: "POST", body: {
          username, password,
          token: needTok ? $("#wz-token").value : null } });
        await api("/auth/login", { method: "POST", body: { username, password } });
        step = 1; paint();
      } catch (e) { err(e.message); }
    };
    $("#wz-pass")?.addEventListener("keydown", (e) => { if (e.key === "Enter") $("#wz-next").click(); });
  };

  // ---- step 2: sources ----
  const SOURCE_PRESETS = [
    { name: "ris", kind: "ris_live", label: "RIPE RIS Live",
      desc: "Real-time BGP updates from RIPE route collectors. Recommended -- works with zero extra config.",
      params: { subscription_mode: "prefixes" } },
    { name: "irrd3", kind: "irrd3_feed", label: "irrd3.net feed",
      desc: "Polls irrd3.net's observed-BGP API for your watches -- snapshot coverage of more collectors. Pairs well with RIS Live.",
      params: { base_url: "https://irrd3.net", interval_secs: 60, max_prefixes: 50 } },
    { name: "rvupd", kind: "mrt_updates", label: "RouteViews updates",
      desc: "Route collector update files (route-views2 archive, .bz2 BGP4MP, ~15min cadence). Heavier feed -- full table churn, no API key needed.",
      params: { listing_url: "https://archive.routeviews.org/route-views2/bgpdata/{month}/UPDATES/", start_mode: "latest", poll_secs: 300, max_files: 4 } },
    { name: "bgpr", kind: "bgproutes_live", label: "bgproutes.io",
      desc: "Second live vantage-point mix (bgproutes/ris/routeviews, BGP+BMP). Needs a free API key from bgproutes.io.",
      params: { subscription_mode: "prefixes" }, needsKey: "api_key" },
  ];
  const paintSources = () => {
    // Config-file sources may already exist; don't offer to shadow
    // them with identical presets (a DB row would replace the
    // config spec, e.g. downgrade subscription_mode).
    api("/source-configs").then((existing) => {
      const have = new Set((Array.isArray(existing) ? existing : []).map((s) => s.name));
      $("#wz-body").innerHTML = `
      <div class="sub" style="margin-bottom:10px">Pick at least one BGP data source -- you can change this anytime under Settings &rarr; BGP sources.${have.size ? ` <b>${have.size} source(s) already configured:</b> ${[...have].map(esc).join(", ")}.` : ""}</div>
      <div id="wz-srcs">${SOURCE_PRESETS.map((p, i) => `
        <label style="display:flex;gap:10px;align-items:flex-start;padding:10px;border:1px solid var(--border,#333);border-radius:8px;margin-bottom:8px;cursor:pointer">
          <input type="checkbox" class="wz-src" value="${i}" ${i < 2 && !have.has(p.name) ? "checked" : ""} ${have.has(p.name) ? "disabled" : ""} style="margin-top:3px">
          <span><b>${p.label}</b> <span class="sub">(${p.kind})</span>${have.has(p.name) ? ` <span class="sub">-- already configured</span>` : ""}<br><span class="sub">${p.desc}</span>
          ${p.needsKey ? `<div style="margin-top:6px"><input class="wz-key" data-i="${i}" type="password" placeholder="API key" autocomplete="off" style="width:100%"></div>` : ""}
          </span></label>`).join("")}
      </div>
      <div class="sub">Nothing selected = finish setup and add sources later.</div>`;
    }).catch(() => {
      $("#wz-body").innerHTML = `<div class="sub">could not load existing sources</div>`;
    });
    $("#wz-next").textContent = "Continue";
    $("#wz-next").onclick = async () => {
      err("");
      const picked = [...$$("#wz-srcs .wz-src:checked")].map((c) => SOURCE_PRESETS[+c.value]);
      for (const p of picked) {
        const params = { ...p.params };
        if (p.needsKey) {
          const keyEl = $(`.wz-key[data-i="${SOURCE_PRESETS.indexOf(p)}"]`);
          const key = keyEl?.value.trim();
          if (!key) { err(`${p.label} needs an API key`); return; }
          params[p.needsKey] = key;
        }
        try {
          await api("/source-configs", { method: "POST", body: {
            name: p.name, kind: p.kind, enabled: true, params } });
        } catch (e) { err(`${p.label}: ${e.message}`); return; }
      }
      step = 2; paint();
    };
  };

  // ---- step 3: first watch (optional) ----
  const paintWatch = () => {
    $("#wz-body").innerHTML = `
      <div class="form-row"><div><label>Watch a prefix (optional)</label><input id="wz-pfx" placeholder="e.g. 1.1.1.0/24 or your own prefix"></div></div>
      <div class="sub">A watch enables the per-prefix checks (hijack, visibility, RPKI). Leave empty to explore first and add watches later from the Watches page.</div>`;
    $("#wz-next").textContent = "Finish setup";
    $("#wz-next").onclick = async () => {
      err("");
      const pfx = $("#wz-pfx").value.trim();
      if (pfx) {
        try {
          await api("/watches", { method: "POST", body: {
            prefix: pfx, enabled: true,
            hijack: true, visibility: true, rpki: true } });
        } catch (e) { err(`watch: ${e.message}`); }
      }
      finish();
    };
    $("#wz-pfx")?.addEventListener("keydown", (e) => { if (e.key === "Enter") $("#wz-next").click(); });
  };

  paint();
}

/* ---------- help ---------- */
pages.help = async (main) => {
  const sec = (title, body) => `<div class="card" style="margin-bottom:14px"><h3>${title}</h3>${body}</div>`;
  const tbl = (head, rows) => `<table><tr>${head.map((h) => `<th>${h}</th>`).join("")}</tr>${rows.map((r) =>
    `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</table>`;
  const code = (s) => `<code class="mono">${esc(s)}</code>`;

  main.innerHTML = `
    <div class="card" style="margin-bottom:14px"><h3>How it fits together</h3>
      <div class="grid cols-2">
        <div><b>Sources</b> <span class="sub">-- BGP data feeds</span><br>
          <span class="sub">RIS Live websocket for real-time updates, irrd3.net feed for periodic observed-BGP polls, optional MRT dumps for full-table baselines, bgproutes.io for a second live vantage-point mix. Manage them under Settings &rarr; BGP sources (no config-file edits needed; entries there shadow same-named config sources).</span></div>
        <div><b>Watches</b> <span class="sub">-- per-prefix checks you enable per watch</span><br>
          <span class="sub">Each watch is a prefix + expected ASN + a set of check flags. Alerts fire when a check trips.</span></div>
        <div><b>Monitors</b> <span class="sub">-- global periodic checks &amp; thresholds</span><br>
          <span class="sub">Tuning knobs and ASN/set-level checks that are not tied to one prefix (e.g. IRR set membership).</span></div>
        <div><b>Notifiers</b> <span class="sub">-- where alerts get delivered</span><br>
          <span class="sub">Slack, Discord, Telegram, JSON webhook or plain text. Group + severity filters decide what each endpoint sees.</span></div>
      </div></div>

    ${sec("Watch check flags", tbl(["Flag", "What it does"], [
      ["<b>hijack</b>", "Origin ASN changes away from the expected/first-seen ASN while the prefix is still announced"],
      ["<b>visibility</b>", "Peer or origin count for the prefix drops below configured thresholds (flap/partial-outage detection)"],
      ["<b>newprefix</b>", "A new more-specific prefix is announced under the watched prefix"],
      ["<b>rpki</b>", "RPKI ROV returns Invalid for the watch ASN (optionally also NotFound via monitor params)"],
      ["<b>roa</b>", "<i>always on</i> -- low-severity alert whenever the ROA set covering the watch changes"],
      ["<b>path_neighbors</b>", "Tracks AS-path neighbors around the watched prefix's origins; alerts on unexpected new neighbors"],
      ["<b>moas</b>", "Multiple origins each seen by enough peers (MOAS / possible hijack or legit anycast confusion)"],
      ["<b>irr</b>", "IRR journal route/route6 object changes under the watched prefix (irrd3.net events feed)"],
      ["<b>aspa</b>", "ASPA violations (RFC 9230): an AS in the path has an ASPA object but its upstream neighbor is not a declared provider"],
      ["<b>path_match</b>", "Custom regex matched against the AS path (regex field in the watch form)"]
    ]) + `<div class="sub" style="margin-top:8px">The <b>Recommended</b> preset enables hijack + visibility + rpki; <b>Security</b> adds moas, aspa and irr; <b>Full</b> enables everything.</div>`)}

    ${sec("Monitor kinds", tbl(["Kind", "Purpose", "Params"], [
      ["<b>hijack</b>", "Tune hijack sensitivity", code("threshold_min_peers")],
      ["<b>visibility</b>", "Tune visibility thresholds + sweep interval", code("threshold_min_peers, resolve_min_peers, confirm_seconds, interval_seconds")],
      ["<b>rpki</b>", "ROA coverage policy", code("check_uncovered: bool, threshold_min_peers")],
      ["<b>path_neighbors</b>", "Neighbor tracking threshold", code("threshold_min_peers")],
      ["<b>asn</b>", "Watch specific ASNs globally (asn monitor / misconfiguration alerts)", code("asns: [13335, ...]  or  asn: 13335")],
      ["<b>moas</b>", "MOAS peer threshold", code("threshold_min_peers")],
      ["<b>setmem</b>", "<b>IRR set membership</b> -- alerts when an ASN joins/leaves IRR sets or a set's member list changes", code("targets: [\"13335\", \"AS-CLOUDFLARE\"], interval_seconds (min 300, default 900)")]
    ]) + `<div class="sub" style="margin-top:8px">setmem targets: bare numbers or "AS&lt;n&gt;" are looked up in reverse (which sets contain them); anything else is expanded as a set name (who it contains). The form has dedicated fields -- no JSON needed. First check only records a baseline; diffs after that alert.</div>`)}

    ${sec("Notifiers", tbl(["Format", "Payload", "Setup"], [
      ["<b>slack</b>", code('{"text": "..."}'), "Slack incoming-webhook URL"],
      ["<b>discord</b>", code('{"content": "..."}'), "Discord webhook URL"],
      ["<b>telegram</b>", code('{"chat_id": ..., "text": "..."}'), "url = https://api.telegram.org/bot&lt;TOKEN&gt; (from @BotFather), config.chat_id = your chat id, -100... group, or @channel"],
      ["<b>json</b>", "full alert envelope", "any HTTP endpoint; verify with config.secret HMAC"],
      ["<b>text</b>", "plain-text summary line", "any HTTP endpoint"]
    ]) + `<div class="sub" style="margin-top:8px"><b>config.template</b> overrides the message text for chat formats with {var} placeholders: ` +
      code("{severity} {kind} {state} {event} {prefix} {asn} {summary} {count} {group} {dedup_key} {first_seen} {last_seen}") + `</div>
      <div class="sub">Other fields: <b>min_severity</b> filters by severity; <b>groups</b> (empty = all) matches the watch's group; <b>secret</b> adds an HMAC signature header.</div>`)}

    ${sec("Alert kinds", tbl(["Kind", "Raised by"], [
      ["hijack", "watch hijack flag"], ["visibility", "watch visibility flag + visibility sweep"],
      ["newprefix", "watch newprefix flag"], ["rpki", "watch rpki flag"],
      ["roa", "automatic ROA-diff sweep (all enabled watches)"], ["path", "path_neighbors + path_match"],
      ["moas", "watch moas flag"], ["irr", "IRR journal watcher"], ["aspa", "watch aspa flag"],
      ["misconfiguration", "asn monitor"], ["setmem", "setmem monitor"]
    ]) + `<div class="sub" style="margin-top:8px">Alerts dedup on a key: repeats bump the count instead of flooding. Resolved alerts auto-clear when the condition clears (where applicable) or can be acked/silenced/resolved manually.</div>`)}

    ${sec("Lookup page", `<div class="sub">Enter any prefix to see collector-observed BGP paths (origins, MOAS badge, ASPA stats), covering IRR route objects and local monitor state -- works for prefixes you do not watch. Add an ASN for an RPKI ROV check. Click any AS hop in a path to open the AS explorer (observed BGP + which IRR sets contain it).</div>`)}

    ${sec("Auth & roles", `<div class="sub"><b>admin</b> can do everything incl. user management. <b>user</b> (read-only) can view all pages and change their own password / manage their own API keys, but cannot mutate watches, monitors, notifiers or other users. <b>require_auth</b> in the config gates every route incl. GETs; without it reads are open and only writes need login. API keys (Settings) work as Bearer tokens for scripts.</div>`)}

    ${sec("Config file quick reference", `<div class="mono sub" style="font-size:12px;line-height:1.7">
sources[] kinds (also manageable in Settings &rarr; BGP sources, no config edit needed):
<b>ris_live</b> (params: url, subscription_mode=prefixes|all, host, moreSpecific passthrough),
<b>irrd3_feed</b> (params: base_url, interval_secs, max_prefixes), <b>mrt_dump</b> (TABLE_DUMP_V2 snapshots),
<b>bgproutes_live</b> (params: api_key or BGP_API_KEY env, subscription_mode=prefixes|key; ~10 prefixes per key),
<b>mrt_updates</b> (params: listing_url with {month}, file_regex, collector, poll_secs, max_files, start_mode=latest|all, prefix, peer_asn -- RouteViews/RIS update archives).<br>
Key options: <b>rtr_addr</b> + <b>rtr_addrs</b> (RFC 8210 ROA/ASPA sync, per-source serials), <b>irrd3_url</b>,
<b>require_auth</b>, <b>bootstrap_admin_token</b>, <b>fadeoff_secs</b>, <b>notify_interval_secs</b>,
<b>roa_snapshot_secs</b>, <b>alert_retention_days</b>, <b>update_repo</b> (GitHub slug for update checks).<br>
Env overrides: XBGPMON_RTR_ADDR, XBGPMON_RTR_ADDRS.</div>`)}
  `;
};

/* ---------------- router / ws ---------------- */
function route() {
  if (state.auth?.needs_setup) { renderAuth("setup"); return; }
  if (state.auth?.require_auth && !state.user) { renderAuth("login"); return; }
  const hash = location.hash.replace(/^#\/?/, "") || "dash";
  state.route = hash.split("?")[0];
  $$("#nav a").forEach((a) => a.classList.toggle("active",
    a.dataset.route === state.route));
  const main = $("#main");
  (pages[state.route] || pages.dash)(main).catch((e) => {
    main.innerHTML = `<div class="card">error: ${esc(e.message)}</div>`;
  });
}

function renderUserBox() {
  $("#userbox").innerHTML = state.user
    ? `<span>${esc(state.user.username)}</span>`
    : `<button class="ghost small" id="ub-login">log in</button>`;
  const b = $("#ub-login");
  if (b) b.onclick = () => renderAuth("login");
}

function connectWs() {
  try { state.ws?.close(); } catch {}
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/api/ws/events`);
  state.ws = ws;
  ws.onopen = () => { $("#conn").className = "conn ok"; $("#conn-label").textContent = "live"; };
  ws.onclose = () => {
    $("#conn").className = "conn bad"; $("#conn-label").textContent = "reconnecting";
    setTimeout(connectWs, 3000);
  };
  ws.onerror = () => ws.close();
  ws.onmessage = (m) => {
    let ev; try { ev = JSON.parse(m.data); } catch { return; }
    if (ev.type === "stats") { state.stats = ev; onStats(ev); }
    else if (ev.type === "alert") { onAlert(ev.alert); }
    else if (ev.type === "alert_update") { onAlertUpdate(ev); }
    else if (ev.type === "source") { renderSources(); }
    else if (ev.type === "lagged") { /* ignore */ }
  };
}

function onStats(st) {
  renderStats();
  renderSources();
}
function onAlert(a) {
  // prepend to open feed if on dashboard
  const feed = $("#feed");
  if (feed && state.route === "dash") {
    const div = document.createElement("div");
    div.innerHTML = alertRow(a);
    feed.prepend(div.firstElementChild);
    while (feed.children.length > 25) feed.lastElementChild.remove();
  }
  refreshBadge();
  if (state.route === "alerts") route();
}
function onAlertUpdate() { refreshBadge(); if (state.route === "alerts") route(); }

function renderFooter() {
  const el = $("#foot");
  if (!el) return;
  const v = state.version;
  const sha = v?.git_sha && v.git_sha !== "unknown" ? ` · ${esc(v.git_sha)}` : "";
  const ver = v?.version ? `v${v.version}${sha}` : "";
  const upd = v?.update_available && v.latest_version
    ? `<a class="upd" href="${esc(v.release_url || "#")}" target="_blank" rel="noopener">update available: ${esc(v.latest_version)}</a>`
    : "";
  el.innerHTML = `
    <img src="/logo.svg" alt="">
    <span>xBGPMon ${esc(ver)}</span>
    <span>by <a href="https://github.com/XodoTechnology" target="_blank" rel="noopener">Xodo Technology</a></span>
    <span>open-source BGP monitor</span>
    ${upd}`;
}

/* ---------------- boot ---------------- */
async function boot() {
  applyTheme();
  renderUserBox();
  try { state.version = await api("/version"); } catch {}
  renderFooter();
  try { state.auth = await api("/auth/status"); } catch { state.auth = {}; }
  try { const d = await api("/auth/me"); state.user = d.user; } catch {}
  renderUserBox();
  if (state.auth.needs_setup) { renderAuth("setup"); return; }
  if (state.auth.require_auth && !state.user) { renderAuth("login"); return; }
  connectWs();
  refreshBadge();
  window.addEventListener("hashchange", route);
  route();
}
boot();
