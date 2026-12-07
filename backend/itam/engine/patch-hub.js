// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
const fs = require('node:fs');
const { body, param } = require('./check');
const { classify } = require('./hardening');
const LC = require('./lifecycle');
const IK = require('./intel-kit');
const ZYB_ORG = require('./brand');
/*
 * Unified Patch Management ({P} = /api/itam; IT Operations -> Patch Management). One answer to "is every IT asset patched?" -
 * servers, desktops and laptops, switches and routers, wireless controllers and their access points, firewalls and databases -
 * joined from what the platform already reads. Nothing is installed, scheduled or changed from here: each asset links to the page
 * where its patching is done under its own four-eyes plan (Update Studio, Desktop Patch Management, H3C Switch Manager firmware
 * plans, FortiGate Administration firmware plans, H3C Wireless, Cisco Update Manager, Databases) - only pages the organisation has
 * switched on (brand pages_off): a page that is off is never linked.
 *   sources    Update Studio (servers: Endpoint Central, the agent, the hypervisor reads, the UPD-01..07 rules), Endpoint Central
 *              (desktops: missing / critical-missing patches, last contact), CrowdStrike Falcon (a sensor N-2 or older, where Falcon
 *              is connected), Azure Update Manager (Azure VMs in the register, matched by name or private IP: critical / security
 *              patches waiting from the Update Manager assessment read by Azure Cloud Servers - plans there), Cisco Update Manager (IOS / IOS-XE / NX-OS / ASA: target release, PSIRT advisories and their
 *              deadlines), the SIEM's patch feed (GET /api/soc/netops/patch-feed, 10 s time limit, kept 60 s; when the SIEM does
 *              not answer the H3C / FortiGate / wireless assets are "not measured: the SIEM is unavailable"):
 *                - H3C switches: Comware release against the target per model and the switch's open upgrade plan (H3C Switch Manager)
 *                - FortiGates: FortiOS against FortiManager's target per model, the administrator's baseline / minimum per FortiOS
 *                  train ("fortigate 7.2") or platform, what FortiGuard offers for the running branch, FortiCare / FortiGuard
 *                  licence expiry, the open firmware plan; a FortiGate the SIEM cannot read is "not measured: <why>" - a pinned
 *                  certificate that no longer matches says Re-pin certificate. No PSIRT advisory feed is read (none is connected,
 *                  and no internet call is added): the baselines stand in, and the page says so
 *                - H3C wireless: the controller's and each AP's software version, parsed from read-only "display" output by key
 *                  names - NOT YET VERIFIED against a real WX2880X: "not parsed" stays not measured, never guessed
 *              the database inventory (engine + version read with a read-only login), the vulnerability scanner (open findings
 *              whose fix is a vendor patch, aged against the SLA), end of life (lifecycle.js rules on OS / firmware / model text),
 *              and the administrator's baseline release per platform for what has no vendor feed here.
 *   status     per asset the WORST of what its sources say: end of life > overdue (a deadline passed) > behind > current.
 *              An asset no source measures is "not measured" with what to connect - never current. An approved exception
 *              (reason, compensating control, end date <= 180 days, a different named person approves) shows the asset as
 *              excepted until the date; it then counts again - nothing renews silently.
 *   per asset  days behind (since the platform first saw it behind - its own history), the days a known fix has been available
 *              (the scanner's first sighting of a vendor-fix finding, or since the platform first saw a newer target / offer),
 *              criticality, the priority with every point named.
 *   ML         (explainable, from the platform's own history - intel-kit.js: one snapshot a day of the counts per class and
 *              status, 400 kept) patch age per class (median, p90 of days behind); patch velocity per class (least squares of
 *              the share current per day); a forecast of when each class reaches 100 % at that velocity with a band (none below
 *              14 days of history); outliers - assets far behind their class's p90, flagged by robust z (median / MAD).
 *   AI         "Ask about patching" - read-only tools (summary, assets), through intel-kit / ai-guard (budget, redaction,
 *              untrusted tool output, UNTRUSTED_RULE); it can change nothing.
 *   GET  /patching                               viewer    summary, classes, assets, ML, policy, exceptions
 *   POST /patching/policy                        admin     {sla{critical, high, medium, low}, fresh_days, baselines[{class, platform, target, minimum?, note?}]}
 *   POST /patching/exceptions                    operator  {key, reason, compensating, until}
 *   POST /patching/exceptions/:id/decide         admin     {decision: approved|rejected, comment} - never the requester
 *   POST /patching/exceptions/:id/revoke         admin     {reason}
 *   POST /patching/ask                           operator  {question} - read-only advisor                            audited
 * Every state change is audited (patching.*) with who, role, IP and what changed.
 */
const DAY = 86400000;
const CLASSES = ['server', 'desktop', 'network', 'wireless', 'firewall', 'database'];
const CLABEL = { server: 'Servers', desktop: 'Desktops & laptops', network: 'Switches & routers', wireless: 'Wireless (controllers & APs)', firewall: 'Firewalls', database: 'Databases' };
// the page that patches an asset, by class and vendor - the first one the organisation has switched on (brand pages_off)
const PAGES = {
  'server:azure': [['azure-cloud.html', 'Azure Cloud Servers - Update Manager plans']], server: [['update-studio.html', 'Update Studio']], desktop: [['desktop-patches.html', 'Desktop Patch Management']], database: [['databases.html', 'Databases']],
  'network:h3c': [['h3c-switches.html', 'H3C Switch Manager - firmware plans']], 'network:cisco': [['cisco-update.html', 'Cisco Update Manager']], network: [['lifecycle.html', 'End of life']],
  'firewall:fortigate': [['fortigate-admin.html', 'FortiGate Administration - firmware plans'], ['fortigate-fleet.html', 'FortiGate fleet']], 'firewall:cisco': [['cisco-update.html', 'Cisco Update Manager'], ['lifecycle.html', 'End of life']], firewall: [['lifecycle.html', 'End of life']],
  'wireless:h3c': [['h3c-wireless.html', 'H3C Wireless']], wireless: [['lifecycle.html', 'End of life']],
};
const ANCHOR = { 'h3c-switches.html': 1, 'fortigate-admin.html': 1 };   // these pages open one device from #<id>
const SEV = ['critical', 'high', 'medium', 'low'];
const DEF_SLA = { critical: 15, high: 30, medium: 90, low: 180 };
const RANKS = { eol: 4, overdue: 3, behind: 2, current: 1 };
const STATUSES = ['current', 'behind', 'overdue', 'eol', 'not_measured'];
const VER_RE = /^[A-Za-z]{0,2}[0-9][0-9A-Za-z.()_-]{0,39}$/, PLAT_RE = /^[a-z0-9][a-z0-9 ._-]{0,39}$/;
const CLOSED = { disposed: 1, retired: 1, lost: 1, stolen: 1, archived: 1 };
const SERVICE = /^(duty|system|core|ai|svc|service|agent|bot)[:._-]/i;
const MIN_HISTORY = 14, FEED_MS = 60000, FEED_TIMEOUT = 10000;
const lc = (s) => String(s == null ? '' : s).toLowerCase().trim();
const clip = (s, n) => String(s == null ? '' : s).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n || 200);
const bad = (msg, status = 400) => Object.assign(new Error(msg), { status });
const critW = (c) => ({ critical: 30, high: 20, medium: 10, low: 5 }[lc(c)] || 0);
const isProd = (a) => { const e = lc(a.environment || a.env || a.tier); if (e) return /prod|live/.test(e) && !/non.?prod|pre.?prod/.test(e); return !/(^|[-_.])(dev|test|tst|uat|qa|stg|stage|dr|lab|sandbox)([-_.\d]|$)/.test(lc(a.name || a.hostname)); };
const short = (n) => lc(n).split('.')[0];
const safeKey = (s) => String(s).replace(/[^A-Za-z0-9_.:-]/g, '_').slice(0, 100);
// numeric release compare (9.4.2 < 9.10.1; 15.0.4385.2 > 15.0.4375; R6343P03 < R6343P05); non-numeric parts compared as text
function cmpVer(a, b) {
  const pa = String(a).split(/[^0-9A-Za-z]+/).filter(Boolean), pb = String(b).split(/[^0-9A-Za-z]+/).filter(Boolean);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] || '0', y = pb[i] || '0', nx = /^\d+$/.test(x), ny = /^\d+$/.test(y);
    const c = nx && ny ? Number(x) - Number(y) : x.localeCompare(y, undefined, { numeric: true });
    if (c) return c < 0 ? -1 : 1;
  }
  return 0;
}
const verOf = (t) => (/\bv?(\d+\.\d+(?:\.\d+){0,3})/i.exec(String(t || '')) || [])[1] || '';
const trainOf = (v) => { const m = /^v?(\d+)\.(\d+)\./.exec(String(v || '')); return m ? m[1] + '.' + m[2] : ''; };

function classOf(a) {
  const t = lc(a.type);
  if (['firewall', 'utm'].includes(t)) return 'firewall';
  if (['wireless_controller', 'wlc', 'ap', 'access_point', 'wireless_ap', 'wireless', 'access point'].includes(t)) return 'wireless';
  if (['switch', 'router', 'network', 'core switch'].includes(t)) return 'network';
  if (['desktop', 'laptop', 'workstation', 'pc', 'thin_client'].includes(t)) return 'desktop';
  const c = classify(a); if (!c) return null;
  if (c.kind === 'firewall') return 'firewall';
  if (c.kind === 'ios') return 'network';
  if (c.platform === 'windows_client') return 'desktop';
  return 'server';
}
function vendorOf(a) { const v = lc([a.vendor, a.os, a.model, a.sys_descr].filter(Boolean).join(' ')); return /forti/.test(v) ? 'fortigate' : /\bh3c\b|comware|hpe? ?comware/.test(v) ? 'h3c' : /cisco/.test(v) ? 'cisco' : ''; }
function platformOf(a, cls) {
  const c = classify(a), v = vendorOf(a);
  if (cls === 'firewall') return v === 'fortigate' ? 'fortigate' : c && c.platform && c.platform !== 'network' ? c.platform : (lc(a.vendor).split(/\s+/)[0] || 'unknown');
  if (cls === 'network') return v === 'cisco' ? 'cisco' : v === 'h3c' ? ('h3c ' + lc(a.model || '')).trim() : (lc(a.vendor).split(/\s+/)[0] || 'unknown');
  if (cls === 'wireless') return v === 'h3c' ? ('h3c ' + lc(a.model || '')).trim() : (lc(a.vendor).split(/\s+/)[0] || 'unknown');
  return (c && c.platform) || 'unknown';
}
// small statistics, explained on the page: median / p90, least squares with its standard errors, robust z
function quant(a, q) { const s = a.slice().sort((x, y) => x - y); if (!s.length) return null; const p = (s.length - 1) * q, i = Math.floor(p); return s[i] + (s[Math.min(i + 1, s.length - 1)] - s[i]) * (p - i); }
function fit(pts) {
  const n = pts.length; if (n < 2) return null;
  const mx = pts.reduce((a, p) => a + p.x, 0) / n, my = pts.reduce((a, p) => a + p.y, 0) / n, sxx = pts.reduce((a, p) => a + (p.x - mx) ** 2, 0);
  const b = sxx ? pts.reduce((a, p) => a + (p.x - mx) * (p.y - my), 0) / sxx : 0, a0 = my - b * mx;
  const sse = pts.reduce((a, p) => a + (p.y - (a0 + b * p.x)) ** 2, 0), s = n > 2 ? Math.sqrt(sse / (n - 2)) : 0;
  return { a: a0, b, s, se_b: sxx ? s / Math.sqrt(sxx) : 0, mx, sxx, n };
}
// velocity and forecast of one class from the daily history: pts = [{date, pct, current}] oldest first
function velocity(pts, now) {
  const P = pts.filter((p) => p.pct != null && Number.isFinite(p.pct));
  if (P.length < MIN_HISTORY) return { enough: false, days: P.length, why: 'needs ' + MIN_HISTORY + ' days of the platform\'s own history (' + P.length + ' so far) before a velocity or a forecast' };
  const x0 = Date.parse(P[0].date + 'T00:00:00Z') / DAY, F = fit(P.map((p) => ({ x: Date.parse(p.date + 'T00:00:00Z') / DAY - x0, y: p.pct })));
  const C = fit(P.filter((p) => p.current != null).map((p) => ({ x: Date.parse(p.date + 'T00:00:00Z') / DAY - x0, y: p.current })));
  const xl = Date.parse(P[P.length - 1].date + 'T00:00:00Z') / DAY - x0, yl = F.a + F.b * xl, last = P[P.length - 1].pct, day = (x) => new Date((x0 + x) * DAY).toISOString().slice(0, 10);
  const out = { enough: true, days: P.length, slope_pct_per_week: Math.round(F.b * 7 * 10) / 10, moved_per_week: C ? Math.round(C.b * 7 * 10) / 10 : null, current_pct: last,
    method: 'least squares over ' + P.length + ' daily snapshots of the share current; the band is the 95 % range of the slope (± 1.96 standard errors)' };
  if (last >= 100) return Object.assign(out, { reached: true, why: 'every measured asset of this class is current' });
  if (F.b <= 0.001) return Object.assign(out, { reached: false, eta: null, why: 'not moving toward 100 % at the current velocity (' + out.slope_pct_per_week + ' points a week)' });
  const at = (slope) => (slope > 0.001 ? Math.ceil(Math.max(0, (100 - yl) / slope)) : null), mid = at(F.b), early = at(F.b + 1.96 * F.se_b), late = at(F.b - 1.96 * F.se_b);
  out.eta = day(xl + mid); out.eta_early = early != null ? day(xl + early) : null; out.eta_late = late != null ? day(xl + late) : null;
  out.why = '+' + out.slope_pct_per_week + ' points a week - 100 % projected ' + out.eta + (out.eta_early ? ' (between ' + out.eta_early + ' and ' + (out.eta_late || 'no upper bound: the slow end of the band does not reach it') + ')' : '') + '; a projection from past pace, not a promise';
  // the forecast line with its prediction band, weekly, for the chart (at most 26 weeks ahead)
  const horizon = Math.min(182, Math.max(28, (late || mid) + 7)); out.series = [];
  for (let k = 0; k <= horizon; k += 7) { const x = xl + k, y = F.a + F.b * x, w = 1.96 * F.s * Math.sqrt(1 + 1 / F.n + (x - F.mx) ** 2 / (F.sxx || 1));
    out.series.push({ date: day(x), pct: Math.min(100, Math.round(y * 10) / 10), lo: Math.min(100, Math.max(0, Math.round((y - w) * 10) / 10)), hi: Math.min(100, Math.round((y + w) * 10) / 10) }); }
  return out;
}
// robust z of each value against its class: 0.6745 (x - median) / MAD; flagged when beyond the class's p90 and z >= 3
function outliers(values) {
  if (values.length < 7) return { enough: false, why: 'needs 7 assets with a days-behind figure (' + values.length + ')' };
  const med = quant(values, 0.5), mad = quant(values.map((v) => Math.abs(v - med)), 0.5), p90 = quant(values, 0.9);
  return { enough: true, median: med, mad, p90, z: (x) => (mad ? Math.round(0.6745 * (x - med) / mad * 10) / 10 : null), flag: (x) => !!mad && x > p90 && 0.6745 * (x - med) / mad >= 3 };
}

function createPatchHub(app, opts = {}) {
  const now = opts.now || Date.now, store = app.store, iso = () => new Date(now()).toISOString();
  const L = app.log || { info() {}, warn() {}, every() {} };
  const warnEvery = (k, msg, f) => (L.every ? L.every('patching:' + k, 600000, 'warn', msg, f) : L.warn(msg, f));
  const C = { cfg: () => store.collection('patch_cfg'), exc: () => store.collection('patch_exceptions'), seen: () => store.collection('patch_seen') };
  const audit = (who, action, target, detail) => { if (app.audit) app.audit({ by: who.user, role: who.role || '', ip: who.ip || '', action, target, detail }); };
  const A = () => app.addons || {};
  const OFF = new Set((opts.pagesOff || ZYB_ORG.pages_off || []).map((p) => String(p).replace(/\.html$/, '')));
  const pageOn = (p) => !OFF.has(p.replace(/\.html$/, ''));
  function pageFor(cls, vendor, anchor) {
    const list = (PAGES[cls + ':' + vendor] || []).concat(PAGES[cls] || []), hit = list.find(([p]) => pageOn(p));
    if (!hit) return null;
    return { page: hit[0] + (anchor && ANCHOR[hit[0]] ? '#' + encodeURIComponent(anchor) : ''), label: hit[1] };
  }
  function connectText(cls) {
    const on = (p) => pageOn(p);
    const t = {
      server: 'connect Endpoint Central or install the IT Asset Management agent, or connect its hypervisor (Update Studio)',
      desktop: 'connect ManageEngine Endpoint Central (IT Operations -> ManageEngine) so its patch state is read',
      network: ['H3C: a read-only SSH login per switch (Integration Hub -> H3C switches) and the target release per model (H3C Switch Manager -> Firmware)', on('cisco-update.html') ? 'Cisco: an SSH login for the AI Network Engineer and a target release (Cisco Update Manager)' : '', 'other vendors: record the firmware on the asset and set a baseline release below'].filter(Boolean).join('; '),
      wireless: 'add the H3C wireless controller in the Integration Hub (H3C wireless controllers) with a read-only SSH login and trust its SSH host key, then set the baseline release per controller / AP model below',
      firewall: 'FortiGate: connect it to the SIEM (Integration Hub -> Fortinet FortiGate: through FortiManager, standalone with its pinned certificate, or on the LAN) and set the FortiOS target per model (FortiGate Administration -> Firmware targets; no FortiManager needed) or a baseline / minimum per FortiOS train below (platform "fortigate 7.2"); other firewalls: record the firmware and set a baseline',
      database: 'add a read-only database login in Asset Discovery -> Credentials so the version is read (Databases), and set a baseline release for its engine below',
    };
    return t[cls];
  }
  function policy() { const v = ((C.cfg().get('policy') || {}).value) || {}; return { sla: Object.assign({}, DEF_SLA, v.sla || {}), fresh_days: v.fresh_days || 7, baselines: v.baselines || [] }; }

  // ---------- the SIEM's patch feed (H3C switches, FortiGates, H3C wireless): a time limit; when it fails, the state says why
  const sc = ((app.config && app.config.discovery) || {}).siem || {};
  const FEED = { v: { state: 'not_read', why: 'not read yet' }, at: 0, inflight: null };
  async function siemGet(path) {
    if (opts.siem) return opts.siem('GET', path);
    if (!sc.secret_file) throw Object.assign(new Error('the SIEM link is not configured (discovery.siem.secret_file) - run the platform update'), { notConnected: true });
    let sec = String((opts.readFile || ((p) => fs.readFileSync(p, 'utf8')))(sc.secret_file)).trim();
    if (sec.startsWith('{')) { try { sec = String(JSON.parse(sec).proxy_secret || ''); } catch (e) { sec = ''; /* not JSON: refused below */ } }
    if (sec.length < 16) throw Object.assign(new Error('the SIEM proxy secret is missing'), { notConnected: true });
    const base = String(sc.base_url || 'http://127.0.0.1:9120').replace(/\/+$/, ''), prefix = sc.prefix || '/api/soc';
    const r = await require('./discovery/httpc').request(base + prefix + path, { method: 'GET', headers: { 'X-Sentra-Proxy-Secret': sec, 'X-Auth-User': 'system:itam-patching', 'X-Auth-Role': 'viewer', Accept: 'application/json' }, timeoutMs: FEED_TIMEOUT, deadlineMs: FEED_TIMEOUT });
    return { status: r.status, json: r.json };
  }
  async function refreshFeed(force) {
    if (!force && FEED.at && now() - FEED.at < (opts.feedMs != null ? opts.feedMs : FEED_MS)) return FEED.v;
    if (FEED.inflight) return FEED.inflight;
    FEED.inflight = (async () => {
      try {
        const r = await Promise.race([siemGet('/netops/patch-feed'), new Promise((ok, no) => { const t = setTimeout(() => no(new Error('no answer within ' + FEED_TIMEOUT / 1000 + ' s')), FEED_TIMEOUT + 500); if (t.unref) t.unref(); })]);
        if (r.status === 404) FEED.v = { state: 'unavailable', why: 'the SIEM does not have the patch feed yet - run the platform update' };
        else if (r.status !== 200 || !r.json) FEED.v = { state: 'unavailable', why: 'the SIEM answered HTTP ' + r.status + (r.json && r.json.error ? ' ' + clip(r.json.error, 120) : '') };
        else FEED.v = { state: 'live', at: iso(), data: r.json };
      } catch (e) {
        FEED.v = { state: e.notConnected ? 'not_connected' : 'unavailable', why: (e.notConnected ? '' : 'the SIEM did not answer: ') + clip(e.message, 200) };
        if (!e.notConnected) warnEvery('feed', 'patching: the SIEM patch feed was not read', { err: clip(e.message, 160) });
      } finally { FEED.at = now(); FEED.inflight = null; }
      return FEED.v;
    })();
    return FEED.inflight;
  }

  // ---------- each source, read once per view; a missing or failing one is named, never filled in
  function sources() {
    const out = { notes: {}, us: new Map(), ec: [], cisco: new Map(), db: [], vuln: new Map(), falcon: new Map(), azure: new Map(), azureIp: new Map() };
    const read = (k, fn) => { try { fn(); } catch (e) { out.notes[k] = 'read failed: ' + String(e.message).slice(0, 160); warnEvery(k, 'patching: ' + k + ' read failed', { err: clip(e.message, 160) }); } };
    read('update_studio', () => { const U = A().updateStudio; if (!U) { out.notes.update_studio = 'Update Studio is not installed'; return; } for (const s of U.model().servers || []) out.us.set(s.id, s); });
    read('endpoint_central', () => { const m = A().manageengine; if (!m) { out.notes.endpoint_central = 'the Endpoint Central integration is not installed'; return; } out.ec = m.computers().computers || []; });
    read('cisco', () => { const cu = A().ciscoUpdate; if (!cu) { if (pageOn('cisco-update.html')) out.notes.cisco = 'Cisco Update Manager is not installed'; return; } for (const d of cu.view().devices || []) out.cisco.set(lc(d.name), d); });
    read('falcon', () => { const f = A().falcon; if (!f || typeof f.view !== 'function') return; for (const h of f.view('viewer').hosts || []) if (h.hostname) out.falcon.set(short(h.hostname), h); });
    // Azure VMs (azure-cloud.js): the Update Manager assessment per VM - matched to the register by name or private IP
    read('azure', () => { const z = A().azureCloud; if (!z || typeof z.view !== 'function') return; const v = z.view('viewer'); if (v.sections && v.sections.patches && v.sections.patches.ok === false) out.notes.azure = 'Update Manager could not be read with the Azure credential (' + v.sections.patches.error + ')';
      for (const x of v.vms || []) { if (x.name) out.azure.set(lc(x.name), x); for (const ip of x.ips || []) if (!out.azureIp.has(ip)) out.azureIp.set(ip, x); } });
    read('databases', () => { out.db = store.collection('db_inventory').all((r) => !r.error || (r.server && r.server.version)); });
    read('scanner', () => {
      const t = now(), P = policy();
      for (const f of store.collection('vulnscan_findings').all((x) => x.status === 'open' && SEV.includes(x.severity))) {
        if (f.risk && f.risk.state === 'approved' && Date.parse(f.risk.until) > t) continue;   // risk accepted on the scanner page
        if (f.solution_type && !/vendorfix/i.test(f.solution_type)) continue;                   // only what a vendor patch fixes
        const age = f.first_seen ? Math.floor((t - Date.parse(f.first_seen)) / DAY) : null, sla = P.sla[f.severity];
        const h = out.vuln.get(f.host) || out.vuln.set(f.host, { critical: 0, high: 0, medium: 0, low: 0, overdue: 0, oldest: 0, worst_overdue: null }).get(f.host);
        h[f.severity]++; if (age != null && age > sla) { h.overdue++; if (!h.worst_overdue || SEV.indexOf(f.severity) < SEV.indexOf(h.worst_overdue)) h.worst_overdue = f.severity; } if (age != null) h.oldest = Math.max(h.oldest, age);
      }
    });
    return out;
  }
  function findEc(list, a) {
    const names = [lc(a.hostname), lc(a.name)].filter(Boolean), sh = names.map((n) => n.split('.')[0]), ip = a.mgmt_ip || a.ip;
    return list.find((c) => c.asset_id === a.id) || list.find((c) => names.includes(lc(c.name)) || sh.includes(lc(c.name).split('.')[0])) || (ip ? list.find((c) => c.ip === ip) : null) || null;
  }

  // ---------- the SIEM devices, each with how it reads into a patch status (pure over the feed)
  function siemDevices(feed, t) {
    const out = [], D = (feed && feed.state === 'live' && feed.data) || null;
    if (!D) return out;
    const sw = D.switches || {}, fg = D.fortigates || {}, wl = D.wireless || {};
    for (const s of sw.state === 'live' ? sw.items || [] : []) out.push({ kind: 'h3c', id: s.id, name: s.name, ip: s.ip, site: s.site, cls: 'network', vendor: 'h3c', model: s.model,
      apply(it, add) {
        it.platform = ('h3c ' + lc(s.model)).trim(); if (s.version) it.version = s.release || s.version; it.anchor = s.id;
        if (!s.version) add(null, 'H3C Switch Manager', s.can_read ? 'firmware not read yet - Read now on the switch (H3C Switch Manager)' : 'firmware not read: no read-only SSH login, or its SSH host key is not trusted (Integration Hub -> H3C switches)', 0);
        else if (s.target) { it.vendor_target = true; it.fix_version = s.behind ? s.target : null;
          if (s.behind) add('behind', 'H3C Switch Manager', it.version + ' is behind the target ' + s.target + ' for ' + (s.model || 'its model'), 10);
          else add('current', 'H3C Switch Manager', it.version + ' is on the target ' + s.target + ' (or newer)', 0); }
        else add(null, 'H3C Switch Manager', it.version + ' - no target release set for ' + (s.model || 'this model') + ' (H3C Switch Manager -> Firmware -> targets) and no baseline below', 0);
        if (s.plan) it.plan = { id: s.plan.id, status: s.plan.status, name: 'Comware ' + (s.plan.target || ''), window: s.plan.window || null };
      } });
    for (const f of fg.state === 'live' ? fg.items || [] : []) out.push({ kind: 'fgt', id: f.id, name: f.name, ip: f.ip, site: f.site, cls: 'firewall', vendor: 'fortigate', model: f.model,
      apply(it, add) {
        const ver = String(f.firmware || '').replace(/^v/i, '');
        it.platform = 'fortigate'; it.anchor = f.name; if (ver) { it.version = ver; it.train = 'fortigate ' + trainOf(ver); }
        if (!ver) {
          const why = f.error || (f.conn === 'down' ? 'the FortiGate is not connected' : 'FortiOS not read yet');
          it.unmeasured_why = 'not measured: ' + why + (f.cert_error ? ' - Re-pin certificate (Integration Hub -> the FortiGate -> Re-pin certificate)' : '');
          add(null, 'FortiGate fleet', it.unmeasured_why, 0);
        } else {
          if (f.target) { it.vendor_target = true;
            if (cmpVer(ver, f.target) < 0) { it.fix_version = f.target; add('behind', 'FortiOS target', 'FortiOS ' + ver + ' is behind the target ' + f.target + ' for ' + (f.model || 'its model'), 10); }
            else add('current', 'FortiOS target', 'FortiOS ' + ver + ' meets the target ' + f.target + ' for ' + (f.model || 'its model'), 0); }
          if (f.offered_branch && cmpVer(ver, f.offered_branch) < 0) { it.fix_version = it.fix_version || f.offered_branch; add('behind', 'FortiGuard', 'FortiOS ' + f.offered_branch + ' is offered for the ' + trainOf(ver) + ' branch (runs ' + ver + ') - read its release notes for the fixed PSIRT advisories', 6); }
          else if (f.offered_branch) add('current', 'FortiGuard', 'runs the newest FortiOS FortiGuard offers on its ' + trainOf(ver) + ' branch', 0);
          if (f.error) add(null, 'FortiGate fleet', 'partly read: ' + f.error + (f.cert_error ? ' - Re-pin certificate' : ''), 0);
        }
        for (const l of f.licences || []) {
          if (!l.expires) continue; const days = Math.round((Date.parse(l.expires + 'T00:00:00Z') - Date.parse(new Date(t).toISOString().slice(0, 10) + 'T00:00:00Z')) / DAY);
          if (days < 0) add('behind', 'FortiGuard licence', l.name + ' expired ' + (-days) + ' day(s) ago - no more ' + (/forticare|support/i.test(l.name) ? 'firmware downloads or support' : 'signature updates') + ' for it', 8);
          else if (days <= 60) add(null, 'FortiGuard licence', l.name + ' expires in ' + days + ' day(s) (' + l.expires + ') - renew before it lapses', 0);
        }
        if (f.plan) it.plan = { id: f.plan.id, status: f.plan.status, name: 'FortiOS ' + (f.plan.target || ''), window: f.plan.window || null };
      } });
    if (wl.state === 'live') {
      for (const c of wl.controllers || []) out.push({ kind: 'wlc', id: c.id, name: c.name, ip: c.ip, site: c.site, cls: 'wireless', vendor: 'h3c', model: c.model,
        apply(it, add) {
          it.platform = ('h3c ' + lc(c.model || 'wx')).trim(); if (c.version) it.version = c.version; it.parser_unverified = true;
          if (!c.ssh || !c.hostkey) add(null, 'H3C Wireless', 'not measured: no read-only SSH login, or its SSH host key is not trusted (Integration Hub -> H3C wireless controllers)', 0);
          else if (c.error && !c.version) add(null, 'H3C Wireless', 'not measured: the last read failed - ' + c.error, 0);
          else if (!c.parsed) add(null, 'H3C Wireless', 'version not parsed' + (c.note ? ' (' + c.note + ')' : '') + ' - the WX2880X parser is not yet verified: an administrator compares the raw read (H3C Wireless)', 0);
        } });
      for (const a of wl.aps || []) out.push({ kind: 'ap', id: (a.controller || 'wlc') + ':' + a.name, name: a.name, ip: a.ip, site: '', cls: 'wireless', vendor: 'h3c', model: a.model,
        apply(it, add) {
          it.platform = ('h3c ' + lc(a.model || 'ap')).trim(); if (a.version) it.version = a.version; it.parser_unverified = true;
          if (!a.version) add(null, 'H3C Wireless', 'AP software version not read' + (wl.ap_versions && wl.ap_versions.parsed === false ? ': not parsed (' + (wl.ap_versions.note || '') + ')' : wl.ap_versions ? '' : ' yet (read every 6 h)') + ' - the WX2880X parser is not yet verified', 0);
          if (a.state === 'down') add(null, 'H3C Wireless', 'the AP is not running on the controller', 0);
        } });
    }
    return out;
  }

  // ---------- the model (feed: the SIEM's last answer; the view refreshes it first)
  function model(feed) {
    feed = feed || FEED.v;
    const S = sources(), P = policy(), t = now(), rules = LC.compile(((app.config && app.config.discovery) || {}).lifecycle && app.config.discovery.lifecycle.rules);
    const exc = C.exc().all(), excBy = new Map(), seen = new Map(C.seen().all().map((r) => [r.id, r]));
    for (const x of exc) if (x.state === 'approved' && Date.parse(x.until) > t) excBy.set(x.key, x);
    const base = (cls, plat) => (plat ? P.baselines.find((b) => b.class === cls && b.platform === lc(plat)) || null : null);
    const items = [];
    const feedOk = feed && feed.state === 'live';
    function evaluate(it, text) {
      const sig = [], add = (state, source, txt, points) => sig.push({ state, source, text: txt, points: points || 0 });
      // end of life
      const e = LC.evaluate(text, rules, t);
      if (e.status === 'eol') add('eol', 'end of life', (e.product || 'this release') + ' is past vendor end of support' + (e.eol ? ' (' + e.eol + ')' : '') + ' - no more security patches', 30);
      else if (e.status === 'soon') add('current', 'end of life', (e.product || 'this release') + ' reaches end of support on ' + e.eol + ' (' + e.days + ' days) - plan the upgrade', 5);
      it.eol = e.eol || e.status === 'eol' ? { product: e.product || '', date: e.eol || null, days: e.days == null ? null : e.days, status: e.status } : null;
      // baseline release: per FortiOS train first, then per platform (what has no vendor target here)
      const b = !it.vendor_target ? base(it.class, it.train) || base(it.class, it.platform) : null;
      if (b) {
        const on = b.platform;
        if (!it.version) add(null, 'baseline', 'baseline ' + b.target + ' is set for ' + on + ' but the running version is not recorded', 0);
        else if (b.minimum && cmpVer(it.version, b.minimum) < 0) { it.fix_version = it.fix_version || b.target; add('behind', 'baseline', it.version + ' is below the minimum ' + b.minimum + ' for ' + on + ' - must be upgraded', 20); }
        else if (cmpVer(it.version, b.target) < 0) { it.fix_version = it.fix_version || b.target; add('behind', 'baseline', it.version + ' is behind the baseline ' + b.target + ' for ' + on, 8); }
        else add('current', 'baseline', it.version + ' meets the baseline ' + b.target + ' for ' + on, 0);
      } else if (!it.vendor_target && it.version && ['network', 'wireless', 'firewall'].includes(it.class) && it.vendor && it.vendor !== 'cisco') {
        add(null, 'baseline', 'runs ' + it.version + ' - set a baseline release for ' + (it.train || it.platform) + ' below to measure it', 0);
      }
      // scanner: open findings whose fix is a vendor patch
      const v = it.ip ? S.vuln.get(it.ip) : null;
      if (v) {
        const n = v.critical + v.high + v.medium + v.low; it.scanner_oldest = v.oldest;
        if (v.overdue) add('overdue', 'vulnerability scanner', v.overdue + ' finding(s) past the ' + v.worst_overdue + ' SLA (' + P.sla[v.worst_overdue] + ' days) - ' + n + ' open with a vendor fix, oldest ' + v.oldest + ' days', Math.min(40, 20 + 5 * v.overdue) + (v.worst_overdue === 'critical' ? 10 : 0));
        else add('behind', 'vulnerability scanner', n + ' open finding(s) with a vendor fix (' + SEV.filter((s) => v[s]).map((s) => v[s] + ' ' + s).join(', ') + '), within SLA', Math.min(20, 8 * v.critical + 4 * v.high + v.medium));
      }
      it.signals = sig.concat(it.signals || []);
      const all = it.signals.filter((x) => x.state);
      it.status = all.length ? all.reduce((w, x) => (RANKS[x.state] > RANKS[w] ? x.state : w), 'current') : 'not_measured';
      if (!all.length) it.reason = it.unmeasured_why || CONNECT_OF(it.class);
      // days behind (the platform's own history) and the days a known fix has been available (scanner sighting or the platform's)
      const rec = seen.get(it.key), late = it.status === 'behind' || it.status === 'overdue' || it.status === 'eol';
      it.days_behind = late && rec && rec.behind_since ? Math.max(0, Math.floor((t - Date.parse(rec.behind_since)) / DAY)) : null;
      const fixSeen = late && rec && rec.fix_since ? Math.max(0, Math.floor((t - Date.parse(rec.fix_since)) / DAY)) : null;
      it.fix_days = late ? (it.scanner_oldest != null || fixSeen != null ? Math.max(it.scanner_oldest || 0, fixSeen || 0) : null) : null;
      it.fix_from = it.fix_days == null ? null : (it.scanner_oldest != null && it.scanner_oldest >= (fixSeen || 0) ? 'the scanner\'s first sighting of a finding with a vendor fix' : 'the platform first saw ' + (it.fix_version || 'a newer release') + ' as the target / offer');
      const pts = [];
      if (critW(it.criticality)) pts.push({ points: critW(it.criticality), text: 'criticality ' + it.criticality });
      if (it.prod) pts.push({ points: 10, text: 'production' });
      for (const x of it.signals) if (x.points && x.state && x.state !== 'current') pts.push({ points: x.points, text: x.source + ': ' + x.text });
      if (it.status === 'not_measured') pts.push({ points: 10, text: 'patch state unknown' });
      if (it.days_behind != null && it.days_behind > 30) pts.push({ points: it.days_behind > 90 ? 10 : 5, text: 'behind for ' + it.days_behind + ' days' });
      if (it.fix_days != null && it.fix_days > 90) pts.push({ points: 5, text: 'a known fix available for ' + it.fix_days + ' days' });
      it._pts = pts;
      it.vendor = it.vendor || '';
      const pg = pageFor(it.class, it.vendor, it.anchor);
      it.page = pg ? pg.page : null; it.page_label = pg ? pg.label : 'patched outside the platform (no page for it here)';
      items.push(it);
    }
    const CONNECT_OF = (cls) => connectText(cls);
    // the SIEM devices, matched to the register by name, short name or address; the rest listed on their own
    const devs = siemDevices(feed, t), byName = new Map(), byIp = new Map(), used = new Set();
    for (const d of devs) { for (const n of [lc(d.name), short(d.name)]) if (n && !byName.has(d.cls + '|' + n)) byName.set(d.cls + '|' + n, d); if (d.ip && !byIp.has(d.ip)) byIp.set(d.ip, d); }
    const match = (a, cls) => { for (const k of [lc(a.name), lc(a.hostname), short(a.name), short(a.hostname)]) { const d = k && (byName.get(cls + '|' + k) || (cls === 'network' || cls === 'wireless' ? byName.get((cls === 'network' ? 'wireless' : 'network') + '|' + k) : null)); if (d && !used.has(d)) return d; } const ip = a.mgmt_ip || a.ip; const d = ip && byIp.get(ip); return d && !used.has(d) && (d.cls === cls || (cls !== 'firewall' && d.cls !== 'firewall')) ? d : null; };
    // assets in the register
    for (const a of store.collection('assets').all((x) => !CLOSED[lc(x.status)]).slice(0, 20000)) {
      let cls = classOf(a); if (!cls) continue;
      const it = { key: 'asset:' + a.id, asset_id: a.id, name: a.name || a.hostname || a.asset_tag || a.id, class: cls, vendor: vendorOf(a), platform: platformOf(a, cls), ip: a.mgmt_ip || a.ip || '', site: a.site || a.location || '',
        criticality: a.criticality || '', prod: isProd(a), version: a.firmware || a.os_version || verOf(a.os) || '', signals: [] };
      if (it.class === 'firewall' && it.vendor === 'fortigate' && it.version) it.train = 'fortigate ' + trainOf(it.version);
      const add = (state, source, txt, points) => it.signals.push({ state, source, text: txt, points: points || 0 });
      if (cls === 'server' && S.us.has(a.id)) {
        const s = S.us.get(a.id); if (s.version) it.version = s.version;
        const crit = s.checks.find((c) => c.rule === 'UPD-01' && c.state === 'fail');
        if (crit) add('behind', 'Update Studio', crit.detail, Math.min(40, 10 * ((s.ec && s.ec.critical) || 1)));
        for (const c of s.checks.filter((x) => x.state === 'fail' && x.rule !== 'UPD-01' && x.rule !== 'UPD-02')) add('behind', 'Update Studio', c.rule + ': ' + c.detail, c.rule === 'UPD-04' ? 10 : 5);
        const fresh = s.checks.find((c) => c.rule === 'UPD-02');
        if (s.compliant === true) add('current', 'Update Studio', 'every measured update rule passes', 0);
        else if (fresh && fresh.state === 'fail') add(null, 'Update Studio', fresh.detail, 10);
      } else if (cls === 'desktop' || (cls === 'server' && !A().updateStudio)) {
        const c = findEc(S.ec, a);
        if (c) {
          const stale = !c.last_contact || t - c.last_contact > P.fresh_days * DAY;
          if (stale) add(null, 'Endpoint Central', c.last_contact ? 'last agent contact ' + Math.floor((t - c.last_contact) / DAY) + ' days ago - patch state is stale' : 'the agent has not reported', 0);
          else if (c.critical > 0) add('behind', 'Endpoint Central', c.critical + ' critical patch(es) missing' + (c.missing > c.critical ? ', ' + c.missing + ' in all' : ''), Math.min(40, 10 * c.critical));
          else if (c.missing > 0) add('behind', 'Endpoint Central', c.missing + ' patch(es) missing, none critical', Math.min(10, c.missing));
          else if (c.missing === 0) add('current', 'Endpoint Central', 'no missing patch', 0);
        }
      }
      if (cls === 'server') {
        const z = S.azure.get(lc(a.name)) || S.azure.get(lc(a.hostname)) || ((a.mgmt_ip || a.ip) ? S.azureIp.get(a.mgmt_ip || a.ip) : null);
        if (z) {
          it.vendor = 'azure'; it.azure_vm = z.id;
          const P = z.patches;
          if (!P) add(null, 'Azure Update Manager', z.patch_state === 'not read' ? 'Update Manager not readable with the Azure credential' : 'not assessed by Update Manager - switch on periodic assessment for the VM', 0);
          else if (P.critical > 0) add('behind', 'Azure Update Manager', P.critical + ' critical patch(es) waiting' + (P.security ? ', ' + P.security + ' security' : '') + (P.reboot_pending ? ' · reboot pending' : ''), Math.min(40, 10 * P.critical));
          else if (P.security > 0) add('behind', 'Azure Update Manager', P.security + ' security patch(es) waiting' + (P.reboot_pending ? ' · reboot pending' : ''), Math.min(20, 4 * P.security));
          else add('current', 'Azure Update Manager', 'no critical or security patch waiting' + (P.other ? ' (' + P.other + ' other)' : ''), 0);
        }
      }
      if (cls === 'server' || cls === 'desktop') {
        const h = S.falcon.get(short(a.hostname || a.name));
        if (h && h.behind != null && h.behind >= 2) add('behind', 'CrowdStrike Falcon', 'sensor ' + h.agent_version + ' is ' + h.behind + ' releases behind the newest on ' + h.platform + ' (N-2 or older)', 5);
      }
      if (cls === 'network' || cls === 'firewall') {
        const d = S.cisco.get(lc(a.name)) || S.cisco.get(lc(a.hostname));
        if (d) {
          it.platform = 'cisco ' + d.ostype; it.vendor = 'cisco'; if (d.version) it.version = d.version;
          if (d.status === 'on-target' || d.status === 'behind' || d.status === 'below-minimum') it.vendor_target = true;
          if (d.overdue) add('overdue', 'Cisco Update Manager', d.overdue + ' PSIRT advisory deadline(s) passed on ' + d.version + (d.target ? ' - target ' + d.target : ''), 20 + ({ Critical: 20, High: 10 }[d.worst] || 0));
          else if (d.status === 'below-minimum' || d.status === 'behind') add('behind', 'Cisco Update Manager', d.why + (d.advisories.length ? ' · ' + d.advisories.length + ' advisory(ies), worst ' + d.worst : ''), d.status === 'below-minimum' ? 20 : 8 + ({ Critical: 20, High: 10, Medium: 4 }[d.worst] || 0));
          else if (d.status === 'on-target') add(d.advisories.length ? 'behind' : 'current', 'Cisco Update Manager', d.advisories.length ? 'on target but ' + d.advisories.length + ' advisory(ies) on ' + d.version + ' - check the target fixes them' : d.why, d.advisories.length ? 5 : 0);
          else add(null, 'Cisco Update Manager', d.why, 0);
          if (d.target && d.status !== 'on-target') it.fix_version = d.target;
          if (d.plan) it.plan = { id: d.plan.id, status: d.plan.status, name: d.plan.name };
        }
      }
      if (cls === 'network' || cls === 'firewall' || cls === 'wireless') {
        const d = it.vendor !== 'cisco' ? match(a, cls) : null;
        if (d) { used.add(d); it.class = d.cls; it.vendor = d.vendor; it.siem = d.kind; if (!it.site && d.site) it.site = d.site; if (!it.ip && d.ip) it.ip = d.ip; d.apply(it, add); }
        else if (!feedOk && (it.vendor === 'h3c' || it.vendor === 'fortigate' || cls === 'wireless')) add(null, 'SIEM', 'not measured: ' + (feed && feed.why ? feed.why : 'the SIEM is unavailable') + ' - H3C, FortiGate and wireless versions come from the SIEM', 0);
      }
      evaluate(it, [a.os, a.os_version, a.firmware, a.sys_descr, a.vendor, a.model, it.vendor === 'fortigate' && it.version ? 'FortiOS ' + it.version : ''].filter(Boolean).join(' '));
    }
    // the SIEM's devices that are not in the register: listed on their own (add them to the register to give them an owner)
    for (const d of devs) {
      if (used.has(d)) continue;
      const it = { key: 'siem:' + d.kind + ':' + safeKey(d.id), siem: d.kind, name: d.name, class: d.cls, vendor: d.vendor, platform: d.vendor, ip: d.ip || '', site: d.site || '', criticality: '', prod: isProd({ name: d.name }), version: '', signals: [], unregistered: true };
      d.apply(it, (state, source, txt, points) => it.signals.push({ state, source, text: txt, points: points || 0 }));
      evaluate(it, [d.vendor === 'fortigate' && it.version ? 'FortiOS ' + it.version : '', d.vendor === 'h3c' ? 'H3C ' + (d.model || '') + ' ' + (it.version || '') : ''].join(' '));
    }
    // databases (not assets of their own: the instance on a server)
    for (const r of S.db) {
      const sv = r.server || {}, label = { oracle: 'Oracle', mssql: 'SQL Server', postgres: 'PostgreSQL', mysql: 'MySQL' }[r.engine] || r.engine;
      const it = { key: 'db:' + r.id, db_id: r.id, name: (r.host || r.ip) + ' · ' + label + (sv.instance ? ' ' + sv.instance : ''), class: 'database', vendor: '', platform: r.engine, ip: r.ip || '', site: '', criticality: '', prod: isProd({ name: r.host || '' }),
        version: sv.version || '', signals: [] };
      const a = r.asset_id ? store.collection('assets').get(r.asset_id) : null; if (a) { it.criticality = a.criticality || ''; it.prod = isProd(a); it.asset_id = a.id; it.site = a.site || a.location || ''; }
      if (r.at && t - Date.parse(r.at) > P.fresh_days * DAY) it.signals.push({ state: null, source: 'database inventory', text: 'version last read ' + Math.floor((t - Date.parse(r.at)) / DAY) + ' days ago', points: 0 });
      it.ip = '';   // the server's own findings are counted on the server, not again on its database
      evaluate(it, label + ' ' + (sv.version || '') + ' ' + (sv.edition || '') + ' ' + (sv.banner || ''));
    }
    // ML: patch age per class, and outliers by robust z (explained per asset)
    const age = {}, OUT = {};
    for (const k of CLASSES) {
      const vals = items.filter((i) => i.class === k && i.days_behind != null).map((i) => i.days_behind);
      age[k] = { n: vals.length, median: vals.length ? Math.round(quant(vals, 0.5)) : null, p90: vals.length ? Math.round(quant(vals, 0.9)) : null };
      OUT[k] = outliers(vals);
    }
    for (const i of items) {
      const o = OUT[i.class]; i.outlier = null;
      if (o.enough && i.days_behind != null && o.flag(i.days_behind)) { i.outlier = { z: o.z(i.days_behind), p90: Math.round(o.p90), median: Math.round(o.median), why: i.days_behind + ' days behind against a class median of ' + Math.round(o.median) + ' and p90 of ' + Math.round(o.p90) + ' (robust z ' + o.z(i.days_behind) + ')' }; i._pts.push({ points: 5, text: 'far behind its class: ' + i.outlier.why }); }
      const ex = excBy.get(i.key);
      i.exception = ex ? { id: ex.id, until: ex.until, reason: ex.reason, compensating: ex.compensating, approved_by: ex.decided_by } : null;
      i.priority = ex ? 0 : Math.min(100, i._pts.reduce((n, p) => n + p.points, 0)); i.points = i._pts; delete i._pts;
    }
    items.sort((x, y) => y.priority - x.priority || (RANKS[y.status] || 0) - (RANKS[x.status] || 0) || String(x.name).localeCompare(String(y.name)));
    const cnt = (L0, f) => L0.filter(f).length;
    const classes = CLASSES.map((k) => { const L0 = items.filter((i) => i.class === k), m = L0.filter((i) => i.status !== 'not_measured');
      const vend = [...new Set(L0.map((i) => i.vendor).filter(Boolean))], links = [];
      for (const v of vend.concat([''])) { const p = pageFor(k, v); if (p && !links.some((x) => x.page === p.page)) links.push(p); }
      return { class: k, label: CLABEL[k], page: links[0] ? links[0].page : null, links, connect: connectText(k), total: L0.length, measured: m.length, coverage: L0.length ? Math.round(m.length / L0.length * 100) : null,
        current: cnt(L0, (i) => i.status === 'current'), behind: cnt(L0, (i) => i.status === 'behind'), overdue: cnt(L0, (i) => i.status === 'overdue'), eol: cnt(L0, (i) => i.status === 'eol'),
        not_measured: L0.length - m.length, excepted: cnt(L0, (i) => i.exception), pct: m.length ? Math.round(cnt(m, (i) => i.status === 'current') / m.length * 100) : null, age: age[k] }; });
    const m = items.filter((i) => i.status !== 'not_measured');
    const platforms = {};
    const addPlat = (i, plat) => { const k = i.class + '|' + plat; const p = platforms[k] = platforms[k] || { class: i.class, platform: plat, assets: 0, versions: {}, baseline: base(i.class, plat), vendor_target: 0 }; p.assets++; if (i.vendor_target) p.vendor_target++; if (i.version) p.versions[i.version] = (p.versions[i.version] || 0) + 1; };
    for (const i of items) { addPlat(i, i.platform); if (i.train && i.train !== i.platform) addPlat(i, i.train); }
    const notes = Object.assign({}, S.notes);
    if (!feedOk) notes.siem = 'SIEM patch feed: ' + ((feed && feed.why) || 'not read') + ' - H3C switches, FortiGates and wireless are not measured from it';
    else { const D = feed.data || {};
      for (const [k, lbl] of [['switches', 'H3C switches'], ['fortigates', 'FortiGates'], ['wireless', 'H3C wireless']]) if (D[k] && D[k].state !== 'live') notes['siem_' + k] = lbl + ': ' + (D[k].why || D[k].state);
      if (D.fortigates && D.fortigates.advisories && !D.fortigates.advisories.connected) notes.fortiguard_psirt = D.fortigates.advisories.why;
      if (D.wireless && D.wireless.state === 'live') notes.wireless_parser = D.wireless.note; }
    // per source: how many assets it measures (a status) or mentions, and what to connect when it measures none
    const SRC = [['update_studio', 'Update Studio', ['Update Studio'], connectText('server')], ['endpoint_central', 'ManageEngine Endpoint Central', ['Endpoint Central'], connectText('desktop')],
      ['azure', 'Azure Update Manager (Azure VMs)', ['Azure Update Manager'], 'connect Azure (Azure Cloud Servers -> Connect Azure), add the VMs to the asset register and switch on periodic assessment in Update Manager'],
      ['falcon', 'CrowdStrike Falcon (sensor versions)', ['CrowdStrike Falcon'], 'connect CrowdStrike Falcon (Security -> CrowdStrike Falcon) - only a sensor N-2 or older is counted'],
      pageOn('cisco-update.html') ? ['cisco', 'Cisco Update Manager', ['Cisco Update Manager'], 'give the AI Network Engineer an SSH login and set a target release (Cisco Update Manager)'] : null,
      ['siem_switches', 'H3C Switch Manager (SIEM)', ['H3C Switch Manager'], 'a read-only SSH login per H3C switch (Integration Hub -> H3C switches) and the target release per model (H3C Switch Manager -> Firmware)'],
      ['siem_fortigates', 'FortiGate fleet (SIEM)', ['FortiOS target', 'FortiGuard', 'FortiGate fleet', 'FortiGuard licence'], 'connect each FortiGate to the SIEM (Integration Hub -> Fortinet FortiGate) and set the FortiOS target per model (FortiGate Administration -> Firmware targets; no FortiManager needed) or a baseline per FortiOS train below'],
      ['siem_wireless', 'H3C Wireless (SIEM)', ['H3C Wireless'], connectText('wireless')], ['baseline', 'Administrator baselines', ['baseline'], 'set a baseline release (and minimum) per platform in the Policy below'],
      ['scanner', 'Vulnerability scanner', ['vulnerability scanner'], 'scan the server and network ranges (Vulnerability Management) - findings with a vendor fix are aged against the SLA'],
      ['eol', 'End of life (lifecycle rules)', ['end of life'], 'record the OS / firmware on each asset so the lifecycle rules can match it'], ['databases', 'Database inventory', ['database inventory'], connectText('database')]].filter(Boolean);
    const srcNote = (id) => notes[id] || (id.startsWith('siem_') && !feedOk ? notes.siem : '');
    const srcCov = SRC.map(([id, label, names, connect]) => { const has = (i, st) => (i.signals || []).some((x) => names.includes(x.source) && (!st || x.state));
      const measured = items.filter((i) => has(i, true)).length + (id === 'databases' ? items.filter((i) => i.class === 'database' && i.version && !has(i, true)).length : 0), mentions = items.filter((i) => has(i)).length;
      return { id, label, measures: measured, mentions, state: srcNote(id) ? 'not_connected' : measured ? 'live' : mentions ? 'partial' : 'no_data', why: srcNote(id) || '', connect }; });
    return { at: iso(), policy: P, classes, items: items.slice(0, 5000), notes, sources: srcCov, platforms: Object.values(platforms).sort((a, b) => b.assets - a.assets),
      feed: { state: feed ? feed.state : 'not_read', why: feed && feed.why ? feed.why : '', at: feed && feed.at ? feed.at : null },
      exceptions: exc.sort((a, b) => String(b.requested_at).localeCompare(String(a.requested_at))).slice(0, 300).map((x) => Object.assign({}, x, { active: x.state === 'approved' && Date.parse(x.until) > t, expired: x.state === 'approved' && Date.parse(x.until) <= t })),
      summary: { assets: items.length, measured: m.length, current: cnt(m, (i) => i.status === 'current'), behind: cnt(m, (i) => i.status === 'behind'), overdue: cnt(m, (i) => i.status === 'overdue'), eol: cnt(m, (i) => i.status === 'eol'),
        not_measured: items.length - m.length, excepted: cnt(items, (i) => i.exception), pending_exceptions: cnt(exc, (x) => x.state === 'pending'), outliers: cnt(items, (i) => i.outlier),
        pct: m.length ? Math.round(cnt(m, (i) => i.status === 'current') / m.length * 100) : null, coverage: items.length ? Math.round(m.length / items.length * 100) : null },
      note: 'Measured from what the platform already reads; an asset no source reports on is not measured, never patched. Patching itself is done on each asset\'s own page, under its own change and four-eyes approval.' };
  }
  // the counts per class and status as one daily snapshot (intel-kit history) - the velocity reads these
  function counts(v) { const o = { classes: {} }; for (const c of v.classes) o.classes[c.class] = { total: c.total, measured: c.measured, current: c.current, behind: c.behind, overdue: c.overdue, eol: c.eol, not_measured: c.not_measured, pct: c.pct };
    o.all = { total: v.summary.assets, measured: v.summary.measured, current: v.summary.current, behind: v.summary.behind, overdue: v.summary.overdue, eol: v.summary.eol, not_measured: v.summary.not_measured, pct: v.summary.pct }; return o; }
  function ml(v) {
    const H = K.history(), out = { history: H.map((h) => ({ date: h.id, classes: Object.fromEntries(Object.entries(h.classes || {}).map(([k, x]) => [k, { pct: x.pct, current: x.current }])), all: h.all ? { pct: h.all.pct, current: h.all.current } : null })), velocity: {} };
    for (const k of CLASSES.concat(['all'])) out.velocity[k] = velocity(H.map((h) => { const x = k === 'all' ? h.all : (h.classes || {})[k]; return { date: h.id, pct: x ? x.pct : null, current: x ? x.current : null }; }), now());
    out.age = Object.fromEntries(v.classes.map((c) => [c.class, c.age]));
    out.method = { age: 'days behind = since the platform first saw the asset behind (its own history, kept per asset); median and p90 per class', velocity: 'least squares of the share current per day over the daily snapshots (400 kept); none below ' + MIN_HISTORY + ' days', outliers: 'robust z = 0.6745 (x - median) / MAD of days behind in the class; flagged above the class p90 with z >= 3' };
    return out;
  }
  async function view(who) {
    const f = await refreshFeed(false), v = model(f);
    v.ml = ml(v); v.can_act = ['operator', 'admin'].includes(who.role); v.can_admin = who.role === 'admin'; v.ai = K.aiStatus();
    return v;
  }
  // hourly (guarded, rescheduled in finally - intel-kit start): when each asset fell behind and since when a fix is known, and the
  // day's snapshot of the counts. Platform bookkeeping, not a person's change: not audited (patching.* audits the people's actions)
  async function track() {
    const v = model(await refreshFeed(true)), t = iso();
    for (const i of v.items) {
      const r = C.seen().get(i.key), late = i.status === 'behind' || i.status === 'overdue' || i.status === 'eol';
      if (i.status === 'current') { if (r) C.seen().remove(i.key); continue; }
      if (!late) continue;   // not measured: what was known is kept
      const n = Object.assign({ id: i.key }, r || {});
      if (!n.behind_since) n.behind_since = t;
      if (i.fix_version && !n.fix_since) { n.fix_since = t; n.fix_version = i.fix_version; }
      if (!r || n.behind_since !== r.behind_since || n.fix_since !== r.fix_since) C.seen().put(n);
    }
    await K.snapshot(() => counts(v));
    return { items: v.items.length };
  }

  // ---------- policy (administrator)
  function savePolicy(input, who) {
    if (SERVICE.test(String(who.user || ''))) throw bad('a person sets the patch policy', 403);
    const b = body(input || {}).int('fresh_days', { min: 1, max: 60 }).done();
    const cur = ((C.cfg().get('policy') || {}).value) || {};
    if (input && input.sla !== undefined) {
      if (!input.sla || typeof input.sla !== 'object' || Array.isArray(input.sla)) throw bad('sla must be {critical, high, medium, low} in days');
      const sla = {}; for (const [k, v] of Object.entries(input.sla)) { if (!SEV.includes(k)) throw bad('sla.' + String(k).slice(0, 20) + ' is not a severity (critical, high, medium, low)'); if (!Number.isInteger(v) || v < 1 || v > 365) throw bad('sla.' + k + ' must be a whole number of days 1-365'); sla[k] = v; }
      const mm = Object.assign({}, DEF_SLA, sla); if (!(mm.critical <= mm.high && mm.high <= mm.medium && mm.medium <= mm.low)) throw bad('sla: critical <= high <= medium <= low');
      cur.sla = sla;
    }
    if (input && input.baselines !== undefined) {
      if (!Array.isArray(input.baselines) || input.baselines.length > 100) throw bad('baselines must be a list of at most 100');
      const seen = new Set();
      cur.baselines = input.baselines.map((x, i) => {
        const r = body(x).oneOf('class', CLASSES, { required: true }).str('platform', { required: true, max: 40 }).str('target', { required: true, max: 40 }).str('minimum', { max: 40 }).str('note', { max: 300 }).done();
        r.platform = lc(r.platform);
        if (!PLAT_RE.test(r.platform)) throw bad('baselines[' + i + '].platform: letters, digits, space . _ - only (e.g. fortigate, fortigate 7.2, h3c wa6320, oracle, mssql)');
        if (!VER_RE.test(r.target)) throw bad('baselines[' + i + '].target is not a release (e.g. 7.4.5 or R5447P03)');
        if (r.minimum && !VER_RE.test(r.minimum)) throw bad('baselines[' + i + '].minimum is not a release');
        if (r.minimum && cmpVer(r.minimum, r.target) > 0) throw bad('baselines[' + i + '].minimum must not be newer than the target');
        const k = r.class + '|' + r.platform; if (seen.has(k)) throw bad('baselines[' + i + ']: ' + r.class + ' / ' + r.platform + ' is listed twice'); seen.add(k);
        return r;
      });
    }
    if (b.fresh_days !== undefined) cur.fresh_days = b.fresh_days;
    C.cfg().put({ id: 'policy', value: cur, by: who.user, at: iso() });
    audit(who, 'patching.policy', 'policy', { sla: cur.sla, fresh_days: cur.fresh_days, baselines: (cur.baselines || []).map((x) => x.class + '/' + x.platform + ' ' + x.target + (x.minimum ? ' min ' + x.minimum : '')) });
    return policy();
  }

  // ---------- exceptions: a patch that cannot be installed yet, with a compensating control, approved by another person
  const nextId = () => 'PX-' + String(C.exc().all().reduce((mx, x) => Math.max(mx, Number(String(x.id).split('-')[1]) || 0), 0) + 1).padStart(5, '0');
  function requestException(input, who) {
    if (SERVICE.test(String(who.user || ''))) throw bad('a person requests a patch exception', 403);
    const b = body(input || {}).str('key', { required: true, max: 120 }).str('reason', { required: true, max: 1000 }).str('compensating', { required: true, max: 1000 }).date('until', { required: true }).done();
    if (!/^(asset|db|siem):[A-Za-z0-9_.:-]{1,110}$/.test(b.key)) throw bad('key must be asset:<id>, db:<id> or siem:<kind>:<id>');
    if (b.reason.length < 10) throw bad('reason: say why the patch cannot be installed yet (at least 10 characters)');
    if (b.compensating.length < 10) throw bad('compensating: say what reduces the risk meanwhile (at least 10 characters)');
    const until = Date.parse(b.until + 'T23:59:59Z'), t = now();
    if (!(until > t)) throw bad('until must be in the future');
    if (until - t > 180 * DAY) throw bad('until: an exception lasts at most 180 days - request a new one when it ends');
    const it = model().items.find((i) => i.key === b.key); if (!it) throw bad('there is no asset or database "' + b.key.slice(0, 80) + '" on the patch list', 404);
    if (C.exc().all((x) => x.key === b.key && (x.state === 'pending' || (x.state === 'approved' && Date.parse(x.until) > t))).length) throw bad(it.name + ' already has a pending or active exception', 409);
    const x = { id: nextId(), key: b.key, name: it.name, class: it.class, status_at_request: it.status, reason: b.reason, compensating: b.compensating, until: new Date(until).toISOString(), state: 'pending', requested_by: who.user, requested_at: iso(), history: [{ at: iso(), by: who.user, action: 'requested' }] };
    C.exc().put(x);
    audit(who, 'patching.exception.request', x.id, { key: x.key, until: x.until, status: it.status });
    return x;
  }
  function needX(id) { const x = C.exc().get(param(String(id || ''))); if (!x) throw bad('there is no exception ' + String(id).slice(0, 40), 404); return x; }
  function decide(id, input, who) {
    const x = needX(id), b = body(input || {}).oneOf('decision', ['approved', 'rejected'], { required: true }).str('comment', { max: 1000 }).done();
    if (SERVICE.test(String(who.user || ''))) throw bad('a person decides a patch exception - never a service or AI identity', 403);
    if (lc(who.user) === lc(x.requested_by)) throw bad('the person who requested the exception cannot decide it', 403);
    if (x.state !== 'pending') throw bad('exception is ' + x.state, 409);
    if (b.decision === 'rejected' && !(b.comment && b.comment.length >= 5)) throw bad('comment is required when rejecting (why)');
    x.state = b.decision; x.decided_by = who.user; x.decided_at = iso(); x.history.push({ at: iso(), by: who.user, action: b.decision, note: b.comment || '' });
    C.exc().put(x);
    audit(who, 'patching.exception.' + b.decision, x.id, { key: x.key, comment: b.comment || undefined });
    return x;
  }
  function revoke(id, input, who) {
    const x = needX(id), b = body(input || {}).str('reason', { required: true, max: 1000 }).done();
    if (!['pending', 'approved'].includes(x.state)) throw bad('exception is ' + x.state, 409);
    x.state = 'revoked'; x.history.push({ at: iso(), by: who.user, action: 'revoked', note: b.reason }); C.exc().put(x);
    audit(who, 'patching.exception.revoke', x.id, { key: x.key, reason: b.reason });
    return x;
  }

  // ---------- "Ask about patching": read-only tools only; asset names, versions and source text are untrusted (intel-kit / ai-guard)
  const slim = (i) => ({ name: i.name, class: i.class, platform: i.platform, version: i.version, status: i.status, priority: i.priority, days_behind: i.days_behind, fix_days: i.fix_days, site: i.site, criticality: i.criticality,
    why: (i.points || []).map((p) => '+' + p.points + ' ' + p.text).slice(0, 6), plan: i.plan || null, excepted: !!i.exception, page: i.page_label });
  const K = IK.createIntelKit(app, { key: 'patch-hub', configKey: 'patching', feature: 'itam.patching', now, noTimer: opts.noTimer || app.noTimers, sdk: opts.sdk, getKey: opts.getKey,
    system: 'You are the patch management advisor of ' + ZYB_ORG.short + '\'s IT operations. You explain, from the tools only, which servers, desktops, H3C switches, H3C wireless controllers and access points, FortiGate firewalls and databases are behind, overdue, end of life or not measured, why (each priority point is named), how fast each class is moving and what to patch first. You cannot install, schedule, approve or change anything: upgrades are four-eyes plans a person makes on each area\'s page (H3C Switch Manager firmware plans, FortiGate Administration, Update Studio, Desktop Patch Management). Say "not measured" when a source does not measure an asset - never call it patched. Wireless versions come from a parser not yet verified against a real WX2880X: say so when you use them.',
    tools: [
      { name: 'patch_summary', description: 'Unified Patch Management: totals, each class (current / behind / overdue / end of life / not measured, coverage, patch age median and p90), patch velocity and forecast per class, the notes on what is not connected.', input_schema: { type: 'object', properties: {}, additionalProperties: false },
        run: () => { const v = model(), M = ml(v); return { summary: v.summary, classes: v.classes.map((c) => ({ class: c.class, total: c.total, measured: c.measured, current: c.current, behind: c.behind, overdue: c.overdue, eol: c.eol, not_measured: c.not_measured, pct: c.pct, age: c.age, connect: c.not_measured ? c.connect : undefined })),
          velocity: Object.fromEntries(Object.entries(M.velocity).map(([k, x]) => [k, { enough: x.enough, why: x.why, eta: x.eta || null }])), notes: v.notes, feed: v.feed }; } },
      { name: 'patch_assets', description: 'Assets on the patch list, highest priority first, optionally one class and / or one status; each with its priority reasons, days behind, days a fix has been known, its open upgrade plan.', input_schema: { type: 'object', properties: { class: { type: 'string', enum: CLASSES }, status: { type: 'string', enum: STATUSES }, limit: { type: 'integer', minimum: 1, maximum: 100 } }, additionalProperties: false },
        run: (inp) => model().items.filter((i) => (!inp.class || i.class === inp.class) && (!inp.status || i.status === inp.status)).slice(0, inp.limit || 30).map(slim) },
    ] });
  if (!(opts.noTimer || app.noTimers)) K.start(track);
  const ask = (input, who) => K.ask(input, who);
  return { view, model, policy, savePolicy, requestException, decide, revoke, track, refreshFeed, ask, TOOLS: K.TOOLS, stop: K.stop };
}

function registerPatchHub(srv, app, S0) {
  const S = S0 || createPatchHub(app);
  app.addons = app.addons || {}; app.addons.patchHub = S;
  srv.route('GET', '/patching', (ctx) => { ctx.need('viewer'); return S.view(ctx.who); });
  srv.route('POST', '/patching/policy', (ctx) => { ctx.need('admin'); return S.savePolicy(ctx.body, ctx.who); });
  srv.route('POST', '/patching/exceptions', (ctx) => { ctx.need('operator'); return S.requestException(ctx.body, ctx.who); });
  srv.route('POST', '/patching/exceptions/:id/decide', (ctx) => { ctx.need('admin'); return S.decide(ctx.params.id, ctx.body, ctx.who); });
  srv.route('POST', '/patching/exceptions/:id/revoke', (ctx) => { ctx.need('admin'); return S.revoke(ctx.params.id, ctx.body, ctx.who); });
  srv.route('POST', '/patching/ask', (ctx) => { ctx.need('operator'); return S.ask(ctx.body, ctx.who); }, { maxBody: 8192 });
  return S;
}

module.exports = { createPatchHub, registerPatchHub, cmpVer, classOf, velocity, outliers, quant, CLASSES, MIN_HISTORY };
