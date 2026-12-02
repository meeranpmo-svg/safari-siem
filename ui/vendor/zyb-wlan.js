// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
/* H3C Wireless status, shared by Operations Command, Network Estate, AI SOC Analyst, Network Map, H3C Switch Manager, the Use
 * Case Library, Browsing Traffic and the Executive Dashboard - READ ONLY. From the H3C wireless controller view
 * (GET /api/soc/netops/h3c-wlan, engine/netops/h3c-wlan.js): access points, radios, SSIDs, client COUNTS, findings.
 *   zybWlan.load()        → Promise<view | null>   (null when not readable: not installed, refused, failed)
 *   zybWlan.summary(view) → null | { configured, note, at, tone, state, tile{v,sub,tone}, controllers[], kpis, ssids[],
 *                                    findings[{sev,t,todo,ap}], aps[], groups[], radios[], page }
 * COUNTS ONLY: client numbers per SSID / band / signal level as the engine counts them - no client identity exists in the view
 * and none is ever put in the summary (PDPL). Nothing here changes the controller: changes are proposals on H3C Wireless. */
(function () {
  'use strict';
  // shared: callers at the same moment get one request, and a result is kept 90 s in this page (memory only - nothing is written
  // to the browser's storage); a failed read (null) is not kept, so the next caller asks again. load({ fresh: true }) skips the cache.
  var MEMO = null;
  function load(o) {
    if (MEMO && !(o && o.fresh) && (MEMO.p || Date.now() - MEMO.at < 90000)) return MEMO.p || Promise.resolve(MEMO.v);
    var m = { at: Date.now() };
    m.p = loadRaw().then(function (v) { m.v = v; m.at = Date.now(); m.p = null; if (v == null && MEMO === m) MEMO = null; return v; });
    MEMO = m; return m.p;
  }
  function loadRaw() { return new Promise(function (ok) { var x = new XMLHttpRequest(); x.open('GET', '/api/soc/netops/h3c-wlan'); x.withCredentials = true; x.timeout = 60000; x.zybQuiet = true;
    x.onload = function () { var j = null; try { j = JSON.parse(x.responseText); } catch (e) { j = null; /* not readable: no wireless status */ } ok(x.status >= 200 && x.status < 300 ? j : null); };
    x.onerror = x.ontimeout = function () { ok(null); /* the engine did not answer: the page shows no wireless status */ }; x.send(); }); }
  // guest vs staff from the SSID name only (no other knowledge): "guest" / "visitor" → guest; staff / corp / employee / office → staff
  function kindOf(ssid) { var s = String(ssid || ''); return /guest|visitor/i.test(s) ? 'guest' : /staff|corp|employee|internal|office|enterprise/i.test(s) ? 'staff' : 'other'; }
  function summary(v) {
    if (!v) return null;
    if (!v.configured) return { configured: false, note: v.note || 'No H3C wireless controller yet - add it in the Integration Hub → H3C wireless controllers.', state: 'not connected', tone: '', tile: { v: 'not connected', sub: 'H3C wireless controller', tone: '' }, findings: [], aps: [], groups: [], radios: [], ssids: [], controllers: [], kpis: null, page: 'h3c-wireless.html' };
    var K = v.kpis || {}, A = v.aps || [], R = v.radios || [], C = v.clients || { total: 0, by_ssid: {}, snr: {} }, busyAt = (v.settings && v.settings.busy_util_pct) || 70;
    var cl = {}, util = {}; R.forEach(function (r) { cl[r.ap] = (cl[r.ap] || 0) + (r.clients || 0); if (r.util_pct != null) util[r.ap] = Math.max(util[r.ap] || 0, r.util_pct); });
    var ssids = Object.keys(C.by_ssid || {}).map(function (k) { return { ssid: k, clients: C.by_ssid[k] || 0, kind: kindOf(k) }; }).sort(function (a, b) { return b.clients - a.clients; });
    var sum = function (kind) { return ssids.filter(function (x) { return x.kind === kind; }).reduce(function (n, x) { return n + x.clients; }, 0); };
    var snr = C.snr || {}, known = (snr.good || 0) + (snr.fair || 0) + (snr.poor || 0);
    var busy = R.filter(function (r) { return r.util_pct != null && r.util_pct >= busyAt; }).sort(function (a, b) { return b.util_pct - a.util_pct; });
    var down = A.filter(function (a) { return a.state !== 'up'; }), F = v.findings || [];
    var open = (v.templates || []).filter(function (t) { return t.enabled !== false && (/^(open|none)?$/i.test(String(t.auth == null ? 'x' : t.auth).trim())); });
    var waiting = (v.changes || []).filter(function (c) { return c.status === 'proposed' || c.status === 'approved'; }).length;
    var groups = {}; A.forEach(function (a) { var g = a.group || (a.controller ? a.controller : '(no group)'), x = groups[g] || (groups[g] = { group: g, aps: 0, up: 0, clients: 0 }); x.aps++; if (a.state === 'up') x.up++; x.clients += cl[a.name] || 0; });
    var high = F.some(function (f) { return f.severity === 'high'; });
    var tone = down.length || high ? 'bad' : (K.cochannel || busy.length || (K.weak_pct || 0) >= 30 || F.some(function (f) { return f.severity === 'medium'; })) ? 'warn' : 'ok';
    var ctrl = (v.controllers || []).map(function (c) { return { id: c.id, name: c.name, ip: c.ip, site: c.site || '', at: c.at || null, error: c.error || '', hostkey: !!c.hostkey }; });
    var read = ctrl.some(function (c) { return c.at; });
    return { configured: true, note: v.note || '', at: v.at || null, read: read, tone: read ? tone : '', state: !read ? 'not read yet' : down.length ? down.length + ' AP(s) down' : tone === 'warn' ? 'needs a look' : 'healthy',
      tile: { v: read ? (K.aps_up || 0) + ' / ' + (K.aps || 0) : 'not read yet', sub: read ? (K.clients || 0) + ' client(s) now' : 'read the controller on H3C Wireless', tone: read ? tone : '' },
      controllers: ctrl,
      kpis: { aps: K.aps || 0, aps_up: K.aps_up || 0, aps_down: down.length, clients: K.clients || 0, staff: sum('staff'), guest: sum('guest'), other: sum('other'), busiest: K.busiest || null, busy_radios: busy.length, busy_at: busyAt,
        cochannel: K.cochannel || 0, weak_pct: K.weak_pct == null ? null : K.weak_pct, good_pct: known ? Math.round((snr.good || 0) / known * 100) : null, rogues: K.rogues || 0, open_ssids: open.length, changes_waiting: waiting, findings: F.length,
        availability_pct: K.aps ? Math.round((K.aps_up || 0) / K.aps * 100) : null },
      ssids: ssids, open_ssids: open.map(function (t) { return t.ssid; }),
      findings: F.slice(0, 8).map(function (f) { return { sev: f.severity, t: f.title, todo: (f.todo || [])[0] || '', ap: f.ap || '' }; }),
      aps: A.map(function (a) { return { name: a.name, state: a.state, group: a.group || '', model: a.model || '', clients: cl[a.name] || 0, util_max: util[a.name] == null ? null : util[a.name] }; }),
      groups: Object.keys(groups).map(function (k) { return groups[k]; }).sort(function (a, b) { return a.group.localeCompare(b.group); }),
      radios: busy.slice(0, 5).map(function (r) { return { ap: r.ap, band: r.band, channel: r.channel, util_pct: r.util_pct, clients: r.clients }; }),
      page: 'h3c-wireless.html' };
  }
  window.zybWlan = { load: load, summary: summary, kindOf: kindOf };
})();
