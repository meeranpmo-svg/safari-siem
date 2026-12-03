// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
/* Network device onboarding status, shared by the pages that show it (Operations Command first) - READ ONLY. From the onboarding
 * assistant's summary (GET /api/soc/netops/onboarding/summary, engine/netops/net-onboard.js): how many network devices are fully
 * onboarded (every required step passed, every concerned area syncing), in progress (and the step they stopped at) or failing; per
 * type (H3C switch, WX controller, FortiGate, other); per area OK / stale / failing; the failing devices with the troubleshooter's
 * plain reason and a link to the Integration Hub assistant at that step. A read interrupted by a restart of the SIEM service is calm
 * (it is read again shortly), never failing.
 *   zybNetOnboard.load()        → Promise<summary | null>   (null when not readable: not installed, refused, failed)
 *   zybNetOnboard.summary(view) → null | { empty, note, tone, state, tile{v,sub,tone}, kpis, types[], areas[], attention[], calm[], page }
 * Device names are infrastructure (no personal data). Nothing here changes a device. */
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
  function loadRaw() { return new Promise(function (ok) { var x = new XMLHttpRequest(); x.open('GET', '/api/soc/netops/onboarding/summary'); x.withCredentials = true; x.timeout = 45000; x.zybQuiet = true;
    x.onload = function () { var j = null; try { j = JSON.parse(x.responseText); } catch (e) { j = null; /* not readable: no onboarding status */ } ok(x.status >= 200 && x.status < 300 ? j : null); };
    x.onerror = x.ontimeout = function () { ok(null); /* the engine did not answer: the page shows no onboarding status */ }; x.send(); }); }

  var TYPES = [['h3c-switch', 'H3C switches'], ['h3c-wlc', 'WX controllers'], ['fortigate', 'FortiGates'], ['other', 'Other']];
  var ORDER = ['switch_manager', 'port_map', 'rogue', 'patch', 'wireless', 'netmap', 'syslog', 'sflow', 'poller', 'fgt_admin', 'cert'];
  function n(x) { return typeof x === 'number' && x >= 0 ? x : 0; }
  function summary(v) {
    if (!v || typeof v !== 'object') return null;
    var total = n(v.total), page = 'connections.html#netonboard';
    if (!total) return { empty: true, note: 'No network device yet - Integration Hub → Add network device', tone: '', state: 'no device', tile: null, kpis: { total: 0, onboarded: 0, in_progress: 0, failing: 0, interrupted: 0 }, types: [], areas: [], attention: [], calm: [], page: page };
    var K = { total: total, onboarded: n(v.onboarded), in_progress: n(v.in_progress), failing: n(v.failing), interrupted: n(v.interrupted) };
    var BA = v.by_area || {}, areas = ORDER.filter(function (k) { return BA[k]; }).map(function (k) { var a = BA[k]; return { key: k, label: String(a.label || k), ok: n(a.ok), stale: n(a.stale), failing: n(a.failing), off: n(a.off), interrupted: n(a.interrupted) }; });
    var staleAny = areas.some(function (a) { return a.stale - a.interrupted > 0; });
    var tone = K.failing ? 'bad' : (K.in_progress || staleAny) ? 'warn' : 'ok';
    var types = TYPES.map(function (t) { var x = (v.by_type || {})[t[0]] || {}; return { type: t[0], label: t[1], total: n(x.total), onboarded: n(x.onboarded), in_progress: n(x.in_progress), failing: n(x.failing) }; }).filter(function (t) { return t.total; });
    var attention = (v.failing_devices || []).map(function (d) { return { sev: 'high', t: String(d.name || d.id) + ': ' + String(d.area || d.step || 'failing') + ' - ' + String(d.reason || ''), todo: String(d.next || ''), page: /^connections\.html\?onboard=[a-z0-9-]+&step=[a-z]+#netonboard$/.test(String(d.link || '')) ? d.link : page }; });
    var calm = (v.calm || []).map(function (c) { return { name: String(c.name || c.id), areas: (c.areas || []).map(String), note: String(c.note || '') }; });
    var sub = [K.failing ? K.failing + ' failing' : '', K.in_progress ? K.in_progress + ' in progress' : '', !K.failing && !K.in_progress ? 'all syncing' : ''].filter(Boolean).join(' · ');
    return { empty: false, note: '', tone: tone, state: K.failing ? K.failing + ' failing' : K.in_progress ? K.in_progress + ' in progress' : 'all onboarded',
      tile: { v: K.onboarded + ' / ' + K.total, sub: sub, tone: tone }, kpis: K, types: types, areas: areas, attention: attention, calm: calm, page: page };
  }
  window.zybNetOnboard = { load: load, summary: summary };
})();
