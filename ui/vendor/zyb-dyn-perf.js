// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
/* Microsoft Dynamics 365 performance, shared by Operations Command, Network Estate, AI SOC Analyst, Network Map and the H3C
 * Switch Manager - READ ONLY. From the Dynamics 365 telemetry in Application Insights (GET /api/soc/netops/dynamics/perf,
 * engine/netops/dynamics-perf.js): each form and each person against their own 7 days, slow queries, batch jobs.
 *   zybDynPerf.load()        → Promise<view | null>   (null when not readable: not installed, refused, failed)
 *   zybDynPerf.summary(view) → null | { configured, note, state, tone, tile{v,sub,tone}, where, sentence, page (the Dynamics 365 hub), kpis,
 *                                       findings[{sev,t,todo,link}], forms[], queries[], batch[], hourly[] }
 * COUNTS ONLY: no person's name is ever in the summary, even when an operator's view carries the per-user rows (PDPL) -
 * who is on Dynamics 365 Performance, for operators, audited. */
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
  function loadRaw() { return new Promise(function (ok) { var x = new XMLHttpRequest(); x.open('GET', '/api/soc/netops/dynamics/perf'); x.withCredentials = true; x.timeout = 60000; x.zybQuiet = true;
    x.onload = function () { var j = null; try { j = JSON.parse(x.responseText); } catch (e) { j = null; /* not readable: no Dynamics performance */ } ok(x.status >= 200 && x.status < 300 ? j : null); };
    x.onerror = x.ontimeout = function () { ok(null); /* the engine did not answer: the page shows no Dynamics performance */ }; x.send(); }); }
  var SENT = {
    everything: 'Everything is slower than its own normal at once - the Microsoft service or the network path, not one form or one person. Check the path on Dynamics 365 Slowness - Fix.',
    form: 'One form is slow for everyone who opens it - the form or its query, a job for the Dynamics partner; the network and the PCs are not the cause.',
    user: 'One person is slow on forms their colleagues open at usual speed - that person\'s PC or connection (Wi-Fi / VPN, browser, the access port), not Dynamics.',
    normal: 'Dynamics 365 is at its usual speed - no form and no person is slower than their own normal.',
    learning: 'Learning the normal speed - each form and each person needs a few days of telemetry before a slowdown can be judged.',
  };
  function summary(v) {
    if (!v) return null;
    if (!v.configured) return { configured: false, note: v.note || 'Dynamics 365 Performance is not connected yet.', state: 'not connected', tone: '', tile: { v: 'not connected', sub: 'Application Insights', tone: '' }, findings: [], forms: [], queries: [], batch: [] };
    var K = v.kpis || {}, F = v.findings || [];
    var has = function (re) { return F.some(function (f) { return re.test(String(f.id || '')); }); };
    var where = has(/^everything$/) ? 'everything' : has(/^form:/) ? 'form' : has(/^user(:|$)/) ? 'user' : K.p95_normal == null ? 'learning' : 'normal';
    var high = F.some(function (f) { return f.severity === 'high'; }), tone = where === 'everything' || high ? 'bad' : where === 'normal' ? 'ok' : where === 'learning' ? '' : 'warn';
    var state = where === 'everything' ? 'slow' : where === 'form' ? 'a form slow' : where === 'user' ? 'one person slow' : where === 'learning' ? 'learning' : 'normal speed';
    var n = function (x) { return Number(x || 0).toLocaleString('en-US'); };
    return { configured: true, note: v.note || '', state: state, tone: tone, where: where, sentence: SENT[where], page: 'dynamics-365.html',   // the Dynamics 365 hub: verdict, performance, diagnosis, licences, sign-ins, network, incidents
      tile: { v: K.p95_ms != null ? n(K.p95_ms) + ' ms' : '–', sub: 'p95 form load' + (K.p95_normal != null ? ' · normally ' + n(K.p95_normal) + ' ms' : ''), tone: tone },
      kpis: { p95_ms: K.p95_ms == null ? null : K.p95_ms, p95_normal: K.p95_normal == null ? null : K.p95_normal, form_loads: K.form_loads || 0, slow_forms: K.slow_forms || 0, slow_queries: K.slow_queries || 0,
        users_slower: K.users_slower || 0, batch_in_business_hours: K.batch_in_business_hours || 0, errors: K.errors || 0 },
      // the title and the first "what to do" of each finding - fixed advisor text; never who (the finding's person stays on the full page)
      findings: F.slice(0, 6).map(function (f) { return { sev: f.severity, t: f.title, todo: (f.todo || [])[0] || '', link: f.link || 'dynamics-performance.html' }; }),
      forms: (v.forms || []).filter(function (f) { return f.slower; }).slice(0, 5).map(function (f) { return { form: f.form, p95_ms: f.p95_ms, p95_normal: f.p95_normal, loads: f.loads, users: f.users }; }),
      queries: (v.queries || []).slice(0, 3).map(function (q) { return { id: q.id, context: q.context, count: q.count, avg_ms: q.avg_ms, total_ms: q.total_ms }; }),
      hourly: (v.hourly || []).map(function (h) { return { t: h.t, p95_ms: h.p95_ms, loads: h.loads }; }),
      batch: (v.batch || []).filter(function (b) { return b.business_hours_runs > 0 && b.avg_ms >= 60000; }).slice(0, 3).map(function (b) { return { name: b.name, runs: b.runs, business_hours_runs: b.business_hours_runs, avg_ms: b.avg_ms }; }) };
  }
  window.zybDynPerf = { load: load, summary: summary, sentences: SENT };
})();
