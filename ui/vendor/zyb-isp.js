// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
/* ISP load status, shared by the pages that show it (Operations Command, Network Estate, AI SOC Analyst, Executive Dashboard) - READ ONLY.
 * From GET /api/soc/netops/isp-load/summary (engine/netops/isp-load.js): ISP links up / down, the busiest ISP and its utilisation,
 * links out of SLA, saturated, imbalanced FortiGates, saturation forecasts, users online (a COUNT). COUNTS and ISP link names only -
 * no user name is in the summary or put in it (PDPL).
 *   zybIsp.load()        → Promise<summary | null>   (null when not installed, refused or failed)
 *   zybIsp.summary(v)    → null | { configured, note, guide, state, tone, verdict, tile{v,sub,tone}, kpis, links[], findings[{sev,t,todo,page,link}],
 *                            attention, busy_pct, page }
 *   zybIsp.pageFor(link) → isp-load.html (?link=<FortiGate>/<interface>), through zybPageFor
 * Nothing here changes a FortiGate: steering changes are four-eyes plans on SD-WAN steering. */
(function () {
  'use strict';
  var PAGE = 'isp-load.html', MEMO = null;
  function pg(h) { return typeof window.zybPageFor === 'function' ? window.zybPageFor(h) : h; }
  function pageFor(link) { var p = pg(PAGE); return link ? p + (p.indexOf('?') < 0 ? '?' : '&') + 'link=' + encodeURIComponent(link) : p; }
  // one request for the callers at the same moment; a result kept 60 s in this page's memory only; a failure (null) is not kept
  function load(o) {
    if (MEMO && !(o && o.fresh) && (MEMO.p || Date.now() - MEMO.at < 60000)) return MEMO.p || Promise.resolve(MEMO.v);
    var m = { at: Date.now() };
    m.p = new Promise(function (ok) { var x = new XMLHttpRequest(); x.open('GET', '/api/soc/netops/isp-load/summary'); x.withCredentials = true; x.timeout = 45000; x.zybQuiet = true;
      x.onload = function () { var j = null; try { j = JSON.parse(x.responseText); } catch (e) { j = null; /* not readable: no ISP status */ } ok(x.status >= 200 && x.status < 300 && j && j.kpis ? j : null); };
      x.onerror = x.ontimeout = function () { ok(null); /* the SIEM did not answer: the page shows no ISP status */ }; x.send(); })
      .then(function (v) { m.v = v; m.at = Date.now(); m.p = null; if (v == null && MEMO === m) MEMO = null; return v; });
    MEMO = m; return m.p;
  }
  function num(v) { return typeof v === 'number' && isFinite(v) ? v : 0; }
  function fin(v) { return typeof v === 'number' && isFinite(v); }
  var KINDS = { down: 'high', saturated: 'high', sla: 'medium', forecast: 'medium', failover: 'medium', imbalance: 'low' };
  var TODO = { down: 'Check the circuit and the health check; SD-WAN moves traffic to the other links', saturated: 'See which applications fill it on ISP Load; review the steering (a plan a different person approves) or the contract',
    sla: 'See which applications ride it and whether steering prefers it', forecast: 'Plan the capacity before users feel it: review the steering or the contract with the ISP',
    failover: 'See when it went down and what moved', imbalance: 'Check that the active / backup split is by design; else review the steering' };
  function summary(v) {
    if (!v || !v.kpis) return null;
    var K = v.kpis, guide = (v.connect || []).map(function (c) { return c.text; }).filter(Boolean);
    if (!v.configured) return { configured: false, note: guide[0] || 'No ISP link seen yet.', guide: guide, state: 'not connected', tone: '', verdict: 'Not measured',
      tile: { v: 'not connected', sub: 'ISP links (FortiGate SD-WAN)', tone: '' }, kpis: null, links: [], findings: [], attention: [], busy_pct: v.busy_pct || null, page: pageFor() };
    var b = K.busiest || null;
    var k = { fortigates: num(K.fortigates), links: num(K.links), up: num(K.up), down: num(K.down), unknown: num(K.unknown), out_of_sla: num(K.out_of_sla), saturated: num(K.saturated),
      imbalanced: num(K.imbalanced), forecasts: num(K.forecasts), judged: num(K.judged), failover_seen: num(K.failover_seen),
      busiest: b && fin(b.pct) ? { name: String(b.name || ''), fortigate: String(b.fortigate || ''), id: String(b.id || ''), pct: b.pct, of: b.of || null } : null,
      users_online: fin(K.users_online) ? K.users_online : null };
    var F = (v.findings || []).filter(function (f) { return KINDS[f.kind]; }).map(function (f) {
      return { sev: f.severity || KINDS[f.kind], kind: f.kind, t: String(f.title || ''), todo: TODO[f.kind], link: f.link || null, page: pageFor(f.link || null) }; });
    var tone = k.down || k.saturated ? 'bad' : k.out_of_sla || k.forecasts || k.failover_seen || k.imbalanced ? 'warn' : 'ok';
    var state = tone === 'bad' ? 'degraded' : tone === 'warn' ? 'attention' : 'healthy';
    var links = (v.links || []).map(function (l) { return { id: String(l.id || ''), name: String(l.isp_name || l.interface || ''), fortigate: String(l.fortigate || ''), state: l.state || 'unknown', util_pct: fin(l.util_pct) ? l.util_pct : null, of: l.util_of || null, flags: l.flags || [] }; });
    return { configured: true, note: v.note || '', guide: guide, state: state, tone: tone, at: v.at || null,
      verdict: tone === 'bad' ? 'Act now' : tone === 'warn' ? 'Needs a look' : 'Internet capacity healthy',
      tile: { v: k.up + ' / ' + k.links, sub: 'ISP links up' + (k.busiest ? ' · busiest ' + k.busiest.name + ' ' + k.busiest.pct + ' %' : k.judged ? '' : ' · utilisation not judged (no contract / polling)') + ' · ' + k.out_of_sla + ' out of SLA' + (k.forecasts ? ' · ' + k.forecasts + ' saturation forecast(s)' : ''), tone: tone },
      kpis: k, links: links, findings: F, attention: F.filter(function (f) { return f.sev !== 'low' || f.kind === 'imbalance'; }), busy_pct: v.busy_pct || 80, forecast_days: v.forecast_days || null, page: pageFor() };
  }
  window.zybIsp = { load: load, summary: summary, pageFor: pageFor };
})();
