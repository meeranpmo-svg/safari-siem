// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
/* Microsoft Dynamics 365 status, shared by Operations Command and Network Estate - READ ONLY.
 * From the Synthetic Monitoring checks of the application "Microsoft Dynamics 365" (or a *.dynamics.com URL): GET-only checks of
 * the Dynamics front door and the Microsoft sign-in - nothing is read from Dynamics itself.
 *   zybDyn.load()        → Promise<synthetic view | null>   (GET /api/soc/netops/synthetic; null when not readable)
 *   zybDyn.summary(view) → null (no Dynamics check) | { checks, front, down[], where, state: up|slow|down|starting,
 *                           tone, tile{v,sub,tone}, foot, runs[{at,rtt,wait}], findings[{sev,t,fix,page}] } */
(function () {
  'use strict';
  var WL = { normal: 'as usual', network: 'network slower', service: 'service slower', both: 'network and service slower', down: 'failing', learning: 'learning its normal' };
  // shared: callers at the same moment get one request, and a result is kept 90 s in this page (memory only - nothing is written
  // to the browser's storage); a failed read (null) is not kept, so the next caller asks again. load({ fresh: true }) skips the cache.
  var MEMO = null;
  function load(o) {
    if (MEMO && !(o && o.fresh) && (MEMO.p || Date.now() - MEMO.at < 90000)) return MEMO.p || Promise.resolve(MEMO.v);
    var m = { at: Date.now() };
    m.p = loadRaw().then(function (v) { m.v = v; m.at = Date.now(); m.p = null; if (v == null && MEMO === m) MEMO = null; return v; });
    MEMO = m; return m.p;
  }
  function loadRaw() { return new Promise(function (ok) { var x = new XMLHttpRequest(); x.open('GET', '/api/soc/netops/synthetic'); x.withCredentials = true; x.timeout = 30000; x.zybQuiet = true;
    x.onload = function () { var j = null; try { j = JSON.parse(x.responseText); } catch (e) { j = null; /* not readable: no Dynamics status */ } ok(x.status >= 200 && x.status < 300 ? j : null); };
    x.onerror = x.ontimeout = function () { ok(null); /* the engine did not answer: the page shows no Dynamics status */ }; x.send(); }); }
  function summary(v) {
    var DC = ((v && v.checks) || []).filter(function (c) { return /dynamics 365/i.test(c.app || '') || /\.dynamics\.com/i.test(c.url || ''); });
    if (!DC.length) return null;
    var front = DC.filter(function (c) { return /\.dynamics\.com/i.test(c.url || ''); })[0] || DC[0], down = DC.filter(function (c) { return c.status === 'down'; }), w = front.where || {};
    var slow = w.verdict === 'service' || w.verdict === 'network' || w.verdict === 'both';
    var state = down.length ? 'down' : front.status === 'pending' ? 'starting' : slow ? 'slow' : 'up', tone = down.length ? 'bad' : slow ? 'warn' : state === 'up' ? 'ok' : '';
    var up24 = front.d1 && front.d1.uptime_pct != null ? front.d1.uptime_pct : null;
    var out = { checks: DC, front: front, down: down, where: w, state: state, tone: tone,
      tile: { v: state, sub: w.rtt_now != null ? 'round trip ' + w.rtt_now + ' ms · wait ' + w.wait_now + ' ms' : (up24 != null ? up24 + '% up 24 h' : 'measuring'), tone: tone },
      foot: (down.length ? down.map(function (c) { return c.name; }).join(', ') + ' failing' : WL[w.verdict] || 'measuring') + (up24 != null ? ' · ' + up24 + '% available 24 h' : ''),
      runs: (front.recent || []).filter(function (x) { return x.ok && x.rtt != null && x.wait != null; }).slice(-20), findings: [] };
    down.forEach(function (c) { out.findings.push({ sev: 'high', t: c.name + ' is failing' + (c.last && c.last.error ? ': ' + c.last.error : ''), fix: /login\.microsoftonline/i.test(c.url || '') ? 'Microsoft sign-in is not answering from here - people cannot sign in to Dynamics either; check the internet link, then Microsoft 365 service health' : 'Check the internet link and the FortiGate path to *.dynamics.com, then the Dynamics service health in the Power Platform / Lifecycle Services admin centre', page: 'synthetic.html' }); });
    if (!down.length && (w.verdict === 'service' || w.verdict === 'both')) out.findings.push({ sev: 'medium', t: 'Dynamics 365 is answering slower than usual', fix: w.text + ' - raise it with Microsoft / the Dynamics partner with these figures (Dynamics 365 Diagnosis)', page: 'dynamics-diagnosis.html' });
    if (!down.length && (w.verdict === 'network' || w.verdict === 'both')) out.findings.push({ sev: 'medium', t: 'The network path to Dynamics 365 is slower than usual', fix: w.text + ' (Dynamics 365 Diagnosis: the link and the FortiGate)', page: 'dynamics-diagnosis.html' });
    return out;
  }
  window.zybDyn = { load: load, summary: summary, labels: WL };
})();
