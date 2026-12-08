// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
/* SD-WAN steering status, shared by the pages that show it (Operations Command) - READ ONLY.
 * From GET /api/soc/netops/fortigate-admin/sdwan/summary (engine/netops/fgt-sdwan.js): FortiGates read, SD-WAN rules, links down /
 * out of SLA, rules whose links are all down or out of SLA, shadowed / unused rules, applications on the implicit rule, open
 * recommendations, plans waiting for approval. COUNTS ONLY - no user name is in the summary or put in it (PDPL).
 *   zybSdwan.load()        → Promise<summary | null>   (null when not installed, refused or failed)
 *   zybSdwan.summary(v)    → null | { configured, note, state, tone, tile{v,sub,tone}, kpis, findings[{sev,t,todo,page}], attention, page }
 * Nothing here changes a FortiGate: changes are plans on SD-WAN steering, approved by a different person. */
(function () {
  'use strict';
  var PAGE = 'sdwan-steering.html', MEMO = null;
  // one request for the callers at the same moment; a result kept 60 s in this page's memory only; a failure (null) is not kept
  function load(o) {
    if (MEMO && !(o && o.fresh) && (MEMO.p || Date.now() - MEMO.at < 60000)) return MEMO.p || Promise.resolve(MEMO.v);
    var m = { at: Date.now() };
    m.p = new Promise(function (ok) { var x = new XMLHttpRequest(); x.open('GET', '/api/soc/netops/fortigate-admin/sdwan/summary'); x.withCredentials = true; x.timeout = 30000; x.zybQuiet = true;
      x.onload = function () { var j = null; try { j = JSON.parse(x.responseText); } catch (e) { j = null; /* not readable: no SD-WAN status */ } ok(x.status >= 200 && x.status < 300 ? j : null); };
      x.onerror = x.ontimeout = function () { ok(null); /* the SIEM did not answer: the page shows no SD-WAN status */ }; x.send(); })
      .then(function (v) { m.v = v; m.at = Date.now(); m.p = null; if (v == null && MEMO === m) MEMO = null; return v; });
    MEMO = m; return m.p;
  }
  function num(v) { return typeof v === 'number' && isFinite(v) ? v : 0; }
  function summary(v) {
    if (!v) return null;
    var K = v.kpis || {};
    if (!v.configured) return { configured: false, note: v.note || 'No FortiGate\'s SD-WAN configuration read yet - SD-WAN steering → pick a FortiGate → Read now.', state: 'not connected', tone: '',
      tile: { v: 'not connected', sub: num(K.fortigates) ? num(K.fortigates) + ' FortiGate(s), SD-WAN not read' : 'FortiGate SD-WAN', tone: '' }, kpis: null, findings: [], attention: [], page: PAGE };
    var k = { fortigates: num(K.fortigates), read: num(K.read), rules: num(K.rules), links: num(K.links), links_down: num(K.links_down), links_out_of_sla: num(K.links_out_of_sla),
      rules_links_bad: num(K.rules_links_bad), shadowed: num(K.shadowed), unused: num(K.unused), implicit_apps: num(K.implicit_apps), recommendations: num(K.recommendations), plans_waiting: num(K.plans_waiting) };
    var F = [];
    if (k.rules_links_bad) F.push({ sev: 'high', t: k.rules_links_bad + ' SD-WAN rule(s) whose links are all down or out of SLA', todo: 'Open SD-WAN steering: check the links, or add a working link to the rule (a plan a different person approves)', page: PAGE });
    if (k.links_down) F.push({ sev: 'high', t: k.links_down + ' SD-WAN link(s) down', todo: 'Check the circuit and the health check on SD-WAN steering / SD-WAN Performance', page: PAGE });
    if (k.links_out_of_sla) F.push({ sev: 'medium', t: k.links_out_of_sla + ' SD-WAN link(s) out of SLA', todo: 'See which rules prefer them on SD-WAN steering', page: PAGE });
    if (k.plans_waiting) F.push({ sev: 'medium', t: k.plans_waiting + ' SD-WAN plan(s) waiting for approval by a different person', todo: 'Review the preview, rollback and impact, then approve or reject', page: PAGE });
    if (k.shadowed || k.unused) F.push({ sev: 'low', t: k.shadowed + ' shadowed / ' + k.unused + ' unused SD-WAN rule(s)', todo: 'Review the order on SD-WAN steering (move, disable or delete - as a plan)', page: PAGE });
    if (k.recommendations) F.push({ sev: 'low', t: k.recommendations + ' SD-WAN recommendation(s) open', todo: 'Read the evidence on SD-WAN steering; "Draft this change" fills a plan - nothing is applied', page: PAGE });
    var tone = k.rules_links_bad || k.links_down ? 'bad' : k.links_out_of_sla || k.plans_waiting || k.shadowed || k.unused || k.recommendations ? 'warn' : 'ok';
    var state = tone === 'bad' ? 'degraded' : tone === 'warn' ? 'attention' : 'healthy';
    return { configured: true, note: v.note || '', state: state, tone: tone, at: v.at || null,
      tile: { v: String(k.rules), sub: 'rules on ' + k.read + ' FortiGate(s) · ' + k.links_down + ' link(s) down, ' + k.links_out_of_sla + ' out of SLA · ' + k.plans_waiting + ' plan(s) waiting', tone: tone },
      kpis: k, findings: F, attention: F.filter(function (f) { return f.sev !== 'low'; }), page: PAGE };
  }
  window.zybSdwan = { load: load, summary: summary };
})();
