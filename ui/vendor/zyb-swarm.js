// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
/* AI Security Swarm status, shared by the pages that show it (Operations Command; the "Send to the swarm" buttons) - READ ONLY.
 * From GET /api/soc/soc/swarm/summary (engine/soc/swarm/swarm.js): runs today, tokens today, drafts waiting for a person, proposed
 * actions waiting for a different approver, running now, automatic runs / the daily hunt on or off. COUNTS ONLY - no name.
 *   zybSwarm.off()            → true when the module is not part of this installation (brand: not in modules_on) - no request at all
 *   zybSwarm.load()           → Promise<summary | null>   (null when off, not installed, refused or failed)
 *   zybSwarm.summary(v)       → null | { tone, tile{v,sub,tone}, attention[], page }
 *   zybSwarm.href(kind, id)   → the swarm page with the trigger filled in ('ai-security-swarm.html?alert=…'), or '' when off */
(function () {
  'use strict';
  var ORG = window.ZYB_ORG || {}, PAGE = 'ai-security-swarm.html';
  function off() { return !ORG.frameworks_all && ((ORG.modules_off || []).indexOf('ai-swarm') >= 0 || (ORG.pages_off || []).indexOf('ai-security-swarm') >= 0); }
  var MEMO = null;
  function load() {
    if (off()) return Promise.resolve(null);
    if (MEMO && (MEMO.p || Date.now() - MEMO.at < 60000)) return MEMO.p || Promise.resolve(MEMO.v);
    var m = { at: Date.now() };
    m.p = new Promise(function (ok) { var x = new XMLHttpRequest(); x.open('GET', '/api/soc/soc/swarm/summary'); x.withCredentials = true; x.timeout = 30000; x.zybQuiet = true;
      x.onload = function () { var j = null; try { j = JSON.parse(x.responseText); } catch (e) { j = null; /* not readable: no swarm status */ } ok(x.status >= 200 && x.status < 300 ? j : null); };
      x.onerror = x.ontimeout = function () { ok(null); /* the SIEM did not answer: the page shows no swarm status */ }; x.send(); })
      .then(function (v) { m.v = v; m.at = Date.now(); m.p = null; if (v == null && MEMO === m) MEMO = null; return v; });
    MEMO = m; return m.p;
  }
  function num(v) { return typeof v === 'number' && isFinite(v) ? v : 0; }
  function summary(v) {
    if (!v || !v.on) return null;
    var t = v.today || {}, drafts = num(v.drafts_waiting), apr = num(v.approvals_waiting), att = [];
    if (apr) att.push({ sev: 'high', t: apr + ' AI Swarm proposal(s) waiting for approval by a different person', todo: 'Open the swarm draft; a named approver who did not ask or accept decides each action', page: PAGE });
    if (drafts) att.push({ sev: 'medium', t: drafts + ' AI Swarm case draft(s) waiting for a person', todo: 'Read the cited evidence, then accept or reject the draft', page: PAGE });
    var tone = apr ? 'bad' : drafts ? 'warn' : 'ok';
    return { tone: tone, tile: { v: String(num(t.runs)), sub: 'runs today · ' + drafts + ' draft(s), ' + apr + ' proposal(s) waiting', tone: tone }, attention: att, running: num(v.running), auto: !!v.auto, hunt: !!v.hunt, page: PAGE };
  }
  function href(kind, id) { if (off() || !/^(alert|incident|case)$/.test(kind) || !/^[A-Za-z0-9_.:-]{1,60}$/.test(String(id || ''))) return ''; return PAGE + '?' + kind + '=' + encodeURIComponent(id); }
  window.zybSwarm = { off: off, load: load, summary: summary, href: href };
})();
