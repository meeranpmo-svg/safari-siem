// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
/* Email signature status, shared by the pages that show it (Operations Command, Network Estate, the AI SOC analyst) - READ ONLY. From the
 * counts-only summary of Email Signatures (GET /api/itam/email-signatures/summary, engine/email-signatures.js): templates and the versions
 * waiting for approval; per method the ZYB-SIG- transport rules (in sync / drifted / missing / failed) and the mailbox signatures (in sync /
 * out of date / failed / not deployed); coverage; data-quality gaps; the last deployment and read-back; the Exchange Online runner; the
 * hosted logo.
 *   zybEmailSig.load()        → Promise<summary | null>   (null when not readable: not installed, refused, failed)
 *   zybEmailSig.summary(v)    → null | { set_up, note, tone, state, tile{v,sub,tone}, kpis, methods[], quality, exo, logo, attention[], page }
 * COUNTS ONLY: no person's name, address or attribute is in the summary (template names are configuration, and every caller escapes them).
 * Tone: red when a ZYB-SIG- rule drifted or is missing, or a deployment failed; amber when mailboxes are out of date, approvals are waiting
 * or more than 10% of the people have a data-quality gap; green otherwise. */
(function () {
  'use strict';
  // shared: callers at the same moment get one request, and a result is kept 90 s in this page (memory only - nothing is written to the
  // browser's storage); a failed read (null) is not kept, so the next caller asks again. load({ fresh: true }) skips the cache.
  var MEMO = null;
  function load(o) {
    if (MEMO && !(o && o.fresh) && (MEMO.p || Date.now() - MEMO.at < 90000)) return MEMO.p || Promise.resolve(MEMO.v);
    var m = { at: Date.now() };
    m.p = loadRaw().then(function (v) { m.v = v; m.at = Date.now(); m.p = null; if (v == null && MEMO === m) MEMO = null; return v; });
    MEMO = m; return m.p;
  }
  function loadRaw() { return new Promise(function (ok) { var x = new XMLHttpRequest(); x.open('GET', '/api/itam/email-signatures/summary'); x.withCredentials = true; x.timeout = 45000; x.zybQuiet = true;
    x.onload = function () { var j = null; try { j = JSON.parse(x.responseText); } catch (e) { j = null; /* not readable: no signature status */ } ok(x.status >= 200 && x.status < 300 ? j : null); };
    x.onerror = x.ontimeout = function () { ok(null); /* the engine did not answer: the page shows no signature status */ }; x.send(); }); }

  var PAGE = 'email-signatures.html';
  function n(x) { return typeof x === 'number' && x >= 0 ? x : 0; }
  function summary(v) {
    if (!v || typeof v !== 'object') return null;
    var T = v.templates || {}, tr = v.transport || {}, mb = v.mailbox || {}, cov = v.coverage || {}, dq = v.data_quality || {}, ap = v.approvals_waiting || {}, ex = v.exo || {}, lg = v.logo || {};
    if (!v.set_up || !n(T.total)) return { set_up: false, note: 'Email signatures not set up yet - create a template and connect Exchange Online', tone: '', state: 'not set up', tile: null, kpis: null, methods: [], attention: [], page: PAGE };
    var K = { coverage_pct: cov.pct == null ? null : cov.pct, applied: n(cov.applied), in_scope: n(cov.in_scope), templates: n(T.active), waiting_versions: n(ap.versions), waiting_deployments: n(ap.deployments), waiting: n(ap.total),
      rules: n(tr.rules), rules_in_sync: n(tr.in_sync), rules_drifted: n(tr.drifted), rules_missing: n(tr.missing), rules_failed: n(tr.failed), rules_not_deployed: n(tr.not_deployed), extra_sig: n(tr.extra_sig),
      mbx_in_scope: n(mb.in_scope), mbx_in_sync: n(mb.in_sync), mbx_out_of_date: n(mb.out_of_date), mbx_failed: n(mb.failed), mbx_not_deployed: n(mb.not_deployed),
      dq_users: n(dq.users), dq_with_issue: n(dq.with_issue), dq_pct: dq.pct_with_issue == null ? null : dq.pct_with_issue, missing_title: n(dq.missing_title), missing_department: n(dq.missing_department), missing_phone: n(dq.missing_phone), missing_name_ar: n(dq.missing_name_ar), bad_phone: n(dq.bad_phone), mismatches: n(dq.mismatches),
      failed_deployments: n((v.deployments || {}).failed) };
    var red = K.rules_drifted || K.rules_missing || K.rules_failed || K.mbx_failed || K.failed_deployments || K.extra_sig;
    var amber = K.mbx_out_of_date || K.waiting || (K.dq_users && K.dq_with_issue / K.dq_users > 0.1);
    var tone = red ? 'bad' : amber ? 'warn' : 'ok';
    var methods = [
      { id: 'transport', label: 'Transport rules', in_sync: K.rules_in_sync, out_of_date: K.rules_drifted + K.rules_missing, failed: K.rules_failed, not_deployed: K.rules_not_deployed },
      { id: 'mailbox', label: 'Mailbox signatures', in_sync: K.mbx_in_sync, out_of_date: K.mbx_out_of_date, failed: K.mbx_failed, not_deployed: K.mbx_not_deployed } ];
    var att = [];
    if (K.rules_drifted || K.rules_missing) att.push({ sev: 'high', t: (K.rules_drifted ? K.rules_drifted + ' ZYB-SIG- transport rule(s) changed outside the platform' : '') + (K.rules_drifted && K.rules_missing ? ' and ' : '') + (K.rules_missing ? K.rules_missing + ' missing in Exchange Online' : ''), todo: 'Compare with the approved version on Email Signatures (Deployment → Read-back) and review the change in the M365 & AD Audit; a rollback is a four-eyes change', page: PAGE + '#deploy' });
    if (K.extra_sig) att.push({ sev: 'high', t: K.extra_sig + ' ZYB-SIG- rule(s) in Exchange Online that the platform did not deploy', todo: 'Review who created them in the M365 & AD Audit', page: PAGE + '#deploy' });
    if (K.rules_failed || K.mbx_failed || K.failed_deployments) att.push({ sev: 'high', t: 'Signature deployment failed: ' + [K.rules_failed ? K.rules_failed + ' rule(s)' : '', K.mbx_failed ? K.mbx_failed + ' mailbox(es)' : ''].filter(Boolean).join(', '), todo: 'See the errors on Email Signatures → Deployment; retry the failed ones under the same approval', page: PAGE + '#deploy' });
    if (K.mbx_out_of_date) att.push({ sev: 'medium', t: K.mbx_out_of_date + ' mailbox signature(s) out of date (the directory or the template changed)', todo: 'A re-push is a four-eyes change on Email Signatures', page: PAGE + '#deploy' });
    if (K.waiting) att.push({ sev: 'medium', t: K.waiting + ' signature approval(s) waiting (' + K.waiting_versions + ' version(s), ' + K.waiting_deployments + ' deployment(s))', todo: 'A different administrator approves them', page: PAGE + (K.waiting_deployments ? '#deploy' : '#templates') });
    if (K.dq_users && K.dq_with_issue / K.dq_users > 0.1) att.push({ sev: 'medium', t: K.dq_with_issue + ' of ' + K.dq_users + ' people miss details for their signature (title ' + K.missing_title + ', department ' + K.missing_department + ', phone ' + K.missing_phone + ', Arabic name ' + K.missing_name_ar + ')', todo: 'Fix them in Active Directory (AD Management, four-eyes)', page: PAGE + '#quality' });
    var sub = [K.rules ? K.rules_in_sync + '/' + K.rules + ' rule(s) in sync' : '', K.mbx_in_scope ? K.mbx_in_sync + '/' + K.mbx_in_scope + ' mailbox(es)' : '', K.waiting ? K.waiting + ' waiting' : ''].filter(Boolean).join(' · ') || 'nothing deployed yet';
    return { set_up: true, note: '', tone: tone, state: red ? 'needs attention' : amber ? 'to do' : 'in sync',
      tile: { v: K.coverage_pct == null ? '–' : K.coverage_pct + '%', sub: sub, tone: tone }, kpis: K, methods: methods,
      quality: { users: K.dq_users, with_issue: K.dq_with_issue },
      exo: { ready: !!ex.ready, runner: ex.runner || { state: 'unknown' } }, logo: { set: !!lg.set, reachable: lg.reachable == null ? null : !!lg.reachable, checked_at: lg.checked_at || null, why: lg.why || null },
      last_deploy: v.last_deploy || null, last_readback: v.last_readback || null, throughput: v.throughput || null,
      templates: (T.names || []).map(function (t) { return { id: String(t.id || ''), name: String(t.name || ''), method: String(t.method || ''), active: !!t.active }; }),
      attention: att, page: PAGE };
  }
  window.zybEmailSig = { load: load, summary: summary };
})();
