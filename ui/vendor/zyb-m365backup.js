// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
/* Microsoft 365 backup status, shared by the pages that show it (Operations Command, Network Estate, the AI SOC engineer) - READ ONLY.
 * From GET /api/itam/m365-backup/summary (engine/m365-backup.js): coverage per workload (native / Veeam / both / none), RPO against the
 * target, the last run state, failed scopes, storage per target (reachable, used / free, days until full, immutability), the last
 * restore test, open ransomware / anomaly flags, restores waiting for approval, Veeam Backup for Microsoft 365, and the network view
 * (Graph / sign-in egress, throughput, the learned quiet window).
 *   zybM365Backup.off()          → true when the module is not part of this installation (brand: not in modules_on) - no request at all
 *   zybM365Backup.load()         → Promise<summary | null>   (null when off, not installed, refused or failed)
 *   zybM365Backup.summary(view)  → null | { configured, note, tone, state, tile{v,sub,tone}, coverage[], rpo[], runs[], storage[], test,
 *                                    anomalies, waiting, veeam, network, attention[], page }
 * COUNTS ONLY: no user, site or file name is in the summary - names stay on Microsoft 365 Backup for operators, every named read
 * audited (PDPL). */
(function () {
  'use strict';
  var ORG = window.ZYB_ORG || {};
  function off() { return !ORG.frameworks_all && ((ORG.modules_off || []).indexOf('m365-backup') >= 0 || (ORG.pages_off || []).indexOf('m365-backup') >= 0); }
  // shared: callers at the same moment get one request, a result is kept 90 s in this page (memory only); a failure (null) is not kept
  var MEMO = null;
  function load(o) {
    if (off()) return Promise.resolve(null);
    if (MEMO && !(o && o.fresh) && (MEMO.p || Date.now() - MEMO.at < 90000)) return MEMO.p || Promise.resolve(MEMO.v);
    var m = { at: Date.now() };
    m.p = loadRaw().then(function (v) { m.v = v; m.at = Date.now(); m.p = null; if (v == null && MEMO === m) MEMO = null; return v; });
    MEMO = m; return m.p;
  }
  function loadRaw() { return new Promise(function (ok) { var x = new XMLHttpRequest(); x.open('GET', '/api/itam/m365-backup/summary'); x.withCredentials = true; x.timeout = 45000; x.zybQuiet = true;
    x.onload = function () { var j = null; try { j = JSON.parse(x.responseText); } catch (e) { j = null; /* not readable: no backup status */ } ok(x.status >= 200 && x.status < 300 ? j : null); };
    x.onerror = x.ontimeout = function () { ok(null); /* the engine did not answer: the page shows no backup status */ }; x.send(); }); }

  var WL = { mail: 'Mailboxes', onedrive: 'OneDrive', sharepoint: 'SharePoint' }, PAGE = 'm365-backup.html';
  function num(v) { return typeof v === 'number' && isFinite(v) ? v : null; }
  function summary(v) {
    if (!v || typeof v !== 'object') return null;
    if (!v.configured) return { configured: false, note: v.note || 'Microsoft 365 Backup is not set up yet - connect the backup app and a storage target', tone: '', state: 'not set up', tile: null, coverage: [], rpo: [], runs: [], storage: [], test: null, anomalies: { open: 0 }, waiting: 0, veeam: null, network: null, attention: [], page: PAGE + '#settings' };
    var cov = (v.coverage || []).map(function (c) { return { workload: c.workload, label: WL[c.workload] || c.workload, total: num(c.total) || 0, native: num(c.native) || 0, veeam: num(c.veeam) || 0, both: num(c.both) || 0, none: num(c.none) || 0, pct: num(c.protected_pct) }; });
    var rpo = (v.rpo || []).map(function (r) { return { workload: r.workload, label: WL[r.workload] || r.workload, hours: num(r.hours), target: num(r.target_hours), ok: r.ok === true, over: r.hours != null && r.target_hours != null && r.hours > r.target_hours }; });
    var runs = (v.last_runs || []).map(function (r) { return { workload: r.workload, label: WL[r.workload] || r.workload, state: r.state || 'none', at: r.at || null, failed: num(r.failed_scopes) || 0, mbps: num(r.mbps) }; });
    var st = (v.storage || []).map(function (x) { return { id: x.id, label: x.label, kind: x.kind, role: x.role, reach: x.reach || 'not checked', used: num(x.used_bytes), free: num(x.free_bytes), cap: num(x.capacity_bytes), days: num(x.days_to_full), immutable: !!x.immutable }; });
    var test = v.restore_test || { state: 'none' }, an = v.anomalies || { open: 0 }, waiting = num(v.approvals_waiting) || 0, failed = num(v.failed_scopes) || 0;
    var minDays = st.reduce(function (m, x) { return x.days != null && (m == null || x.days < m) ? x.days : m; }, null);
    var rpoOver = rpo.filter(function (r) { return r.over; }), runFail = runs.filter(function (r) { return r.state === 'failed'; }), partial = runs.filter(function (r) { return r.state === 'partial'; });
    var unreach = st.filter(function (x) { return x.reach !== 'ok' && x.reach !== 'not checked'; });
    var bad = an.open > 0 || failed > 0 || runFail.length > 0 || rpoOver.length > 0 || (minDays != null && minDays < 14) || test.state === 'failed' || unreach.length > 0;
    var warn = partial.length > 0 || test.state === 'due' || (minDays != null && minDays < 30);
    var tone = bad ? 'bad' : warn ? 'warn' : 'ok';
    var att = [];
    if (an.open) att.push({ sev: an.worst === 'critical' ? 'critical' : 'high', t: an.open + ' ransomware-like change pattern(s) in Microsoft 365 backup runs' + ((an.latest || [])[0] ? ' - ' + (WL[an.latest[0].workload] || an.latest[0].workload) : ''), todo: 'Check the affected scope on Microsoft 365 Backup; the last good point is pinned against pruning', page: PAGE + '#anomalies' });
    if (failed || runFail.length) att.push({ sev: 'high', t: (failed || runFail.length) + ' Microsoft 365 backup scope(s) failed in the last run', todo: 'See the run errors on Microsoft 365 Backup', page: PAGE + '#runs' });
    if (unreach.length) att.push({ sev: 'high', t: 'Backup storage not reachable: ' + unreach.map(function (x) { return x.label; }).join(', '), todo: 'Check the path / mount, the endpoint and the keys on Microsoft 365 Backup → Storage', page: PAGE + '#storage' });
    if (minDays != null && minDays < 30) att.push({ sev: minDays < 14 ? 'high' : 'medium', t: 'Microsoft 365 backup storage is full in about ' + minDays + ' day(s)', todo: 'Add capacity or shorten the retention', page: PAGE + '#storage' });
    if (rpoOver.length) att.push({ sev: 'high', t: 'Microsoft 365 backup RPO over target: ' + rpoOver.map(function (r) { return r.label + ' ' + Math.round(r.hours) + ' h'; }).join(', '), todo: 'The newest good point is older than the target - see the last runs', page: PAGE + '#runs' });
    if (test.state === 'failed') att.push({ sev: 'high', t: 'The last Microsoft 365 restore test failed', todo: 'A sampled item did not read back - see Restore tests', page: PAGE + '#tests' });
    if (waiting) att.push({ sev: 'medium', t: waiting + ' Microsoft 365 restore / export request(s) waiting for approval', todo: 'A different named administrator approves them on Microsoft 365 Backup', page: PAGE + '#requests' });
    if (test.state === 'due') att.push({ sev: 'low', t: 'A Microsoft 365 restore test is due', todo: 'Run one on Microsoft 365 Backup', page: PAGE + '#tests' });
    var pct = num(v.protected_pct), worstRpo = rpo.reduce(function (m, r) { return r.hours != null && (m == null || r.hours > m) ? r.hours : m; }, null);
    var tile = { v: pct != null ? pct + '%' : worstRpo != null ? Math.round(worstRpo) + ' h' : '–', sub: pct != null ? 'protected' + (worstRpo != null ? ' · RPO ' + Math.round(worstRpo) + ' h' : '') : 'RPO (newest good point)', tone: tone };
    var vee = v.veeam || {}, net = v.network || null;
    return { configured: true, note: '', tone: tone, state: an.open ? an.open + ' anomaly flag(s)' : failed ? failed + ' failed scope(s)' : 'protected ' + (pct == null ? '–' : pct + '%'), tile: tile,
      coverage: cov, rpo: rpo, runs: runs, storage: st, test: { state: test.state || 'none', at: test.at || null, sampled: num(test.sampled) || 0, failed: num(test.failed) || 0 },
      anomalies: { open: num(an.open) || 0, worst: an.worst || null }, waiting: waiting, failed: failed, veeam: { set: !!vee.set, connected: !!vee.connected, failures: num(vee.failures) || 0 }, network: net,
      attention: att.sort(function (a, b) { var R = { critical: 4, high: 3, medium: 2, low: 1 }; return (R[b.sev] || 0) - (R[a.sev] || 0); }), page: PAGE };
  }
  function bytes(n) { if (n == null) return '–'; var u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'], i = 0; while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; } return (n >= 10 || i === 0 ? Math.round(n) : Math.round(n * 10) / 10) + ' ' + u[i]; }
  window.zybM365Backup = { load: load, summary: summary, off: off, bytes: bytes, WL: WL };
})();
