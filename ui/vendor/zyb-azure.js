// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
/* Azure status, shared by the pages that show it (Operations Command, Network Estate) - READ ONLY. From Azure Cloud Servers' summary
 * (GET /api/itam/azure-cloud/summary, engine/azure-cloud.js): VMs by power, risk, backup, patches, Defender, management ports, cost,
 * the asset register, approvals waiting, the last read and the sections it could not read, Reader per subscription, the egress check.
 *   zybAzure.load()        → Promise<summary | null>   (null when not readable: not installed, refused, failed)
 *   zybAzure.summary(v)    → null | { connected, read, note, at, tone, tile{v,sub,tone}, kpis, areas[], attention[], page }
 * COUNTS ONLY for the status: no tag, owner or person. A section Azure did not let the platform read is "not read", never 0. */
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
  function loadRaw() { return new Promise(function (ok) { var x = new XMLHttpRequest(); x.open('GET', '/api/itam/azure-cloud/summary'); x.withCredentials = true; x.timeout = 45000; x.zybQuiet = true;
    x.onload = function () { var j = null; try { j = JSON.parse(x.responseText); } catch (e) { j = null; /* not readable: no Azure status */ } ok(x.status >= 200 && x.status < 300 ? j : null); };
    x.onerror = x.ontimeout = function () { ok(null); /* the engine did not answer: the page shows no Azure status */ }; x.send(); }); }

  var PAGE = 'azure-cloud.html';
  function pg(h) { return typeof window.zybPageFor === 'function' ? window.zybPageFor(h) : h; }
  function summary(v) {
    if (!v || typeof v !== 'object') return null;
    if (!v.connected) return { connected: false, read: false, tone: '', note: 'Azure is not connected yet - Integration Hub → Microsoft Azure (Connect Azure)', page: pg('connections.html') + '#cn-azure', attention: [], areas: [] };
    var C = v.connect || {};
    if (!v.read || !v.vms) return { connected: true, read: false, tone: '', note: 'Azure is connected but not read yet' + (C.current_label ? ' - next step: ' + C.current_label : ' - press Refresh on Azure Cloud Servers'), page: pg(PAGE) + '#maintain=connection', attention: [], areas: [] };
    var V = v.vms, R = v.risk || {}, B = v.backup, P = v.patches, D = v.defender, PO = v.ports, CO = v.cost || {}, SB = v.subscriptions || {}, AW = v.approvals_waiting || {}, err = v.errors || [];
    var cost = (CO.orphan_disks || 0) + (CO.orphan_ips || 0) + (CO.stopped_billed || 0) + (CO.rightsize || 0), waiting = (AW.plans || 0) + (AW.power || 0);
    var red = (PO && PO.internet) || (P && P.critical) || (B && B.failed) || R.high, amber = (B && B.none) || SB.reader_missing || waiting || cost || err.length;
    var tone = red ? 'bad' : amber ? 'warn' : 'ok';
    var nr = function (x) { return x == null; };
    var areas = [
      { area: 'Power', ok: V.running + V.deallocated, attention: V.stopped, not_read: 0 },
      { area: 'Risk', ok: R.low || 0, attention: (R.high || 0) + (R.medium || 0), not_read: 0 },
      { area: 'Backup', ok: B ? B.protected : 0, attention: B ? B.old + B.none + B.failed : 0, not_read: B ? 0 : V.total },
      { area: 'Patches', ok: P ? P.current : 0, attention: P ? P.critical + P.security : 0, not_read: P ? P.not_assessed : V.total },
      { area: 'Defender', ok: D ? V.total - D.vms_unhealthy : 0, attention: D ? D.vms_unhealthy : 0, not_read: D ? 0 : V.total },
      { area: 'Ports', ok: PO ? V.total - PO.vms : 0, attention: PO ? PO.vms : 0, not_read: PO ? 0 : V.total },
      { area: 'Register', ok: V.total - (v.not_in_register || 0), attention: v.not_in_register || 0, not_read: 0 }];
    var att = [], tab = function (t) { return pg(PAGE) + '#maintain=' + t; };
    if (PO && PO.internet) att.push({ sev: 'high', w: 90, t: PO.internet + ' Azure VM(s) with a management port (RDP / SSH / WinRM) open to the internet', todo: 'Close the NSG rule (a four-eyes plan on Azure Cloud Servers → Maintain → Open management ports); use Azure Bastion or the VPN', page: tab('ports') });
    if (P && P.critical) att.push({ sev: 'high', w: 80, t: P.critical + ' Azure VM(s) with critical patches waiting', todo: 'Plan the install in Update Manager (Maintain → Patches)', page: tab('patches') });
    if (B && B.failed) att.push({ sev: 'high', w: 70, t: B.failed + ' Azure VM(s) whose backup failed', todo: 'Fix the backup in the Recovery Services vault (Maintain → Backup)', page: tab('backup') });
    if (R.high) att.push({ sev: 'high', w: 60, t: R.high + ' Azure VM(s) at high risk', todo: 'Open the overview: each VM shows its reasons', page: pg(PAGE) });
    if (B && B.none) att.push({ sev: 'medium', w: 50, t: B.none + ' Azure VM(s) without Azure Backup', todo: 'Enable backup (Maintain → Backup, a four-eyes plan)', page: tab('backup') });
    if (SB.reader_missing) att.push({ sev: 'medium', w: 45, t: SB.reader_missing + ' subscription(s) without the Reader role', todo: 'Give zyb-azure-read Reader on them (Connect Azure, step 5)', page: tab('connection') });
    if (err.length) att.push({ sev: 'medium', w: 42, t: 'Azure read with ' + err.length + ' section(s) not readable: ' + err.map(function (e) { return e.section; }).join(', '), todo: 'Re-run the checks (Maintain → Connection)', page: tab('connection') });
    if (waiting) att.push({ sev: 'medium', w: 40, t: waiting + ' Azure change(s) waiting for approval', todo: 'A different administrator approves or rejects them on Azure Cloud Servers', page: tab('power') });
    if (cost) att.push({ sev: 'low', w: 20, t: cost + ' Azure cost item(s): ' + [CO.orphan_disks ? CO.orphan_disks + ' disk(s)' : '', CO.orphan_ips ? CO.orphan_ips + ' public IP(s) attached to nothing' : '', CO.stopped_billed ? CO.stopped_billed + ' stopped but billed' : '', CO.rightsize ? CO.rightsize + ' to right-size' : ''].filter(Boolean).join(', '), todo: 'Maintain → Cost clean-up', page: tab('cost') });
    if (v.not_in_register) att.push({ sev: 'low', w: 10, t: v.not_in_register + ' Azure VM(s) not in the asset register', todo: 'Maintain → Register missing VMs', page: tab('register') });
    att.sort(function (a, b) { return b.w - a.w; });
    return { connected: true, read: true, at: v.at, tone: tone, note: '', page: pg(PAGE),
      tile: { v: V.running + ' / ' + V.total, sub: R.high ? R.high + ' high risk' : 'running / total', tone: tone },
      kpis: { vms: V, risk: R, backup: B, patches: P, defender: D, ports: PO, cost: CO, cost_items: cost, not_in_register: v.not_in_register || 0, waiting: waiting, reader_missing: SB.reader_missing || 0, errors: err, not_read: function (x) { return nr(x); } },
      areas: areas, attention: att };
  }
  // a count, or "not read" when Azure did not let the platform read that section - never 0 in its place
  function n(x, unit) { return x == null ? 'not read' : x + (unit ? ' ' + unit : ''); }
  // the business view (Executive, CIO, H3C Wireless): one verdict in plain words with its 2-3 reasons, and protection rates (a rate whose
  // section was not read is null - "not measured", never 0 % or 100 %)
  function verdict(S) {
    if (!S || !S.read) return null;
    var K = S.kpis, T = K.vms.total, pct = function (good) { return T ? Math.round(100 * good / T) : null; }, r = [], s = function (x) { return x === 1 ? '' : 's'; };
    if (K.ports && K.ports.internet) r.push(K.ports.internet + ' server' + s(K.ports.internet) + ' reachable from the internet on remote-access ports (remote desktop / SSH)');
    if (K.backup && K.backup.failed) r.push(K.backup.failed + ' server' + s(K.backup.failed) + ' with a failed backup');
    if (K.patches && K.patches.critical) r.push(K.patches.critical + ' server' + s(K.patches.critical) + ' waiting for critical security updates');
    if (K.risk.high) r.push(K.risk.high + ' server' + s(K.risk.high) + ' at high risk');
    if (K.backup && K.backup.none) r.push(K.backup.none + ' server' + s(K.backup.none) + ' with no backup');
    if (K.reader_missing) r.push(K.reader_missing + ' subscription' + s(K.reader_missing) + ' not monitored');
    if (K.waiting) r.push(K.waiting + ' change' + s(K.waiting) + ' waiting for approval');
    if (K.errors && K.errors.length) r.push('part of Azure could not be read (' + K.errors.map(function (e) { return e.section; }).join(', ') + ')');
    if (!r.length && K.cost_items) r.push(K.cost_items + ' cost-saving opportunit' + (K.cost_items === 1 ? 'y' : 'ies'));
    return { state: S.tone === 'bad' ? 'at risk' : S.tone === 'warn' ? 'needs attention' : 'healthy', tone: S.tone, reasons: r.slice(0, 3),
      rates: { backup: K.backup ? pct(K.backup.protected) : null, patched: K.patches ? pct(T - K.patches.critical) : null, no_open_ports: K.ports ? pct(T - K.ports.internet) : null } };
  }
  window.zybAzure = { load: load, summary: summary, verdict: verdict, n: n };
})();
