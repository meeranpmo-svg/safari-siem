// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
/* Azure status, shared by the pages that show it (Operations Command, Network Estate) - READ ONLY. From Azure Cloud Servers' summary
 * (GET /api/itam/azure-cloud/summary, engine/azure-cloud.js): VMs by power, risk, backup, patches, Defender, management ports, cost,
 * the asset register, approvals waiting, the last read and the sections it could not read, Reader per subscription, the egress check.
 *   zybAzure.load()        → Promise<summary | null>   (null when not readable: not installed, refused, failed)
 *   zybAzure.summary(v)    → null | { connected, read, note, at, tone, tile{v,sub,tone}, kpis, areas[], attention[], page, coverage, perf }
 *     coverage → null | { seen, expected, known_missing, unread_subscriptions, line, page }   ("N of M servers seen" - every kind:
 *                 VMs, scale-set instances, Arc servers, classic VMs; subscriptions the app cannot read are said, never guessed)
 *     perf     → null for an engine without metrics; { read:false, note, guidance, page } before the Azure Monitor metrics were read for a running VM - what to do, never
 *                 zeros; or { read:true, at, running, running_read, running_not_read, cpu_high, mem_low, overloaded, downsize, idle,
 *                 anomalies, throttled, tone, line, page } (a figure no VM returned stays null). page → Azure Cloud Servers → Performance
 *     data     → null for an engine without data stores; { read:false, note, page } before they were read; or { read:true, total, by_kind,
 *                 public, open (open to all networks / the internet), outside_kingdom, findings_high, not_read, line, page } - storage accounts, Azure SQL, Managed Instances, Cosmos DB,
 *                 PostgreSQL / MySQL, Key Vaults, backup vaults (a kind not read is null in by_kind). A high finding (anonymous blob access,
 *                 SQL firewall open to the internet, encryption off) is an attention item, and so is a store outside the Kingdom (PDPL)
 *                 → Azure Cloud Servers → Data stores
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
  // Azure Monitor metrics (summary.performance, null until the first read): what to do when nothing came back - the Reader role (it
  // includes Microsoft.Insights/metrics/read) for a refusal, egress to management.azure.com for a network failure - never zeros
  var GUIDE = 'Read now on Azure Cloud Servers → Performance; the app needs the Reader role on each subscription (it includes Microsoft.Insights/metrics/read) and the platform server needs egress to management.azure.com:443';
  function perfOf(PF) {
    if (PF === undefined) return null; // an engine from before the metrics: no performance status at all
    var page = pg(PAGE) + '#performance';
    if (!PF || !PF.at) return { read: false, note: 'Azure performance metrics not read yet', guidance: GUIDE, page: page };
    var E = PF.errors || {}, ks = Object.keys(E), refused = ks.some(function (k) { return k === '401' || k === '403'; }), net = ks.some(function (k) { return !/^\d+$/.test(k); });
    if (!PF.running_read) return { read: false, at: PF.at, running: PF.running, note: PF.running ? 'Azure performance: no metrics came back for the ' + PF.running + ' running VM(s)' + (PF.throttled ? ' (Azure throttled the read)' : '') : 'Azure performance: no running VM to measure',
      guidance: refused ? 'Azure refused the metrics (HTTP 403): give the app the Reader role on the subscriptions - it includes Microsoft.Insights/metrics/read - then Read now on Azure Cloud Servers → Performance'
        : net ? 'Azure Monitor could not be reached from the platform server: allow egress to management.azure.com:443 through the firewall / proxy, then Read now on Azure Cloud Servers → Performance' : GUIDE, page: page };
    var o = PF.overloaded || 0, a = PF.anomalies || 0, cnt = function (x) { return x == null ? 'not read' : x; };
    return { read: true, at: PF.at, running: PF.running, running_read: PF.running_read, running_not_read: PF.running_not_read, cpu_high: PF.cpu_high, mem_low: PF.mem_low, overloaded: PF.overloaded,
      downsize: PF.downsize, idle: PF.idle, anomalies: PF.anomalies, throttled: !!PF.throttled, tone: o || a ? 'warn' : 'ok', page: page,
      line: PF.running_read + ' of ' + PF.running + ' running VM(s) measured · overloaded ' + cnt(PF.overloaded) + ' (p95 CPU > 85 %: ' + cnt(PF.cpu_high) + ', memory < 10 % free: ' + cnt(PF.mem_low) + ') · downsize ' + cnt(PF.downsize) + ' · idle ' + cnt(PF.idle) + ' · anomalies ' + cnt(PF.anomalies) };
  }
  function dataOf(DS) {
    if (DS === undefined) return null; // an engine from before the data stores
    var page = pg(PAGE) + '#datastores';
    if (!DS) return { read: false, note: 'Azure data stores not read yet - press Refresh on Azure Cloud Servers', page: page };
    return { read: true, total: DS.total, by_kind: DS.by_kind || {}, public: DS.public, open: DS.open_network == null ? null : DS.open_network, outside_kingdom: DS.outside_kingdom, findings_high: DS.findings_high, stores_high: DS.stores_high, not_read: DS.not_read || 0, page: page,
      line: DS.total + ' data store(s) · ' + DS.public + ' public · ' + (DS.open_network != null ? DS.open_network + ' open to all networks / the internet · ' : '') + DS.outside_kingdom + ' outside the Kingdom · ' + DS.findings_high + ' high finding(s)' + (DS.not_read ? ' · ' + DS.not_read + ' kind(s) not read' : '') };
  }
  function coverageOf(CV) {
    if (!CV || CV.servers_seen == null) return null;
    var s = CV.servers_seen, e = CV.servers_expected, u = CV.unread_subscriptions || 0;
    return { seen: s, expected: e, known_missing: CV.known_missing || 0, unread_subscriptions: u, page: pg(PAGE) + '#coverage',
      line: (e != null && e > s ? s + ' of ' + e + ' server(s) seen' : 'all ' + s + ' server(s) seen') + (u ? ' · ' + u + ' subscription(s) the app cannot read' : ''),
      short: e != null && e > s ? s + ' of ' + e + ' seen' : u ? s + ' seen, ' + u + ' sub(s) unread' : 'all ' + s + ' seen' };
  }
  function summary(v) {
    if (!v || typeof v !== 'object') return null;
    if (!v.connected) return { connected: false, read: false, tone: '', note: 'Azure is not connected yet - Integration Hub → Microsoft Azure (Connect Azure)', page: pg('connections.html') + '#cn-azure', attention: [], areas: [] };
    var C = v.connect || {};
    if (!v.read || !v.vms) return { connected: true, read: false, tone: '', note: 'Azure is connected but not read yet' + (C.current_label ? ' - next step: ' + C.current_label : ' - press Refresh on Azure Cloud Servers'), page: pg(PAGE) + '#maintain=connection', attention: [], areas: [] };
    var V = v.vms, R = v.risk || {}, B = v.backup, P = v.patches, D = v.defender, PO = v.ports, CO = v.cost || {}, SB = v.subscriptions || {}, AW = v.approvals_waiting || {}, err = v.errors || [];
    var cost = (CO.orphan_disks || 0) + (CO.orphan_ips || 0) + (CO.stopped_billed || 0) + (CO.rightsize || 0), waiting = (AW.plans || 0) + (AW.power || 0);
    var red = (PO && PO.internet) || (P && P.critical) || (B && B.failed) || R.high, amber = (B && B.none) || SB.reader_missing || waiting || cost || err.length;
    var CVG = coverageOf(v.coverage), PFM = perfOf(v.performance), AR = v.arc, RS = v.rightsizing, DSV = dataOf(v.data_stores);
    red = red || (DSV && DSV.read && DSV.findings_high);
    var arcOff = AR ? (AR.disconnected || 0) + (AR.expired || 0) : 0, unread = CVG ? CVG.unread_subscriptions + (CVG.expected != null && CVG.expected > CVG.seen ? 1 : 0) : 0;
    amber = amber || (PFM && PFM.read && PFM.tone === 'warn') || arcOff || unread;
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
    if (DSV && DSV.read && DSV.findings_high) att.push({ sev: 'high', w: 65, t: DSV.findings_high + ' high finding(s) on ' + DSV.stores_high + ' Azure data store(s) (anonymous blob access, SQL firewall open to the internet, encryption off)', todo: 'Azure Cloud Servers → Data stores: each store shows the reason; the fix is a four-eyes plan a person carries out', page: DSV.page });
    if (DSV && DSV.read && DSV.outside_kingdom) att.push({ sev: 'medium', w: 47, t: DSV.outside_kingdom + ' Azure data store(s) outside the Kingdom (PDPL: personal data needs a transfer basis; NCA expects it hosted in the Kingdom)', todo: 'Azure Cloud Servers → Data stores, filter "In the Kingdom: no": move the data or record the transfer basis', page: DSV.page });
    if (R.high) att.push({ sev: 'high', w: 60, t: R.high + ' Azure VM(s) at high risk', todo: 'Open the overview: each VM shows its reasons', page: pg(PAGE) });
    if (B && B.none) att.push({ sev: 'medium', w: 50, t: B.none + ' Azure VM(s) without Azure Backup', todo: 'Enable backup (Maintain → Backup, a four-eyes plan)', page: tab('backup') });
    if (SB.reader_missing) att.push({ sev: 'medium', w: 45, t: SB.reader_missing + ' subscription(s) without the Reader role', todo: 'Give zyb-azure-read Reader on them (Connect Azure, step 5)', page: tab('connection') });
    if (err.length) att.push({ sev: 'medium', w: 42, t: 'Azure read with ' + err.length + ' section(s) not readable: ' + err.map(function (e) { return e.section; }).join(', '), todo: 'Re-run the checks (Maintain → Connection)', page: tab('connection') });
    if (waiting) att.push({ sev: 'medium', w: 40, t: waiting + ' Azure change(s) waiting for approval', todo: 'A different administrator approves or rejects them on Azure Cloud Servers', page: tab('power') });
    if (PFM && PFM.read && PFM.overloaded) att.push({ sev: 'medium', w: 58, t: PFM.overloaded + ' Azure VM(s) overloaded (p95 CPU over 85 % or under 10 % memory free, 7 days)', todo: 'Azure Cloud Servers → Performance: each VM shows its measured use; a resize is a four-eyes plan', page: PFM.page });
    if (PFM && PFM.read && PFM.anomalies) att.push({ sev: 'medium', w: 48, t: PFM.anomalies + ' Azure VM(s) with unusual use in the last 24 h against their own week', todo: 'Azure Cloud Servers → Performance: open the VM to see the change', page: PFM.page });
    if (CVG && unread) att.push({ sev: 'medium', w: 46, t: 'Azure coverage: ' + CVG.line, todo: 'Azure Cloud Servers → Coverage says which subscription and the Reader command that fixes it', page: CVG.page });
    if (arcOff) att.push({ sev: 'medium', w: 44, t: arcOff + ' Azure Arc server(s) disconnected or expired - their patch and Defender data is stale', todo: 'Restart the Connected Machine agent on the server (azcmagent show) and check egress to Azure Arc', page: pg(PAGE) });
    if (RS && (RS.under || RS.idle)) att.push({ sev: 'low', w: 18, t: (RS.under + RS.idle) + ' Azure VM(s) to right-size (' + RS.under + ' under-used, ' + RS.idle + ' idle, measured)', todo: 'Maintain → Right-size & schedule (a four-eyes plan a person carries out)', page: tab('rightsize') });
    if (cost) att.push({ sev: 'low', w: 20, t: cost + ' Azure cost item(s): ' + [CO.orphan_disks ? CO.orphan_disks + ' disk(s)' : '', CO.orphan_ips ? CO.orphan_ips + ' public IP(s) attached to nothing' : '', CO.stopped_billed ? CO.stopped_billed + ' stopped but billed' : '', CO.rightsize ? CO.rightsize + ' to right-size' : ''].filter(Boolean).join(', '), todo: 'Maintain → Cost clean-up', page: tab('cost') });
    if (v.not_in_register) att.push({ sev: 'low', w: 10, t: v.not_in_register + ' Azure VM(s) not in the asset register', todo: 'Maintain → Register missing VMs', page: tab('register') });
    att.sort(function (a, b) { return b.w - a.w; });
    return { connected: true, read: true, at: v.at, tone: tone, note: '', page: pg(PAGE),
      tile: { v: V.running + ' / ' + V.total, sub: (R.high ? R.high + ' high risk' : 'running / total') + (CVG ? ' · ' + CVG.short : '') + (DSV && DSV.read ? ' · ' + DSV.total + ' data store(s)' : ''), tone: tone },
      coverage: CVG, perf: PFM, data: DSV,
      kpis: { coverage: CVG, perf: PFM, data: DSV, arc: AR || null, rightsizing: RS || null, vms: V, risk: R, backup: B, patches: P, defender: D, ports: PO, cost: CO, cost_items: cost, not_in_register: v.not_in_register || 0, waiting: waiting, reader_missing: SB.reader_missing || 0, errors: err, not_read: function (x) { return nr(x); } },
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
    if (K.perf && K.perf.read && K.perf.overloaded) r.push(K.perf.overloaded + ' server' + s(K.perf.overloaded) + ' overloaded (measured over 7 days)');
    if (K.coverage && K.coverage.unread_subscriptions) r.push(K.coverage.unread_subscriptions + ' subscription' + s(K.coverage.unread_subscriptions) + ' the platform cannot read');
    if (K.reader_missing) r.push(K.reader_missing + ' subscription' + s(K.reader_missing) + ' not monitored');
    if (K.waiting) r.push(K.waiting + ' change' + s(K.waiting) + ' waiting for approval');
    if (K.errors && K.errors.length) r.push('part of Azure could not be read (' + K.errors.map(function (e) { return e.section; }).join(', ') + ')');
    if (!r.length && K.cost_items) r.push(K.cost_items + ' cost-saving opportunit' + (K.cost_items === 1 ? 'y' : 'ies'));
    return { state: S.tone === 'bad' ? 'at risk' : S.tone === 'warn' ? 'needs attention' : 'healthy', tone: S.tone, reasons: r.slice(0, 3),
      rates: { backup: K.backup ? pct(K.backup.protected) : null, patched: K.patches ? pct(T - K.patches.critical) : null, no_open_ports: K.ports ? pct(T - K.ports.internet) : null } };
  }
  window.zybAzure = { load: load, summary: summary, verdict: verdict, n: n };
})();
