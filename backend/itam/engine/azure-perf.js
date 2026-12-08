// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Azure Cloud Servers - performance and the subscription list, READ ONLY (GET) through Azure Resource Manager with the same read
 * credential (Reader) as the rest of engine/azure-cloud.js. Only these GETs, checked against an allow-list before every call:
 *   GET {arm}/subscriptions?api-version=2022-12-01                                    the subscriptions the app can see (Coverage)
 *   GET {arm}{vm or scale set id}/providers/Microsoft.Insights/metrics?api-version=2023-10-01&metricnames=...&timespan=...&interval=PT1H
 *                                                                                     Azure Monitor PLATFORM metrics (Reader includes
 *                                                                                     Microsoft.Insights/metrics/read) - no agent needed
 *   GET {arm}/subscriptions/{sub}/providers/Microsoft.Compute/locations/{region}/vmSizes?api-version=2024-07-01
 *                                                                                     the memory of each size (cached 7 days; a fixed table
 *                                                                                     of common series when it cannot be read)
 * All through management.azure.com - the host the Connect Azure assistant already checks. The batch endpoint
 * ({region}.metrics.monitor.azure.com/...metrics:getBatch) is NOT used: it needs a regional host per Azure region and a second token
 * audience, i.e. more egress for the customer to open, for a saving that bounded concurrency gives well enough.
 *   metrics   per running VM and scale set, 7 days at PT1H: Percentage CPU (Average, Maximum), Available Memory Bytes (Average,
 *             Minimum), OS / Data Disk IOPS Consumed Percentage, Network In / Out Total. 24 hours at PT5M for ONE VM on demand
 *             (operator, a person; kept 5 minutes in memory). A metric Azure did not return is null ("not read"), never 0.
 *   bounds    at most `concurrency` calls at a time (4), at most `max_vms` targets per run (oldest read first, so the next run continues),
 *             a deadline per run; HTTP 429 stops the run (the rest wait for the next one); each failure is recorded per VM and logged
 *             once an hour (log.every) - one failing VM never fails the run.
 *   rules     explainable, advisory, with the numbers and the thresholds (RULES): under-used → the next smaller size of the same
 *             family, over-used → the next larger, idle → deallocate / schedule, dev/test VMs idle at night and at the weekend → a
 *             start / stop schedule, anomalies against the VM's own 7-day baseline (median / MAD). A saving only when Azure Advisor gives
 *             one - never a price from here. Every change stays a MANUAL four-eyes plan (azure-cloud.js); nothing here writes to Azure.
 *   Arc       Arc-enabled servers have no platform metrics: with the Azure Monitor Agent their data goes to Log Analytics, which this
 *             platform does not read - "not collected", never guessed.
 */
const crypto = require('node:crypto');

const API_METRICS = '2023-10-01', API_SUBS = '2022-12-01', API_SIZES = '2024-07-01';
const METRICS = ['Percentage CPU', 'Available Memory Bytes', 'OS Disk IOPS Consumed Percentage', 'Data Disk IOPS Consumed Percentage', 'Network In Total', 'Network Out Total'];
const KEYS = { 'Percentage CPU': 'cpu', 'Available Memory Bytes': 'mem', 'OS Disk IOPS Consumed Percentage': 'os_iops', 'Data Disk IOPS Consumed Percentage': 'data_iops', 'Network In Total': 'net_in', 'Network Out Total': 'net_out' };
const HOUR = 3600000, DAY = 86400000, MB = 1048576, GB = 1073741824;
// the rules' thresholds - one place, shown with every finding
const RULES = {
  min_hours: 144,                 // 6 of the 7 days of hourly CPU data before any size advice
  under_cpu_p95: 20, under_mem_free_p5: 50,     // under-used: p95 CPU < 20 % AND free memory > 50 % in 95 % of hours
  over_cpu_p95: 85, over_mem_free_p5: 10,       // over-used: p95 CPU > 85 % OR free memory < 10 % in more than 5 % of hours
  idle_cpu_p95: 3, idle_net_p95_mb_h: 5,        // idle: p95 CPU < 3 % AND p95 network (in + out) < 5 MB an hour
  anomaly_z: 3.5, anomaly_min_delta: 10,        // anomaly: robust z ≥ 3.5 AND at least 10 percentage points from the usual
  sched_cpu_p95: 5, sched_net_p95_mb_h: 5, sched_min_hours: 48,   // schedule: off-hours p95 CPU < 5 % and network < 5 MB/h, 48 h+ seen
  tz_offset_h: 3, work_from: 7, work_to: 19, workdays: [0, 1, 2, 3, 4],   // Arabia Standard Time, 07:00-19:00, Sunday-Thursday
};
const DAYS = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];
const DEVTEST_KEY = /^(env|environment|stage)$/i, DEVTEST_VAL = /^(dev|devel|development|test|testing|qa|uat)$/i;

// ---------------------------------------------------------------- the size table (memory, vCPU) - only when Azure's own list was not read
const SIZE_TABLE = (() => {
  const t = {}, add = (pre, ns, suf, gibPerCpu) => { for (const n of ns) t[('standard_' + pre + n + suf).toLowerCase()] = { name: 'Standard_' + pre + n + suf, cores: n, mem_gb: n * gibPerCpu }; };
  const D = [2, 4, 8, 16, 32, 48, 64];
  for (const s of ['s_v5', 'ds_v5', '_v5', 'as_v5', 'ads_v5', 's_v4', 'ds_v4', '_v4', 'as_v4', 's_v3', '_v3']) add('D', D, s, 4);
  for (const s of ['s_v5', 'ds_v5', '_v5', 'as_v5', 'ads_v5', 's_v4', 'ds_v4', '_v4', 'as_v4']) add('E', D, s, 8);
  for (const s of ['s_v3', '_v3']) add('E', [2, 4, 8, 16, 32, 48], s, 8);
  add('F', [2, 4, 8, 16, 32, 48, 64, 72], 's_v2', 2);
  for (const [n, c, m] of [['1s', 1, 1], ['1ms', 1, 2], ['2s', 2, 4], ['2ms', 2, 8], ['4ms', 4, 16], ['8ms', 8, 32], ['12ms', 12, 48], ['16ms', 16, 64], ['20ms', 20, 80]]) t['standard_b' + n] = { name: 'Standard_B' + n, cores: c, mem_gb: m };
  return t;
})();
// Standard_D4s_v5 → { fam: 'standard_d|s_v5', n: 4 }; constrained (E8-4s_v5) and other shapes → null (no advice: said so)
function family(size) { const m = /^(standard_[a-z]+)(\d+)([a-z]*(?:_v\d+)?)$/i.exec(String(size || '')); return m ? { fam: (m[1] + '|' + m[3]).toLowerCase(), n: +m[2] } : null; }
// the next size of the same family down (dir -1) or up (+1), from the sizes known for the region
function nextSize(size, dir, sizes) {
  const f = family(size); if (!f) return null;
  const cand = Object.entries(sizes || {}).map(([name, s]) => ({ name, s, f: family(name) })).filter((x) => x.f && x.f.fam === f.fam && (dir < 0 ? x.f.n < f.n : x.f.n > f.n));
  if (!cand.length) return null;
  cand.sort((a, b) => (dir < 0 ? b.f.n - a.f.n : a.f.n - b.f.n));
  return { name: cand[0].s.name || cand[0].name, cores: cand[0].s.cores, mem_gb: cand[0].s.mem_gb };
}

// ---------------------------------------------------------------- statistics (null-safe: a missing hour is not a zero)
const nums = (a) => (a || []).filter((x) => typeof x === 'number' && Number.isFinite(x));
function pct(a, p) { const b = nums(a).sort((x, y) => x - y); if (!b.length) return null; const i = (b.length - 1) * p / 100, lo = Math.floor(i), hi = Math.ceil(i); return b[lo] + (b[hi] - b[lo]) * (i - lo); }
const mean = (a) => { const b = nums(a); return b.length ? b.reduce((s, x) => s + x, 0) / b.length : null; };
const max = (a) => { const b = nums(a); return b.length ? Math.max(...b) : null; };
const min = (a) => { const b = nums(a); return b.length ? Math.min(...b) : null; };
const r1 = (x) => (x == null ? null : Math.round(x * 10) / 10);
const median = (a) => pct(a, 50);
function robust(base, x) {
  const b = nums(base); if (b.length < 5 || x == null) return null;
  const md = median(b), mad = median(b.map((y) => Math.abs(y - md)));
  if (!mad) return { z: x === md ? 0 : Infinity, usual: md, never_moved: x !== md };
  return { z: Math.round(0.6745 * (x - md) / mad * 10) / 10, usual: md };
}

// ---------------------------------------------------------------- the metrics answer → hourly series aligned on t0 (null = not returned)
function toSeries(json, t0, n, stepMs) {
  const out = { t0, step_ms: stepMs, n, cpu_avg: [], cpu_max: [], mem_avg: [], mem_min: [], os_iops: [], data_iops: [], net_in: [], net_out: [], missing: [] };
  for (const k of ['cpu_avg', 'cpu_max', 'mem_avg', 'mem_min', 'os_iops', 'data_iops', 'net_in', 'net_out']) out[k] = new Array(n).fill(null);
  const val = (x) => (typeof x === 'number' && Number.isFinite(x) ? x : null);
  for (const m of (json && Array.isArray(json.value) ? json.value : [])) {
    const k = KEYS[m && m.name && m.name.value]; if (!k) continue;
    const ts = (Array.isArray(m.timeseries) ? m.timeseries : [])[0], pts = ts && Array.isArray(ts.data) ? ts.data : [];
    if (m.errorCode && m.errorCode !== 'Success') out.missing.push(k);
    for (const p of pts) {
      const i = Math.floor((Date.parse(p.timeStamp) - t0) / stepMs); if (!(i >= 0 && i < n)) continue;
      if (k === 'cpu') { out.cpu_avg[i] = val(p.average); out.cpu_max[i] = val(p.maximum); }
      else if (k === 'mem') { out.mem_avg[i] = val(p.average); out.mem_min[i] = val(p.minimum); }
      else if (k === 'os_iops' || k === 'data_iops') out[k][i] = val(p.average);
      else out[k][i] = val(p.total);
    }
  }
  return out;
}
// the numbers a person reads, from a series and the size's memory (null when the size is unknown: free % not computed, never guessed)
function stats(S, memGb) {
  if (!S) return null;
  const memB = memGb ? memGb * GB : null, free = memB ? S.mem_avg.map((x) => (x == null ? null : Math.max(0, Math.min(100, 100 * x / memB)))) : null;
  const net = S.net_in.map((x, i) => (x == null && S.net_out[i] == null ? null : (x || 0) + (S.net_out[i] || 0)));
  const hours = nums(S.cpu_avg).length;
  return { hours, of: S.n,
    cpu: { avg: r1(mean(S.cpu_avg)), p95: r1(pct(S.cpu_avg, 95)), max: r1(max(S.cpu_max.map((x, i) => (x == null ? S.cpu_avg[i] : x)))) },
    mem: { total_gb: memGb || null, avail_gb_avg: S.mem_avg.some((x) => x != null) ? r1(mean(S.mem_avg) / GB) : null, avail_gb_min: S.mem_min.some((x) => x != null) ? r1(min(S.mem_min) / GB) : null,
      free_pct_avg: free ? r1(mean(free)) : null, free_pct_p5: free ? r1(pct(free, 5)) : null, read: S.mem_avg.some((x) => x != null) },
    disk: { os_iops_pct_p95: r1(pct(S.os_iops, 95)), data_iops_pct_p95: r1(pct(S.data_iops, 95)) },
    net: { in_gb: S.net_in.some((x) => x != null) ? r1(nums(S.net_in).reduce((s, x) => s + x, 0) / GB) : null, out_gb: S.net_out.some((x) => x != null) ? r1(nums(S.net_out).reduce((s, x) => s + x, 0) / GB) : null,
      p95_mb_h: net.some((x) => x != null) ? r1(pct(net, 95) / MB * (HOUR / S.step_ms)) : null } };
}

// ---------------------------------------------------------------- the rules (pure): one VM's 7-day series → advice with its reasons
// vm: { size, tags (operators only - the schedule rule needs them), advisor[] }, sizes: the region's sizes, seeTags: may the tags be used
function advise(vm, S, sizes, seeTags) {
  const mem = sizeOf(vm.size, sizes), st = stats(S, mem && mem.mem_gb), out = { size: vm.size || null, sizes_from: mem ? mem.from : null, findings: [] };
  if (!st) return Object.assign(out, { state: 'not read' });
  const adv = (vm.advisor || []).find((a) => /cost/i.test(a.category || '') && a.savings);
  const saving = adv ? { amount: Math.round(adv.savings), currency: adv.currency || null, source: 'Azure Advisor' } : null;
  const saveTxt = saving ? 'saving: ' + saving.amount + ' ' + (saving.currency || '') + ' a month (Azure Advisor)' : 'saving: see Advisor / pricing';
  const f = (kind, level, title, why, extra) => out.findings.push(Object.assign({ kind, level, title, why, saving: kind === 'under' || kind === 'idle' || kind === 'schedule' ? saving : null, saving_text: kind === 'under' || kind === 'idle' || kind === 'schedule' ? saveTxt : null }, extra || {}));
  const C = st.cpu, M = st.mem, N = st.net;
  // anomalies first: they need only a day and a baseline (not the full week)
  // the last 24 hours against the same 24-hour windows of the days before (daily means - a weekly rhythm is not an anomaly)
  const n = S.n, perDay = Math.round(DAY / S.step_ms), today = (a) => a.slice(n - perDay), days = (a) => { const out = []; for (let e = n - perDay; e - perDay >= 0; e -= perDay) { const w = a.slice(e - perDay, e); if (nums(w).length >= perDay / 2) out.push(mean(w)); } return out; };
  const anom = (name, arr, unit) => {
    const t = mean(today(arr)), z = robust(days(arr), t); if (!z || t == null) return;
    const d = Math.abs(t - z.usual); if (d < RULES.anomaly_min_delta || !(Math.abs(z.z) >= RULES.anomaly_z)) return;
    f('anomaly', t > z.usual ? 'warn' : 'info', name + ' today ' + r1(t) + unit + ' against its usual ' + r1(z.usual) + unit,
      name + ' over the last 24 hours averaged ' + r1(t) + unit + '; the median of the days before (same 24-hour window) was ' + r1(z.usual) + unit + (z.never_moved ? ' and it had never moved' : ' (robust z ' + z.z + ', threshold ' + RULES.anomaly_z + ')') + ' - an indicator to look at, not proof of a problem.',
      { metric: name === 'CPU' ? 'cpu' : 'memory_free', today: r1(t), usual: r1(z.usual), z: Number.isFinite(z.z) ? z.z : null });
  };
  anom('CPU', S.cpu_avg, ' %');
  if (mem) anom('Free memory', S.mem_avg.map((x) => (x == null ? null : 100 * x / (mem.mem_gb * GB))), ' %');
  if (st.hours < RULES.min_hours) { out.state = 'insufficient'; out.why = st.hours + ' of ' + S.n + ' hours of CPU data - size advice needs ' + RULES.min_hours + ' (6 days)'; return Object.assign(out, { stats: st }); }
  out.state = 'read';
  const nums7 = 'p95 CPU ' + C.p95 + ' % (max ' + C.max + ' %)' + (M.free_pct_p5 != null ? ', free memory ≥ ' + M.free_pct_p5 + ' % in 95 % of hours' : M.read ? ', free memory % not known (size ' + (vm.size || '?') + ' not in the size list)' : ', memory not reported') + (N.p95_mb_h != null ? ', network p95 ' + N.p95_mb_h + ' MB/h' : '');
  const idle = C.p95 < RULES.idle_cpu_p95 && N.p95_mb_h != null && N.p95_mb_h < RULES.idle_net_p95_mb_h;
  if (idle) f('idle', 'warn', 'Idle for 7 days - deallocate it or put it on a schedule', nums7 + ' over 7 days (thresholds: p95 CPU < ' + RULES.idle_cpu_p95 + ' %, network < ' + RULES.idle_net_p95_mb_h + ' MB/h). Ask the owner; a deallocated VM is not billed for compute.');
  else if (C.p95 < RULES.under_cpu_p95 && M.free_pct_p5 != null && M.free_pct_p5 > RULES.under_mem_free_p5) {
    const to = nextSize(vm.size, -1, sizes || SIZE_TABLE);
    f('under', 'info', to ? 'Under-used: ' + vm.size + ' → ' + to.name : 'Under-used - already the smallest ' + (vm.size || '') + ' of its family',
      nums7 + ' over 7 days (thresholds: p95 CPU < ' + RULES.under_cpu_p95 + ' %, free memory > ' + RULES.under_mem_free_p5 + ' %).' + (to ? ' ' + to.name + ' has ' + to.cores + ' vCPU / ' + to.mem_gb + ' GB against ' + mem.cores + ' / ' + mem.mem_gb + ' GB; at this use the VM would run at about ' + r1(Math.min(100, C.p95 * mem.cores / to.cores)) + ' % p95 CPU.' : ''),
      { to: to ? to.name : null });
  } else if (C.p95 > RULES.over_cpu_p95 || (M.free_pct_p5 != null && M.free_pct_p5 < RULES.over_mem_free_p5)) {
    const to = nextSize(vm.size, +1, sizes || SIZE_TABLE);
    f('over', 'warn', to ? 'Over-used: ' + vm.size + ' → ' + to.name : 'Over-used - no larger ' + (vm.size || '') + ' in its family: change the family', nums7 + ' over 7 days (thresholds: p95 CPU > ' + RULES.over_cpu_p95 + ' % or free memory < ' + RULES.over_mem_free_p5 + ' % in more than 5 % of hours).', { to: to ? to.name : null });
  }
  // dev / test VMs idle at night and at the weekend (from the hourly profile, Arabia Standard Time) → a start / stop schedule
  if (seeTags && !idle && Object.entries(vm.tags || {}).some(([k, v]) => DEVTEST_KEY.test(k) && DEVTEST_VAL.test(String(v)))) {
    const off = [], cpuOff = [], netOff = [];
    for (let i = 0; i < S.n; i++) { const t = new Date(S.t0 + i * S.step_ms + RULES.tz_offset_h * HOUR), h = t.getUTCHours(), wd = t.getUTCDay();
      if (!RULES.workdays.includes(wd) || h < RULES.work_from || h >= RULES.work_to) { off.push(i); cpuOff.push(S.cpu_avg[i]); netOff.push(S.net_in[i] == null && S.net_out[i] == null ? null : (S.net_in[i] || 0) + (S.net_out[i] || 0)); } }
    const cp = pct(cpuOff, 95), np = pct(netOff, 95), seen = nums(cpuOff).length;
    if (seen >= RULES.sched_min_hours && cp != null && cp < RULES.sched_cpu_p95 && np != null && np / MB < RULES.sched_net_p95_mb_h)
      f('schedule', 'info', 'Dev / test VM idle out of hours - stop 19:00, start 07:00, Sunday-Thursday', 'Tagged as a dev / test environment; out of working hours (before 07:00, after 19:00 and Friday-Saturday, UTC+3) p95 CPU ' + r1(cp) + ' % and network ' + r1(np / MB) + ' MB/h over ' + seen + ' hours (thresholds: < ' + RULES.sched_cpu_p95 + ' %, < ' + RULES.sched_net_p95_mb_h + ' MB/h).',
        { schedule: { stop_at: '19:00', start_at: '07:00', days: RULES.workdays.map((d) => DAYS[d]), tz: 'UTC+03:00' } });
  }
  return Object.assign(out, { stats: st });
}
function sizeOf(size, sizes) { const k = String(size || '').toLowerCase(); if (sizes && sizes[k]) return Object.assign({ from: 'azure' }, sizes[k]); if (SIZE_TABLE[k]) return Object.assign({ from: 'table' }, SIZE_TABLE[k]); return null; }

// ---------------------------------------------------------------- the reader
function createAzurePerf(app, o) {
  const now = o.now || Date.now, request = o.request, ARM = o.arm, iso = () => new Date(now()).toISOString();
  const col = () => app.store.collection('azure_cloud_perf');
  const warn = (k, msg, d) => { if (app.log && app.log.every) app.log.every('azure.perf.' + k, 3600000, 'warn', msg, d || {}); };
  const CONC = Math.max(1, Math.min(8, o.concurrency || 4)), DEADLINE = o.deadline_ms || 20 * 60000;
  const docId = (vmId) => 'pf_' + crypto.createHash('sha256').update(String(vmId).toLowerCase()).digest('hex').slice(0, 24);
  const SUB = /^[0-9a-f-]{36}$/, LOC = /^[a-z0-9]{2,40}$/;
  const RES = /^\/subscriptions\/[0-9a-f-]{36}\/resourcegroups\/[a-z0-9._()-]{1,90}\/providers\/microsoft\.compute\/(virtualmachines|virtualmachinescalesets)\/[a-z0-9._-]{1,80}$/;
  // the only requests this module can send: GETs on three Resource Manager paths (pinned in tests/azure-perf.test.js)
  async function armGet(bearer, pathQ) {
    if (!/^\/subscriptions\?api-version=2022-12-01(&\$skiptoken=[A-Za-z0-9%._~+-]{1,2000})?$/i.test(pathQ) && !/^\/subscriptions\/[0-9a-f-]{36}\/providers\/Microsoft\.Compute\/locations\/[a-z0-9]{2,40}\/vmSizes\?api-version=2024-07-01$/.test(pathQ)
      && !/^\/subscriptions\/[0-9a-f-]{36}\/resourcegroups\/[a-z0-9._()-]{1,90}\/providers\/microsoft\.compute\/(virtualmachines|virtualmachinescalesets)\/[a-z0-9._-]{1,80}\/providers\/Microsoft\.Insights\/metrics\?api-version=2023-10-01&[A-Za-z0-9%=&:._~+-]{1,1200}$/.test(pathQ))
      throw Object.assign(new Error('azure perf: a request outside the read allow-list was refused'), { status: 500 });
    return request(ARM + pathQ, { method: 'GET', headers: { Authorization: 'Bearer ' + bearer, Accept: 'application/json' }, timeout: 30000, timeoutMs: 30000 });
  }
  // ---- the subscriptions the app can see (Coverage): [{id, name, state}] or throws {cls}
  async function listSubscriptions(bearer) {
    const out = []; let next = '/subscriptions?api-version=' + API_SUBS, pages = 0;
    while (next && pages < 10) {
      const r = await armGet(bearer, next); pages++;
      if (r.status >= 300 || !r.json) throw Object.assign(new Error('ARM /subscriptions HTTP ' + r.status), { cls: r.status === 401 || r.status === 400 ? 'auth' : r.status === 403 ? 'authz' : 'protocol' });
      for (const s of Array.isArray(r.json.value) ? r.json.value : []) { const id = String(s.subscriptionId || '').toLowerCase(); if (SUB.test(id)) out.push({ id, name: String(s.displayName || '').slice(0, 120), state: String(s.state || '').slice(0, 20) }); }
      const nl = String(r.json.nextLink || ''), m = /[?&]\$skiptoken=([^&]+)/i.exec(nl); next = nl && m && nl.startsWith(ARM + '/subscriptions?') ? '/subscriptions?api-version=' + API_SUBS + '&$skiptoken=' + m[1] : null;
    }
    return out;
  }
  // ---- the sizes of one region (memory, vCPU), cached 7 days; null when not readable (the table is used then, said so)
  async function sizesFor(bearer, sub, loc) {
    sub = String(sub || '').toLowerCase(); loc = String(loc || '').toLowerCase(); if (!SUB.test(sub) || !LOC.test(loc)) return null;
    const id = 'sizes:' + loc, c = col().get(id);
    if (c && now() - Date.parse(c.at) < 7 * DAY) return c.sizes;
    if (!bearer) return c ? c.sizes : null;
    try {
      const r = await armGet(bearer, '/subscriptions/' + sub + '/providers/Microsoft.Compute/locations/' + loc + '/vmSizes?api-version=' + API_SIZES);
      if (r.status !== 200 || !r.json || !Array.isArray(r.json.value)) { warn('sizes', 'azure perf: VM sizes not read for a region (HTTP ' + r.status + ') - the size table is used', { region: loc }); return c ? c.sizes : null; }
      const sizes = {}; for (const s of r.json.value) if (s && s.name && s.memoryInMB) sizes[String(s.name).toLowerCase()] = { name: String(s.name).slice(0, 60), cores: s.numberOfCores || null, mem_gb: Math.round(s.memoryInMB / 1024 * 10) / 10 };
      col().put({ id, at: iso(), sizes }); return sizes;
    } catch (e) { warn('sizes', 'azure perf: VM sizes not read for a region - the size table is used', { region: loc, err: String(e.code || e.message).slice(0, 80) }); return c ? c.sizes : null; }
  }
  function metricsPath(resId, from, to, interval) {
    return low(resId) + '/providers/Microsoft.Insights/metrics?api-version=' + API_METRICS + '&metricnames=' + encodeURIComponent(METRICS.join(',')) + '&timespan=' + encodeURIComponent(from + '/' + to) + '&interval=' + interval + '&aggregation=' + encodeURIComponent('Average,Maximum,Minimum,Total');
  }
  async function readSeries(bearer, resId, hours, stepMs, interval) {
    const end = Math.floor(now() / stepMs) * stepMs, t0 = end - hours * HOUR, n = Math.round(hours * HOUR / stepMs);
    const r = await armGet(bearer, metricsPath(resId, new Date(t0).toISOString(), new Date(end).toISOString(), interval));
    if (r.status !== 200 || !r.json) return { error: r.status, why: r.status === 403 ? 'HTTP 403 - the app may not read metrics here (Reader on the subscription includes Microsoft.Insights/metrics/read)' : r.status === 429 ? 'HTTP 429 - Azure throttled the reads; the rest wait for the next run' : r.status === 404 ? 'HTTP 404 - the resource is gone or was renamed' : 'Azure Monitor answered HTTP ' + r.status };
    return { series: toSeries(r.json, t0, n, stepMs) };
  }
  // ---- one run: targets = [{ id, kind, power, subscription, location, size, name }] (from the last Resource Graph read)
  async function run(bearer, targets, opt) {
    const t0 = now(), maxN = (opt && opt.max_vms) || 300, res = { at: iso(), targets: 0, read: 0, failed: 0, not_read: 0, not_collected: 0, budget_left: 0, throttled: false, errors: {} };
    const mark = (t, state, why, extra) => { const id = docId(t.id), prev = col().get(id) || {}; col().put(Object.assign({}, prev, { id, vm: low(t.id), kind: t.kind, state, why: why || '', tried_at: iso() }, extra || {}, state === 'read' ? { at: iso() } : {})); };
    const want = [];
    for (const t of targets) {
      if (t.kind === 'arc') { mark(t, 'not collected', t.ama ? 'Arc server with the Azure Monitor Agent: its data goes to Log Analytics, which this platform does not read' : 'Arc server: no platform metrics without the Azure Monitor Agent (install AMA with a data collection rule to collect them)'); res.not_collected++; continue; }
      if (t.kind === 'classic') { mark(t, 'not read', 'classic VM: no Resource Manager metrics - migrate it to Resource Manager'); res.not_read++; continue; }
      if (t.kind === 'vmss') { mark(t, 'not read', 'scale-set instance: read as part of its scale set (' + (t.scale_set_name || 'scale set') + ')'); res.not_read++; continue; }
      if (t.kind !== 'scaleset' && t.power !== 'running') { mark(t, 'not read', 'not running (' + (t.power || 'unknown') + ') - Azure records no metrics while it is off'); res.not_read++; continue; }
      if (t.kind === 'scaleset' && !(t.capacity > 0)) { mark(t, 'not read', 'scale set at capacity 0'); res.not_read++; continue; }
      if (!RES.test(low(t.id))) { mark(t, 'not read', 'not a Resource Manager VM id'); res.not_read++; continue; }
      want.push(t);
    }
    // oldest read first, so a run that stops at the budget continues with the others next time
    want.sort((a, b) => String((col().get(docId(a.id)) || {}).at || '').localeCompare(String((col().get(docId(b.id)) || {}).at || '')));
    const todo = want.slice(0, maxN); res.targets = todo.length; res.budget_left = want.length - todo.length;
    for (const t of want.slice(maxN)) mark(t, (col().get(docId(t.id)) || {}).series ? 'read' : 'not read', 'beyond this run\'s budget of ' + maxN + ' VMs - read in the next run (Settings: perf_max_vms)');
    const sizeCache = new Map();
    let i = 0, stop = false;
    const worker = async () => {
      while (!stop && i < todo.length) {
        const t = todo[i++];
        if (now() - t0 > DEADLINE) { stop = true; mark(t, 'not read', 'the run\'s time budget ran out - read in the next run'); res.failed++; break; }
        try {
          const k = low(t.subscription) + '|' + low(t.location);
          if (!sizeCache.has(k)) sizeCache.set(k, sizesFor(bearer, t.subscription, t.location));
          await sizeCache.get(k);
          const r = await readSeries(bearer, t.id, 168, HOUR, 'PT1H');
          if (r.error) { res.failed++; res.errors[r.error] = (res.errors[r.error] || 0) + 1; mark(t, 'not read', r.why); if (r.error === 429) { stop = true; res.throttled = true; } warn('metric.' + r.error, 'azure perf: metrics not read for a VM (' + r.why + ')'); continue; }
          res.read++; mark(t, 'read', r.series.missing.length ? 'Azure returned no ' + r.series.missing.join(', ') : '', { series: compact(r.series) });
        } catch (e) { res.failed++; res.errors[e.code || 'network'] = (res.errors[e.code || 'network'] || 0) + 1; mark(t, 'not read', 'Azure Monitor could not be reached (' + String(e.code || e.message).slice(0, 60) + ')'); warn('metric.net', 'azure perf: metrics not read for a VM - Azure Monitor not reachable', { err: String(e.code || e.message).slice(0, 80) }); }
      }
    };
    await Promise.all(Array.from({ length: Math.min(CONC, todo.length) }, worker));
    res.took_ms = now() - t0;
    col().put(Object.assign({ id: 'run' }, res));
    return res;
  }
  // stored compactly: rounded, nulls kept (a missing hour stays missing)
  function compact(S) { const rd = (a, d) => a.map((x) => (x == null ? null : Math.round(x * d) / d)); return Object.assign({}, S, { cpu_avg: rd(S.cpu_avg, 10), cpu_max: rd(S.cpu_max, 10), os_iops: rd(S.os_iops, 10), data_iops: rd(S.data_iops, 10), mem_avg: rd(S.mem_avg, 1), mem_min: rd(S.mem_min, 1), net_in: rd(S.net_in, 1), net_out: rd(S.net_out, 1) }); }
  // ---- 24 hours at PT5M for one VM, on demand; kept 5 minutes in memory (repeat clicks do not call Azure again)
  const recent = new Map();
  async function detail24(bearer, resId) {
    const k = low(resId), c = recent.get(k); if (c && now() - c.at < 300000) return c.v;
    const r = await readSeries(bearer, resId, 24, 5 * 60000, 'PT5M');
    const v = r.error ? { state: 'not read', why: r.why } : { state: 'read', series: compact(r.series) };
    recent.set(k, { at: now(), v }); if (recent.size > 200) recent.delete(recent.keys().next().value);
    return v;
  }
  const get = (vmId) => col().get(docId(vmId)) || null;
  const lastRun = () => col().get('run') || null;
  const sizesCached = (loc) => { const c = col().get('sizes:' + low(loc)); return c ? c.sizes : null; };
  return { listSubscriptions, sizesFor, run, detail24, get, lastRun, sizesCached, docId, armGet };
}
function low(v) { return String(v == null ? '' : v).toLowerCase(); }

module.exports = { createAzurePerf, advise, stats, toSeries, family, nextSize, sizeOf, robust, pct, RULES, METRICS, SIZE_TABLE, DAYS };
