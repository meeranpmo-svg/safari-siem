// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Azure performance and advice (engine/azure-perf.js through engine/azure-cloud.js) against a fake Azure Monitor, SYNTHETIC VMs:
// the metrics read with bounded concurrency, one failing VM does not fail the run, "not read" is never 0, deallocated / Arc / classic
// said plainly, the run budget, the 24-hour read (operator, a person, cached, audited); the rules with their exact thresholds and reasons
// (under / over / idle / schedule / anomaly; a saving only from Advisor); the resize / schedule MANUAL plans - validation (400 naming the
// field), roles, four-eyes (proposer, AI and service identities refused), what the AI may propose, audit, verified by the next read; the
// settings; the counts-only summary; the request allow-list (GET only, three paths).
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp } = require('./helpers');
const { fakeAzure, metricsAnswer, SUB, TEN, APP, VM } = require('./azure-fake');
const PF = require('../engine/azure-perf');

const ADM = { user: 'admin.syn', role: 'admin' }, ADM2 = { user: 'admin2.syn', role: 'admin' }, OP = { user: 'op.syn', role: 'operator' }, VIEW = { user: 'vera.syn', role: 'viewer' };
const AI = { user: 'ai:azure-cloud', role: 'admin' }, SVC = { user: 'system:azure-cloud', role: 'admin' };
const GB = 1073741824, MB = 1048576;
const ARC = '/subscriptions/' + SUB + '/resourcegroups/rg-arc/providers/microsoft.hybridcompute/machines/onprem-syn';
const R = (n, size, power, tags) => ({ id: VM(n), name: n, location: 'uaenorth', resourceGroup: 'rg-syn', subscriptionId: SUB, tags: tags || {}, osType: 'Linux', vmSize: size, powerState: 'PowerState/' + power });
const localHour = (t) => new Date(t + 3 * 3600000).getUTCHours(), localDay = (t) => new Date(t + 3 * 3600000).getUTCDay();
// the measured use of each synthetic VM (hourly; i = hour index, t = its time)
const USE = {
  'big-syn': () => ({ cpu: 5, cpuMax: 9, mem: 28 * GB, os: 4, netIn: 30 * MB, netOut: 20 * MB }),            // D8s_v5 32 GB: under-used
  'hot-syn': () => ({ cpu: 92, cpuMax: 100, mem: 0.5 * GB, os: 60, netIn: 300 * MB, netOut: 200 * MB }),     // D2s_v5 8 GB: over-used
  'db-syn': () => ({ cpu: 1, cpuMax: 2, mem: 14 * GB, os: 1, netIn: 0.5 * MB, netOut: 0.5 * MB }),        // idle (Advisor has a saving for it)
  'dev-syn': (i, t) => { const work = [0, 1, 2, 3, 4].includes(localDay(t)) && localHour(t) >= 7 && localHour(t) < 19; return work ? { cpu: 45, mem: 4 * GB, netIn: 80 * MB, netOut: 40 * MB } : { cpu: 1, mem: 6 * GB, netIn: 1 * MB, netOut: 1 * MB }; },
  'spike-syn': (i) => ({ cpu: i >= 144 ? 70 + (i % 3) : 10 + (i % 3), mem: 8 * GB, netIn: 40 * MB, netOut: 40 * MB }),   // D4s_v5: today far from its week
  'nomem-syn': () => ({ cpu: 30, netIn: 10 * MB, netOut: 10 * MB }),                                          // no memory metric returned
};
const SIZES = [['Standard_D2s_v5', 2, 8192], ['Standard_D4s_v5', 4, 16384], ['Standard_D8s_v5', 8, 32768], ['Standard_D16s_v5', 16, 65536]].map(([name, c, m]) => ({ name, numberOfCores: c, memoryInMB: m }));
function fixture() {
  const o = { inflight: 0, maxInflight: 0, metricCalls: [], sizes: SIZES,
    vms: [R('big-syn', 'Standard_D8s_v5', 'running'), R('hot-syn', 'Standard_D2s_v5', 'running'), R('db-syn', 'Standard_D4s_v5', 'running'), R('dev-syn', 'Standard_D2s_v5', 'running', { env: 'dev', owner: 'e.syn' }),
      R('spike-syn', 'Standard_D4s_v5', 'running'), R('nomem-syn', 'Standard_D4s_v5', 'running'), R('fail-syn', 'Standard_D2s_v5', 'running'), R('off-syn', 'Standard_D2s_v5', 'deallocated')],
    arc: [{ id: ARC, name: 'onprem-syn', location: 'uaenorth', resourceGroup: 'rg-arc', subscriptionId: SUB, tags: {}, status: 'Connected', osType: 'linux', machine: 'onprem-syn' }],
    nics: [], patches: [], backups: [] };
  o.metrics = async (id, params) => {
    o.metricCalls.push({ id, interval: params.get('interval'), names: params.get('metricnames'), agg: params.get('aggregation') });
    o.inflight++; o.maxInflight = Math.max(o.maxInflight, o.inflight); await new Promise((r) => setTimeout(r, 5)); o.inflight--;
    const n = id.split('/').pop(); if (n === 'fail-syn') return { status: 500, json: {} };
    return metricsAnswer(params, USE[n] || (() => ({ cpu: 20, mem: 4 * GB, netIn: MB, netOut: MB })));
  };
  return o;
}
async function setup(t, o) {
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  const calls = [];
  require('../engine/duty').registerDuty(e.app.srv, e.app, { noTimer: true, azureRequest: fakeAzure(calls, o), azureEgress: async () => ({ code: 'open', ms: 3 }) });
  const call = (m, p, b, who) => e.req(m, p, Object.assign(b !== undefined ? { body: b } : {}, who));
  const x = e.app.discovery.createCredential({ kind: 'azure', label: 'Azure reader (synthetic)', target: { tenant_id: TEN, client_id: APP, subscriptions: [SUB] }, secret: { client_secret: 'Synthetic-Read-1' } }, ADM);
  await call('PUT', '/azure-cloud/settings', { credential_id: x.credential ? x.credential.id : x.id }, ADM);
  assert.equal((await call('POST', '/azure-cloud/refresh', {}, OP)).status, 200);
  return { e, call, calls, X: e.app.addons.azureCloud };
}

test('azure perf: metrics read with bounded concurrency; a failing VM does not fail the run; "not read" is never 0; roles and audit', async (t) => {
  const o = fixture(), { e, call, calls, X } = await setup(t, o);
  let p = (await call('GET', '/azure-cloud/performance', undefined, VIEW)).json; assert.equal(p.run, null, 'nothing read yet');
  assert.equal((await call('GET', '/azure-cloud/summary', undefined, VIEW)).json.performance, null, 'the summary: null, never 0');
  assert.equal((await call('POST', '/azure-cloud/performance/refresh', {}, VIEW)).status, 403, 'a viewer does not read Azure');
  assert.equal((await call('POST', '/azure-cloud/performance/refresh', {}, Object.assign({}, AI, { role: 'operator' }))).status, 403, 'nor an AI identity');
  const r = await call('POST', '/azure-cloud/performance/refresh', {}, OP); assert.equal(r.status, 200, r.text);
  assert.ok(o.maxInflight >= 2 && o.maxInflight <= 4, 'at most 4 metric calls at a time (' + o.maxInflight + ')');
  assert.equal(o.metricCalls.length, 7, 'the 7 running VMs - not the deallocated one, not the Arc server');
  assert.ok(o.metricCalls.every((c) => c.interval === 'PT1H' && /Percentage CPU/.test(c.names) && /Available Memory Bytes/.test(c.names) && /Network In Total/.test(c.names) && /OS Disk IOPS Consumed Percentage/.test(c.names)));
  const run = r.json.run; assert.deepEqual([run.targets, run.read, run.failed, run.errors['500']], [7, 6, 1, 1]);
  const vm = (n) => r.json.vms.find((v) => v.name === n).perf;
  assert.equal(vm('fail-syn').state, 'not read'); assert.match(vm('fail-syn').why, /HTTP 500/);
  assert.equal(vm('off-syn').state, 'not read'); assert.match(vm('off-syn').why, /not running \(deallocated\)/);
  assert.equal(vm('onprem-syn').state, 'not collected'); assert.match(vm('onprem-syn').why, /Arc server: no platform metrics without the Azure Monitor Agent/);
  const big = vm('big-syn'); assert.equal(big.state, 'read'); assert.deepEqual([big.stats.cpu.p95, big.stats.cpu.max, big.stats.mem.total_gb, big.stats.mem.free_pct_avg], [5, 9, 32, 87.5]); assert.equal(big.sizes_from, 'azure');
  assert.equal(big.spark.length, 168);
  const nm = vm('nomem-syn'); assert.equal(nm.stats.mem.read, false); assert.equal(nm.stats.mem.free_pct_avg, null, 'no memory metric: null, never 0'); assert.equal(nm.stats.disk.os_iops_pct_p95, null);
  const au = e.app.store.auditTail(50).find((a) => a.action === 'azure.perf.refresh'); assert.equal(au.by, 'op.syn'); assert.deepEqual([au.detail.read, au.detail.failed], [6, 1]);
  // the 24-hour view: one VM, PT5M, operator and a person, kept 5 minutes, audited; a viewer gets the stored week only
  const id = VM('hot-syn');
  let d = await call('GET', '/azure-cloud/performance/vm?' + new URLSearchParams({ id, range: '7d' }), undefined, VIEW); assert.equal(d.status, 200); assert.equal(d.json.series.cpu_avg.length, 168);
  d = await call('GET', '/azure-cloud/performance/vm?' + new URLSearchParams({ id, range: '24h' }), undefined, VIEW); assert.equal(d.status, 403); assert.match(d.json.error, /^range/);
  d = await call('GET', '/azure-cloud/performance/vm?' + new URLSearchParams({ id, range: '1y' }), undefined, OP); assert.equal(d.status, 400); assert.match(d.json.error, /^range must be one of/);
  d = await call('GET', '/azure-cloud/performance/vm?' + new URLSearchParams({ range: '7d' }), undefined, OP); assert.equal(d.status, 400); assert.match(d.json.error, /^id is required/);
  d = await call('GET', '/azure-cloud/performance/vm?' + new URLSearchParams({ id: VM('ghost'), range: '7d' }), undefined, OP); assert.equal(d.status, 404);
  d = await call('GET', '/azure-cloud/performance/vm?' + new URLSearchParams({ id: ARC, range: '24h' }), undefined, OP); assert.equal(d.status, 409); assert.match(d.json.error, /no platform metrics/);
  const before = o.metricCalls.length;
  d = await call('GET', '/azure-cloud/performance/vm?' + new URLSearchParams({ id, range: '24h' }), undefined, OP); assert.equal(d.status, 200, d.text); assert.equal(d.json.series.cpu_avg.length, 288); assert.equal(d.json.stats.cpu.p95, 92);
  await call('GET', '/azure-cloud/performance/vm?' + new URLSearchParams({ id, range: '24h' }), undefined, OP);
  assert.equal(o.metricCalls.length - before, 1, 'the second 24-hour view within 5 minutes does not call Azure again'); assert.equal(o.metricCalls[before].interval, 'PT5M');
  assert.ok(e.app.store.auditTail(50).some((a) => a.action === 'azure.perf.detail' && a.by === 'op.syn'));
  // the allow-list: every metrics-time call is a token or a GET on the three paths; nothing written
  assert.ok(calls.every((c) => c.method === 'POST' ? /oauth2\/v2\.0\/token$|ResourceGraph/.test(c.url) : c.method === 'GET' && /\/subscriptions\?api-version=2022-12-01$|\/vmSizes\?api-version=2024-07-01$|\/providers\/Microsoft\.Insights\/metrics\?api-version=2023-10-01&/.test(c.url)), 'reads only');
  await assert.rejects(X.perf.armGet('b', '/subscriptions/' + SUB + '/resourcegroups/rg-syn/providers/microsoft.compute/virtualmachines/x/start?api-version=2024-07-01'), /outside the read allow-list/);
  // the run budget: oldest read first, the rest said to wait for the next run
  const res = await X.perf.run('bearer-x', ['a-syn', 'b-syn', 'c-syn'].map((n) => ({ id: VM(n), kind: 'vm', power: 'running', subscription: SUB, location: 'uaenorth', size: 'Standard_D2s_v5', name: n })), { max_vms: 2 });
  assert.deepEqual([res.targets, res.budget_left], [2, 1]); assert.match(X.perf.get(VM('c-syn')).why, /beyond this run's budget of 2 VMs/);
  // a throttled run stops and says so
  o.metrics = async () => ({ status: 429, json: {} });
  const th = await X.perf.run('bearer-x', [VM('big-syn'), VM('hot-syn')].map((id) => ({ id, kind: 'vm', power: 'running', subscription: SUB, location: 'uaenorth' })), {});
  assert.equal(th.throttled, true); assert.match(X.perf.get(VM('big-syn')).why, /HTTP 429/);
});

test('azure perf: the rules with their exact thresholds and reasons - under, over, idle, schedule (operators), anomaly; a saving only from Advisor', async (t) => {
  const o = fixture(), { call } = await setup(t, o);
  await call('POST', '/azure-cloud/performance/refresh', {}, OP);
  const P = (await call('GET', '/azure-cloud/performance', undefined, OP)).json;
  assert.deepEqual(P.under.map((x) => [x.name, x.to]), [['big-syn', 'Standard_D4s_v5']]);
  assert.match(P.under[0].why, /p95 CPU 5 % \(max 9 %\), free memory ≥ 87\.5 % in 95 % of hours.*thresholds: p95 CPU < 20 %, free memory > 50 %/); assert.equal(P.under[0].saving_text, 'saving: see Advisor / pricing', 'no Advisor figure: no price invented');
  assert.deepEqual(P.over.map((x) => [x.name, x.to]), [['hot-syn', 'Standard_D4s_v5']]); assert.match(P.over[0].why, /p95 CPU > 85 %/);
  assert.deepEqual(P.idle.map((x) => x.name), ['db-syn']); assert.match(P.idle[0].saving_text, /^saving: 413 USD a month \(Azure Advisor\)$/);
  assert.deepEqual(P.schedule.map((x) => [x.name, x.schedule.stop_at, x.schedule.start_at, x.schedule.days.join(',')]), [['dev-syn', '19:00', '07:00', 'sun,mon,tue,wed,thu']]);
  assert.deepEqual(P.anomalies.map((x) => [x.name, x.metric]), [['spike-syn', 'cpu']]); assert.match(P.anomalies[0].title, /CPU today 71 % against its usual 11 %/); assert.match(P.anomalies[0].why, /indicator to look at, not proof/);
  const PV = (await call('GET', '/azure-cloud/performance', undefined, VIEW)).json; assert.deepEqual(PV.schedule, [], 'the schedule comes from tags - operators only'); assert.equal(PV.schedule_hidden, true);
  assert.ok(!JSON.stringify(PV).includes('e.syn'));
  // the summary: counts only (Operations Command, Network Estate)
  const S = (await call('GET', '/azure-cloud/summary', undefined, VIEW)).json;
  assert.deepEqual(S.rightsizing, { under: 1, over: 1, idle: 1, schedule: 1, anomalies: 1 });
  const SP = S.performance; assert.deepEqual([SP.running, SP.running_read, SP.running_not_read, SP.cpu_high, SP.mem_low, SP.overloaded, SP.downsize, SP.idle, SP.anomalies], [7, 6, 1, 1, 1, 1, 1, 1, 1]);
  assert.ok(SP.at && SP.errors['500'] === 1);
  // the pure rules at their edges (no tags: no schedule)
  const S0 = (cpu, freeGb) => { const n = 168, f = (v) => new Array(n).fill(v); return { t0: Date.parse('2026-12-01T00:00:00Z'), step_ms: 3600000, n, cpu_avg: f(cpu), cpu_max: f(cpu), mem_avg: f(freeGb * GB), mem_min: f(freeGb * GB), os_iops: f(null), data_iops: f(null), net_in: f(50 * MB), net_out: f(0) }; };
  const kinds = (cpu, free, size) => PF.advise({ size: size || 'Standard_D4s_v5', advisor: [] }, S0(cpu, free), null, false).findings.map((x) => x.kind);
  assert.deepEqual(kinds(19.9, 8.5), ['under']); assert.deepEqual(kinds(20, 8.5), [], 'p95 CPU 20 % is not under 20 %'); assert.deepEqual(kinds(10, 8), [], 'free memory 50 % is not over 50 %');
  assert.deepEqual(kinds(85.1, 8), ['over']); assert.deepEqual(kinds(85, 8), []); assert.deepEqual(kinds(50, 1.5), ['over'], 'free memory 9.4 % < 10 %');
  assert.equal(PF.advise({ size: 'Standard_D2s_v5', advisor: [] }, S0(5, 7), null, false).findings[0].title, 'Under-used - already the smallest Standard_D2s_v5 of its family');
  const few = S0(5, 8); few.cpu_avg = few.cpu_avg.map((x, i) => (i < 30 ? null : x));
  const a = PF.advise({ size: 'Standard_D4s_v5', advisor: [] }, few, null, false); assert.equal(a.state, 'insufficient'); assert.match(a.why, /138 of 168 hours/);
  assert.equal(PF.advise({ size: 'Standard_X9', advisor: [] }, S0(5, 8), null, false).findings.length, 0, 'size not known: free memory % not computed, no advice guessed');
});

test('azure perf: resize / schedule plans - validation naming the field, roles, four-eyes, what the AI may propose, audit, verified by the next read', async (t) => {
  const o = fixture(), { e, call, X } = await setup(t, o);
  await call('POST', '/azure-cloud/performance/refresh', {}, OP);
  const plan = (b, who) => call('POST', '/azure-cloud/plans', b, who || OP), B = VM('big-syn'), D = VM('dev-syn');
  const reason = 'measured use over 7 days (synthetic)';
  let r = await plan({ kind: 'resize', target: B, reason }); assert.equal(r.status, 400); assert.match(r.json.error, /^to is required for resize/);
  r = await plan({ kind: 'resize', target: B, to: 'D4s; rm -rf', reason }); assert.equal(r.status, 400); assert.match(r.json.error, /^to: an Azure VM size/);
  r = await plan({ kind: 'resize', target: B, to: 'Standard_D8s_v5', reason }); assert.equal(r.status, 409); assert.match(r.json.error, /^to: big-syn is already Standard_D8s_v5/);
  r = await plan({ kind: 'resize', target: B, to: 'Standard_D4s_v5', reason }, VIEW); assert.equal(r.status, 403);
  r = await plan({ kind: 'resize', target: B, to: 'Standard_D4s_v5', reason }, Object.assign({}, AI, { role: 'operator' })); assert.equal(r.status, 403, 'an AI never proposes on its own');
  r = await plan({ kind: 'schedule', target: D, reason }); assert.equal(r.status, 400); assert.match(r.json.error, /^stop_at is required/);
  r = await plan({ kind: 'schedule', target: D, stop_at: '25:00', start_at: '07:00', days: ['sun'], reason }); assert.equal(r.status, 400); assert.match(r.json.error, /^stop_at: a time HH:MM/);
  r = await plan({ kind: 'schedule', target: D, stop_at: '19:00', start_at: '07:00', reason }); assert.equal(r.status, 400); assert.match(r.json.error, /^days is required/);
  r = await plan({ kind: 'schedule', target: D, stop_at: '19:00', start_at: '07:00', days: ['someday'], reason }); assert.equal(r.status, 400); assert.match(r.json.error, /^days\[0\] must be one of/);
  r = await plan({ kind: 'schedule', target: D, stop_at: '19:00', start_at: '19:00', days: ['sun'], reason }); assert.equal(r.status, 400); assert.match(r.json.error, /^start_at: must differ/);
  const P1 = (await plan({ kind: 'resize', target: B, to: 'Standard_D4s_v5', reason, extra: 'dropped' })).json; assert.equal(P1.status, 'proposed'); assert.deepEqual([P1.from, P1.to, P1.basis], ['Standard_D8s_v5', 'Standard_D4s_v5', 'the measured use / Advisor suggests it']); assert.equal(P1.extra, undefined);
  const P2 = (await plan({ kind: 'schedule', target: D, stop_at: '19:00', start_at: '07:00', days: ['sun', 'mon', 'tue', 'wed', 'thu'], reason }, ADM)).json; assert.equal(P2.tz, 'UTC+03:00');
  // through the AI (on the asker's behalf): only the size the rules suggest, only a VM the rules list for a schedule
  assert.throws(() => X.proposePlan({ kind: 'resize', target: VM('hot-syn'), to: 'Standard_D16s_v5', reason }, { user: 'ai:azure-cloud', role: 'operator' }, 'op.syn'), /only the size the measured use \(or Advisor\) suggests may be proposed \(Standard_D4s_v5\)/);
  assert.throws(() => X.proposePlan({ kind: 'schedule', target: VM('hot-syn'), stop_at: '19:00', start_at: '07:00', days: ['sun'], reason }, { user: 'ai:azure-cloud', role: 'operator' }, 'op.syn'), /idle out of hours/);
  const P3 = X.proposePlan({ kind: 'resize', target: VM('hot-syn'), to: 'Standard_D4s_v5', reason }, { user: 'ai:azure-cloud', role: 'operator' }, 'op.syn'); assert.equal(P3.proposed_by, 'op.syn'); assert.equal(P3.via, 'ai:azure-cloud');
  // four-eyes: never the proposer, an AI or a service identity
  const dec = (id, b, who) => call('POST', '/azure-cloud/plans/' + id + '/decide', b, who);
  assert.equal((await dec(P1.id, { decision: 'approved' }, OP)).status, 403);
  assert.equal((await dec(P2.id, { decision: 'approved' }, ADM)).status, 403, 'the proposer'); assert.equal((await dec(P1.id, { decision: 'approved' }, AI)).status, 403); assert.equal((await dec(P1.id, { decision: 'approved' }, SVC)).status, 403);
  assert.equal((await dec(P1.id, { decision: 'approved', comment: 'ok (synthetic)' }, ADM)).json.status, 'approved');
  assert.equal((await dec(P2.id, { decision: 'approved', comment: 'ok (synthetic)' }, ADM2)).json.status, 'approved');
  // a person changes it in the portal → the next read verifies it
  o.vms = o.vms.map((v) => (v.name === 'big-syn' ? Object.assign({}, v, { vmSize: 'Standard_D4s_v5' }) : v));
  o.shutdown = [{ vm: D, status: 'Enabled', time: '1900', tz: 'Arab Standard Time' }];
  await call('POST', '/azure-cloud/refresh', {}, OP);
  const v = (await call('GET', '/azure-cloud', undefined, OP)).json, pl = (id) => v.plans.find((x) => x.id === id);
  assert.equal(pl(P1.id).status, 'verified'); assert.match(pl(P1.id).check.why, /size Standard_D4s_v5/);
  assert.equal(pl(P2.id).status, 'verified'); assert.match(pl(P2.id).check.why, /auto-shutdown enabled at 19:00/);
  const au = e.app.store.auditTail(200).map((a) => a.action); for (const a of ['azure.plan.propose', 'azure.plan.approve', 'azure.plan.verified']) assert.ok(au.includes(a), a);
  assert.deepEqual(Object.keys(v.plan_kinds).filter((k) => ['resize', 'schedule'].includes(k)), ['resize', 'schedule']);
});

test('azure perf: settings (admin, 400 naming the field, kept when not sent); the background read off at 0 and when not due', async (t) => {
  const o = fixture(), { e, call, X } = await setup(t, o);
  const cred = X.settings().credential_id;
  let r = await call('PUT', '/azure-cloud/settings', { credential_id: cred, perf_refresh_hours: 200 }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^perf_refresh_hours must be at most 168/);
  r = await call('PUT', '/azure-cloud/settings', { credential_id: cred, perf_max_vms: 5 }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^perf_max_vms must be at least 10/);
  assert.equal((await call('PUT', '/azure-cloud/settings', { credential_id: cred, perf_refresh_hours: 0 }, OP)).status, 403);
  r = await call('PUT', '/azure-cloud/settings', { credential_id: cred, perf_refresh_hours: 0, perf_max_vms: 50 }, ADM); assert.equal(r.status, 200, r.text); assert.deepEqual([r.json.settings.perf_refresh_hours, r.json.settings.perf_max_vms], [0, 50]);
  r = await call('PUT', '/azure-cloud/settings', { credential_id: cred }, ADM); assert.equal(r.json.settings.perf_refresh_hours, 0, 'kept when not sent');
  assert.ok(e.app.store.auditTail(50).some((a) => a.action === 'azure.settings' && a.detail.changed.includes('perf_refresh_hours')));
  await X.perfTick(); assert.equal(o.metricCalls.length, 0, 'off at 0');
  await call('PUT', '/azure-cloud/settings', { credential_id: cred, perf_refresh_hours: 6 }, ADM);
  await X.perfTick(); assert.equal(o.metricCalls.length, 7, 'due: read as the system');
  assert.equal(e.app.store.auditTail(50).find((a) => a.action === 'azure.perf.refresh').by, 'system:azure-cloud');
  await X.perfTick(); assert.equal(o.metricCalls.length, 7, 'not due again within the hours');
});
