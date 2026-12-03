// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Dynamics 365 in one place (engine/netops/dynamics-365.js): the overview composed from the existing modules with parts missing,
// failing or late (never a 500); the verdict rules; the licence-waste maths; the sign-in history and its minimum-history rule for
// anomalies; Microsoft service health filtered to Dynamics through the existing Graph snapshot; the incident record (validation
// 400 naming the field, operator only, a person only, audited, no secret kept); roles and PDPL (names for operators, audited).
// SYNTHETIC data only.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const X = require('../engine/netops/dynamics-365');
const DP = require('../engine/netops/dynamics-perf');
const FX = require('./dynamics-perf-fixtures');
const { fakeApi, tmpDir, quietLog } = require('./soc-fakes');
const { createState } = require('../engine/soc/state');

const DAY = 86400000, NOW = Date.parse('2026-12-01T09:00:00Z');
const at = (d) => new Date(NOW - d * DAY).toISOString();
const check = (o) => Object.assign({ id: 'dyn365-syn', name: 'Dynamics 365 - syn-live.operations.dynamics.com', app: 'Microsoft Dynamics 365', url: 'https://syn-live.operations.dynamics.com/', status: 'up', interval_s: 120,
  d1: { uptime_pct: 99.5, p95_ms: 750, apdex: 0.93 }, d7: { uptime_pct: 99.9 }, last: { at: NOW - 60000, ok: true }, where: { verdict: 'normal', text: 'as usual', rtt_now: 40, rtt_base: 38, wait_now: 300, wait_base: 290 },
  recent: [{ at: NOW - 120000, ok: true, rtt: 40, wait: 300 }, { at: NOW - 60000, ok: true, rtt: 41, wait: 310 }] }, o || {});
const signin = (o) => check(Object.assign({ id: 'ms-signin', name: 'Microsoft sign-in', url: 'https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration' }, o || {}));
const SYN = (checks) => ({ view: () => ({ checks }) });
// a Microsoft Graph snapshot (collect/m365-graph.js data()) with Dynamics licences, people and sign-ins
function graph(o = {}) {
  return Object.assign({ configured: true, updated: new Date(NOW - 60000).toISOString(), sync: { interval_s: 900 }, blocks: {},
    licenses: [{ sku: 'DYN365_FINANCE', total: 20, consumed: 18, renews: '2027-03-01', days: 90 }, { sku: 'DYN365_TEAM_MEMBERS', total: 10, consumed: 4 }, { sku: 'DYN365_ENTERPRISE_P1_IW', total: 10000, consumed: 3, free: true }, { sku: 'SPE_E3', total: 300, consumed: 280 }],
    users: { list: [
      { name: 'Amal Synthetic', upn: 'amal.syn@corp.syn', skus: ['DYN365_FINANCE', 'SPE_E3'], enabled: true, last: at(1) },
      { name: 'Badr Synthetic', upn: 'badr.syn@corp.syn', skus: ['DYN365_FINANCE'], enabled: true, last: at(120) },          // no sign-in anywhere for 120 days
      { name: 'Dana Synthetic', upn: 'dana.syn@corp.syn', skus: ['DYN365_FINANCE'], enabled: false, last: at(10) },           // disabled
      { name: 'Eman Synthetic', upn: 'eman.syn@corp.syn', skus: ['DYN365_TEAM_MEMBERS'], enabled: true, last: at(40) },      // 40 days: watch
      { name: 'Faris Synthetic', upn: 'faris.syn@corp.syn', skus: ['SPE_E3'], enabled: true, last: at(1) },                  // no Dynamics licence
    ] },
    signinsOk: true, signins: [
      { time: new Date(NOW - 3600000).toISOString(), user: 'Amal Synthetic', upn: 'amal.syn@corp.syn', app: 'Microsoft Dynamics ERP', status: 'Success', location: 'Riyadh, SA' },
      { time: new Date(NOW - 7200000).toISOString(), user: 'Amal Synthetic', upn: 'amal.syn@corp.syn', app: 'Microsoft Dynamics ERP', status: 'Failed', location: 'Riyadh, SA' },
      { time: new Date(NOW - 7300000).toISOString(), user: 'Faris Synthetic', upn: 'faris.syn@corp.syn', app: 'Office 365 Exchange Online', status: 'Success', location: 'Riyadh, SA' }],
    serviceHealth: { ok: true, updated: new Date(NOW - 60000).toISOString(), services: [{ service: 'Exchange Online', status: 'serviceDegradation' }, { service: 'Dynamics 365 Apps', status: 'serviceOperational' }, { service: 'Power Platform', status: 'serviceOperational' }],
      issues: [{ service: 'Dynamics 365 Apps', classification: 'advisory', title: 'Some users may see slow reports', start: at(0.2), isResolved: false }, { service: 'Exchange Online', title: 'mail delays', isResolved: false }, { service: 'Dynamics 365 Apps', title: 'old', isResolved: true }] },
  }, o);
}
const fakeCH = (rows) => ({ calls: [], async query(sql, p) { this.calls.push({ sql, p }); if (/dyn365_net_h/.test(sql)) return rows.h || []; if (/dyn365_net_d/.test(sql)) return rows.d || []; return []; } });
function world(o = {}) {
  const dir = tmpDir(), state = createState({ dir, log: quietLog });
  const deps = Object.assign({ state, log: quietLog, now: () => NOW, noTimers: true, config: {} }, o.deps || {});
  if (o.perf) { deps.config = { secrets: { dynamics_perf: { client_secret: FX.SET.client_secret } } }; deps.dynPerfFetch = FX.fakeFetch(o.perfWorld || FX.world(), []); DP.register(fakeApi(), deps);
    deps.dynPerf.setSettings({ app_id: FX.SET.app_id, tenant_id: FX.SET.tenant_id, client_id: FX.SET.client_id }, 'syed.syn'); }
  const api = fakeApi({ realRanks: true }); X.register(api, deps);
  return { api, deps, state, done: () => fs.rmSync(dir, { recursive: true, force: true }) };
}
const get = (api, role, q) => api.call('GET', '/api/soc/dynamics/overview' + (q || ''), { role, user: role + '.syn' });

test('composition: nothing connected - every part says what to connect, the verdict is "not measured", never a 500', async () => {
  const W = world();
  const r = await get(W.api, 'viewer');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.verdict.state, 'unknown');
  for (const k of ['status', 'performance', 'health', 'licences', 'signins']) assert.equal(r.body[k].state, 'not-connected', k);
  assert.equal(r.body.diagnosis.state, 'not-run'); assert.equal(r.body.network.state, 'unavailable');
  assert.ok(r.body.sources.every((s) => s.state === 'ok' || s.connect), 'every source not connected says what to connect');
  assert.match(r.body.sources.find((s) => s.id === 'synthetic').connect, /Ready-made: Microsoft Dynamics 365/);
  assert.match(r.body.incident_draft.text, /Environment: \(the environment address\)/, 'the draft never invents an environment');
  W.done();
});

test('composition: a failing part and a late part become "unavailable" with the reason; the others still answer', async () => {
  const W = world({ deps: { syntheticInstance: SYN([check(), signin()]), dynPerf: { view: () => new Promise(() => {}) },
    dynDiag: { last: () => { throw new Error('diagnosis store unreadable: password=Sup3rS3cret!'); } }, m365Graph: { data: () => { throw new Error('graph snapshot unreadable'); } }, dyn365Limits: { performance: 50 } } });
  const r = await get(W.api, 'operator');
  assert.equal(r.status, 200);
  assert.equal(r.body.performance.state, 'unavailable'); assert.match(r.body.performance.why, /did not answer within/, 'a late part');
  assert.equal(r.body.diagnosis.state, 'unavailable'); assert.match(r.body.diagnosis.why, /diagnosis store unreadable/, 'a failing part'); assert.ok(!/Sup3rS3cret/.test(r.body.diagnosis.why), 'a secret in an error is masked');
  assert.equal(r.body.licences.state, 'unavailable'); assert.match(r.body.licences.why, /graph snapshot unreadable/);
  assert.equal(r.body.status.state, 'ok'); assert.equal(r.body.verdict.state, 'healthy', 'the synthetic checks still give a verdict');
  W.done();
});

test('verdict rules: down, slow (network / service / every form / service health), healthy with notes', () => {
  const st = (checks) => X.statusOf({ checks }, NOW);
  assert.equal(X.verdictOf({ status: st([check({ status: 'down', last: { at: NOW, error: 'timed out' } })]) }).state, 'down');
  assert.equal(X.verdictOf({ status: st([check(), signin({ status: 'down', last: { at: NOW, error: 'HTTP 503' } })]) }).reasons[0].text, 'Microsoft sign-in is failing from here: HTTP 503');
  assert.equal(X.verdictOf({ status: st([check({ where: { verdict: 'service', text: 'service wait 2400 ms (normally 290 ms)' } })]) }).state, 'slow');
  assert.equal(X.verdictOf({ status: st([check({ where: { verdict: 'network', text: 'x' } })]) }).state, 'slow');
  const perf = (where, kpis) => ({ state: 'ok', where, kpis: Object.assign({ p95_ms: 1600, p95_normal: 1500, slow_forms: 1 }, kpis || {}) });
  assert.equal(X.verdictOf({ perf: perf('everything', { p95_ms: 8000 }) }).state, 'slow');
  assert.equal(X.verdictOf({ perf: perf('normal', { p95_ms: 2400 }) }).state, 'slow', 'p95 over 1.5 x normal');
  const f = X.verdictOf({ status: st([check()]), perf: perf('form') });
  assert.equal(f.state, 'healthy', 'one slow form does not make Dynamics slow'); assert.ok(f.reasons.some((x) => x.tone === 'warn' && /Dynamics partner/.test(x.text)));
  const H = (status) => ({ state: 'ok', services: [{ service: 'Dynamics 365 Apps', status }], issues: [] });
  assert.equal(X.verdictOf({ status: st([check()]), health: H('serviceInterruption') }).state, 'down');
  assert.equal(X.verdictOf({ status: st([check()]), health: H('serviceDegradation') }).state, 'slow');
  assert.equal(X.verdictOf({ health: H('serviceOperational') }).state, 'healthy');
  assert.equal(X.verdictOf({}).state, 'unknown');
  assert.equal(X.sideOf(st([check({ where: { verdict: 'network' } })]), null).side, 'network');
  assert.equal(X.sideOf(st([check({ where: { verdict: 'service' } })]), null).side, 'microsoft');
  assert.equal(X.sideOf({ state: 'not-connected' }, { state: 'ok', verdict: 'ssl-inspection' }).side, 'network');
});

test('service health: only the Dynamics 365 / Power Platform services and their open issues; not granted says the permission', () => {
  const h = X.healthSummary(graph());
  assert.deepEqual(h.services.map((s) => s.service), ['Dynamics 365 Apps', 'Power Platform']);
  assert.deepEqual(h.issues.map((i) => i.title), ['Some users may see slow reports'], 'resolved and other services left out');
  const n = X.healthSummary(graph({ serviceHealth: { ok: false, perm: 'ServiceHealth.Read.All', error: 'permission not granted' } }));
  assert.equal(n.state, 'not-connected'); assert.equal(n.permission, 'ServiceHealth.Read.All'); assert.match(n.connect, /ServiceHealth\.Read\.All/);
});

test('licence waste: bought / assigned / free, disabled and idle people, the 30 / 90-day rule needs the history to cover it', () => {
  const d = graph();
  // no Dynamics sign-in history yet: only "no sign-in to Microsoft 365 at all" and disabled can be judged
  let L = X.licenceWaste(d, null, NOW);
  assert.deepEqual(L.skus.map((s) => [s.sku, s.bought, s.assigned, s.free, s.free_sku]), [['DYN365_FINANCE', 20, 18, 2, false], ['DYN365_TEAM_MEMBERS', 10, 4, 6, false], ['DYN365_ENTERPRISE_P1_IW', 10000, 3, 9997, true]]);
  assert.deepEqual([L.kpis.bought, L.kpis.assigned, L.kpis.free], [30, 22, 8], 'free / viral SKUs are not counted');
  const w = Object.fromEntries(L.rows.map((r) => [r.upn, r.waste]));
  assert.deepEqual(w, { 'dana.syn@corp.syn': 'disabled', 'badr.syn@corp.syn': 'idle90', 'eman.syn@corp.syn': 'idle30', 'amal.syn@corp.syn': null });
  assert.ok(!L.rows.some((r) => r.upn === 'faris.syn@corp.syn'), 'a person without a Dynamics licence is not counted');
  assert.deepEqual([L.kpis.licensed_people, L.kpis.disabled, L.kpis.idle30, L.kpis.idle90, L.kpis.waste], [4, 1, 2, 1, 2]);
  assert.equal(L.history.judges_30, false);
  // 100 days of history: Amal uses M365 daily but has had no Dynamics sign-in for 95 days -> idle 90 (no Dynamics sign-in)
  const H = { since: at(100), last: { 'amal.syn@corp.syn': at(95), 'eman.syn@corp.syn': at(5) } };
  L = X.licenceWaste(d, H, NOW);
  const a = L.rows.find((r) => r.upn === 'amal.syn@corp.syn'); assert.equal(a.waste, 'idle90'); assert.match(a.basis, /no Dynamics 365 sign-in for 90 days/);
  assert.equal(L.rows.find((r) => r.upn === 'eman.syn@corp.syn').waste, 'idle30', 'no M365 sign-in for 40 days wins over a recent Dynamics one (Entra says it)');
  assert.equal(L.history.judges_90, true);
  // without users' last sign-in (no AuditLog / P1): people are "unknown" until the history covers the period
  const noLast = graph({ users: { list: d.users.list.map((u) => Object.assign({}, u, { last: undefined })) } });
  L = X.licenceWaste(noLast, null, NOW); assert.equal(L.kpis.unknown, 3); assert.equal(L.kpis.idle90, 0);
  assert.equal(X.licenceWaste(graph({ licenses: [{ sku: 'SPE_E3', total: 1, consumed: 1 }] }), null, NOW).state, 'none');
  assert.equal(X.licenceWaste(graph({ licenses: undefined }), null, NOW).permission, 'LicenseManagement.Read.All');
});

test('sign-ins: folded once per snapshot, Dynamics apps only, a full batch that misses the last fold is a gap', () => {
  let H = X.foldSignins(null, graph(), NOW);
  const k = new Date(NOW + 3 * 3600000).toISOString().slice(0, 10);
  assert.deepEqual([H.days[k].n, H.days[k].fail, H.days[k].countries.SA, H.days[k].users.length], [2, 1, 2, 1], 'two Dynamics sign-ins, one failed; Exchange left out');
  assert.equal(H.last['amal.syn@corp.syn'], new Date(NOW - 3600000).toISOString(), 'last successful Dynamics sign-in per person');
  assert.ok(!JSON.stringify(H.days).includes('amal'), 'the daily history holds no name (hashed)');
  assert.deepEqual(X.foldSignins(H, graph(), NOW), H, 'the same snapshot is not counted twice');
  const later = (n, from) => graph({ updated: new Date(NOW + 3600000).toISOString(), signins: Array.from({ length: n }, (_, i) => ({ time: new Date(from + i * 1000).toISOString(), upn: 'amal.syn@corp.syn', app: 'Dynamics 365', status: 'Success', location: 'Jeddah, SA' })) });
  const H2 = X.foldSignins(H, later(200, NOW + 1800000), NOW + 3600000); assert.equal(H2.gaps, 1, 'a full batch not reaching back is a gap');
  const H3 = X.foldSignins(H, later(50, NOW + 1800000), NOW + 3600000); assert.equal(H3.gaps, 0, 'a partial batch holds everything since');
});

test('sign-in anomalies: none before 14 complete days of history; then a spike in failures is flagged by robust z', () => {
  const d = graph();
  const mk = (days, y) => { const D = {}; for (let i = 2; i <= days + 1; i++) D[new Date(NOW - i * DAY + 3 * 3600000).toISOString().slice(0, 10)] = { n: 40 + (i % 3), fail: 1 + (i % 2), countries: { SA: 40 }, users: [] };
    D[new Date(NOW - DAY + 3 * 3600000).toISOString().slice(0, 10)] = y; return { since: at(days + 1.5), days: D, last: {}, polls: 10, gaps: 0 }; };
  let s = X.signinStats(mk(13, { n: 41, fail: 1, countries: { SA: 41 }, users: [] }), d, NOW);
  assert.equal(s.anomaly.state, 'learning'); assert.equal(s.anomaly.need, 14); assert.match(s.anomaly.why, /at least 14 complete days/);
  assert.ok(s.countries.every((c) => !c.new), 'no "new country" before the minimum history');
  s = X.signinStats(mk(20, { n: 42, fail: 30, countries: { SA: 30, XX: 12 }, users: [] }), d, NOW);
  assert.equal(s.anomaly.state, 'ok'); assert.ok(s.anomaly.fail_z >= 3); assert.equal(s.anomaly.fail_unusual, 'more failed sign-ins than usual'); assert.equal(s.anomaly.unusual, '');
  assert.ok(s.countries.find((c) => c.country === 'XX').new, 'a country not seen before is flagged (a country, not a person)');
  s = X.signinStats(mk(20, { n: 2, fail: 0, countries: { SA: 2 }, users: [] }), d, NOW);
  assert.match(s.anomaly.unusual, /fewer sign-ins than usual/);
  assert.equal(X.signinStats({}, graph({ signinsOk: false }), NOW).permission, 'AuditLog.Read.All');
});

test('overview end to end: synthetic + Application Insights + Graph + firewall logs; cached 60 s; viewer counts, operator names (audited)', async () => {
  const ch = fakeCH({ h: [{ h: (NOW - 3600000) / 1000, n: 120, blk: 0, u: 14 }], d: [{ d: '2026-11-29', n: 900 }, { d: '2026-11-30', n: 1000 }, { d: '2026-12-01', n: 300 }] });
  const W = world({ perf: true, deps: { syntheticInstance: SYN([check({ where: { verdict: 'service', text: 'service wait 2400 ms (normally 290 ms)', rtt_now: 40, rtt_base: 38, wait_now: 2400, wait_base: 290 } }), signin()]),
    m365Graph: { data: () => graph() }, ch, dynDiag: { last: () => ({ at: at(0.1), verdict: 'microsoft', causes: [{ id: 'microsoft', title: 'Dynamics itself is answering slower', confidence: 'high', evidence: ['Service wait 2400 ms now'] }] }) } } });
  let r = await get(W.api, 'viewer');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.verdict.state, 'slow'); assert.equal(r.body.network.side.side, 'microsoft');
  assert.equal(r.body.performance.state, 'ok'); assert.ok(r.body.performance.forms[0].slower && /PayrollReport/.test(r.body.performance.forms[0].form), 'the slowest form against its normal first');
  assert.equal(r.body.network.state, 'ok'); assert.equal(r.body.network.totals.requests, 120); assert.equal(r.body.network.normal_day, 950);
  assert.match(ch.calls[0].sql, /\.dynamics\.com/); assert.equal(ch.calls[0].p.front.value, 'syn-live.operations.dynamics.com', 'the host is a query parameter, never text in the SQL');
  assert.deepEqual(r.body.licences.rows, { hidden: true, count: 4 }, 'a viewer sees counts, no person');
  assert.ok(!JSON.stringify(r.body).includes('badr.syn') && !JSON.stringify(r.body).includes('nora.syn'), 'no name anywhere for a viewer');
  assert.match(r.body.incident_draft.text, /PayrollReport/); assert.match(r.body.incident_draft.text, /Where it sits: Microsoft's side/); assert.match(r.body.incident_draft.subject, /^Dynamics 365 slow - syn-live/);
  assert.ok(W.api.audits.some((a) => a.action === 'dynamics365.overview.view' && a.detail.named === false));
  r = await get(W.api, 'operator');
  assert.ok(Array.isArray(r.body.licences.rows) && r.body.licences.rows.some((x) => x.upn === 'badr.syn@corp.syn'), 'an operator sees who');
  assert.equal(r.body.cached, true, 'the second read within 60 s is the cached one');
  assert.ok(W.api.audits.some((a) => a.action === 'dynamics365.overview.view' && a.detail.named === true && a.detail.licence_rows === 4), 'a named view is audited');
  assert.equal((await get(W.api, 'viewer', '?refresh=1')).body.cached, undefined, 'refresh=1 reads again');
  assert.equal((await get(W.api, 'viewer', '?refresh=yes')).status, 400, 'refresh is validated');
  assert.ok(W.state.collection('dyn365').get('signins').polls >= 1, 'sign-ins folded into the history');
  W.done();
});

test('incidents: operator only, a person only, 400 naming the field, audited, no secret kept; ServiceDesk Plus through the existing integration', async () => {
  const sdp = { kinds: {}, made: [], status: () => ({ configured: true, enabled: true }), registerKind(k, d) { this.kinds[k] = d; },
    async createTicket({ kind, id, by }) { const o = this.kinds[kind].get(id); this.made.push({ kind, id, by, subject: this.kinds[kind].subject(o), text: this.kinds[kind].description(o) }); return { ticket: { request_id: '4711', url: 'https://sdp.syn/WorkOrder.do?woMode=viewWO&woID=4711' }, created: true }; } };
  const W = world({ deps: { syntheticInstance: SYN([check({ status: 'down', last: { at: NOW, error: 'timed out' } })]), integrations: { manageengine: sdp } } });
  const post = (role, b, user) => W.api.call('POST', '/api/soc/dynamics/incidents', { role, user: user || role + '.syn', body: b });
  assert.equal((await post('viewer', { raised_to: 'microsoft', reference: 'MS-1' })).status, 403);
  assert.equal((await post('analyst', { raised_to: 'microsoft', reference: 'MS-1' })).status, 403, 'the refused case: below operator');
  let r = await post('operator', { reference: 'MS-1' }); assert.equal(r.status, 400); assert.match(r.body.error, /raised_to is required/);
  r = await post('operator', { raised_to: 'everyone', reference: 'MS-1' }); assert.equal(r.status, 400); assert.match(r.body.error, /raised_to/);
  r = await post('operator', { raised_to: 'microsoft', reference: '<script>' }); assert.equal(r.status, 400); assert.match(r.body.error, /reference must be the case or ticket number/);
  r = await post('operator', { raised_to: 'microsoft' }); assert.equal(r.status, 400); assert.match(r.body.error, /reference is required/);
  r = await post('operator', { raised_to: 'microsoft', reference: 'MS-1', note: 'x'.repeat(2001) }); assert.equal(r.status, 400); assert.match(r.body.error, /note is longer/);
  r = await post('operator', { raised_to: 'microsoft', reference: 'MS-1' }, 'svc-dynamics-bot'); assert.equal(r.status, 403, 'a service identity does not raise incidents');
  r = await post('operator', { raised_to: 'microsoft', reference: '2612010040001234', note: 'Called the partner. password=Hunter2Syn! as given on the phone', evidence: 'IGNORED', by: 'someone.else' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.match(r.body.id, /^DYI-0000\d\d$/); assert.equal(r.body.by, 'operator.syn', 'who raised it is the signed-in person, not the body'); assert.equal(r.body.verdict, 'down');
  assert.match(r.body.text, /Failing: Dynamics 365 - syn-live/, 'the evidence is measured here, not sent by the page');
  assert.ok(!JSON.stringify(W.state.collection('dyn365_incidents').all()).includes('Hunter2Syn'), 'a password in the note is not kept');
  const au = W.api.audits.find((a) => a.action === 'dynamics365.incident.raise');
  assert.ok(au && au.detail.reference === '2612010040001234' && au.detail.raised_to === 'microsoft' && au.user === 'operator.syn'); assert.ok(!JSON.stringify(W.api.audits).includes('Hunter2Syn'), 'no secret in the audit');
  // through ServiceDesk Plus (the existing integration): the reference is the SDP request
  r = await post('operator', { raised_to: 'partner', service_desk: true });
  assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.reference, 'SDP #4711'); assert.equal(r.body.service_desk.request_id, '4711');
  assert.equal(sdp.made[0].kind, 'dynamics365'); assert.match(sdp.made[0].text, /Nothing was changed in Dynamics/);
  // listing: names for operators (audited), none for a viewer
  let l = await W.api.call('GET', '/api/soc/dynamics/incidents', { role: 'viewer', user: 'vera.syn' });
  assert.equal(l.body.items.length, 2); assert.ok(l.body.items.every((x) => x.by === undefined && x.note === undefined && x.text === undefined));
  l = await W.api.call('GET', '/api/soc/dynamics/incidents', { role: 'operator', user: 'omar.syn' });
  assert.ok(l.body.items.some((x) => x.by === 'operator.syn')); assert.ok(W.api.audits.some((a) => a.action === 'dynamics365.incidents.view'));
  W.done();
  // ServiceDesk Plus not connected: said, and nothing recorded
  const W2 = world({ deps: { integrations: { manageengine: Object.assign({}, sdp, { status: () => ({ configured: false, enabled: false }) }) } } });
  r = await W2.api.call('POST', '/api/soc/dynamics/incidents', { role: 'operator', user: 'omar.syn', body: { raised_to: 'partner', service_desk: true } });
  assert.equal(r.status, 409); assert.match(r.body.error, /ServiceDesk Plus is not connected/); assert.equal(W2.state.collection('dyn365_incidents').all().length, 0);
  W2.done();
});

test('Ask about Dynamics: viewers refused before any model call; tools filtered by role', async () => {
  const calls = []; let script = [];
  class Fake { constructor() { this.messages = { create: async (p) => { calls.push(JSON.parse(JSON.stringify(p))); const s = script.shift(); if (!s) throw new Error('script ended'); return s; } }; } }
  const W = world({ deps: { sdk: Fake, config: { secrets: { netops: { anthropic_api_key: 'sk-ant-synthetic-for-tests' } }, ai_limits: { per_user_hour: 100, per_user_day: 1000, daily_tokens: 1e9, max_prompt_chars: 1e6 } } } });
  assert.equal((await W.api.call('POST', '/api/soc/dynamics/ask', { role: 'viewer', user: 'vera.syn', body: { question: 'why slow?' } })).status, 403); assert.equal(calls.length, 0);
  assert.equal((await W.api.call('POST', '/api/soc/dynamics/ask', { role: 'analyst', user: 'ana.syn', body: {} })).status, 400);
  script = [{ content: [{ type: 'text', text: 'Not measured yet.' }], stop_reason: 'end_turn', usage: { input_tokens: 5, output_tokens: 5 } }];
  let r = await W.api.call('POST', '/api/soc/dynamics/ask', { role: 'analyst', user: 'ana.syn', body: { question: 'why slow?' } });
  assert.equal(r.status, 200); assert.ok(!calls[0].tools.some((t) => t.name === 'diagnosis'), 'an analyst is not offered the diagnosis');
  script = [{ content: [{ type: 'text', text: 'ok' }], stop_reason: 'end_turn', usage: { input_tokens: 5, output_tokens: 5 } }];
  r = await W.api.call('POST', '/api/soc/dynamics/ask', { role: 'operator', user: 'omar.syn', body: { question: 'why slow?' } });
  assert.ok(calls[1].tools.some((t) => t.name === 'diagnosis')); assert.ok(W.api.audits.some((a) => a.action === 'dynamics365.ask'));
  W.done();
});
