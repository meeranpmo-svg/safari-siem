// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// AD & DNS Health (engine/sysadmin/ad-dns-health.js) over SYNTHETIC health-poll results of three domain controllers: repadmin parsing,
// the score with every deduction, a DC that could not be read is never healthy, the architecture (sites, links, FSMO, GC, RODC, an
// unmonitored DC, zones, forwarders), findings with the fix, explainable ML on each DC's own history (a replication delta and a DNS
// failure ratio far from normal, a falling health trend, nothing flagged before 12 samples), the poll, roles and the audit.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { createState } = require('../engine/soc/state');
const AH = require('../engine/sysadmin/ad-dns-health');
const { fakeApi } = require('./soc-fakes');

const NOW = Date.parse('2026-11-28T09:00:00Z'), MIN = 6e4;
const REPL = (rows) => 'Replication Summary Start Time: 2026-11-28\n\nSource DSA          largest delta    fails/total %%   error\n' + rows.map((r) => ' ' + r.join('   ')).join('\n') + '\n\nDestination DSA     largest delta    fails/total %%   error\n';
const SITES = { available: true, sites: [{ name: 'HQ' }, { name: 'Jubail' }, { name: 'Yanbu' }], subnets: [{ subnet: '10.20.0.0/16', site: 'HQ' }, { subnet: '10.40.0.0/16', site: 'Jubail' }],
  links: [{ name: 'HQ-Jubail', cost: 100, interval: 60, sites: ['HQ', 'Jubail'] }, { name: 'HQ-Yanbu', cost: 200, interval: 360, sites: ['HQ', 'Yanbu'] }],
  dcs: [{ name: 'dc01.safari.syn', site: 'HQ', ip: '10.20.0.10', gc: true }, { name: 'dc02.safari.syn', site: 'HQ', ip: '10.20.0.11', gc: true }, { name: 'dc03.safari.syn', site: 'Jubail', ip: '10.40.0.10', gc: false }, { name: 'dc04.safari.syn', site: 'Yanbu', ip: '10.60.0.10', gc: true, rodc: true }] };
const FSMO = { available: true, domain: 'safari.syn', domain_mode: 'Windows2016Domain', forest_mode: 'Windows2016Forest', pdc: 'dc01.safari.syn', rid: 'dc01.safari.syn', infrastructure: 'dc01.safari.syn', schema: 'dc02.safari.syn', naming: 'dc02.safari.syn' };
const DNS = (svc, zones) => ({ available: true, service: svc, zones: zones || [{ zone: 'safari.syn', type: 'Primary', ad_integrated: true, dynamic: 'Secure' }, { zone: '_msdcs.safari.syn', type: 'Primary', ad_integrated: true, dynamic: 'Secure' }] });
const RES = (fail) => ({ domain: 'safari.syn', forwarders: ['10.0.1.1'], tests: [{ name: '_ldap._tcp.dc._msdcs.safari.syn', type: 'SRV', ok: !fail, ms: 4, error: fail ? 'DNS name does not exist' : undefined }, { name: 'dc.safari.syn', type: 'A', ok: true, ms: 3 }, { name: 'www.microsoft.com', type: 'A', ok: true, ms: 40 }] });
const R = (data, at) => ({ at: at || NOW - 5 * MIN, data });
function snaps(at, o = {}) {
  return {
    dc01: { id: 'dc01', kinds: ['dc'], results: { dc_dcdiag: R({ available: true, failed: 0, tests: [] }, at), dc_replication: R({ summary: REPL([['DC01', '12m:04s', '0 /  10', '0'], ['DC02', '14m:00s', '0 /  10', '0']]) }, at), dc_sysvol: R({ available: true, migration: 'Eliminated', folders: [{ folder: 'SYSVOL Share', state: 4 }] }, at),
      dc_time: R({ source: 'time.windows.com,0x9', offset_s: 0.02 }, at), dc_fsmo: R(FSMO, at), dc_dns: R(DNS('Running', o.zones), at), dc_sites: R(SITES, at), dns_resolve: R(RES(false), at), dns_stats: R({ available: true, uptime_s: o.up1 || 86400, queries: o.q1 || 100000, servfail: o.f1 || 10, recursion_failures: 0, recursion_timeouts: 0 }, at), disks: R([{ drive: 'C:', free_pct: 40 }], at) } },
    dc02: { id: 'dc02', kinds: ['dc'], results: { dc_dcdiag: R({ available: true, failed: 1, tests: [{ test: 'Replications', target: 'DC02', result: 'failed' }] }, at), dc_replication: R({ summary: REPL([['DC01', '00h:12m:00s', '0 /  5', '0'], ['DC03', '01h:45m:00s', '3 /  5', '60  (1722) The RPC server is unavailable.']]) }, at),
      dc_dns: R(DNS('Running'), at), dns_resolve: R(RES(true), at), dc_time: R({ source: 'dc01.safari.syn', offset_s: 0.1 }, at) } },
    dc03: { id: 'dc03', kinds: ['dc'], results: { dc_dcdiag: R({ available: true, failed: 0, tests: [] }, at), dc_replication: R({ summary: REPL([['DC03', '20m:00s', '0 /  5', '0']]) }, at), dc_dns: R(DNS('Stopped'), at), dc_time: R({ source: 'dc01.safari.syn', offset_s: 8 }, at), dns_resolve: R(RES(false), at) } },
  };
}
const TARGETS = [{ id: 'dc01', name: 'DC01', host: 'dc01.safari.syn', site: 'HQ' }, { id: 'dc02', name: 'DC02', host: 'dc02.safari.syn', site: 'HQ' }, { id: 'dc03', name: 'DC03', host: 'dc03.safari.syn', site: 'Jubail' }, { id: 'web01', name: 'WEB01', host: 'web01.safari.syn' }];
async function setup(o = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'adh-')), state = await createState({ dir });
  let S = snaps(o.at), T = NOW; const polled = [];
  const sysadmin = { targets: { list: () => TARGETS }, health: { snapshot: (id) => S[id] || (id === 'web01' ? { id, kinds: [], results: {} } : null), pollServer: async (id, x) => { polled.push([id, x.by]); if (id === 'dc03' && o.failPoll) throw new Error('WinRM: access denied (synthetic)'); return S[id]; } }, runner: { status: async () => ({ available: o.helper !== false, reason: 'ps-helper not installed (synthetic)' }) } };
  const api = fakeApi({ realRanks: true }), deps = { state, log: { info() {}, warn() {}, error() {} }, now: () => T, sysadminInstance: o.noSys ? null : sysadmin, config: {}, noTimers: true, anthropicSdk: o.sdk };
  if (o.spy) { const col0 = state.collection.bind(state); state.collection = (n) => { const c = col0(n); if (n === 'ad_dns_health_hist') { const g = c.get, p = c.put; c.get = (id) => { o.spy.gets++; return g(id); }; c.put = (d) => { o.spy.puts++; return p(d); }; } return c; }; }
  AH.register(api, deps); return { api, polled, state, set: (s) => { S = s; }, tick: (ms) => { T += ms; }, now: () => T };
}
const call = (api, m, p, who, body) => api.call(m, '/api/soc/sysadmin/ad-health' + p, Object.assign({ body }, who));
const AN = { role: 'analyst', user: 'ana.syn' }, OP = { role: 'operator', user: 'nora.syn' }, VW = { role: 'viewer', user: 'vera.syn' };

test('repadmin /replsummary and its deltas', () => {
  assert.equal(AH.minutesOf('45m:04s'), 45.1); assert.equal(AH.minutesOf('01h:02m:03s'), 62.1); assert.equal(AH.minutesOf('>60 days'), 86400); assert.equal(AH.minutesOf(':30s'), 0.5);
  const r = AH.parseRepl(REPL([['DC01', '12m:04s', '0 /  10', '0'], ['DC02', '01h:45m:00s', '3 /  5', '60  (1722) The RPC server is unavailable.']]));
  assert.deepEqual(r.source.map((x) => [x.dc, x.delta_min, x.fails, x.total]), [['DC01', 12.1, 0, 10], ['DC02', 105, 3, 5]]); assert.match(r.source[1].error, /RPC server is unavailable/);
});

test('the picture: scores with every deduction, the architecture, findings with the fix; roles', async () => {
  const { api } = await setup();
  assert.equal((await call(api, 'GET', '', VW)).status, 403);
  const r = await call(api, 'GET', '', AN); assert.equal(r.status, 200, JSON.stringify(r.body)); const v = r.body;
  assert.equal(v.kpis.dcs, 3, 'only the servers recognised as domain controllers'); const D = Object.fromEntries(v.dcs.map((x) => [x.name, x]));
  assert.equal(D.DC01.score, 100); assert.equal(D.DC01.state, 'good');
  assert.ok(D.DC02.score < 60); assert.ok(D.DC02.deductions.some((x) => /replication: 3 failure\(s\)/.test(x.why))); assert.ok(D.DC02.deductions.some((x) => /DNS: SRV _ldap\._tcp\.dc\._msdcs\.safari\.syn does not resolve/.test(x.why)));
  assert.ok(D.DC03.deductions.some((x) => /DNS service Stopped/.test(x.why)) && D.DC03.deductions.some((x) => /clock 8 s off/.test(x.why)));
  assert.equal(v.dcs[0].name, 'DC02', 'the sickest first');
  const A = v.architecture; assert.equal(A.domain, 'safari.syn'); assert.equal(A.fsmo.pdc, 'dc01.safari.syn'); assert.deepEqual(A.sites.map((s) => s.name), ['HQ', 'Jubail', 'Yanbu']);
  const dc01 = A.sites[0].dcs.find((d) => d.short === 'dc01'); assert.deepEqual(dc01.roles, ['PDC', 'RID', 'Infra']); assert.equal(dc01.gc, true);
  const dc04 = A.sites[2].dcs[0]; assert.equal(dc04.rodc, true); assert.equal(dc04.monitored, false); assert.equal(dc04.state, 'unmonitored');
  assert.equal(A.links.find((l) => l.name === 'HQ-Jubail').state, 'failing', 'DC02 (HQ) fails with DC03 (Jubail): that link'); assert.deepEqual(A.links.find((l) => l.name === 'HQ-Jubail').failing, ['DC02 - DC03']); assert.equal(A.links.find((l) => l.name === 'HQ-Yanbu').state, 'ok', 'a link no failing pair crosses'); assert.deepEqual(A.forwarders, ['10.0.1.1']); assert.equal(A.zones.find((z) => z.zone === 'safari.syn').on.length, 3);
  const F = (id) => v.findings.filter((f) => f.id === id);
  assert.ok(F('DC-HEALTH').some((f) => /Netlogon/.test(f.fix) && f.dc === 'DC02'), 'a missing SRV record: restart Netlogon');
  assert.ok(F('DC-UNMONITORED').some((f) => /dc04/.test(f.text))); assert.ok(F('SITE-NO-GC').some((f) => /Jubail/.test(f.text))); assert.ok(F('SITE-NO-SUBNET').some((f) => /Yanbu/.test(f.text))); assert.ok(F('LINK-SLOW').some((f) => /HQ-Yanbu/.test(f.text)));
  assert.equal(F('FSMO-HOLDER').length, 1, 'DC02 holds Schema and Naming and is unhealthy'); assert.match(F('FSMO-HOLDER')[0].text, /Schema and Naming role holder dc02/);
  assert.ok(v.insights.some((x) => /replication failure/.test(x)));
  // an insecure zone and no forwarders
  const s2 = await setup(); const z = snaps(); z.dc01.results.dc_dns.data.zones.push({ zone: 'lab.safari.syn', type: 'Primary', ad_integrated: true, dynamic: 'NonsecureAndSecure' }); s2.set(z);
  assert.ok((await call(s2.api, 'GET', '', AN)).body.findings.some((f) => f.id === 'DNS-INSECURE-UPDATE' && /lab\.safari\.syn/.test(f.text)));
});

test('a DC that cannot be read is never healthy; no Server Administration is said', async () => {
  const { api, set } = await setup(); const s = snaps(); s.dc03.results = { dc_dcdiag: { at: NOW, error: 'access denied (synthetic)', kind: 'denied' } }; set(s);
  const v = (await call(api, 'GET', '', AN)).body, d = v.dcs.find((x) => x.name === 'DC03'); assert.equal(d.score, null); assert.equal(d.state, 'unknown'); assert.ok(v.findings.some((f) => f.id === 'DC-UNREAD' && /access denied/.test(f.text)));
  const n = await setup({ noSys: true }); const r = await call(n.api, 'GET', '', AN); assert.equal(r.body.available, false); assert.match(r.body.reason, /Server Administration/);
});

test('ML on each DC\'s own history: nothing before 12 samples; a replication delta and a DNS failure ratio far from normal; a falling health trend', async () => {
  const s = await setup();
  let v = (await call(s.api, 'GET', '', AN)).body; assert.match(v.dcs.find((x) => x.name === 'DC01').ml.note, /needs 12/);
  // 20 normal polls, 15 minutes apart
  let q = 100000, f = 10;
  for (let i = 0; i < 20; i++) { s.tick(15 * MIN); q += 3000 + (i % 3) * 50; f += 3; const at = s.now(), z = snaps(at, { q1: q, f1: f, up1: 86400 + i * 900 }); z.dc01.results.dc_replication.data.summary = REPL([['DC01', (10 + (i % 4)) + 'm:00s', '0 /  10', '0']]); s.set(z); await call(s.api, 'GET', '', AN); }
  v = (await call(s.api, 'GET', '', AN)).body; assert.deepEqual(v.dcs.find((x) => x.name === 'DC01').ml.anomalies, [], 'normal is not flagged');
  // now: the delta jumps to 6 hours and a third of the queries fail
  s.tick(15 * MIN); q += 3000; f += 1000; const z = snaps(s.now(), { q1: q, f1: f, up1: 86400 + 21 * 900 }); z.dc01.results.dc_replication.data.summary = REPL([['DC01', '06h:00m:00s', '0 /  10', '0']]); s.set(z);
  v = (await call(s.api, 'GET', '', AN)).body; const A = v.dcs.find((x) => x.name === 'DC01').ml.anomalies;
  const rd = A.find((a) => a.metric === 'repl_delta_min'); assert.ok(rd, JSON.stringify(A)); assert.match(rd.why, /replication largest delta 360 min - typically 1\d(\.\d)? min on this DC \(robust z \d+/);
  const df = A.find((a) => a.metric === 'dns_fail_ratio'); assert.ok(df); assert.match(df.why, /DNS failure ratio 33\.3 % - typically 0\.1 %/);
  assert.ok(v.anomalies.some((a) => a.dc === 'DC01'));
  // the trend: DC01's score falls over the day
  const L = AH.learn(Array.from({ length: 30 }, (_, i) => ({ at: NOW - (30 - i) * 30 * MIN, score: 100 - i * 1.5 })), NOW); assert.ok(L.trend.slope_per_day < -10); assert.ok(L.anomalies.some((a) => a.metric === 'score' && /health falling \d+ points a day/.test(a.why)));
});

test('poll now: every DC read again through the health poll; roles, the helper missing, a failure named; the audit', async () => {
  const { api, polled } = await setup({ failPoll: true });
  assert.equal((await call(api, 'POST', '/poll', AN)).status, 403);
  const r = await call(api, 'POST', '/poll', OP); assert.equal(r.status, 200, JSON.stringify(r.body)); assert.deepEqual(polled.map((p) => p[0]), ['dc01', 'dc02', 'dc03']); assert.ok(polled.every((p) => p[1] === 'nora.syn'));
  assert.deepEqual(r.body.polled.filter((p) => !p.ok).map((p) => p.dc), ['DC03']); assert.match(r.body.polled.find((p) => !p.ok).error, /access denied/);
  const a = api.audits.find((x) => x.action === 'sysadmin.ad_health.poll'); assert.equal(a.detail.failed, 1);
  const h = await setup({ helper: false }); const x = await call(h.api, 'POST', '/poll', OP); assert.equal(x.status, 503); assert.match(x.body.error, /PowerShell helper/);
});

test('the page view does not re-read or re-write the history when no DC has a new reading (performance audit)', async () => {
  const spy = { gets: 0, puts: 0 }, s = await setup({ spy });
  s.set(snaps(s.now()));
  await call(s.api, 'GET', '', AN); const p1 = spy.puts; assert.ok(p1 > 0, 'the first readings are recorded');
  spy.gets = 0; spy.puts = 0;
  for (let i = 0; i < 5; i++) assert.equal((await call(s.api, 'GET', '', AN)).status, 200);
  assert.equal(spy.puts, 0, 'nothing new: nothing written');
  const perView = spy.gets / 5; assert.ok(perView <= p1, 'the history is read for the page (sparklines) only, not again to find nothing to record: ' + perView);
  // a new reading is recorded by the next view
  s.tick(15 * MIN); s.set(snaps(s.now())); await call(s.api, 'GET', '', AN); assert.ok(spy.puts > 0);
});
