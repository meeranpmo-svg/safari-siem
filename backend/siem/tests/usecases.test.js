// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Use Case Library (engine/soc/usecases.js): each rule in plain language, its source family and whether that source is
// receiving (active / silent / not connected), its 30-day outcome from the alerts (fired, true / false positive, time to
// close, noisy flagged), its suggested playbook with automatable actions, coverage by tactic and by source, next steps;
// the route is a read for any signed-in user and carries no event or personal data. SYNTHETIC data only.
const test = require('node:test');
const assert = require('node:assert/strict');
const U = require('../engine/soc/usecases');
const pbs = require('../engine/soc/playbooks');
const { fakeApi, tmpDir, quietLog } = require('./soc-fakes');
const { createState } = require('../engine/soc/state');

const NOW = Date.parse('2026-12-01T09:00:00Z'), H = 3600e3;
const R = (id, o) => Object.assign({ id, name: id + ' name', enabled: true, severity: 3, mitre: ['T1110.001'], tactic: 'credential-access', type: 'threshold', description: 'desc ' + id }, o || {});

test('use cases: source state, 30-day outcome, noisy flag, playbook, coverage and next steps', () => {
  const rules = [R('SENTRA-AUTH-001'), R('SENTRA-FGT-001', { tactic: 'initial-access', type: 'single', mitre: ['T1190'] }), R('SENTRA-EXO-001', { tactic: 'collection', mitre: ['T1114.003'] }),
    R('SENTRA-ORA-001', { enabled: false }), R('SENTRA-SCH-002', { tactic: 'defense-impairment', type: 'scheduled' }), R('CUSTOM-1', { tactic: 'impact' })];
  const alerts = [];
  for (let i = 0; i < 8; i++) alerts.push({ rule_id: 'SENTRA-AUTH-001', created: NOW - i * H, closed_at: NOW - i * H + 30 * 60000, status: i < 6 ? 'closed-false-positive' : 'closed-true-positive', user: 'secret.user' });
  alerts.push({ rule_id: 'SENTRA-AUTH-001', created: NOW - 40 * 24 * H, status: 'closed-true-positive' });   // older than 30 days: not counted
  alerts.push({ rule_id: 'SENTRA-FGT-001', created: NOW - H, status: 'new' });
  const sources = [{ id: 'dc1', kind: 'dc', type: 'windows', state: 'receiving' }, { id: 'fgt', kind: 'fortigate', type: 'fortigate', state: 'silent' }];
  const v = U.buildUseCases({ rules, alerts, sources, playbooks: pbs, now: NOW });
  const by = Object.fromEntries(v.usecases.map((u) => [u.id, u]));
  assert.deepEqual([by['SENTRA-AUTH-001'].status, by['SENTRA-FGT-001'].status, by['SENTRA-EXO-001'].status, by['SENTRA-ORA-001'].status, by['SENTRA-SCH-002'].status, by['CUSTOM-1'].status],
    ['active', 'silent', 'not-connected', 'disabled', 'active-quiet', 'unknown-source']);
  const a = by['SENTRA-AUTH-001'];
  assert.deepEqual([a.stats.fired_30d, a.stats.false_positive, a.stats.true_positive, a.stats.false_positive_pct, a.stats.mean_close_min], [8, 6, 2, 75, 30]);
  assert.match(a.tuning, /noisy: 75 %/); assert.equal(a.method, 'Rate threshold'); assert.equal(a.tactic_label, 'Credential access'); assert.match(a.why, /passwords/);
  assert.equal(a.response.id, 'PB-BRUTE-FORCE'); assert.ok(a.response.automatable.some((x) => x.action === 'ad.disable_user' || x.action === 'fw.block_ip'));
  assert.equal(by['SENTRA-FGT-001'].stats.open, 1); assert.match(by['SENTRA-FGT-001'].connect, /FortiGate/);
  assert.deepEqual([v.kpis.total, v.kpis.enabled, v.kpis.active, v.kpis.coverage_pct, v.kpis.noisy], [6, 5, 2, 40, 1]);
  const ca = v.coverage.by_tactic.find((t) => t.tactic === 'credential-access'); assert.deepEqual([ca.total, ca.active], [1, 1]);
  const fw = v.coverage.by_source.find((s) => s.id === 'firewall'); assert.deepEqual([fw.state, fw.unlocks], ['silent', 1]);
  assert.ok(v.next_steps.some((n) => n.kind === 'connect' && /Firewalls/.test(n.text) && /nothing is being received/.test(n.text)) && v.next_steps.some((n) => n.kind === 'tune'));
  assert.ok(!JSON.stringify(v).includes('secret.user'), 'no personal data from the alerts');
  assert.equal(U.familyState(U.FAMILIES[0], [{ kind: 'dc', state: 'receiving', receive_off: { at: 1 } }]).state, 'silent', 'a source switched off does not count as receiving');
});

test('use cases route: any signed-in user reads it; real rule set, live sources and alerts', async () => {
  const dir = tmpDir(), state = createState({ dir, log: quietLog });
  const deps = { state, log: quietLog, config: {}, alerts: { all: () => [{ rule_id: 'SENTRA-AUTH-001', created: Date.now() - H, status: 'new' }] }, onboard: { liveRows: async () => ({ rows: [{ kind: 'dc', type: 'windows', state: 'receiving' }] }) }, ueba: {}, copilot: {} };
  const api = fakeApi({ realRanks: true }); U.register(api, deps);
  const r = await api.call('GET', '/api/soc/soc/usecases', { role: 'viewer', user: 'vera.syn' });
  assert.equal(r.status, 200, JSON.stringify(r.body).slice(0, 300));
  assert.ok(r.body.usecases.length >= 100, 'the real rule set: ' + r.body.usecases.length);
  assert.equal(r.body.usecases.find((u) => u.id === 'SENTRA-AUTH-001').stats.fired_30d, 1);
  assert.ok(r.body.coverage.by_source.find((s) => s.id === 'windows').state === 'active');
  assert.deepEqual(r.body.analytics.filter((a) => a.on).map((a) => a.id), ['ueba', 'triage']);
  require('node:fs').rmSync(dir, { recursive: true, force: true });
});

test('detection data: the DNS parent domain (enrich.js) and the file a process created (Sysmon 11) for the ransomware / DNS-tunnelling rules', () => {
  const { dnsParent, createEnricher } = require('../engine/enrich');
  assert.deepEqual(['a.b.tunnel.example', 'x.y.example.com.sa', 'host.gov.sa', 'z.co.uk', 'com', '1.0.168.192.in-addr.arpa'].map(dnsParent), ['tunnel.example', 'example.com.sa', 'host.gov.sa', 'z.co.uk', 'com', 'in-addr.arpa']);
  const e = { dns_query: 'abc.def.tunnel-syn.example', fields: {}, tags: [] }; createEnricher({})(e); assert.equal(e.fields.dns_parent, 'tunnel-syn.example');
  const n = { tags: [], fields: {} }; createEnricher({})(n); assert.equal(n.fields.dns_parent, undefined, 'no DNS query: no field');
});

test('H3C switch rules from real Comware lines: the parser gives the fields the switch rules read', () => {
  const H = require('../engine/parse/h3c'), { createDetector } = require('../engine/detect/engine'), L = require('../engine/detect/ruleset').loadBuiltinRules();
  const T = Date.parse('2026-12-01T09:00:00Z'), fired = (id, lines) => { const out = []; const d = createDetector({ rules: [L.find((r) => r.id === id)], onAlert: (a) => { if (!a.update) out.push(a); }, now: () => T });
    lines.forEach((l, i) => { const e = H.parse(l, { src_type: 'h3c' }); assert.ok(e, 'parsed: ' + l); Object.assign(e, { id: 'e' + i, ts: T + i * 1000, rts: T, host: 'ACC-SW-SYN', tags: e.tags || [], fields: e.fields || {} }); d.onEvent(e); }); return out.length; };
  const flap = []; for (let i = 0; i < 10; i++) flap.push('<188>Dec  1 09:00:0' + (i % 10) + ' 2026 ACC-SW-SYN %%10IFNET/3/PHY_UPDOWN: Physical state on the interface GigabitEthernet1/0/7 changed to ' + (i % 2 ? 'up' : 'down') + '.');
  assert.equal(fired('SENTRA-SW-001', flap), 1, 'port flapping from IFNET lines');
  assert.equal(fired('SENTRA-SW-004', ['<188>Dec  1 09:00:00 2026 ACC-SW-SYN %%10ARP/4/ARP_DUPLICATE_IPADDR_DETECT: Detected an IP address conflict.']), 1, 'duplicate IP from an ARP line');
  assert.equal(fired('SENTRA-SW-002', ['<188>Dec  1 09:00:00 2026 ACC-SW-SYN %%10MAC/4/MAC_FLAPPING: MAC address 0a01-0010-0001 in VLAN 10 has flapped from port GE1/0/3 to port GE1/0/9.']), 1, 'a loop from a MAC flapping line');
});

test('web filtering: the SENTRA-WFL rules are their own source family (FortiGate web-filter logs); browsing analytics runs with the event store', async () => {
  const f = U.familyOf('SENTRA-WFL-001'); assert.equal(f && f.id, 'webfilter'); assert.match(f.connect, /log webfilter/);
  assert.equal(U.familyState(f, [{ kind: 'fortigate', type: 'fortigate', state: 'receiving' }]).state, 'active');
  assert.equal(U.familyState(f, [{ kind: 'dc', type: 'windows', state: 'receiving' }]).state, 'not-connected');
  const dir = tmpDir(), state = createState({ dir, log: quietLog });
  const api = fakeApi({ realRanks: true }); U.register(api, { state, log: quietLog, config: {}, ch: { query: async () => [] }, onboard: { liveRows: async () => ({ rows: [{ kind: 'fortigate', type: 'fortigate', state: 'silent' }] }) } });
  const r = await api.call('GET', '/api/soc/soc/usecases', { role: 'viewer', user: 'vera.syn' });
  const W = r.body.usecases.filter((u) => u.source === 'webfilter');
  assert.deepEqual(W.map((u) => u.id).sort(), ['SENTRA-WFL-001', 'SENTRA-WFL-002', 'SENTRA-WFL-003', 'SENTRA-WFL-004']);
  assert.ok(W.every((u) => u.status === 'silent'), 'a FortiGate configured but silent: no data yet');
  assert.ok(r.body.analytics.find((a) => a.id === 'browsing' && a.on && a.page === 'browsing-monitor.html'));
  require('node:fs').rmSync(dir, { recursive: true, force: true });
});

test('Dynamics 365 performance is listed beside the rules: running only when its telemetry is connected', async () => {
  const dir = tmpDir(), state = createState({ dir, log: quietLog });
  for (const [dynPerf, on] of [[undefined, false], [{ configured: () => false }, false], [{ configured: () => true }, true]]) {
    const api = fakeApi({ realRanks: true }); U.register(api, { state, log: quietLog, config: {}, dynPerf });
    const a = (await api.call('GET', '/api/soc/soc/usecases', { role: 'viewer', user: 'vera.syn' })).body.analytics.find((x) => x.id === 'dynperf');
    assert.ok(a && a.page === 'dynamics-performance.html' && a.on === on, JSON.stringify(a));
  }
  require('node:fs').rmSync(dir, { recursive: true, force: true });
});

test('FortiGate HA: the SENTRA-FHA rules are their own source family (FortiGate HA event logs) and listed by the Use Case Library', async () => {
  const f = U.familyOf('SENTRA-FHA-001'); assert.equal(f && f.id, 'fw-ha'); assert.match(f.connect, /HA events/);
  assert.equal(U.familyState(f, [{ kind: 'fortigate', type: 'fortigate', state: 'receiving' }]).state, 'active');
  assert.equal(U.familyState(f, [{ kind: 'dc', type: 'windows', state: 'receiving' }]).state, 'not-connected');
  const dir = tmpDir(), state = createState({ dir, log: quietLog });
  const api = fakeApi({ realRanks: true }); U.register(api, { state, log: quietLog, config: {}, ch: { query: async () => [] }, onboard: { liveRows: async () => ({ rows: [{ kind: 'fortigate', type: 'fortigate', state: 'receiving' }] }) } });
  const r = await api.call('GET', '/api/soc/soc/usecases', { role: 'viewer', user: 'vera.syn' });
  const H = r.body.usecases.filter((u) => u.source === 'fw-ha');
  assert.deepEqual(H.map((u) => u.id).sort(), ['SENTRA-FHA-001', 'SENTRA-FHA-002', 'SENTRA-FHA-003', 'SENTRA-FHA-004']);
  assert.ok(H.every((u) => u.tactic === 'impact'));
  require('node:fs').rmSync(dir, { recursive: true, force: true });
});

test('Azure / cloud family: event detection only with a parsed source and a rule, posture labelled apart; no rule claims coverage without a source', () => {
  const U = require('../engine/soc/usecases');
  let v = U.buildUseCases({ rules: [], sources: [] }), A = v.azure;
  assert.equal(A.family.label, 'Azure / cloud'); assert.equal(A.usecases.length, 7);
  assert.deepEqual(A.usecases.map((u) => u.id), ['AZ-UC-001', 'AZ-UC-002', 'AZ-UC-003', 'AZ-UC-004', 'AZ-UC-005', 'AZ-UC-006', 'AZ-UC-007']);
  assert.ok(A.usecases.every((u) => u.state === 'needs a data source' && u.rule === null && u.connect), 'nothing collected: every one needs a data source, with what to connect');
  assert.match(A.usecases[0].connect, /Diagnostic settings → Event Hub or Log Analytics/); assert.match(A.usecases[3].connect, /Continuous export/);
  assert.equal(A.detected, 0); assert.equal(A.posture_only, 5); assert.equal(A.not_covered, 2);
  assert.deepEqual(A.usecases.filter((u) => u.coverage === 'not covered').map((u) => u.id), ['AZ-UC-003', 'AZ-UC-005'], 'power changes and role assignments: not covered at all');
  assert.equal(A.usecases[0].coverage, 'covered by posture, not by event detection');
  assert.ok(!v.usecases.some((u) => /^SENTRA-AZ-/.test(u.id)), 'no Azure rule in the shipped rule set');
  // the built-in rules: none claims Azure resource coverage (the SIEM does not parse the Activity Log)
  const rs = require('../engine/detect/ruleset'), path = require('node:path'), builtin = rs.loadBuiltinRules(path.join(__dirname, '..', 'engine', 'detect', 'rules'));
  assert.ok(!builtin.some((r) => /^SENTRA-AZ-/.test(r.id)), 'no rule that could not fire');
  // the Activity Log arriving without a rule: collected - no rule yet (never "detected"); silent: configured, nothing received
  v = U.buildUseCases({ rules: [], sources: [{ kind: 'azure-activity', state: 'receiving' }] });
  assert.ok(v.azure.usecases.filter((u) => u.source === 'Azure Activity Log').every((u) => u.state === 'collected - no rule yet' && u.coverage !== 'event detection'));
  assert.equal(v.azure.usecases.find((u) => u.id === 'AZ-UC-004').state, 'needs a data source', 'Defender alerts are another source');
  v = U.buildUseCases({ rules: [], sources: [{ kind: 'azure-defender', state: 'silent' }] }); assert.equal(v.azure.usecases.find((u) => u.id === 'AZ-UC-004').state, 'configured, nothing received');
  // a rule AND its source: detected (how a future rule would be counted)
  v = U.buildUseCases({ rules: [{ id: 'SENTRA-AZ-901', name: 'synthetic', azure_use_case: 'AZ-UC-005', enabled: true, match: {} }], sources: [{ kind: 'azure-activity', state: 'receiving' }] });
  assert.equal(v.azure.usecases.find((u) => u.id === 'AZ-UC-005').state, 'detected'); assert.equal(v.azure.detected, 1);
  v = U.buildUseCases({ rules: [{ id: 'SENTRA-AZ-901', name: 'synthetic', azure_use_case: 'AZ-UC-005', enabled: true, match: {} }], sources: [] });
  assert.equal(v.azure.usecases.find((u) => u.id === 'AZ-UC-005').state, 'needs a data source', 'a rule without a parsed source claims nothing');
  // Entra sign-ins are reported, and said not to carry Azure resource changes
  v = U.buildUseCases({ rules: [], sources: [{ kind: 'm365', state: 'receiving' }] }); assert.equal(v.azure.sources.entra, 'receiving'); assert.match(v.azure.note, /do not carry Azure resource changes/);
});
