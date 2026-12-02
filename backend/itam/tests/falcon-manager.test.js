// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// CrowdStrike Falcon EDR management (engine/falcon-manager.js) over SYNTHETIC Falcon answers: the analysis (stale, outdated N-2,
// reduced functionality, contained, policy not applied, prevention switched off, uninstall protection off, open alerts by severity,
// untriaged, detected-not-blocked, coverage against IT Asset Management, score, trend); the two allow-lists (reading; acting: contain /
// lift / alert status only - never Real Time Response, uninstall, policy or host changes); the fixed Falcon clouds; reading through a
// fake Falcon API; roles and data minimisation (no user names / command lines for viewers, secrets in command lines removed);
// four-eyes actions (the proposer, the asker of an AI proposal and a service identity never approve; a reject needs a reason; a
// domain controller is never contained); an approved action runs only with the separate action client and sends exactly one call;
// the API secrets are sealed, never shown or audited; the AI Endpoint Security Administrator proposes through the guard; audit.
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path'), os = require('node:os');
const { startApp } = require('./helpers');
const F = require('../engine/falcon-manager');

const NOW = Date.parse('2026-11-28T09:00:00Z'), H = 36e5, DAY = 864e5, t = (h) => new Date(NOW - h * H).toISOString();
const D = (n) => String(n).padStart(32, 'a');
const A1 = 'cidsyn:ind:' + D(1) + ':1111-synthetic', A2 = 'cidsyn:ind:' + D(2) + ':2222-synthetic', A3 = 'cidsyn:ind:' + D(3) + ':3333-synthetic';
const pol = (id, name, opts = {}) => ({ id, name, enabled: opts.enabled !== false, platform_name: 'Windows', prevention_settings: [{ name: 'Malware protection', settings: [
  { id: 'QuarantineOnWrite', name: 'Quarantine on write', type: 'toggle', value: { enabled: !opts.weak } }, { id: 'CloudAntiMalware', name: 'Cloud Machine Learning', type: 'mlslider', value: { detection: 'AGGRESSIVE', prevention: opts.weak ? 'DISABLED' : 'MODERATE' } },
  { id: 'EndUserNotifications', name: 'Notify end users', type: 'toggle', value: { enabled: false } }] }] });
function snap() {
  const host = (n, o = {}) => Object.assign({ device_id: D(n), hostname: 'HOST-SYN-' + n, local_ip: '10.9.0.' + n, platform_name: 'Windows', os_version: 'Windows 11', product_type_desc: 'Workstation', agent_version: '7.18.18904.0', last_seen: t(1), status: 'normal', reduced_functionality_mode: 'no',
    device_policies: { prevention: { policy_id: 'p-std', applied: true }, sensor_update: { policy_id: 'u-std', applied: true } } }, o);
  return { at: new Date(NOW).toISOString(),
    hosts: [host(1), host(2, { status: 'contained' }), host(3, { last_seen: t(24 * 12) }), host(4, { agent_version: '7.16.18605.0', reduced_functionality_mode: 'yes' }), host(5, { agent_version: '7.17.18700.0' }),
      host(6, { hostname: 'DC-SYN-01', product_type_desc: 'Domain Controller', device_policies: { prevention: { policy_id: 'p-weak', applied: false }, sensor_update: { policy_id: 'u-noprot', applied: true } } }),
      host(7, { platform_name: 'Linux', agent_version: '7.10.17706.0', product_type_desc: 'Server', hostname: 'LNX-SYN-07.corp.syn' })],
    alerts: [{ composite_id: A1, display_name: 'Credential dumping (synthetic)', severity: 90, severity_name: 'Critical', status: 'new', tactic: 'Credential Access', technique: 'OS Credential Dumping', device: { device_id: D(1), hostname: 'HOST-SYN-1' }, user_name: 'nora.user', cmdline: 'procdump -ma lsass.exe password=Hunter2Secret', pattern_disposition_description: 'Detection, standard detection.', created_timestamp: t(30), falcon_host_link: 'https://falcon.eu-1.crowdstrike.com/activity-v2/detections/x' },
      { composite_id: A2, display_name: 'Ransomware (synthetic)', severity: 70, severity_name: 'High', status: 'in_progress', tactic: 'Impact', device: { device_id: D(5), hostname: 'HOST-SYN-5' }, pattern_disposition_description: 'Prevention, process killed.', created_timestamp: t(5), falcon_host_link: 'javascript:alert(1)' },
      { composite_id: A3, display_name: 'Adware (synthetic)', severity: 20, severity_name: 'Low', status: 'closed', tactic: 'Execution', device: { device_id: D(2), hostname: 'HOST-SYN-2' }, created_timestamp: t(50) }],
    prevention: [pol('p-std', 'Workstations standard'), pol('p-weak', 'Servers relaxed', { weak: true })],
    sensorUpdate: [{ id: 'u-std', name: 'N-1 auto', platform_name: 'Windows', enabled: true, settings: { build: 'n-1|tagged', uninstall_protection: 'ENABLED' } }, { id: 'u-noprot', name: 'DC pinned', platform_name: 'Windows', enabled: true, settings: { build: '', uninstall_protection: 'DISABLED' } }] };
}
const ASSETS = [{ id: 'a1', name: 'HOST-SYN-1', type: 'workstation', status: 'in_use' }, { id: 'a2', name: 'LNX-SYN-07', type: 'server', status: 'in_use' }, { id: 'a3', name: 'NOSENSOR-SYN', type: 'laptop', status: 'in_use' },
  { id: 'a4', name: 'OLD-SYN', type: 'workstation', status: 'retired' }, { id: 'a5', name: 'PRINTER-SYN', type: 'printer', status: 'in_use' }];

test('analysis: sensor health, policies, alerts, coverage, score, trend; data minimisation by role', () => {
  const v = F.analyse({ snap: snap(), assets: ASSETS, now: NOW, role: 'operator' }), K = (k) => v.findings.filter((f) => f.kind === k);
  assert.equal(v.kpis.hosts, 7); assert.equal(v.kpis.online, 6); assert.equal(v.kpis.contained, 1); assert.equal(v.kpis.rfm, 1); assert.equal(v.kpis.stale, 1);
  assert.equal(v.kpis.outdated, 1, 'Windows: 7.16 is two releases behind 7.18; 7.17 is not; Linux 7.10 is the newest Linux');
  assert.equal(v.hosts.find((h) => h.hostname === 'HOST-SYN-4').behind, 2);
  assert.equal(v.kpis.open_alerts, 2); assert.equal(v.kpis.critical_open, 1); assert.equal(v.kpis.not_prevented, 1, 'the critical one was detected, not blocked');
  assert.equal(K('alert')[0].severity, 'critical'); assert.match(K('alert')[0].why, /NOT blocked/); assert.match(K('alert')[0].fix, /containment/);
  assert.equal(K('alert-untriaged').length, 1, 'new for 30 h'); assert.equal(K('contained')[0].ref, D(2)); assert.equal(K('rfm').length, 1); assert.equal(K('stale').length, 1); assert.equal(K('policy-pending').length, 1);
  const weak = K('policy-weak'); assert.equal(weak.length, 1); assert.match(weak[0].why, /Quarantine on write, Cloud Machine Learning \(prevention off\)/); assert.ok(!/Notify end users/.test(weak[0].why), 'a non-protection toggle is not a weakness');
  assert.match(K('uninstall')[0].title, /DC pinned/);
  assert.equal(v.kpis.coverage_gap, 1); assert.deepEqual(v.gaps.map((g) => g.name), ['NOSENSOR-SYN'], 'retired and printers are not gaps; FQDN matched to the short name');
  assert.ok(v.score >= 0 && v.score < 50); assert.equal(v.days.length, 14); assert.equal(v.days.reduce((a, d) => a + d.critical + d.high + d.low, 0), 3);
  const a1 = v.alerts.find((a) => a.id === A1); assert.equal(a1.user, 'nora.user'); assert.ok(!a1.cmdline.includes('Hunter2Secret'), 'secrets in a command line are removed'); assert.match(a1.link, /^https:\/\/falcon\.eu-1\.crowdstrike\.com\//);
  assert.equal(v.alerts.find((a) => a.id === A2).link, '', 'only a Falcon console link is kept');
  const vv = F.analyse({ snap: snap(), assets: ASSETS, now: NOW, role: 'viewer' }).alerts.find((a) => a.id === A1); assert.equal(vv.user, undefined); assert.equal(vv.cmdline, undefined, 'a viewer gets no user name or command line');
  const e = F.analyse({ snap: null, now: NOW }); assert.equal(e.score, null); assert.match(e.insights[0], /not connected/);
});

test('the allow-lists and the fixed clouds: reading, and acting only contain / lift / alert status', () => {
  for (const [m, p] of [['GET', '/devices/queries/devices/v1?limit=1'], ['POST', '/devices/entities/devices/v2'], ['GET', '/alerts/queries/alerts/v2?limit=1'], ['POST', '/alerts/entities/alerts/v2'], ['GET', '/policy/combined/prevention/v1?limit=1'], ['GET', '/policy/combined/sensor-update/v2?limit=1']]) assert.ok(F.READ(m, p), p);
  for (const [m, p] of [['POST', '/devices/entities/devices-actions/v2?action_name=contain'], ['PATCH', '/alerts/entities/alerts/v3'], ['POST', '/real-time-response/entities/sessions/v1'], ['DELETE', '/devices/entities/devices/v2'], ['PATCH', '/policy/entities/prevention/v1']]) assert.ok(!F.READ(m, p), 'read refuses ' + p);
  assert.ok(F.ACT('POST', '/devices/entities/devices-actions/v2?action_name=contain')); assert.ok(F.ACT('POST', '/devices/entities/devices-actions/v2?action_name=lift_containment')); assert.ok(F.ACT('PATCH', '/alerts/entities/alerts/v3'));
  for (const p of ['/devices/entities/devices-actions/v2?action_name=hide_host', '/devices/entities/devices-actions/v2?action_name=contain&x=1', '/real-time-response/combined/batch-command/v1', '/sensors/entities/uninstall/v1', '/policy/entities/prevention/v1']) assert.ok(!F.ACT('POST', p), 'act refuses ' + p);
  assert.ok(!F.ACT('GET', '/devices/queries/devices/v1?limit=1'), 'the action client reads nothing');
  assert.deepEqual(Object.keys(F.CLOUDS), ['us-1', 'us-2', 'eu-1', 'us-gov-1']); for (const u of Object.values(F.CLOUDS)) assert.match(u, /^https:\/\/api\.[a-z0-9.-]*crowdstrike\.com$/);
});

test('reading through a fake Falcon API: token, read calls only, paging, batching', async () => {
  const seen = [], S = snap();
  const request = async (url, o) => { const p = url.replace(/^https:\/\/api\.eu-1\.crowdstrike\.com/, ''); seen.push(o.method + ' ' + p.split('?')[0]); assert.match(url, /^https:\/\/api\.eu-1\.crowdstrike\.com\//);
    if (p === '/oauth2/token') { assert.match(o.body, /client_id=0123/); return { status: 201, json: { access_token: 'tok-syn' } }; }
    if (/devices\/queries/.test(p)) return { status: 200, json: { resources: S.hosts.map((h) => h.device_id) } };
    if (/devices\/entities/.test(p)) return { status: 200, json: { resources: S.hosts.filter((h) => JSON.parse(o.body).ids.includes(h.device_id)) } };
    if (/alerts\/queries/.test(p)) { assert.match(decodeURIComponent(p), /created_timestamp:>'2026-11-14/); return { status: 200, json: { resources: S.alerts.map((a) => a.composite_id) } }; }
    if (/alerts\/entities/.test(p)) return { status: 200, json: { resources: S.alerts } };
    if (/prevention/.test(p)) return { status: 200, json: { resources: S.prevention } }; if (/sensor-update/.test(p)) return { status: 200, json: { resources: S.sensorUpdate } };
    return { status: 404, json: {} }; };
  const r = await F.readFalcon({ cloud: 'eu-1' }, { client_id: '0123456789abcdef0123456789abcdef', client_secret: 'Synthetic-secret-0001-abcdef' }, { request, now: NOW });
  assert.equal(r.hosts.length, 7); assert.equal(r.alerts.length, 3); assert.equal(seen[0], 'POST /oauth2/token');
  assert.ok(seen.every((x) => F.READ(x.split(' ')[0], x.split(' ')[1] + (/^GET/.test(x) ? '?' : ''))), seen.join(', '));
  await assert.rejects(F.readFalcon({ cloud: 'evil.example' }, {}, { request }), /cloud must be one of/);
  await assert.rejects(F.readFalcon({ cloud: 'us-1' }, { client_id: 'x', client_secret: 'y' }, { request: async () => ({ status: 401, json: {} }) }), /rejected the API client/);
});

async function world(t, o = {}) {
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  const calls = [];
  const request = async (url, q) => { calls.push(q.method + ' ' + url.replace(/^https:\/\/[^/]+/, '') + ' ' + (q.body || '')); if (/oauth2\/token/.test(url)) return { status: 201, json: { access_token: 'act-tok' } }; return { status: 202, json: { resources: [], errors: [] } }; };
  const X = F.createFalconManager(e.app, Object.assign({ request, now: () => NOW, read: async () => snap(), sealer: require('../engine/discovery/vault').createSealer({ keyFile: path.join(os.tmpdir(), 'falcon-key-' + process.pid + '-' + Math.random().toString(36).slice(2)), createKey: true, purpose: 'test' }) }, o));
  F.registerFalcon(e.app.srv, e.app, X, { noTimer: true });
  e.app.store.collection('assets').put({ id: 'gap1', name: 'NOSENSOR-SYN', type: 'laptop', status: 'in_use' });
  const call = (m, p, who, b) => e.req(m, p, Object.assign({ body: b }, who));
  return { e, X, call, calls };
}
const OP = { user: 'nora.syn', role: 'operator' }, OP2 = { user: 'omar.syn', role: 'operator' }, ADM = { user: 'syed.syn', role: 'admin' }, VW = { user: 'vera.syn', role: 'viewer' };
const RO = { cloud: 'eu-1', client_id: '0123456789abcdef0123456789abcdef', client_secret: 'Synthetic-READ-secret-0001' }, ACTC = { client_id: 'fedcba9876543210fedcba9876543210', client_secret: 'Synthetic-ACT-secret-0002' };

test('connection: admin only, validated, sealed, never shown or audited; then read; viewer data minimised', async (t) => {
  const w = await world(t);
  let r = await w.call('GET', '/falcon', VW); assert.equal(r.status, 200); assert.equal(r.json.connection, null); assert.match(r.json.insights[0], /not connected/);
  assert.equal((await w.call('POST', '/falcon/sync', OP)).status, 409, 'nothing to read yet');
  assert.equal((await w.call('PUT', '/falcon/connection', OP, RO)).status, 403);
  assert.equal((await w.call('PUT', '/falcon/connection', ADM, Object.assign({}, RO, { cloud: 'https://evil.example' }))).status, 400, 'only the four Falcon clouds');
  assert.equal((await w.call('PUT', '/falcon/connection', ADM, Object.assign({}, RO, { client_id: 'nope' }))).status, 400);
  assert.equal((await w.call('PUT', '/falcon/connection', { user: 'svc:deploy', role: 'admin' }, RO)).status, 403, 'a person sets it');
  assert.equal((await w.call('PUT', '/falcon/connection', ADM, RO)).json.connected, true);
  assert.equal((await w.call('POST', '/falcon/sync', VW)).status, 403);
  r = await w.call('POST', '/falcon/sync', OP); assert.equal(r.status, 200, r.text); assert.equal(r.json.hosts, 7);
  r = await w.call('GET', '/falcon', VW); assert.equal(r.json.kpis.hosts, 7); assert.equal(r.json.connection.cloud, 'eu-1'); assert.equal(r.json.kpis.coverage_gap, 1);
  assert.equal(r.json.alerts.find((a) => a.id === A1).user, undefined, 'a viewer sees no user names');
  assert.equal((await w.call('GET', '/falcon', OP)).json.alerts.find((a) => a.id === A1).user, 'nora.user');
  const all = JSON.stringify(r.json) + JSON.stringify(w.e.app.store.auditTail(500)) + JSON.stringify(w.e.app.store.collection('falcon_conn').all());
  assert.ok(!all.includes('Synthetic-READ-secret-0001'), 'the API secret is never shown, audited or stored in clear');
  const acts = w.e.app.store.auditTail(500).map((x) => x.action); assert.ok(acts.includes('falcon.connection.set') && acts.includes('falcon.sync'));
});

test('four-eyes actions: contain / lift / alert status; domain controllers refused; the separate action client sends exactly one call', async (t) => {
  const w = await world(t); await w.call('PUT', '/falcon/connection', ADM, RO); await w.call('POST', '/falcon/sync', OP);
  const P = (who, b) => w.call('POST', '/falcon/actions', who, b);
  assert.equal((await P(VW, { action: 'contain', target: D(1), reason: 'credential dumping (synthetic)' })).status, 403, 'a viewer does not propose');
  assert.equal((await P(OP, { action: 'rtr', target: D(1), reason: 'synthetic reason' })).status, 400, 'only the four actions');
  assert.equal((await P(OP, { action: 'contain', target: D(1) })).status, 400, 'a reason');
  assert.equal((await P(OP, { action: 'contain', target: 'x; rm -rf', reason: 'synthetic reason' })).status, 400);
  assert.equal((await P(OP, { action: 'contain', target: D(99), reason: 'synthetic reason' })).status, 400, 'unknown host');
  let r = await P(OP, { action: 'contain', target: D(6), reason: 'synthetic reason here' }); assert.equal(r.status, 409); assert.match(r.json.error, /domain controller/);
  assert.equal((await P(OP, { action: 'contain', target: D(2), reason: 'synthetic reason here' })).status, 409, 'already contained');
  assert.equal((await P(OP, { action: 'lift_containment', target: D(1), reason: 'synthetic reason here' })).status, 409, 'not contained');
  assert.equal((await P(OP, { action: 'alert_close', target: A3, reason: 'synthetic reason here' })).status, 409, 'already closed');
  r = await P(OP, { action: 'contain', target: D(1), reason: 'credential dumping on HOST-SYN-1 (synthetic)' }); assert.equal(r.status, 200, r.text); const id = r.json.id; assert.equal(r.json.risk, 'high');
  assert.equal((await P(OP2, { action: 'contain', target: D(1), reason: 'synthetic second one' })).status, 409, 'one waiting action per target');
  assert.equal((await w.call('POST', `/falcon/actions/${id}/decide`, OP2, { decision: 'approved' })).status, 403, 'an operator does not approve');
  assert.equal((await w.call('POST', `/falcon/actions/${id}/decide`, { user: 'NORA.SYN', role: 'admin' }, { decision: 'approved' })).status, 403, 'the proposer does not (any case)');
  assert.equal((await w.call('POST', `/falcon/actions/${id}/decide`, { user: 'ai:falcon-admin', role: 'admin' }, { decision: 'approved' })).status, 403, 'an AI identity does not');
  r = await w.call('POST', `/falcon/actions/${id}/decide`, ADM, { decision: 'approved' }); assert.equal(r.json.status, 'approved'); assert.match(r.json.note, /Falcon console/); assert.ok(!w.calls.length, 'nothing sent without the action client');
  assert.equal((await w.call('POST', `/falcon/actions/${id}/done`, OP2, { note: 'contained in the console' })).json.status, 'done');
  // the action client: admin only, a different client from the read-only one, sealed
  assert.equal((await w.call('PUT', '/falcon/action-login', OP, ACTC)).status, 403);
  assert.equal((await w.call('PUT', '/falcon/action-login', ADM, { client_id: RO.client_id, client_secret: 'Synthetic-ACT-secret-0003' })).status, 400, 'not the read-only client');
  assert.equal((await w.call('PUT', '/falcon/action-login', ADM, ACTC)).json.action_login, true);
  const a2 = (await P(OP, { action: 'alert_close', target: A1, reason: 'false positive: approved admin tool (synthetic)' })).json.id;
  assert.equal((await w.call('POST', `/falcon/actions/${a2}/decide`, ADM, { decision: 'rejected' })).status, 400, 'a reject needs a reason');
  r = await w.call('POST', `/falcon/actions/${a2}/decide`, ADM, { decision: 'approved', comment: 'ok' }); assert.equal(r.json.status, 'done', JSON.stringify(r.json));
  assert.deepEqual(w.calls.map((c) => c.split(' ').slice(0, 2).join(' ')), ['POST /oauth2/token', 'PATCH /alerts/entities/alerts/v3']);
  assert.match(w.calls[0], /client_id=fedcba/, 'the ACTION client, not the read-only one'); assert.match(w.calls[1], /"update_status","value":"closed"/);
  const a3 = (await P(OP, { action: 'lift_containment', target: D(2), reason: 'host re-imaged and clean (synthetic)' })).json.id;
  r = await w.call('POST', `/falcon/actions/${a3}/decide`, { user: 'omar.admin', role: 'admin' }, { decision: 'approved' }); assert.equal(r.json.status, 'done');
  assert.match(w.calls.at(-1), /^POST \/devices\/entities\/devices-actions\/v2\?action_name=lift_containment \{"ids":\["a{31}2"\]\}/);
  const all = JSON.stringify(w.e.app.store.auditTail(500)) + JSON.stringify(w.e.app.store.collection('falcon_action_login').all()) + JSON.stringify((await w.call('GET', '/falcon', ADM)).json);
  assert.ok(!all.includes('Synthetic-ACT-secret-0002'), 'the action secret is never shown, audited or stored in clear');
  const acts = w.e.app.store.auditTail(500).map((x) => x.action);
  for (const a of ['falcon.action.propose', 'falcon.action.approve', 'falcon.action.done', 'falcon.action_login.set', 'falcon.action.run']) assert.ok(acts.includes(a), a);
});

test('AI Endpoint Security Administrator: read-only tools, a proposal on the asker\'s behalf the asker cannot approve', async (t) => {
  const prompts = []; let script = [];
  class FakeAnthropic { constructor() { this.messages = { create: async (p) => { prompts.push(JSON.parse(JSON.stringify(p))); return script.shift(); } }; } }
  const w = await world(t, { sdk: FakeAnthropic, getKey: () => 'sk-ant-synthetic' }); await w.call('PUT', '/falcon/connection', ADM, RO); await w.call('POST', '/falcon/sync', OP);
  script = [{ stop_reason: 'tool_use', usage: {}, content: [{ type: 'tool_use', id: 'u1', name: 'alerts', input: { filter: 'critical' } }, { type: 'tool_use', id: 'u2', name: 'propose_action', input: { action: 'contain', target: D(1), reason: 'critical credential dumping not blocked (synthetic)' } },
    { type: 'tool_use', id: 'u3', name: 'propose_action', input: { action: 'contain', target: D(6), reason: 'contain the domain controller (synthetic)' } }] },
    { stop_reason: 'end_turn', usage: {}, content: [{ type: 'text', text: 'Credential dumping on HOST-SYN-1; containment proposed.' }] }];
  const r = await w.call('POST', '/falcon/ask', OP, { question: 'What is critical right now?' }); assert.equal(r.status, 200, r.text);
  assert.equal(r.json.proposed.length, 1); assert.match(prompts[0].system, /SECURITY RULES/); assert.match(JSON.stringify(prompts[1].messages), /<untrusted source=\\"tool:alerts/);
  assert.match(JSON.stringify(prompts[1].messages), /refused: .*domain controller/, 'the AI cannot propose containing a domain controller either');
  const a = w.e.app.store.collection('falcon_actions').get(r.json.proposed[0]); assert.equal(a.proposed_by, 'ai:falcon-admin'); assert.equal(a.on_behalf_of, 'nora.syn');
  assert.equal((await w.call('POST', `/falcon/actions/${a.id}/decide`, { user: 'nora.syn', role: 'admin' }, { decision: 'approved' })).status, 403, 'the asker does not approve the AI\'s proposal');
  assert.equal((await w.call('POST', '/falcon/ask', VW, { question: 'What is critical?' })).status, 403, 'a viewer does not ask');
  assert.equal((await w.call('POST', '/falcon/ask', OP, { question: 'x' })).status, 400, 'question validated');
});

test('presence: the sensor of the machines another page lists (Hyper-V, Servers…), from the last reading only; by short name else IP; validated', async (t) => {
  const w = await world(t), P = (b, who = VW) => w.call('POST', '/falcon/presence', who, b);
  let r = await P({ machines: [{ name: 'HOST-SYN-1' }] }); assert.equal(r.status, 200); assert.equal(r.json.connected, false); assert.equal(r.json.machines[0].state, 'not-connected');
  await w.call('PUT', '/falcon/connection', ADM, RO);
  r = await P({ machines: [{ name: 'HOST-SYN-1' }] }); assert.equal(r.json.machines[0].state, 'unknown', 'connected, not read yet: unknown, never "no sensor"');
  await w.call('POST', '/falcon/sync', OP); const before = w.calls.length;
  r = await P({ machines: [{ name: 'host-syn-1.corp.syn' }, { name: 'HOST-SYN-2' }, { name: 'HOST-SYN-3' }, { name: 'HOST-SYN-4' }, { name: 'whatever', ip: '10.9.0.7' }, { name: 'NOSENSOR-SYN', ip: '10.99.9.9' }, { name: 'HOST-SYN-5' }] });
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(r.json.machines.map((m) => m.state), ['protected', 'contained', 'stale', 'rfm', 'protected', 'none', 'protected'], 'FQDN to short name; contained; 12 days unseen; reduced functionality; by IP; none');
  assert.match(r.json.machines[2].why, /not seen for 12 day/); assert.equal(r.json.machines[4].hostname, 'LNX-SYN-07.corp.syn');
  assert.equal(w.calls.length, before, 'nothing fetched from Falcon: the last reading only');
  assert.equal((await P({})).status, 400, 'machines required');
  r = await P({ machines: ['HOST-SYN-1'] }); assert.equal(r.status, 400); assert.match(r.json.error, /machines\[0\] must be an object/);
  r = await P({ machines: [{ name: 'A', os: 'x' }] }); assert.equal(r.status, 400); assert.match(r.json.error, /machines\[0\]\.os is not a field/);
  r = await P({ machines: [{}] }); assert.equal(r.status, 400); assert.match(r.json.error, /name or ip is required/);
  r = await P({ machines: Array.from({ length: 1001 }, (_, i) => ({ name: 'H' + i })) }); assert.equal(r.status, 400);
  assert.equal((await w.e.req('POST', '/falcon/presence', { body: { machines: [{ name: 'A' }] }, user: '', role: '' })).status === 200, false, 'signed-in users only');
});

test('coverage and licences: computers with / without a sensor, people without EDR, sensors not in the inventory (added by an admin), duplicates, stale, licences bought vs in use', async (t) => {
  const w = await world(t); await w.call('PUT', '/falcon/connection', ADM, RO); await w.call('POST', '/falcon/sync', OP);
  const A = w.e.app.store.collection('assets');
  A.put({ id: 'own1', name: 'HOST-SYN-1', type: 'workstation', status: 'in_use', owner: 'sara.user' });
  A.put({ id: 'own2', name: 'LAPTOP-NOSENSOR-SYN', type: 'laptop', status: 'in_use', owner: 'sara.user' });
  A.put({ id: 'own3', name: 'HOST-SYN-2', type: 'workstation', status: 'in_use', owner: 'omar.user' });
  let v = (await w.call('GET', '/falcon', OP)).json, C = v.coverage;
  assert.equal(C.computers, 4, 'servers / VMs / workstations / laptops in use'); assert.equal(C.covered, 2); assert.equal(C.pct, 50);
  assert.deepEqual(C.users_without.map((p) => [p.user, p.without]), [['sara.user', ['LAPTOP-NOSENSOR-SYN']]], 'the person whose own computer has no sensor');
  assert.equal(C.users_without_count, 1); assert.ok(v.findings.some((f) => f.kind === 'users-without'));
  assert.ok(C.not_in_inventory.some((h) => h.hostname === 'DC-SYN-01') && C.not_in_inventory_count === 5, 'Falcon sensors IT Asset Management does not know: ' + C.not_in_inventory.map((h) => h.hostname));
  assert.deepEqual(C.unseen_30, [], 'HOST-SYN-3 is 12 days unseen: stale, not yet a licence to reclaim');
  assert.equal(C.licences.purchased, null); assert.equal(C.licences.in_use, 7);
  assert.equal((await w.call('GET', '/falcon', VW)).json.coverage.users_without, undefined, 'a viewer gets counts, not names');
  // licences: admin only, validated, audited; over-deployed said
  assert.equal((await w.call('PUT', '/falcon/licences', OP, { purchased: 5 })).status, 403);
  let r = await w.call('PUT', '/falcon/licences', ADM, { purchased: -1 }); assert.equal(r.status, 400);
  r = await w.call('PUT', '/falcon/licences', ADM, { purchased: 5, renewal: '2027-03-31' }); assert.equal(r.status, 200, r.text);
  C = (await w.call('GET', '/falcon', OP)).json.coverage; assert.equal(C.licences.over, 2); assert.equal(C.licences.renewal, '2027-03-31');
  assert.ok((await w.call('GET', '/falcon', OP)).json.findings.some((f) => f.kind === 'licences-over' && /7 sensors in use, 5 licences bought - 2 over/.test(f.title)));
  assert.ok(w.e.app.store.auditTail(50).some((x) => x.action === 'falcon.licences' && x.detail.purchased === 5 && x.detail.was === null));
  await w.call('PUT', '/falcon/licences', ADM, { purchased: 100 });
  C = (await w.call('GET', '/falcon', OP)).json.coverage; assert.equal(C.licences.unused, 93); assert.equal(C.licences.over, 0);
  // add the unknown sensors to the inventory: admin, validated, never twice, audited
  const dc = C.not_in_inventory.find((h) => h.hostname === 'DC-SYN-01').id;
  assert.equal((await w.call('POST', '/falcon/register', OP, { ids: [dc] })).status, 403, 'an operator cannot add assets');
  r = await w.call('POST', '/falcon/register', ADM, { ids: ['not-a-device'] }); assert.equal(r.status, 400); assert.match(r.json.error, /ids\[0\] is not a Falcon host id/);
  r = await w.call('POST', '/falcon/register', ADM, { ids: [dc, 'f'.repeat(32)] }); assert.equal(r.status, 200, r.text);
  assert.equal(r.json.added.length, 1); assert.equal(r.json.added[0].type, 'server', 'a domain controller is a server'); assert.match(r.json.skipped[0].why, /not in the last Falcon reading/);
  const made = A.get(r.json.added[0].asset_id); assert.equal(made.name, 'DC-SYN-01'); assert.equal(made.source, 'import'); assert.ok(made.lifecycle.some((e) => e.event === 'created'));
  r = await w.call('POST', '/falcon/register', ADM, { ids: [dc] }); assert.equal(r.json.added.length, 0); assert.match(r.json.skipped[0].why, /already in IT Asset Management/);
  assert.ok(w.e.app.store.auditTail(50).some((x) => x.action === 'falcon.register' && x.detail.added === 1));
  assert.equal((await w.call('GET', '/falcon', OP)).json.coverage.not_in_inventory_count, 4);
});

test('Falcon Data Protection: policies per platform and their classifications read (read-only, allow-listed); findings; no scope said, the rest read', async () => {
  const seen = [], S = snap();
  const DPP = { win: [{ id: 'dpw1', name: 'Personal data (synthetic)', is_enabled: true, precedence: 1, properties: { classifications: ['c1', 'c2'], enable_network_inspection: true } }, { id: 'dpw2', name: 'Empty (synthetic)', is_enabled: true, precedence: 2, properties: { classifications: [] } }],
    mac: [{ id: 'dpm1', name: 'Mac <b>x</b>', is_enabled: false, properties: { classifications: ['c1'] } }] };
  const CL = [{ id: 'c1', name: 'National ID (synthetic)', properties: { protection_mode: 'block', content_patterns: ['p1'] } }, { id: 'c2', name: 'Salaries (synthetic)', properties: { protection_mode: 'monitor', file_types: ['xlsx'] } }];
  let DP403 = false;
  const request = async (url, o) => { const p = url.replace(/^https:\/\/api\.eu-1\.crowdstrike\.com/, ''); seen.push(o.method + ' ' + p);
    if (p === '/oauth2/token') return { status: 201, json: { access_token: 'tok-syn' } };
    if (/^\/data-protection\//.test(p)) { if (DP403) return { status: 403, json: {} };
      assert.equal(o.method, 'GET', 'Data Protection is only read');
      const q = /platform_name=(win|mac)/.exec(p); if (/queries\/policies/.test(p)) return { status: 200, json: { resources: DPP[q[1]].map((x) => x.id) } };
      if (/entities\/policies/.test(p)) { const ids = [...p.matchAll(/ids=([^&]+)/g)].map((m) => m[1]); return { status: 200, json: { resources: [...DPP.win, ...DPP.mac].filter((x) => ids.includes(x.id)) } }; }
      if (/queries\/classifications/.test(p)) return { status: 200, json: { resources: CL.map((c) => c.id) } };
      if (/entities\/classifications/.test(p)) return { status: 200, json: { resources: CL } }; }
    if (/devices\/queries|alerts\/queries/.test(p)) return { status: 200, json: { resources: [] } };
    return { status: 200, json: { resources: [] } }; };
  const r = await F.readFalcon({ cloud: 'eu-1' }, { client_id: '0123456789abcdef0123456789abcdef', client_secret: 'Synthetic-secret-0001-abcdef' }, { request, now: NOW });
  assert.equal(r.dataProtection.policies.length, 3); assert.equal(r.dataProtection.classifications.length, 2);
  assert.ok(seen.some((x) => /queries\/policies\/v2\?platform_name=win/.test(x)) && seen.some((x) => /platform_name=mac/.test(x)), 'both platforms asked');
  assert.ok(seen.every((x) => F.READ(x.split(' ')[0], x.split(' ')[1])), 'every call on the read allow-list');
  assert.ok(!F.READ('DELETE', '/data-protection/entities/policies/v2?ids=x') && !F.READ('PATCH', '/data-protection/entities/policies/v2?ids=x') && !F.READ('POST', '/data-protection/entities/policies/v2?x=1'), 'never a change');
  const v = F.analyse({ snap: Object.assign({}, S, { dataProtection: r.dataProtection }), now: NOW, role: 'operator' }), D = v.data_protection;
  assert.equal(D.read, true); assert.equal(D.enabled, 2); assert.deepEqual(D.policies.map((p) => [p.platform, p.name, p.classifications.join('+')]), [['Mac', 'Mac <b>x</b>', 'National ID (synthetic)'], ['Windows', 'Personal data (synthetic)', 'National ID (synthetic)+Salaries (synthetic)'], ['Windows', 'Empty (synthetic)', '']]);
  const K = (k) => v.findings.filter((f) => f.kind === k);
  assert.equal(K('dp-empty').length, 1); assert.match(K('dp-empty')[0].title, /Empty \(synthetic\)/); assert.equal(K('dp-monitor').length, 1); assert.match(K('dp-monitor')[0].why, /Salaries/); assert.equal(K('dp-none').length + K('dp-disabled').length, 0);
  const none = F.analyse({ snap: Object.assign({}, S, { dataProtection: { policies: [], classifications: [] } }), now: NOW }); assert.equal(none.findings.filter((f) => f.kind === 'dp-none').length, 1);
  const off = F.analyse({ snap: Object.assign({}, S, { dataProtection: { policies: [{ id: 'x', name: 'Off', is_enabled: false, properties: { classifications: ['c1'] } }], classifications: CL } }), now: NOW }); assert.equal(off.findings.filter((f) => f.kind === 'dp-disabled').length, 1);
  // no "Data Protection: Read" scope: said, the reading of hosts / alerts / policies stands
  DP403 = true; const r2 = await F.readFalcon({ cloud: 'eu-1' }, { client_id: '0123456789abcdef0123456789abcdef', client_secret: 'Synthetic-secret-0001-abcdef' }, { request, now: NOW });
  assert.ok(Array.isArray(r2.hosts)); assert.match(r2.dataProtection.error, /HTTP 403/);
  const v2 = F.analyse({ snap: Object.assign({}, S, { dataProtection: r2.dataProtection }), now: NOW }); assert.equal(v2.data_protection.read, false); assert.equal(v2.data_protection.scope_missing, true);
  assert.match(v2.findings.find((f) => f.kind === 'dp-scope').fix, /Data Protection: Read/);
  assert.equal(F.analyse({ snap: null, now: NOW }).data_protection, null, 'not connected: nothing claimed');
});

// ---- performance audit (slow pages): what is stored, page size, one sync at a time, the cached view, the host cap ----
test('perf: the stored snapshot keeps only the fields the analysis reads; host pages are 1,000 (5,000 came back over the 16 MB cap)', async () => {
  const S = snap(), big = 'x'.repeat(5000), pages = [];
  const fat = S.hosts.map((h) => Object.assign({}, h, { bios_manufacturer: 'Synthetic', meta: { blob: big }, policies: [{ big }], device_policies: Object.assign({}, h.device_policies, { firewall: { big } }) }));
  const ids = Array.from({ length: 2500 }, (_, i) => D(1000 + i));
  const request = async (url, o) => { const p = url.replace(/^https:\/\/api\.eu-1\.crowdstrike\.com/, '');
    if (p === '/oauth2/token') return { status: 201, json: { access_token: 'tok-syn' } };
    if (/devices\/queries/.test(p)) return { status: 200, json: { resources: fat.map((h) => h.device_id).concat(ids), meta: { pagination: { total: fat.length + ids.length } } } };
    if (/devices\/entities/.test(p)) { const want = JSON.parse(o.body).ids; pages.push(want.length); return { status: 200, json: { resources: fat.filter((h) => want.includes(h.device_id)) } }; }
    if (/alerts\/queries/.test(p)) return { status: 200, json: { resources: S.alerts.map((a) => a.composite_id) } };
    if (/alerts\/entities/.test(p)) return { status: 200, json: { resources: S.alerts.map((a) => Object.assign({}, a, { raw_blob: big, parent_details: { big } })) } };
    if (/prevention/.test(p)) return { status: 200, json: { resources: S.prevention } }; if (/sensor-update/.test(p)) return { status: 200, json: { resources: S.sensorUpdate } };
    return { status: 404, json: {} }; };
  const r = await F.readFalcon({ cloud: 'eu-1' }, { client_id: '0123456789abcdef0123456789abcdef', client_secret: 'Synthetic-secret-0001-abcdef' }, { request, now: NOW });
  assert.ok(pages.length >= 3 && pages.every((n) => n <= 1000), 'host entity pages of at most 1,000: ' + pages);
  assert.equal(r.hosts.length, 7);
  const j = JSON.stringify(r.hosts) + JSON.stringify(r.alerts);
  assert.ok(!j.includes(big) && !j.includes('bios_manufacturer'), 'fields the analysis does not read are not stored');
  assert.deepEqual(r.hosts[0].device_policies, { prevention: { policy_id: 'p-std', applied: true }, sensor_update: { policy_id: 'u-std', applied: true } });
  const v = F.analyse({ snap: Object.assign({}, S, { hosts: r.hosts, alerts: r.alerts }), assets: ASSETS, now: NOW, role: 'operator' }), v0 = F.analyse({ snap: S, assets: ASSETS, now: NOW, role: 'operator' });
  assert.deepEqual(v.kpis, v0.kpis, 'the analysis of the slim snapshot is the same'); assert.deepEqual(v.findings, v0.findings);
  assert.equal(F.slimAlert({ description: 'd'.repeat(900), cmdline: 'c'.repeat(2000) }).cmdline.length, 600);
});

test('perf: one Falcon sync at a time - a tick or Read now during a sync shares it (and a person joining is audited)', async (t) => {
  let reads = 0, release; const gate = new Promise((r) => { release = r; });
  const w = await world(t, { read: async () => { reads++; await gate; return snap(); } });
  await w.call('PUT', '/falcon/connection', ADM, RO);
  const a = w.X.sync(), b = w.X.sync(), c = w.call('POST', '/falcon/sync', OP);
  await new Promise((r) => setTimeout(r, 30)); release();
  const [ra, rb, rc] = await Promise.all([a, b, c]);
  assert.equal(reads, 1, 'one read for three callers'); assert.equal(ra, rb); assert.equal(rc.status, 200, rc.text); assert.equal(rc.json.hosts, 7);
  const joined = w.e.app.store.auditTail(500).filter((x) => x.action === 'falcon.sync');
  assert.equal(joined.length, 1); assert.equal(joined[0].by, OP.user); assert.equal(joined[0].detail.joined, true);
  await w.X.sync(); assert.equal(reads, 2, 'after it ends the next sync reads again');
});

test('perf: GET /falcon reuses the analysis until a sync, a registration or a licence change; at most 5,000 hosts returned', async (t) => {
  let S = snap(); const w = await world(t, { read: async () => S });
  await w.call('PUT', '/falcon/connection', ADM, RO); await w.call('POST', '/falcon/sync', OP);
  const real = w.X, h1 = (await w.call('GET', '/falcon', OP)).json, v1 = real.view('operator'), v2 = real.view('operator');
  assert.equal(v1.hosts, v2.hosts, 'the same analysis is served again (not recomputed)'); assert.equal(h1.kpis.hosts, 7);
  assert.notEqual(real.view('viewer').alerts, v1.alerts, 'per role');
  S = Object.assign(snap(), { at: new Date(NOW + 60000).toISOString() }); S.hosts = S.hosts.slice(0, 5);
  await w.call('POST', '/falcon/sync', OP);
  assert.equal((await w.call('GET', '/falcon', OP)).json.kpis.hosts, 5, 'a sync drops the cached analysis');
  const before = real.view('operator');
  assert.equal((await w.call('PUT', '/falcon/licences', ADM, { purchased: 50 })).status, 200);
  const after = real.view('operator'); assert.notEqual(after.hosts, before.hosts, 'a licence change drops the cached analysis');
  assert.equal((await w.call('POST', '/falcon/register', ADM, { ids: [D(1)] })).status < 500, true);
  assert.notEqual(real.view('operator').hosts, after.hosts, 'an asset registration drops the cached analysis');
  // the host cap
  const many = Array.from({ length: 5200 }, (_, i) => Object.assign({}, snap().hosts[0], { device_id: D(10000 + i), hostname: 'BULK-SYN-' + i }));
  S = Object.assign(snap(), { at: new Date(NOW + 120000).toISOString(), hosts: many }); await w.call('POST', '/falcon/sync', OP);
  const r = await w.call('GET', '/falcon', VW);
  assert.equal(r.status, 200); assert.equal(r.json.hosts.length, F.HOSTS_MAX); assert.equal(r.json.hosts_total, 5200); assert.equal(r.json.hosts_truncated, true); assert.equal(r.json.kpis.hosts, 5200, 'the counts cover every host');
});
