// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// CrowdStrike Falcon managed from one place (engine/falcon-manager.js) over SYNTHETIC Falcon answers and a SYNTHETIC asset register:
//   overview   every sensor and every computer without one in one list, worst first; one state per row with every flag kept; type
//              (server / workstation / laptop / VM), site and owner from IT Asset Management; the N-1 target; the filters (pure and
//              GET /falcon/fleet, validated); names only for operators, and that read audited; nothing invented before a read
//   waves      a RECORD (the platform installs nothing): operator only (the refused case), validated (400 naming the field), audited;
//              the next read marks each machine covered when its sensor appears, then the wave
//   maintain   N-2 or older with the sensor update policy, stale 30 days, duplicates, policies with protections / uninstall protection off;
//              reclaim marks verified by the next read; MANUAL four-eyes plans (the proposer, AI and service identities refused) verified
//              by the next read; Re-test: the read scopes present / missing, read calls only
//   read-only  the read and action allow-lists are exactly as before this work (a source pin and probes); every call any of the new
//              routes makes is a read
//   renewals   the licence renewal as a kind in the Renewal Autopilot and in Renewals & Expiry
//   brand      Safari's Kaspersky page opens CrowdStrike Falcon EDR (pageFor), another organisation keeps it
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path'), os = require('node:os'), crypto = require('node:crypto');
const { startApp } = require('./helpers');
const F = require('../engine/falcon-manager');

const NOW = Date.parse('2026-11-28T09:00:00Z'), H = 36e5, t = (h) => new Date(NOW - h * H).toISOString();
const D = (n) => String(n).padStart(32, 'e');
const host = (n, o = {}) => Object.assign({ device_id: D(n), hostname: 'PC-SYN-' + n, local_ip: '10.8.0.' + n, platform_name: 'Windows', os_version: 'Windows 11', product_type_desc: 'Workstation', agent_version: '7.18.18904.0', last_seen: t(1), status: 'normal', reduced_functionality_mode: 'no',
  device_policies: { prevention: { policy_id: 'p-std', applied: true }, sensor_update: { policy_id: 'u-n1', applied: true } } }, o);
const pol = (id, name, weak) => ({ id, name, enabled: true, platform_name: 'Windows', prevention_settings: [{ name: 'Malware', settings: [{ id: 'QuarantineOnWrite', name: 'Quarantine on write', type: 'toggle', value: { enabled: !weak } }] }] });
function snap(o = {}) {
  return { at: o.at || new Date(NOW).toISOString(),
    hosts: [host(1), host(2, { status: 'contained' }), host(3, { last_seen: t(24 * 40) }), host(4, { agent_version: '7.16.18605.0', device_policies: { prevention: { policy_id: 'p-std', applied: true }, sensor_update: { policy_id: 'u-pinned', applied: true } } }),
      host(5, { agent_version: '7.17.18700.0', reduced_functionality_mode: 'yes' }), host(6, { hostname: 'DC-SYN-01', product_type_desc: 'Domain Controller', device_policies: { prevention: { policy_id: 'p-weak', applied: false }, sensor_update: { policy_id: 'u-pinned', applied: true } } }),
      host(7, { hostname: 'VM-SYN-07', product_type_desc: 'Server', system_manufacturer: 'Microsoft Corporation', system_product_name: 'Virtual Machine' }), host(8, { hostname: 'LT-SYN-08', chassis_type_desc: 'Laptop' }),
      host(9, { hostname: 'PC-SYN-1', last_seen: t(24 * 45), agent_version: '7.15.1.0' }),   // the same computer twice: a reinstall
      host(10, { hostname: 'LNX-SYN-10', platform_name: 'Linux', os_version: 'Ubuntu 22.04', product_type_desc: 'Server', agent_version: '7.10.1.0' })].concat(o.extra || []),
    alerts: [{ composite_id: 'syn:ind:' + D(1) + ':c1', display_name: 'Credential dumping (synthetic)', severity: 90, severity_name: 'Critical', status: 'new', device: { device_id: D(1), hostname: 'PC-SYN-1' }, created_timestamp: t(3), user_name: 'nora.user' },
      { composite_id: 'syn:ind:' + D(8) + ':h1', display_name: 'Suspicious script (synthetic)', severity: 70, severity_name: 'High', status: 'new', device: { device_id: D(8), hostname: 'LT-SYN-08' }, created_timestamp: t(2) }],
    prevention: [pol('p-std', 'Workstations (synthetic)'), pol('p-weak', 'Servers relaxed (synthetic)', true)],
    sensorUpdate: o.sensorUpdate || [{ id: 'u-n1', name: 'N-1 auto (synthetic)', platform_name: 'Windows', enabled: true, settings: { build: 'n-1|tagged', uninstall_protection: 'ENABLED' } },
      { id: 'u-pinned', name: 'Pinned (synthetic)', platform_name: 'Windows', enabled: true, settings: { build: '17000|pinned', uninstall_protection: 'DISABLED' } }],
    dataProtection: { error: 'the Falcon API client may not read /data-protection/queries/policies/v2 (HTTP 403)', status: 424 } };
}
const ASSETS = [{ id: 'a1', name: 'PC-SYN-1', type: 'workstation', status: 'in_use', site: 'Head Office', owner: 'sara.user' }, { id: 'a7', name: 'VM-SYN-07', type: 'vm', status: 'in_use', site: 'Data Centre' },
  { id: 'g1', name: 'NOSENSOR-SYN-1', type: 'laptop', status: 'in_use', site: 'Project sites', owner: 'omar.user', os: 'Windows 11' }, { id: 'g2', name: 'NOSENSOR-SRV-2', type: 'server', status: 'in_use', site: 'Data Centre', os: 'Ubuntu 22.04' },
  { id: 'g3', name: 'OLD-SYN', type: 'workstation', status: 'retired' }, { id: 'g4', name: 'PRN-SYN', type: 'printer', status: 'in_use' }];

test('overview: every sensor and every computer without one, worst first; states, type, site, N-1 target; owners only for operators', () => {
  const v = F.analyse({ snap: snap(), assets: ASSETS, now: NOW, role: 'operator' }), R = v.fleet.rows, by = (n) => R.find((r) => r.hostname === n && (r.kind === 'asset' || r.id !== D(9)));
  assert.equal(R.length, 12, '10 sensors and 2 computers without one (retired and printers left out)');
  assert.deepEqual(R.filter((r) => r.kind === 'asset').map((r) => [r.hostname, r.state, r.type, r.site]).sort(), [['NOSENSOR-SRV-2', 'no sensor', 'server', 'Data Centre'], ['NOSENSOR-SYN-1', 'no sensor', 'laptop', 'Project sites']]);
  assert.equal(by('PC-SYN-1').state, 'protected'); assert.equal(by('PC-SYN-1').alerts.critical, 1);
  assert.equal(R[0].hostname, 'PC-SYN-1', 'an open critical alert puts a protected host first: ' + R.slice(0, 3).map((r) => r.hostname + ':' + r.worst));
  assert.ok(R.findIndex((r) => r.state === 'contained') < R.findIndex((r) => r.state === 'no sensor'), 'contained before no sensor');
  assert.ok(R.findIndex((r) => r.state === 'no sensor') < R.findIndex((r) => r.state === 'outdated'), 'no sensor before outdated');
  assert.equal(R.filter((r) => r.state === 'protected' && !r.alerts.critical && !r.alerts.high).every((r) => R.indexOf(r) > R.findIndex((x) => x.state === 'no policy')), true, 'protected and quiet last');
  assert.equal(by('PC-SYN-2').state, 'contained'); assert.equal(by('PC-SYN-3').state, 'stale'); assert.equal(by('PC-SYN-5').state, 'rfm');
  const p4 = by('PC-SYN-4'); assert.equal(p4.state, 'outdated'); assert.equal(p4.version_state, 'behind'); assert.equal(p4.target, '7.17', 'the target is N-1: one release behind the newest (7.18)');
  assert.equal(by('PC-SYN-5').version_state, 'on target', '7.17 is N-1');
  const dc = by('DC-SYN-01'); assert.equal(dc.state, 'no policy'); assert.equal(dc.dc, true); assert.equal(dc.type, 'server');
  assert.equal(by('VM-SYN-07').type, 'vm'); assert.equal(by('VM-SYN-07').site, 'Data Centre'); assert.equal(by('LT-SYN-08').type, 'laptop'); assert.equal(by('LNX-SYN-10').os_family, 'Linux');
  assert.equal(by('LNX-SYN-10').target, '7.10', 'one Linux release seen: it is the target');
  assert.equal(by('PC-SYN-1').owner, 'sara.user'); assert.equal(R.find((r) => r.hostname === 'NOSENSOR-SYN-1').owner, 'omar.user');
  assert.ok(F.analyse({ snap: snap(), assets: ASSETS, now: NOW, role: 'viewer' }).fleet.rows.every((r) => r.owner === undefined), 'a viewer gets no owner names');
  assert.deepEqual(v.fleet.filters.types, ['server', 'workstation', 'laptop', 'vm']); assert.ok(v.fleet.filters.sites.includes('Project sites')); assert.deepEqual(v.fleet.filters.os, ['Linux', 'Windows']);
  assert.equal(v.fleet.kpis.no_sensor, 2); assert.equal(v.fleet.kpis.by_state.contained, 1);
  assert.equal(F.analyse({ snap: null, assets: ASSETS, now: NOW }).fleet.rows.length, 0, 'before a read nothing is listed - never a guessed "no sensor"');
});

test('overview filters: site, type, OS, state (a flag, issues, offline), sensor version, prevention policy, search', () => {
  const R = F.analyse({ snap: snap(), assets: ASSETS, now: NOW, role: 'operator' }).fleet.rows, n = (f) => F.filterFleet(R, f).map((r) => r.hostname).sort();
  assert.deepEqual(n({ site: 'Data Centre' }), ['NOSENSOR-SRV-2', 'VM-SYN-07']);
  assert.deepEqual(n({ type: 'laptop' }), ['LT-SYN-08', 'NOSENSOR-SYN-1']);
  assert.deepEqual(n({ os: 'Linux' }), ['LNX-SYN-10', 'NOSENSOR-SRV-2']);
  assert.deepEqual(n({ state: 'no sensor' }), ['NOSENSOR-SRV-2', 'NOSENSOR-SYN-1']);
  assert.deepEqual(n({ state: 'stale' }), ['PC-SYN-1', 'PC-SYN-3'], 'the old record of PC-SYN-1 is stale too');
  assert.deepEqual(n({ state: 'outdated' }), ['PC-SYN-1', 'PC-SYN-4']);
  assert.ok(n({ state: 'issues' }).length === 8 && !n({ state: 'issues' }).includes('VM-SYN-07'), 'issues: anything not protected');
  assert.deepEqual(n({ state: 'offline' }), ['PC-SYN-1', 'PC-SYN-3'], 'offline: sensors not seen in 24 h, never the machines without one');
  assert.deepEqual(n({ version: '7.16' }), ['PC-SYN-4']); assert.deepEqual(n({ prevention: 'Servers relaxed (synthetic)' }), ['DC-SYN-01']);
  assert.deepEqual(n({ q: '10.8.0.7' }), ['VM-SYN-07']); assert.deepEqual(n({ site: 'Data Centre', state: 'no sensor' }), ['NOSENSOR-SRV-2']);
});

async function world(t, o = {}) {
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  const calls = []; let current = snap();
  const request = o.request || (async (url, q) => { calls.push(q.method + ' ' + url.replace(/^https:\/\/[^/]+/, '')); if (/oauth2\/token/.test(url)) return { status: 201, json: { access_token: 'tok-syn' } }; return { status: 200, json: { resources: [] } }; });
  const X = F.createFalconManager(e.app, { request, now: () => NOW, read: async () => current, sealer: require('../engine/discovery/vault').createSealer({ keyFile: path.join(os.tmpdir(), 'falcon-fleet-' + process.pid + '-' + Math.random().toString(36).slice(2)), createKey: true, purpose: 'test' }) });
  F.registerFalcon(e.app.srv, e.app, X, { noTimer: true });
  for (const a of ASSETS) e.app.store.collection('assets').put(a);
  const call = (m, p, who, b) => e.req(m, p, Object.assign({ body: b }, who));
  await call('PUT', '/falcon/connection', ADM, RO);
  return { e, X, call, calls, setSnap: (s) => { current = s; }, audits: () => e.app.store.auditTail(1000) };
}
const OP = { user: 'nora.syn', role: 'operator' }, OP2 = { user: 'omar.syn', role: 'operator' }, ADM = { user: 'syed.syn', role: 'admin' }, ADM2 = { user: 'fatima.syn', role: 'admin' }, VW = { user: 'vera.syn', role: 'viewer' };
const RO = { cloud: 'eu-1', client_id: '0123456789abcdef0123456789abcdef', client_secret: 'Synthetic-READ-secret-0001' };

test('GET /falcon and /falcon/fleet: owners for operators with an audit record (once per 10 minutes), none for viewers; filters validated', async (t) => {
  const w = await world(t); await w.call('POST', '/falcon/sync', OP);
  let r = await w.call('GET', '/falcon', VW); assert.equal(r.status, 200); assert.ok(r.json.fleet.rows.every((x) => x.owner === undefined)); assert.ok(!w.audits().some((a) => a.action === 'falcon.read.names'), 'a viewer read shows no names - nothing to audit');
  r = await w.call('GET', '/falcon', OP); assert.equal(r.json.fleet.rows.find((x) => x.hostname === 'NOSENSOR-SYN-1').owner, 'omar.user');
  const A = w.audits().filter((a) => a.action === 'falcon.read.names'); assert.equal(A.length, 1); assert.equal(A[0].by, 'nora.syn'); assert.equal(A[0].detail.owners, 3, 'PC-SYN-1 twice (a reinstall) and the machine without a sensor');
  await w.call('GET', '/falcon', OP); assert.equal(w.audits().filter((a) => a.action === 'falcon.read.names').length, 1, 'the repeat within 10 minutes is counted, not recorded again');
  r = await w.call('GET', '/falcon/fleet?state=no%20sensor&site=Data%20Centre', OP2); assert.equal(r.status, 200, r.text); assert.deepEqual(r.json.rows.map((x) => x.hostname), ['NOSENSOR-SRV-2']); assert.equal(r.json.rows[0].owner, '');
  assert.equal(w.audits().filter((a) => a.action === 'falcon.read.names' && a.by === 'omar.syn').length, 1, 'the filtered read by another operator is audited');
  r = await w.call('GET', '/falcon/fleet?state=pwned', VW); assert.equal(r.status, 400); assert.match(r.json.error, /^state must be one of/);
  r = await w.call('GET', '/falcon/fleet?version=7', VW); assert.equal(r.status, 400); assert.match(r.json.error, /version must be major\.minor/);
  r = await w.call('GET', '/falcon/fleet?type=laptop', VW); assert.deepEqual(r.json.rows.map((x) => x.hostname).sort(), ['LT-SYN-08', 'NOSENSOR-SYN-1']); assert.equal(r.json.rows[0].owner, undefined);
});

test('deployment waves: a record for operators (viewer refused), validated, audited; the next read marks machines covered when their sensor appears', async (t) => {
  const w = await world(t), W = (who, b) => w.call('POST', '/falcon/waves', who, b);
  const good = { name: 'Project sites laptops (synthetic)', route: 'gpo', responsible: 'omar.syn', assets: ['g1', 'g2'], due: '2026-12-15' };
  assert.equal((await W(OP, good)).status, 409, 'before a read nothing is known to be without a sensor');
  await w.call('POST', '/falcon/sync', OP);
  assert.equal((await W(VW, good)).status, 403, 'a viewer does not record a wave');
  assert.equal((await W({ user: 'svc:deploy', role: 'operator' }, good)).status, 403, 'a service identity does not either');
  for (const [b, field] of [[{ route: 'gpo', responsible: 'omar.syn', assets: ['g1'] }, /^name is required/], [Object.assign({}, good, { route: 'rtr' }), /^route must be one of/], [Object.assign({}, good, { responsible: undefined }), /^responsible is required/],
    [Object.assign({}, good, { responsible: 'omar<script>' }), /^responsible must be a user name/], [Object.assign({}, good, { responsible: 'ai:falcon-admin' }), /^responsible must be a user name|^responsible: a named person/],
    [Object.assign({}, good, { responsible: 'svc-deploy' }), /^responsible: a named person/], [Object.assign({}, good, { assets: undefined }), /^assets: pick the machines/],
    [Object.assign({}, good, { all_without: true }), /^assets: pick the machines/], [Object.assign({}, good, { due: '2026-01-01' }), /^due: 2026-01-01 is in the past/], [Object.assign({}, good, { due: '2026-13-01' }), /^due must be a date/],
    [Object.assign({}, good, { assets: ['a1'] }), /^assets\[0\]: a1 is not a computer without a Falcon sensor/], [Object.assign({}, good, { assets: ['../x'] }), /^assets\[0\] is not a valid id/]]) {
    const r = await W(OP, b); assert.equal(r.status, 400, JSON.stringify(b) + ' ' + r.text); assert.match(r.json.error, field);
  }
  let r = await W(OP, Object.assign({}, good, { cid: 'ffff', installer: 'x.exe' })); assert.equal(r.status, 200, r.text); const id = r.json.id;
  assert.equal(r.json.status, 'open'); assert.deepEqual(r.json.machines.map((m) => m.name), ['NOSENSOR-SYN-1', 'NOSENSOR-SRV-2']); assert.equal(r.json.cid, undefined, 'undeclared fields are dropped'); assert.equal(r.json.installer, undefined);
  const a = w.audits().find((x) => x.action === 'falcon.wave.create'); assert.equal(a.by, 'nora.syn'); assert.equal(a.detail.machines, 2); assert.equal(a.detail.responsible, 'omar.syn');
  assert.equal((await W(OP2, Object.assign({}, good, { assets: ['g1'] }))).status, 409, 'a machine is in one open wave');
  assert.equal((await W(OP2, { name: 'everything else', route: 'manual', responsible: 'omar.syn', all_without: true })).status, 409, 'nothing left without a wave');
  let v = (await w.call('GET', '/falcon', VW)).json; const wv = v.waves.find((x) => x.id === id);
  assert.equal(wv.covered, 0); assert.equal(wv.responsible, undefined, 'a viewer sees the wave, not who is responsible'); assert.equal(v.fleet.rows.find((x) => x.hostname === 'NOSENSOR-SYN-1').wave.id, id);
  assert.equal(w.calls.filter((c) => !/^GET |^POST \/oauth2\/token/.test(c)).length, 0, 'recording a wave sends nothing to Falcon');
  // one sensor appears (FQDN of a machine in the wave): covered at the next read; the other still pending
  w.setSnap(snap({ at: new Date(NOW + H).toISOString(), extra: [host(20, { hostname: 'nosensor-syn-1.corp.syn', first_seen: new Date(NOW + H / 2).toISOString() })] })); await w.call('POST', '/falcon/sync', OP);
  v = (await w.call('GET', '/falcon', OP)).json; let x = v.waves.find((y) => y.id === id);
  assert.equal(x.covered, 1); assert.equal(x.status, 'open'); assert.equal(x.machines.find((m) => m.name === 'NOSENSOR-SYN-1').sensor_id, D(20)); assert.equal(x.responsible, 'omar.syn');
  assert.ok(w.audits().some((y) => y.action === 'falcon.wave.covered' && y.by === 'system:falcon' && y.detail.newly === 1 && y.detail.remaining === 1));
  w.setSnap(snap({ at: new Date(NOW + 2 * H).toISOString(), extra: [host(20, { hostname: 'NOSENSOR-SYN-1' }), host(21, { hostname: 'NOSENSOR-SRV-2', platform_name: 'Linux' })] })); await w.call('POST', '/falcon/sync', OP);
  x = (await w.call('GET', '/falcon', OP)).json.waves.find((y) => y.id === id); assert.equal(x.status, 'covered'); assert.equal(x.covered, 2);
  assert.equal((await w.call('POST', `/falcon/waves/${id}/close`, OP, { note: 'done' })).status, 409, 'a covered wave is not closed again');
  // closing an open wave: operator, a note, audited
  w.setSnap(snap({ at: new Date(NOW + 3 * H).toISOString() })); await w.call('POST', '/falcon/sync', OP);
  const id2 = (await W(OP2, { name: 'Linux servers (synthetic)', route: 'manual', responsible: 'nora.syn', assets: ['g2'] })).json.id;
  assert.equal((await w.call('POST', `/falcon/waves/${id2}/close`, VW, { note: 'not needed' })).status, 403);
  assert.equal((await w.call('POST', `/falcon/waves/${id2}/close`, OP, {})).status, 400);
  r = await w.call('POST', `/falcon/waves/${id2}/close`, OP, { note: 'server retired (synthetic)' }); assert.equal(r.json.status, 'closed'); assert.ok(w.audits().some((y) => y.action === 'falcon.wave.close' && y.target === id2));
});

test('maintenance lists: N-2 or older with the sensor update policy, versions per platform, stale 30 days, duplicates, policies with protections off', () => {
  const M = F.analyse({ snap: snap(), assets: ASSETS, now: NOW, role: 'operator' }).maintain;
  const win = M.versions.platforms.find((p) => p.platform === 'Windows'); assert.equal(win.newest, '7.18'); assert.equal(win.target, '7.17');
  assert.deepEqual(win.versions.map((x) => [x.version, x.behind, x.hosts]), [['7.18', 0, 6], ['7.17', 1, 1], ['7.16', 2, 1], ['7.15', 3, 1]]);
  assert.deepEqual(M.versions.outdated.map((h) => [h.hostname, h.behind, h.policy.name, h.policy.build]), [['PC-SYN-1', 3, 'N-1 auto (synthetic)', 'n-1|tagged'], ['PC-SYN-4', 2, 'Pinned (synthetic)', '17000|pinned']]);
  assert.deepEqual(M.versions.policies.map((p) => [p.name, p.follows_target, p.outdated]), [['N-1 auto (synthetic)', true, 1], ['Pinned (synthetic)', false, 1]]);
  assert.deepEqual(M.stale30.map((h) => h.hostname).sort(), ['PC-SYN-1', 'PC-SYN-3'], 'not seen for 30 days: licences to reclaim');
  assert.deepEqual(M.duplicates.map((d) => [d.hostname, d.sensors, d.reclaim[0].id]), [['PC-SYN-1', 2, D(9)]], 'the older record of a reinstall');
  assert.deepEqual(M.policies_off.prevention.map((p) => [p.name, p.off]), [['Servers relaxed (synthetic)', ['Quarantine on write']]]);
  assert.deepEqual(M.policies_off.uninstall.map((p) => p.name), ['Pinned (synthetic)']);
  assert.ok(F.followsTarget('n-1|tagged') && F.followsTarget('n|tagged') && !F.followsTarget('17000|pinned') && !F.followsTarget('') && !F.followsTarget('n-2'));
});

test('manual plans (four-eyes): a person changes the policy in the Falcon console; the proposer, AI and service identities never approve; the next read verifies', async (t) => {
  const w = await world(t); await w.call('POST', '/falcon/sync', OP); const P = (who, b) => w.call('POST', '/falcon/plans', who, b);
  const n1 = { kind: 'sensor-update-n1', policy_id: 'u-pinned', reason: 'move the pinned hosts to N-1 (synthetic)' };
  assert.equal((await P(VW, n1)).status, 403, 'a viewer does not propose');
  assert.equal((await P({ user: 'ai:falcon-admin', role: 'operator' }, n1)).status, 403, 'an AI identity does not propose a plan');
  assert.equal((await P({ user: 'svc:automation', role: 'admin' }, n1)).status, 403, 'a service identity does not');
  let r = await P(OP, Object.assign({}, n1, { kind: 'uninstall-sensor' })); assert.equal(r.status, 400); assert.match(r.json.error, /^kind must be one of: sensor-update-n1, uninstall-protection, prevention-on$/);
  r = await P(OP, Object.assign({}, n1, { policy_id: 'p-std' })); assert.equal(r.status, 400); assert.match(r.json.error, /^policy_id: no sensor-update policy p-std/);
  r = await P(OP, Object.assign({}, n1, { reason: 'short' })); assert.equal(r.status, 400); assert.match(r.json.error, /^reason must be at least 10/);
  r = await P(OP, Object.assign({}, n1, { policy_id: 'u-n1' })); assert.equal(r.status, 409); assert.match(r.json.error, /already shows build n-1/);
  r = await P(OP, n1); assert.equal(r.status, 200, r.text); const id = r.json.id; assert.equal(r.json.status, 'proposed');
  assert.equal((await P(OP2, n1)).status, 409, 'one open plan per policy');
  const Dc = (who, b) => w.call('POST', `/falcon/plans/${id}/decide`, who, b);
  assert.equal((await Dc(OP2, { decision: 'approved' })).status, 403, 'an operator does not approve');
  assert.equal((await Dc({ user: 'NORA.SYN', role: 'admin' }, { decision: 'approved' })).status, 403, 'the proposer does not (any case)');
  assert.equal((await Dc({ user: 'ai:falcon-admin', role: 'admin' }, { decision: 'approved' })).status, 403, 'an AI identity does not');
  assert.equal((await Dc({ user: 'svc-approver', role: 'admin' }, { decision: 'approved' })).status, 403, 'a service identity does not');
  assert.equal((await Dc(ADM, { decision: 'rejected' })).status, 400, 'a reject needs a reason');
  assert.equal((await w.call('POST', `/falcon/plans/${id}/done`, OP, { note: 'changed' })).status, 409, 'not approved yet');
  r = await Dc(ADM, { decision: 'approved', comment: 'ok for the change window' }); assert.equal(r.json.status, 'approved'); assert.match(r.json.note, /Falcon console/);
  assert.equal((await w.call('POST', `/falcon/plans/${id}/done`, VW, { note: 'changed' })).status, 403);
  r = await w.call('POST', `/falcon/plans/${id}/done`, OP2, { note: 'set the policy to n-1 in the console (synthetic)' }); assert.equal(r.json.status, 'done');
  // the next read still shows the pinned build: not verified; then the console change shows: verified by the read
  w.setSnap(snap({ at: new Date(NOW + H).toISOString() })); await w.call('POST', '/falcon/sync', OP);
  let p = (await w.call('GET', '/falcon', OP)).json.plans.find((x) => x.id === id); assert.equal(p.status, 'done'); assert.equal(p.check.ok, false); assert.match(p.check.why, /17000\|pinned/);
  w.setSnap(snap({ at: new Date(NOW + 2 * H).toISOString(), sensorUpdate: [snap().sensorUpdate[0], Object.assign({}, snap().sensorUpdate[1], { settings: { build: 'n-1|tagged', uninstall_protection: 'DISABLED' } })] })); await w.call('POST', '/falcon/sync', OP);
  p = (await w.call('GET', '/falcon', OP)).json.plans.find((x) => x.id === id); assert.equal(p.status, 'verified'); assert.equal(p.proposed_by, 'nora.syn');
  assert.equal((await w.call('GET', '/falcon', VW)).json.plans.find((x) => x.id === id).proposed_by, undefined, 'a viewer sees the plan, not the names');
  const acts = w.audits().map((x) => x.action); for (const a of ['falcon.plan.propose', 'falcon.plan.approve', 'falcon.plan.done', 'falcon.plan.verified']) assert.ok(acts.includes(a), a);
  assert.equal(w.audits().find((x) => x.action === 'falcon.plan.verified').by, 'system:falcon');
  // uninstall protection and prevention protections: the same record; the reject path
  const u = (await P(OP, { kind: 'uninstall-protection', policy_id: 'u-pinned', reason: 'anyone with local admin can remove the sensor (synthetic)' })).json;
  r = await w.call('POST', `/falcon/plans/${u.id}/decide`, ADM2, { decision: 'rejected', comment: 'needs a maintenance token plan first' }); assert.equal(r.json.status, 'rejected');
  assert.equal((await P(OP, { kind: 'prevention-on', policy_id: 'p-weak', reason: 'quarantine on write is off on the servers (synthetic)' })).status, 200);
  assert.equal(w.calls.filter((c) => !/^GET |^POST \/oauth2\/token|^POST \/(devices|alerts)\/entities\/(devices|alerts)\/v2/.test(c)).length, 0, 'nothing but reads reached Falcon: ' + w.calls.join(', '));
});

test('licences to reclaim: an operator marks stale / duplicate records hidden in the console; validated, audited; the next read verifies', async (t) => {
  const w = await world(t); await w.call('POST', '/falcon/sync', OP); const R = (who, b) => w.call('POST', '/falcon/reclaim', who, b);
  assert.equal((await R(VW, { ids: [D(3)], note: 'hidden' })).status, 403);
  let r = await R(OP, { ids: [D(1)], note: 'hidden' }); assert.equal(r.status, 400); assert.match(r.json.error, /^ids\[0\]: not a stale \(30 days\) or duplicate/, 'a healthy host is not reclaimed');
  r = await R(OP, { ids: ['x'], note: 'hidden' }); assert.equal(r.status, 400); assert.match(r.json.error, /^ids\[0\] is not a Falcon host id/);
  r = await R(OP, { ids: [D(3)] }); assert.equal(r.status, 400); assert.match(r.json.error, /^note is required/);
  r = await R(OP, { ids: [D(3), D(9)], note: 'hidden in Host management (synthetic)' }); assert.equal(r.status, 200, r.text); assert.equal(r.json.marked, 2);
  assert.ok(w.audits().some((x) => x.action === 'falcon.reclaim.mark' && x.detail.records === 2));
  let M = (await w.call('GET', '/falcon', OP)).json.maintain; assert.equal(M.stale30.find((h) => h.id === D(3)).mark.verified_at, null); assert.equal(M.duplicates[0].reclaim[0].mark.by, 'nora.syn');
  assert.equal((await w.call('GET', '/falcon', VW)).json.maintain.duplicates[0].reclaim[0].mark.by, undefined);
  const s2 = snap({ at: new Date(NOW + H).toISOString() }); s2.hosts = s2.hosts.filter((h) => h.device_id !== D(9)); w.setSnap(s2); await w.call('POST', '/falcon/sync', OP);
  M = (await w.call('GET', '/falcon', OP)).json.maintain; assert.equal(M.reclaimed, 1, 'the hidden duplicate is gone at the next read: verified'); assert.ok(M.stale30.find((h) => h.id === D(3)).mark.verified_at === null, 'still listed: not verified');
  assert.ok(w.audits().some((x) => x.action === 'falcon.reclaim.verified' && x.by === 'system:falcon'));
});

test('Re-test: which read scopes the API client has, with the read-only client and read calls only; audited', async (t) => {
  const seen = [];
  const request = async (url, q) => { const p = url.replace(/^https:\/\/[^/]+/, ''); seen.push(q.method + ' ' + p); if (/oauth2/.test(p)) return { status: 201, json: { access_token: 'tok' } };
    if (/^\/alerts\/|^\/data-protection\//.test(p)) return { status: 403, json: {} }; return { status: 200, json: { resources: [] } }; };
  const w = await world(t, { request });
  assert.equal((await w.call('POST', '/falcon/test', VW)).status, 403);
  const r = await w.call('POST', '/falcon/test', OP); assert.equal(r.status, 200, r.text);
  assert.deepEqual(r.json.scopes.map((x) => [x.scope, x.ok]), [['Hosts: Read', true], ['Alerts: Read', false], ['Prevention policies: Read', true], ['Sensor update policies: Read', true], ['Data Protection: Read', false]]);
  assert.equal(r.json.ok, false, 'Alerts: Read is required');
  assert.ok(seen.every((c) => F.READ(c.split(' ')[0], c.split(' ')[1])), 'every call is on the read allow-list: ' + seen.join(', '));
  const a = w.audits().find((x) => x.action === 'falcon.test'); assert.deepEqual(a.detail.missing, ['Alerts: Read', 'Data Protection: Read']); assert.ok(!JSON.stringify(a).includes('Synthetic-READ-secret'), 'never the secret');
  const v = (await w.call('GET', '/falcon', VW)).json; assert.equal(v.connection.scopes.from, 'test'); assert.equal(v.connection.scopes.scopes[1].ok, false);
  const bad = await w.call('POST', '/falcon/test', OP, { scope: 'hosts:write' }); assert.equal(bad.status, 200, 'an undeclared field is dropped, never used');
});

test('read-only: the read and action allow-lists are exactly as before (no RTR, uninstall, policy change, host hiding or new write scope)', () => {
  const pin = crypto.createHash('sha256').update(F.READ.toString() + '\n' + F.ACT.toString()).digest('hex');
  assert.equal(pin, '6f5f61aea37c6ad01c91b1b4013e2a718129d369aba2ea63263f539a483721c0', 'READ / ACT changed: only a reviewed read GET may be added, never a write');
  const writes = [['POST', '/real-time-response/entities/sessions/v1'], ['POST', '/real-time-response/combined/batch-command/v1'], ['POST', '/devices/entities/devices-actions/v2?action_name=hide_host'], ['POST', '/devices/entities/devices-actions/v2?action_name=unhide_host'],
    ['POST', '/policy/entities/sensor-update/v2'], ['PATCH', '/policy/entities/sensor-update/v2'], ['POST', '/policy/entities/sensor-update-actions/v1?action_name=add-host-group'], ['PATCH', '/policy/entities/prevention/v1'], ['POST', '/policy/entities/prevention-actions/v1?action_name=enable'],
    ['GET', '/sensors/queries/installers/v1?filter=platform:"windows"'], ['GET', '/sensors/entities/download-installer/v1?id=x'], ['GET', '/policy/combined/reveal-uninstall-token/v1'], ['POST', '/policy/combined/reveal-uninstall-token/v1'], ['POST', '/devices/entities/host-group-actions/v1?action_name=add-hosts'], ['DELETE', '/devices/entities/devices/v2']];
  for (const [m, p] of writes) { assert.ok(!F.READ(m, p), 'read refuses ' + m + ' ' + p); assert.ok(!F.ACT(m, p), 'act refuses ' + m + ' ' + p); }
});

test('the licence renewal: a CrowdStrike Falcon kind in the Renewal Autopilot (a second person verifies, the date carried back) and in Renewals & Expiry', async (t) => {
  const w = await world(t); const { createRenewals } = require('../engine/renewals'), { createExpiryHub } = require('../engine/expiry-hub');
  const RN = createRenewals(w.e.app, { now: () => NOW, noTimer: true, fetch: async () => ({ status: 404, json: null }) }); RN.addKind('falcon', w.X.renewalProvider); w.e.app.addons = w.e.app.addons || {}; w.e.app.addons.falcon = w.X;
  assert.deepEqual(w.X.renewalProvider.items(), [], 'no renewal date set: nothing listed (never a guessed date)');
  await w.call('PUT', '/falcon/licences', ADM, { purchased: 120, renewal: '2026-12-20' });
  assert.deepEqual(w.X.renewalProvider.items().map((x) => [x.id, x.expires, x.auto_verify]), [['falcon-licences', '2026-12-20', false]]);
  const ex = await createExpiryHub(w.e.app, { now: () => NOW }).view('operator'), it = ex.items.find((x) => x.kind === 'falcon');
  assert.ok(it && it.kind_label === 'CrowdStrike Falcon licences' && it.expires === '2026-12-20' && /crowdstrike\.html/.test(it.href), JSON.stringify(it));
  w.X.renewalProvider.onVerified('falcon-licences', '2027-12-20', ADM2);
  assert.equal(w.e.app.store.collection('falcon_licences').get('falcon').renewal, '2027-12-20'); assert.ok(w.audits().some((x) => x.action === 'falcon.licences.renewed' && x.detail.to === '2027-12-20'));
  assert.ok(RN.view && typeof RN.view === 'function');
});

test('brand: Safari\'s Kaspersky page opens CrowdStrike Falcon EDR; an organisation that keeps Kaspersky keeps its page', () => {
  const B = require('../engine/brand');
  assert.ok(B.pages_off.includes('ai-ksc-engineer'), 'the Kaspersky engineer page is off for this organisation');
  assert.equal(B.pageFor('ai-ksc-engineer.html'), 'crowdstrike.html'); assert.equal(B.pageFor('ai-ksc-engineer.html#hosts'), 'crowdstrike.html#hosts');
  assert.equal(B.pageFor('ai-ksc-engineer.html', { pages_off: [], pages_alt: { 'ai-ksc-engineer': 'crowdstrike' } }), 'ai-ksc-engineer.html', 'Kaspersky on: its page stays');
  assert.equal(B.pageFor('ai-ksc-engineer.html', { pages_off: ['ai-ksc-engineer', 'crowdstrike'], pages_alt: { 'ai-ksc-engineer': 'crowdstrike' } }), 'ai-ksc-engineer.html', 'an alternative that is itself off is never used');
});
