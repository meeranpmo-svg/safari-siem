// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// FortiGate Administration - Policy & Objects (engine/netops/fgt-manage.js) over a SYNTHETIC FortiOS (a LAN FortiGate) and a
// SYNTHETIC FortiManager / standalone accessor: the objects normalised, where each is used, the policy lint; every field
// validated (400 naming the field), the safe-delete check; a plan's preview (FortiOS REST / FortiManager JSON-RPC) and its
// rollback; four-eyes (the proposer, the asker of an AI proposal, a service / AI identity refused), only the approver runs it,
// writing off by default, the object re-read and the plan refused when it changed, the read-back and the rollback; the write key
// sealed and never returned / logged; roles on every route and the audit record.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { createState } = require('../engine/soc/state');
const G = require('../engine/netops/fgt-manage');
const { fakeApi } = require('./soc-fakes');

const NOW = Date.parse('2026-12-02T09:00:00Z');
const XSS = '<img src=x onerror=alert(1)>';
const { fortios } = require('./fgt-manage-fixtures');
function setup(o = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fgtm-')), state = createState({ dir }), secrets = path.join(dir, 'secrets.json');
  const fos = fortios(o), logs = [];
  const config = { _paths: { secrets }, secrets: { netops: {} } };
  const inv = [{ id: 'fortigate601', name: 'primaryfirewall', vendor: 'fortigate', ip: '10.0.100.2', site: 'HQ' }];
  const netopsInstance = { inventory: { list: () => inv, get: (id) => inv.find((x) => x.id === id), credentials: () => ({ api: { token: 'ReadKeySynthetic0123456789', port: 8443 } }) },
    poller: { snapshot: () => ({ at: NOW - 60000, ok: true, sources: ['api'], errors: [], system: { cpu_pct: 10, mem_pct: 20 } }) } };
  const fmgCalls = [];
  const fmgApi = { fleet: () => ({ devices: [{ name: 'FGT-HQ-01', via: 'fmg', adom: 'Sites', package: 'HQ-pkg', ip: '10.0.1.1' }] }), directHasWriteKey: () => false, fmgWriteOn: () => true,
    deviceGet: async (name, p) => fos.getRaw('https://x' + p, { method: 'GET', headers: { Authorization: 'Bearer ReadKeySynthetic0123456789' } }).then((r) => r.json),
    fmgObjects: async (method, url, extra) => { fmgCalls.push({ method, url, extra }); return {}; }, directWrite: async () => { throw new Error('not in this test'); } };
  const log = { info: (m, x) => logs.push(JSON.stringify([m, x])), warn: (m, x) => logs.push(JSON.stringify([m, x])), error: (m, x) => logs.push(JSON.stringify([m, x])) };
  const deps = { state, config, log, now: () => NOW, fmgApi, netopsInstance, fgtHttp: { getRaw: fos.getRaw } };
  const api = fakeApi({ realRanks: true }); G.register(api, deps);
  const call = (m, u, role, user, b) => api.call(m, '/api/soc/netops/fortigate-admin/manage' + u, { role, user, body: b });
  return { api, call, fos, fmgCalls, logs, deps, dir, done: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

test('pure: objects normalised, where used, the lint (any-any, no-log, unused, shadowed), subnet and port validation', () => {
  const f = fortios(), O = G.normObjects({ policies: { results: f.db['firewall/policy'] }, hits: { results: [{ policyid: 1, hit_count: 5 }, { policyid: 3, hit_count: 0 }] }, addresses: f.db['firewall/address'], addrgrps: f.db['firewall/addrgrp'], services: f.db['firewall.service/custom'] });
  assert.equal(O.policies.length, 3); assert.deepEqual(O.policies[1].dstaddr, ['SERVERS']); assert.equal(O.policies[2].hits, 0);
  const W = G.whereUsed(O); assert.deepEqual(W['address:WEB-SRV'], [{ group: 'SERVERS' }], 'an address used through a group'); assert.equal(W['address:OLD-HOST'], undefined, 'unused');
  const L = G.lint(O, [{ name: 'wan1', role: 'wan' }]);
  assert.ok(L[1].flags.includes('any-any') && L[1].flags.includes('no-log')); assert.ok(L[3].flags.includes('unused')); assert.ok(L[3].flags.includes('shadowed') && L[3].shadowed_by === 1, 'policy 3 is covered by the any-any policy 1');
  assert.ok(L[2].flags.includes('no-inspection'), 'internet-facing accept without inspection');
  assert.equal(G.subnet('10.20.0.0/24', 'subnet'), '10.20.0.0 255.255.255.0'); assert.equal(G.subnet('10.20.0.5 255.255.255.255', 'subnet'), '10.20.0.5 255.255.255.255');
  assert.throws(() => G.subnet('10.20.0.5/24', 'subnet'), /host bits set - the network is 10\.20\.0\.0\/24/); assert.throws(() => G.subnet('999.1.1.1/8', 'subnet'), /subnet: an IPv4 subnet/);
  assert.equal(G.portrange('443  8000-8080', 'tcp'), '443 8000-8080'); assert.throws(() => G.portrange('8080-80', 'tcp'), /low to high/); assert.throws(() => G.portrange('443;rm', 'tcp'), /not a port or a range/);
});

test('plans: validation names the field, the safe-delete check, the preview and the rollback (FortiOS and FortiManager)', () => {
  const f = fortios(), O = G.normObjects({ policies: f.db['firewall/policy'], addresses: f.db['firewall/address'], addrgrps: f.db['firewall/addrgrp'], services: f.db['firewall.service/custom'], schedules: f.db['firewall.schedule/recurring'] });
  const lan = { via: 'lan', vdom: 'root' };
  assert.throws(() => G.plan(O, { type: 'policy-create', name: 'new', srcintf: ['internal'], dstintf: ['wan1'], srcaddr: ['NOPE'], dstaddr: ['all'], service: ['HTTPS'], action: 'accept' }, lan), /srcaddr: not an address or group on this FortiGate: NOPE/);
  assert.throws(() => G.plan(O, { type: 'policy-create', name: 'x"; rm', srcintf: ['internal'], dstintf: ['wan1'], srcaddr: ['all'], dstaddr: ['all'], service: ['HTTPS'], action: 'accept' }, lan), /name: letters, digits/);
  assert.throws(() => G.plan(O, { type: 'address-delete', name: 'WEB-SRV' }, lan), /in use - WEB-SRV is used by group SERVERS - remove it there first/, 'safe delete');
  assert.throws(() => G.plan(O, { type: 'address-delete', name: 'VENDOR-NET' }, lan), /used by policy 3 \(srcaddr\)/);
  assert.throws(() => G.plan(O, { type: 'policy-status', policyid: 2, status: 'enable' }, lan), /nothing to change/);
  const e = G.plan(O, { type: 'policy-edit', policyid: 3, logtraffic: 'utm', comments: 'reviewed' }, lan);
  assert.deepEqual(e.calls.fortios, [{ method: 'PUT', path: '/api/v2/cmdb/firewall/policy/3?vdom=root', body: { logtraffic: 'utm', comments: 'reviewed' } }], 'only the changed fields');
  assert.deepEqual(e.rollback.fortios[0].body, { logtraffic: 'all', comments: '' }, 'the rollback puts the previous values back');
  const d = G.plan(O, { type: 'address-delete', name: 'OLD-HOST' }, lan); assert.equal(d.calls.fortios[0].method, 'DELETE'); assert.equal(d.rollback.fortios[0].method, 'POST'); assert.equal(d.rollback.fortios[0].body.subnet, '10.9.9.9 255.255.255.255');
  const mv = G.plan(O, { type: 'policy-move', policyid: 3, where: 'before', target: 1 }, lan); assert.match(mv.calls.fortios[0].path, /policy\/3\?action=move&before=1&vdom=root$/); assert.match(mv.rollback.fortios[0].path, /policy\/3\?action=move&after=2/, 'moved back after its previous neighbour');
  const fm = G.plan(O, { type: 'address-create', name: 'NEW-NET', addr_type: 'ipmask', subnet: '10.30.0.0/16' }, { via: 'fmg', adom: 'Sites', package: 'HQ-pkg' });
  assert.deepEqual(fm.calls.fmg, [{ method: 'add', url: '/pm/config/adom/Sites/obj/firewall/address', data: { name: 'NEW-NET', type: 'ipmask', subnet: '10.30.0.0 255.255.0.0', comment: '' } }]);
  assert.equal(fm.rollback.fmg[0].method, 'delete');
  const fp = G.plan(O, { type: 'policy-status', policyid: 1, status: 'disable' }, { via: 'fmg', adom: 'Sites', package: 'HQ-pkg' }); assert.equal(fp.calls.fmg[0].url, '/pm/config/adom/Sites/pkg/HQ-pkg/firewall/policy/1');
  assert.throws(() => G.plan(O, { type: 'policy-status', policyid: 1, status: 'disable' }, { via: 'fmg', adom: 'Sites' }), /package: this FortiGate's policy package is not known/);
});

test('routes: roles, read, propose, four-eyes, writing off, the approver runs it, read back; the write key never returned or logged', async () => {
  const s = setup(); try {
    const id = 'lan:fortigate601';
    assert.equal((await s.call('GET', '/devices/' + id + '/objects', 'viewer', 'vera.syn')).status, 403, 'the rule base: analysts and above');
    assert.equal((await s.call('POST', '/devices/' + id + '/read', 'analyst', 'ana.syn', {})).status, 403, 'reading: operators');
    const rd = await s.call('POST', '/devices/' + id + '/read', 'operator', 'omar.syn', {}); assert.equal(rd.status, 200, JSON.stringify(rd.body));
    assert.equal(rd.body.policies.length, 3); assert.equal(rd.body.lint.any_any, 1); assert.ok(s.fos.calls.every((c) => c.path.startsWith('/api/v2/')) && s.fos.calls.every((c) => c.method === 'GET'), 'reading only GETs');
    assert.ok(rd.body.addresses.find((a) => a.name === 'OLD-HOST').used === 0); assert.deepEqual(rd.body.unused_objects.includes('OLD-HOST'), true);
    assert.ok(s.api.audits.some((a) => a.action === 'netops.fortigate.objects.read'));
    // validation at the boundary: undeclared fields dropped, a bad type 400 naming the field
    assert.equal((await s.call('POST', '/plans', 'operator', 'omar.syn', { device: id, type: 'address-create', reason: 'new web server for the portal', name: 'NEW', addr_type: 'ipmask', subnet: 'x' })).status, 400);
    assert.match((await s.call('POST', '/plans', 'operator', 'omar.syn', { device: id, type: 'drop-table', reason: 'x'.repeat(20) })).body.error, /type/);
    assert.equal((await s.call('POST', '/plans', 'analyst', 'ana.syn', { device: id, type: 'policy-status', policyid: 1, status: 'disable', reason: 'any-any rule found in review' })).status, 403, 'proposing: operators');
    const pr = await s.call('POST', '/plans', 'operator', 'omar.syn', { device: id, type: 'policy-status', policyid: 1, status: 'disable', reason: 'any-any rule found in the review', evil: 'x' });
    assert.equal(pr.status, 200, JSON.stringify(pr.body)); const pid = pr.body.id; assert.equal(pr.body.evil, undefined); assert.equal(pr.body.status, 'proposed');
    assert.deepEqual(pr.body.calls.fortios[0], { method: 'PUT', path: '/api/v2/cmdb/firewall/policy/1', body: { status: 'disable' } }); assert.deepEqual(pr.body.rollback.fortios[0].body, { status: 'enable' });
    // four-eyes
    assert.equal((await s.call('POST', '/plans/' + pid + '/decide', 'admin', 'omar.syn', { decision: 'approved' })).status, 403, 'the proposer does not approve');
    assert.equal((await s.call('POST', '/plans/' + pid + '/decide', 'admin', 'ai:security-admin', { decision: 'approved' })).status, 403, 'an AI identity never approves');
    assert.equal((await s.call('POST', '/plans/' + pid + '/decide', 'operator', 'nora.syn', { decision: 'approved' })).status, 403, 'an operator without the firewall approval scope does not approve');
    assert.equal((await s.call('POST', '/plans/' + pid + '/decide', 'admin', 'syed.syn', { decision: 'rejected' })).status, 400, 'a rejection says why');
    const ap = await s.call('POST', '/plans/' + pid + '/decide', 'admin', 'syed.syn', { decision: 'approved', comment: 'ok' }); assert.equal(ap.body.status, 'approved'); assert.equal(ap.body.decided_by, 'syed.syn');
    // only the approver runs it, and only with writing on and a write key
    assert.equal((await s.call('POST', '/plans/' + pid + '/run', 'operator', 'omar.syn', {})).status, 403, 'not the approver');
    assert.match((await s.call('POST', '/plans/' + pid + '/run', 'admin', 'syed.syn', {})).body.error, /writing is switched off/);
    assert.equal((await s.call('PUT', '/devices/' + id + '/write', 'operator', 'omar.syn', { enabled: true })).status, 403, 'write access: administrators');
    assert.match((await s.call('PUT', '/devices/' + id + '/write', 'admin', 'syed.syn', { key: 'short' })).body.error, /key: the FortiOS REST API key/);
    const wk = await s.call('PUT', '/devices/' + id + '/write', 'admin', 'syed.syn', { enabled: true });
    assert.equal(wk.body.on, true); assert.equal(wk.body.key, false);
    assert.match((await s.call('POST', '/plans/' + pid + '/run', 'admin', 'syed.syn', {})).body.error, /no write key yet/);
    const wk2 = await s.call('PUT', '/devices/' + id + '/write', 'admin', 'syed.syn', { key: 'WriteKeySynthetic0123456789' });
    assert.equal(wk2.body.ready, true); assert.ok(!JSON.stringify(wk2.body).includes('WriteKeySynthetic'), 'the key is never returned');
    assert.ok(!JSON.stringify((await s.call('GET', '/write', 'viewer', 'vera.syn')).body).includes('WriteKeySynthetic'));
    assert.ok(!s.logs.join(' ').includes('WriteKeySynthetic') && !s.logs.join(' ').includes('ReadKeySynthetic'), 'no key in a log line');
    assert.ok(s.api.audits.some((a) => a.action === 'netops.fortigate.write' && !JSON.stringify(a).includes('WriteKeySynthetic')));
    const rn = await s.call('POST', '/plans/' + pid + '/run', 'admin', 'syed.syn', {});
    assert.equal(rn.body.status, 'done', JSON.stringify(rn.body)); assert.equal(s.fos.db['firewall/policy'][0].status, 'disable');
    const w = s.fos.calls.filter((c) => c.method !== 'GET'); assert.equal(w.length, 1); assert.equal(w[0].key, 'WriteKeySynthetic0123456789', 'written with the WRITE key');
    assert.ok(s.fos.calls.filter((c) => c.method === 'GET').every((c) => c.key === 'ReadKeySynthetic0123456789'), 'read with the READ key');
    assert.ok(s.api.audits.some((a) => a.action === 'netops.fortigate.plan.run' && a.target === pid));
    assert.equal((await s.call('POST', '/plans/' + pid + '/run', 'admin', 'syed.syn', {})).status, 409, 'a done plan does not run again');
  } finally { s.done(); }
});

test('a plan on an object that changed since is refused; a read-back that does not show the change is rolled back; an AI proposal is approved by another person', async () => {
  const s = setup({ ignore: true }); try {
    const id = 'lan:fortigate601';
    await s.call('POST', '/devices/' + id + '/read', 'operator', 'omar.syn', {});
    await s.call('PUT', '/devices/' + id + '/write', 'admin', 'syed.syn', { enabled: true, key: 'WriteKeySynthetic0123456789' });
    // changed since proposed
    const p1 = (await s.call('POST', '/plans', 'operator', 'omar.syn', { device: id, type: 'policy-edit', policyid: 2, logtraffic: 'utm', reason: 'log the security events only' })).body;
    await s.call('POST', '/plans/' + p1.id + '/decide', 'admin', 'syed.syn', { decision: 'approved', comment: 'ok' });
    s.fos.db['firewall/policy'][1].comments = 'edited on the FortiGate meanwhile';
    const r1 = (await s.call('POST', '/plans/' + p1.id + '/run', 'admin', 'syed.syn', {})).body;
    assert.equal(r1.status, 'failed'); assert.match(r1.history.pop().what, /changed since the plan - propose it again/); assert.equal(s.fos.calls.filter((c) => c.method !== 'GET').length, 0, 'nothing written');
    // the FortiGate accepts the write but the read-back does not show it (ignore): rolled back
    await s.call('POST', '/devices/' + id + '/read', 'operator', 'omar.syn', {});
    const p2 = (await s.call('POST', '/plans', 'operator', 'omar.syn', { device: id, type: 'policy-edit', policyid: 3, logtraffic: 'utm', reason: 'log the security events only' })).body;
    await s.call('POST', '/plans/' + p2.id + '/decide', 'admin', 'syed.syn', { decision: 'approved', comment: 'ok' });
    const r2 = (await s.call('POST', '/plans/' + p2.id + '/run', 'admin', 'syed.syn', {})).body;
    assert.equal(r2.status, 'failed'); assert.equal(r2.rolled_back, true); assert.equal(s.fos.calls.filter((c) => c.method === 'PUT').length, 2, 'the change and the rollback');
    // an AI proposal on someone's behalf: that person does not approve it
    const M = s.deps.fgtManage, p3 = M.propose({ device: id, type: 'address-create', name: 'NEW-NET', addr_type: 'ipmask', subnet: '10.30.0.0/16', reason: 'proposed by the AI for the new site', requested_by: 'omar.syn' }, 'ai:security-admin');
    assert.throws(() => M.decide(p3.id, 'approved', { user: 'omar.syn', role: 'admin' }), /the AI proposed this at your request/);
    assert.equal(M.decide(p3.id, 'approved', { user: 'syed.syn', role: 'admin' }).status, 'approved');
  } finally { s.done(); }
});

test('a FortiManager-managed FortiGate: the plan is written into its ADOM / package through FortiManager, then the package install', async () => {
  const s = setup(); try {
    await s.call('POST', '/devices/FGT-HQ-01/read', 'operator', 'omar.syn', {});
    await s.call('PUT', '/devices/FGT-HQ-01/write', 'admin', 'syed.syn', { enabled: true });
    assert.match((await s.call('PUT', '/devices/FGT-HQ-01/write', 'admin', 'syed.syn', { key: 'WriteKeySynthetic0123456789' })).body.error, /written through FortiManager's write key/);
    const p = (await s.call('POST', '/plans', 'operator', 'omar.syn', { device: 'FGT-HQ-01', type: 'service-create', name: 'APP-9443', tcp: '9443', reason: 'the new application port' })).body;
    assert.equal(p.shown, 'fmg'); assert.equal(p.calls.fmg[0].url, '/pm/config/adom/Sites/obj/firewall/service/custom');
    await s.call('POST', '/plans/' + p.id + '/decide', 'admin', 'syed.syn', { decision: 'approved', comment: 'ok' });
    const r = (await s.call('POST', '/plans/' + p.id + '/run', 'admin', 'syed.syn', {})).body;
    assert.equal(r.status, 'done'); assert.equal(r.needs_install, true); assert.match(r.history.pop().what, /propose the package install/);
    assert.deepEqual(s.fmgCalls.map((c) => c.method + ' ' + c.url), ['add /pm/config/adom/Sites/obj/firewall/service/custom']);
  } finally { s.done(); }
});
