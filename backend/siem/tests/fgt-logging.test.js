// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// FortiGate Traffic Logging (engine/netops/fgt-logging.js) over a SYNTHETIC FortiGate read (rules, address and service objects with
// groups, ranges and an FQDN, log settings) and SYNTHETIC SIEM counts: each accept rule's logging (all / security events only / none),
// the rules that carry traffic to the watched domain controllers (taken from LDAPS Clients) on LDAP ports, "may carry" when an object
// cannot be resolved, where logs are sent and what arrived; a standalone FortiGate; four-eyes proposals through FortiManager;
// settings validation; roles and the audit.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { createState } = require('../engine/soc/state');
const FL = require('../engine/netops/fgt-logging');
const { fakeApi } = require('./soc-fakes');

const NOW = Date.parse('2026-11-28T09:00:00Z');
const POL = (id, dst, svc, log, extra) => Object.assign({ policyid: id, name: 'rule-' + id, status: 'enable', action: 'accept', srcintf: [{ name: 'lan' }], dstintf: [{ name: 'dmz' }], srcaddr: [{ name: 'all' }], dstaddr: dst.map((n) => ({ name: n })), service: svc.map((n) => ({ name: n })), logtraffic: log }, extra || {});
const HQ = { dev: { name: 'FGT-HQ-SYN', serial: 'FGSYN0001', model: 'FG-200F', adom: 'root', package: 'HQ-PKG', via: 'fortimanager' }, unread: {}, sections: {
  address: [{ name: 'DC-01', type: 'ipmask', subnet: '10.9.1.10 255.255.255.255' }, { name: 'DC-02', type: 'iprange', 'start-ip': '10.9.1.11', 'end-ip': '10.9.1.11' }, { name: 'Servers', type: 'ipmask', subnet: '10.9.1.0 255.255.255.0' }, { name: 'web-fqdn', type: 'fqdn', fqdn: 'portal.safari.syn' }],
  addrgrp: [{ name: 'DCs', member: [{ name: 'DC-01' }, { name: 'DC-02' }] }],
  service: [{ name: 'LDAPS', 'tcp-portrange': '636' }, { name: 'HTTPS', 'tcp-portrange': '443' }, { name: 'Kerberos', 'tcp-portrange': '88', 'udp-portrange': '88' }],
  service_group: [{ name: 'AD-Services', member: [{ name: 'LDAPS' }, { name: 'Kerberos' }] }],
  policies: [POL(1, ['DCs'], ['LDAPS'], 'utm'), POL(2, ['all'], ['ALL'], 'all'), POL(3, ['Servers'], ['HTTPS'], ''), POL(4, ['web-fqdn'], ['LDAPS'], 'utm'),
    POL(5, ['DCs'], ['LDAPS'], 'utm', { status: 'disable' }), POL(6, ['DCs'], ['ALL'], 'disable', { action: 'deny' }), POL(7, ['DCs'], ['AD-Services'], 'disable')],
  faz: { status: 'enable', server: '10.9.5.5' }, syslog: { status: 'disable' }, log_setting: {} } };
const BR = { dev: { name: 'FGT-BR-SYN', serial: 'FGSYN0002', model: 'FG-60F', via: 'direct' }, unread: {}, sections: { address: [], addrgrp: [], service: [], service_group: [], policies: [POL(10, ['all'], ['ALL'], 'all')], faz: { status: 'disable' }, syslog: { status: 'enable', server: '10.9.0.49' } } };
const NOREAD = { dev: { name: 'FGT-LAB-SYN', via: 'fortimanager' }, unread: { policies: 'timeout' }, sections: {} };

async function setup({ fmg, search, dcs } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fgtlog-')), state = await createState({ dir });
  if (dcs !== false) state.collection('ldaps_clients').put({ id: 'settings', v: { dcs: [{ name: 'dc01.safari.syn', ip: '10.9.1.10' }, { name: 'dc02.safari.syn', ip: '10.9.1.11' }], days: 14 } });
  const proposed = [];
  const F = fmg === null ? null : fmg || { status: () => ({ enabled: true }), fleet: () => ({ devices: [{ name: 'FGT-HQ-SYN', site: 'Head office (synthetic)', package: 'HQ-PKG' }] }), readAudit: async () => [HQ, BR, NOREAD],
    propose: (p, by) => { assert.equal(p.type, 'policy-edit'); assert.equal(p.op, 'log-all'); const c = { id: 'CHG-' + (proposed.length + 1), title: 'Log all traffic of the rule ' + p.policyid + ' on ' + p.devices[0], status: 'proposed', p, by }; proposed.push(c); return c; } };
  const S = search || { top: async (o) => ({ values: /fields\.type:traffic/.test(o.q) ? [{ v: 'FGT-HQ-SYN', n: 120 }] : [{ v: 'FGT-HQ-SYN', n: 500 }, { v: 'FGT-LAB-SYN', n: 30 }] }) };
  const api = fakeApi({ realRanks: true }), deps = { state, log: { info() {}, warn() {}, error() {} }, now: () => NOW, fmgApi: F, search: S };
  FL.register(api, deps); return { api, proposed, state };
}
const call = (api, m, p, who, body) => api.call(m, '/api/soc/netops/fgt-logging' + p, Object.assign({ body }, who));
const AD = { role: 'admin', user: 'syed.syn' }, OP = { role: 'operator', user: 'nora.syn' }, AN = { role: 'analyst', user: 'ana.syn' }, VW = { role: 'viewer', user: 'vera.syn' };

test('each accept rule\'s logging; rules carrying traffic to the domain controllers on LDAP ports; "may carry" when an object cannot be resolved', async () => {
  const { api } = await setup();
  assert.equal((await call(api, 'GET', '', VW)).status, 403);
  assert.equal((await call(api, 'POST', '/check', AN)).status, 403);
  const r = await call(api, 'POST', '/check', OP); assert.equal(r.status, 200, JSON.stringify(r.body));
  const hq = r.body.devices.find((d) => d.name === 'FGT-HQ-SYN'), R = Object.fromEntries(hq.rules.map((x) => [x.id, x]));
  assert.deepEqual(Object.keys(R).map(Number).sort((a, b) => a - b), [1, 2, 3, 4, 7], 'enabled accept rules only');
  assert.equal(R[1].watched, 'yes'); assert.deepEqual(R[1].watches, ['dc01.safari.syn (10.9.1.10)', 'dc02.safari.syn (10.9.1.11)']); assert.equal(R[1].log, 'utm'); assert.equal(R[1].log_label, 'security events only');
  assert.equal(R[2].watched, 'yes'); assert.equal(R[2].log, 'all');
  assert.equal(R[3].watched, 'no', 'the DCs\' subnet but HTTPS only'); assert.equal(R[3].log, 'utm', 'not set = the FortiOS default');
  assert.equal(R[4].watched, 'maybe', 'an FQDN object cannot be resolved'); assert.equal(R[4].unresolved, true);
  assert.equal(R[7].watched, 'yes', 'through a service group'); assert.equal(R[7].log, 'none');
  assert.deepEqual(hq.rules.slice(0, 2).map((x) => x.id), [7, 1], 'watched rules that log least first');
  assert.equal(hq.state, 'bad'); assert.deepEqual(hq.kpis, { accept: 5, all: 1, utm: 3, none: 1, watched: 4, watched_bad: 3 });
  const F = hq.findings.map((f) => f.id); assert.ok(F.includes('LOG-WATCH') && F.includes('LOG-NONE') && F.includes('LOG-UTM') && F.includes('LOG-FAZ'));
  assert.match(hq.findings.find((f) => f.policy === 1).text, /Rule 1 "rule-1" carries traffic to dc01.*logs security events only/);
  assert.match(hq.fix, /edit 7\n        set logtraffic all/); assert.equal(hq.arrived.traffic, 120); assert.equal(hq.arrived.other, 380);
  assert.equal(hq.site, 'Head office (synthetic)');
  const br = r.body.devices.find((d) => d.name === 'FGT-BR-SYN'); assert.equal(br.via, 'direct'); assert.ok(br.findings.some((f) => f.id === 'LOG-NOTHING'), 'nothing arrived from the branch'); assert.equal(br.dest[0].kind, 'syslog');
  const lab = r.body.devices.find((d) => d.name === 'FGT-LAB-SYN'); assert.equal(lab.state, 'unknown'); assert.ok(lab.findings.some((f) => f.id === 'LOG-READ' && /nothing here is a pass/.test(f.text))); assert.ok(lab.findings.some((f) => f.id === 'LOG-NOTRAFFIC'));
  assert.equal(r.body.kpis.watched_bad, 3); assert.equal(r.body.kpis.traffic_arriving, 1); assert.equal(r.body.kpis.nothing_arriving, 1);
  assert.deepEqual(r.body.watch_resolved, ['dc01.safari.syn (10.9.1.10)', 'dc02.safari.syn (10.9.1.11)'], 'the DCs come from LDAPS Clients');
  const a = api.audits.filter((x) => x.action === 'netops.fgt_logging.check').pop(); assert.equal(a.detail.watched_bad, 3);
  assert.equal((await call(api, 'GET', '', AN)).body.devices.length, 3, 'the last check is kept');
});

test('a fix is a four-eyes FortiManager proposal per rule; a standalone FortiGate gets the commands; validation', async () => {
  const { api, proposed } = await setup();
  let r = await call(api, 'POST', '/propose', OP, { device: 'FGT-HQ-SYN', policyids: [1], reason: 'LDAPS to the DCs must reach the SIEM (synthetic)' }); assert.equal(r.status, 409, 'nothing checked yet'); assert.match(r.body.error, /Check now/);
  await call(api, 'POST', '/check', OP);
  assert.equal((await call(api, 'POST', '/propose', AN, { device: 'FGT-HQ-SYN', policyids: [1], reason: 'x'.repeat(12) })).status, 403);
  for (const [b, re, code] of [[{ device: 'FGT-HQ-SYN', policyids: [1], reason: 'short' }, /reason/, 400], [{ device: 'FGT-HQ-SYN', policyids: [99], reason: 'log the DC traffic (synthetic)' }, /not an accept rule/, 400],
    [{ device: 'FGT-HQ-SYN', policyids: [2], reason: 'log the DC traffic (synthetic)' }, /already logs all sessions/, 409], [{ device: 'FGT-BR-SYN', policyids: [10], reason: 'log the DC traffic (synthetic)' }, /standalone FortiGate/, 409],
    [{ device: 'FGT-NOPE', policyids: [1], reason: 'log the DC traffic (synthetic)' }, /not in the last check/, 409], [{ device: 'FGT-HQ-SYN', policyids: '1', reason: 'log the DC traffic (synthetic)' }, /policyids must be a list/, 400]]) {
    const x = await call(api, 'POST', '/propose', OP, b); assert.equal(x.status, code, JSON.stringify(b) + ' ' + JSON.stringify(x.body)); assert.match(x.body.error, re);
  }
  assert.equal(proposed.length, 0, 'nothing proposed by a refused call');
  r = await call(api, 'POST', '/propose', OP, { device: 'FGT-HQ-SYN', policyids: [1, 7, 1], reason: 'LDAPS to the DCs must reach the SIEM (synthetic)' }); assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.proposed.length, 2, 'one change per rule, duplicates once'); assert.equal(proposed[0].p.package, 'HQ-PKG'); assert.equal(proposed[0].by, 'nora.syn'); assert.match(r.body.note, /different person/);
  const a = api.audits.filter((x) => x.action === 'netops.fgt_logging.propose').pop(); assert.deepEqual(a.detail.changes, ['CHG-1', 'CHG-2']); assert.equal(a.target, 'FGT-HQ-SYN');
});

test('settings: watched addresses and ports; without LDAPS Clients the watch list is what the administrator sets; no FortiManager is said', async () => {
  const { api } = await setup({ dcs: false });
  for (const [b, re] of [[{ watch: ['10.9.1.0/33'] }, /IPv4 address or network/], [{ watch: ['dc01'] }, /IPv4/], [{ ports: [0] }, /ports/], [{ ports: [] }, /ports/]]) {
    const r = await call(api, 'PUT', '/settings', AD, b); assert.equal(r.status, 400, JSON.stringify(b)); assert.match(r.body.error, re);
  }
  assert.equal((await call(api, 'PUT', '/settings', OP, { watch: ['10.9.1.0/24'] })).status, 403);
  let r = await call(api, 'PUT', '/settings', AD, { watch: ['10.9.1.10'], ports: [636] }); assert.equal(r.status, 200);
  r = await call(api, 'POST', '/check', OP); const R = Object.fromEntries(r.body.devices.find((d) => d.name === 'FGT-HQ-SYN').rules.map((x) => [x.id, x]));
  assert.equal(R[1].watched, 'yes'); assert.equal(R[7].watched, 'yes'); assert.deepEqual(r.body.watch_resolved, ['10.9.1.10']);
  assert.ok(api.audits.some((x) => x.action === 'netops.fgt_logging.settings'));
  const none = await setup({ fmg: null }); r = await call(none.api, 'POST', '/check', OP); assert.equal(r.status, 409); assert.match(r.body.error, /FortiManager .*not connected/);
  // a failed SIEM count is said, the rules are still checked
  const bad = await setup({ search: { top: async () => { throw new Error('store offline (synthetic)'); } } }); r = await call(bad.api, 'POST', '/check', OP); assert.equal(r.status, 200); assert.match(r.body.siem_error, /store offline/);
});

test('object resolution: groups, ranges, masks in both forms, nested groups, unknown objects', () => {
  const ra = FL.addrResolver({ address: [{ name: 'a', subnet: '10.0.0.0/24' }, { name: 'b', type: 'iprange', 'start-ip': '10.0.1.5', 'end-ip': '10.0.1.9' }, { name: 'g', type: 'geography' }], addrgrp: [{ name: 'G1', member: [{ name: 'a' }] }, { name: 'G2', member: [{ name: 'G1' }, { name: 'b' }] }] });
  assert.deepEqual(ra(['G2']).ranges.length, 2); assert.equal(ra(['G2']).unknown, false); assert.equal(ra(['g']).unknown, true); assert.equal(ra(['missing']).unknown, true); assert.equal(ra(['all']).ranges[0][1], 4294967295);
  const rs = FL.svcResolver({ service: [{ name: 'x', 'tcp-portrange': '1000-2000:1-65535 636' }], service_group: [] });
  assert.deepEqual(rs(['x']).ranges, [[1000, 2000], [636, 636]]); assert.equal(rs(['nope']).unknown, true); assert.deepEqual(rs(['ALL']).ranges, [[0, 65535]]);
});
