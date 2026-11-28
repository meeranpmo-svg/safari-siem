// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// LDAPS clients of the domain controllers (engine/collect/ldaps-clients.js) over SYNTHETIC traffic events and SYNTHETIC domain
// controller read-outs: clients grouped by address from the SIEM (LDAPS apart from plain LDAP), from each DC's read-out (same subnet),
// and added by hand; domain controllers and loopback left out, the platform itself settled; owner / action / status with a second
// person verifying; readiness and what blocks it; the read-only script; roles, validation and the audit.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { createState } = require('../engine/soc/state');
const LC = require('../engine/collect/ldaps-clients');
const { fakeApi } = require('./soc-fakes');
const Q = require('../engine/api/query');

const NOW = Date.parse('2026-11-28T09:00:00Z'), H = 3600e3;
const DCS = [{ name: 'dc01.safari.syn', ip: '10.9.1.10' }, { name: 'dc02.safari.syn', ip: '10.9.1.11' }];
const E = (src, dst, port, agoH, extra) => Object.assign({ src_ip: src, dst_ip: dst, dst_port: port, ts: NOW - agoH * H, fields: {} }, extra || {});
const EVENTS = [
  E('10.9.20.5', '10.9.1.10', 636, 2, { fields: { srcname: 'FGT-HQ-SYN' } }), E('10.9.20.5', '10.9.1.11', 636, 1), E('10.9.20.5', '10.9.1.10', 636, 30),
  E('10.9.30.7', '10.9.1.10', 389, 5),                               // plain LDAP: check for StartTLS
  E('10.9.40.2', '10.9.1.11', 3269, 3),                              // global catalog over SSL
  E('10.9.1.11', '10.9.1.10', 636, 1),                               // DC to DC: not a client
  E('10.9.50.1', '10.9.99.99', 636, 1),                              // not a domain controller
  E('10.9.50.1', '10.9.1.10', 443, 1),                               // not an LDAP port
  E('127.0.0.1', '10.9.1.10', 636, 1),
];
const READOUT = (dc, conns, at) => JSON.stringify({ generated_by: 'sentra-ldaps-clients', version: 1, dc, at: at || '2026-11-27T20:00:00Z', hours: 24, every_seconds: 30,
  connections: conns.map(([remote, port, name]) => ({ remote, port, name: name || '', first: '2026-11-27T08:00:00Z', last: '2026-11-27T19:00:00Z', samples: 12 })) });

async function setup(search) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ldapscl-')), state = await createState({ dir });
  const api = fakeApi({ realRanks: true }), seen = [];
  const deps = { state, log: { info() {}, warn() {}, error() {} }, now: () => NOW, search: search || { fetchEvents: async (o) => { seen.push(o); const m = Q.compileJS(o.q); return EVENTS.filter((e) => m(e)); } } };   // the REAL query language filters
  LC.register(api, deps); return { api, seen };
}
const call = (api, m, p, who, body) => api.call(m, '/api/soc/ldaps-clients' + p, Object.assign({ body }, who));
const AD = { role: 'admin', user: 'syed.syn' }, AD2 = { role: 'admin', user: 'omar.syn' }, OP = { role: 'operator', user: 'nora.syn' }, AN = { role: 'analyst', user: 'ana.syn' }, VW = { role: 'viewer', user: 'vera.syn' }, BOT = { role: 'admin', user: 'ai:helper' };
const by = (v) => Object.fromEntries(v.clients.map((c) => [c.ip, c]));

test('the inventory: SIEM traffic grouped by client, LDAPS apart from plain LDAP; DCs, other ports, other hosts and loopback left out', async () => {
  const { api, seen } = await setup();
  assert.equal((await call(api, 'GET', '', VW)).status, 403); assert.equal((await call(api, 'GET', '', AN)).status, 200);
  let r = await call(api, 'POST', '/scan', OP); assert.equal(r.status, 409, 'no domain controllers yet'); assert.match(r.body.error, /settings first/);
  assert.equal((await call(api, 'PUT', '/settings', AD, { dcs: DCS, days: 7 })).status, 200);
  r = await call(api, 'POST', '/scan', OP); assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(seen[0].q, 'dst_port:(636 OR 3269 OR 389 OR 3268) AND dst_ip:(10.9.1.10 OR 10.9.1.11)', 'OR spelt out: a space inside ( ) means AND'); assert.equal(seen[0].from, NOW - 7 * 864e5);
  const c = by(r.body);
  assert.deepEqual(Object.keys(c).sort(), ['10.9.20.5', '10.9.30.7', '10.9.40.2']);
  assert.equal(c['10.9.20.5'].kind, 'ldaps'); assert.deepEqual(c['10.9.20.5'].dcs, ['dc01.safari.syn', 'dc02.safari.syn']); assert.equal(c['10.9.20.5'].seen, 3); assert.equal(c['10.9.20.5'].name, 'fgt-hq-syn');
  assert.equal(c['10.9.30.7'].kind, 'check'); assert.match(c['10.9.30.7'].why, /StartTLS/);
  assert.equal(c['10.9.40.2'].kind, 'ldaps'); assert.deepEqual(c['10.9.40.2'].ports, [3269]);
  assert.equal(r.body.kpis.ldaps, 2); assert.equal(r.body.kpis.check, 1); assert.equal(r.body.ready, false);
  assert.ok(r.body.blockers.some((b) => /Run the read-out on dc01\.safari\.syn/.test(b)));
  assert.equal(api.audits.filter((a) => a.action === 'ldaps_clients.scan').pop().detail.clients, 3);
  // nothing on the LDAP ports: why - no traffic to the DCs logged at all, or other ports only
  const none = await setup({ fetchEvents: async () => [] }); await call(none.api, 'PUT', '/settings', AD, { dcs: DCS }); r = await call(none.api, 'POST', '/scan', OP);
  assert.equal(r.body.kpis.clients, 0); assert.match(r.body.scan.hint, /no traffic at all to the domain controllers.*Log Allowed Traffic = All Sessions/); assert.ok(r.body.blockers.includes(r.body.scan.hint));
  const other = [E('10.9.70.1', '10.9.1.10', 53, 1, { src_type: 'fortigate' }), E('10.9.70.1', '10.9.1.10', 53, 2, { src_type: 'fortigate' }), E('10.9.70.2', '10.9.1.11', 88, 1, { src_type: 'netflow' })];
  const op = await setup({ fetchEvents: async (o) => { const m = Q.compileJS(o.q); return other.filter((e) => m(e)); } }); await call(op.api, 'PUT', '/settings', AD, { dcs: DCS }); r = await call(op.api, 'POST', '/scan', OP);
  assert.match(r.body.scan.hint, /holds 3 event\(s\) to the domain controllers \(ports 53 \(2\), 88 \(1\); from fortigate \(2\), netflow \(1\)\) but none on 389/);
  // a failed search is said, not hidden
  const f = await setup({ fetchEvents: async () => { throw new Error('store offline (synthetic)'); } });
  await call(f.api, 'PUT', '/settings', AD, { dcs: DCS }); r = await call(f.api, 'POST', '/scan', OP); assert.equal(r.status, 200); assert.match(r.body.scan.error, /store offline/); assert.ok(r.body.blockers.some((b) => /SIEM search failed/.test(b)));
});

test('the read-out: read-only script, uploaded per domain controller; it adds clients the firewall never sees; validation', async () => {
  const { api } = await setup();
  await call(api, 'PUT', '/settings', AD, { dcs: DCS }); await call(api, 'POST', '/scan', OP);
  assert.equal((await call(api, 'GET', '/script', OP)).status, 403);
  const sc = (await call(api, 'GET', '/script', AD)).body; assert.equal(sc.file, 'sentra-ldaps-clients-readout.ps1');
  const cmds = sc.script.split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');
  assert.match(cmds, /Get-NetTCPConnection -State Established -LocalPort \$ports/);
  assert.doesNotMatch(cmds, /\b(Set-(?!Content)|New-(?!Object)|Remove-|Disable-|Enable-|Stop-|Restart-|Add-|Invoke-Expression)\w*/i, 'read-only: nothing but reading and writing its own file');
  assert.equal((await call(api, 'POST', '/readout', OP, { readout: READOUT('dc01.safari.syn', []) })).status, 403);
  for (const [bad, re] of [['not json', /not JSON/], ['{"a":1}', /not written by/], [READOUT('dc09.safari.syn', []), /not one of the domain controllers/], [JSON.stringify({ generated_by: 'sentra-ldaps-clients', dc: 'x', at: 'now' }), /full name/]]) {
    const r = await call(api, 'POST', '/readout', AD, { readout: bad }); assert.ok(r.status === 400 || r.status === 409, bad); assert.match(r.body.error, re);
  }
  let r = await call(api, 'POST', '/readout', AD, { readout: '﻿' + READOUT('dc01.safari.syn', [['10.9.1.77', 636, 'printer-hq.safari.syn'], ['::ffff:10.9.20.5', 636], ['127.0.0.1', 636], ['10.9.1.78', 443], ['not-an-ip', 636]]) });
  assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.connections, 2, 'loopback, other ports and bad addresses dropped');
  const c = by(r.body.view);
  assert.equal(c['10.9.1.77'].name, 'printer-hq.safari.syn'); assert.deepEqual(c['10.9.1.77'].sources, ['dc'], 'seen only on the DC - same subnet');
  assert.deepEqual(c['10.9.20.5'].sources, ['dc', 'siem']);
  assert.equal(r.body.view.kpis.dcs_read, 1);
  assert.equal(api.audits.filter((a) => a.action === 'ldaps_clients.readout').pop().detail.connections, 2);
});

test('owner, action and status: done needs an action, a DIFFERENT person verifies; manual clients; the platform itself; readiness', async () => {
  const { api } = await setup();
  await call(api, 'PUT', '/settings', AD, { dcs: DCS }); await call(api, 'POST', '/scan', OP);
  await call(api, 'POST', '/readout', AD, { readout: READOUT('dc01.safari.syn', [['10.9.1.77', 636, 'printer-hq.safari.syn']]) });
  await call(api, 'POST', '/readout', AD, { readout: READOUT('dc02.safari.syn', []) });
  assert.equal((await call(api, 'POST', '/client', AN, { ip: '10.9.20.5', owner: 'Network team' })).status, 403);
  assert.equal((await call(api, 'POST', '/client', BOT, { ip: '10.9.20.5', owner: 'x' })).status, 403, 'an AI identity does not keep the inventory');
  for (const [b, re] of [[{ ip: 'x' }, /ip/], [{ ip: '10.9.20.5', action: 'delete' }, /action must be one of/], [{ ip: '10.9.20.5', status: 'closed' }, /status must be one of/], [{ ip: '10.9.1.10' }, /is a domain controller/], [{ ip: '127.0.0.1' }, /ip/]]) {
    const r = await call(api, 'POST', '/client', OP, b); assert.equal(r.status, 400, JSON.stringify(b)); assert.match(r.body.error, re);
  }
  let r = await call(api, 'POST', '/client', OP, { ip: '10.9.20.5', status: 'done' }); assert.equal(r.status, 409); assert.match(r.body.error, /choose the action first/);
  r = await call(api, 'POST', '/client', OP, { ip: '10.9.20.5', owner: 'Network team', action: 'import-root', status: 'done', note: 'root imported on the FortiGate LDAP server (synthetic)' }); assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.client.done_by, 'nora.syn'); assert.equal(r.body.client.settled, true);
  r = await call(api, 'POST', '/client', OP, { ip: '10.9.20.5', status: 'verified' }); assert.equal(r.status, 409); assert.match(r.body.error, /different person verifies/);
  r = await call(api, 'POST', '/client', AD, { ip: '10.9.20.5', status: 'verified' }); assert.equal(r.status, 200); assert.equal(r.body.client.verified_by, 'syed.syn');
  // the rest
  await call(api, 'POST', '/client', OP, { ip: '10.9.40.2', owner: 'Apps', action: 'point-elsewhere', status: 'done' });
  await call(api, 'POST', '/client', OP, { ip: '10.9.30.7', action: 'not-affected', note: 'no StartTLS (synthetic)' });
  r = await call(api, 'GET', '', AN); assert.equal(r.body.ready, false); assert.match(r.body.blockers.join(' '), /1 LDAPS client\(s\) still open/);
  await call(api, 'POST', '/client', OP, { ip: '10.9.1.77', owner: 'Facilities', action: 'retire', status: 'done' });
  r = await call(api, 'GET', '', AN); assert.equal(r.body.ready, true, r.body.blockers.join(' | ')); assert.deepEqual(r.body.blockers, []);
  // a manual client: added, then removable; one seen in traffic is not
  r = await call(api, 'POST', '/client', OP, { ip: '10.9.60.3', name: 'Badge system (synthetic)', owner: 'Security' }); assert.equal(r.status, 200); assert.equal(r.body.added, true); assert.equal(r.body.client.kind, 'ldaps'); assert.deepEqual(r.body.client.sources, ['manual']);
  r = await call(api, 'GET', '', AN); assert.equal(r.body.ready, false, 'a new open LDAPS client blocks again');
  assert.equal((await call(api, 'POST', '/client/remove', OP, { ip: '10.9.60.3' })).status, 403);
  assert.equal((await call(api, 'POST', '/client/remove', AD, { ip: '10.9.20.5' })).status, 409, 'seen in traffic - stays');
  assert.equal((await call(api, 'POST', '/client/remove', AD, { ip: '10.9.60.3' })).status, 200);
  for (const a of ['ldaps_clients.settings', 'ldaps_clients.scan', 'ldaps_clients.readout', 'ldaps_clients.update', 'ldaps_clients.add', 'ldaps_clients.remove']) assert.ok(api.audits.some((x) => x.action === a), a);
  const up = api.audits.filter((a) => a.action === 'ldaps_clients.update' && a.target === '10.9.20.5').pop(); assert.equal(up.detail.status, 'verified');
});

test('settings validation; a stale read-out blocks; the platform\'s own address is settled', () => {
  const v = LC.build({ settings: { dcs: DCS }, scan: { at: 'x', rows: [{ ip: '10.0.1.49', dcs: ['10.9.1.10'], ports: [636], count: 5, first: NOW, last: NOW }] }, readouts: { 'dc01.safari.syn': { at: '2026-11-01T00:00:00Z', connections: [] }, 'dc02.safari.syn': { at: '2026-11-27T00:00:00Z', connections: [] } }, edits: {}, now: NOW });
  assert.ok(v.blockers.some((b) => /dc01\.safari\.syn is older than 14 days/.test(b))); assert.equal(v.ready, false);
  const p = v.clients[0]; if (v.platform_ip === '10.0.1.49') { assert.equal(p.platform, true); assert.equal(p.settled, true); }
});

test('settings: full names and addresses, no duplicates', async () => {
  const { api } = await setup();
  for (const [b, re] of [[{}, /dcs is required/], [{ dcs: [{ name: 'dc01', ip: '10.9.1.10' }] }, /full name/], [{ dcs: [{ name: 'dc01.safari.syn', ip: 'x' }] }, /IP address/], [{ dcs: [DCS[0], DCS[0]] }, /listed twice/], [{ dcs: DCS, days: 90 }, /days/]]) {
    const r = await call(api, 'PUT', '/settings', AD, b); assert.equal(r.status, 400, JSON.stringify(b)); assert.match(r.body.error, re);
  }
  assert.equal((await call(api, 'PUT', '/settings', OP, { dcs: DCS })).status, 403);
});
