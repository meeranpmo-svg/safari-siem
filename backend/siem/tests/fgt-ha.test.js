// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// FortiGate HA monitoring (engine/netops/fgt-ha.js), READ ONLY, over SYNTHETIC REST answers:
//   - parseHa against FortiOS 6.4 (master / is_*_master, quoted hbdev string), 7.0 (primary / is_*_primary) and 7.4 (lists, an object
//     keyed by serial) shapes; a 403 and a 404 become "not read" with what to give the API profile - never a made-up value
//   - the standalone poll (fmg.js) asks the HA endpoints with GETs only and keeps the parsed read on the device
//   - the cluster model: two FortiGates added separately merged into one cluster; standalone and not-read lists
//   - every finding: failover from the history (no log), split brain, out of sync with its duration, single heartbeat, a heartbeat link
//     down, no monitored interfaces, session pickup off, override, firmware mismatch, priority tie, a member lost, read from one member
//   - the history: one record per change (dedupe), 90 days kept, the latest kept whatever its age
//   - the HA event logs (a fake log store): a log failover gives the reason of the history failover and is not counted twice
//   - routes: viewer reads, operator proposes (a person - never an AI / service identity), a DIFFERENT person approves, a person marks
//     it applied, the next read verifies it; validation 400s naming the field; every state change audited
//   - FortiGate Administration's overview HA column and the attention list (GET /fortimanager/fleet) carry the HA findings
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { createState } = require('../engine/soc/state');
const HA = require('../engine/netops/fgt-ha');
const X = require('../engine/netops/fgt-admin');
const M = require('../engine/netops/fmg');
const { fakeApi } = require('./soc-fakes');

const NOW = Date.parse('2026-12-07T08:00:00Z'), MIN = 60000, HOUR = 3600000, DAY = 86400000;
const A = 'FGSYN6000000001A', B = 'FGSYN6000000002B';
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'fgt-ha-'));

// ---- synthetic REST answers per FortiOS version (field names as each version is assumed to answer)
const V64 = {
  peer: { results: [{ serial_no: A, vcluster_id: 0, priority: 200, hostname: 'FGT-HQ-A', master: true }, { serial_no: B, vcluster_id: 0, priority: 100, hostname: 'FGT-HQ-B', master: false }] },
  checksums: { results: [{ is_manage_master: 1, is_root_master: 1, serial_no: A, checksum: { global: 'g1', root: 'r1', all: 'aaa111' } }, { is_manage_master: 0, is_root_master: 0, serial_no: B, checksum: { global: 'g1', root: 'r1', all: 'aaa111' } }] },
  config: { results: { 'group-name': 'HQ-CLUSTER', 'group-id': 7, mode: 'a-p', password: 'ENC SyntheticHaSecret==', hbdev: '"ha1" 50 "ha2" 50 ', monitor: '"wan1" "port1" ', 'session-pickup': 'enable', override: 'disable', priority: 200, 'ha-uptime-diff-margin': 300 } },
  interfaces: { results: { ha1: { name: 'ha1', link: true }, ha2: { name: 'ha2', link: true }, wan1: { name: 'wan1', link: true }, port1: { name: 'port1', link: true } } },
};
const V70 = {
  peer: { results: [{ serial_no: A, vcluster_id: 1, priority: 128, hostname: 'FGT-BR-A', primary: true }, { serial_no: B, vcluster_id: 1, priority: 128, hostname: 'FGT-BR-B', primary: false }] },
  checksums: { results: [{ is_manage_primary: 1, is_root_primary: 1, serial_no: A, checksum: { all: 'ccc' } }, { is_manage_primary: 0, is_root_primary: 0, serial_no: B, checksum: { all: 'ddd' } }] },
  config: { results: [{ group_name: 'BR', group_id: 3, mode: 'a-p', hbdev: '"port9" 50', monitor: '', session_pickup: 'disable', override: 'enable', priority: 128 }] },
  interfaces: { results: [{ name: 'port9', link: false }] },
};
const V74 = {   // lists for hbdev / monitor, the members as an object keyed by serial, no primary flag in ha-peer
  peer: { results: { [A]: { serial: A, hostname: 'FGT-DC-A', priority: 250 }, [B]: { serial: B, hostname: 'FGT-DC-B', priority: 150 } } },
  checksums: { results: [{ serial_no: A, is_manage_primary: true, checksum: { all: 'eee' } }, { serial_no: B, is_manage_primary: false, checksum: { all: 'eee' } }] },
  config: { results: { 'group-name': 'DC', 'group-id': 9, mode: 'a-a', hbdev: [{ name: 'ha1', priority: 100 }, { name: 'ha2', priority: 50 }], monitor: [{ 'interface-name': 'x1' }], 'session-pickup': 'enable', override: 'disable' } },
};

test('parseHa: FortiOS 6.4 / 7.0 / 7.4 shapes - members, primary, sync per member, settings; the group password never kept', () => {
  const a = HA.parseHa(Object.assign({ self: { serial: A, hostname: 'FGT-HQ-A', firmware: 'v7.2.8' } }, V64), NOW);
  assert.equal(a.enabled, true); assert.equal(a.mode, 'a-p'); assert.equal(a.group_name, 'HQ-CLUSTER'); assert.equal(a.group_id, 7);
  assert.equal(a.primary, A); assert.deepEqual(a.members.map((m) => [m.hostname, m.role, m.priority, m.in_sync]), [['FGT-HQ-A', 'primary', 200, true], ['FGT-HQ-B', 'secondary', 100, true]]);
  assert.equal(a.members[0].firmware, '7.2.8', 'its own FortiOS from the status read'); assert.equal(a.members[1].firmware, null, 'ha-peer does not give the other member\'s FortiOS');
  assert.deepEqual(a.settings.hbdev, [{ name: 'ha1', priority: 50 }, { name: 'ha2', priority: 50 }]); assert.deepEqual(a.settings.monitor, ['wan1', 'port1']);
  assert.equal(a.settings.session_pickup, true); assert.equal(a.settings.override, false); assert.equal(a.in_sync, true);
  assert.ok(a.heartbeat.every((h) => h.link === 'up') && a.not_read.length === 0);
  assert.ok(a.fields.includes('ha-peer.master') && a.fields.includes('ha-checksums.is_manage_master') && a.fields.includes('system/ha.hbdev'), 'the matched names are reported: ' + a.fields.join(','));
  assert.ok(!JSON.stringify(a).includes('SyntheticHaSecret'), 'the HA group password is never kept');
  assert.equal(a.state, 'members 2'); assert.equal(a.peer_state, 'FGT-HQ-A, FGT-HQ-B', 'what analyze.js / troubleshoot.js read');

  const b = HA.parseHa(Object.assign({ self: { serial: A, hostname: 'FGT-BR-A', firmware: 'v7.0.12' } }, V70), NOW);
  assert.equal(b.primary, A); assert.equal(b.members.find((m) => m.serial === B).in_sync, false); assert.equal(b.in_sync, false);
  assert.equal(b.settings.session_pickup, false); assert.equal(b.settings.override, true); assert.deepEqual(b.settings.monitor, []);
  assert.deepEqual(b.heartbeat, [{ name: 'port9', priority: 50, link: 'down' }]); assert.ok(b.fields.includes('ha-peer.primary') && b.fields.includes('system/ha.group_name'));

  const c = HA.parseHa(Object.assign({ self: { serial: B, hostname: 'FGT-DC-B', firmware: '7.4.4' } }, V74), NOW);
  assert.equal(c.mode, 'a-a'); assert.equal(c.primary, A, 'from is_manage_primary when ha-peer has no flag'); assert.deepEqual(c.settings.hbdev, [{ name: 'ha1', priority: 100 }, { name: 'ha2', priority: 50 }]);
  assert.deepEqual(c.settings.monitor, ['x1']); assert.equal(c.members.find((m) => m.self).serial, B); assert.equal(c.in_sync, true);
});

test('parseHa: a 403 / 404 / standalone is said as it is - "not read" with the profile scope, never a value made up', () => {
  const r = HA.parseHa({ peer: { error: 'API refused the credentials (HTTP 403)' }, checksums: { error: 'API refused the credentials (HTTP 403)' }, config: { error: 'HTTP 404' }, self: { serial: A } }, NOW);
  assert.equal(r.enabled, null); assert.equal(r.mode, null); assert.equal(r.read, false); assert.deepEqual(r.members, []);
  assert.equal(r.not_read.length, 3); assert.match(r.not_read[0].why, /HTTP 403/); assert.match(r.not_read[0].fix, /read access to System/); assert.match(r.not_read[2].why, /HTTP 404/);
  const s = HA.parseHa({ peer: { results: [] }, checksums: { results: [] }, config: { results: { mode: 'standalone' } }, self: { serial: A } }, NOW);
  assert.equal(s.enabled, false); assert.equal(s.mode, 'standalone');
  // settings not readable, ha-peer readable: two members is a cluster, the mode is "unknown" (not hard-coded)
  const u = HA.parseHa({ peer: V64.peer, checksums: { error: 'HTTP 403' }, config: { error: 'HTTP 403' }, self: { serial: A } }, NOW);
  assert.equal(u.enabled, true); assert.equal(u.mode, 'unknown'); assert.equal(u.settings, null);
});

test('the standalone poll (fmg.js) reads the HA endpoints with GETs only and keeps the read on the device', async () => {
  const dir = tmp(), state = await createState({ dir }), asked = [];
  const config = { fortimanager: { direct: [{ name: 'FGT-HQ-A', host: '10.0.100.2', port: 443, tls_fingerprint: 'AB'.repeat(32), enabled: true }] } };
  const tr = async (d, p) => { asked.push(p);
    if (p.startsWith('/api/v2/monitor/system/status')) return { serial: A, version: 'v7.2.8', results: { hostname: 'FGT-HQ-A', model_name: 'FortiGate', model_number: '100F' } };
    if (p === HA.PATHS.peer) return V64.peer; if (p === HA.PATHS.checksums) return V64.checksums; if (p === HA.PATHS.config) return V64.config; if (p === HA.PATHS.interfaces) return V64.interfaces;
    return { results: [] }; };
  const F = M.createFmg({ config, secrets: { fortimanager: { direct: { 'FGT-HQ-A': 'read-syn' } } }, state, directTransport: tr, now: () => NOW });
  await F.poll();
  const d = F.fleet().devices[0];
  assert.equal(d.ha.mode, 'a-p'); assert.equal(d.ha_mode, 'a-p'); assert.deepEqual(d.ha_members.map((m) => m.role), ['primary', 'secondary']);
  assert.ok([HA.PATHS.peer, HA.PATHS.checksums, HA.PATHS.config, HA.PATHS.interfaces].every((p) => asked.includes(p)));
  assert.ok(!asked.some((p) => /execute|ha\/(failover|sync)|disconnect/.test(p)), 'nothing but reads');
  fs.rmSync(dir, { recursive: true, force: true });
});

// a read as fgt-ha's reads() gives it
const rd = (dev, name, v, self, o) => Object.assign({ dev, name, via: 'lan', site: 'HQ (synthetic)', ip: '10.0.0.' + dev.length, conn: 'up', at: NOW - MIN, self, ha: HA.parseHa(Object.assign({ self }, v), NOW - MIN) }, o || {});
const clone = (x) => JSON.parse(JSON.stringify(x));

test('model: two FortiGates added separately are ONE cluster; a standalone is "no HA"; an unread one says what to give', () => {
  const r1 = rd('lan:a', 'FGT-HQ-A', V64, { serial: A, hostname: 'FGT-HQ-A', firmware: '7.2.8' }), r2 = rd('lan:b', 'FGT-HQ-B', V64, { serial: B, hostname: 'FGT-HQ-B', firmware: '7.2.8' });
  const st = { dev: 'lan:s', name: 'FGT-SHOP', via: 'lan', at: NOW, self: { serial: 'FGSYN40', model: 'FortiGate 40F' }, ha: HA.parseHa({ peer: { results: [] }, checksums: { results: [] }, config: { results: { mode: 'standalone' } } }) };
  const nr = { dev: 'lan:n', name: 'FGT-LOCKED', via: 'lan', at: NOW, self: {}, ha: HA.parseHa({ peer: { error: 'HTTP 403' }, checksums: { error: 'HTTP 403' }, config: { error: 'HTTP 403' } }) };
  const m = HA.model([r1, r2, st, nr], [], [], NOW);
  assert.equal(m.clusters.length, 1); const c = m.clusters[0];
  assert.equal(c.name, 'HQ-CLUSTER'); assert.deepEqual(c.reads.map((r) => r.name).sort(), ['FGT-HQ-A', 'FGT-HQ-B']); assert.equal(c.members.length, 2); assert.equal(c.primary_name, 'FGT-HQ-A');
  assert.ok(c.members.every((m2) => m2.firmware === '7.2.8' && m2.read_as), 'each member read as itself');
  assert.ok(!c.findings.some((f) => f.code === 'ha-single-read'), 'both members are added');
  assert.deepEqual(m.standalone.map((s) => s.name), ['FGT-SHOP']); assert.match(m.standalone[0].note, /No HA/);
  assert.equal(m.not_read[0].name, 'FGT-LOCKED'); assert.match(m.not_read[0].items[0].fix, /read access to System/);
  // the same group id in another site with other serials is NOT merged
  const other = rd('lan:o', 'FGT-JED', V64, { serial: 'FGSYNOTHER1', hostname: 'FGT-JED' }); other.ha.members = other.ha.members.map((x, i) => Object.assign({}, x, { serial: 'FGSYNOTHER' + i })); other.ha.primary = 'FGSYNOTHER0';
  assert.equal(HA.model([r1, other], [], [], NOW).clusters.length, 2, 'same group id, no shared serial: two clusters');
});

test('findings: split brain, out of sync with its duration, heartbeat single / down, no monitor, session pickup off, override, firmware mismatch, priority tie, read from one member', () => {
  // 7.0 cluster read from one member: out of sync, single heartbeat down, no monitor, pickup off, override on, priority tie
  const r = rd('lan:br', 'FGT-BR-A', V70, { serial: A, hostname: 'FGT-BR-A', firmware: '7.0.12' });
  const rec = [HA.histRecord('lan:br', Object.assign(clone(r.ha), { members: r.ha.members.map((x) => Object.assign({}, x, { in_sync: true })) }), NOW - 5 * HOUR, null), HA.histRecord('lan:br', r.ha, NOW - 3 * HOUR, new Date(NOW - 3 * HOUR - 2 * MIN).toISOString())];
  const c = HA.model([r], rec, [], NOW).clusters[0], code = (k) => c.findings.find((f) => f.code === k);
  assert.match(code('ha-out-of-sync').title, /FGT-BR-B is out of sync with the primary for 3 h/); assert.equal(code('ha-out-of-sync').severity, 'high');
  assert.ok(code('ha-heartbeat-single') && code('ha-no-monitor') && code('ha-session-pickup-off'));
  assert.equal(code('ha-link-down').severity, 'high'); assert.match(code('ha-link-down').title, /heartbeat port9 down/);
  assert.equal(code('ha-override-on').severity, 'info', 'informational without repeated failovers'); assert.equal(code('ha-priority-tie').severity, 'medium', 'a tie with override on');
  assert.equal(code('ha-single-read').add_secondary.link, 'connections.html?onboard=new&type=fortigate#netonboard'); assert.deepEqual(code('ha-single-read').add_secondary.members, ['FGT-BR-B']);
  assert.ok(c.findings.every((f) => f.why && f.fix), 'each finding says why and the fix');
  // split brain: two readers of one cluster, read minutes apart, each its own primary; firmware differs
  const a = rd('lan:a', 'FGT-HQ-A', V64, { serial: A, hostname: 'FGT-HQ-A', firmware: '7.2.8' }), b = rd('lan:b', 'FGT-HQ-B', V64, { serial: B, hostname: 'FGT-HQ-B', firmware: '7.2.10' });
  b.ha.primary = B; b.at = NOW - 2 * MIN;
  const c2 = HA.model([a, b], [], [], NOW).clusters[0];
  assert.equal(c2.split_brain, true); assert.equal(c2.findings[0].code, 'ha-split-brain'); assert.equal(c2.findings[0].severity, 'critical');
  assert.match(c2.findings.find((f) => f.code === 'ha-firmware-mismatch').title, /FGT-HQ-A 7\.2\.8, FGT-HQ-B 7\.2\.10/);
});

test('history: a failover and a member lost found with no log; dedupe by change; 90 days kept, the latest always', async () => {
  const dir = tmp(), state = await createState({ dir }); let t = NOW - 10 * DAY;
  const snaps = {}; const inv = [{ id: 'fa', name: 'FGT-HQ-A', vendor: 'fortigate', ip: '10.0.0.1', site: 'HQ' }];
  const netops = { inventory: { list: () => inv }, poller: { snapshot: (id) => snaps[id] || null } };
  const H = HA.createFgtHa({ state, netops, now: () => t, log: { info() {}, warn() {}, error() {} } });
  const snap = (v) => { snaps.fa = { at: t, ok: true, errors: [], system: { serial: A, name: 'FGT-HQ-A', version: 'v7.2.8' }, ha: HA.parseHa(Object.assign({ self: { serial: A, hostname: 'FGT-HQ-A', firmware: '7.2.8' } }, v), t) }; };
  snap(V64); H.record(H.reads()); t += 2 * MIN; snap(V64); H.record(H.reads()); t += 2 * MIN; snap(V64); H.record(H.reads());
  assert.equal(state.collection('fgt_ha_history').size(), 1, 'three reads of the same state: one record');
  // the primary changes (B takes over) - read 10 days later... no: 3 days ago
  t = NOW - 3 * DAY; const flip = clone(V64); flip.peer.results[0].master = false; flip.peer.results[1].master = true; flip.checksums.results[0].is_manage_master = 0; flip.checksums.results[1].is_manage_master = 1; snap(flip); H.record(H.reads());
  // the old primary disappears 2 hours ago
  t = NOW - 2 * HOUR; const lost = clone(flip); lost.peer.results = [lost.peer.results[1]]; lost.checksums.results = [lost.checksums.results[1]]; snaps.fa = null; snap(lost); snaps.fa.system.serial = B; snaps.fa.ha = HA.parseHa(Object.assign({ self: { serial: B, hostname: 'FGT-HQ-B' } }, lost), t); H.record(H.reads());
  t = NOW; const v = H.viewSync(), c = v.clusters[0], f = (k) => c.findings.find((x) => x.code === k);
  assert.equal(state.collection('fgt_ha_history').size(), 3);
  assert.equal(c.last_failover.from, 'FGT-HQ-A'); assert.equal(c.last_failover.to, 'FGT-HQ-B'); assert.equal(c.last_failover.source, 'history');
  assert.equal(f('ha-failover').severity, 'medium', 'a failover 3 days ago'); assert.match(f('ha-failover').title, /FGT-HQ-A → FGT-HQ-B/);
  assert.equal(f('ha-member-lost').severity, 'critical'); assert.match(f('ha-member-lost').title, /Only one member/);
  assert.ok(c.timeline.some((e) => e.kind === 'member-lost' && e.name === 'FGT-HQ-A'));
  assert.equal(v.kpis.failovers_7d, 1);
  // retention: 100 days later only the latest record stays
  t = NOW + 100 * DAY; snaps.fa.at = t - 5 * DAY; H.record([]);
  assert.equal(state.collection('fgt_ha_history').size(), 1, 'older than 90 days removed, the latest kept');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('HA event logs (a fake log store): the timeline gets the reason; a log failover the history saw is not counted twice', async () => {
  const dir = tmp(), state = await createState({ dir }), q = [];
  const r = rd('lan:a', 'FGT-HQ-A', V64, { serial: A, hostname: 'FGT-HQ-A', firmware: '7.2.8' });
  const before = clone(r.ha); before.primary = B;
  const recs = [HA.histRecord('lan:a', before, NOW - 6 * HOUR, null), HA.histRecord('lan:a', r.ha, NOW - 2 * HOUR, new Date(NOW - 2 * HOUR - 2 * MIN).toISOString())];
  const logs = [{ at: NOW - 2 * HOUR - MIN, host: 'FGT-HQ-A', text: 'HA primary changed - monitored interface wan1 failed on FGT-HQ-B' }, { at: NOW - 30 * DAY, host: 'FGT-HQ-A', text: 'Heartbeat device interface ha2 down' }, { at: NOW - DAY, host: 'OTHER-FW', text: 'HA primary changed' }];
  const c = HA.model([r], recs, logs, NOW).clusters[0];
  assert.equal(c.findings.find((f) => f.code === 'ha-failover').count_7d, 1, 'one failover, not two'); assert.match(c.last_failover.text, /monitored interface wan1 failed/);
  assert.ok(c.timeline.some((e) => e.kind === 'heartbeat' && e.source === 'log')); assert.ok(!c.timeline.some((e) => e.host === 'OTHER-FW'), 'another firewall\'s log is not this cluster\'s');
  const ch = { query: async (sql, p) => { q.push({ sql, p }); return [{ t: Math.floor((NOW - HOUR) / 1000), host: 'FGT-HQ-A', d: 'HA primary changed', m: 'x', role: 'primary', sn: A, sy: '' }]; } };
  const H = HA.createFgtHa({ state, ch, now: () => NOW });
  const lg = await H.haLogs();
  assert.equal(lg.state, 'ok'); assert.match(q[0].sql, /^\/\*q:fgt_ha_logs\*\//); assert.match(q[0].sql, /fromUnixTimestamp64Milli\(\{f:Int64\}\)/); assert.match(q[0].sql, /LIMIT 1000/); assert.match(q[0].sql, /fields\['subtype'\] = 'ha'/);
  assert.equal(q[0].p.f.value, NOW - 90 * DAY, 'bounded to 90 days, a parameter');
  const none = await HA.createFgtHa({ state, now: () => NOW }).haLogs(); assert.equal(none.state, 'unavailable');
  fs.rmSync(dir, { recursive: true, force: true });
});

async function world() {
  const dir = tmp(), state = await createState({ dir }); const snaps = {};
  const inv = [{ id: 'fa', name: 'FGT-BR-A', vendor: 'fortigate', ip: '10.0.0.1', site: 'Branch' }];
  const snapOf = (v, at) => ({ at, ok: true, sources: ['api'], errors: [], system: { serial: A, name: 'FGT-BR-A', version: 'v7.0.12', model: 'FortiGate 60F' }, interfaces: [], tunnels: [], paths: [], ha: HA.parseHa(Object.assign({ self: { serial: A, hostname: 'FGT-BR-A', firmware: '7.0.12' } }, v), at) });
  snaps.fa = snapOf(V70, NOW - MIN);
  const netops = { inventory: { list: () => inv, get: (id) => inv.find((x) => x.id === id) }, poller: { snapshot: (id) => snaps[id] || null } };
  let t = NOW; const api = fakeApi({ realRanks: true }), deps = { state, config: { netops: {} }, netopsInstance: netops, noTimers: true, now: () => t, log: { info() {}, warn() {}, error() {}, every() {} } };
  HA.register(api, deps);
  return { dir, state, api, deps, snaps, snapOf, set: (x) => { t = x; } };
}

test('routes: viewer reads; a PERSON proposes (operator), a DIFFERENT person approves, a person marks it applied, the next read verifies; validation and audit', async () => {
  const W = await world(), call = (m, u, o) => W.api.call(m, '/api/soc' + u, o);
  const v = await call('GET', '/netops/fortigate-ha', { role: 'viewer', user: 'vera.syn' });
  assert.equal(v.status, 200); const cl = v.body.clusters[0]; assert.ok(cl && cl.findings.some((f) => f.code === 'ha-session-pickup-off'));
  assert.equal(v.body.logs.state, 'unavailable'); assert.match(v.body.scope, /read access to System/);
  // refused: a viewer; an AI / service identity; bad input names the field
  assert.equal((await call('POST', '/netops/fortigate-ha/plans', { role: 'viewer', user: 'vera.syn', body: { type: 'session-pickup', cluster: cl.id, reason: 'sessions drop on failover (synthetic)' } })).status, 403);
  assert.equal((await call('POST', '/netops/fortigate-ha/plans', { role: 'operator', user: 'ai:security-admin', body: { type: 'session-pickup', cluster: cl.id, reason: 'sessions drop on failover (synthetic)' } })).status, 403);
  let r = await call('POST', '/netops/fortigate-ha/plans', { role: 'operator', user: 'omar.syn', body: { type: 'failover-now', cluster: cl.id, reason: 'x'.repeat(12) } }); assert.equal(r.status, 400); assert.match(r.body.error, /^type/);
  r = await call('POST', '/netops/fortigate-ha/plans', { role: 'operator', user: 'omar.syn', body: { type: 'session-pickup', cluster: cl.id, reason: 'short' } }); assert.equal(r.status, 400); assert.match(r.body.error, /reason/);
  r = await call('POST', '/netops/fortigate-ha/plans', { role: 'operator', user: 'omar.syn', body: { type: 'session-pickup', cluster: 'ha-nope', reason: 'sessions drop on failover (synthetic)' } }); assert.equal(r.status, 400); assert.match(r.body.error, /^cluster/);
  r = await call('POST', '/netops/fortigate-ha/plans', { role: 'operator', user: 'omar.syn', body: { type: 'second-heartbeat', cluster: cl.id, reason: 'one heartbeat link only (synthetic)', window: 'soon' } }); assert.equal(r.status, 400); assert.match(r.body.error, /window/);
  // proposed by a person
  r = await call('POST', '/netops/fortigate-ha/plans', { role: 'operator', user: 'omar.syn', body: { type: 'session-pickup', cluster: cl.id, reason: 'sessions drop on failover (synthetic)', extra: 'dropped' } });
  assert.equal(r.status, 200); const id = r.body.id; assert.equal(r.body.status, 'proposed'); assert.equal(r.body.manual, true); assert.ok(!('extra' in r.body));
  assert.equal((await call('POST', '/netops/fortigate-ha/plans', { role: 'operator', user: 'omar.syn', body: { type: 'session-pickup', cluster: cl.id, reason: 'sessions drop on failover (synthetic)' } })).status, 409, 'one open plan per change');
  // four-eyes: the proposer cannot approve; an AI identity cannot; a reject needs a reason
  assert.equal((await call('POST', `/netops/fortigate-ha/plans/${id}/decide`, { role: 'admin', user: 'omar.syn', body: { decision: 'approved' } })).status, 403);
  assert.equal((await call('POST', `/netops/fortigate-ha/plans/${id}/decide`, { role: 'admin', user: 'ai:security-admin', body: { decision: 'approved' } })).status, 403);
  assert.equal((await call('POST', `/netops/fortigate-ha/plans/${id}/decide`, { role: 'operator', user: 'olga.syn', body: { decision: 'approved' } })).status, 403, 'an operator without the firewall approval scope');
  assert.equal((await call('POST', `/netops/fortigate-ha/plans/${id}/applied`, { role: 'operator', user: 'omar.syn', body: {} })).status, 409, 'not applied before approval');
  r = await call('POST', `/netops/fortigate-ha/plans/${id}/decide`, { role: 'admin', user: 'adam.syn', body: { decision: 'approved', comment: 'ok in the window' } }); assert.equal(r.status, 200); assert.equal(r.body.decided_by, 'adam.syn');
  r = await call('POST', `/netops/fortigate-ha/plans/${id}/applied`, { role: 'operator', user: 'omar.syn', body: { note: 'set in System → HA' } }); assert.equal(r.body.status, 'verifying');
  // the next read still shows it off: still verifying; a read with session pickup on: done
  W.set(NOW + 10 * MIN); assert.equal((await call('GET', '/netops/fortigate-ha', { role: 'viewer', user: 'vera.syn' })).body.plans[0].status, 'verifying');
  const on = clone(V70); on.config.results[0].session_pickup = 'enable'; W.snaps.fa = W.snapOf(on, NOW + 12 * MIN); W.set(NOW + 13 * MIN);
  const after = (await call('GET', '/netops/fortigate-ha', { role: 'viewer', user: 'vera.syn' })).body;
  assert.equal(after.plans[0].status, 'done'); assert.ok(!after.clusters[0].findings.some((f) => f.code === 'ha-session-pickup-off'));
  assert.equal((await call('POST', '/netops/fortigate-ha/plans', { role: 'operator', user: 'omar.syn', body: { type: 'session-pickup', cluster: cl.id, reason: 'sessions drop on failover (synthetic)' } })).status, 409, 'nothing to plan when the read shows it');
  const acts = W.api.audits.map((a) => a.action);
  for (const a of ['netops.fortigate_ha.plan.propose', 'netops.fortigate_ha.plan.approve', 'netops.fortigate_ha.plan.applied']) assert.ok(acts.includes(a), a + ' audited');
  assert.ok(W.state.auditTail(50).some((e) => e.action === 'netops.fortigate_ha.plan.verified' && e.by === 'system'), 'the verification audited as the system');
  fs.rmSync(W.dir, { recursive: true, force: true });
});

test('FortiGate Administration: the overview HA column (mode, members, sync, last failover) and the attention list carry the HA findings', async () => {
  const W = await world();
  const ov = X.overview([{ id: 'lan:fa', name: 'FGT-BR-A', via: 'lan', conn: 'up', health: 'ok', ha_mode: 'a-p', ha_members: [] }], { ha: W.deps.fgtHa.byDevice(), now: NOW });
  const h = ov.rows[0].ha; assert.equal(h.mode, 'a-p'); assert.equal(h.members, 2); assert.equal(h.up, 2); assert.equal(h.in_sync, false); assert.ok(ov.rows[0].why.includes('HA member out of sync'));
  assert.equal(ov.kpis.ha_attention, 1);
  const att = W.deps.fgtHa.attention(); assert.ok(att.length && att.every((a) => /^ha-/.test(a.code) && /^HA /.test(a.device) && a.fix));
  // the fleet route (Operations Command's FortiGate source) lists them
  const fmgRoutes = require('../engine/netops/fmg-routes'); const api2 = fakeApi({ realRanks: true });
  const d2 = Object.assign({}, W.deps, { config: { fortimanager: {} } }); fmgRoutes.register(api2, d2);
  const r = await api2.call('GET', '/api/soc/fortimanager/fleet', { role: 'viewer', user: 'vera.syn' });
  assert.equal(r.status, 200); assert.ok(r.body.findings.some((f) => f.code === 'ha-out-of-sync')); assert.equal(r.body.ha_findings, att.length);
  // LAN FortiGates list their HA members from the read
  const lan = X.lanFortigates([{ id: 'fa', name: 'FGT-BR-A', vendor: 'fortigate' }], () => W.snaps.fa, NOW, {});
  assert.deepEqual(lan[0].ha_members.map((m) => m.role), ['primary', 'secondary']); assert.equal(lan[0].ha_mode, 'a-p');
  fs.rmSync(W.dir, { recursive: true, force: true });
});
