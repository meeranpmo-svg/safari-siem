// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// H3C Switch Manager as the ONE place for the switches ("add H3C switches to manage from one place too"), over SYNTHETIC switches:
//   - the fleet overview (h3c.js switchOverview): worst first; a switch not reachable, an IRF member lost, a failed fan; a read that
//     was partly done, one interrupted by a restart (calm, not an error), one never read; release against the target; STP changes;
//     the backup; open plans; nothing guessed (no read → null)
//   - bulk add through the onboarding assistant (net-onboard.js bulk, shared with FortiGate Administration): admin only (operator
//     refused), every line checked first (400 naming the line and field), no credential accepted, audited, the assistant started
//   - Maintain → Back up now (a read of THIS switch's configuration, secrets removed): operator (viewer refused), audited
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { createState } = require('../engine/soc/state');
const routes = require('../engine/netops/routes');
const H3C = require('../engine/netops/h3c');
const NO = require('../engine/netops/net-onboard');
const { fakeApi } = require('./soc-fakes');

const NOW = Date.parse('2026-12-03T08:00:00Z');
const row = (id, o) => Object.assign({ id, name: id.toUpperCase(), ip: '10.40.0.' + id.length, site: 'HQ', role: 'access', model: 'S5130S-28S-EI', version: '7.1.070, Release 6343P03', reach: 'up', read_at: NOW - 600000, can_read: true,
  read_error: null, interrupted_at: null, warning: '', system: { cpu_pct: 10, mem_pct: 40, temp_c: 35 }, counts: { ports: 28, up: 20, err: 0 }, psu_bad: 0, fan_bad: 0, irf_members: 1, irf_lost: false, stp_tc: 2, backup: 'ok', backup_at: NOW - 3600000 }, o || {});

test('switch overview: worst first, every state said, interrupted is calm, nothing guessed', () => {
  const rows = [row('sw-ok'), row('sw-down', { reach: 'down' }), row('sw-irf', { irf_members: 1, irf_lost: true }), row('sw-fan', { fan_bad: 1 }),
    row('sw-partly', { warning: 'display arp: not run in time - kept the last good read of 1 view(s)' }), row('sw-intr', { interrupted_at: NOW - 60000 }),
    row('sw-new', { read_at: null, can_read: false, system: {}, counts: null, irf_members: null, stp_tc: null, version: '', backup: 'never', backup_at: null }),
    row('sw-old', { version: '7.1.070, Release 6343P01', backup: 'stale' })];
  const O = H3C.switchOverview(rows, { targets: { 'S5130S-28S-EI': 'R6343P03' }, plans: { 'sw-old': [{ id: 'H3FW-000001', kind: 'firmware', status: 'proposed' }] }, now: NOW });
  assert.deepEqual(O.rows.slice(0, 3).map((r) => r.id), ['sw-down', 'sw-irf', 'sw-fan'], 'down, IRF member lost, hardware first');
  const by = Object.fromEntries(O.rows.map((r) => [r.id, r]));
  assert.equal(by['sw-intr'].read, 'interrupted'); assert.match(by['sw-intr'].read_note, /restart/); assert.ok(by['sw-intr'].score < by['sw-partly'].score + 30, 'interrupted is calm: no higher than a partly read');
  assert.equal(by['sw-partly'].read, 'partly'); assert.match(by['sw-partly'].read_note, /display arp/);
  assert.equal(by['sw-new'].read, 'no login'); assert.deepEqual([by['sw-new'].cpu, by['sw-new'].irf, by['sw-new'].ports, by['sw-new'].stp_tc, by['sw-new'].firmware.state], [null, null, null, null, 'unknown'], 'not read: null, never made up');
  assert.equal(by['sw-old'].firmware.state, 'behind'); assert.equal(by['sw-old'].firmware.target, 'R6343P03'); assert.equal(by['sw-old'].plans_open[0].id, 'H3FW-000001'); assert.equal(by['sw-old'].backup.state, 'stale');
  assert.equal(by['sw-ok'].firmware.state, 'on target'); assert.equal(O.rows[O.rows.length - 1].id, 'sw-ok', 'the healthy one last');
  assert.deepEqual([O.kpis.switches, O.kpis.down, O.kpis.interrupted, O.kpis.partly, O.kpis.behind, O.kpis.hardware], [8, 1, 1, 1, 1, 1]);
  assert.deepEqual(O.roles, ['access']); assert.deepEqual(O.sites, ['HQ']);
});

async function setup() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'h3c-ov-')), secrets = path.join(dir, 'secrets.json'); fs.writeFileSync(secrets, '{}', { mode: 0o600 });
  const state = await createState({ dir: path.join(dir, 'state') });
  const config = { netops: { enabled: false, platform_ip: '10.0.0.50' }, state_dir: path.join(dir, 'state') };
  Object.defineProperty(config, 'secrets', { value: {}, enumerable: false, writable: true }); Object.defineProperty(config, '_paths', { value: { secrets }, enumerable: false });
  const runner = async (req) => {
    if (req.op === 'version') return { ok: true, netmiko: '4', paramiko: '3', python: '3' };
    if (req.op === 'hostkey') return { ok: true, type: 'ssh-rsa', key: 'AAAA' + req.host, fingerprint: 'SHA256:syn-' + req.host };
    return { ok: true, prompt: '<SW-SYN>', results: req.commands.map((c) => ({ command: c, output: c === 'display current-configuration' ? '#\n sysname SW-SYN\n#\nlocal-user admin\n password hash $h$6$SyntheticSecret==\n#\nreturn' : '', ms: 20 })) };
  };
  const poller = { snapshot: () => null, snapshots: () => ({}), stats: () => ({}), forget() {}, start() {}, pollDevice: async () => ({}) };
  const log = { info() {}, warn() {}, error() {}, every() {} };
  const N = routes.createNetops({ state, config, log, poller, cliRunner: runner });
  const api = fakeApi({ realRanks: true }), deps = { state, config, log, netops: N, noTimers: true };
  routes.register(api, deps); H3C.register(api, deps); NO.register(api, deps);
  return { api, N, done: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

test('bulk add of switches: admin only, every line checked first, no credential, audited; the assistant started for each', async () => {
  const t = await setup();
  try {
    const B = (who, b) => t.api.call('POST', '/api/soc/netops/net-onboard/bulk', { role: who, user: who + '.syn', body: b });
    const two = { type: 'h3c-switch', role: 'access', devices: [{ name: 'SW-FLOOR1-01', ip: '10.40.1.2', site: 'Head Office' }, { name: 'SW-CORE-02', ip: '10.40.0.2', site: 'Data Centre', role: 'core' }] };
    assert.equal((await B('operator', two)).status, 403, 'operators do not add switches');
    for (const [b, re] of [[{ devices: two.devices }, /type is required/], [{ type: 'h3c-switch', devices: [{ name: 'SW-A', ip: '10.40.1.9', password: 'x' }] }, /devices\[0\]\.password: no credentials/],
      [{ type: 'h3c-switch', devices: [{ name: 'SW-A', ip: '10.40.1.9', username: 'zyb-ro' }] }, /devices\[0\]\.username: no credentials/],
      [{ type: 'h3c-switch', devices: [{ name: 'SW-A', ip: '10.40.1.9', role: 'firewall' }] }, /devices\[0\]\.role/],
      [{ type: 'h3c-switch', devices: [{ name: 'SW-A', ip: '10.40.1.9' }, { name: 'sw-a', ip: '10.40.1.10' }] }, /devices\[1\]\.name: sw-a is listed twice/]]) {
      const r = await B('admin', b); assert.equal(r.status, 400, JSON.stringify(b)); assert.match(r.body.error, re);
    }
    assert.equal(t.N.inventory.list().length, 0, 'nothing added while a line is wrong');
    const r = await B('admin', two); assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.deepEqual(r.body.added.map((x) => [x.name, x.role]), [['SW-FLOOR1-01', 'access'], ['SW-CORE-02', 'core']]);
    assert.equal(t.N.inventory.get('sw-core-02').vendor, 'h3c-comware');
    const d = (await t.api.call('GET', '/api/soc/netops/net-onboard/devices/sw-floor1-01', { role: 'viewer' })).body; assert.equal(d.type, 'h3c-switch'); assert.equal(d.steps.find((s) => s.key === 'identity').state, 'pass');
    const a = t.api.audits.find((x) => x.action === 'netops.onboard.bulk'); assert.ok(a && a.user === 'admin.syn' && a.detail.count === 2 && a.target === 'h3c-switch');
    // the overview lists them at once - not read yet, no login - never green
    const O = (await t.api.call('GET', '/api/soc/netops/h3c', { role: 'viewer' })).body.overview;
    assert.equal(O.rows.length, 2); assert.ok(O.rows.every((x) => x.read === 'no login' && x.cpu === null));
  } finally { t.done(); }
});

test('Maintain → Back up now: a read of this switch only, operator (viewer refused), audited, secrets removed', async () => {
  const t = await setup();
  try {
    t.N.inventory.put({ id: 'sw-syn', name: 'SW-SYN', vendor: 'h3c-comware', ip: '10.40.2.2', site: 'HQ', role: 'access' }, 'admin');
    t.N.inventory.put({ id: 'sw-other', name: 'SW-OTHER', vendor: 'h3c-comware', ip: '10.40.2.3', site: 'HQ', role: 'access' }, 'admin');
    const call = (who, id) => t.api.call('POST', '/api/soc/netops/h3c/switches/' + id + '/backup', { role: who, user: who + '.syn', body: {} });
    assert.equal((await call('viewer', 'sw-syn')).status, 403);
    assert.equal((await call('operator', 'sw-syn')).status, 409, 'no login yet: said, nothing read');
    for (const id of ['sw-syn', 'sw-other']) { t.N.inventory.setCredentials(id, { ssh: { username: 'zyb-ro', password: 'Synthetic-ro-1' } }, 'admin'); const k = await t.N.cli.fetchHostKey(id); t.N.cli.trustHostKey(id, k.fingerprint, 'admin'); }
    const r = await call('operator', 'sw-syn'); assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.read, 1, 'this switch only');
    assert.equal((await call('operator', 'not-a-switch')).status, 404);
    assert.ok(t.api.audits.some((x) => x.action === 'netops.h3c.backup' && x.target === 'sw-syn' && x.user === 'operator.syn'));
    const ncm = (await t.api.call('GET', '/api/soc/netops/ncm', { role: 'analyst' })).body.devices;
    assert.equal(ncm.find((x) => x.id === 'sw-syn').backup, 'ok'); assert.notEqual((ncm.find((x) => x.id === 'sw-other') || {}).backup, 'ok', 'the other switch was not read');
    const txt = JSON.stringify((await t.api.call('GET', '/api/soc/netops/h3c', { role: 'viewer' })).body);
    assert.ok(!/SyntheticSecret/.test(txt), 'no secret in the overview');
  } finally { t.done(); }
});
