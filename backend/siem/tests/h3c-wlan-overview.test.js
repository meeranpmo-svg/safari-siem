// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// H3C Wireless as the ONE place for the wireless ("add wireless controller to manage from one place too"), over a SIMULATED WX
// controller (tests/h3c-wlan-fixtures.js, SYNTHETIC outputs):
//   - the controllers overview (h3c-wlan.js controllerOverview): worst first; partly read, interrupted (calm), failed, no login;
//     CPU / memory from display cpu-usage / display memory - "not read" (null) when the controller did not answer them; APs up /
//     total and clients per controller; backup, change account, changes on / off, open plans
//   - the load reads: in the 10-minute reads, never with the version reads (a session takes at most 10 commands); parsed
//   - the AP fleet (apFleet): every AP worst first - a down AP first, findings counted, the busiest radio
//   - Maintain: Back up now (operator; viewer refused; not a controller → 404; audited, this controller only) and the manual
//     firmware plan (validated 400s naming the field, four-eyes: the proposer does not approve, audited)
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { createState } = require('../engine/soc/state');
const routes = require('../engine/netops/routes');
const W = require('../engine/netops/h3c-wlan');
const { fakeApi } = require('./soc-fakes');
const { fakeWx } = require('./h3c-wlan-fixtures');

const NOW = Date.parse('2026-12-03T08:00:00Z');
test('controllers overview: worst first, every read state said, interrupted calm, CPU / memory not read stays null', () => {
  const C = (id, o) => Object.assign({ id, name: id.toUpperCase(), ip: '10.20.30.' + id.length, ssh: true, hostkey: true, write_login: false, at: NOW - 60000, error: '', warning: '', interrupted_at: null, system: { model: 'WX2880X', release: 'R5447P03' }, load: { cpu_pct: 20, mem_pct: 40 }, reach: 'up', aps: 6, aps_up: 6, clients: 30, backup: 'ok', plans: [] }, o);
  const O = W.controllerOverview([C('wx-ok'), C('wx-partly', { warning: 'display wlan client verbose: not run in time' }), C('wx-intr', { interrupted_at: NOW }), C('wx-fail', { error: 'login refused (synthetic)' }),
    C('wx-new', { ssh: false, at: null, load: null, system: null, aps: null, aps_up: null, clients: null, backup: 'never' }), C('wx-apdown', { aps_up: 4 })], { changesEnabled: false });
  assert.deepEqual(O.slice(0, 3).map((x) => x.id), ['wx-fail', 'wx-new', 'wx-apdown'], 'the read failing, no login, APs down first');
  const by = Object.fromEntries(O.map((x) => [x.id, x]));
  assert.equal(by['wx-intr'].read, 'interrupted'); assert.match(by['wx-intr'].read_note, /restart/); assert.ok(by['wx-intr'].score <= by['wx-partly'].score, 'interrupted is calm');
  assert.deepEqual([by['wx-new'].cpu, by['wx-new'].mem, by['wx-new'].aps, by['wx-new'].clients, by['wx-new'].version], [null, null, null, null, ''], 'not read: null - the page says "not read"');
  assert.deepEqual([by['wx-ok'].cpu, by['wx-ok'].mem, by['wx-ok'].version, by['wx-ok'].change_account, by['wx-ok'].changes_on], [20, 40, 'R5447P03', false, false]);
  assert.equal(O[O.length - 1].id, 'wx-ok');
});

async function setup() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wlan-ov-')), secrets = path.join(dir, 'secrets.json'); fs.writeFileSync(secrets, '{}', { mode: 0o600 });
  const state = await createState({ dir: path.join(dir, 'state') }), config = { netops: { enabled: false }, state_dir: path.join(dir, 'state') };
  Object.defineProperty(config, 'secrets', { value: {}, enumerable: false, writable: true }); Object.defineProperty(config, '_paths', { value: { secrets }, enumerable: false });
  const wx = fakeWx(), runs = [], log = { info() {}, warn() {}, error() {}, every() {} };
  const poller = { snapshot: () => null, snapshots: () => ({}), stats: () => ({}), forget() {}, start() {}, pollDevice: async (id) => ({ device_id: id, ok: true }) };
  const N = routes.createNetops({ state, config, log, poller, cliRunner: async (req, ms) => { if (req.op === 'run') runs.push(req.commands.slice()); return wx.fn(req, ms); } });
  const api = fakeApi({ realRanks: true }), deps = { state, config, log, netops: N, noTimers: true };
  routes.register(api, deps); W.register(api, deps);
  N.inventory.put({ id: 'wx-syn', name: 'WX2880X-SYN', vendor: 'h3c-comware', ip: '10.20.30.2', site: 'HQ (synthetic)', role: 'wlc' }, 'admin');
  N.inventory.setCredentials('wx-syn', { ssh: { username: 'zyb-ro', password: 'Read-only-1' } }, 'admin');
  await N.cli.fetchHostKey('wx-syn'); N.cli.trustHostKey('wx-syn', 'SHA256:wx2880x', 'admin');
  return { api, N, wx, runs, deps, done: () => fs.rmSync(dir, { recursive: true, force: true }) };
}
const U = '/api/soc/netops/h3c-wlan';

test('the controller\'s load: read with the 10-minute reads (never with the version reads), parsed; not answered → not read; the AP fleet worst first', async () => {
  const e = await setup();
  try {
    await e.api.call('POST', U + '/controllers/wx-syn/read', { role: 'operator', user: 'omar.syn' });
    assert.ok(e.runs[0].length <= 10 && !e.runs[0].includes('display cpu-usage'), 'with the version reads: no load reads (10 commands at most)');
    let v = (await e.api.call('GET', U, { role: 'viewer' })).body, c = v.controllers_overview[0];
    assert.deepEqual([c.cpu, c.mem, c.aps, c.aps_up, c.clients, c.version], [null, null, 6, 5, v.clients.total, 'R5447P03'], 'CPU / memory not read yet: null');
    e.wx.S.override['display cpu-usage'] = 'Slot 1 CPU 0 CPU usage:\n      23% in last 5 seconds\n      27% in last 1 minute\n      25% in last 5 minutes';
    e.wx.S.override['display memory'] = 'Memory statistics are measured in KB:\nSlot 1:\n             Total      Used      Free    Shared   Buffers    Cached   FreeRatio\nMem:       8000000   2000000   6000000         0      1000     30000       75.0%';
    await e.deps.h3cWlan.read('wx-syn');
    assert.ok(e.runs[1].includes('display cpu-usage') && e.runs[1].includes('display memory') && !e.runs[1].includes('display version') && e.runs[1].length <= 10);
    v = (await e.api.call('GET', U, { role: 'viewer' })).body; c = v.controllers_overview[0];
    assert.deepEqual([c.cpu, c.mem], [27, 25], 'CPU 27 % (last minute), memory 25 % used');
    // the AP fleet: AP-03 (down) first; each AP with its findings and busiest radio
    const F = v.ap_fleet; assert.equal(F[0].name, 'AP-03'); assert.equal(F[0].state, 'down'); assert.equal(F.length, 6);
    const a5 = F.find((x) => x.name === 'AP-05'); assert.equal(a5.busiest.util_pct, 82); assert.ok(a5.findings >= 1);
    assert.ok(F.every((x) => 'group' in x && 'model' in x && 'controller' in x));
  } finally { e.done(); }
});

test('Maintain: Back up now (operator, audited, this controller only) and the manual firmware plan (validated, four-eyes, audited)', async () => {
  const e = await setup();
  try {
    const bk = (who, id) => e.api.call('POST', U + '/controllers/' + id + '/backup', { role: who, user: who + '.syn', body: {} });
    assert.equal((await bk('viewer', 'wx-syn')).status, 403);
    e.wx.S.override['display current-configuration'] = '#\n sysname WX2880X-SYN\n#\nreturn';
    const r = await bk('operator', 'wx-syn'); assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.read, 1);
    assert.equal((await bk('operator', 'nope-ctl')).status, 404);
    assert.ok(e.api.audits.some((a) => a.action === 'netops.h3cwlan.backup' && a.target === 'wx-syn' && a.user === 'operator.syn'));
    assert.equal((await e.api.call('GET', U, { role: 'viewer' })).body.controllers_overview[0].backup.state, 'ok');
    const P = (b, who) => e.api.call('POST', U + '/changes', { role: who || 'operator', user: (who || 'operator') + '.syn', body: Object.assign({ controller: 'wx-syn', action: 'upgrade', reason: 'release behind the baseline (synthetic)' }, b) });
    assert.equal((await P({ target: 'R5447P05' }, 'viewer')).status, 403);
    let x = await P({ target: '5447', window: '2026-12-10T02:00' }); assert.equal(x.status, 400); assert.match(x.body.error, /^target:/);
    x = await P({ target: 'R5447P05', window: 'tonight' }); assert.equal(x.status, 400); assert.match(x.body.error, /^window:/);
    await e.api.call('POST', U + '/controllers/wx-syn/read', { role: 'operator', user: 'omar.syn' });   // the running release
    x = await P({ target: 'R5447P05', window: '2026-12-10T02:00' }); assert.equal(x.status, 200, JSON.stringify(x.body));
    assert.match(x.body.title, /Upgrade WX2880X-SYN to R5447P05 \(H3C wireless - manual/); assert.ok(x.body.rollback.some((l) => /R5447P03/.test(l)), 'how to go back names the running release');
    assert.equal((await e.api.call('POST', '/api/soc/netops/changes/' + x.body.id + '/decide', { role: 'admin', user: 'operator.syn', body: { decision: 'approved' } })).status, 403, 'the proposer does not approve');
    assert.ok(e.api.audits.some((a) => a.action === 'netops.h3cwlan.propose' && a.detail.type === 'upgrade'));
    assert.equal((await e.api.call('GET', U, { role: 'viewer' })).body.controllers_overview[0].plans_open.length, 1, 'the plan shows on the controller');
  } finally { e.done(); }
});
