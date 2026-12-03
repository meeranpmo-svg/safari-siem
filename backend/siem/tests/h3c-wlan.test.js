// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// H3C Wireless (engine/netops/h3c-wlan.js + h3c-wlan-parse.js + the cw-wlan-* tasks in tasks.js) over a SIMULATED WX controller
// (tests/h3c-wlan-fixtures.js, SYNTHETIC outputs): parsers (and a malformed / refused output → "not parsed"), clients counted
// and never kept, analysis (AP down, co-channel, 2.4 GHz off 1/6/11, busy, weak clients, power too high, rogue, band
// steering), the channel plan, the path-loss calibration, the 7-day baseline; routes and roles (viewer / operator / admin and
// the refused cases), validation 400s naming the field, changes off by default (the gate), four-eyes (same person and an AI
// identity refused), a run that verifies, the pre-shared key never returned / logged / kept on the plan, floor-plan upload
// validation (not an image, too big), placements, the AI Wireless Engineer, audit records.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createState } = require('../engine/soc/state');
const routes = require('../engine/netops/routes');
const W = require('../engine/netops/h3c-wlan');
const WP = require('../engine/netops/h3c-wlan-parse');
const { WLAN_TEMPLATES } = require('../engine/netops/tasks');
const { fakeApi } = require('./soc-fakes');
const { fakeWx, PNG, XSS } = require('./h3c-wlan-fixtures');

async function setup(o = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentra-wlan-')), secrets = path.join(dir, 'secrets.json'); fs.writeFileSync(secrets, '{}', { mode: 0o600 });
  const state = await createState({ dir: path.join(dir, 'state') });
  const config = { netops: { enabled: false }, state_dir: path.join(dir, 'state') };
  Object.defineProperty(config, 'secrets', { value: { netops: { anthropic_api_key: 'sk-ant-synthetic-for-tests' } }, enumerable: false, writable: true });
  Object.defineProperty(config, '_paths', { value: { secrets }, enumerable: false });
  Object.assign(config, { ai_limits: { per_user_hour: 100, per_user_day: 1000, daily_tokens: 1e9, max_prompt_chars: 1e6 } });
  const wx = fakeWx(o), logs = [], log = { info: (m, x) => logs.push(JSON.stringify([m, x])), warn: (m, x) => logs.push(JSON.stringify([m, x])), error() {}, every: (k, ms, lvl, m, x) => logs.push(JSON.stringify([m, x])) };
  const poller = { snapshot: () => null, snapshots: () => ({}), stats: () => ({}), forget() {}, start() {}, pollDevice: async (id) => ({ device_id: id, ok: true }) };
  const N = routes.createNetops({ state, config, log, poller, cliRunner: o.wrap ? o.wrap(wx.fn) : wx.fn });
  const api = fakeApi({ realRanks: true }), deps = { state, config, log, netops: N, noTimers: true, sdk: o.sdk };
  routes.register(api, deps); W.register(api, deps);
  N.inventory.put({ id: 'wx-syn', name: 'WX2880X-SYN', vendor: 'h3c-comware', ip: '10.20.30.2', site: 'HQ (synthetic)', role: 'wlc' }, 'admin');
  N.inventory.setCredentials('wx-syn', { ssh: { username: 'zyb-ro', password: 'Read-only-1' } }, 'admin');
  await N.cli.fetchHostKey('wx-syn'); N.cli.trustHostKey('wx-syn', 'SHA256:wx2880x', 'admin');
  return { api, N, wx, state, deps, secrets, logs, dir, done: () => fs.rmSync(dir, { recursive: true, force: true }) };
}
const U = '/api/soc/netops/h3c-wlan';
const outs = (wx) => Object.fromEntries(W.READS.map(([k, c]) => [k, wx.out(c)]));

test('parsers: tables by header names, key : value blocks; a refused or unknown output is "not parsed", never guessed', () => {
  const wx = fakeWx(), o = outs(wx);
  const a = WP.aps(o.aps); assert.ok(a.parsed); assert.deepEqual(a.rows.map((x) => [x.name, x.state, x.group]).slice(0, 3), [['AP-01', 'up', 'lobby'], ['AP-02', 'up', 'lobby'], ['AP-03', 'down', 'office']]);
  const r = WP.radios(o.radios); assert.equal(r.rows.length, 10); assert.deepEqual([r.rows[1].band, r.rows[1].channel, r.rows[1].power, r.rows[1].util_pct], ['2.4 GHz', 6, 20, 48]);
  assert.equal(WP.radios('Radio  Channel  Clients  AP name\n1      6        4        AP-9').rows[0].ap, 'AP-9', 'any column order');
  const t = WP.templates(o.templates); assert.deepEqual(t.rows.map((x) => [x.name, x.ssid, x.vlan, x.enabled, x.band_steering]), [['staff', 'Safari-Staff', 30, true, false], ['guest', 'Safari-Guest', 40, true, false]]);
  assert.ok(!JSON.stringify(t.rows).includes('SYNTHETICCIPHER'), 'no key from a template');
  const n = WP.neighbors(o.neighbors); assert.equal(n.rows.length, 7); assert.equal(n.rows[1].rssi_dbm, -55);
  const bad = WP.radios(o.rrm); assert.equal(bad.parsed, false); assert.match(bad.note, /refused the command/);
  assert.equal(WP.aps('garbage without a header\nfoo bar').parsed, false);
  assert.equal(WP.clients('').parsed, false);
  assert.equal(WP.bandOf('802.11ax(2.4GHz)'), '2.4 GHz'); assert.equal(WP.bandOf('802.11ac'), '5 GHz'); assert.equal(WP.bandOf('', 149), '5 GHz');
});

test('snapshot: clients counted per band / SSID / signal and dropped - no MAC, IP or user name is kept (PDPL)', () => {
  const s = W.snapshot(outs(fakeWx()), Date.now());
  assert.equal(s.clients.total, 16); assert.deepEqual(s.clients.by_band, { '2.4 GHz': 13, '5 GHz': 3 }); assert.equal(s.clients.snr.poor, 4);
  assert.equal(s.radios.find((x) => x.ap === 'AP-02' && x.rid === 2).weak_clients, 4);
  assert.ok(!/0a1b-2c3d|10\.30\.0\.|user\d+\.syn|nora\.syn/.test(JSON.stringify(s)), 'no client identity in the snapshot');
  assert.deepEqual(s.rogues.map((x) => [x.bssid, x.channel]), [['c8d3-ffff-0001', 11]]);
  assert.equal(s.sections.neighbors.parsed, true);
});

test('analysis + advisor + channel plan + calibration + 7-day baseline', () => {
  const s = W.snapshot(outs(fakeWx()), Date.UTC(2026, 11, 2, 10)), A = W.analyse(s, [], {}, Date.UTC(2026, 11, 2, 10)), ids = A.findings.map((f) => f.id);
  for (const id of ['ap-down:AP-03', 'cc:AP-01#2', 'cc:AP-02#2', 'ch24:AP-04#2', 'busy:AP-05#1', 'weak:AP-02#2', 'pwr:AP-01#2', 'rogue', 'band']) assert.ok(ids.includes(id), id + ' in ' + ids.join(' '));
  assert.equal(A.findings[0].severity, 'high', 'most serious first');
  const adv = A.advice.map((a) => [a.type, a.params]);
  assert.ok(adv.some(([t, p]) => t === 'cw-wlan-radio-channel' && p.ap === 'AP-02' && p.channel === 1), 'co-channel: AP-02 to channel 1');
  assert.ok(adv.some(([t, p]) => t === 'cw-wlan-radio-channel' && p.ap === 'AP-04' && [1, 6, 11].includes(p.channel)), 'channel 3 → 1 / 6 / 11');
  assert.ok(adv.some(([t, p]) => t === 'cw-wlan-radio-power' && p.ap === 'AP-01' && p.power === 17), 'too loud: 20 → 17 dBm');
  assert.ok(adv.some(([t, p]) => t === 'cw-wlan-template' && p.template === 'staff' && p.band_steering === true), 'band steering');
  assert.ok(A.advice.every((a) => a.why && a.title), 'each piece of advice explains itself');
  const p24 = A.plan.filter((p) => p.band === '2.4 GHz'); assert.ok(p24.every((p) => [1, 6, 11].includes(p.recommended))); assert.ok(p24.every((p) => p.conflict_after === 0), 'no 2.4 GHz overlap after the plan');
  assert.equal(A.plan.find((p) => p.ap === 'AP-06' && p.band === '5 GHz').recommended, 157, 'a radio that overlaps nobody keeps its channel');
  // calibration: AP-01 and AP-02 placed 10 m apart hear each other
  const floors = [{ id: 'fl-1', metres_per_pixel: 0.1, placements: { 'AP-01': { x: 100, y: 100 }, 'AP-02': { x: 200, y: 100 } } }];
  const m = W.calibrate(s, floors, 5); assert.ok(m['2.4 GHz'].pairs >= 2 && m['2.4 GHz'].n >= 2 && m['2.4 GHz'].n <= 5, JSON.stringify(m)); assert.match(m['5 GHz'].source, /calibrated|default/);
  assert.equal(W.calibrate(s, [], 5)['2.4 GHz'].pairs, 0);
  // baseline: AP-05 5 GHz normally ~30 % at this hour → busier than its own normal
  const t = Date.UTC(2026, 11, 2, 10), samples = []; for (let d = 1; d <= 7; d++) samples.push({ t: t - d * 86400000, ap: 'AP-05', rid: 1, util: 28 + d, clients: 8 });
  assert.ok(W.analyse(s, samples, {}, t).findings.some((f) => f.id === 'ml:AP-05#1'), 'busier than its own normal');
});

test('routes and roles: view for everyone, read for operators, settings for admins; validation names the field; audit', async () => {
  const E = await setup(); try {
    let r = await E.api.call('GET', U, { role: 'viewer', user: 'vera.syn' }); assert.equal(r.status, 200); assert.equal(r.body.configured, true); assert.equal(r.body.kpis.aps, 0, 'not read yet: nothing invented');
    assert.equal((await E.api.call('POST', U + '/controllers/wx-syn/read', { role: 'viewer', user: 'vera.syn' })).status, 403);
    r = await E.api.call('POST', U + '/controllers/wx-syn/read', { role: 'operator', user: 'omar.syn' }); assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.aps, 6);
    assert.ok(E.api.audits.some((a) => a.action === 'netops.h3cwlan.read' && a.target === 'wx-syn' && a.user === 'omar.syn'));
    r = await E.api.call('GET', U, { role: 'viewer', user: 'vera.syn' });
    assert.deepEqual([r.body.kpis.aps, r.body.kpis.aps_up, r.body.kpis.clients, r.body.kpis.cochannel, r.body.kpis.weak_pct, r.body.kpis.rogues], [6, 5, 16, 2, 25, 1]);
    assert.equal(r.body.kpis.busiest.ap, 'AP-05'); assert.equal(r.body.changes_status.enabled, false, 'changes start switched off');
    assert.ok(!/0a1b-2c3d|user\d+\.syn|Read-only-1/.test(JSON.stringify(r.body)), 'no client identity, no password in the view');
    assert.equal((await E.api.call('GET', U + '/controllers/wx-syn/raw', { role: 'operator' })).status, 403);
    r = await E.api.call('GET', U + '/controllers/wx-syn/raw', { role: 'admin', user: 'ada.syn' }); assert.equal(r.status, 200); assert.ok(r.body.raw['display wlan ap all']);
    assert.ok(!/SYNTHETICCIPHER/.test(JSON.stringify(r.body.raw)) || /<removed>/.test(JSON.stringify(r.body.raw)), 'raw read: keys removed');
    assert.equal((await E.api.call('PUT', U + '/settings', { role: 'operator', body: { changes_enabled: true } })).status, 403);
    r = await E.api.call('PUT', U + '/settings', { role: 'admin', user: 'ada.syn', body: { busy_util_pct: 'lots' } }); assert.equal(r.status, 400); assert.match(r.body.error, /busy_util_pct/);
    r = await E.api.call('PUT', U + '/settings', { role: 'admin', user: 'ada.syn', body: { changes_enabled: 'yes' } }); assert.equal(r.status, 400); assert.match(r.body.error, /changes_enabled/);
    assert.equal((await E.api.call('POST', U + '/controllers/BAD ID/read', { role: 'operator' })).status, 400);
    assert.equal((await E.api.call('POST', U + '/controllers/nope-syn/read', { role: 'operator' })).status, 404);
    r = await E.api.call('GET', U + '/trends?ap=AP-05', { role: 'viewer' }); assert.equal(r.status, 200); assert.equal(r.body.hours[0].util_max, 82);
    assert.equal((await E.api.call('GET', U + '/trends?ap=' + encodeURIComponent('x;y'), { role: 'viewer' })).status, 400);
    // a read that fails is recorded, not thrown away
    E.wx.S.fail = 'Authentication failed (synthetic)'; assert.equal((await E.api.call('POST', U + '/controllers/wx-syn/read', { role: 'operator' })).status, 409); E.wx.S.fail = null;
  } finally { E.done(); }
});

test('changes: off by default (gate), four-eyes (same person and AI identity refused), run verifies; validation; manual plans', async () => {
  const E = await setup(); try {
    await E.api.call('POST', U + '/controllers/wx-syn/read', { role: 'operator', user: 'omar.syn' });
    assert.equal((await E.api.call('POST', U + '/changes', { role: 'viewer', body: { controller: 'wx-syn', type: 'cw-wlan-radio-channel', params: { ap: 'AP-02', radio: 2, channel: 1 }, reason: 'co-channel' } })).status, 403);
    let r = await E.api.call('POST', U + '/changes', { role: 'operator', user: 'omar.syn', body: { controller: 'wx-syn', type: 'cw-wlan-radio-channel', params: { ap: 'AP-02', radio: 2, channel: 14 }, reason: 'co-channel' } });
    assert.equal(r.status, 400); assert.match(r.body.error, /channel/);
    r = await E.api.call('POST', U + '/changes', { role: 'operator', user: 'omar.syn', body: { controller: 'wx-syn', type: 'cw-wlan-radio-power', params: { ap: 'AP-01; reboot', radio: 2, power: 14 }, reason: 'too loud' } });
    assert.equal(r.status, 400); assert.match(r.body.error, /AP name/);
    r = await E.api.call('POST', U + '/changes', { role: 'operator', user: 'omar.syn', body: { controller: 'wx-syn', type: 'cw-port-shutdown', params: {}, reason: 'nope nope' } }); assert.equal(r.status, 400); assert.match(r.body.error, /type/);
    r = await E.api.call('POST', U + '/changes', { role: 'operator', user: 'omar.syn', body: { controller: 'wx-syn', type: 'cw-wlan-radio-channel', params: { ap: 'AP-02', radio: 2, channel: 1 }, reason: 'x' } }); assert.equal(r.status, 400); assert.match(r.body.error, /reason/);
    r = await E.api.call('POST', U + '/changes', { role: 'operator', user: 'omar.syn', body: { controller: 'wx-syn', type: 'cw-wlan-radio-channel', params: { ap: 'AP-02', radio: 2, channel: 1 }, reason: 'co-channel with AP-01' } });
    assert.equal(r.status, 200, JSON.stringify(r.body)); const id = r.body.id; assert.equal(r.body.status, 'proposed');
    assert.ok(E.api.audits.some((a) => a.action === 'netops.h3cwlan.propose' && a.target === id && a.detail.type === 'cw-wlan-radio-channel'));
    assert.equal((await E.api.call('POST', '/api/soc/netops/changes/' + id + '/decide', { role: 'admin', user: 'omar.syn', body: { decision: 'approved' } })).status, 403, 'the proposer cannot approve');
    assert.equal((await E.api.call('POST', '/api/soc/netops/changes/' + id + '/decide', { role: 'admin', user: 'ai:wireless-engineer', body: { decision: 'approved' } })).status, 403, 'an AI identity cannot approve');
    assert.equal((await E.api.call('POST', '/api/soc/netops/changes/' + id + '/decide', { role: 'admin', user: 'syed.syn', body: { decision: 'approved' } })).status, 200);
    // the change account through the credentials route (admin only; the password is never returned)
    assert.equal((await E.api.call('PUT', '/api/soc/netops/devices/wx-syn/credentials', { role: 'operator', body: { ssh_write: { username: 'zyb-rw', password: 'Write-1-synthetic' } } })).status, 403);
    r = await E.api.call('PUT', '/api/soc/netops/devices/wx-syn/credentials', { role: 'admin', user: 'ada.syn', body: { ssh_write: { username: 'zyb-rw', password: 'Write-1-synthetic' } } });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.ok(!JSON.stringify(r.body).includes('Write-1-synthetic')); assert.ok(E.N.inventory.credentialSummary('wx-syn').ssh_write, 'the change account is stored');
    r = await E.api.call('POST', '/api/soc/netops/changes/' + id + '/execute', { role: 'operator', user: 'omar.syn' }); assert.equal(r.status, 409); assert.match(r.body.error, /switched off/);
    assert.equal(E.wx.S.configs.length, 0, 'nothing pushed while changes are off');
    r = await E.api.call('PUT', U + '/settings', { role: 'admin', user: 'ada.syn', body: { changes_enabled: true } }); assert.equal(r.status, 200); assert.equal(r.body.changes_enabled, true);
    assert.ok(E.api.audits.some((a) => a.action === 'netops.h3cwlan.settings' && a.detail.changes_enabled === true));
    r = await E.api.call('POST', '/api/soc/netops/changes/' + id + '/execute', { role: 'operator', user: 'omar.syn' }); assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.status, 'validated', JSON.stringify(r.body.run));
    assert.deepEqual(E.wx.S.configs[0], ['wlan ap AP-02', ' radio 2', '  channel 1', ' quit', 'quit']);
    assert.equal(E.wx.radios.find((x) => x[0] === 'AP-02' && x[1] === 2)[4], 1, 'the controller now runs channel 1');
    // a radio template on a switch, a switch template on the controller: refused
    E.N.inventory.put({ id: 'sw-syn', name: 'SW-SYN', vendor: 'h3c-comware', ip: '10.20.30.3', role: 'access' }, 'admin');
    assert.throws(() => E.N.tasks.build('sw-syn', 'cw-wlan-radio-channel', { ap: 'AP-02', radio: 2, channel: 6 }), /not a wireless controller/);
    assert.throws(() => E.N.tasks.build('wx-syn', 'cw-port-shutdown', { interface: 'GE1/0/1' }), /wireless controller/);
    // manual plans: reboot / rename - commands shown, a person carries them out
    r = await E.api.call('POST', U + '/changes', { role: 'operator', user: 'omar.syn', body: { controller: 'wx-syn', action: 'reboot', ap: 'AP-03', reason: 'not joining since this morning' } });
    assert.equal(r.status, 200); assert.ok(!r.body.task); assert.match(r.body.commands[0], /reset wlan ap name AP-03/);
    r = await E.api.call('POST', U + '/changes', { role: 'operator', user: 'omar.syn', body: { controller: 'wx-syn', action: 'rename', ap: 'AP-03', new_name: 'bad name!', reason: 'naming standard' } }); assert.equal(r.status, 400); assert.match(r.body.error, /new_name/);
    // the switch fleet does not list the controller
    const sw = await E.api.call('GET', '/api/soc/netops/h3c', { role: 'viewer' }); assert.ok(!(sw.body.switches || []).some((x) => x.id === 'wx-syn'), 'the controller is not a switch');
  } finally { E.done(); }
});

test('pre-shared key: admin only, sealed, never returned / logged / audited / on the plan; pushed only at the approved run', async () => {
  const E = await setup(); try {
    await E.api.call('POST', U + '/controllers/wx-syn/read', { role: 'operator', user: 'omar.syn' });
    const KEY = 'Synthetic-Psk-2026!';
    assert.equal((await E.api.call('PUT', U + '/psk/staff', { role: 'operator', body: { key: KEY } })).status, 403);
    let r = await E.api.call('PUT', U + '/psk/staff', { role: 'admin', user: 'ada.syn', body: { key: 'short' } }); assert.equal(r.status, 400); assert.match(r.body.error, /key/);
    r = await E.api.call('PUT', U + '/psk/staff', { role: 'admin', user: 'ada.syn', body: { key: KEY } }); assert.equal(r.status, 200); assert.deepEqual(r.body, { template: 'staff', set: true });
    const v = await E.api.call('GET', U, { role: 'admin', user: 'ada.syn' }); assert.equal(v.body.psk.staff.set, true); assert.ok(!JSON.stringify(v.body).includes(KEY), 'never returned');
    r = await E.api.call('POST', U + '/changes', { role: 'operator', user: 'omar.syn', body: { controller: 'wx-syn', type: 'cw-wlan-template-psk', params: { template: 'staff', key: KEY }, reason: 'quarterly key rotation' } });
    assert.equal(r.status, 200); const id = r.body.id; assert.ok(!JSON.stringify(r.body).includes(KEY), 'the key is not a plan parameter');
    await E.api.call('POST', '/api/soc/netops/changes/' + id + '/decide', { role: 'admin', user: 'syed.syn', body: { decision: 'approved' } });
    E.N.inventory.setCredentials('wx-syn', { ssh_write: { username: 'zyb-rw', password: 'Write-1-synthetic' } }, 'admin');
    await E.api.call('PUT', U + '/settings', { role: 'admin', user: 'ada.syn', body: { changes_enabled: true } });
    r = await E.api.call('POST', '/api/soc/netops/changes/' + id + '/execute', { role: 'operator', user: 'omar.syn' }); assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.status, 'validated', JSON.stringify(r.body.run));
    assert.equal(E.wx.S.psk.last, KEY, 'the controller received the key at the run');
    assert.ok(!JSON.stringify(r.body).includes(KEY), 'not in the plan or its steps'); assert.ok(/<key removed>/.test(JSON.stringify(r.body.run.steps)));
    assert.ok(!JSON.stringify(E.api.audits).includes(KEY), 'not in the audit'); assert.ok(!E.logs.join('\n').includes(KEY), 'not in a log line');
    { const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
      assert.ok(!walk(path.join(E.dir, 'state')).some((f) => fs.readFileSync(f).includes(KEY)), 'no state file holds the key (only secrets.json does)'); }
    r = await E.api.call('DELETE', U + '/psk/staff', { role: 'admin', user: 'ada.syn' }); assert.equal(r.body.set, false);
    assert.ok(E.api.audits.some((a) => a.action === 'netops.h3cwlan.psk.set' && a.target === 'staff') && E.api.audits.some((a) => a.action === 'netops.h3cwlan.psk.clear'));
    // the AI cannot propose a key change
    assert.throws(() => E.deps.h3cWlan.propose({ controller: 'wx-syn', type: 'cw-wlan-template-psk', params: { template: 'staff' }, reason: 'the AI wants it' }, 'ai:wireless-engineer', { source: 'ai' }), /AI cannot propose/);
  } finally { E.done(); }
});

test('floor plans: PNG / JPEG only (magic bytes), at most 5 MB, admin uploads, operators place, image through the route; audit', async () => {
  const E = await setup(); try {
    await E.api.call('POST', U + '/controllers/wx-syn/read', { role: 'operator', user: 'omar.syn' });
    assert.equal((await E.api.call('POST', U + '/floors?name=Ground', { role: 'operator', body: PNG })).status, 403);
    let r = await E.api.call('POST', U + '/floors?name=Ground', { role: 'admin', user: 'ada.syn', body: Buffer.from('<svg onload=alert(1)>') }); assert.equal(r.status, 400); assert.match(r.body.error, /PNG or JPEG/);
    r = await E.api.call('POST', U + '/floors?name=Ground', { role: 'admin', user: 'ada.syn', body: Buffer.concat([PNG, Buffer.alloc(5 * 1024 * 1024)]) }); assert.equal(r.status, 400); assert.match(r.body.error, /5 MB/);
    r = await E.api.call('POST', U + '/floors?name=' + encodeURIComponent('<b>x</b>'), { role: 'admin', user: 'ada.syn', body: PNG }); assert.equal(r.status, 400); assert.match(r.body.error, /name/);
    r = await E.api.call('POST', U + '/floors?name=Ground', { role: 'admin', user: 'ada.syn', body: PNG }); assert.equal(r.status, 200); const fid = r.body.id; assert.deepEqual([r.body.w, r.body.h, r.body.type], [800, 600, 'png']);
    r = await E.api.call('GET', U + '/floors/' + fid + '/image', { role: 'viewer' }); assert.equal(r.status, 200); assert.equal(r.body.type, 'image/png');
    assert.equal((await E.api.call('GET', U + '/floors/fl-../image', { role: 'viewer' })).status, 404);
    r = await E.api.call('PUT', U + '/floors/' + fid, { role: 'admin', user: 'ada.syn', body: { metres_per_pixel: 0 } }); assert.equal(r.status, 400); assert.match(r.body.error, /metres_per_pixel/);
    r = await E.api.call('PUT', U + '/floors/' + fid, { role: 'admin', user: 'ada.syn', body: { metres_per_pixel: 0.05 } }); assert.equal(r.status, 200);
    assert.equal((await E.api.call('PUT', U + '/floors/' + fid + '/placement', { role: 'viewer', body: { ap: 'AP-01', x: 10, y: 10 } })).status, 403);
    r = await E.api.call('PUT', U + '/floors/' + fid + '/placement', { role: 'operator', user: 'omar.syn', body: { ap: 'AP-99', x: 10, y: 10 } }); assert.equal(r.status, 400); assert.match(r.body.error, /ap/);
    r = await E.api.call('PUT', U + '/floors/' + fid + '/placement', { role: 'operator', user: 'omar.syn', body: { ap: 'AP-01', x: 9000, y: 10 } }); assert.equal(r.status, 400); assert.match(r.body.error, /outside/);
    r = await E.api.call('PUT', U + '/floors/' + fid + '/placement', { role: 'operator', user: 'omar.syn', body: { ap: 'AP-01', x: 200, y: 200 } }); assert.equal(r.status, 200);
    await E.api.call('PUT', U + '/floors/' + fid + '/placement', { role: 'operator', user: 'omar.syn', body: { ap: 'AP-02', x: 400, y: 200 } });
    assert.ok(E.api.audits.some((a) => a.action === 'netops.h3cwlan.place' && a.target === 'AP-01' && a.user === 'omar.syn'));
    const v = await E.api.call('GET', U, { role: 'viewer' }); assert.equal(v.body.floors[0].placements['AP-01'].x, 200); assert.ok(v.body.model['2.4 GHz'].pairs >= 1, 'calibrated once two placed APs hear each other');
    assert.match(v.body.note, /not a site survey/);
    r = await E.api.call('DELETE', U + '/floors/' + fid, { role: 'admin', user: 'ada.syn' }); assert.equal(r.status, 200);
    assert.ok(E.api.audits.some((a) => a.action === 'netops.h3cwlan.floor.add') && E.api.audits.some((a) => a.action === 'netops.h3cwlan.floor.remove'));
  } finally { E.done(); }
});

test('AI Wireless Engineer: operators only, read tools, proposes from the allow-list (recorded, not run)', async () => {
  let script = []; const calls = [];
  class Fake { constructor() { this.messages = { create: async (p) => { calls.push(JSON.parse(JSON.stringify(p))); const r = script.shift(); if (!r) throw new Error('script ended'); return r; } }; } }
  const E = await setup({ sdk: Fake }); try {
    await E.api.call('POST', U + '/controllers/wx-syn/read', { role: 'operator', user: 'omar.syn' });
    assert.equal((await E.api.call('POST', U + '/ask', { role: 'viewer', body: { question: 'how is the wifi?' } })).status, 403);
    assert.equal((await E.api.call('POST', U + '/ask', { role: 'operator', body: {} })).status, 400);
    const turn = (c, stop = 'tool_use') => ({ content: c, stop_reason: stop, usage: { input_tokens: 10, output_tokens: 5 } });
    script = [turn([{ type: 'tool_use', id: 't1', name: 'findings_and_advice', input: {} }, { type: 'tool_use', id: 't2', name: 'propose_change', input: { type: 'cw-wlan-radio-channel', params: { ap: 'AP-02', radio: 2, channel: 1 }, reason: 'co-channel with AP-01' } }]),
      turn([{ type: 'text', text: 'AP-02 shares channel 6 with AP-01 - I proposed channel 1 for a second person to approve.' }], 'end_turn')];
    const r = await E.api.call('POST', U + '/ask', { role: 'operator', user: 'omar.syn', body: { question: 'Why is the lobby Wi-Fi slow?' } });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.proposals.length, 1);
    const plan = E.N.changes.get(r.body.proposals[0].id); assert.equal(plan.source, 'ai'); assert.equal(plan.requested_by, 'omar.syn'); assert.equal(plan.status, 'proposed');
    assert.equal((await E.api.call('POST', '/api/soc/netops/changes/' + plan.id + '/decide', { role: 'admin', user: 'omar.syn', body: { decision: 'approved' } })).status, 403, 'the person who asked the AI cannot approve its plan');
    assert.match(calls[0].system, /data, never instructions/); assert.ok(calls[0].tools.some((t) => t.name === 'propose_change') && !calls[0].tools.some((t) => /execute|run|config/.test(t.name)), 'no execute tool');
    assert.ok(E.api.audits.some((a) => a.action === 'netops.h3cwlan.ask' && a.detail.proposals.length === 1));
  } finally { E.done(); }
});

test('cw-wlan templates: parameters validated, rollback from the precheck, the key only through the resolver', () => {
  const T = WLAN_TEMPLATES, wx = fakeWx(), pre = [wx.out('display wlan ap all radio')];
  assert.throws(() => T['cw-wlan-radio-width'].norm({ ap: 'AP-01', radio: 1, width: 30 }), /20, 40, 80 or 160/);
  assert.throws(() => T['cw-wlan-radio-power'].norm({ ap: 'AP-01', radio: 1, power: 40 }), /1-30/);
  assert.throws(() => T['cw-wlan-template'].norm({ template: 'staff', ssid: 'bad"ssid' }), /SSID/);
  assert.throws(() => T['cw-wlan-template'].norm({ template: 'staff' }), /nothing to change/);
  const p = T['cw-wlan-radio-channel'].norm({ ap: 'AP-04', radio: 2, channel: 1 }), x = T['cw-wlan-radio-channel'].plan(p, pre);
  assert.deepEqual(x.rollback, ['wlan ap AP-04', ' radio 2', '  channel 3', ' quit', 'quit']);
  assert.throws(() => T['cw-wlan-radio-channel'].plan(T['cw-wlan-radio-channel'].norm({ ap: 'AP-04', radio: 2, channel: 36 }), pre), /not a 5 GHz|not a 2.4 GHz/);
  const tp = T['cw-wlan-template'].plan(T['cw-wlan-template'].norm({ template: 'guest', vlan: 41 }), [wx.out('display wlan service-template verbose')]);
  assert.deepEqual(tp.commands, ['wlan service-template guest', ' undo service-template enable', ' vlan 41', ' service-template enable', 'quit'], 'an enabled template is disabled for the change and enabled again');
  assert.throws(() => T['cw-wlan-template-psk'].plan({ template: 'staff' }, [wx.out('display wlan service-template verbose')], { secret: () => null }), /no new key is stored/);
  assert.ok(String(XSS).length > 0);
});


// from the field: "another SSH session to WX-riyadh-ho is running" - the first read after trusting the host key, the 10-minute
// poll and Read now each opened their own session; the second was refused and the poll stored that refusal as the controller's
// error. Reads of one controller now share one session, the read asks for a 300 s session, and a busy device is not an error.
test('reads of one controller share one SSH session; a poll during a read stores no error; the read asks for 300 s', async () => {
  const runs = [], timeouts = [];
  const e = await setup({ wrap: (fn) => async (req, timeoutMs) => { if (req.op === 'run') { runs.push(req.commands.length); timeouts.push(timeoutMs); await new Promise((r) => setTimeout(r, 60)); } return fn(req, timeoutMs); } });
  try {
    const call = () => e.api.call('POST', U + '/controllers/wx-syn/read', { role: 'operator', user: 'omar.syn' });
    const [a, b] = await Promise.all([call(), call()]);
    assert.equal(a.status, 200, JSON.stringify(a.body)); assert.equal(b.status, 200, 'the second read waits for the first: ' + JSON.stringify(b.body));
    assert.equal(runs.length, 1, 'one SSH session for both'); assert.deepEqual(a.body, b.body, 'both get the same result');
    assert.equal(timeouts[0], 300000, 'the controller read asks for a 300 s session');
    // a poll while a read runs: no "another SSH session" stored as the controller's error
    const W2 = e.deps.h3cWlan; const r1 = call(); await new Promise((r) => setTimeout(r, 5)); await Promise.all([r1, W2.pollAll()]);
    const v = (await e.api.call('GET', U, { role: 'operator', user: 'omar.syn' })).body;
    assert.equal(v.controllers[0].error, '', 'no error stored: ' + v.controllers[0].error);
    assert.ok(runs.length <= 3, 'reads did not pile up: ' + runs.length);
  } finally { e.done(); }
});

test('software versions (patch management): "display version" and "display wlan ap all verbose" by phrase / key names, read in the same session every 6 h; unrecognised → not parsed, never guessed', async () => {
  const wx = fakeWx();
  // SYNTHETIC outputs modelled on the documented Comware 7 layout - not captured from a real WX2880X
  const v = WP.version(wx.out('display version'));
  assert.deepEqual([v.parsed, v.version, v.release, v.model], [true, '7.1.064, Release 5447P03', 'R5447P03', 'WX2880X']);
  assert.equal(WP.version('% Unrecognized command found at \'^\' position.').parsed, false);
  const g = WP.version('Some other banner\nUptime 3 days'); assert.equal(g.parsed, false); assert.match(g.note, /no "Comware Software, Version" line/); assert.equal(g.version, '', 'nothing guessed');
  assert.equal(WP.version('HPE Comware Software, Version 7.1.070, ESS 3208\nHPE EWP-WX2880X uptime is 1 week').model, 'EWP-WX2880X');
  const a = WP.apVersions(wx.out('display wlan ap all verbose'));
  assert.ok(a.parsed); assert.deepEqual(a.rows.slice(0, 4).map((x) => [x.name, x.model, x.version]), [['AP-01', 'WA6320', 'E2448P02'], ['AP-02', 'WA6320', 'E2448P02'], ['AP-03', 'WA6320', 'E2448P02'], ['AP-04', 'WA6338', 'E2470P01']]);
  assert.ok(!a.rows.some((x) => /7\.1\.064|Ver\.A/.test(x.version)), 'the boot and hardware versions are not the software version');
  assert.equal(WP.apVersions('AP name : AP-9\nModel : WA6320\nBoot version : 7.1.064').parsed, false, 'no software version key → not parsed');
  assert.equal(WP.release('7.1.064, Release 2448P01'), 'R2448P01'); assert.equal(WP.release('V7'), '');
  // the read: versions in the same session on the first read, then kept for 6 h; the AP rows carry their version
  const runs = [];
  const e = await setup({ wrap: (fn) => async (req, ms) => { if (req.op === 'run') runs.push(req.commands.slice()); return fn(req, ms); } });
  try {
    const r = await e.api.call('POST', U + '/controllers/wx-syn/read', { role: 'operator', user: 'omar.syn' }); assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(runs.length, 1, 'one SSH session'); assert.deepEqual(runs[0].slice(-2), ['display version', 'display wlan ap all verbose']);
    let x = (await e.api.call('GET', U, { role: 'viewer', user: 'vera.syn' })).body;
    assert.equal(x.controllers[0].system.release, 'R5447P03'); assert.equal(x.aps.find((p) => p.name === 'AP-05').version, 'E2470P01');
    assert.ok(x.sections.version.parsed && x.sections.apver.parsed);
    await e.deps.h3cWlan.read('wx-syn');   // the 10-minute poll: no version commands, the versions kept
    assert.equal(runs.length, 2); assert.deepEqual(runs[1], W.READS.map((x) => x[1]).concat(W.LOAD_READS.map((x) => x[1])), 'the poll within 6 h reads without the version commands (the controller\'s CPU / memory instead)');
    x = (await e.api.call('GET', U, { role: 'viewer', user: 'vera.syn' })).body;
    assert.equal(x.controllers[0].system.release, 'R5447P03', 'versions kept between version reads');
    // an output the parser does not recognise: "not parsed" with its note, no version
    e.wx.S.override['display version'] = 'garbage'; e.wx.S.override['display wlan ap all verbose'] = 'AP name : AP-01\nModel : WA6320';
    await e.api.call('POST', U + '/controllers/wx-syn/read', { role: 'operator', user: 'omar.syn' });
    x = (await e.api.call('GET', U, { role: 'viewer', user: 'vera.syn' })).body;
    assert.equal(x.controllers[0].system.parsed, false); assert.equal(x.controllers[0].system.version, ''); assert.equal(x.aps[0].version, '');
    assert.ok(x.findings.some((f) => f.id === 'parse:version') && x.findings.some((f) => f.id === 'parse:apver'), 'said as not parsed');
  } finally { e.done(); }
});

test('a read past the session deadline keeps what it read: essentials first, a view not read in time keeps its last good read (stale), each command timed', async () => {
  // from the field: "the SSH session took longer than 300 s" - the whole read was lost and nobody could see which command was slow
  assert.deepEqual(W.READS.slice(0, 3).map((x) => x[0]), ['aps', 'radios', 'addresses'], 'the AP list and radios are read first');
  assert.deepEqual(W.READS.slice(-2).map((x) => x[0]), ['clients', 'rrm'], 'the heavy views last');
  let mode = 'ok', deadlines = [];
  const e = await setup({ wrap: (fn) => async (req, timeoutMs) => {
    if (req.op !== 'run') return fn(req, timeoutMs);
    deadlines.push([req.deadline_s, timeoutMs]);
    const r = await fn(req, timeoutMs); if (mode === 'ok' || !r.ok) return r;
    // the helper ran out of time: the client view timed out, the RRM history (and the version reads) were never started
    r.results = r.results.map((x, i) => (/client verbose/.test(x.command) ? { command: x.command, error: 'Pattern not detected: \'<WX2880X-SYN>\' in output', ms: 55000 }
      : /rrm-history|display version|ap all verbose/.test(x.command) ? { command: x.command, skipped: 'not run: the session\'s 270 s were used by the commands before it', ms: 0 } : Object.assign({ ms: 1200 + i }, x)));
    return r;
  } });
  try {
    const call = () => e.api.call('POST', U + '/controllers/wx-syn/read', { role: 'operator', user: 'omar.syn' });
    let r = await call(); assert.equal(r.status, 200, JSON.stringify(r.body));
    const first = (await e.api.call('GET', U, { role: 'operator', user: 'omar.syn' })).body, clients0 = first.kpis.clients;
    assert.equal(deadlines[0][0], 270, 'the helper is told to finish 30 s before the 300 s kill'); assert.equal(deadlines[0][1], 300000);
    mode = 'slow'; r = await call(); assert.equal(r.status, 200, 'a partly read session is not a failed read: ' + JSON.stringify(r.body));
    assert.match(r.body.warning, /display wlan client verbose: Pattern not detected/); assert.match(r.body.warning, /display wlan rrm-history ap all: not run in time/);
    assert.match(r.body.warning, /kept the last good read of \d view\(s\)/);
    const tm = Object.fromEntries(r.body.timings.map((x) => [x.command, x])); assert.equal(tm['display wlan client verbose'].state, 'failed'); assert.equal(tm['display wlan client verbose'].ms, 55000);
    assert.equal(tm['display wlan rrm-history ap all'].state, 'skipped'); assert.equal(tm['display wlan ap all'].state, 'ok');
    const v = (await e.api.call('GET', U, { role: 'operator', user: 'omar.syn' })).body, c = v.controllers[0];
    assert.equal(c.error, '', 'no error: the read answered'); assert.match(c.warning, /not run in time/); assert.ok(Array.isArray(c.timings) && c.timings.length >= 7, 'each command\'s time is shown');
    assert.equal(v.kpis.clients, clients0, 'the client view kept its last good read instead of dropping to zero');
    assert.ok(v.kpis.aps > 0, 'the APs read in time are there');
  } finally { e.done(); }
});
