// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Network Estate & Licensing (engine/netops/estate.js) over a SYNTHETIC FortiManager fleet and switch poller: firewalls with an
// explainable risk score (each point with its reason); switches with ports up / with errors / hot; every FortiCare / FortiGuard
// licence with its days left, expired / due 30 / due 90, the 12-month renewal calendar and the co-term months; devices without
// support; firmware compliance per model; what the AI noticed with figures; suggested change plans (never executed); the route
// is a read for any signed-in user; nothing connected says what to connect.
const test = require('node:test');
const assert = require('node:assert/strict');
const E = require('../engine/netops/estate');

const T0 = Date.parse('2026-11-27T08:00:00Z'), day = (d) => new Date(T0 + d * 86400000).toISOString().slice(0, 10);
const FW = (name, o) => Object.assign({ name, serial: 'FG' + name, site: 'Riyadh', model: 'FortiGate-60F', firmware: '7.2.8', health: 'ok', conn: 'up', conf: 'in-sync', ha_mode: 'standalone', ha_members: [], links: [], findings: [], z: {}, res: { cpu: 20, mem: 40 },
  licences: [{ name: 'forticare', expires: day(200) }, { name: 'antivirus', expires: day(200) }] }, o || {});
function fakeFmg(devs) { return { status: () => ({ configured: true, last_poll_at: new Date(T0).toISOString() }), fleet: () => ({ status: {}, kpis: { tunnels: { up: 5, down: 1 } }, changes_open: 2, devices: devs,
  models: [{ model: 'FortiGate-60F', devices: 3, target: '7.2.8', newest: '7.4.4', versions: { '7.2.8': 1, '7.0.12': 2 } }] }) }; }
function fakeNet(sw) { return { inventory: { list: () => sw.map((x) => x.d) }, poller: { snapshot: (id) => (sw.find((x) => x.d.id === id) || {}).s || null } }; }

test('estate: firewalls risk with reasons, licences with the calendar, switches, firmware, noticed, suggestions', () => {
  const fmg = fakeFmg([
    FW('FW-SYN-DOWN', { conn: 'down', health: 'down', licences: [{ name: 'forticare', expires: day(-10) }, { name: 'ips', expires: day(20) }] }),
    FW('FW-SYN-SYNC', { conf: 'modified', firmware: '7.0.12', findings: [{ code: 'firmware', severity: 'medium' }], z: { cpu: 4.2 }, licences: [{ name: 'forticare', expires: day(60) }, { name: 'web_filtering', expires: day(60) }] }),
    FW('FW-SYN-OK', { firmware: '7.0.12', findings: [{ code: 'firmware', severity: 'medium' }] })]);
  const net = fakeNet([
    { d: { id: 's1', name: 'SW-SYN-CORE', vendor: 'h3c-comware', role: 'core', site: 'Riyadh', ip: '10.0.0.2' }, s: { ok: true, at: 'x', system: { model: 'S6520', version: '7.1', cpu_pct: 30, mem_pct: 50 },
      interfaces: [{ name: 'GE1/0/1', oper: 'up', util_in: 92 }, { name: 'GE1/0/2', oper: 'up', err_per_min: 3 }, { name: 'GE1/0/3', oper: 'down' }, { name: 'Vlan-interface1', oper: 'up', util_in: 99 }] } },
    { d: { id: 's2', name: 'SW-SYN-ACC', vendor: 'h3c-comware', role: 'access', site: 'Jeddah', ip: '10.1.0.2' }, s: { ok: false, reach: { loss_pct: 100 }, at: 'x', interfaces: [] } },
    { d: { id: 'f9', name: 'FW-STANDALONE', vendor: 'fortigate', role: 'firewall', site: 'Dammam', ip: '10.2.0.1' }, s: { ok: true, licenses: { serial: 'FGSA', items: [{ name: 'FortiCare Premium', kind: 'support', expires: day(5) }] } } }]);
  const v = E.createEstate({ fmgApi: fmg, netopsInstance: net, now: () => T0 }).build();
  assert.equal(v.kpis.firewalls, 3); assert.equal(v.kpis.fw_down, 1); assert.equal(v.kpis.out_of_sync, 1); assert.equal(v.kpis.switches, 2); assert.equal(v.kpis.sw_down, 1); assert.equal(v.kpis.changes_open, 2);
  const down = v.firewalls.find((d) => d.name === 'FW-SYN-DOWN');
  assert.equal(down.risk, 65, 'down 40 + licence expired 25'); assert.equal(v.risk[0].name, 'FW-SYN-DOWN'); assert.ok(v.risk[0].why.some((w) => /not connected/.test(w.reason)) && v.risk[0].why.some((w) => /expired/.test(w.reason)));
  const sync = v.risk.find((r) => r.name === 'FW-SYN-SYNC'); assert.ok(sync.why.some((w) => /out of sync/.test(w.reason)) && sync.why.some((w) => /firmware behind/.test(w.reason)) && sync.why.some((w) => /CPU unusual/.test(w.reason)));
  // switches: physical ports only, errors and hot ports, a switch not answering
  const core = v.switches.find((s) => s.name === 'SW-SYN-CORE'); assert.equal(core.ports, 3); assert.equal(core.ports_up, 2); assert.equal(core.err_ports, 1); assert.equal(core.hot_ports, 1);
  assert.equal(v.switches.find((s) => s.name === 'SW-SYN-ACC').up, false); assert.ok(!v.switches.some((s) => s.name === 'FW-STANDALONE'), 'a firewall is not a switch');
  // licences: names, kinds, days, counts, calendar, standalone FortiGate included, devices without support
  const L = v.licences;
  assert.ok(L.items.some((l) => l.device === 'FW-SYN-DOWN' && l.name === 'FortiCare support' && l.kind === 'support' && l.days === -10));
  assert.ok(L.items.some((l) => l.device === 'FW-SYN-SYNC' && l.name === 'Web filtering' && l.kind === 'security'));
  assert.ok(L.items.some((l) => l.device === 'FW-STANDALONE' && l.days === 5), 'standalone FortiGate licences from the poller');
  assert.equal(L.expired, 1); assert.equal(L.due30, 2); assert.equal(L.due90, 2);
  assert.equal(L.calendar.length, 12); assert.equal(L.calendar.reduce((a, c) => a + c.support + c.security, 0), 7, 'every dated licence within 12 months, the expired one excluded');
  assert.deepEqual(L.devices_without_support, ['FW-SYN-DOWN']);
  assert.equal(v.models[0].on_target, 1);
  const N = v.noticed.map((x) => x.text).join(' | ');
  assert.match(N, /1 FortiGates are not connected/); assert.match(N, /1 switches are not answering/); assert.match(N, /1 FortiCare \/ FortiGuard licences have expired/); assert.match(N, /2 licences end within 30 days; 2 more within 90/);
  assert.match(N, /2 FortiGates are not on their model's target firmware/); assert.match(N, /unusual for their own baseline: FW-SYN-SYNC/); assert.match(N, /1 switch ports are logging errors/); assert.match(N, /Highest risk: FW-SYN-DOWN/);
  assert.ok(v.suggestions.some((s) => s.kind === 'firmware' && /Upgrade 2 FortiGate-60F to 7\.2\.8/.test(s.title) && /second administrator approves/.test(s.note)));
  assert.ok(v.suggestions.some((s) => s.kind === 'renewal' && /Renew 3/.test(s.title)));
});

test('estate: nothing connected says what to connect; a FortiManager error is not fatal', () => {
  let v = E.createEstate({ now: () => T0 }).build();
  assert.equal(v.kpis.firewalls, 0); assert.match(v.note, /connect FortiManager/); assert.equal(v.fortimanager.connected, false);
  const warned = []; v = E.createEstate({ now: () => T0, log: { warn: (m) => warned.push(m) }, fmgApi: { status: () => ({ configured: true }), fleet: () => { throw new Error('poll failed'); } } }).build();
  assert.equal(v.fortimanager.connected, false); assert.equal(warned.length, 1, 'the failure is logged, not swallowed');
});

test('estate: the route is a read for any signed-in user', async () => {
  const R = []; E.register({ route: (m, p, h) => R.push({ m, p, h }) }, { now: () => T0, prefix: '/api/soc', state: {} });
  assert.equal(R.length, 1); assert.equal(R[0].m, 'GET'); assert.equal(R[0].p, '/api/soc/netops/estate');
  assert.equal(E.lname('web_filtering'), 'Web filtering'); assert.equal(E.lname('some_new_service'), 'Some new service');
});

test('estate: firmware status - FortiGates (on target, patch offered, behind), H3C switches against the target per model, the upgrade plans of both', () => {
  const devs = [FW('FW-SYN-A', { findings: [{ code: 'firmware-patch' }] }), FW('FW-SYN-B', { firmware: '7.0.12', findings: [{ code: 'firmware' }] }), FW('FW-SYN-C'), FW('FW-SYN-D', { firmware: '' })];
  const fmg = Object.assign(fakeFmg(devs), { changes: () => [{ id: 'FGCH-000002', type: 'firmware-upgrade', status: 'verifying', version: '7.2.10', devices: ['FW-SYN-B'], pending: ['FW-SYN-B'] }, { id: 'FGCH-000001', type: 'install-package', status: 'failed', devices: ['FW-SYN-A'] }] });
  const h3c = { firmware: () => ({ kpis: { switches: 5, behind: 2, no_target: 1, open_plans: 1 }, models: [{ model: 'S5130S-28S-EI', switches: 3, releases: { R6616P01: 2, R6728: 1 }, target: 'R6728', behind: 2 }, { model: 'S6520X-30QC-EI', switches: 2, releases: { R6635: 2 }, target: null, behind: 0 }],
    plans: [{ id: 'H3FW-000001', status: 'failed', target: 'R6728', model: 'S5130S-28S-EI', names: ['SYN-ACC-A'], error: 'not on R6728 48 h after the upgrade: SYN-ACC-A' }, { id: 'H3FW-000002', status: 'proposed', target: 'R6728', model: 'S5130S-28S-EI', names: ['SYN-ACC-B'] }] }) };
  const v = E.createEstate({ fmgApi: fmg, h3cInstance: h3c, netopsInstance: fakeNet([]), now: () => T0 }).build(), F = v.firmware;
  assert.deepEqual(F.fortigate, { devices: 4, on_target: 1, patch: 1, behind: 1, unknown: 1 });
  assert.deepEqual([F.h3c.switches, F.h3c.on_target, F.h3c.behind, F.h3c.no_target], [5, 2, 2, 1]);
  assert.deepEqual(F.plans.map((p) => p.id), ['H3FW-000001', 'FGCH-000002', 'H3FW-000002'], 'only firmware plans; failed first, then verifying, then waiting');
  assert.deepEqual([F.open, F.verifying, F.failed, F.waiting], [2, 1, 1, 1]);
  assert.deepEqual([v.kpis.fw_on_target, v.kpis.fw_known, v.kpis.fw_behind, v.kpis.fw_plans_open], [3, 7, 3, 2], 'on target out of the devices whose version and target are known');
  const said = v.noticed.map((x) => x.text).join(' | ');
  assert.match(said, /2 H3C switches are not on their model's target release/); assert.match(said, /1 H3C switches have no target release/); assert.match(said, /newer patch on their branch to 1 FortiGate/); assert.match(said, /1 firmware upgrade plan\(s\) failed/);
  assert.ok(v.suggestions.some((x) => x.where === 'h3c-switches.html' && /Upgrade 2 S5130S-28S-EI switch\(es\) to R6728/.test(x.title) && !x.action), 'an H3C suggestion points to the Firmware view (no action run from here)');
  // H3C not available / broken: FortiGates still shown, a warning logged
  const warned = []; const w = E.createEstate({ fmgApi: fakeFmg(devs), h3cInstance: { firmware: () => { throw new Error('boom'); } }, netopsInstance: fakeNet([]), log: { warn: (m) => warned.push(m) }, now: () => T0 }).build();
  assert.equal(w.firmware.h3c, null); assert.equal(w.firmware.fortigate.devices, 4); assert.ok(warned.some((m) => /H3C firmware/.test(m)));
});

test('estate: FortiGate poll status (when, errors, stale, standalone / FortiManager) and the CPU / memory the fleet reports as metrics', () => {
  const T = Date.parse('2026-12-01T09:00:00Z');
  const fmg = { status: () => ({ configured: true }), fleet: () => ({ status: { last_poll_at: new Date(T - 45 * 60000).toISOString(), last_error: 'FGT-SYN-HQ: the FortiGate refused the API key (HTTP 401)', fortimanager: false, standalone: 1 }, kpis: { tunnels: { up: 1, down: 0 } }, changes_open: 0,
    models: [], devices: [FW('FGT-SYN-HQ', { via: 'direct', metrics: { cpu: 41, mem: 63, sessions: 1200 }, last_seen: new Date(T - 45 * 60000).toISOString() }), FW('FGT-SYN-BR', { metrics: { cpu: 7, mem: 30 } })] }) };
  const v = E.createEstate({ fmgApi: fmg, netopsInstance: fakeNet([]), now: () => T }).build();
  const hq = v.firewalls.find((d) => d.name === 'FGT-SYN-HQ');
  assert.deepEqual([hq.cpu, hq.mem, hq.via], [41, 63, 'standalone'], 'CPU / memory from metrics (the column was empty before)');
  assert.equal(v.firewalls.find((d) => d.name === 'FGT-SYN-BR').via, 'fortimanager');
  assert.deepEqual([v.poll.error.length > 0, v.poll.stale, v.poll.via_direct, v.poll.via_fmg, v.poll.standalone], [true, true, 1, 1, 1]);
  const said = v.noticed.map((x) => x.text).join(' | ');
  assert.match(said, /The last FortiGate poll had errors: FGT-SYN-HQ: the FortiGate refused the API key/); assert.match(said, /last polled 45 minutes ago/);
});
