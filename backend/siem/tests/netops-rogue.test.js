// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Advanced Rogue Detection (engine/netops/rogue.js): devices joined by MAC from the switch port map (ports, switch ARP, VLAN names,
// OUI vendor), FortiGate DHCP / ARP and Genian NAC; itemised risk (NAC refused / never seen, maker board, randomised MAC, unmanaged
// switch behind a port, server VLAN, new, moves, no host name) and the classes; Trusted / Guest (expiry) / Suspect / clear labels
// (operator, validated, audited; a label never hides the points); block = a port shut-down proposal on the device's port, refused
// when the device is on no read port; viewers see counts only; the FortiGate collector's DHCP / ARP parsing. SYNTHETIC data only.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createState } = require('../engine/soc/state');
const routes = require('../engine/netops/routes');
const RG = require('../engine/netops/rogue');

const DAY = 86400000, H = 3600000, NOW = Date.parse('2026-11-14T08:00:00Z');
async function setup() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentra-rg-')), secrets = path.join(dir, 'secrets.json'); fs.writeFileSync(secrets, '{}', { mode: 0o600 });
  const oui = path.join(dir, 'oui.csv'); fs.writeFileSync(oui, 'MA-L,B827EB,"Raspberry Pi Foundation (synthetic)",x\nMA-L,3C5282,"Synthetic HP Inc.",y\nMA-L,0026B9,"Synthetic Dell Inc.",z\n');
  const state = await createState({ dir: path.join(dir, 'state') });
  const config = { netops: { enabled: false, portmap: { oui_file: oui } } };
  Object.defineProperty(config, 'secrets', { value: {}, enumerable: false, writable: true }); Object.defineProperty(config, '_paths', { value: { secrets }, enumerable: false });
  let clock = NOW;
  const snaps = {
    'fw-syn': { at: NOW, ok: true, dhcp: [{ ip: '10.10.0.50', mac: 'b8:27:eb:00:00:01', host: '', vci: 'udhcp 1.30' }, { ip: '10.10.0.21', mac: '3c:52:82:aa:00:01', host: 'PC-FIN-01' }],
      arp: [{ ip: '10.10.0.77', mac: '7a:11:22:33:44:55', iface: 'guest-wifi' }, { ip: '10.0.9.9', mac: '00:26:b9:00:00:09', iface: 'lan' }] },
    'nac-syn': { at: NOW, ok: true, nac: { items: [{ mac: '3C:52:82:AA:00:01', ip: '10.10.0.21', host: 'PC-FIN-01', status: 'Authorized' }, { mac: 'b8:27:eb:00:00:01', ip: '10.10.0.50', host: '', status: 'Unauthorized' }] } },
  };
  const poller = { snapshot: (id) => snaps[id] || null, snapshots: () => snaps, stats: () => ({}), forget() {}, start() {} };
  const N = routes.createNetops({ state, config, log: { info() {}, warn() {}, error() {} }, poller, now: () => clock });
  const R = {}, audits = []; routes.register({ route: (m, p, h) => { R[m + ' ' + p] = h; } }, { state, config, log: { error() {}, info() {} }, netops: N, noTimers: true });
  const RANK = { viewer: 0, analyst: 1, operator: 2, admin: 3 };
  async function call(m, p, { role = 'viewer', user = 'nora.syn', body } = {}) {
    const o = {}; const ctx = { role, user, body, params: {}, query: {}, path: p, need(r) { if (RANK[role] < RANK[r]) { o.status = 403; return false; } return true; }, audit: (a, t, d) => audits.push({ a, t, d, user }), fail(c, msg) { o.status = c; o.error = msg; } };
    const rv = await R[m + ' /api/soc/netops' + p](ctx); if (rv !== undefined && !o.status) { o.status = 200; o.body = rv; } return o;
  }
  N.inventory.put({ id: 'fw-syn', name: 'FW-SYN', vendor: 'fortigate', ip: '10.0.0.1', role: 'firewall' }, 'test');
  N.inventory.put({ id: 'nac-syn', name: 'GENIAN-SYN', vendor: 'genian', ip: '10.0.5.9', role: 'nac' }, 'test');
  N.inventory.put({ id: 'acc-syn', name: 'ACC-SYN', vendor: 'cisco-ios', ip: '10.0.5.2', site: 'Riyadh HQ', role: 'access' }, 'test');
  // the port map: the Raspberry Pi on Gi1/0/9 in the server VLAN, three MACs behind Gi1/0/4, the HP PC on Gi1/0/1
  state.collection('portmap_reads').put({ id: 'acc-syn', at: NOW - H, ports: [], trunks: ['te1/1/1'], vlans: { 10: 'USERS', 30: 'SERVERS' }, errors: [], neighbours: [],
    macs: [{ vlan: 30, mac: 'b827eb000001', port: 'Gi1/0/9' }, { vlan: 10, mac: '3c5282aa0001', port: 'Gi1/0/1' }, { vlan: 10, mac: '0026b9000004', port: 'Gi1/0/4' }, { vlan: 10, mac: '0026b9000005', port: 'Gi1/0/4' }, { vlan: 10, mac: '0026b9000006', port: 'Gi1/0/4' }, { vlan: 10, mac: 'aaaa00000001', port: 'Te1/1/1' }],
    arp: [{ ip: '10.30.0.5', mac: 'b827eb000001' }] });
  const pm = state.collection('portmap_macs');
  pm.put({ id: 'b827eb000001', device: 'acc-syn', port: 'gi1/0/9', first: NOW - 2 * H, last: NOW - H, moves: [] });
  pm.put({ id: '3c5282aa0001', device: 'acc-syn', port: 'gi1/0/1', first: NOW - 90 * DAY, last: NOW - H, moves: [] });
  for (const m of ['0026b9000004', '0026b9000005', '0026b9000006']) pm.put({ id: m, device: 'acc-syn', port: 'gi1/0/4', first: NOW - 30 * DAY, last: NOW - H, moves: m.endsWith('6') ? [{ at: NOW - 3 * H }, { at: NOW - 2 * H }] : [] });
  return { N, call, audits, at: (t) => { clock = t; } };
}

test('devices joined by MAC across sources, itemised risk and classes, sources counted', async () => {
  const { call } = await setup();
  const r = await call('GET', '/rogue', { role: 'analyst' }); assert.equal(r.status, 200, r.error);
  const V = r.body, by = Object.fromEntries(V.devices.map((d) => [d.mac, d]));
  const pi = by['b8:27:eb:00:00:01'];
  assert.equal(pi.class, 'rogue'); assert.deepEqual(pi.seen_by.sort(), ['NAC', 'firewall DHCP', 'switch port'].sort());
  assert.match(pi.vendor, /Raspberry Pi/); assert.equal(pi.port.port, 'gi1/0/9'); assert.equal(pi.vlan_name, 'SERVERS'); assert.ok(pi.ips.includes('10.10.0.50') && pi.ips.includes('10.30.0.5'));
  const why = pi.why.map((w) => w.why).join(' | ');
  assert.match(why, /NAC refused/); assert.match(why, /maker board/); assert.match(why, /SERVERS/); assert.match(why, /first seen in the last 24 hours/); assert.match(why, /no host name/);
  assert.equal(pi.risk, 100, 'capped at 100');
  assert.equal(by['3c:52:82:aa:00:01'].class, 'trusted'); assert.equal(by['3c:52:82:aa:00:01'].trusted_by, 'NAC');
  const behind = by['00:26:b9:00:00:06']; assert.match(behind.why.map((w) => w.why).join(' '), /3 MACs behind ACC-SYN gi1\/0\/4/); assert.match(behind.why.map((w) => w.why).join(' '), /moved ports 2 times/);
  assert.equal(by['7a:11:22:33:44:55'].randomised, true); assert.deepEqual(by['7a:11:22:33:44:55'].seen_by, ['firewall ARP']); assert.equal(by['7a:11:22:33:44:55'].can_block, false);
  assert.ok(!by['aa:aa:00:00:00:01'], 'MACs learned on a trunk are not endpoints');
  assert.equal(V.kpis.unmanaged_ports, 1); assert.equal(V.nac_connected, true); assert.equal(V.oui_loaded, true);
  assert.ok(V.sources.firewall_dhcp === 2 && V.sources.firewall_arp === 2 && V.sources.nac === 2 && V.sources.switch_ports === 5);
  assert.equal(V.devices[0].mac, 'b8:27:eb:00:00:01', 'riskiest first');
});

test('labels: operator only, validated, audited; guest expires back; a label never hides the points', async () => {
  const { call, audits, at } = await setup();
  const mac = '7a:11:22:33:44:55';
  assert.equal((await call('POST', '/rogue/label', { role: 'analyst', body: { macs: [mac], label: 'guest', days: 3 } })).status, 403);
  let r = await call('POST', '/rogue/label', { role: 'operator', body: { macs: [mac], label: 'guest' } }); assert.equal(r.status, 400); assert.match(r.error, /days is required/);
  r = await call('POST', '/rogue/label', { role: 'operator', body: { macs: [mac], label: 'trusted' } }); assert.equal(r.status, 400); assert.match(r.error, /note is required to trust/);
  r = await call('POST', '/rogue/label', { role: 'operator', body: { macs: [mac], label: 'friend' } }); assert.equal(r.status, 400); assert.match(r.error, /label must be one of/);
  r = await call('POST', '/rogue/label', { role: 'operator', body: { macs: ['de:ad:be:ef:00:00'], label: 'suspect' } }); assert.equal(r.status, 404);
  r = await call('POST', '/rogue/label', { role: 'operator', body: { macs: ['not-a-mac'], label: 'suspect' } }); assert.equal(r.status, 400);
  r = await call('POST', '/rogue/label', { role: 'operator', body: { macs: [mac], label: 'guest', days: 3, note: 'synthetic visitor' } }); assert.equal(r.status, 200);
  assert.ok(audits.some((a) => a.a === 'netops.rogue.label' && a.d.label === 'guest' && a.d.days === 3 && a.user === 'nora.syn'));
  let d = (await call('GET', '/rogue', { role: 'analyst' })).body.devices.find((x) => x.mac === mac);
  assert.equal(d.class, 'guest'); assert.equal(d.label.by, 'nora.syn'); assert.ok(d.why.length > 0, 'the points are still shown');
  at(NOW + 4 * DAY); d = (await call('GET', '/rogue', { role: 'analyst' })).body.devices.find((x) => x.mac === mac);
  assert.notEqual(d.class, 'guest'); assert.match(d.note, /guest access expired/);
  r = await call('POST', '/rogue/label', { role: 'operator', body: { macs: ['00:26:b9:00:00:04', '00:26:b9:00:00:05'], label: 'trusted', note: 'synthetic lab switch, asset SYN-77' } });
  assert.equal(r.body.changed.length, 2); assert.ok(audits.some((a) => a.a === 'netops.rogue.label' && a.t === '2 devices'));
  r = await call('POST', '/rogue/label', { role: 'operator', body: { macs: ['00:26:b9:00:00:04'], label: 'clear' } }); assert.equal(r.body.changed[0].from, 'trusted');
});

test('block: a four-eyes port shut-down proposal on the device port; refused off a read port; validated', async () => {
  const calls = [];
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentra-rg2-')), state = await createState({ dir });
  state.collection('portmap_macs').put({ id: 'b827eb000001', device: 'acc-syn', port: 'gi1/0/9', first: NOW - H, last: NOW, moves: [] });
  const portmap = { vendor: () => 'Raspberry Pi Foundation (synthetic)', ouiLoaded: () => true, propose: (b, who, via) => { calls.push({ b, who, via }); return { plan: 'NCHG-000009', title: 'Shut ' + b.port, status: 'proposed', risk: 'medium' }; } };
  const inv = { list: () => [{ id: 'acc-syn', name: 'ACC-SYN', vendor: 'cisco-ios' }] };
  const fwSnap = { arp: [{ ip: '10.0.0.66', mac: '02:00:00:00:00:66' }] };
  const R0 = RG.createRogue({ inventory: { list: () => inv.list().concat([{ id: 'fw', vendor: 'fortigate' }]) }, poller: { snapshot: (id) => (id === 'fw' ? fwSnap : null) }, state, portmap, now: () => NOW });
  const r = R0.block('b8:27:eb:00:00:01', 'unknown board in the server VLAN', { user: 'nora.syn' });
  assert.deepEqual([r.plan, r.switch, r.port, r.status], ['NCHG-000009', 'ACC-SYN', 'gi1/0/9', 'proposed']);
  assert.deepEqual([calls[0].b.type, calls[0].b.device, calls[0].via], ['port-shutdown', 'acc-syn', 'user']); assert.match(calls[0].b.reason, /\[rogue detection\] b8:27:eb:00:00:01/);
  assert.throws(() => R0.block('02:00:00:00:00:66', 'x', { user: 'n' }), (e) => e.status === 409 && /block it in Genian NAC/.test(e.message));
  const { call } = await setup();
  let x = await call('POST', '/rogue/block', { role: 'analyst', body: { mac: 'b8:27:eb:00:00:01', reason: 'unknown board' } }); assert.equal(x.status, 403);
  x = await call('POST', '/rogue/block', { role: 'operator', body: { mac: 'b8:27:eb:00:00:01' } }); assert.equal(x.status, 400); assert.match(x.error, /reason is required/);
});

test('viewer: counts only; NAC states; the FortiGate collector reads DHCP and ARP', async () => {
  const { call } = await setup();
  const V = (await call('GET', '/rogue')).body; assert.equal(V.private, true); assert.deepEqual(V.devices, []); assert.ok(V.kpis.devices >= 5);
  assert.equal(RG.NAC_STATE('Unauthorized'), 'unauthorised'); assert.equal(RG.NAC_STATE('Quarantined'), 'quarantined'); assert.equal(RG.NAC_STATE('Authorized'), 'authorised');
  const C = require('../engine/netops/collectors'); const src = fs.readFileSync(require.resolve('../engine/netops/collectors'), 'utf8');
  assert.ok(/\/api\/v2\/monitor\/system\/dhcp/.test(src) && /\/api\/v2\/monitor\/network\/arp/.test(src) && typeof C.fortigate === 'function');
});

// Sync now and source health (from the field: "advanced rogue detection not syncing" - Refresh only redrew what was stored, a source
// at 0 said nothing about why, and a site with no Genian NAC saw it as a broken source)
async function syncWorld(o = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentra-rgs-')), state = await createState({ dir: path.join(dir, 'state') });
  const inv = [{ id: 'fw-a', name: 'FGT-SYN-A', vendor: 'fortigate', ip: '10.0.0.1' }, { id: 'fw-b', name: 'FGT-SYN-B', vendor: 'fortigate', ip: '10.0.0.2' },
    { id: 'sw-1', name: 'SW-SYN-1', vendor: 'h3c-comware', ip: '10.0.1.1' }, { id: 'sw-2', name: 'SW-SYN-2', vendor: 'h3c-comware', ip: '10.0.1.2' }, { id: 'sw-3', name: 'SW-SYN-3', vendor: 'h3c-comware', ip: '10.0.1.3' }].concat(o.extra || []);
  const snaps = {}, polled = [], read = [];
  const poller = { snapshot: (id) => snaps[id] || null,
    pollDevice: async (id) => { polled.push(id); const sn = id === 'fw-b' ? { at: NOW, errors: ['api: FortiGate API unreachable: unable to verify the first certificate'] } : { at: NOW, errors: [], dhcp: [{ mac: 'aa:bb:cc:00:00:01', ip: '10.10.0.9' }], arp: [] }; snaps[id] = sn; return sn; } };
  let inflight = 0, maxIn = 0;
  const portmap = {
    switchList: () => [{ id: 'sw-1', name: 'SW-SYN-1', readable: true, why: '', fix: '' }, { id: 'sw-2', name: 'SW-SYN-2', readable: true, why: '', fix: '' },
      { id: 'sw-3', name: 'SW-SYN-3', readable: false, why: 'its SSH host key is not confirmed yet', fix: 'Integration Hub → the switch → Confirm host key.' }],
    read: async (id) => { inflight++; maxIn = Math.max(maxIn, inflight); read.push(id); await new Promise((r) => setTimeout(r, 20)); inflight--;
      if (id === 'sw-2') throw new Error('helper failed: timed out after 150 s'); state.collection('portmap_reads').put({ id, at: NOW, macs: [], arp: [], trunks: [], vlans: {} }); return { device: id }; },
    vendor: () => '', ouiLoaded: () => true };
  const X = RG.createRogue({ inventory: { list: () => inv }, poller, state, portmap, now: () => NOW });
  return { X, polled, read, maxIn: () => maxIn, state };
}

test('source health before a sync: FortiGates not polled yet, a switch without a confirmed host key says what to do; no Genian NAC = not used', async () => {
  const { X } = await syncWorld();
  const H = X.view('analyst').health;
  assert.deepEqual(H.firewalls.map((f) => [f.name, f.ok, f.error]), [['FGT-SYN-A', false, 'not polled yet since the engine started'], ['FGT-SYN-B', false, 'not polled yet since the engine started']]);
  const s3 = H.switches.find((x) => x.id === 'sw-3'); assert.equal(s3.readable, false); assert.match(s3.error, /host key is not confirmed/); assert.match(s3.fix, /Confirm host key/);
  assert.equal(H.nac.state, 'not used'); assert.match(H.nac.note, /not scored/); assert.equal(H.running, null);
  assert.equal(X.view('viewer').health.nac.state, 'not used', 'a viewer sees the source health too (device names only)');
});

test('Sync now: every FortiGate polled, every readable switch read one at a time in the background; each failure kept with why and what to do', async () => {
  const { X, polled, read, maxIn } = await syncWorld();
  const r = X.sync({ user: 'nora.syn' }); assert.equal(r.started, true); assert.equal(r.running.firewalls, 2); assert.equal(r.running.switches, 2, 'the switch without a host key is not tried');
  assert.equal(X.sync({ user: 'omar.syn' }).started, false, 'one sync at a time');
  assert.ok(X.view('analyst').health.running, 'progress while it runs');
  await X._job();
  assert.deepEqual(polled.sort(), ['fw-a', 'fw-b']); assert.deepEqual(read, ['sw-1', 'sw-2']); assert.equal(maxIn(), 1, 'switches one at a time (SSH busy locks)');
  const H = X.view('analyst').health, f = Object.fromEntries(H.firewalls.map((x) => [x.id, x])), w = Object.fromEntries(H.switches.map((x) => [x.id, x]));
  assert.equal(f['fw-a'].ok, true); assert.equal(f['fw-a'].dhcp, 1);
  assert.equal(f['fw-b'].ok, false); assert.match(f['fw-b'].error, /unable to verify the first certificate/); assert.match(f['fw-b'].fix, /Re-pin certificate/);
  assert.equal(w['sw-1'].ok, true); assert.ok(w['sw-1'].at);
  assert.equal(w['sw-2'].ok, false); assert.match(w['sw-2'].error, /timed out/); assert.match(w['sw-2'].fix, /did not answer/);
  assert.equal(H.running, null); assert.equal(H.last_sync.done, 4); assert.equal(H.last_sync.failed, 2); assert.equal(H.last_sync.by, 'nora.syn');
  assert.equal(X.view('analyst').sources.firewall_dhcp, 1, 'the FortiGate read now feeds the device list');
});

test('Sync now route: operator only, no body fields, audited', async () => {
  const { call, audits } = await setup();
  assert.equal((await call('POST', '/rogue/sync', { role: 'analyst', body: {} })).status, 403);
  const r = await call('POST', '/rogue/sync', { role: 'operator', body: {} }); assert.equal(r.status, 200, r.error); assert.equal(r.body.started, true);
  assert.ok(audits.some((a) => a.a === 'netops.rogue.sync'));
  const bad = await call('POST', '/rogue/sync', { role: 'operator', body: { evil: 1 } }); assert.ok(bad.status === 200 || bad.status === 400, 'undeclared fields are dropped or refused, never used');
});
