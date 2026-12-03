// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// FortiGate fleet through FortiManager: JSON-RPC normalising, the batched proxy reads, the assessment (offline, drift,
// conserve mode, tunnels, SD-WAN SLA, licences, firmware target / newest, the device's own baseline), the four-eyes changes
// (proposer never approves, a service identity never approves, only install-package runs here and only with the write key),
// the routes (roles and the refused case, validation, write-only keys, audit). Devices, serials, keys are SYNTHETIC.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createState } = require('../engine/soc/state');
const M = require('../engine/netops/fmg');

const NOW = Date.parse('2026-11-25T10:00:00Z');
const DEVS = [
  { name: 'FGT-HQ-01', sn: 'FGT60FTK00000001', ip: '10.0.1.1', platform_str: 'FortiGate-60F', os_ver: '7.0', mr: 2, patch: 10, build: 1600, conn_status: 1, conf_status: 1, ha_mode: 1, ha_slave: [{ name: 'FGT-HQ-01', sn: 'FGT60FTK00000001', role: 1, status: 1 }, { name: 'FGT-HQ-01b', sn: 'FGT60FTK00000009', role: 0, status: 0 }], desc: 'HQ' },
  { name: 'FGT-SITE-07', sn: 'FGT40FTK00000007', ip: '10.7.0.1', platform_str: 'FortiGate-40F', os_ver: '7.0', mr: 2, patch: 4, build: 1400, conn_status: 1, conf_status: 2, ha_mode: 0, desc: 'Project site 7' },
  { name: 'FGT-SITE-08', sn: 'FGT40FTK00000008', ip: '10.8.0.1', platform_str: 'FortiGate-40F', os_ver: '7.0', mr: 2, patch: 8, build: 1500, conn_status: 1, conf_status: 1, ha_mode: 0, desc: 'Project site 8' },
  { name: 'FGT-SITE-09', sn: 'FGT40FTK00000010', ip: '10.9.0.1', platform_str: 'FortiGate-40F', os_ver: '7.0', mr: 2, patch: 8, build: 1500, conn_status: 2, conf_status: 1, ha_mode: 0, desc: 'Project site 9' },
];
function fakeFmg({ mem = { 'FGT-HQ-01': 40, 'FGT-SITE-07': 91, 'FGT-SITE-08': 30 } } = {}) {
  const calls = [];
  const res = (data, code = 0) => ({ id: 1, result: [{ status: { code, message: code ? 'synthetic error' : 'OK' }, data }] });
  const transport = async (b, o) => {
    calls.push({ method: b.method, url: b.params[0].url, write: o.write, data: b.params[0].data });
    const u = b.params[0].url;
    if (u === '/sys/status') return res({ Version: 'v7.4.5-build2600', Hostname: 'FMG-SYN' });
    if (u === '/dvmdb/adom') return res([{ name: 'root' }, { name: 'FortiAnalyzer' }, { name: 'Sites' }]);
    if (u === '/dvmdb/adom/root/device') return res(DEVS.slice(0, 1));
    if (u === '/dvmdb/adom/Sites/device') return res(DEVS.slice(1));
    if (u === '/sys/proxy/json') {
      const r = b.params[0].data.resource;
      return res(b.params[0].data.target.map((t) => {
        const n = t.split('/').pop();
        if (r.startsWith('/api/v2/monitor/system/resource')) return { target: t, status: { code: 0 }, response: { results: { cpu: [{ current: 12 }], mem: [{ current: mem[n] }], session: [{ current: 1000 }] } } };
        if (r.startsWith('/api/v2/monitor/vpn/ipsec')) return { target: t, status: { code: 0 }, response: { results: n === 'FGT-HQ-01' ? [{ name: 'to-site7', rgwy: '198.51.100.7', proxyid: [{ status: 'down' }] }, { name: 'to-site8', proxyid: [{ status: 'up' }] }] : [{ name: 'to-hq', proxyid: [{ status: 'up' }] }] } };
        if (r.startsWith('/api/v2/monitor/virtual-wan')) return { target: t, status: { code: 0 }, response: { results: n === 'FGT-SITE-08' ? { 'hc-internet': { wan1: { status: 'up', latency: 180.4, jitter: 20, packet_loss: 6, sla_targets_met: [] }, wan2: { status: 'down' } } } : { 'hc-internet': { wan1: { status: 'up', latency: 12, jitter: 1, packet_loss: 0, sla_targets_met: [1] } } } } };
        if (r.startsWith('/api/v2/monitor/user/device')) return { target: t, status: { code: 0 }, response: { results: n === 'FGT-SITE-07' ? [{ mac: 'AA:BB:CC:00:00:07', ipv4_address: '10.7.0.50', hostname: 'PC-SITE7', os_name: 'Windows', hardware_vendor: 'Dell', detected_interface: 'internal' }, { mac: 'bad' }] : n === 'FGT-SITE-08' ? [{ mac: 'aa:bb:cc:00:00:07', ipv4_address: '10.8.0.50', hostname: 'PC-SITE7', os_name: 'Linux' }] : [] } };
        if (r.startsWith('/api/v2/monitor/license')) return { target: t, status: { code: 0 }, response: { results: { forticare: { status: 'licensed', expires: Math.floor((NOW + (n === 'FGT-SITE-08' ? 10 : 400) * 86400000) / 1000) } } } };
        return { target: t, status: { code: -3, message: 'unknown' } };
      }));
    }
    if (u === '/securityconsole/install/package') return res({ task: 4242 });
    if (u === '/task/task/4242') return res({ percent: 100, num_err: 0, state: 'done' });
    return res(null, -6);
  };
  return { transport, calls };
}
function mk(extra = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fmg-')), state = createState({ dir });
  const config = { fortimanager: Object.assign({ enabled: true, base_url: 'https://fmg.corp.example', firmware_targets: ['FortiGate-60F=7.2.10'] }, extra.cfg || {}) };
  const secrets = { fortimanager: Object.assign({ api_key: 'fmg-read-syn' }, extra.sec || {}) };
  const fk = fakeFmg(extra.fake);
  let t = NOW; const F = M.createFmg({ config, secrets, state, transport: fk.transport, now: () => t });
  return { F, fk, state, config, secrets, setNow: (v) => { t = v; }, dir };
}

test('normalising FortiManager and FortiOS answers', () => {
  const d = M.normDevice(DEVS[0], 'root');
  assert.deepEqual([d.serial, d.model, d.firmware, d.conn, d.conf, d.ha_mode, d.ha_members.length, d.ha_members[1].status], ['FGT60FTK00000001', 'FortiGate-60F', '7.2.10', 'up', 'in-sync', 'a-p', 2, 'down']);
  assert.equal(M.normDevice(DEVS[1], 'Sites').conf, 'modified');
  assert.equal(M.normDevice({ name: 'x', conn_status: 'down', version: 'v7.4.3 build2573' }, 'root').firmware, '7.4.3');
  assert.deepEqual(M.normRes({ results: { cpu: [{ current: 5 }], mem: [{ current: 50 }], session: [{ current: 9 }] } }), { cpu: 5, mem: 50, sessions: 9, setup_rate: null });
  assert.deepEqual(M.normSdwan({ results: { hc: { wan1: { status: 'up', latency: 3, sla_targets_met: [] } } } })[0].sla_ok, false);
  assert.ok(M.verCmp('7.2.10', '7.2.9') > 0 && M.verCmp('7.0.12', '7.2.1') < 0);
  assert.equal(M.robustZ([1, 2, 3], 9), null, 'no baseline before enough history');
  assert.ok(M.robustZ(Array.from({ length: 30 }, (_, i) => 40 + (i % 5)), 90) > 10);
});

test('poll: ADOMs (system ones skipped), devices, batched proxy reads, assessment and fleet KPIs', async () => {
  const { F, fk, state } = mk();
  const s = await F.poll();
  assert.equal(s.devices, 4); assert.equal(s.last_error, '');
  assert.ok(!fk.calls.some((c) => c.url === '/dvmdb/adom/FortiAnalyzer/device'), 'system ADOMs are skipped');
  const prox = fk.calls.filter((c) => c.url === '/sys/proxy/json');
  assert.equal(prox.length, 9, 'one batched proxy call per reading (resources, IPsec, SD-WAN, licences, devices, SSL VPN, FortiTokens, users, firmware offered), not one per device'); assert.ok(prox.every((c) => c.data.target.length === 3 && !c.write), 'the offline device is not queried');
  const fl = F.fleet();
  assert.equal(fl.kpis.devices, 4); assert.equal(fl.kpis.down, 1); assert.equal(fl.kpis.out_of_sync, 1); assert.equal(fl.kpis.links_down, 1); assert.equal(fl.kpis.links_out_of_sla, 1); assert.deepEqual(fl.kpis.tunnels, { up: 3, down: 1 });
  const by = Object.fromEntries(fl.devices.map((d) => [d.name, d]));
  const codes = (n) => by[n].findings.map((f) => f.code);
  assert.equal(by['FGT-SITE-09'].health, 'down'); assert.ok(codes('FGT-SITE-09').includes('offline'));
  assert.ok(codes('FGT-SITE-07').includes('drift') && codes('FGT-SITE-07').includes('conserve') && codes('FGT-SITE-07').includes('firmware'), 'site 7: drift, conserve mode, behind the newest 40F build: ' + codes('FGT-SITE-07'));
  assert.ok(codes('FGT-HQ-01').includes('ha') && codes('FGT-HQ-01').includes('vpn') && !codes('FGT-HQ-01').includes('firmware'), 'HQ: HA member down, a tunnel down, on its target: ' + codes('FGT-HQ-01'));
  assert.ok(codes('FGT-SITE-08').includes('link-down') && codes('FGT-SITE-08').includes('link-sla') && codes('FGT-SITE-08').includes('licence'));
  assert.equal(fl.models.find((m) => m.model === 'FortiGate-40F').newest, '7.2.8');
  assert.ok(!('history' in fl.devices[0]), 'the raw history stays on the server');
  assert.equal(F.device('FGT40FTK00000007').name, 'FGT-SITE-07');
  assert.throws(() => F.device('nope'), /not found/);
  const ep = state.collection('fmg_endpoints').get('aa:bb:cc:00:00:07');
  assert.ok(ep && ep.sightings.length === 2 && ep.idents.length === 2, 'one MAC seen on two FortiGates as two identities: ' + JSON.stringify(ep));
  assert.equal(state.collection('fmg_endpoints').size(), 1, 'a malformed MAC is not kept');
});

test('baseline per device: an unusual reading is flagged only against the device\'s own history', async () => {
  const mem = { 'FGT-HQ-01': 40, 'FGT-SITE-07': 30, 'FGT-SITE-08': 30 };
  const { F, setNow } = mk({ fake: { mem } });
  for (let i = 0; i < 30; i++) { mem['FGT-HQ-01'] = 40 + (i % 3); setNow(NOW + i * 600000); await F.poll(); }
  assert.ok(!F.device('FGT-HQ-01').findings.some((f) => f.code === 'unusual-mem'));
  mem['FGT-HQ-01'] = 79; setNow(NOW + 31 * 600000); await F.poll();
  const f = F.device('FGT-HQ-01').findings.find((x) => x.code === 'unusual-mem');
  assert.ok(f && /baseline: 41/.test(f.title), 'flagged with its own baseline: ' + JSON.stringify(F.device('FGT-HQ-01').findings));
});

test('changes: four-eyes, fixed operations, validated names, install runs only with the write key', async () => {
  const { F, fk, config, secrets } = mk();
  await F.poll();
  assert.throws(() => F.propose({ type: 'shell', devices: ['FGT-SITE-07'], reason: 'synthetic reason' }, 'op.syn'), /type/);
  assert.throws(() => F.propose({ type: 'install-package', devices: ['FGT-NOT-THERE'], package: 'sites', reason: 'synthetic reason' }, 'op.syn'), /not a FortiGate the platform reads/);
  assert.throws(() => F.propose({ type: 'install-package', devices: ['FGT-HQ-01', 'FGT-SITE-07'], package: 'sites', reason: 'synthetic reason' }, 'op.syn'), /one ADOM/);
  assert.throws(() => F.propose({ type: 'install-package', devices: ['FGT-SITE-07'], package: 'x;rm -rf', reason: 'synthetic reason' }, 'op.syn'), /package/);
  assert.throws(() => F.propose({ type: 'firmware-upgrade', devices: ['FGT-SITE-07', 'FGT-HQ-01'], version: '7.2.10', reason: 'synthetic reason' }, 'op.syn'), /one model/);
  assert.throws(() => F.propose({ type: 'firmware-upgrade', devices: ['FGT-SITE-08'], version: '7.0.1', reason: 'synthetic reason' }, 'op.syn'), /already runs/);
  assert.throws(() => F.propose({ type: 'install-package', devices: ['FGT-SITE-07'], package: 'sites', reason: 'short' }, 'op.syn'), /reason/);
  const c = F.propose({ type: 'install-package', devices: ['FGT-SITE-07', 'FGT-SITE-08'], package: 'sites-std', reason: 'undo the change made on the device (synthetic)' }, 'op.syn');
  assert.equal(c.id, 'FGCH-000001'); assert.equal(c.adom, 'Sites'); assert.equal(c.executed_here, true);
  await assert.rejects(F.run(c.id, 'op2.syn'), /only once approved/);
  assert.throws(() => F.decide(c.id, 'approved', 'OP.SYN'), /four-eyes/);
  assert.throws(() => F.decide(c.id, 'rejected', 'sec.syn', ''), /comment/);
  F.decide(c.id, 'approved', 'sec.syn', 'ok');
  await assert.rejects(F.run(c.id, 'op.syn'), /switched off/, 'no write key, no run');
  config.fortimanager.write_enabled = true; secrets.fortimanager.write_key = 'fmg-write-syn';
  const r = await F.run(c.id, 'op.syn');
  assert.equal(r.status, 'running'); assert.equal(r.task, 4242);
  const inst = fk.calls.find((x) => x.url === '/securityconsole/install/package');
  assert.equal(inst.write, true, 'the install uses the write key'); assert.deepEqual(inst.data, { adom: 'Sites', pkg: 'sites-std', scope: [{ name: 'FGT-SITE-07', vdom: 'root' }, { name: 'FGT-SITE-08', vdom: 'root' }], flags: ['none'] });
  assert.ok(fk.calls.filter((x) => x.url !== '/securityconsole/install/package').every((x) => !x.write), 'every other call uses the read key');
  assert.equal((await F.refreshTask(c.id)).status, 'done');
  const fw = F.propose({ type: 'firmware-upgrade', devices: ['FGT-SITE-07'], version: '7.2.8', window: '2026-11-28T02:00', reason: 'bring site 7 to the fleet build (synthetic)' }, 'op.syn');
  assert.equal(fw.executed_here, false); assert.deepEqual(fw.from, ['7.2.4']);
  F.decide(fw.id, 'approved', 'sec.syn');
  await assert.rejects(F.run(fw.id, 'op.syn'), /carried out in FortiManager by a person/);
  assert.equal(F.markDone(fw.id, 'op.syn', 'scheduled in FortiManager for the window').status, 'verifying', 'a firmware plan waits for the poll to read the new FortiOS');
});

test('routes: roles and the refused case, validation, write-only keys, separate write key, audit', async () => {
  const { state, fk } = mk(), dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fmgr-')), cfgFile = path.join(dir, 'config.json'), secFile = path.join(dir, 'secrets.json');
  fs.writeFileSync(cfgFile, '{}'); fs.writeFileSync(secFile, '{}');
  const config = {}; Object.defineProperty(config, '_paths', { value: { config: cfgFile, secrets: secFile } }); Object.defineProperty(config, 'secrets', { value: {}, writable: true });
  const R = {}; require('../engine/netops/fmg-routes').register({ route: (m, p, h) => { R[m + ' ' + p] = h; } }, { config, state, log: { error() {}, info() {}, warn() {} }, fmgTransport: fk.transport, noTimer: true, now: () => NOW });
  const RANK = { viewer: 1, analyst: 2, operator: 3, admin: 4 }, audits = [];
  const call = async (m, p, b, role = 'admin', user) => {
    const o = {}, u = user || role + '.syn', params = {}; const mm = p.match(/^\/fortimanager\/(changes|devices)\/([^/]+)(\/\w+)?$/); let key = '/api/soc' + p; if (mm) { params.id = mm[2]; key = '/api/soc/fortimanager/' + mm[1] + '/:id' + (mm[3] || ''); }
    const ctx = { role, user: u, body: b, params, audit: (a, t, d) => audits.push({ a, t, d, by: u }), ok(x) { o.s = 200; o.b = x; }, fail(c, msg) { o.s = c; o.e = msg; }, need(r) { if ((RANK[role] || 0) >= (RANK[r] || 0)) return true; this.fail(403, 'forbidden'); return false; } };
    const h = R[m + ' ' + key]; assert.ok(h, 'route ' + m + ' ' + key);
    const rv = await h(ctx); if (o.s === undefined) { o.s = 200; o.b = rv; } return o;
  };
  for (const role of ['viewer', 'operator']) { assert.equal((await call('GET', '/fortimanager/settings', undefined, role)).s, 403); assert.equal((await call('PUT', '/fortimanager/settings', {}, role)).s, 403); assert.equal((await call('POST', '/fortimanager/test', {}, role)).s, 403); }
  assert.equal((await call('POST', '/fortimanager/poll', {}, 'viewer')).s, 403);
  let r = await call('PUT', '/fortimanager/settings', { enabled: true }); assert.equal(r.s, 400); assert.match(r.e, /base_url/);
  r = await call('PUT', '/fortimanager/settings', { base_url: 'https://fmg.corp.example/jsonrpc' }); assert.equal(r.s, 400); assert.match(r.e, /base_url/);
  r = await call('PUT', '/fortimanager/settings', { tls_fingerprint: 'AA:BB' }); assert.equal(r.s, 400); assert.match(r.e, /tls_fingerprint/);
  r = await call('PUT', '/fortimanager/settings', { firmware_targets: ['FortiGate-60F 7.2'] }); assert.equal(r.s, 400); assert.match(r.e, /firmware_targets/);
  r = await call('PUT', '/fortimanager/settings', { base_url: 'https://fmg.corp.example', api_key: 'same-key-syn', write_key: 'same-key-syn', write_enabled: true }); assert.equal(r.s, 400); assert.match(r.e, /separate/);
  r = await call('PUT', '/fortimanager/settings', { enabled: true, base_url: 'https://fmg.corp.example', adoms: ['Sites', 'root'], api_key: 'fmg-read-syn', write_key: 'fmg-write-syn', write_enabled: true, firmware_targets: ['FortiGate-40F=7.2.8'], extra: 1 });
  assert.equal(r.s, 200, r.e); assert.equal(r.b.api_key_set, true); assert.equal(r.b.write_key_set, true);
  assert.ok(!JSON.stringify(r.b).includes('fmg-read-syn') && !JSON.stringify(r.b).includes('fmg-write-syn'), 'keys are write-only');
  assert.ok(!fs.readFileSync(cfgFile, 'utf8').includes('fmg-') && JSON.parse(fs.readFileSync(secFile, 'utf8')).fortimanager.write_key === 'fmg-write-syn' && !('extra' in JSON.parse(fs.readFileSync(cfgFile, 'utf8')).fortimanager));
  const a = audits.find((x) => x.a === 'netops.fortimanager.config'); assert.ok(a && a.d.api_key_changed && !JSON.stringify(a).includes('fmg-read-syn'));
  assert.equal((await call('POST', '/fortimanager/test', {})).b.ok, true);
  assert.equal((await call('POST', '/fortimanager/poll', {}, 'operator')).b.devices, 4);
  assert.equal((await call('GET', '/fortimanager/fleet', undefined, 'viewer')).b.kpis.devices, 4);
  assert.equal((await call('GET', '/fortimanager/devices/FGT-SITE-07', undefined, 'viewer')).b.serial, 'FGT40FTK00000007');
  // changes: viewer cannot propose; the proposer cannot approve; an AI identity never approves; another person approves
  assert.equal((await call('POST', '/fortimanager/changes', { type: 'install-package', devices: ['FGT-SITE-07'], package: 'sites', reason: 'synthetic reason here' }, 'viewer')).s, 403);
  r = await call('POST', '/fortimanager/changes', { type: 'install-package', devices: ['FGT-SITE-07'], package: 'sites', reason: 'synthetic reason here' }, 'operator', 'op.syn'); assert.equal(r.s, 200, r.e);
  const cid = r.b.id;
  assert.equal((await call('POST', `/fortimanager/changes/${cid}/decide`, { decision: 'approved' }, 'admin', 'op.syn')).s, 403);
  r = await call('POST', `/fortimanager/changes/${cid}/decide`, { decision: 'approved' }, 'admin', 'ai:network'); assert.equal(r.s, 403); assert.match(r.e, /only a person/);
  assert.equal((await call('POST', `/fortimanager/changes/${cid}/decide`, { decision: 'approved' }, 'operator', 'op2.syn')).s, 403, 'an operator without the firewall approver scope');
  assert.equal((await call('POST', `/fortimanager/changes/${cid}/decide`, { decision: 'maybe' }, 'admin', 'sec.syn')).s, 400);
  assert.equal((await call('POST', `/fortimanager/changes/${cid}/decide`, { decision: 'approved' }, 'admin', 'sec.syn')).s, 200);
  r = await call('POST', `/fortimanager/changes/${cid}/run`, {}, 'operator', 'op.syn'); assert.equal(r.s, 200, r.e); assert.equal(r.b.status, 'running');
  assert.equal((await call('POST', `/fortimanager/changes/${cid}/refresh`, {}, 'operator')).b.status, 'done');
  assert.equal((await call('POST', '/fortimanager/changes/bad id!/run', {}, 'operator')).s, 400);
  for (const act of ['netops.fortimanager.change.propose', 'netops.fortimanager.change.approve', 'netops.fortimanager.change.run', 'netops.fortimanager.change.result']) assert.ok(audits.some((x) => x.a === act && x.t === cid), 'audited: ' + act);
});

test('standalone FortiGates (not in FortiManager, reached by DDNS): settings, pin required, poll, FortiManager-only changes refused', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fgd-')), cfgFile = path.join(dir, 'config.json'), secFile = path.join(dir, 'secrets.json');
  fs.writeFileSync(cfgFile, '{}'); fs.writeFileSync(secFile, '{}');
  const state = createState({ dir: path.join(dir, 'st') }), config = {}; Object.defineProperty(config, '_paths', { value: { config: cfgFile, secrets: secFile } }); Object.defineProperty(config, 'secrets', { value: {}, writable: true });
  const seen = [];
  const fortigateTransport = async (d, p, key) => { seen.push([d.host, p, key]); if (key !== 'fg-key-syn') throw new Error('the FortiGate refused the API key (HTTP 401)');
    if (p.startsWith('/api/v2/monitor/system/status')) return { serial: 'FGT40FTK00000077', version: 'v7.2.6', build: 1575, results: { hostname: 'SITE-77', model_name: 'FortiGate', model_number: '40F' } };
    if (p.startsWith('/api/v2/monitor/system/resource')) return { results: { cpu: [{ current: 7 }], mem: [{ current: 92 }], session: [{ current: 300 }] } };
    if (p.startsWith('/api/v2/monitor/vpn/ipsec')) return { results: [{ name: 'to-hq', proxyid: [{ status: 'down' }] }] };
    if (p.startsWith('/api/v2/monitor/virtual-wan')) return { results: {} };
    if (p.startsWith('/api/v2/monitor/license')) return { results: {} };
    return { results: [] }; };
  const R = {}, audits = [], RANK = { viewer: 1, analyst: 2, operator: 3, admin: 4 };
  require('../engine/netops/fmg-routes').register({ route: (m, p, h) => { R[m + ' ' + p] = h; } }, { config, state, log: { error() {}, info() {}, warn() {} }, fortigateTransport, noTimer: true, now: () => NOW });
  const call = async (m, p, b, role = 'admin', user) => {
    const o = {}, u = user || role + '.syn', params = {}; let key = '/api/soc' + p; const mm = p.match(/^\/fortimanager\/direct\/([^/]+)(\/remove)?$/); if (mm) { params.name = mm[1]; key = '/api/soc/fortimanager/direct/:name' + (mm[2] || ''); }
    const mc = p.match(/^\/fortimanager\/changes$/); if (mc) key = '/api/soc/fortimanager/changes';
    const ctx = { role, user: u, body: b, params, audit: (a, t, d) => audits.push({ a, t, d }), ok(x) { o.s = 200; o.b = x; }, fail(c, msg) { o.s = c; o.e = msg; }, need(r) { if ((RANK[role] || 0) >= (RANK[r] || 0)) return true; this.fail(403, 'forbidden'); return false; } };
    const rv = await R[m + ' ' + key](ctx); if (o.s === undefined) { o.s = 200; o.b = rv; } return o;
  };
  const FPX = Array.from({ length: 32 }, () => 'AB').join(':');
  assert.equal((await call('PUT', '/fortimanager/direct/SITE-77', { host: 'site77.ddns.example', tls_fingerprint: FPX, api_key: 'fg-key-syn' }, 'operator')).s, 403);
  let r = await call('PUT', '/fortimanager/direct/SITE-77', { host: 'https://site77.ddns.example/x', tls_fingerprint: FPX, api_key: 'fg-key-syn' }); assert.equal(r.s, 400); assert.match(r.e, /host/);
  r = await call('PUT', '/fortimanager/direct/SITE-77', { host: 'site77.ddns.example', api_key: 'fg-key-syn' }); assert.equal(r.s, 400); assert.match(r.e, /tls_fingerprint/);
  r = await call('PUT', '/fortimanager/direct/SITE-77', { host: 'site77.ddns.example', tls_fingerprint: FPX }); assert.equal(r.s, 400); assert.match(r.e, /api_key/);
  r = await call('PUT', '/fortimanager/direct/SITE-77', { host: 'Site77.DDNS.example', port: 10443, site: 'Project site 77', tls_fingerprint: FPX.toLowerCase(), api_key: 'fg-key-syn' }); assert.equal(r.s, 200, r.e);
  assert.ok(r.b.devices[0].api_key_set && !JSON.stringify(r.b).includes('fg-key-syn') && r.b.devices[0].host === 'site77.ddns.example');
  assert.ok(!fs.readFileSync(cfgFile, 'utf8').includes('fg-key-syn') && JSON.parse(fs.readFileSync(secFile, 'utf8')).fortimanager.direct['SITE-77'] === 'fg-key-syn');
  r = await call('POST', '/fortimanager/poll', {}, 'operator'); assert.equal(r.s, 200, r.e); assert.equal(r.b.devices, 1); assert.equal(r.b.standalone, 1);
  assert.ok(seen.every((x) => x[0] === 'site77.ddns.example' && x[2] === 'fg-key-syn'), 'read by the DDNS name with its own key');
  const fl = (await call('GET', '/fortimanager/fleet', undefined, 'viewer')).b, d = fl.devices[0];
  assert.deepEqual([d.name, d.via, d.model, d.firmware, d.conf, d.site], ['SITE-77', 'direct', 'FortiGate-40F', '7.2.6', 'not managed', 'Project site 77']);
  assert.ok(d.findings.some((f) => f.code === 'conserve') && d.findings.some((f) => f.code === 'vpn') && !d.findings.some((f) => f.code === 'drift'));
  r = await call('POST', '/fortimanager/changes', { type: 'install-package', devices: ['SITE-77'], package: 'std', reason: 'synthetic reason text' }, 'operator'); assert.equal(r.s, 400); assert.match(r.e, /standalone/);
  r = await call('POST', '/fortimanager/changes', { type: 'firmware-upgrade', devices: ['SITE-77'], version: '7.2.10', window: '2026-12-05T02:00', reason: 'synthetic reason text' }, 'operator'); assert.equal(r.s, 200, r.e);
  assert.equal((await call('POST', '/fortimanager/direct/SITE-77/remove', {})).s, 200);
  assert.ok(audits.some((a) => a.a === 'netops.fortigate.direct.save' && a.d.api_key_changed) && audits.some((a) => a.a === 'netops.fortigate.direct.remove'));
});

test('a FortiManager that does not answer: the test and the poll say why (dropped, refused, no route, API silent), not a bare "timeout"', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fmg-net-')), state = createState({ dir });
  const config = { fortimanager: { enabled: true, base_url: 'https://10.0.100.2' } }, secrets = { fortimanager: { api_key: 'fmg-read-syn' } };
  const probes = []; let probe = 'timeout';
  const transport = async () => { throw Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' }); };
  const F = M.createFmg({ config, secrets, state, transport, now: () => NOW, tcpProbe: async (h, p) => { probes.push(h + ':' + p); return probe; } });
  let r = await F.testConnection(); assert.equal(r.ok, false);
  assert.match(r.steps[0].text, /^no answer from 10\.0\.100\.2:443 - the connection is dropped/); assert.match(r.steps[0].text, /Administrative Access/); assert.deepEqual(probes, ['10.0.100.2:443'], 'one TCP check of the HTTPS port');
  probe = 'refused'; r = await F.testConnection(); assert.match(r.steps[0].text, /refused the connection - FortiManager's HTTPS is on another port .*https:\/\/10\.0\.100\.2:<port>/);
  probe = 'open'; r = await F.testConnection(); assert.match(r.steps[0].text, /TCP 443 on 10\.0\.100\.2 answers, but the JSON API did not reply .*Trusted Hosts/);
  probe = 'unreachable'; const s = await F.poll(); assert.match(s.last_error, /no route from the SIEM server to 10\.0\.100\.2/, 'the poll says it too');
  config.fortimanager.base_url = 'https://10.0.100.2:8443'; probe = 'timeout'; r = await F.testConnection(); assert.match(r.steps[0].text, /10\.0\.100\.2:8443/); assert.equal(probes.at(-1), '10.0.100.2:8443', 'the port from the address');
  // a refused key is not a network problem: no probe, the message as it is
  const n0 = probes.length, F2 = M.createFmg({ config, secrets, state, transport: async () => { throw new M.FmgError(502, 'FortiManager refused the API key (HTTP 401)'); }, now: () => NOW, tcpProbe: async () => { probes.push('x'); return 'open'; } });
  r = await F2.testConnection(); assert.equal(r.steps[0].text, 'FortiManager refused the API key (HTTP 401)'); assert.equal(probes.length, n0);
  assert.match(M.netExplain('unresolved', 'fmg.corp.example', 443), /does not resolve/);
});

test('the connection check: layer by layer from the SIEM, stops at the first failure, the certificate against the pin, the result kept', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fmg-chk-')), state = createState({ dir });
  const FP = 'AB:'.repeat(31) + 'AB', OTHER = 'CD:'.repeat(31) + 'CD';
  const config = { fortimanager: { enabled: true, base_url: 'https://10.0.100.2', tls_fingerprint: FP } }, secrets = { fortimanager: { api_key: 'fmg-read-syn' } };
  let probe = 'timeout', cert = FP, dns = null; const seen = { probe: 0, tls: 0 };
  const fk = fakeFmg();
  const F = M.createFmg({ config, secrets, state, transport: fk.transport, now: () => NOW, tcpProbe: async () => { seen.probe++; return probe; },
    tlsPeek: async (h, p) => { seen.tls++; return { fingerprint256: cert, subject: 'FMG-SYN', issuer: 'FMG-SYN', self_signed: true, valid_to: 'Nov 29 00:00:00 2030 GMT', host: h, port: p }; },
    resolve: async (h) => { if (!dns) throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' }); return dns; } });
  const keys = (r) => r.steps.map((x) => x.key + ':' + (x.ok === true ? 'ok' : x.ok === false ? 'FAIL' : '-')).join(' ');
  // the case on the screenshot: TCP 443 dropped - stops there, says what to check, the later layers not tried
  let r = await F.check();
  assert.equal(r.ok, false); assert.equal(keys(r), 'address:ok dns:ok tcp:FAIL tls:- key:- api:- fleet:-');
  assert.match(r.steps[1].text, /no DNS needed/); assert.match(r.steps[2].text, /^no answer from 10\.0\.100\.2:443 .*TCP 443.*Administrative Access/); assert.match(r.steps[3].text, /not tried/);
  assert.equal(seen.tls, 0, 'no TLS attempt after TCP failed'); assert.equal(fk.calls.length, 0, 'no API call after TCP failed');
  assert.equal(F.status().last_check.failed, 'tcp', 'the result is kept for the card'); assert.equal(F.status().last_check.at, new Date(NOW).toISOString());
  // TCP open but another certificate: stops at the certificate, both fingerprints named, no key sent
  probe = 'open'; cert = OTHER; r = await F.check();
  assert.equal(keys(r), 'address:ok dns:ok tcp:ok tls:FAIL key:- api:- fleet:-'); assert.ok(r.steps[3].text.includes(OTHER) && /NOT the pinned certificate/.test(r.steps[3].text)); assert.equal(fk.calls.length, 0, 'the API key is never sent to a certificate that is not pinned');
  // all good
  cert = FP; r = await F.check();
  assert.equal(r.ok, true, keys(r)); assert.match(r.steps[3].text, /FMG-SYN \(self-signed\).*matches the pinned fingerprint/); assert.match(r.steps[5].text, /^signed in/); assert.match(r.steps[6].text, /ADOM/);
  assert.equal(F.status().last_check.ok, true); assert.equal(F.status().last_check.failed, null);
  // not pinned: passes, recommends the pin with the fingerprint seen
  delete config.fortimanager.tls_fingerprint; r = await F.check(); assert.match(r.steps[3].text, /not pinned \(recommended: Edit → Certificate fingerprint AB:AB/);
  // a name that does not resolve; no key stored
  config.fortimanager.base_url = 'https://fmg.corp.example:8443'; r = await F.check(); assert.equal(keys(r), 'address:ok dns:FAIL tcp:- tls:- key:- api:- fleet:-'); assert.match(r.steps[1].text, /does not resolve from the SIEM server/); assert.match(r.steps[0].text, /fmg\.corp\.example:8443/);
  dns = '10.0.100.2'; delete secrets.fortimanager.api_key; r = await F.check(); assert.equal(keys(r), 'address:ok dns:ok tcp:ok tls:ok key:FAIL api:- fleet:-'); assert.match(r.steps[1].text, /fmg\.corp\.example → 10\.0\.100\.2/); assert.match(r.steps[4].text, /no read API key/);
  config.fortimanager.base_url = ''; r = await F.check(); assert.equal(keys(r), 'address:FAIL dns:- tcp:- tls:- key:- api:- fleet:-');
  // the route: admin only, no body fields, audited with the failed layer and never a key
  const rd = fs.mkdtempSync(path.join(os.tmpdir(), 'fmgc-')), cf = path.join(rd, 'config.json'), sf = path.join(rd, 'secrets.json'); fs.writeFileSync(cf, JSON.stringify({})); fs.writeFileSync(sf, '{}');
  const cfg = { fortimanager: { enabled: true, base_url: 'https://10.0.100.2' } }; Object.defineProperty(cfg, '_paths', { value: { config: cf, secrets: sf } }); Object.defineProperty(cfg, 'secrets', { value: { fortimanager: { api_key: 'fmg-read-syn' } }, writable: true });
  const probed = [], R = {}; require('../engine/netops/fmg-routes').register({ route: (m, p, h) => { R[m + ' ' + p] = h; } }, { config: cfg, state, log: { error() {}, info() {}, warn() {} }, fmgTransport: fk.transport, noTimer: true, now: () => NOW,
    fmgTcpProbe: async (h) => { probed.push(h); return 'timeout'; }, fmgTlsPeek: async () => { throw new Error('not reached'); }, fmgResolve: async () => '10.0.100.2' });
  const RANK = { viewer: 1, analyst: 2, operator: 3, admin: 4 }, audits = [];
  const call = async (role, b) => { const o = {}; const ctx = { role, user: role + '.syn', body: b, params: {}, audit: (a, t, d) => audits.push({ a, t, d }), ok(x) { o.s = 200; o.b = x; }, fail(c, m) { o.s = c; o.e = m; }, need(x) { if ((RANK[role] || 0) >= (RANK[x] || 0)) return true; this.fail(403, 'forbidden'); return false; } };
    const rv = await R['POST /api/soc/fortimanager/check'](ctx); if (o.s === undefined) { o.s = 200; o.b = rv; } return o; };
  for (const role of ['viewer', 'analyst', 'operator']) assert.equal((await call(role, {})).s, 403, role + ' refused');
  assert.equal(audits.length, 0, 'a refused call is not audited as a check');
  let o = await call('admin', { host: '203.0.113.9', port: 22 }); assert.equal(o.s, 200); assert.deepEqual(probed, ['10.0.100.2'], 'undeclared fields dropped - the check only ever reaches the stored address, never one from the request'); assert.equal(o.s, 200); assert.equal(o.b.ok, false); assert.equal(o.b.steps[2].key, 'tcp');
  const a = audits.find((x) => x.a === 'netops.fortimanager.check'); assert.deepEqual(a && a.d, { ok: false, failed: 'tcp' }); assert.ok(!JSON.stringify(audits).includes('fmg-read-syn'), 'never the key');
});

test('FortiGate set-up commands: syslogd2 over TCP, NetFlow v9 (recommended) and sFlow in both FortiOS forms, rollbacks; the SIEM address and ports filled in; operator only', async () => {
  const S = require('../engine/netops/fgt-setup');
  const x = S.fortigateCommands({ siemIp: '10.0.0.50', syslogPort: 5514, netflowPort: 2055, sflowPort: 6343, sourceIp: '10.20.0.1' });
  assert.ok(x.syslog.includes('config log syslogd2 setting') && x.syslog.includes('    set server "10.0.0.50"') && x.syslog.includes('    set mode reliable') && x.syslog.includes('    set port 5514') && x.syslog.includes('    set source-ip 10.20.0.1'));
  assert.ok(!x.syslog.some((l) => /^config log syslogd setting/.test(l)), 'the first syslog destination (e.g. NewEvol) is never touched');
  assert.ok(x.netflow.includes('            set collector-ip 10.0.0.50') && x.netflow.includes('            set collector-port 2055') && x.netflow_old.includes('    set collector-ip 10.0.0.50'));
  assert.ok(x.sflow.includes('            set collector-port 6343') && x.interfaces.netflow.includes('        set netflow-sampler both') && x.interfaces.sflow.includes('        set sflow-sampler enable'));
  assert.deepEqual(x.rollback_syslog, ['config log syslogd2 setting', '    set status disable', 'end']); assert.ok(x.rollback_netflow.includes('        delete 1'));
  assert.ok(x.notes.some((n) => /NetFlow v9 .* recommended/.test(n)) && x.notes.some((n) => /syslogd3/.test(n)));
  const fl = S.fortigateCommands({ siemIp: '10.0.0.50', fleet: true, sourceIp: '10.20.0.1' }); assert.ok(!fl.syslog.some((l) => /source-ip/.test(l)), 'a fleet template has no per-device source-ip'); assert.ok(fl.notes.some((n) => /CLI template/.test(n)));
  const bad = S.fortigateCommands({ siemIp: '10.0.0.50"; execute reboot', syslogPort: '5514; x', sourceIp: 'x' }); assert.equal(bad.siem_ip, '<SIEM_IP>'); assert.equal(bad.syslog_port, 5514); assert.ok(!bad.syslog.some((l) => /source-ip/.test(l)), 'only checked values are filled in');
  // the route
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fgts-')), cfgFile = path.join(dir, 'config.json'), secFile = path.join(dir, 'secrets.json'); fs.writeFileSync(cfgFile, '{}'); fs.writeFileSync(secFile, '{}');
  const config = { syslog: { tcp: { port: 5514 } }, netflow: { ports: { netflow: 2056 } } }; Object.defineProperty(config, '_paths', { value: { config: cfgFile, secrets: secFile } }); Object.defineProperty(config, 'secrets', { value: {}, writable: true });
  const state = createState({ dir }), R = {};
  require('../engine/netops/fmg-routes').register({ route: (m, p, h) => { R[m + ' ' + p] = h; } }, { config, state, log: { error() {}, info() {}, warn() {} }, noTimer: true, fgtLocalIp: async () => '10.0.0.77' });
  const RANK = { viewer: 1, analyst: 2, operator: 3, admin: 4 };
  const call = async (role, query) => { const o = {}; const ctx = { role, user: role + '.syn', query, params: {}, ok(v) { o.s = 200; o.b = v; }, fail(c, m) { o.s = c; o.e = m; }, need(r) { if ((RANK[role] || 0) >= (RANK[r] || 0)) return true; o.s = 403; return false; }, audit() {} };
    const rv = await R['GET /api/soc/fortimanager/setup'](ctx); if (o.s === undefined) { o.s = 200; o.b = rv; } return o; };
  assert.equal((await call('viewer', { ip: '10.20.0.1' })).s, 403);
  assert.equal((await call('operator', { ip: '10.20.0.1; reboot' })).s, 400);
  let r = await call('operator', { ip: '10.20.0.1' }); assert.equal(r.s, 200); assert.equal(r.b.siem_ip, '10.0.0.77', 'the SIEM address towards the FortiGate'); assert.equal(r.b.netflow_port, 2056, 'the collector port from the configuration');
  state.collection('netflow_cfg').put({ id: 'settings', ports: { sflow: 6400 } }); r = await call('operator', {}); assert.equal(r.b.sflow_port, 6400, 'the port from the NetFlow settings'); assert.ok(r.b.notes.some((n) => /CLI template/.test(n)), 'no ip: the fleet');
  r = await call('operator', { ip: '10.20.0.1', fleet: '1' }); assert.equal(r.b.siem_ip, '10.0.0.77'); assert.ok(!r.b.syslog.some((l) => /source-ip/.test(l)), 'fleet=1: the address from one FortiGate, no per-device source-ip');
});

test('standalone FortiGate certificate (POST /fortimanager/direct/peek): admin only, by name or the address being added, compared with the pinned one, audited', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fgdp-')), cfgFile = path.join(dir, 'config.json'), secFile = path.join(dir, 'secrets.json'); fs.writeFileSync(cfgFile, '{}'); fs.writeFileSync(secFile, '{}');
  const PIN = 'AB:'.repeat(31) + 'AB', NEW = 'CD:'.repeat(31) + 'CD';
  const config = { fortimanager: { direct: [{ name: 'FGT-BR-SYN', host: 'br.fortiddns.example', port: 8443, tls_fingerprint: PIN }] } };
  Object.defineProperty(config, '_paths', { value: { config: cfgFile, secrets: secFile } }); Object.defineProperty(config, 'secrets', { value: {}, writable: true });
  const peeks = []; let fp = PIN;
  const R = {}, audits = [], RANK = { viewer: 1, analyst: 2, operator: 3, admin: 4 };
  require('../engine/netops/fmg-routes').register({ route: (m, p, h) => { R[m + ' ' + p] = h; } }, { config, state: createState({ dir }), log: { error() {}, info() {}, warn() {} }, noTimer: true, tlsPeek: async (h, p) => { peeks.push(h + ':' + p); return { fingerprint256: fp.toLowerCase(), subject: { CN: 'FGT' }, issuer: { CN: 'FGT' } }; } });
  const call = async (b, role = 'admin') => { const o = {}; const ctx = { role, user: role + '.syn', body: b, params: {}, audit: (a, t, d) => audits.push({ a, t, d }), ok(x) { o.s = 200; o.b = x; }, fail(c, m) { o.s = c; o.e = m; }, need(r) { if ((RANK[role] || 0) >= (RANK[r] || 0)) return true; this.fail(403, 'forbidden'); return false; } };
    try { const rv = await R['POST /api/soc/fortimanager/direct/peek'](ctx); if (o.s === undefined) { o.s = 200; o.b = rv; } } catch (e) { o.s = e.status || 500; o.e = e.message; } return o; };
  assert.equal((await call({ name: 'FGT-BR-SYN' }, 'operator')).s, 403); assert.equal(peeks.length, 0);
  let r = await call({ name: 'FGT-BR-SYN' }); assert.equal(r.s, 200); assert.deepEqual(peeks, ['br.fortiddns.example:8443'], 'the stored address and port'); assert.equal(r.b.matches_pinned, true);
  fp = NEW; r = await call({ name: 'FGT-BR-SYN' }); assert.equal(r.b.matches_pinned, false, 'a different certificate than the pinned one is said'); assert.equal(r.b.pinned, PIN);
  r = await call({ host: 'new.fortiddns.example', port: 10443 }); assert.equal(r.s, 200); assert.equal(peeks.at(-1), 'new.fortiddns.example:10443'); assert.equal(r.b.matches_pinned, null, 'a FortiGate being added has no pin yet');
  assert.equal((await call({ host: 'https://x/y' })).s, 400); assert.equal((await call({ name: 'NOPE' })).s, 404); assert.equal((await call({})).s, 400);
  assert.ok(audits.some((a) => a.a === 'netops.fortigate.direct.peek' && a.t === 'FGT-BR-SYN' && a.d.matches_pinned === false));
});

test('access lists: allow / block a website, an IP and an LDAP group - only in the lists an admin named, four-eyes, written, read back, put back when not shown, then installed', async () => {
  const { F, fk, config, secrets } = mk();
  await F.poll();
  config.fortimanager.write_enabled = true; secrets.fortimanager.write_key = 'fmg-write-syn';
  config.fortimanager.access_lists = [{ id: 'web', kind: 'url', adom: 'Sites', target: '3', label: 'Web exceptions' }, { id: 'ipblock', kind: 'address', adom: 'Sites', target: 'ZYB-BLOCKED', label: 'Blocked IPs' },
    { id: 'netusers', kind: 'usergroup', adom: 'Sites', target: 'INTERNET-USERS', ldap_server: 'AD-SYN', label: 'Internet users' }];
  // a stateful FortiManager for the three objects; "lie" makes the read-back miss the change once
  const URLS = [{ id: 1, url: 'old.example.com', action: 'block' }], GRP = { member: ['zyb-198.51.100.1'] }, UG = { match: [{ id: 1, 'server-name': 'AD-SYN', 'group-name': 'CN=Staff,OU=Groups,DC=syn,DC=local' }] }, ADDR = {};
  let lie = false; const inner = fk.transport, res = (data, code = 0) => ({ id: 1, result: [{ status: { code, message: code ? 'synthetic' : 'OK' }, data }] });
  const writes = [];
  const T = async (b, o) => { const p = b.params[0], u = p.url; if (o.write) writes.push(b.method + ' ' + u);
    if (o.write && !/^\/pm\/config\/adom\/Sites\/obj\/|^\/securityconsole\/install\/package$/.test(u)) throw new Error('write outside the named objects: ' + u);
    if (u === '/pm/config/adom/Sites/obj/webfilter/urlfilter/3/entries') { if (b.method === 'get') return res(lie ? [] : URLS); if (b.method === 'add') { URLS.push(Object.assign({ id: URLS.length + 5 }, p.data)); return res({ id: URLS.length + 5 }); } }
    const de = /^\/pm\/config\/adom\/Sites\/obj\/webfilter\/urlfilter\/3\/entries\/(\d+)$/.exec(u); if (de && b.method === 'delete') { const i = URLS.findIndex((x) => x.id === Number(de[1])); if (i >= 0) URLS.splice(i, 1); return res(null); }
    if (u === '/pm/config/adom/Sites/obj/firewall/addrgrp/ZYB-BLOCKED') { if (b.method === 'get') return res(lie ? { member: GRP.member.slice(0, 1) } : GRP); if (b.method === 'update') { GRP.member = p.data.member.slice(); return res(null); } }
    const ad = /^\/pm\/config\/adom\/Sites\/obj\/firewall\/address\/(.+)$/.exec(u); if (ad && b.method === 'get') return ADDR[ad[1]] ? res(ADDR[ad[1]]) : res(null, -3);
    if (u === '/pm\/config\/adom\/Sites\/obj\/firewall\/address' || u === '/pm/config/adom/Sites/obj/firewall/address') { ADDR[p.data.name] = p.data; return res({ name: p.data.name }); }
    if (u === '/pm/config/adom/Sites/obj/user/group/INTERNET-USERS') { if (b.method === 'get') return res(UG); if (b.method === 'update') { UG.match = p.data.match; return res(null); } }
    return inner(b, o); };
  const F2 = M.createFmg({ config, secrets, state: mk().state, transport: T, now: () => NOW }); await F2.poll();
  const P = (o) => F2.propose(Object.assign({ type: 'access-list', devices: ['FGT-SITE-07'], package: 'sites-std', reason: 'request from the finance team (synthetic)' }, o), 'op.syn');
  // validation: only a named list, the right ADOM, a sane value
  assert.throws(() => P({ list: 'nope', op: 'add', value: 'x.example.com' }), /not one of the lists an administrator named \(web, ipblock, netusers\)/);
  assert.throws(() => P({ list: 'web', op: 'add', value: '*' }), /never "\*"/);
  assert.throws(() => P({ list: 'web', op: 'add', value: 'bad url with spaces' }), /without spaces/);
  assert.throws(() => P({ list: 'web', op: 'add', value: 'x.example.com', action: 'delete-all' }), /action: block, allow, exempt, monitor/);
  assert.throws(() => P({ list: 'ipblock', op: 'add', value: '10.0.0.0/8' }), /\/16 or narrower/);
  assert.throws(() => P({ list: 'ipblock', op: 'add', value: 'not an ip' }), /IPv4 address, a subnet/);
  assert.throws(() => P({ list: 'netusers', op: 'add', value: 'finance' }), /LDAP distinguished name/);
  assert.throws(() => P({ list: 'web', op: 'add', value: 'x.example.com', devices: ['FGT-HQ-01'] }), /FortiGates of ADOM Sites/);
  // a website blocked: four-eyes, written to list 3, read back, then the package installed
  const w = P({ list: 'web', op: 'add', value: 'https://files.example.com', action: 'block' });
  assert.equal(w.value, 'files.example.com'); assert.match(w.title, /Add files\.example\.com \(block\) to Web exceptions/);
  assert.throws(() => F2.decide(w.id, 'approved', 'op.syn'), /four-eyes/); F2.decide(w.id, 'approved', 'sec.syn');
  let r = await F2.run(w.id, 'op.syn'); assert.equal(r.status, 'running', JSON.stringify(r.history)); assert.equal(r.task, 4242);
  assert.ok(URLS.some((e) => e.url === 'files.example.com' && e.action === 'block' && e.type === 'simple'));
  assert.ok(writes.indexOf('add /pm/config/adom/Sites/obj/webfilter/urlfilter/3/entries') < writes.indexOf('exec /securityconsole/install/package'), 'written, then installed');
  // an IP blocked: an address object and the group member; then removed again
  const ip = P({ list: 'ipblock', op: 'add', value: '203.0.113.9' }); F2.decide(ip.id, 'approved', 'sec.syn'); r = await F2.run(ip.id, 'op.syn');
  assert.equal(r.status, 'running'); assert.deepEqual(GRP.member, ['zyb-198.51.100.1', 'zyb-203.0.113.9']); assert.deepEqual(ADDR['zyb-203.0.113.9'].subnet, ['203.0.113.9', '255.255.255.255']);
  const rm = P({ list: 'ipblock', op: 'remove', value: '203.0.113.9' }); F2.decide(rm.id, 'approved', 'sec.syn'); await F2.run(rm.id, 'op.syn'); assert.deepEqual(GRP.member, ['zyb-198.51.100.1']);
  // the group is never emptied
  const last = P({ list: 'ipblock', op: 'remove', value: '198.51.100.1' }); F2.decide(last.id, 'approved', 'sec.syn'); r = await F2.run(last.id, 'op.syn');
  assert.equal(r.status, 'failed'); assert.match(r.error, /group would be empty/); assert.deepEqual(GRP.member, ['zyb-198.51.100.1']);
  // an LDAP group allowed through the firewall user group
  const g = P({ list: 'netusers', op: 'add', value: 'CN=Finance,OU=Groups,DC=syn,DC=local' }); F2.decide(g.id, 'approved', 'sec.syn'); r = await F2.run(g.id, 'op.syn');
  assert.equal(r.status, 'running'); assert.deepEqual(UG.match.map((m) => [m['server-name'], m['group-name']]), [['AD-SYN', 'CN=Staff,OU=Groups,DC=syn,DC=local'], ['AD-SYN', 'CN=Finance,OU=Groups,DC=syn,DC=local']]);
  // the read-back does not show the change: put back as it was, failed, nothing installed
  lie = true; const n0 = writes.filter((x) => /install/.test(x)).length;
  const bad = P({ list: 'ipblock', op: 'add', value: '203.0.113.77' }); F2.decide(bad.id, 'approved', 'sec.syn'); r = await F2.run(bad.id, 'op.syn');
  assert.equal(r.status, 'failed'); assert.equal(r.rolled_back, true); assert.deepEqual(GRP.member, ['zyb-198.51.100.1'], 'put back');
  assert.equal(writes.filter((x) => /install/.test(x)).length, n0, 'nothing installed after a failed change');
  // the list named in the approval changed before the run: refused
  lie = false; const ch = P({ list: 'web', op: 'add', value: 'other.example.com' }); F2.decide(ch.id, 'approved', 'sec.syn');
  config.fortimanager.access_lists[0] = Object.assign({}, config.fortimanager.access_lists[0], { adom: 'root' }); r = await F2.run(ch.id, 'op.syn'); assert.equal(r.status, 'failed'); assert.match(r.error, /list changed/);
});

test('access lists route: admin only, validated, audited; the change carries list / value / action', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fmg-al-')), state = createState({ dir: path.join(dir, 's') });
  const cfgPath = path.join(dir, 'config.json'), secPath = path.join(dir, 'secrets.json'); fs.writeFileSync(cfgPath, '{}'); fs.writeFileSync(secPath, '{}');
  const config = { fortimanager: {}, _paths: { config: cfgPath, secrets: secPath } }, audits = [];
  const R = {}; require('../engine/netops/fmg-routes').register({ route: (m, p, h) => { R[m + ' ' + p] = h; } }, { config, state, log: { error() {}, info() {}, warn() {} }, fmgTransport: fakeFmg().transport, noTimer: true });
  const call = async (m, p, b, role = 'admin') => { const o = {}; const rank = { viewer: 0, analyst: 1, operator: 2, admin: 3 };
    await R[m + ' /api/soc' + p]({ body: b, params: {}, query: {}, user: 'syed.syn', role, need: (x) => { if (rank[role] < rank[x]) { o.s = 403; return false; } return true; }, audit: (a, t, d) => audits.push([a, t, d]), ok(x) { o.s = 200; o.b = x; }, fail(c, m2) { o.s = c; o.e = m2; } }).then((rv) => { if (o.s === undefined) { o.s = 200; o.b = rv; } }, (e) => { o.s = e.status || e.code; o.e = e.message; }); return o; };
  const good = { lists: [{ id: 'web', kind: 'url', adom: 'Sites', target: '3', label: 'Web exceptions', default_action: 'block' }, { id: 'netusers', kind: 'usergroup', adom: 'Sites', target: 'INTERNET-USERS', ldap_server: 'AD-SYN' }] };
  assert.equal((await call('PUT', '/fortimanager/access-lists', good, 'operator')).s, 403);
  let r = await call('PUT', '/fortimanager/access-lists', { lists: [{ id: 'web', kind: 'url', adom: 'Sites', target: 'abc' }] }); assert.equal(r.s, 400); assert.match(r.e, /the number \(ID\) of the web filter URL list/);
  r = await call('PUT', '/fortimanager/access-lists', { lists: [{ id: 'u', kind: 'usergroup', adom: 'Sites', target: 'G' }] }); assert.equal(r.s, 400); assert.match(r.e, /id: 2-40|ldap_server/);
  r = await call('PUT', '/fortimanager/access-lists', { lists: [{ id: 'web', kind: 'url', adom: 'Sites', target: '3', rule: 'all' }] }); assert.equal(r.s, 400); assert.match(r.e, /lists\[0\]\.rule is not a field/);
  r = await call('PUT', '/fortimanager/access-lists', good); assert.equal(r.s, 200, r.e); assert.equal(r.b.lists.length, 2);
  assert.deepEqual(JSON.parse(fs.readFileSync(cfgPath, 'utf8')).fortimanager.access_lists.map((l) => l.id), ['web', 'netusers'], 'kept in the config file');
  assert.equal(audits.at(-1)[0], 'netops.fortimanager.access_lists');
  assert.equal((await call('GET', '/fortimanager/access-lists', undefined, 'viewer')).b.lists.length, 2, 'everyone signed in sees the lists');
});

test('allow / block on STANDALONE FortiGates (no FortiManager, by address or DDNS): each device\'s own write key, FortiOS REST, read back, live at once; refused without a write key; per-device result', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fgacl-')), state = createState({ dir: path.join(dir, 'st') });
  const FPX = Array.from({ length: 32 }, () => 'AB').join(':');
  const config = { fortimanager: { direct: [{ name: 'FGT-HQ', host: '10.0.100.2', port: 4443, tls_fingerprint: FPX, enabled: true }, { name: 'FGT-BR', host: 'br.ddns.example', port: 443, tls_fingerprint: FPX, enabled: true }],
    access_lists: [{ id: 'web', kind: 'url', adom: 'standalone', target: '3', label: 'Web exceptions' }, { id: 'ipblock', kind: 'address', adom: 'standalone', target: 'ZYB-BLOCKED', label: 'Blocked IPs' },
      { id: 'vpnusers', kind: 'usergroup', adom: 'standalone', target: 'SSLVPN-USERS', ldap_server: 'AD-SYN', label: 'SSL VPN users' }] } };
  const secrets = { fortimanager: { direct: { 'FGT-HQ': 'read-hq', 'FGT-BR': 'read-br' }, direct_write: { 'FGT-HQ': 'write-hq' } } };
  // a FortiGate per host: system status for the poll, and the three objects for the writes
  const DB = {}; const box = (h) => DB[h] || (DB[h] = { urls: [{ id: 1, url: 'old.example.com', action: 'block' }], grp: ['zyb-198.51.100.1'], addr: {}, ug: [{ id: 1, 'server-name': 'AD-SYN', 'group-name': 'CN=Staff,DC=syn' }] });
  const calls = [];
  const directTransport = async (d, p, key, o = {}) => { const m = o.method || 'GET', X = box(d.host); calls.push([d.host, m, p, key, !!o.write]);
    if (o.write && !/^write-/.test(key)) throw new Error('a write with the read key');
    if (!o.write && p.startsWith('/api/v2/monitor/system/status')) return { serial: d.name === 'FGT-HQ' ? 'FGT100FTK0000001' : 'FGT40FTK00000002', version: 'v7.2.8', build: 1639, results: { hostname: d.name, model_name: 'FortiGate', model_number: '100F' } };
    if (!o.write) return { results: [] };
    if (p === '/api/v2/cmdb/webfilter/urlfilter/3') return { results: [{ id: 3, entries: X.urls }] };
    if (p === '/api/v2/cmdb/webfilter/urlfilter/3/entries' && m === 'POST') { X.urls.push(Object.assign({ id: X.urls.length + 10 }, o.body)); return { status: 'success' }; }
    const de = /\/urlfilter\/3\/entries\/(\d+)$/.exec(p); if (de && m === 'DELETE') { X.urls = X.urls.filter((e) => e.id !== Number(de[1])); return { status: 'success' }; }
    if (p === '/api/v2/cmdb/firewall/addrgrp/ZYB-BLOCKED' && m === 'GET') return { results: [{ name: 'ZYB-BLOCKED', member: X.grp.map((n) => ({ name: n })) }] };
    if (p === '/api/v2/cmdb/firewall/addrgrp/ZYB-BLOCKED/member' && m === 'POST') { X.grp.push(o.body.name); return { status: 'success' }; }
    const dm = /\/addrgrp\/ZYB-BLOCKED\/member\/(.+)$/.exec(p); if (dm && m === 'DELETE') { X.grp = X.grp.filter((n) => n !== decodeURIComponent(dm[1])); return { status: 'success' }; }
    const ga = /\/firewall\/address\/(.+)$/.exec(p); if (ga && m === 'GET') { const n = decodeURIComponent(ga[1]); return X.addr[n] ? { results: [X.addr[n]] } : null; }
    if (p === '/api/v2/cmdb/firewall/address' && m === 'POST') { X.addr[o.body.name] = o.body; return { status: 'success' }; }
    if (p === '/api/v2/cmdb/user/group/SSLVPN-USERS' && m === 'GET') return { results: [{ name: 'SSLVPN-USERS', match: X.ug }] };
    if (p === '/api/v2/cmdb/user/group/SSLVPN-USERS/match' && m === 'POST') { X.ug.push(o.body); return { status: 'success' }; }
    const mm = /\/user\/group\/SSLVPN-USERS\/match\/(\d+)$/.exec(p); if (mm && m === 'DELETE') { X.ug = X.ug.filter((x) => Number(x.id) !== Number(mm[1])); return { status: 'success' }; }
    throw new Error('unexpected ' + m + ' ' + p); };
  const F = M.createFmg({ config, secrets, state, directTransport, now: () => NOW });
  await F.poll();
  const P = (o) => F.propose(Object.assign({ type: 'access-list', devices: ['FGT-HQ'], reason: 'request from IT security (synthetic)' }, o), 'op.syn');
  assert.throws(() => P({ list: 'web', op: 'add', value: 'x.example.com', devices: ['FGT-HQ', 'FGT-BR'] }), /FGT-BR has no write key/);
  // a website blocked on FGT-HQ: written with its write key on its own port, read back, done at once (no package)
  const w = P({ list: 'web', op: 'add', value: 'files.example.com', action: 'block' }); assert.equal(w.direct, true); assert.equal(w.package, null);
  F.decide(w.id, 'approved', 'sec.syn'); let r = await F.run(w.id, 'op.syn');
  assert.equal(r.status, 'done', JSON.stringify(r.history)); assert.ok(box('10.0.100.2').urls.some((e) => e.url === 'files.example.com' && e.action === 'block'));
  assert.ok(calls.filter((c) => c[4]).length > 0 && calls.filter((c) => c[4]).every((c) => c[3] === 'write-hq' && c[0] === '10.0.100.2') && calls.filter((c) => !c[4]).every((c) => /^read-/.test(c[3])), 'the writes: FGT-HQ\'s write key, nothing to the other FortiGate; the poll with the read keys');
  // an IP blocked and an LDAP group added to the SSL VPN user group
  const ip = P({ list: 'ipblock', op: 'add', value: '203.0.113.0/24' }); F.decide(ip.id, 'approved', 'sec.syn'); r = await F.run(ip.id, 'op.syn');
  assert.equal(r.status, 'done'); assert.deepEqual(box('10.0.100.2').grp, ['zyb-198.51.100.1', 'zyb-203.0.113.0_24']); assert.equal(box('10.0.100.2').addr['zyb-203.0.113.0_24'].subnet, '203.0.113.0 255.255.255.0');
  const g = P({ list: 'vpnusers', op: 'add', value: 'CN=Contractors,OU=Groups,DC=syn,DC=local' }); F.decide(g.id, 'approved', 'sec.syn'); r = await F.run(g.id, 'op.syn');
  assert.equal(r.status, 'done'); assert.ok(box('10.0.100.2').ug.some((m) => m['group-name'] === 'CN=Contractors,OU=Groups,DC=syn,DC=local' && m['server-name'] === 'AD-SYN'));
  const g2 = P({ list: 'vpnusers', op: 'remove', value: 'CN=Contractors,OU=Groups,DC=syn,DC=local' }); F.decide(g2.id, 'approved', 'sec.syn'); r = await F.run(g2.id, 'op.syn');
  assert.equal(r.status, 'done'); assert.ok(!box('10.0.100.2').ug.some((m) => /Contractors/.test(m['group-name'])), 'removed: no more SSL VPN for that group');
  // two FortiGates in one change: the second fails (its group is missing), the first keeps the change - both reported
  secrets.fortimanager.direct_write['FGT-BR'] = 'write-br'; box('br.ddns.example');
  const both = P({ list: 'web', op: 'add', value: 'bad.example.com', action: 'block', devices: ['FGT-HQ', 'FGT-BR'] }); F.decide(both.id, 'approved', 'sec.syn');
  const before = DB['br.ddns.example'].urls; DB['br.ddns.example'].urls = null; // the URL list is not readable there
  r = await F.run(both.id, 'op.syn'); DB['br.ddns.example'].urls = before;
  assert.equal(r.status, 'failed'); assert.deepEqual(r.devices_result.map((x) => [x.device, x.ok]), [['FGT-HQ', true], ['FGT-BR', false]]); assert.match(r.error, /1 of 2 FortiGate\(s\) failed/);
  // standalone and FortiManager devices are never mixed; a FortiManager change type stays refused on a standalone device
  assert.throws(() => F.propose({ type: 'install-package', devices: ['FGT-HQ'], package: 'x', reason: 'synthetic reason here' }, 'op.syn'), /standalone FortiGates/);
});


test('SSL VPN and FortiToken: who is connected, without a second factor, the tokens - counts on the device for everyone, names for operators (audited); read only', async () => {
  const now = Date.parse('2026-12-01T09:00:00Z');
  const sessions = M.normSsl({ results: [{ user_name: 'sara.syn', remote_host: '198.51.100.7', last_login_time: Math.floor((now - 3600e3) / 1000), subsessions: [{ aip: '10.212.134.10' }] },
    { user_name: 'omar.syn', remote_host: '203.0.113.9', last_login_time: '2026-12-01 08:30:00', subsessions: [{ aip: '10.212.134.11' }] }, { user_name: 'omar.syn', remote_host: '203.0.113.10' }, { remote_host: 'no user' }] });
  assert.equal(sessions.length, 3, 'a row without a user name is dropped'); assert.equal(sessions[0].tunnel_ip, '10.212.134.10'); assert.ok(sessions[0].since && sessions[1].since);
  const tokens = M.normTokens({ results: [{ 'serial-number': 'FTKMOB0000000001', status: 'active' }, { 'serial-number': 'FTKMOB0000000002', status: 'available', 'activation-expire': Math.floor((now + 5 * 864e5) / 1000) }, { 'serial-number': 'FTKMOB0000000003', status: 'locked' }] });
  const users = M.normUsers({ results: [{ name: 'sara.syn', type: 'ldap', 'two-factor': 'fortitoken', fortitoken: 'FTKMOB0000000001' }, { name: 'omar.syn', type: 'ldap', 'two-factor': 'disable' }, { name: 'old.local', type: 'password', status: 'disable', 'two-factor': 'disable' }] });
  const pic = M.vpnPicture(sessions, tokens, users, now);
  assert.deepEqual(pic.counts.tokens, { total: 3, assigned: 1, available: 1, locked: 1, expiring: 1 });
  assert.equal(pic.counts.sessions, 3); assert.equal(pic.counts.users, 2); assert.equal(pic.counts.without_mfa, 1); assert.equal(pic.counts.local_no_2fa, 1, 'a disabled account does not count');
  assert.deepEqual(pic.detail.without_mfa, ['omar.syn']); assert.equal(pic.detail.sessions[0].mfa, 'fortitoken'); assert.equal(pic.detail.tokens.find((t) => t.serial === 'FTKMOB0000000001').user, 'sara.syn');
  assert.ok(!JSON.stringify(pic.counts).includes('syn'), 'no name in the counts');
  const f = M.assess({ conn: 'up', sslvpn: pic.counts, tunnels: [], links: [], licences: [] }, { now }).findings.map((x) => x.code);
  for (const c of ['vpn-no-mfa', 'local-no-2fa', 'token-locked', 'token-expiring']) assert.ok(f.includes(c), c + ' in ' + f.join(','));
  // through a standalone FortiGate poll and the route: the device record holds counts only; the names need an operator, each read audited
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fgvpn-')), cfgFile = path.join(dir, 'config.json'), secFile = path.join(dir, 'secrets.json'); fs.writeFileSync(cfgFile, '{}'); fs.writeFileSync(secFile, '{}');
  const state = createState({ dir: path.join(dir, 'st') }), FPX = Array.from({ length: 32 }, () => 'AB').join(':');
  const config = { fortimanager: { direct: [{ name: 'FGT-HQ', host: '10.0.100.2', port: 4443, tls_fingerprint: FPX, enabled: true }] } }; Object.defineProperty(config, '_paths', { value: { config: cfgFile, secrets: secFile } });
  Object.defineProperty(config, 'secrets', { value: { fortimanager: { direct: { 'FGT-HQ': 'read-hq' } } }, writable: true });
  const calls = [];
  const fortigateTransport = async (d, p, key, o = {}) => { calls.push([o.method || 'GET', p]);
    if (p.startsWith('/api/v2/monitor/system/status')) return { serial: 'FGT100FTK0000001', version: 'v7.2.8', build: 1639, results: { hostname: 'FGT-HQ', model_name: 'FortiGate', model_number: '100F' } };
    if (p === '/api/v2/monitor/vpn/ssl') return { results: [{ user_name: 'omar.syn', remote_host: '203.0.113.9' }, { user_name: 'sara.syn', remote_host: '198.51.100.7' }] };
    if (p === '/api/v2/cmdb/user/fortitoken') return { results: [{ 'serial-number': 'FTKMOB0000000001', status: 'active' }] };
    if (p === '/api/v2/cmdb/user/local') return { results: [{ name: 'sara.syn', 'two-factor': 'fortitoken', fortitoken: 'FTKMOB0000000001' }] };
    return { results: [] }; };
  const R = {}, audits = [], RANK = { viewer: 1, analyst: 2, operator: 3, admin: 4 };
  require('../engine/netops/fmg-routes').register({ route: (m, p2, h) => { R[m + ' ' + p2] = h; } }, { config, state, log: { error() {}, info() {}, warn() {} }, fortigateTransport, noTimer: true, now: () => now });
  const call = async (m, p2, role) => { const o = {}; const ctx = { role, user: role + '.syn', body: {}, params: {}, audit: (a, t, d) => audits.push([a, t, d]), ok(x) { o.s = 200; o.b = x; }, fail(c, msg) { o.s = c; o.e = msg; }, need(r) { if ((RANK[role] || 0) >= (RANK[r] || 0)) return true; this.fail(403, 'forbidden'); return false; } };
    const rv = await R[m + ' /api/soc' + p2](ctx); if (o.s === undefined) { o.s = 200; o.b = rv; } return o; };
  await call('POST', '/fortimanager/poll', 'operator');
  const fleet = (await call('GET', '/fortimanager/fleet', 'viewer')).b, d = fleet.devices.find((x) => x.name === 'FGT-HQ');
  assert.deepEqual([d.sslvpn.sessions, d.sslvpn.without_mfa, d.sslvpn.tokens.total], [2, 1, 1]); assert.ok(!JSON.stringify(fleet).includes('omar.syn'), 'the fleet (everyone) carries no user name');
  assert.ok(d.findings.some((x) => x.code === 'vpn-no-mfa'));
  assert.equal((await call('GET', '/fortimanager/sslvpn', 'analyst')).s, 403, 'names: operators only');
  const v = await call('GET', '/fortimanager/sslvpn', 'operator'); assert.equal(v.s, 200);
  assert.deepEqual(v.b.devices[0].without_mfa, ['omar.syn']); assert.equal(v.b.devices[0].sessions.length, 2);
  assert.ok(audits.some((a) => a[0] === 'netops.sslvpn.read' && a[2].sessions === 2), 'the read is audited');
  assert.ok(calls.every((c) => c[0] === 'GET'), 'read only');
});

test('remove the FortiManager connection: address, ADOMs, pin, write switch and both keys gone; standalone FortiGates and allow / block lists kept; admin only, audited', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fmgrm-')), cfgFile = path.join(dir, 'config.json'), secFile = path.join(dir, 'secrets.json');
  const FPX = Array.from({ length: 32 }, () => 'AB').join(':');
  const fm = { enabled: true, base_url: 'https://10.0.100.2', adoms: ['root'], tls_fingerprint: FPX, write_enabled: true, firmware_targets: ['FortiGate-100F=7.2.10'], direct: [{ name: 'FGT-HQ', host: '10.0.100.2', port: 4443, tls_fingerprint: FPX }], access_lists: [{ id: 'web', kind: 'url', adom: 'standalone', target: '3' }] };
  fs.writeFileSync(cfgFile, JSON.stringify({ fortimanager: fm })); fs.writeFileSync(secFile, JSON.stringify({ fortimanager: { api_key: 'fmg-read-syn', write_key: 'fmg-write-syn', direct: { 'FGT-HQ': 'read-hq' } } }));
  const config = { fortimanager: JSON.parse(JSON.stringify(fm)) }; Object.defineProperty(config, '_paths', { value: { config: cfgFile, secrets: secFile } });
  Object.defineProperty(config, 'secrets', { value: { fortimanager: { api_key: 'fmg-read-syn', write_key: 'fmg-write-syn', direct: { 'FGT-HQ': 'read-hq' } } }, writable: true });
  const R = {}, audits = [], RANK = { viewer: 1, analyst: 2, operator: 3, admin: 4 };
  require('../engine/netops/fmg-routes').register({ route: (m, p, h) => { R[m + ' ' + p] = h; } }, { config, state: createState({ dir: path.join(dir, 'st') }), log: { error() {}, info() {}, warn() {} }, fmgTransport: fakeFmg().transport, noTimer: true });
  const call = async (role) => { const o = {}; const ctx = { role, user: role + '.syn', body: {}, params: {}, audit: (a, t, d) => audits.push([a, t, d]), ok(x) { o.s = 200; o.b = x; }, fail(c, msg) { o.s = c; o.e = msg; }, need(r) { if ((RANK[role] || 0) >= (RANK[r] || 0)) return true; this.fail(403, 'forbidden'); return false; } };
    const rv = await R['POST /api/soc/fortimanager/remove'](ctx); if (o.s === undefined) { o.s = 200; o.b = rv; } return o; };
  assert.equal((await call('operator')).s, 403);
  const r = await call('admin'); assert.equal(r.s, 200); assert.deepEqual(r.b, { removed: true, standalone_kept: 1 });
  const cf = JSON.parse(fs.readFileSync(cfgFile, 'utf8')).fortimanager, sf = JSON.parse(fs.readFileSync(secFile, 'utf8')).fortimanager;
  assert.equal(cf.base_url, undefined); assert.equal(cf.enabled, false); assert.equal(cf.write_enabled, false); assert.equal(cf.tls_fingerprint, undefined);
  assert.equal(sf.api_key, undefined); assert.equal(sf.write_key, undefined); assert.deepEqual(sf.direct, { 'FGT-HQ': 'read-hq' }, 'the standalone FortiGate key stays');
  assert.equal(cf.direct.length, 1); assert.equal(cf.access_lists.length, 1, 'allow / block lists kept'); assert.deepEqual(cf.firmware_targets, ['FortiGate-100F=7.2.10'], 'firmware targets kept (standalone FortiGates use them)');
  assert.equal(config.fortimanager.base_url, undefined, 'the running engine forgets it too'); assert.equal(config.secrets.fortimanager.api_key, undefined);
  assert.deepEqual(audits.at(-1).slice(0, 2), ['netops.fortimanager.remove', '10.0.100.2']);
});

test('firmware (plan and verify): versions FortiGuard offers, a patch on the branch, upgrade path, window required, verified by the poll - never run from here', async () => {
  const off = M.normFirmware({ results: { current: { version: 'v7.2.8' }, available: [{ version: 'v7.2.10' }, { version: 'v7.2.9' }, { version: 'v7.4.7' }, { major: 7, minor: 6, patch: 2 }, { version: 'junk' }] } });
  assert.deepEqual([off.current, off.latest, off.latest_branch, off.offered], ['7.2.8', '7.6.2', '7.2.10', 4]); assert.deepEqual(off.newer, ['7.6.2', '7.4.7', '7.2.10', '7.2.9']);
  assert.equal(M.normFirmware({}, '7.2.8').latest, null, 'nothing offered (no FortiGuard): no version made up');
  assert.equal(M.upgradePath('7.2.8', '7.2.10'), null); assert.equal(M.upgradePath('7.0.12', '7.2.10'), null, 'one branch up is the normal path');
  assert.match(M.upgradePath('7.0.12', '7.4.7'), /skips 1 branch/); assert.match(M.upgradePath('6.4.15', '7.2.10'), /major version/);
  const f = M.assess({ conn: 'up', model: 'FortiGate-100F', firmware: '7.2.8', fw: off, tunnels: [], links: [], licences: [] }, { targets: {}, newest: {}, now: NOW }).findings;
  assert.ok(f.some((x) => x.code === 'firmware-patch' && /7\.2\.10/.test(x.title)), 'a patch on the running branch is shown');
  // standalone FortiGate: the offered list is read with the poll, at most every 6 h; the plan needs a window; the poll verifies
  let fwv = '7.2.8', t = Date.parse('2026-12-01T09:00:00Z'); const calls = [];
  const directTransport = async (d, p) => { calls.push(p);
    if (p.startsWith('/api/v2/monitor/system/status')) return { serial: 'FGT100FTK0000009', version: 'v' + fwv, build: 1, results: { hostname: 'FGT-HQ', model_name: 'FortiGate', model_number: '100F' } };
    if (p === '/api/v2/monitor/system/firmware') return { results: { current: { version: 'v' + fwv }, available: [{ version: 'v7.2.10' }, { version: 'v7.4.7' }] } };
    return { results: [] }; };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fgfw-')), state = createState({ dir }), logs = [];
  const config = { fortimanager: { firmware_targets: [], direct: [{ name: 'FGT-HQ', host: '10.0.100.2', port: 4443, tls_fingerprint: Array.from({ length: 32 }, () => 'CD').join(':'), enabled: true }] } };
  const F = M.createFmg({ config, secrets: { fortimanager: { direct: { 'FGT-HQ': 'read-syn' } } }, state, directTransport, now: () => t, log: { info: (m, x) => logs.push([m, x]), warn: (m, x) => logs.push([m, x]), error() {} } });
  await F.poll(); t += 600e3; await F.poll();
  assert.equal(calls.filter((p) => p === '/api/v2/monitor/system/firmware').length, 1, 'FortiGuard is asked at most every 6 h');
  const m = F.fleet().models.find((x) => x.model === 'FortiGate-100F'); assert.deepEqual([m.offered_branch, m.offered_latest], ['7.2.10', '7.4.7']);
  assert.throws(() => F.propose({ type: 'firmware-upgrade', devices: ['FGT-HQ'], version: '7.2.10', reason: 'patch release for PSIRT (synthetic)' }, 'op.syn'), /window/);
  assert.throws(() => F.propose({ type: 'firmware-upgrade', devices: ['FGT-HQ'], version: '7.2.10', window: '1 Dec 2am', reason: 'patch release for PSIRT (synthetic)' }, 'op.syn'), /window/);
  const p = F.propose({ type: 'firmware-upgrade', devices: ['FGT-HQ'], version: '7.2.10', window: '2026-12-04T02:00', reason: 'patch release for PSIRT (synthetic)' }, 'op.syn');
  assert.equal(p.offered, true, 'the version is one FortiGuard offers'); assert.equal(p.path_note, null); assert.match(p.rollback, /previous FortiOS image/);
  const far = F.propose({ type: 'firmware-upgrade', devices: ['FGT-HQ'], version: '7.6.2', window: '2026-12-04T02:00', rollback: 'keep 7.2.8 image; restore backup (synthetic)', reason: 'branch change (synthetic text)' }, 'op.syn');
  assert.equal(far.offered, false, 'not offered to this FortiGate: said'); assert.match(far.path_note, /skips 1 branch/); assert.equal(far.rollback, 'keep 7.2.8 image; restore backup (synthetic)');
  assert.throws(() => F.decide(p.id, 'approved', 'op.syn'), /four-eyes/); F.decide(p.id, 'approved', 'sec.syn');
  await assert.rejects(F.run(p.id, 'op.syn'), /by a person/, 'a reboot of the firewall is never started from here');
  assert.equal(F.markDone(p.id, 'op.syn', 'upgraded in the window (synthetic)').status, 'verifying');
  t += 600e3; await F.poll(); assert.equal(F.get(p.id).status, 'verifying', 'still 7.2.8: not done'); assert.deepEqual(F.get(p.id).pending, ['FGT-HQ']);
  fwv = '7.2.10'; t += 600e3; await F.poll();
  const c = F.get(p.id); assert.equal(c.status, 'done'); assert.deepEqual(c.verified, ['FGT-HQ 7.2.10']); assert.match(c.history.slice(-1)[0].what, /verified/);
  // a plan whose FortiGate never reaches the version: failed after 48 h, naming it
  const q = F.propose({ type: 'firmware-upgrade', devices: ['FGT-HQ'], version: '7.4.7', window: '2026-12-06T02:00', reason: 'next branch (synthetic text)' }, 'op.syn');
  F.decide(q.id, 'approved', 'sec.syn'); F.markDone(q.id, 'op.syn', 'done (synthetic)');
  t += 49 * 3600e3; await F.poll();
  assert.equal(F.get(q.id).status, 'failed'); assert.match(F.get(q.id).error, /FGT-HQ/); assert.ok(logs.some((l) => /firmware plan failed/.test(l[0])));
});

test('adding a standalone FortiGate: a failed certificate read says what to check (refused, reset, no route, DNS, not TLS) - not a bare code', async () => {
  const TP = require('../engine/netops/tls-peek'), net = require('node:net');
  assert.match(TP.why('10.0.100.2', 443, { code: 'ECONNREFUSED' }), /refused.*SSL VPN on 443.*4443/);
  assert.match(TP.why('10.0.100.2', 443, { code: 'ECONNRESET' }), /closed the connection.*Administrative access/);
  assert.match(TP.why('10.0.100.2', 443, { code: 'EHOSTUNREACH' }), /no route/); assert.match(TP.why('x.fortiddns.com', 443, { code: 'ENOTFOUND' }), /does not resolve/);
  assert.match(TP.why('10.0.100.2', 80, { code: 'EPROTO', message: 'wrong version number' }), /not with HTTPS/);
  // a port that never answers (packets dropped): the timeout names what drops them
  const hang = net.createServer(() => { /* accept and say nothing: no TLS handshake */ }); await new Promise((ok) => hang.listen(0, '127.0.0.1', ok));
  const t0 = Date.now(); await assert.rejects(TP.peek('127.0.0.1', hang.address().port), (e) => e.status === 504 && e.code === 'TLS_SILENT' && /accepted the connection but sent no HTTPS \(TLS\) handshake.*virtual IP \/ port forward.*trusted hosts/.test(e.message)); hang.close();
  assert.ok(Date.now() - t0 < 9000, 'gives up after about 6 s');
  // a real refused port and a real reset, from this machine
  const free = await new Promise((ok) => { const s = net.createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => ok(p)); }); });
  await assert.rejects(TP.peek('127.0.0.1', free), (e) => e.status === 502 && /refused the connection/.test(e.message));
  const rst = net.createServer((c) => c.resetAndDestroy ? c.resetAndDestroy() : c.destroy()); await new Promise((ok) => rst.listen(0, '127.0.0.1', ok));
  await assert.rejects(TP.peek('127.0.0.1', rst.address().port), (e) => e.status === 502 && /closed the connection|127\.0\.0\.1/.test(e.message)); rst.close();
});
