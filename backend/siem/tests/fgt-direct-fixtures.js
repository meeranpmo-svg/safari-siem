// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// A SYNTHETIC world without FortiManager for FortiGate Administration (engine test fortigate-direct.test.js and the page test
// tests/ui/fortigate-admin-direct.test.js): two standalone FortiGates read directly (FGT-HQ-SYN healthy, FGT-BR-SYN failing on its
// pinned certificate) and one LAN FortiGate read by the network poller (FGT-LAN-SYN), the REAL engines behind a fake api.
//   setup({ lan?: [{id, name, ip, site, snap}], tlsPeek? }) → { api, deps, config, cfgFile, N, logs, done }
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { createState } = require('../engine/soc/state');
const X = require('../engine/netops/fgt-admin');
const NO = require('../engine/netops/net-onboard');
const routes = require('../engine/netops/routes');
const { fakeApi } = require('./soc-fakes');

const NOW = Date.parse('2026-12-03T08:00:00Z'), FPX = Array.from({ length: 32 }, () => 'AB').join(':'), sec = (d) => Math.floor((NOW + d * 86400000) / 1000);
const CONF = '#config-version=FG60F-7.02-FW-build1639:opmode=0\nconfig system global\n    set hostname "FGT-HQ-SYN"\n    set admin-password ENC SyntheticSecret==\nend\n';
async function setup(o = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fgt-direct-')), cfgFile = path.join(dir, 'config.json'), secFile = path.join(dir, 'secrets.json');
  fs.writeFileSync(cfgFile, '{}'); fs.writeFileSync(secFile, '{}', { mode: 0o600 });
  const state = await createState({ dir: path.join(dir, 'state') });
  const config = { state_dir: path.join(dir, 'state'), netops: { enabled: false, platform_ip: '10.0.0.50', ai: {} },
    fortimanager: { firmware_targets: [], direct: [{ name: 'FGT-HQ-SYN', host: '10.0.100.2', port: 4443, site: 'HQ (synthetic)', tls_fingerprint: FPX, enabled: true }, { name: 'FGT-BR-SYN', host: 'br.ddns.example', port: 443, site: 'Branch (synthetic)', tls_fingerprint: FPX, enabled: true }] } };
  fs.writeFileSync(cfgFile, JSON.stringify({ fortimanager: config.fortimanager }));   // the file holds what the engine holds (a save rewrites it)
  Object.defineProperty(config, 'secrets', { value: { fortimanager: { direct: { 'FGT-HQ-SYN': 'read-hq-syn', 'FGT-BR-SYN': 'read-br-syn' } }, netops: {} }, enumerable: false, writable: true });
  Object.defineProperty(config, '_paths', { value: { config: cfgFile, secrets: secFile }, enumerable: false });
  const directTransport = async (d, p, key, opt = {}) => {
    if (opt.text) return CONF;
    if (d.name === 'FGT-BR-SYN') throw new Error('the certificate does not match the pinned fingerprint (synthetic)');
    if (p.startsWith('/api/v2/monitor/system/status')) return { serial: 'FGT60FTK0000SYN1', version: 'v7.2.8', build: 1639, results: { hostname: 'FGT-HQ-SYN', model_name: 'FortiGate', model_number: '60F' } };
    if (p.startsWith('/api/v2/monitor/system/resource/usage')) return { results: { cpu: [{ current: 22 }], mem: [{ current: 47 }], session: [{ current: 15000 }] } };
    if (p === '/api/v2/monitor/vpn/ipsec') return { results: [{ name: 'to-br', rgwy: '198.51.100.10', proxyid: [{ status: 'up' }] }, { name: 'to-dr', rgwy: '198.51.100.11', proxyid: [{ status: 'down' }] }] };
    if (p === '/api/v2/monitor/virtual-wan/health-check') return { results: { 'hc-internet': { wan1: { status: 'up', latency: 20, jitter: 2, packet_loss: 0, sla_targets_met: [1] }, wan2: { status: 'down' } } } };
    if (p === '/api/v2/monitor/license/status') return { results: { forticare: { status: 'licensed', expires: sec(12) }, antivirus: { status: 'licensed', expires: sec(300) } } };
    return { results: [] };
  };
  const snaps = { 'fgt-lan-syn': { at: NOW - 60000, ok: true, sources: ['ping', 'api'], errors: [], system: { name: 'FGT-LAN-SYN', model: 'FortiGate 100F', version: 'v7.2.6', cpu_pct: 35, mem_pct: 50, sessions: 9000 }, tunnels: [], paths: [], interfaces: [{}] } };
  const poller = { snapshot: (id) => snaps[id] || null, snapshots: () => snaps, stats: () => ({}), forget() {}, start() {}, pollDevice: async () => ({}) };
  const logs = [], log = { info: (m, x) => logs.push([m, x]), warn: (m, x) => logs.push([m, x]), error: (m, x) => logs.push([m, x]), every: (k, ms, l, m, x) => logs.push([m, x]) };
  const N = routes.createNetops({ state, config, log, poller, cliRunner: async () => ({ ok: false, kind: 'input', error: 'no CLI in this test' }) });
  N.inventory.put({ id: 'fgt-lan-syn', name: 'FGT-LAN-SYN', vendor: 'fortigate', ip: '10.0.200.1', site: 'DC (synthetic)', role: 'firewall' }, 'admin');
  for (const x of o.lan || []) { N.inventory.put({ id: x.id, name: x.name, vendor: 'fortigate', ip: x.ip, site: x.site || '', role: 'firewall' }, 'admin'); snaps[x.id] = Object.assign({ at: NOW - 60000 }, x.snap); }
  const api = fakeApi({ realRanks: true }), deps = { state, config, log, netops: N, netopsInstance: N, fortigateTransport: directTransport, noTimer: true, noTimers: true, now: o.now || (() => NOW), tlsPeek: o.tlsPeek };
  require('../engine/netops/fmg-routes').register(api, deps);
  await deps.fmgApi.poll();
  X.register(api, deps); require('../engine/netops/fgt-manage').register(api, deps); require('../engine/netops/fgt-config').register(api, deps); NO.register(api, deps);
  return { api, deps, config, cfgFile, N, logs, done: () => fs.rmSync(dir, { recursive: true, force: true }) };
}


module.exports = { setup, NOW, FPX };
