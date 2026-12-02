// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// H3C Switch Manager (engine/netops/h3c.js) over a SIMULATED Comware switch (synthetic outputs behind the cli-helper.py
// request shape): the Comware parsers, the fleet (health, findings with how to fix, insights), the front-panel ports,
// guided troubleshooting (port down, slow, errors, loop), finding a device by MAC / IP, port changes as cw-* change plans
// with four-eyes approval and Run (prechecks, backup, exact Comware lines, verify, rollback, uplinks refused), the roles
// (viewer / analyst / operator / admin and the refused cases), validation errors and the audit records.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { createState } = require('../engine/soc/state');
const routes = require('../engine/netops/routes');
const H3C = require('../engine/netops/h3c');
const { h3cEntity } = require('../engine/netops/collectors');
const { cwConfig, cwIf } = require('../engine/netops/tasks');
const { fakeApi } = require('./soc-fakes');

const MAC1 = '00aa-bb00-0001', MAC2 = '00aa-bb00-0002';
function fakeComware() {
  const ifs = {
    'GigabitEthernet1/0/1': { link: 'UP', speed: '1G(a)', duplex: 'F(a)', type: 'A', pvid: 10, desc: 'PC-101-SYN' },
    'GigabitEthernet1/0/2': { link: 'DOWN', speed: 'auto', duplex: 'A', type: 'A', pvid: 10, desc: '' },
    'GigabitEthernet1/0/3': { link: 'ADM', speed: 'auto', duplex: 'A', type: 'A', pvid: 10, desc: 'Spare-SYN', shut: true },
    'GigabitEthernet1/0/4': { link: 'UP', speed: '100M(a)', duplex: 'F(a)', type: 'A', pvid: 20, desc: 'Printer-SYN' },
    'GigabitEthernet1/0/5': { link: 'UP', speed: '1G(a)', duplex: 'F(a)', type: 'A', pvid: 10, desc: 'Meeting-SYN' },
    'GigabitEthernet1/0/6': { link: 'DOWN', speed: 'auto', duplex: 'A', type: 'A', pvid: 30, desc: '' },
    'Ten-GigabitEthernet1/0/49': { link: 'UP', speed: '10G', duplex: 'F', type: 'T', pvid: 1, desc: 'Uplink-Core-SYN' },
  };
  const vlans = { 1: 'VLAN 0001', 10: 'Users-SYN', 20: 'Printers-SYN' };
  const S = { mac1At: 'GE1/0/1' }, calls = [];
  const short = (n) => n.replace('GigabitEthernet', 'GE').replace('Ten-GE', 'XGE');
  const cfg = (n) => { const x = ifs[n]; return `#\ninterface ${n}\n port link-mode bridge\n` + (x.desc ? ` description ${x.desc}\n` : '') + (x.type === 'T' ? ' port link-type trunk\n port trunk permit vlan 1 10 20\n' : x.pvid !== 1 ? ` port access vlan ${x.pvid}\n` : '') + (x.shut ? ' shutdown\n' : '') + '#\nreturn'; };
  const out = (c) => {
    let m;
    if (S.override && S.override[c] !== undefined) return S.override[c];   // a test makes the switch answer differently
    if (c === 'display interface brief') return 'Brief information on interfaces in route mode:\nInterface            Link Protocol Primary IP      Description\nVlan10               UP   UP       10.9.10.2\n\nBrief information on interfaces in bridge mode:\nLink: ADM - administratively down; Stby - standby\nInterface            Link Speed   Duplex Type PVID Description\n' + Object.entries(ifs).map(([n, x]) => `${short(n).padEnd(21)}${(x.shut ? 'ADM' : x.link).padEnd(5)}${x.speed.padEnd(8)}${x.duplex.padEnd(7)}${x.type.padEnd(5)}${String(x.pvid).padEnd(5)}${x.desc}`).join('\n');
    if (c === 'display vlan brief') return 'Brief information about all VLANs:\nSupported Minimum VLAN ID: 1\nVLAN ID   Name                             Port\n' + Object.entries(vlans).map(([v, n]) => `${v.padEnd(10)}${n.padEnd(33)}${v === '10' ? 'GE1/0/1 GE1/0/2' : ''}`).join('\n');
    if ((m = /^display vlan (\d+)$/.exec(c))) return vlans[m[1]] ? ` VLAN ID: ${m[1]}\n VLAN type: Static\n Name: ${vlans[m[1]]}` : `VLAN ${m[1]} does not exist.`;
    if (c === 'display lldp neighbor-information list') return 'System Name          Local Interface Chassis ID      Port ID\nCORE-SW1-SYN         XGE1/0/49       3c8c-4012-0001  Ten-GigabitEthernet1/0/1';
    if (c === 'display mac-address') { const rows = [`${MAC1}   10         Learned          ${S.mac1At}                  Y`, `${MAC2}   10         Learned          XGE1/0/49                Y`];
      for (let i = 0; i < 9; i++) rows.push(`00aa-bb01-000${i}   10         Learned          GE1/0/5                  Y`);
      return 'MAC Address      VLAN ID    State            Port/NickName            Aging\n' + rows.join('\n'); }
    if (c === 'display stp brief') return ' MST ID   Port                                Role  STP State   Protection\n 0        GigabitEthernet1/0/1                DESI  FORWARDING  NONE\n 0        GigabitEthernet1/0/5                DESI  FORWARDING  NONE\n 0        Ten-GigabitEthernet1/0/49           ROOT  FORWARDING  NONE';
    if (c === 'display link-aggregation summary') return 'Aggregation Interface Type:\nAGG        AGG           Partner ID              Selected  Unselected  Individual  Share\n';
    if (c === 'display arp') return 'IP address      MAC address    VLAN/VSI name Interface                Aging Type\n10.9.10.21      ' + MAC1 + ' 10            ' + S.mac1At + '                  1166  D';
    if (c === 'display irf') return 'MemberID    Role    Priority  CPU-Mac         Description\n *+1        Master  32        00e0-fc0f-8c02  ---';
    if (c === 'display stp tc') return ' -------------- STP slot 1 TC or TCN count -------------\n MST ID     Port                                Receive     Send\n 0          GigabitEthernet1/0/5                70          55\n 0          Ten-GigabitEthernet1/0/49           1           2';
    if (c === 'display power') return ' Slot 1:\n PowerID State    Mode   Current(A)  Voltage(V)  Power(W)\n 1       Normal   AC     --          --          --\n 2       Fault    AC     --          --          --';
    if (c === 'display fan') return ' Slot 1:\n FanID   Status      Direction\n 1       Normal      Back-to-front';
    if (c === 'display environment') return ' System temperature information (degree centigrade):\n Slot  Sensor    Temperature  Lower  Warning  Alarm  Shutdown\n 1     hotspot 1  41           0      80       95     NA';
    if (c === 'display cpu-usage') return 'Slot 1 CPU 0 CPU usage:\n       6% in last 5 seconds\n      ' + (S.cpu || 12) + '% in last 1 minute\n       8% in last 5 minutes';
    if (c === 'display memory') return 'Memory statistics are measured in KB:\nSlot 1:\n             Total      Used      Free    Shared   Buffers    Cached   FreeRatio\nMem:       1007636    603868    403768         0      2216    144880       ' + (S.free || 40.3) + '%';
    if (c === 'display version') return 'H3C Comware Software, Version 7.1.070, Release 6616P01\nH3C S5130S-28S-EI uptime is 0 weeks, 3 days, 2 hours, 1 minute';
    if ((m = /^display current-configuration interface (\S+)$/.exec(c))) return ifs[m[1]] ? cfg(m[1]) : '% Wrong parameter found at \'^\' position.';
    if (c === 'display current-configuration') return '#\n sysname ACC-SW-SYN\n#\nlocal-user admin class manage\n password hash $h$6$SYNTHETICHASH\n#\nreturn';
    if ((m = /^display interface (\S+)$/.exec(c))) return `${m[1]}\nCurrent state: UP\nLine protocol state: UP\nDescription: Uplink-Core-SYN\n10Gbps-speed mode, full-duplex mode\nLast link flapping: 2 hours 3 minutes 4 seconds\nPVID: 1\nPort link-type: Trunk\nLast 300 seconds input rate: 1200 packets/sec 950000 bytes/sec 1%\nLast 300 seconds output rate: 800 packets/sec 400000 bytes/sec 0%\nInput: 1234 packets, 0 input errors, 0 runts\n  37 CRC, 0 frame\nOutput: 999 packets, 0 output errors, 0 collisions`;
    if ((m = /^display transceiver diagnosis interface (\S+)$/.exec(c))) return `${m[1]} transceiver diagnostic information:\n  Current diagnostic parameters:\n    Temp(°C)  Voltage(V)  Bias(mA)  RX power(dBm)  TX power(dBm)\n    36        3.31        6.12      -16.40         -2.34`;
    return '';
  };
  const fn = async (req) => {
    calls.push(JSON.parse(JSON.stringify(req)));
    if (req.op === 'version') return { ok: true, netmiko: '4', paramiko: '3', python: '3' };
    if (req.op === 'hostkey') return { ok: true, type: 'ssh-rsa', key: 'AAAA', fingerprint: 'SHA256:h3c' };
    if (req.op === 'run' && S.fail) return { ok: false, kind: 'auth', error: S.fail };
    if (req.op === 'run') return { ok: true, prompt: '<ACC-SW-SYN>', results: req.commands.map((c) => ({ command: c, output: out(c) })) };
    if (req.op === 'save') return { ok: true, output: 'save force: done' };
    if (req.op === 'config') {
      let cur = null, curV = null;
      for (const l of req.lines) {
        let m;
        if ((m = /^interface (\S+)$/.exec(l))) { cur = ifs[m[1]]; curV = null; }
        else if ((m = /^vlan (\d+)$/.exec(l))) { curV = m[1]; vlans[curV] = 'VLAN ' + curV.padStart(4, '0'); cur = null; }
        else if ((m = /^ name (\S+)$/.exec(l)) && curV) vlans[curV] = m[1];
        else if (cur && l === ' shutdown') cur.shut = true;
        else if (cur && l === ' undo shutdown') cur.shut = false;
        else if (cur && (m = /^ port access vlan (\d+)$/.exec(l))) cur.pvid = +m[1];
        else if (cur && (m = /^ description (.+)$/.exec(l))) cur.desc = m[1];
      }
      return { ok: true, output: '[ACC-SW-SYN]' };
    }
    return { ok: false, kind: 'input', error: 'unknown op' };
  };
  return { fn, calls, ifs, vlans, S };
}
const SNAP = (id) => ({ device_id: id, at: Date.now(), ok: true, sources: ['snmp'], errors: [], system: { cpu_pct: 35, mem_pct: 52, temp_c: 41, uptime_s: 266000 },
  interfaces: [{ name: 'GigabitEthernet1/0/1', oper: 'up', admin: 'up', speed_mbps: 1000, util_in: 12, util_out: 3, err_per_min: 12, in_errors: 400 },
    { name: 'Ten-GigabitEthernet1/0/49', oper: 'up', admin: 'up', speed_mbps: 10000, util_in: 86, util_out: 40, err_per_min: 0 }, { name: 'Vlan10', oper: 'up', admin: 'up' }] });

async function setup() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentra-h3c-')), secrets = path.join(dir, 'secrets.json'); fs.writeFileSync(secrets, '{}', { mode: 0o600 });
  const state = await createState({ dir: path.join(dir, 'state') });
  const config = { netops: { enabled: false } };
  Object.defineProperty(config, 'secrets', { value: {}, enumerable: false, writable: true });
  Object.defineProperty(config, '_paths', { value: { secrets }, enumerable: false });
  const sw = fakeComware(), log = { info() {}, warn() {}, error() {}, every() {} };
  const poller = { snapshot: (id) => (id === 'acc-sw-syn' ? SNAP(id) : null), snapshots: () => ({}), stats: () => ({}), forget() {}, start() {}, pollDevice: async (id) => ({ device_id: id, ok: true }) };
  const N = routes.createNetops({ state, config, log, poller, cliRunner: sw.fn });
  const api = fakeApi({ realRanks: true }), deps = { state, config, log, netops: N };
  routes.register(api, deps); H3C.register(api, deps);
  N.inventory.put({ id: 'acc-sw-syn', name: 'ACC-SW-SYN', vendor: 'h3c-comware', ip: '10.9.0.2', site: 'Riyadh HQ (synthetic)', role: 'access' }, 'admin');
  N.inventory.put({ id: 'cisco-syn', name: 'CISCO-SYN', vendor: 'cisco-ios', ip: '10.9.0.3' }, 'admin');
  N.inventory.setCredentials('acc-sw-syn', { ssh: { username: 'ro-syn', password: 'Read-only-1' } }, 'admin');
  await N.cli.fetchHostKey('acc-sw-syn'); N.cli.trustHostKey('acc-sw-syn', 'SHA256:h3c', 'admin');
  return { api, N, sw, state, deps };
}
const U = '/api/soc/netops/h3c';

test('h3c parsers: Comware display output → ports, VLANs, neighbours, MACs, STP, IRF, power, fans, temperature, optics', () => {
  const sw = fakeComware(); let o; sw.fn({ op: 'run', commands: ['display interface brief'] }).then((r) => { o = r; });
  const brief = H3C.parseBrief('Interface Link Speed Duplex Type PVID Description\nGE1/0/1              UP   1G(a)   F(a)   A    10   PC 1\nXGE1/0/49            UP   10G     F      T    1\nBAGG1                UP   20G(a)  F(a)   T    1\nVlan10 UP UP 10.0.0.1');
  assert.deepEqual(brief.map((p) => [p.name, p.link, p.type, p.pvid]), [['GigabitEthernet1/0/1', 'up', 'access', 10], ['Ten-GigabitEthernet1/0/49', 'up', 'trunk', 1], ['Bridge-Aggregation1', 'up', 'trunk', 1]]);
  assert.equal(brief[0].description, 'PC 1');
  assert.deepEqual(H3C.parseVlans('VLAN ID   Name      Port\n1         VLAN 0001 GE1/0/1 GE1/0/2\n10        Users\n'), [{ id: 1, name: 'VLAN 0001', ports: ['GigabitEthernet1/0/1', 'GigabitEthernet1/0/2'] }, { id: 10, name: 'Users', ports: [] }]);
  assert.equal(H3C.parseUnits(' Slot 1:\n 1       Normal   AC\n 2       Fault    AC', 'PSU|Power(?:ID)?').filter((x) => !x.ok).length, 1);
  assert.deepEqual(H3C.parseTemps(' 1     hotspot 1  41           0      80       95     NA')[0], { slot: 1, sensor: 'hotspot 1', temp: 41, warning: 80, alarm: 95 });
  assert.equal(H3C.parseIrf(' *+1        Master  32        00e0-fc0f-8c02  ---\n   2        Standby 1         00e0-fc0f-8c03  ---').length, 2);
  assert.deepEqual(H3C.parseTc(' 0          GigabitEthernet1/0/5                70          55'), { 'GigabitEthernet1/0/5': 125 });
  const pd = H3C.parsePortDetail('Current state: DOWN\nLast 300 seconds input rate: 10 packets/sec 100 bytes/sec 0%\nInput: 0 input errors\n 5 CRC, 0 frame', '  RX power(dBm)  TX power(dBm)\n  -18.1   -2.0');
  assert.equal(pd.state, 'DOWN'); assert.equal(pd.crc, 5); assert.equal(pd.input.bps, 800); assert.equal(pd.optics.rx_dbm, -18.1);
  assert.equal(H3C.macNorm('00AA.BB00.0001'), MAC1); assert.equal(H3C.macNorm('00:aa:bb:00:00:01'), MAC1); assert.equal(H3C.macNorm('nope'), null);
  assert.equal(H3C.shortName('Ten-GigabitEthernet1/0/49'), 'XGE1/0/49'); assert.equal(H3C.longName('ge1/0/2'), 'GigabitEthernet1/0/2');
  assert.ok(o === undefined || o);
});

test('h3c SNMP: CPU / memory / temperature from HH3C-ENTITY-EXT-MIB (non-boards and unreadable sensors ignored)', () => {
  const r = h3cEntity([['x.1', 0], ['x.2', 23], ['x.3', 41]], [['x.2', 55]], [['x.1', 0], ['x.2', 65535], ['x.3', 47]]);
  assert.deepEqual(r, { cpu_pct: 41, mem_pct: 55, temp_c: 47, boards: 2 });
  assert.deepEqual(h3cEntity([], [], []), { cpu_pct: null, mem_pct: null, temp_c: null, boards: null });
});

test('h3c fleet: health, findings with how to fix, insights; viewer reads; before a read it says what to do', async () => {
  const { api } = await setup();
  let r = await api.call('GET', U, { role: 'viewer', user: 'vera.syn' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.kpis.switches, 1, 'only H3C switches, not the Cisco one');
  const s = r.body.switches[0];
  assert.equal(s.reach, 'up'); assert.equal(s.system.cpu_pct, 35); assert.equal(s.system.temp_c, 41);
  assert.ok(s.findings.some((f) => /not read yet/.test(f.title)), 'says the ports are not read yet');
  assert.ok(s.findings.some((f) => /errors \/ min/.test(f.title) && f.action && f.action.kind === 'errors'), 'port errors with a troubleshoot link');
  assert.ok(s.findings.some((f) => /Uplink XGE1\/0\/49 at 86%/.test(f.title)), 'hot uplink');
  assert.ok(s.score < 100 && s.score > 0);
  assert.equal(s.ports, undefined, 'fleet rows do not carry every port');
  assert.ok(r.body.insights.some((i) => /errors/.test(i.text)));
});

test('h3c read: operator only, audited; ports, VLANs, neighbours, IRF, PSU fault; MAC lists for analysts only', async () => {
  const { api, sw } = await setup();
  assert.equal((await api.call('POST', U + '/switches/acc-sw-syn/read', { role: 'viewer', user: 'vera.syn' })).status, 403);
  assert.equal((await api.call('POST', U + '/switches/acc-sw-syn/read', { role: 'analyst', user: 'ana.syn' })).status, 403);
  const r = await api.call('POST', U + '/switches/acc-sw-syn/read', { role: 'operator', user: 'nora.syn' });
  assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.ports, 7); assert.equal(r.body.vlans, 3);
  assert.ok(api.audits.some((a) => a.action === 'netops.h3c.read' && a.target === 'acc-sw-syn' && a.user === 'nora.syn'));
  const runs = sw.calls.filter((c) => c.op === 'run');
  assert.ok(runs.every((c) => c.device_type === 'hp_comware' && c.commands.every((x) => /^display /.test(x)) && c.username === 'ro-syn'), 'read-only display commands with the read-only login');
  assert.ok(runs.every((c) => c.commands.length <= 8));
  const v = await api.call('GET', U + '/switches/acc-sw-syn', { role: 'viewer', user: 'vera.syn' });
  assert.equal(v.status, 200);
  const P = Object.fromEntries(v.body.ports.map((p) => [p.short, p]));
  assert.equal(P['GE1/0/3'].state, 'adm'); assert.equal(P['GE1/0/2'].state, 'down'); assert.equal(P['GE1/0/1'].state, 'err');
  assert.equal(P['XGE1/0/49'].uplink, true); assert.equal(P['XGE1/0/49'].neighbour.system, 'CORE-SW1-SYN'); assert.equal(P['GE1/0/5'].macs, 9);
  assert.equal(P['GE1/0/4'].speed_mbps, 100);
  assert.ok(v.body.findings.some((f) => /Power supply 2 .*fault/i.test(f.title)), 'PSU fault');
  assert.ok(v.body.findings.some((f) => /GE1\/0\/4 linked at 100/.test(f.title)), 'gigabit port at 100M');
  assert.ok(v.body.findings.some((f) => /GE1\/0\/5: 9 devices/.test(f.title)), 'unmanaged switch behind a wall port');
  assert.ok(v.body.findings.some((f) => /GE1\/0\/5: 125 spanning-tree/.test(f.title)), 'topology changes');
  assert.equal(v.body.read.macs, undefined, 'a viewer gets counts, not MAC addresses'); assert.equal(v.body.read.mac_count, 11);
  const a = await api.call('GET', U + '/switches/acc-sw-syn', { role: 'analyst', user: 'ana.syn' });
  assert.equal(a.body.read.macs.length, 11);
  assert.equal((await api.call('GET', U + '/switches/cisco-syn', { role: 'viewer' })).status, 404, 'a Cisco device is not an H3C switch');
  assert.equal((await api.call('GET', U + '/switches/' + encodeURIComponent('../x'), { role: 'viewer' })).status, 400);
});

test('h3c no ports, said with the next step: no SSH, host key not trusted, not read, read failed, Comware 5 wording, command refused, permission, paging', async () => {
  const { api, N, sw } = await setup(), V = () => api.call('GET', U + '/switches/acc-sw-syn', { role: 'viewer', user: 'vera.syn' }), R = () => api.call('POST', U + '/switches/acc-sw-syn/read', { role: 'operator', user: 'nora.syn' });
  N.inventory.put({ id: 'new-sw-syn', name: 'NEW-SW-SYN', vendor: 'h3c-comware', ip: '10.9.2.2' }, 'admin');
  let v = await api.call('GET', U + '/switches/new-sw-syn', { role: 'viewer' }); assert.equal(v.body.no_ports.code, 'no_ssh'); assert.match(v.body.no_ports.fix, /Integration Hub/);
  N.inventory.setCredentials('new-sw-syn', { ssh: { username: 'ro-syn', password: 'Read-only-1' } }, 'admin');
  v = await api.call('GET', U + '/switches/new-sw-syn', { role: 'viewer' }); assert.equal(v.body.no_ports.code, 'no_hostkey');
  // acc-sw-syn has SNMP interfaces in its poll: without them, before a read, it says "not read yet"
  N.inventory.put({ id: 'ready-sw-syn', name: 'READY-SW-SYN', vendor: 'h3c-comware', ip: '10.9.3.2' }, 'admin'); N.inventory.setCredentials('ready-sw-syn', { ssh: { username: 'ro-syn', password: 'Read-only-1' } }, 'admin');
  await N.cli.fetchHostKey('ready-sw-syn'); N.cli.trustHostKey('ready-sw-syn', 'SHA256:h3c', 'admin');
  v = await api.call('GET', U + '/switches/ready-sw-syn', { role: 'viewer' }); assert.equal(v.body.no_ports.code, 'not_read'); assert.match(v.body.no_ports.fix, /Read now/);
  // a failed read is kept and said, with what to check
  sw.S.fail = 'Authentication failed (synthetic)';
  assert.notEqual((await api.call('POST', U + '/switches/ready-sw-syn/read', { role: 'operator', user: 'nora.syn' })).status, 200);
  v = await api.call('GET', U + '/switches/ready-sw-syn', { role: 'viewer' }); assert.equal(v.body.no_ports.code, 'read_failed'); assert.match(v.body.no_ports.text, /Authentication failed/); assert.match(v.body.no_ports.fix, /SSH user and password/);
  sw.S.fail = null;
  // Comware 5: "display interface brief" refused, "display brief interface" in the older wording - read, every port found
  sw.S.override = { 'display interface brief': "                    ^\n % Unrecognized command found at '^' position.",
    'display brief interface': 'The brief information of interface(s) under bridge mode:\nInterface            Link      Speed        Duplex   Link-type  PVID\nGE1/0/1              UP        1G(a)        full(a)  access     10\nEth1/0/2             ADM DOWN  auto         auto     access     1\nGE1/0/28             UP        1G(a)        full(a)  trunk      1' };
  let r = await api.call('POST', U + '/switches/ready-sw-syn/read', { role: 'operator', user: 'nora.syn' }); assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.ports, 3);
  assert.ok(sw.calls.some((c) => c.op === 'run' && c.commands.length === 1 && c.commands[0] === 'display brief interface'), 'the Comware 5 command, alone, only after the first was refused');
  v = await api.call('GET', U + '/switches/ready-sw-syn', { role: 'viewer' }); assert.equal(v.body.no_ports, null);
  const P = Object.fromEntries(v.body.ports.map((p) => [p.short, p])); assert.equal(P['Eth1/0/2'].state, 'adm'); assert.equal(P['GE1/0/28'].uplink, true);
  // both refused / permission / paging / an unknown layout: no port, and why
  for (const [ans, code, re] of [["% Unrecognized command found at '^' position.", 'refused', /does not know/], ['Permission denied.', 'denied', /network-operator/], ['Interface            Link Speed\nGE1/0/1 ...\n  ---- More ----', 'paged', /screen-length/],
    ['Interface            Link Speed   Duplex Mode PVID\nGE1/0/1  UP  1G  F  X  10', 'format', /header: "Interface Link Speed Duplex Mode PVID"/]]) {
    sw.S.override = { 'display interface brief': ans, 'display brief interface': ans };
    r = await api.call('POST', U + '/switches/ready-sw-syn/read', { role: 'operator', user: 'nora.syn' }); assert.equal(r.status, 200); assert.equal(r.body.ports, 0);
    v = await api.call('GET', U + '/switches/ready-sw-syn', { role: 'viewer' }); assert.equal(v.body.no_ports.code, code, code); assert.match(v.body.no_ports.text + ' ' + v.body.no_ports.fix, re, code);
  }
  sw.S.override = null; assert.equal((await R()).status, 200); assert.equal((await V()).body.no_ports, null);
});

test('h3c chassis S7503X-M-G: slot / subslot / port standalone, member / slot / subslot / port in IRF; front panel by line card; changes accept both', async () => {
  const { api, N, sw } = await setup();
  N.inventory.put({ id: 'core-syn', name: 'CORE-SYN', vendor: 'h3c-comware', ip: '10.9.4.2', role: 'core' }, 'admin'); N.inventory.setCredentials('core-syn', { ssh: { username: 'ro-syn', password: 'Read-only-1' } }, 'admin');
  await N.cli.fetchHostKey('core-syn'); N.cli.trustHostKey('core-syn', 'SHA256:h3c', 'admin');
  const BR = (rows) => 'Brief information on interfaces in bridge mode:\nInterface            Link Speed   Duplex Type PVID Description\n' + rows.join('\n');
  const V = 'H3C Comware Software, Version 7.1.070, Release 7585P05\nH3C S7503X-M-G uptime is 12 weeks, 1 day, 3 hours, 5 minutes';
  // standalone chassis: GE3/0/1 is slot 3
  sw.S.override = { 'display version': V, 'display interface brief': BR(['GE3/0/1              UP   1G(a)   F(a)   A    10   SRV-SYN-1', 'GE3/0/2              DOWN auto    A      A    10', 'XGE4/0/1             UP   10G     F      T    1    to-ACC-SYN', 'XGE4/0/2             UP   10G     F      T    1    to-ACC-SYN-2']) };
  let r = await api.call('POST', U + '/switches/core-syn/read', { role: 'operator', user: 'nora.syn' }); assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.ports, 4);
  let v = await api.call('GET', U + '/switches/core-syn', { role: 'viewer' });
  assert.deepEqual([...new Set(v.body.ports.map((p) => p.card))], ['slot 3', 'slot 4'], 'line cards, not IRF members'); assert.ok(v.body.ports.every((p) => p.member === 1));
  // IRF of two chassis: member / slot / subslot / port
  sw.S.override = { 'display version': V, 'display interface brief': BR(['GE1/3/0/1            UP   1G(a)   F(a)   A    10   SRV-SYN-1', 'XGE1/4/0/1           UP   10G     F      T    1    to-ACC-SYN', 'GE2/3/0/1            UP   1G(a)   F(a)   A    10   SRV-SYN-2', 'XGE2/4/0/1           UP   10G     F      T    1    to-ACC-SYN']),
    'display link-aggregation summary': 'AGG        AGG           Partner ID              Selected  Unselected  Individual  Share\nInterface  Mode                                  Ports     Ports       Ports       Type\nBAGG1      D             0x8000, 3c8c-4012-0009  2         0           0           Shar\n XGE1/4/0/1 XGE2/4/0/1' };
  r = await api.call('POST', U + '/switches/core-syn/read', { role: 'operator', user: 'nora.syn' }); assert.equal(r.body.ports, 4);
  v = await api.call('GET', U + '/switches/core-syn', { role: 'viewer' }); const P = Object.fromEntries(v.body.ports.map((p) => [p.short, p]));
  assert.equal(P['GE2/3/0/1'].member, 2); assert.equal(P['GE2/3/0/1'].slot, 3); assert.equal(P['GE2/3/0/1'].card, 'IRF member 2 · slot 3'); assert.equal(P['XGE1/4/0/1'].uplink, true);
  assert.equal(v.body.ports.map((p) => p.short).join(' '), 'GE1/3/0/1 XGE1/4/0/1 GE2/3/0/1 XGE2/4/0/1', 'member, then slot');
  assert.equal(cwIf('GE2/3/0/12'), 'GigabitEthernet2/3/0/12'); assert.equal(cwIf('XGE3/0/1'), 'Ten-GigabitEthernet3/0/1'); assert.throws(() => cwIf('GE1/2/3/4/5'));
  sw.S.override = null;
});

test('h3c set-up commands: SNMPv3 read only from the platform address, read-only SSH, per Comware version; operator only; never a password', async () => {
  const { api, N, sw } = await setup(), S = (id, who) => api.call('GET', U + '/switches/' + id + '/setup', who || { role: 'operator', user: 'nora.syn' });
  assert.equal((await S('acc-sw-syn', { role: 'viewer', user: 'vera.syn' })).status, 403); assert.equal((await S('acc-sw-syn', { role: 'analyst', user: 'ana.syn' })).status, 403);
  assert.equal((await S('cisco-syn')).status, 404, 'not an H3C switch'); assert.equal((await S(encodeURIComponent('../x'))).status, 400);
  // never read: both versions offered, the platform address towards the switch filled in
  let r = await S('acc-sw-syn'); assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.detected, null); assert.deepEqual(Object.keys(r.body.sets).sort(), ['5', '7']);
  const ip = r.body.sets[7].platform_ip; assert.ok(/^\d+\.\d+\.\d+\.\d+$/.test(ip) || ip === '<PLATFORM_IP>');
  // after a read: Comware 7, S5130S release 6616 → acl basic; the address from the route; SSH reading
  await api.call('POST', U + '/switches/acc-sw-syn/read', { role: 'operator', user: 'nora.syn' });
  r = await S('acc-sw-syn'); const x = r.body.sets[7]; assert.equal(r.body.detected, 7); assert.deepEqual(Object.keys(r.body.sets), ['7']); assert.equal(r.body.status.ssh, 'reading');
  assert.equal(x.acl, 'acl basic 2090'); assert.ok(x.snmp.includes('undo snmp-agent sys-info version v1 v2c') && x.snmp.includes('snmp-agent group v3 ZYB-RO privacy read-view ZYB-RO acl 2090'));
  assert.ok(x.snmp.some((l) => /^snmp-agent usm-user v3 zyb-snmp ZYB-RO simple authentication-mode sha <AUTH_PASS> privacy-mode aes128 <PRIV_PASS> acl 2090$/.test(l)), 'SHA + AES, placeholders');
  assert.ok(!x.snmp.some((l) => /write-view|notify-view|md5|des56/i.test(l)), 'read only, no weak crypto');
  assert.ok(x.ssh.includes(' authorization-attribute user-role network-operator') && x.ssh.includes(' undo authorization-attribute user-role network-admin'));
  assert.ok(x.rollback.includes('undo acl basic 2090') && x.rollback.includes('undo snmp-agent usm-user v3 zyb-snmp ZYB-RO'));
  assert.ok(!JSON.stringify(r.body).includes('Read-only-1'), 'the stored SSH password never appears');
  // Comware 5 wording; a chassis; a fixed address from the configuration
  const c5 = H3C.setupCommands({ comware: 5, platformIp: '10.0.9.9' });
  assert.equal(c5.acl, 'acl number 2090'); assert.ok(c5.snmp.includes(' rule 5 permit source 10.0.9.9 0')); assert.ok(c5.snmp.some((l) => /^snmp-agent usm-user v3 zyb-snmp ZYB-RO authentication-mode sha /.test(l)), 'no "simple" on Comware 5');
  assert.ok(c5.ssh.includes(' authorization-attribute level 1') && c5.rollback.includes('undo local-user zyb-ro'));
  const ch = H3C.setupCommands({ comware: 7, release: 3115, chassis: true }); assert.equal(ch.acl, 'acl basic 2090'); assert.ok(ch.notes.some((n) => /VPN instance/.test(n))); assert.equal(ch.platform_ip, '<PLATFORM_IP>');
  assert.equal(H3C.setupCommands({ comware: 7, release: 3115 }).acl, 'acl number 2090', 'an older fixed switch: acl number');
  assert.equal(H3C.setupCommands({ comware: 7, platformIp: '10.0.0.1; reboot' }).platform_ip, '<PLATFORM_IP>', 'only an IP address is ever filled in');
  sw.S.override = null;
});

test('h3c without SNMP: CPU and memory from the SSH read (Comware 7 and 5, every slot), shown as from SSH, high CPU still found; syslog and sFlow set-up', async () => {
  assert.deepEqual(H3C.parseCpu('Unit CPU usage:\n       6% in last 5 seconds\n       7% in last 1 minute\n       7% in last 5 minutes'), { pct: 7, slots: [{ slot: 'unit', pct: 7 }] });
  assert.equal(H3C.parseCpu('Slot 1 CPU 0 CPU usage:\n      10% in last 1 minute\nSlot 2 CPU 0 CPU usage:\n      41% in last 1 minute').pct, 41, 'a chassis: the busiest card');
  assert.equal(H3C.parseMem('System Total Memory(bytes): 108437584\nTotal Used Memory(bytes): 66209784\nUsed Rate: 61%').pct, 61);
  assert.equal(H3C.parseMem('Slot 1:\n  Total Used Free Shared Buffers Cached FreeRatio\nMem:  1007636  603868  403768  0  2216  144880  40.3%').pct, 59.7);
  assert.equal(H3C.parseCpu(''), null); assert.equal(H3C.parseMem('% Unrecognized command found'), null);
  const { api, N, sw, state } = await setup();
  N.inventory.put({ id: 'nosnmp-syn', name: 'NOSNMP-SYN', vendor: 'h3c-comware', ip: '10.9.5.2', role: 'access' }, 'admin'); N.inventory.setCredentials('nosnmp-syn', { ssh: { username: 'ro-syn', password: 'Read-only-1' } }, 'admin');
  await N.cli.fetchHostKey('nosnmp-syn'); N.cli.trustHostKey('nosnmp-syn', 'SHA256:h3c', 'admin');
  sw.S.cpu = 91; sw.S.free = 12;
  const r = await api.call('POST', U + '/switches/nosnmp-syn/read', { role: 'operator', user: 'nora.syn' }); assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.ok(sw.calls.filter((c) => c.op === 'run').every((c) => c.commands.length <= 8), 'at most 8 commands a session');
  const v = await api.call('GET', U + '/switches/nosnmp-syn', { role: 'viewer' });
  assert.equal(v.body.system.cpu_pct, 91); assert.equal(v.body.system.mem_pct, 88); assert.equal(v.body.system.source, 'ssh');
  assert.ok(v.body.findings.some((f) => /^CPU 91%/.test(f.title)) && v.body.findings.some((f) => /^Memory 88%/.test(f.title)), 'the findings work without SNMP');
  const a = await api.call('GET', U + '/switches/acc-sw-syn', { role: 'viewer' }); assert.equal(a.body.system.cpu_pct, 35); assert.equal(a.body.system.source, 'snmp', 'SNMP first when it answers');
  sw.S.cpu = null; sw.S.free = null;
  // syslog and sFlow: the SIEM address, its ports, the uplinks from the read; flow collection state and the exporter list
  await api.call('POST', U + '/switches/acc-sw-syn/read', { role: 'operator', user: 'nora.syn' });
  let s = (await api.call('GET', U + '/switches/acc-sw-syn/setup', { role: 'operator', user: 'nora.syn' })).body, x = s.sets[7];
  assert.ok(x.syslog.some((l) => /^info-center loghost \S+ port 5514 facility local7$/.test(l)) && x.syslog.includes('info-center source default loghost level informational') && x.syslog.includes('info-center timestamp loghost date'));
  assert.deepEqual(x.uplinks, ['Ten-GigabitEthernet1/0/49'], 'sFlow on the uplink from the read'); assert.ok(x.sflow.includes('sflow agent ip 10.9.0.2') && x.sflow.includes('interface Ten-GigabitEthernet1/0/49') && x.sflow.includes(' sflow sampling-rate 4096'));
  assert.ok(x.sflow.some((l) => /^sflow collector 1 ip \S+ port 6343 description ZYBERON-FLOWS$/.test(l))); assert.ok(x.rollback_sflow.includes('undo sflow collector 1') && x.rollback_syslog.some((l) => /^undo info-center loghost /.test(l)));
  assert.equal(s.status.flows, 'flow collection is off in NetFlow Analytics'); assert.match(s.status.syslog, /UDP 5514/);
  // flow collection on (NetFlow Analytics settings) and the switch on the exporter list
  state.collection('netflow_cfg').put({ id: 'settings', enabled: true, ports: { sflow: 6400 } }); state.collection('netflow_exporters').put({ id: 'e1', ip: '10.9.0.2', name: 'ACC-SW-SYN' });
  s = (await api.call('GET', U + '/switches/acc-sw-syn/setup', { role: 'operator', user: 'nora.syn' })).body;
  assert.equal(s.status.flows, 'exporter allowed'); assert.ok(s.sets[7].sflow.some((l) => / port 6400 description ZYBERON-FLOWS$/.test(l)), 'the collector port from the settings');
  const c5 = H3C.setupCommands({ comware: 5, platformIp: '10.0.9.9', agentIp: '10.9.9.9', syslogPort: 5514 });
  assert.ok(c5.syslog.includes('info-center source default channel loghost log level informational'), 'Comware 5 wording'); assert.ok(c5.syslog_notes.some((n) => /registered source/.test(n)));
  assert.deepEqual(c5.uplinks, []); assert.ok(c5.sflow.includes('interface <UPLINK_PORT>'));
  const bad = H3C.setupCommands({ comware: 7, platformIp: '10.0.0.1', siemIp: '10.0.0.2; reboot', agentIp: 'x\nreboot', uplinks: ['GE1/0/1\nsave', 'Ten-GigabitEthernet1/0/49'], syslogPort: '514; reboot' });
  assert.equal(bad.siem_ip, '10.0.0.1'); assert.ok(bad.sflow.includes('sflow agent ip <SWITCH_IP>')); assert.deepEqual(bad.uplinks, ['Ten-GigabitEthernet1/0/49']); assert.equal(bad.syslog_port, 5514, 'only checked values are ever filled in');
});

test('h3c read refused without the read-only SSH login / trusted host key (409 with what to do)', async () => {
  const { api, N } = await setup();
  N.inventory.put({ id: 'br-sw-syn', name: 'BR-SW-SYN', vendor: 'h3c-comware', ip: '10.9.1.2' }, 'admin');
  const r = await api.call('POST', U + '/switches/br-sw-syn/read', { role: 'operator', user: 'nora.syn' });
  assert.equal(r.status, 409); assert.match(r.body.error, /administrator adds them/);
});

test('h3c troubleshoot: port down (shut / no link / missing VLAN), slow, errors, loop with MAC moves; analyst only', async () => {
  const { api, sw } = await setup();
  await api.call('POST', U + '/switches/acc-sw-syn/read', { role: 'operator', user: 'nora.syn' });
  const T = (body, role = 'analyst') => api.call('POST', U + '/switches/acc-sw-syn/troubleshoot', { role, user: 'ana.syn', body });
  assert.equal((await T({ kind: 'port-down', port: 'GE1/0/3' }, 'viewer')).status, 403);
  let r = await T({ kind: 'port-down', port: 'GE1/0/3' });
  assert.equal(r.status, 200); assert.match(r.body.verdict, /shut down/); assert.equal(r.body.actions[0].action, 'enable');
  r = await T({ kind: 'port-down', port: 'GE1/0/2' }); assert.match(r.body.verdict, /no link/); assert.equal(r.body.actions[0].action, 'bounce');
  r = await T({ kind: 'port-down', port: 'GE1/0/6' }); assert.match(r.body.verdict, /VLAN 30 does not exist/); assert.ok(r.body.actions.some((a) => a.action === 'vlan-create' && a.vlan === 30));
  r = await T({ kind: 'slow', port: 'GE1/0/4' }); assert.match(r.body.verdict, /only 100 Mbit\/s/); assert.ok(r.body.evidence.some((e) => /uplink XGE1\/0\/49 at 86%/.test(e.text)));
  r = await T({ kind: 'errors' }); assert.match(r.body.verdict, /1 port\(s\) taking errors/); assert.ok(r.body.next.includes('display interface GigabitEthernet1/0/1'));
  sw.S.mac1At = 'GE1/0/5'; await api.call('POST', U + '/switches/acc-sw-syn/read', { role: 'operator', user: 'nora.syn' });
  r = await T({ kind: 'loop' });
  assert.equal(r.body.severity, 'high'); assert.ok(r.body.evidence.some((e) => e.text.includes(MAC1 + ' moved GE1/0/1 → GE1/0/5')));
  assert.deepEqual(r.body.actions[0], { action: 'disable', port: 'GigabitEthernet1/0/5', label: 'Shut down GE1/0/5 (stops the loop; a person approves)' });
  assert.equal((await T({ kind: 'reboot' })).status, 400, 'unknown kind');
  assert.equal((await T({ kind: 'port-down', port: 'GE9/9/9' })).status, 404);
  assert.equal((await T({ kind: 'port-down' })).status, 400, 'port required');
});

test('h3c find: by MAC (any format) or IP via ARP → the access port; analyst only; validation', async () => {
  const { api } = await setup();
  await api.call('POST', U + '/switches/acc-sw-syn/read', { role: 'operator', user: 'nora.syn' });
  const F = (q, role = 'analyst') => api.call('POST', U + '/find', { role, user: 'ana.syn', body: { q } });
  assert.equal((await F('00aa.bb00.0001', 'viewer')).status, 403);
  let r = await F('00AA.BB00.0001'); assert.equal(r.status, 200); assert.equal(r.body.connected_at.short, 'GE1/0/1'); assert.match(r.body.verdict, /connected to ACC-SW-SYN port GE1\/0\/1/);
  r = await F('10.9.10.21'); assert.equal(r.body.mac, MAC1); assert.equal(r.body.connected_at.short, 'GE1/0/1');
  r = await F(MAC2); assert.equal(r.body.connected_at, null); assert.match(r.body.verdict, /only on uplinks/);
  assert.equal((await F('not-a-mac')).status, 400);
  assert.equal((await api.call('POST', U + '/find', { role: 'analyst', body: {} })).status, 400, 'q required');
});

test('h3c port detail: operator, audited; CRC and weak optical power explained', async () => {
  const { api } = await setup();
  assert.equal((await api.call('POST', U + '/switches/acc-sw-syn/port', { role: 'analyst', body: { port: 'XGE1/0/49' } })).status, 403);
  const r = await api.call('POST', U + '/switches/acc-sw-syn/port', { role: 'operator', user: 'nora.syn', body: { port: 'XGE1/0/49' } });
  assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.crc, 37); assert.equal(r.body.optics.rx_dbm, -16.4);
  assert.ok(r.body.hints.some((h) => /RX power -16.4 dBm is too weak/.test(h)) && r.body.hints.some((h) => /37 CRC/.test(h)));
  assert.ok(api.audits.some((a) => a.action === 'netops.h3c.port.read' && a.detail.port === 'XGE1/0/49'));
  assert.equal((await api.call('POST', U + '/switches/acc-sw-syn/port', { role: 'operator', body: { port: 'Vlan10' } })).status, 400);
});

test('h3c changes: operator proposes → a different person approves → Run pushes exact Comware lines, verifies, saves; uplinks refused; rollback', async () => {
  const { api, N, sw } = await setup();
  const C = (body, role = 'operator', user = 'nora.syn') => api.call('POST', U + '/switches/acc-sw-syn/changes', { role, user, body });
  assert.equal((await C({ action: 'enable', port: 'GE1/0/3', reason: 'new starter (synthetic)' }, 'analyst')).status, 403);
  assert.equal((await C({ action: 'enable', port: 'GE1/0/3' })).status, 400, 'reason required');
  assert.equal((await C({ action: 'reboot', port: 'GE1/0/3', reason: 'x' })).status, 400);
  assert.equal((await C({ action: 'enable', reason: 'x' })).status, 400, 'port required');
  assert.equal((await C({ action: 'vlan', port: 'GE1/0/2', reason: 'x' })).status, 400, 'vlan required');
  assert.equal((await C({ action: 'enable', port: 'Vlan10', reason: 'x' })).status, 400, 'not a port name');
  assert.equal((await C({ action: 'description', port: 'GE1/0/2', description: 'a;b', reason: 'x' })).status, 400, 'description characters');
  const p = await C({ action: 'enable', port: 'GE1/0/3', reason: 'new starter (synthetic)', extra: 'dropped' });
  assert.equal(p.status, 200, JSON.stringify(p.body)); assert.equal(p.body.task.type, 'cw-port-enable'); assert.deepEqual(p.body.task.params, { interface: 'GigabitEthernet1/0/3' });
  assert.ok(api.audits.some((a) => a.action === 'netops.h3c.change.propose' && a.target === p.body.id && a.detail.action === 'enable'));
  // four eyes: the proposer cannot approve; an AI / service identity cannot approve
  assert.equal((await api.call('POST', '/api/soc/netops/changes/' + p.body.id + '/decide', { role: 'admin', user: 'nora.syn', body: { decision: 'approved' } })).status, 403);
  assert.equal((await api.call('POST', '/api/soc/netops/changes/' + p.body.id + '/decide', { role: 'admin', user: 'ai:network-engineer', body: { decision: 'approved' } })).status, 403);
  assert.equal((await api.call('POST', '/api/soc/netops/changes/' + p.body.id + '/decide', { role: 'admin', user: 'syed.syn', body: { decision: 'approved' } })).status, 200);
  N.inventory.setCredentials('acc-sw-syn', { ssh_write: { username: 'rw-syn', password: 'Write-pw-1' } }, 'admin');
  let r = await api.call('POST', '/api/soc/netops/changes/' + p.body.id + '/execute', { role: 'operator', user: 'omar.syn' });
  assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.status, 'validated', JSON.stringify(r.body.run && r.body.run.steps));
  const cfg = sw.calls.filter((c) => c.op === 'config');
  assert.deepEqual(cfg[0].lines, ['interface GigabitEthernet1/0/3', ' undo shutdown']); assert.equal(cfg[0].device_type, 'hp_comware'); assert.equal(cfg[0].username, 'rw-syn');
  assert.equal(sw.ifs['GigabitEthernet1/0/3'].shut, false); assert.ok(sw.calls.some((c) => c.op === 'save'));
  const backup = r.body.run.steps.find((s) => s.name === 'backup');
  assert.ok(sw.calls.some((c) => c.op === 'run' && c.commands[0] === 'display current-configuration'), 'Comware backup command');
  assert.ok(backup.output.includes('sysname ACC-SW-SYN') && !backup.output.includes('SYNTHETICHASH'), 'backup without the password hash');
  // an uplink is refused at the prechecks: nothing pushed
  const before = sw.calls.filter((c) => c.op === 'config').length;
  const u = await C({ action: 'disable', port: 'XGE1/0/49', reason: 'loop (synthetic)' });
  await api.call('POST', '/api/soc/netops/changes/' + u.body.id + '/decide', { role: 'admin', user: 'syed.syn', body: { decision: 'approved' } });
  r = await api.call('POST', '/api/soc/netops/changes/' + u.body.id + '/execute', { role: 'operator', user: 'omar.syn' });
  assert.equal(r.body.status, 'execution-failed'); assert.match(JSON.stringify(r.body.run.steps), /is an uplink/);
  assert.equal(sw.calls.filter((c) => c.op === 'config').length, before, 'nothing pushed to an uplink');
  // access VLAN + description; the VLAN must exist first; the plan shows on the switch
  const v = await C({ action: 'vlan', port: 'GE1/0/2', vlan: 20, description: 'Printer 2F', reason: 'move printer (synthetic)' });
  assert.equal(v.status, 200); assert.equal(v.body.task.type, 'cw-port-access-vlan');
  await api.call('POST', '/api/soc/netops/changes/' + v.body.id + '/decide', { role: 'admin', user: 'syed.syn', body: { decision: 'approved' } });
  r = await api.call('POST', '/api/soc/netops/changes/' + v.body.id + '/execute', { role: 'operator', user: 'omar.syn' });
  assert.equal(r.body.status, 'validated', JSON.stringify(r.body.run.steps));
  assert.deepEqual(sw.calls.filter((c) => c.op === 'config').pop().lines, ['interface GigabitEthernet1/0/2', ' port access vlan 20', ' description Printer 2F']);
  const view = await api.call('GET', U + '/switches/acc-sw-syn', { role: 'viewer' });
  assert.equal(view.body.plans.length, 3); assert.ok(view.body.task_status.enabled);
});

test('h3c tasks: Comware names, configuration parser, the Cisco templates do not run on H3C and vice versa', async () => {
  assert.equal(cwIf('ge1/0/7'), 'GigabitEthernet1/0/7'); assert.equal(cwIf('XGE1/0/49'), 'Ten-GigabitEthernet1/0/49');
  assert.throws(() => cwIf('M-GigabitEthernet0/0/0'), /not an H3C port/); assert.throws(() => cwIf('GE1/0/1 ; reboot'), /not an H3C port/);
  const c = cwConfig('interface GigabitEthernet1/0/9\n port link-type hybrid\n description X\n shutdown');
  assert.equal(c.uplink, true); assert.equal(c.shutdown, true); assert.equal(c.description, 'X');
  const { api } = await setup();
  const t = (device, type, params) => api.call('POST', '/api/soc/netops/tasks', { role: 'operator', user: 'nora.syn', body: { device, type, params, reason: 'x' } });
  assert.equal((await t('acc-sw-syn', 'port-shutdown', { interface: 'GigabitEthernet1/0/2' })).status, 400, 'IOS template on an H3C switch');
  assert.equal((await t('cisco-syn', 'cw-port-shutdown', { interface: 'GigabitEthernet1/0/2' })).status, 400, 'Comware template on a Cisco switch');
  const cat = await api.call('GET', '/api/soc/netops/tasks/catalogue', { role: 'viewer' });
  assert.ok(cat.body.types.some((x) => x.type === 'cw-port-bounce' && x.vendor === 'h3c-comware'));
});

test('cli-helper.py: only the Comware lines of the cw-* templates are accepted on hp_comware', { skip: spawnSync('python3', ['-c', '1']).status !== 0 }, () => {
  const helper = path.join(__dirname, '../engine/netops/cli-helper.py');
  const py = `import importlib.util,sys,json\ns=importlib.util.spec_from_file_location('h',${JSON.stringify(helper)});m=importlib.util.module_from_spec(s);s.loader.exec_module(m)\nok=lambda l:any(r.match(l) for r in m.CFG_OK_CW)\nprint(json.dumps([ok(x) for x in sys.argv[1:]]))`;
  const lines = ['interface GigabitEthernet1/0/3', ' undo shutdown', ' port access vlan 20', 'vlan 30', ' description Printer 2F', 'interface Ten-GigabitEthernet1/0/49',
    ' switchport access vlan 20', 'undo stp global enable', 'local-user admin', ' password simple x', 'interface M-GigabitEthernet0/0/0', ' description a;reboot'];
  const r = spawnSync('python3', ['-I', '-c', py, ...lines], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), [true, true, true, true, true, true, false, false, false, false, false, false]);
});

test('h3c firmware (plan and verify): Comware releases, target per model, four-eyes plan with a window, verified by reading the switch - never upgraded or rebooted from here', async () => {
  assert.deepEqual(H3C.cwRel('7.1.070, Release 6616P01'), { rel: 6616, p: 1, label: 'R6616P01' });
  assert.equal(H3C.cwRel('5.20.99, Release 1117').label, 'R1117'); assert.equal(H3C.cwRel('R6343P05').label, 'R6343P05'); assert.equal(H3C.cwRel('latest'), null);
  assert.ok(H3C.cwCmp('7.1.070, Release 6616P01', 'R6616P02') < 0 && H3C.cwCmp('R6728', 'R6616P09') > 0 && H3C.cwCmp('R6616P01', '6616P01') === 0); assert.equal(H3C.cwCmp('x', 'R1'), null);
  const st5 = H3C.fwSteps({ comware: 5, image: 'S5120-CMW520-R1117.bin' }), st7 = H3C.fwSteps({ comware: 7, image: 'S5130S_EI-CMW710-R6728.ipe' });
  assert.ok(st5.window[0] === 'boot-loader file flash:/S5120-CMW520-R1117.bin slot all main' && st7.window[0] === 'boot-loader file flash:/S5130S_EI-CMW710-R6728.ipe all main');
  const { api, sw } = await setup();
  await api.call('POST', U + '/switches/acc-sw-syn/read', { role: 'operator', user: 'nora.syn' });
  // the target per model: admin only, validated, audited; a switch behind it gets a finding
  assert.equal((await api.call('PUT', U + '/firmware/targets', { role: 'operator', user: 'nora.syn', body: { targets: ['S5130S-28S-EI=R6728'] } })).status, 403);
  const bad = await api.call('PUT', U + '/firmware/targets', { role: 'admin', user: 'syed.syn', body: { targets: ['S5130S-28S-EI 6728'] } }); assert.equal(bad.status, 400); assert.match(JSON.stringify(bad.body), /targets/);
  assert.equal((await api.call('PUT', U + '/firmware/targets', { role: 'admin', user: 'syed.syn', body: { targets: ['S5130S-28S-EI=6728'] } })).status, 200);
  assert.ok(api.audits.some((a) => a.action === 'netops.h3c.firmware.targets'));
  const fw = (await api.call('GET', U + '/firmware', { role: 'viewer', user: 'vera.syn' })).body;
  const row = fw.switches.find((x) => x.id === 'acc-sw-syn'); assert.deepEqual([row.release, row.target, row.behind, row.comware], ['R6616P01', 'R6728', true, 7]); assert.equal(fw.kpis.behind, 1);
  const fl = (await api.call('GET', U, { role: 'viewer', user: 'vera.syn' })).body; assert.ok(fl.switches.find((x) => x.id === 'acc-sw-syn').findings.some((f) => /target for S5130S-28S-EI is R6728/.test(f.title)));
  // the plan: operator, validated (window, one model, a newer release, an H3C image name), audited
  const P = (role, user, body) => api.call('POST', U + '/firmware/plans', { role, user, body });
  const base = { switches: ['acc-sw-syn'], target: 'R6728', window: '2026-12-05T01:00', image: 'S5130S_EI-CMW710-R6728.ipe', reason: 'security fixes in R6728 (synthetic)' };
  assert.equal((await P('analyst', 'ana.syn', base)).status, 403);
  for (const [b, re] of [[{ window: undefined }, /window/], [{ window: 'Friday night' }, /window/], [{ target: 'R6600' }, /already runs/], [{ target: 'newest' }, /target/], [{ image: 'evil;reboot.ipe' }, /image/], [{ switches: ['cisco-syn'] }, /not found/], [{ reason: 'short' }, /reason/]]) {
    const r = await P('operator', 'nora.syn', Object.assign({}, base, b)); assert.ok(r.status === 400 || r.status === 404, JSON.stringify(b) + ' ' + r.status); assert.match(JSON.stringify(r.body), re);
  }
  const p = await P('operator', 'nora.syn', base); assert.equal(p.status, 200, JSON.stringify(p.body));
  assert.deepEqual([p.body.status, p.body.model, p.body.target, p.body.from[0]], ['proposed', 'S5130S-28S-EI', 'R6728', 'R6616P01']);
  assert.match(p.body.rollback, /previous image/); assert.equal(p.body.steps.window[0], 'boot-loader file flash:/S5130S_EI-CMW710-R6728.ipe all main');
  assert.ok(api.audits.some((a) => a.action === 'netops.h3c.firmware.propose' && a.target === p.body.id));
  const D = (role, user, body) => api.call('POST', U + '/firmware/plans/' + p.body.id + '/decide', { role, user, body });
  assert.equal((await D('operator', 'omar.syn', { decision: 'approved' })).status, 403, 'approving needs the network approver scope');
  assert.equal((await D('admin', 'nora.syn', { decision: 'approved' })).status, 403, 'the proposer never approves');
  assert.equal((await D('admin', 'ai:network-engineer', { decision: 'approved' })).status, 403, 'an AI identity never approves');
  assert.equal((await D('admin', 'syed.syn', { decision: 'rejected' })).status, 400, 'a rejection says why');
  assert.equal((await api.call('POST', U + '/firmware/plans/' + p.body.id + '/done', { role: 'operator', user: 'nora.syn', body: { note: 'too early' } })).status, 409, 'not approved yet');
  assert.equal((await D('admin', 'syed.syn', { decision: 'approved' })).status, 200);
  // done in the window, but the switch still answers the old release: verifying, pending; then the new release: done
  const before = sw.calls.length;
  let r = await api.call('POST', U + '/firmware/plans/' + p.body.id + '/done', { role: 'operator', user: 'nora.syn', body: { note: 'upgraded in the window (synthetic)' } });
  assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.status, 'verifying'); assert.deepEqual(r.body.pending, ['ACC-SW-SYN']);
  assert.ok(sw.calls.slice(before).filter((c) => c.op === 'run').every((c) => c.commands.every((x) => /^display /.test(x))), 'only display commands: nothing is upgraded or rebooted from here');
  sw.S.override = { 'display version': 'H3C Comware Software, Version 7.1.070, Release 6728\nH3C S5130S-28S-EI uptime is 0 weeks, 0 days, 0 hours, 6 minutes' };
  r = await api.call('POST', U + '/firmware/plans/' + p.body.id + '/verify', { role: 'operator', user: 'nora.syn' });
  assert.equal(r.body.status, 'done'); assert.deepEqual(r.body.verified, ['ACC-SW-SYN R6728']);
  assert.ok(['netops.h3c.firmware.approve', 'netops.h3c.firmware.done', 'netops.h3c.firmware.verify'].every((x) => api.audits.some((a) => a.action === x)));
  assert.equal((await api.call('POST', U + '/firmware/plans/' + p.body.id + '/verify', { role: 'viewer', user: 'vera.syn' })).status, 403);
  assert.equal((await api.call('POST', U + '/firmware/plans/nope/verify', { role: 'operator', user: 'nora.syn' })).status, 400);
});

test('h3c FortiGates: the fleet joined to the switches by LLDP (exact name, domain removed), health on each switch and in the fleet; read only', async () => {
  // pure
  const fleet = { status: { last_poll_at: new Date(Date.now() - 50 * 60000).toISOString(), last_error: '' }, devices: [
    { name: 'FGT-SYN-HQ', hostname: 'fgt-hq.as.local', serial: 'FG200FTK00000001', via: 'direct', health: 'attention', metrics: { cpu: 91, mem: 60 }, tunnels: [{ up: false }], links: [], findings: [{ severity: 'high', title: 'CPU 91 %' }] },
    { name: 'FGT-SYN-JED', health: 'ok', tunnels: [], links: [], findings: [] }] };
  const L = H3C.fortigateLinks([{ id: 'a', name: 'ACC-A', lldp: [{ port: 'Ten-GigabitEthernet1/0/49', system: 'FGT-HQ.as.local', chassis: 'x' }, { port: 'GigabitEthernet1/0/2', system: 'FGT-SYN-HQ-OLD', chassis: 'y' }] }, { id: 'b', name: 'ACC-B', lldp: [{ port: 'GigabitEthernet1/0/1', system: 'unknown', chassis: 'FG200FTK00000001' }] }], fleet);
  const hq = L.items.find((x) => x.name === 'FGT-SYN-HQ');
  assert.deepEqual(hq.links.map((l) => l.switch_name + ' ' + l.short), ['ACC-A XGE1/0/49', 'ACC-B GE1/0/1'], 'by host name (domain removed) and by serial as chassis; a similar name is not joined');
  assert.deepEqual([L.by_switch.a[0].health, L.summary.linked, L.poll.stale], ['attention', 1, true]); assert.equal(L.items.find((x) => x.name === 'FGT-SYN-JED').links.length, 0);
  assert.equal(H3C.fortigateLinks([], null), null, 'no fleet: no overlay');
  // through the routes: the switch names the HQ FortiGate over LLDP
  const { api, sw, deps } = await setup();
  sw.S.override = { 'display lldp neighbor-information list': 'System Name          Local Interface Chassis ID      Port ID\nCORE-SW1-SYN         XGE1/0/49       3c8c-4012-0001  Ten-GigabitEthernet1/0/1\nFGT-SYN-HQ           GE1/0/48        0009-0f09-0001  port1' };
  await api.call('POST', '/api/soc/netops/h3c/switches/acc-sw-syn/read', { role: 'operator', user: 'nora.syn' });
  let f = (await api.call('GET', '/api/soc/netops/h3c', { role: 'viewer', user: 'vera.syn' })).body; assert.equal(f.fortigates, null, 'no FortiGate connected: nothing shown');
  deps.fmgApi = { status: () => ({ configured: true }), fleet: () => fleet };
  f = (await api.call('GET', '/api/soc/netops/h3c', { role: 'viewer', user: 'vera.syn' })).body;
  assert.deepEqual(f.switches.find((x) => x.id === 'acc-sw-syn').fortigates.map((x) => x.name + ' ' + x.short + ' ' + x.health), ['FGT-SYN-HQ GE1/0/48 attention']);
  assert.equal(f.fortigates.summary.linked, 1); assert.ok(f.insights.some((i) => i.filter === 'fortigate' && /FGT-SYN-HQ \(attention - CPU 91 %\)/.test(i.text)));
  const v = (await api.call('GET', '/api/soc/netops/h3c/switches/acc-sw-syn', { role: 'viewer', user: 'vera.syn' })).body; assert.equal(v.fortigates[0].name, 'FGT-SYN-HQ', 'the switch view carries it too');
  deps.fmgApi = { status: () => ({ configured: true }), fleet: () => { throw new Error('boom'); } };
  assert.equal((await api.call('GET', '/api/soc/netops/h3c', { role: 'viewer', user: 'vera.syn' })).status, 200, 'a fleet that cannot be read leaves the switches working');
});

test('h3c wireless APs on switch ports (apLinks): exact LLDP name match, the port state says what to check, counts only; no view → null', () => {
  const H = require('../engine/netops/h3c');
  assert.equal(H.apLinks([], [], null), null); assert.equal(H.apLinks([], [], { configured: false }), null, 'no controller: nothing');
  const wl = { configured: true, at: 1, kpis: { clients: 16 },
    aps: [{ name: 'AP-01', state: 'up', group: 'lobby' }, { name: 'AP-02', state: 'down', group: 'lobby' }, { name: 'AP-03', state: 'down', group: 'office' }, { name: 'AP-04', state: 'down', group: 'office' }, { name: 'AP-1', state: 'up' }],
    radios: [{ ap: 'AP-01', clients: 8, util_pct: 40 }, { ap: 'AP-01', clients: 4, util_pct: 75 }] };
  const rows = [{ id: 'sw1', ports: [{ name: 'GigabitEthernet1/0/1', state: 'up' }, { name: 'GigabitEthernet1/0/2', state: 'down' }, { name: 'GigabitEthernet1/0/3', state: 'up', tc: 4 }] }];
  const reads = [{ id: 'sw1', name: 'SW-1', lldp: [{ port: 'GigabitEthernet1/0/1', system: 'ap-01.wlan.example' }, { port: 'GigabitEthernet1/0/2', system: 'AP-02' }, { port: 'GigabitEthernet1/0/3', system: 'AP-03' }, { port: 'GigabitEthernet1/0/9', system: 'AP-0' }] }];
  const r = H.apLinks(rows, reads, wl), by = (n) => r.items.find((x) => x.name === n);
  assert.deepEqual(by('AP-01').links.map((l) => l.short), ['GE1/0/1'], 'name with a domain matches'); assert.equal(by('AP-01').clients, 12); assert.equal(by('AP-01').util_max, 75);
  assert.equal(by('AP-1').links.length, 0, 'never a similar name (AP-0 is not AP-01 / AP-1)');
  assert.match(by('AP-02').advice, /SW-1 GE1\/0\/2 is down - check the cable/); assert.match(by('AP-03').advice, /taking errors or flapping/); assert.match(by('AP-04').advice, /Not seen on any switch port/);
  assert.equal(by('AP-01').advice, '', 'an AP that is up: nothing to check');
  assert.deepEqual(r.by_switch.sw1.map((x) => x.name), ['AP-01', 'AP-02', 'AP-03']); assert.match(r.by_switch.sw1[1].advice, /check the cable/);
  assert.deepEqual(r.summary, { aps: 5, up: 2, on_ports: 3, clients: 16 }, 'the controller\'s client count');
  assert.ok(!/mac|user|ip"/i.test(JSON.stringify(r)), 'no client identity field');
});
