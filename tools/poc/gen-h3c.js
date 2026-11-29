#!/usr/bin/env node
// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * gen-h3c.js - writes ui/vendor/zyb-poc-h3c.js: the POC data of the H3C Switch Manager (h3c-switches.html), made by the REAL engine
 * (backend/siem/engine/netops/h3c.js: parsers, ports, findings, fleet, switch view) over SYNTHETIC switches - an IRF core pair at the
 * head office, three floor switches, a branch and a project site; one with a failed power supply, one with a loop behind a wall port,
 * a hot uplink, a port at 100 Mbit/s, ports shut down, one switch not reachable. Every name and address is invented.
 *   node tools/poc/gen-h3c.js
 */
const fs = require('fs'), path = require('path');
const ROOT = path.resolve(__dirname, '../..'), H = require(path.join(ROOT, 'backend/siem/engine/netops/h3c.js'));
let seed = 11; const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
const NOW = Date.parse('2026-11-28T09:00:00Z');
const SW = [
  { id: 'hq-core-01', name: 'HQ-CORE-01 (POC)', site: 'Riyadh HQ (POC)', role: 'core', model: 'S6520X-30QC-EI', ver: '7.1.070, Release 6635P07', ip: '10.20.0.1', copper: 0, fibre: 24, members: 2, cpu: 22, mem: 41, temp: 44 },
  { id: 'hq-fl1-acc', name: 'HQ-FL1-ACC (POC)', site: 'Riyadh HQ (POC)', role: 'access', model: 'S5130S-52S-EI', ver: '7.1.070, Release 6616P01', ip: '10.20.1.2', copper: 48, fibre: 4, members: 1, cpu: 18, mem: 46, temp: 39, errPort: 7, slowPort: 21 },
  { id: 'hq-fl2-acc', name: 'HQ-FL2-ACC (POC)', site: 'Riyadh HQ (POC)', role: 'access', model: 'S5130S-52S-EI', ver: '7.1.070, Release 6616P01', ip: '10.20.2.2', copper: 48, fibre: 4, members: 1, cpu: 87, mem: 52, temp: 47, loopPort: 33 },
  { id: 'hq-fl3-acc', name: 'HQ-FL3-ACC (POC)', site: 'Riyadh HQ (POC)', role: 'access', model: 'S5130S-52S-EI', ver: '7.1.070, Release 6607', ip: '10.20.3.2', copper: 48, fibre: 4, members: 1, cpu: 15, mem: 44, temp: 41, psu: true },
  { id: 'jed-br-acc', name: 'JED-BR-ACC (POC)', site: 'Jeddah branch (POC)', role: 'access', model: 'S5130S-28S-EI', ver: '7.1.070, Release 6616P01', ip: '10.30.1.2', copper: 24, fibre: 4, members: 1, cpu: 25, mem: 38, temp: 52, hotUplink: true },
  { id: 'nm-site-acc', name: 'NEOM-SITE-ACC (POC)', site: 'NEOM project site (POC)', role: 'access', model: 'S5130S-28S-EI', ver: '7.1.070, Release 6616P01', ip: '10.40.1.2', copper: 24, fibre: 4, members: 1, down: true },
];
const mac = (a, b) => '0a' + ('0' + a.toString(16)).slice(-2) + '-' + ('000' + b.toString(16)).slice(-4) + '-' + ('000' + Math.floor(rnd() * 65535).toString(16)).slice(-4);
function build(s, k) {
  const ports = [], macs = [], lldp = [], stp = [], tc = [], arp = [];
  for (let m = 1; m <= s.members; m++) {
    for (let i = 1; i <= s.copper; i++) {
      const n = `GigabitEthernet${m}/0/${i}`, sh = `GE${m}/0/${i}`, shut = i % 17 === 0, used = !shut && (i % 5 !== 0);
      const vlan = i > s.copper - 6 ? 30 : i > s.copper - 12 ? 20 : 10, desc = used ? (vlan === 20 ? 'Printer-' : vlan === 30 ? 'Phone-' : 'Desk-') + (100 + i) + ' (POC)' : '';
      ports.push({ n, sh, link: shut ? 'ADM' : used ? 'UP' : 'DOWN', speed: used ? (i === s.slowPort ? '100M(a)' : '1G(a)') : 'auto', type: 'A', pvid: vlan, desc });
      if (used) { const c = i === s.loopPort ? 11 : 1; for (let x = 0; x < c; x++) { const mm = mac(k, i * 16 + x); macs.push([mm, vlan, sh]); if (!x) arp.push([`10.${20 + k}.${vlan}.${i + 10}`, mm, vlan, sh]); } stp.push([n, 'DESI', 'FORWARDING']); }
      if (i === s.loopPort) tc.push([n, 140, 96]);
    }
    for (let i = 1; i <= s.fibre; i++) {
      const idx = s.copper + i, n = `Ten-GigabitEthernet${m}/0/${idx}`, sh = `XGE${m}/0/${idx}`, up = s.role === 'core' ? i <= 12 : i <= 2;
      ports.push({ n, sh, link: up ? 'UP' : 'DOWN', speed: up ? '10G' : 'auto', type: up ? 'T' : 'A', pvid: 1, desc: up ? (s.role === 'core' ? 'To-floor-' + i + ' (POC)' : 'Uplink-Core-' + i + ' (POC)') : '' });
      if (up && s.role !== 'core') { lldp.push(['HQ-CORE-01', sh, '3c8c-4012-0001', 'Ten-GigabitEthernet1/0/' + (k * 2 + i)]); stp.push([n, i === 1 ? 'ROOT' : 'ALTE', i === 1 ? 'FORWARDING' : 'DISCARDING']); for (let x = 0; x < 30; x++) macs.push([mac(90 + k, x * 7 + i), 10, sh]); }
      if (up && s.role === 'core') { lldp.push([SW[1 + ((i - 1) % 4)].name.replace(' (POC)', ''), sh, '3c8c-40' + (12 + i) + '-0001', 'Ten-GigabitEthernet1/0/' + (48 + ((i - 1) % 2) + 1)]); stp.push([n, 'DESI', 'FORWARDING']); }
    }
  }
  const brief = 'Brief information on interfaces in bridge mode:\nInterface            Link Speed   Duplex Type PVID Description\n' + ports.map((p) => `${p.sh.padEnd(21)}${p.link.padEnd(5)}${p.speed.padEnd(8)}${(p.link === 'UP' ? 'F(a)' : 'A').padEnd(7)}${p.type.padEnd(5)}${String(p.pvid).padEnd(5)}${p.desc}`).join('\n');
  const vlans = 'VLAN ID   Name                             Port\n1         VLAN 0001\n10        Staff-Data (POC)\n20        Printers (POC)\n30        Voice (POC)\n' + (s.role === 'core' ? '99        Management (POC)\n' : '');
  const out = {
    'display interface brief': brief, 'display vlan brief': vlans,
    'display lldp neighbor-information list': 'System Name          Local Interface Chassis ID      Port ID\n' + lldp.map((l) => l.join('  ')).join('\n'),
    'display mac-address': 'MAC Address      VLAN ID    State            Port/NickName            Aging\n' + macs.map((m) => `${m[0]}   ${m[1]}         Learned          ${m[2]}   Y`).join('\n'),
    'display stp brief': ' MST ID   Port                                Role  STP State   Protection\n' + stp.map((x) => ` 0        ${x[0].padEnd(36)}${x[1]}  ${x[2]}  NONE`).join('\n'),
    'display link-aggregation summary': 'AGG        AGG           Partner ID              Selected  Unselected  Individual  Share\n' + (s.role === 'core' ? 'BAGG1      D         0x8000, 3c8c-4012-00aa      2         0           0           Shar\n' : ''),
    'display arp': 'IP address      MAC address    VLAN/VSI name Interface                Aging Type\n' + arp.map((a) => `${a[0].padEnd(16)}${a[1]} ${String(a[2]).padEnd(14)}${a[3].padEnd(25)}1100  D`).join('\n'),
    'display irf': 'MemberID    Role    Priority  CPU-Mac         Description\n' + Array.from({ length: s.members }, (_, i) => ` ${i ? '  ' : '*+'}${i + 1}        ${i ? 'Standby' : 'Master '} ${i ? 1 : 32}        00e0-fc0f-8c0${i + 2}  ---`).join('\n'),
    'display stp tc': ' MST ID     Port                                Receive     Send\n' + tc.map((x) => ` 0          ${x[0].padEnd(36)}${x[1]}          ${x[2]}`).join('\n'),
    'display power': ' Slot 1:\n PowerID State    Mode   Current(A)  Voltage(V)  Power(W)\n 1       Normal   AC     --          --          --\n 2       ' + (s.psu ? 'Fault ' : 'Normal') + '   AC     --          --          --',
    'display fan': ' Slot 1:\n FanID   Status      Direction\n 1       Normal      Back-to-front\n 2       Normal      Back-to-front',
    'display environment': ' Slot  Sensor    Temperature  Lower  Warning  Alarm  Shutdown\n 1     hotspot 1  ' + s.temp + '           0      80       95     NA',
    'display version': `H3C Comware Software, Version ${s.ver}\nH3C ${s.model} uptime is 6 weeks, 2 days, 4 hours, 11 minutes`,
  };
  const ifs = ports.map((p) => { const up = p.link === 'UP', ul = /^Ten/.test(p.n) && up;
    const util = ul ? (s.hotUplink && /0\/25$/.test(p.n) ? 88 : Math.round(10 + rnd() * 30)) : up ? Math.round(rnd() * 12) : null;
    return { name: p.n, oper: up ? 'up' : 'down', admin: p.link === 'ADM' ? 'down' : 'up', speed_mbps: up ? (/^Ten/.test(p.n) ? 10000 : p.speed.startsWith('100M') ? 100 : 1000) : null, alias: p.desc, util_in: util, util_out: util == null ? null : Math.round(util * 0.6),
      in_bps: util == null ? null : util / 100 * (/^Ten/.test(p.n) ? 1e10 : 1e9), out_bps: util == null ? null : util * 0.6 / 100 * (/^Ten/.test(p.n) ? 1e10 : 1e9), err_per_min: up ? (/\/0\/(\d+)$/.exec(p.n)[1] == s.errPort ? 18 : 0) : null };
  });
  const snap = s.down ? { device_id: s.id, at: NOW - 60000, ok: false, errors: ['no reply to ping from the engine server (4 sent) (POC)'], sources: [] }
    : { device_id: s.id, at: NOW - 60000, ok: true, sources: ['snmp', 'ping'], errors: [], system: { cpu_pct: s.cpu, mem_pct: s.mem, temp_c: s.temp, uptime_s: 3906000 }, interfaces: ifs };
  return { out, snap };
}
const DATA = SW.map(build);
const dev = SW.map((s) => ({ id: s.id, name: s.name, vendor: 'h3c-comware', ip: s.ip, site: s.site, role: s.role, criticality: s.role === 'core' ? 3 : 2, cli_facts: { serials: ['219801A2SYN' + s.id.length + 'POC'] } }));
const stores = { h3c_reads: {} }, store = stores.h3c_reads;   // one store per collection (reads, read errors)
const state = { collection: (name) => { const st = stores[name] = stores[name] || {}; return { get: (id) => st[id] || null, put: (r) => { st[r.id] = r; }, remove: (id) => { delete st[id]; }, all: () => Object.values(st) }; } };
const plans = [{ id: 'NCHG-000041', device: 'hq-fl2-acc', title: 'Shut down GigabitEthernet1/0/33 (H3C)', status: 'proposed', risk: 'high', proposed_by: 'nora.poc', proposed_at: NOW - 1800000, task: { type: 'cw-port-shutdown' } },
  { id: 'NCHG-000039', device: 'hq-fl1-acc', title: 'Put 1 H3C port(s) in VLAN 20', status: 'validated', risk: 'medium', proposed_by: 'omar.poc', decided_by: 'syed.poc', proposed_at: NOW - 86400000 * 2, task: { type: 'cw-port-access-vlan' } }];
const N = {
  inventory: { list: () => dev, get: (id) => dev.find((d) => d.id === id) || null, credentialSummary: (id) => ({ ssh: id === 'nm-site-acc' ? null : 'user ro-poc' }) },
  poller: { snapshot: (id) => DATA[SW.findIndex((s) => s.id === id)].snap },
  cli: { hostKey: () => ({ fingerprint: 'SHA256:poc' }), run: async (id, cmds) => { const o = DATA[SW.findIndex((s) => s.id === id)].out; return { results: cmds.map((c) => ({ command: c, output: o[c] || '' })) }; } },
  tasks: { status: (id) => (id === 'nm-site-acc' ? { enabled: false, reason: 'NEOM-SITE-ACC (POC): no write login' } : { enabled: true }) },
  changes: { list: () => plans },
  ncm: { view: () => ({ devices: SW.map((s) => ({ id: s.id, backup: s.down ? 'failing' : s.id === 'hq-fl3-acc' ? 'stale' : 'ok' })) }) },
};
(async () => {
  const M = H.createH3c({ N, state, log: { info() {}, warn() {} }, now: () => NOW, platformIp: '10.20.0.250' });   // a synthetic platform address
  for (const s of SW) if (!s.down) await M.read(s.id, 'system:poc');
  // the loop: a phone MAC that moved from GE1/0/12 to the wall port with the unmanaged switch, between two reads
  store['hq-fl2-acc'].moves = [{ mac: '0a03-00c1-1a2b', vlan: 10, from: 'GigabitEthernet1/0/12', to: 'GigabitEthernet1/0/33' }];
  const fleet = M.fleet(), views = {}, setups = {}; for (const s of SW) { views[s.id] = M.view(s.id, 'analyst'); setups[s.id] = await M.setup(s.id); }
  fleet.note = 'POC: illustrative H3C switches, ports and findings (synthetic). ' + fleet.note;
  const out = '// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.\n'
    + '/* zyb-poc-h3c.js - GENERATED by tools/poc/gen-h3c.js (the real H3C engine over SYNTHETIC switches) - do not edit by hand. POC mode only. */\n'
    + '(function () {\n  var F = ' + JSON.stringify(fleet) + ', V = ' + JSON.stringify(views) + ', SU = ' + JSON.stringify(setups) + ';\n'
    + '  function shift(x) { var d = Date.now() - ' + NOW + '; return JSON.parse(JSON.stringify(x), function (k, v) { if (typeof v === \'number\' && v > 1e12 && v < 4e12) return v + d; if (k === \'generated_at\' && typeof v === \'string\') return new Date(Date.parse(v) + d).toISOString(); return v; }); }\n'
    + '  window.ZYB_POC = (window.ZYB_POC || []).concat([{ re: /^\\/api\\/soc\\/netops\\/h3c$/, pages: [\'h3c-switches.html\'], data: function () { return shift(F); } },\n'
    + '    { re: /^\\/api\\/soc\\/netops\\/h3c\\/switches\\/[a-z0-9-]+$/, pages: [\'h3c-switches.html\'], data: function (u) { return shift(V[u.pathname.split(\'/\').pop()] || {}); } },\n'
    + '    { re: /^\\/api\\/soc\\/netops\\/h3c\\/switches\\/[a-z0-9-]+\\/setup$/, pages: [\'h3c-switches.html\'], data: function (u) { return SU[u.pathname.split(\'/\').slice(-2)[0]] || {}; } }]);\n})();\n';
  fs.writeFileSync(path.join(ROOT, 'ui/vendor/zyb-poc-h3c.js'), out);
  console.log('wrote ui/vendor/zyb-poc-h3c.js: ' + fleet.kpis.switches + ' switches, ' + fleet.kpis.ports + ' ports, score ' + fleet.kpis.score + ', ' + fleet.insights.length + ' insights');
})().catch((e) => { console.error(e); process.exit(1); });
