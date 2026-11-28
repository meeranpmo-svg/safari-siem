#!/usr/bin/env node
// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * gen-fgtadmin.js - writes ui/vendor/zyb-poc-fgtadmin.js: the POC data of FortiGate Administration (fortigate-admin.html), made by the
 * REAL engines (backend/siem engine/netops/fmg.js poll + assessment through a SYNTHETIC FortiManager, fw-audit.js auditFortigate over
 * synthetic configurations, fgt-admin.js merge) - an HA pair at the head office, branches and project sites; one changed outside
 * FortiManager, one not connected, one in near conserve mode, tunnels down, any-to-any and unlogged rules, unused and shadowed rules.
 * Every name, serial and address is invented.   node tools/poc/gen-fgtadmin.js
 */
const fs = require('fs'), os = require('os'), path = require('path');
const ROOT = path.resolve(__dirname, '../..'), E = path.join(ROOT, 'backend/siem/engine');
const M = require(path.join(E, 'netops/fmg.js')), FA = require(path.join(E, 'netops/fw-audit.js')), X = require(path.join(E, 'netops/fgt-admin.js')), { createState } = require(path.join(E, 'soc/state.js'));
const NOW = Date.parse('2026-11-28T09:00:00Z');
const DEV = [['FGT-HQ-01 (POC)', 'FGT100FTK0000001', 'FortiGate-100F', 2, 10, 1, 1, 'Riyadh HQ (POC)', 1], ['FGT-JED-01 (POC)', 'FGT60FTK00000002', 'FortiGate-60F', 2, 8, 1, 2, 'Jeddah branch (POC)', 0],
  ['FGT-DMM-01 (POC)', 'FGT60FTK00000003', 'FortiGate-60F', 2, 10, 1, 1, 'Dammam branch (POC)', 0], ['FGT-NEOM-01 (POC)', 'FGT40FTK00000004', 'FortiGate-40F', 2, 4, 2, 1, 'NEOM project site (POC)', 0], ['FGT-JUB-01 (POC)', 'FGT40FTK00000005', 'FortiGate-40F', 2, 8, 1, 1, 'Jubail project site (POC)', 0]];
const MEM = { 'FGT-HQ-01 (POC)': 62, 'FGT-JED-01 (POC)': 89, 'FGT-DMM-01 (POC)': 48, 'FGT-JUB-01 (POC)': 41 };
const nm = (n) => n.replace(' (POC)', '-POC').replace(/[^A-Za-z0-9._-]/g, '');
(async () => {
  const state = await createState({ dir: fs.mkdtempSync(path.join(os.tmpdir(), 'poc-fgt-')) });
  const res = (data) => ({ id: 1, result: [{ status: { code: 0, message: 'OK' }, data }] });
  const transport = async (b) => { const u = b.params[0].url;
    if (u === '/dvmdb/adom/Safari/device') return res(DEV.map((d) => ({ name: nm(d[0]), sn: d[1], ip: '10.' + (20 + DEV.indexOf(d)) + '.0.1', platform_str: d[2], os_ver: '7.' + (d[3] === 2 ? 2 : 0), mr: d[3] === 2 ? 2 : 2, patch: d[4], conn_status: d[5], conf_status: d[6], ha_mode: d[8],
      ha_slave: d[8] ? [{ name: nm(d[0]), sn: d[1], role: 1, status: 1 }, { name: 'FGT-HQ-02-POC', sn: 'FGT100FTK0000009', role: 0, status: 1 }] : undefined, desc: d[7] })));
    if (u === '/pm/pkg/adom/Safari') return res([{ name: 'HQ-POC', type: 'pkg', 'scope member': [{ name: 'FGT-HQ-01-POC' }] }, { name: 'Sites', type: 'folder', subobj: [{ name: 'branch-POC', type: 'pkg', 'scope member': DEV.slice(1).map((d) => ({ name: nm(d[0]) })) }] }]);
    if (u === '/sys/proxy/json') { const r = b.params[0].data.resource; return res(b.params[0].data.target.map((t) => { const n = t.split('/').pop(), name = (DEV.find((d) => nm(d[0]) === n) || [])[0];
      if (r.includes('resource/usage')) return { target: t, status: { code: 0 }, response: { results: { cpu: [{ current: n.startsWith('FGT-HQ') ? 34 : 12 }], mem: [{ current: MEM[name] || 40 }], session: [{ current: n.startsWith('FGT-HQ') ? 48000 : 3200 }] } } };
      if (r.includes('vpn/ipsec')) return { target: t, status: { code: 0 }, response: { results: n.startsWith('FGT-HQ') ? DEV.slice(1).map((d, i) => ({ name: 'to-' + nm(d[0]).slice(4, 8).toLowerCase(), rgwy: '198.51.100.' + (10 + i), proxyid: [{ status: i === 2 ? 'down' : 'up' }], incoming_bytes: 9e8, outgoing_bytes: 4e8 })) : [{ name: 'to-hq', rgwy: '203.0.113.1', proxyid: [{ status: n.startsWith('FGT-NEOM') ? 'down' : 'up' }] }] } };
      if (r.includes('virtual-wan')) return { target: t, status: { code: 0 }, response: { results: { 'hc-internet': { wan1: { status: 'up', latency: n.startsWith('FGT-JED') ? 190 : 22, jitter: 3, packet_loss: n.startsWith('FGT-JED') ? 4 : 0, sla_targets_met: n.startsWith('FGT-JED') ? [] : [1] }, wan2: { status: 'up', latency: 35, jitter: 4, packet_loss: 0, sla_targets_met: [1] } } } } };
      if (r.includes('license')) return { target: t, status: { code: 0 }, response: { results: { forticare: { status: 'licensed', expires: Math.floor((NOW + (n.startsWith('FGT-DMM') ? 20 : 300) * 864e5) / 1000) }, antivirus: { status: 'licensed', expires: Math.floor((NOW + 300 * 864e5) / 1000) } } } };
      return { target: t, status: { code: -3 } }; })); }
    return { id: 1, result: [{ status: { code: -6 } }] }; };
  const config = { fortimanager: { enabled: true, base_url: 'https://fmg.safari.poc', adoms: ['Safari'], firmware_targets: ['FortiGate-40F=7.2.10', 'FortiGate-60F=7.2.10'] } };
  const F = M.createFmg({ config, secrets: { fortimanager: { api_key: 'poc' } }, state, transport, now: () => NOW });
  await F.poll();
  const P = (id, name, src, dst, sa, da, svc, o) => Object.assign({ policyid: id, name, srcintf: [{ name: src }], dstintf: [{ name: dst }], srcaddr: sa.map((x) => ({ name: x })), dstaddr: da.map((x) => ({ name: x })), service: svc.map((x) => ({ name: x })), action: 'accept', status: 'enable', logtraffic: 'all', schedule: 'always', 'utm-status': 'enable' }, o || {});
  const sections = (i) => ({ interfaces: [{ name: 'wan1', role: 'wan' }, { name: 'internal', role: 'lan' }, { name: 'dmz', role: 'dmz' }],
    policies: [P(1, 'LAN-to-Internet', 'internal', 'wan1', ['LAN-NET'], ['all'], ['HTTP', 'HTTPS', 'DNS']), P(2, 'LAN-to-DC', 'internal', 'to-hq', ['LAN-NET'], ['DC-NET'], ['ALL']),
      P(3, i === 1 ? 'temp-any-any (POC)' : 'Mgmt-from-HQ', 'internal', 'wan1', i === 1 ? ['all'] : ['HQ-MGMT'], i === 1 ? ['all'] : ['FGT-MGMT'], i === 1 ? ['ALL'] : ['HTTPS', 'SSH'], { logtraffic: i === 1 ? 'disable' : 'all' }),
      P(4, 'Old-vendor-VPN (POC)', 'internal', 'wan1', ['VENDOR-OLD'], ['all'], ['HTTPS'], { logtraffic: 'disable' }), P(5, 'Web-in', 'wan1', 'dmz', ['all'], ['WEB-SRV'], ['HTTPS'], { 'utm-status': i ? 'disable' : 'enable' }),
      P(6, 'LAN-to-Internet-copy', 'internal', 'wan1', ['LAN-NET'], ['all'], ['HTTPS']), P(7, 'Printer-scan', 'internal', 'dmz', ['PRN'], ['SCAN-SRV'], ['SMB'], { status: 'disable' })],
    hits: [{ policyid: 1, hit_count: 980000 }, { policyid: 2, hit_count: 54000 }, { policyid: 3, hit_count: i === 1 ? 120 : 300 }, { policyid: 4, hit_count: 0 }, { policyid: 5, hit_count: 7000 }, { policyid: 6, hit_count: 0 }, { policyid: 7, hit_count: 0 }],
    global: { 'admintimeout': i ? 30 : 5, 'strong-crypto': 'enable', 'admin-https-ssl-versions': 'tlsv1-2 tlsv1-3', 'admin-lockout-threshold': 3, 'pre-login-banner': 'enable', 'admin-maintainer': 'disable' },
    admins: [{ name: i ? 'admin' : 'safari-admin', trusthost1: i ? '0.0.0.0 0.0.0.0' : '10.20.0.0 255.255.255.0', 'two-factor': i ? 'disable' : 'fortitoken' }], ntp: { ntpsync: 'enable' }, log_setting: { 'fwpolicy-implicit-log': i ? 'disable' : 'enable' }, faz: { status: 'enable' }, syslog: { status: 'enable' } });
  const fleet = F.fleet(), byName = new Map(fleet.devices.map((d) => [d.name, d]));
  const audit = { at: new Date(NOW - 3 * 3600e3).toISOString(), devices: fleet.devices.filter((d) => d.conn === 'up').map((d, i) => FA.auditFortigate({ dev: { id: d.id, name: d.name, model: d.model }, sections: sections(i), fleet: byName.get(d.name) }, NOW)) };
  F.propose({ type: 'policy-edit', devices: ['FGT-JED-01-POC'], policyid: 4, op: 'disable', reason: 'no hits in 90 days, vendor contract ended (POC)', requested_by: 'nora.poc' }, 'ai:security-admin');
  const c2 = F.propose({ type: 'retrieve-config', devices: ['FGT-JED-01-POC'], reason: 'changed locally during the outage, bring it back into FortiManager (POC)' }, 'omar.poc'); F.decide(c2.id, 'approved', 'syed.poc');
  const A = X.createFgtAdmin({ fmg: F, fwAudit: { view: () => ({ last: audit }) }, config: { netops: {} } });
  const v = A.view(); v.ai = { enabled: true }; v.role = 'operator';
  const views = {}; for (const d of v.devices) views[d.name] = A.device(d.name, 'analyst');
  const out = '// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.\n'
    + '/* zyb-poc-fgtadmin.js - GENERATED by tools/poc/gen-fgtadmin.js (the real FortiManager, audit and administration engines over SYNTHETIC FortiGates) - do not edit by hand. POC mode only. */\n'
    + '(function () {\n  var F = ' + JSON.stringify(v) + ', V = ' + JSON.stringify(views) + ';\n'
    + '  window.ZYB_POC = (window.ZYB_POC || []).concat([{ re: /^\\/api\\/soc\\/netops\\/fortigate-admin$/, pages: [\'fortigate-admin.html\'], data: function () { return F; } },\n'
    + '    { re: /^\\/api\\/soc\\/netops\\/fortigate-admin\\/devices\\/[^/]+$/, pages: [\'fortigate-admin.html\'], data: function (u) { return V[decodeURIComponent(u.pathname.split(\'/\').pop())] || {}; } }]);\n})();\n';
  fs.writeFileSync(path.join(ROOT, 'ui/vendor/zyb-poc-fgtadmin.js'), out);
  console.log('wrote ui/vendor/zyb-poc-fgtadmin.js: ' + v.kpis.devices + ' FortiGates, audit ' + v.kpis.audit_score + '%, ' + v.insights.length + ' insights');
})().catch((e) => { console.error(e); process.exit(1); });
