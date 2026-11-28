#!/usr/bin/env node
// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * gen-falcon.js - writes ui/vendor/zyb-poc-falcon.js: the POC data of CrowdStrike Falcon EDR (crowdstrike.html), made by the REAL
 * analysis (backend/itam/engine/falcon-manager.js analyse) over a SYNTHETIC Falcon tenant - workstations, servers and domain controllers
 * at the head office, branches and project sites; a credential-dumping alert that was only detected, a blocked ransomware attempt, a
 * contained laptop, stale and outdated sensors, one in reduced functionality mode, a relaxed server policy, a DC policy without uninstall
 * protection, computers in the asset inventory without a sensor. Every name, address and id is invented.   node tools/poc/gen-falcon.js
 */
const fs = require('fs'), path = require('path');
const ROOT = path.resolve(__dirname, '../..'), F = require(path.join(ROOT, 'backend/itam/engine/falcon-manager.js'));
let seed = 5; const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
const NOW = Date.parse('2026-11-28T09:00:00Z'), H = 36e5, t = (h) => new Date(NOW - h * H).toISOString();
const hex = (n) => n.toString(16).padStart(32, '0').replace(/^0{4}/, 'c0de');
const SITES = [['HQ', 'Riyadh HQ (POC)', 40], ['JED', 'Jeddah branch (POC)', 10], ['DMM', 'Dammam branch (POC)', 8], ['NEOM', 'NEOM site (POC)', 6]];
const hosts = []; let k = 1;
for (const [code, site, n] of SITES) for (let i = 1; i <= n; i++) {
  const laptop = rnd() < 0.4, ver = rnd() < 0.08 ? '7.15.18513.0' : rnd() < 0.2 ? '7.17.18710.0' : '7.18.18904.0';
  hosts.push({ device_id: hex(k++), hostname: `${code}-${laptop ? 'LT' : 'PC'}-${String(i).padStart(3, '0')}`, local_ip: `10.${SITES.findIndex((s) => s[0] === code) + 20}.10.${i + 10}`, platform_name: 'Windows', os_version: 'Windows 11', product_type_desc: 'Workstation', agent_version: ver,
    last_seen: t(rnd() < 0.06 ? 24 * (8 + Math.floor(rnd() * 20)) : rnd() * 6), status: 'normal', reduced_functionality_mode: 'no', machine_domain: 'corp.safari.poc', ou: [site],
    device_policies: { prevention: { policy_id: 'p-ws', applied: rnd() > 0.04 }, sensor_update: { policy_id: 'u-ws', applied: true } }, tags: ['SensorGroupingTags/' + code] });
}
const srv = [['HQ-DC-01', 'Domain Controller', 'p-srv', 'u-dc'], ['HQ-DC-02', 'Domain Controller', 'p-srv', 'u-dc'], ['HQ-FS-01', 'Server', 'p-srv', 'u-srv'], ['HQ-SQL-01', 'Server', 'p-srv', 'u-srv'], ['HQ-ERP-01', 'Server', 'p-srv', 'u-srv'], ['HQ-HV-01', 'Server', 'p-srv', 'u-srv'], ['JED-FS-01', 'Server', 'p-srv', 'u-srv']];
for (const [name, type, p, u] of srv) hosts.push({ device_id: hex(k++), hostname: name, local_ip: '10.20.1.' + k, platform_name: 'Windows', os_version: 'Windows Server 2022', product_type_desc: type, agent_version: '7.18.18904.0', last_seen: t(0.2), status: 'normal', reduced_functionality_mode: 'no', machine_domain: 'corp.safari.poc', ou: ['Servers'], device_policies: { prevention: { policy_id: p, applied: true }, sensor_update: { policy_id: u, applied: true } } });
hosts.push({ device_id: hex(k++), hostname: 'HQ-WEB-01', local_ip: '10.20.2.5', platform_name: 'Linux', os_version: 'RHEL 9.4', product_type_desc: 'Server', agent_version: '7.14.17405.0', last_seen: t(0.3), status: 'normal', reduced_functionality_mode: 'yes', device_policies: { prevention: { policy_id: 'p-lnx', applied: true }, sensor_update: { policy_id: 'u-srv', applied: true } } });
const victim = hosts.find((h) => h.hostname === 'HQ-LT-007') || hosts[6]; victim.status = 'contained';
const target = hosts.find((h) => h.hostname === 'JED-PC-004') || hosts[45];
const AL = [
  [target, 'Credential dumping from LSASS (POC)', 95, 'Critical', 'new', 'Credential Access', 'OS Credential Dumping', 'T1003', 'Detection, standard detection.', 30, 'rundll32.exe C:\\Windows\\System32\\comsvcs.dll MiniDump 712 C:\\Users\\Public\\l.dmp full'],
  [victim, 'Ransomware file encryption (POC)', 88, 'Critical', 'in_progress', 'Impact', 'Data Encrypted for Impact', 'T1486', 'Prevention, process killed.', 20, 'C:\\Users\\Public\\upd.exe --encrypt D:\\'],
  [hosts[3], 'Malicious PowerShell (POC)', 72, 'High', 'new', 'Execution', 'PowerShell', 'T1059.001', 'Prevention, operation blocked.', 6, 'powershell -nop -w hidden -enc SQBFAFgA (POC)'],
  [hosts.find((h) => h.hostname === 'HQ-SQL-01'), 'Suspicious scheduled task (POC)', 65, 'High', 'new', 'Persistence', 'Scheduled Task', 'T1053.005', 'Detection, standard detection.', 40, 'schtasks /create /tn upd /tr C:\\ProgramData\\u.exe /sc minute'],
  [hosts[12], 'Phishing document macro (POC)', 55, 'Medium', 'new', 'Initial Access', 'Spearphishing Attachment', 'T1566.001', 'Prevention, process blocked.', 52, 'WINWORD.EXE /n invoice_poc.docm'],
  [hosts[20], 'Remote access tool (POC)', 45, 'Medium', 'in_progress', 'Command and Control', 'Remote Access Software', 'T1219', 'Detection, standard detection.', 75, 'anydesk.exe --silent'],
  [hosts[25], 'Adware bundle (POC)', 25, 'Low', 'closed', 'Execution', 'User Execution', 'T1204', 'Prevention, quarantined.', 120, 'setup_free_poc.exe'],
];
for (let d = 0; d < 14; d++) for (let i = 0; i < 2; i++) if (rnd() < 0.6) AL.push([hosts[Math.floor(rnd() * 50)], ['Potentially unwanted program (POC)', 'Suspicious download (POC)', 'Known malware blocked (POC)'][i + (d % 2)], 30 + Math.floor(rnd() * 30), rnd() < 0.5 ? 'Low' : 'Medium', 'closed', ['Execution', 'Defense Evasion', 'Discovery'][d % 3], 'User Execution', 'T1204', 'Prevention, quarantined.', d * 24 + 10, 'C:\\Users\\Public\\Downloads\\tool_poc.exe']);
const alerts = AL.map((a, i) => ({ composite_id: 'poccid:ind:' + a[0].device_id + ':' + String(i + 1).padStart(6, '0') + '-poc', display_name: a[1], severity: a[2], severity_name: a[3], status: a[4], tactic: a[5], technique: a[6], technique_id: a[7], pattern_disposition_description: a[8], created_timestamp: t(a[9]),
  device: { device_id: a[0].device_id, hostname: a[0].hostname }, user_name: 'user' + (i % 9) + '.poc', cmdline: a[10], filename: (a[10].match(/[\w.-]+\.(exe|dll|docm)/i) || [''])[0], falcon_host_link: 'https://falcon.eu-1.crowdstrike.com/unified-detections/poc' + i }));
const pol = (id, name, plat, weak) => ({ id, name, platform_name: plat, enabled: true, prevention_settings: [{ name: 'Malware protection', settings: [
  { id: 'CloudAntiMalware', name: 'Cloud Machine Learning', type: 'mlslider', value: { detection: 'AGGRESSIVE', prevention: weak ? 'DISABLED' : 'MODERATE' } }, { id: 'QuarantineOnWrite', name: 'Quarantine on write', type: 'toggle', value: { enabled: !weak } },
  { id: 'MaliciousPowershell', name: 'Malicious PowerShell', type: 'toggle', value: { enabled: true } }, { id: 'CredentialDumping', name: 'Credential dumping', type: 'toggle', value: { enabled: !weak } }] }] });
const snap = { at: new Date(NOW).toISOString(), hosts, alerts, prevention: [pol('p-ws', 'Workstations - standard (POC)', 'Windows'), pol('p-srv', 'Servers - relaxed (POC)', 'Windows', true), pol('p-lnx', 'Linux servers (POC)', 'Linux')],
  sensorUpdate: [{ id: 'u-ws', name: 'Workstations N-1 (POC)', platform_name: 'Windows', enabled: true, settings: { build: 'n-1|tagged', uninstall_protection: 'ENABLED' } }, { id: 'u-srv', name: 'Servers N-2 (POC)', platform_name: 'Windows', enabled: true, settings: { build: 'n-2|tagged', uninstall_protection: 'ENABLED' } },
    { id: 'u-dc', name: 'Domain controllers pinned (POC)', platform_name: 'Windows', enabled: true, settings: { build: '', uninstall_protection: 'DISABLED' } }] };
const assets = hosts.map((h) => ({ id: 'a-' + h.device_id, name: h.hostname, type: /Server|Domain/.test(h.product_type_desc) ? 'server' : 'workstation', status: 'in_use' }))
  .concat(['HQ-PC-041', 'HQ-LT-042', 'JED-PC-011', 'NEOM-LT-007', 'HQ-PRN-01'].map((n, i) => ({ id: 'g' + i, name: n, type: /PRN/.test(n) ? 'printer' : /LT/.test(n) ? 'laptop' : 'workstation', status: 'in_use', site: n.split('-')[0] })));
const v = F.analyse({ snap, assets, now: NOW, role: 'admin', conn: { cloud: 'eu-1' } });
v.connection = { cloud: 'eu-1', label: 'CrowdStrike Falcon (POC)', by: 'syed.poc', at: t(240), action_login: true, error: null }; v.clouds = Object.keys(F.CLOUDS); v.action_names = F.ACTIONS; v.ai = { enabled: true };
v.actions = [{ id: 'CSA-00002', action: 'contain', target: target.device_id, kind: 'host', label: target.hostname, reason: 'credential dumping from LSASS was detected, not blocked (POC)', status: 'proposed', risk: 'high', proposed_by: 'ai:falcon-admin', on_behalf_of: 'nora.poc', at: t(0.4) },
  { id: 'CSA-00001', action: 'contain', target: victim.device_id, kind: 'host', label: victim.hostname, reason: 'ransomware attempt on the laptop (POC)', status: 'done', risk: 'high', proposed_by: 'omar.poc', decided_by: 'syed.poc', result: 'containment requested - it takes effect when the host next checks in', at: t(19) }];
const out = '// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.\n'
  + '/* zyb-poc-falcon.js - GENERATED by tools/poc/gen-falcon.js (the real Falcon analysis over SYNTHETIC data) - do not edit by hand. POC mode only. */\n'
  + '(function () {\n  var V = ' + JSON.stringify(v) + ', AT = ' + JSON.stringify(new Date(NOW).toISOString()) + ';\n'
  + '  function shift(x) { var d = Date.now() - Date.parse(AT); return JSON.parse(JSON.stringify(x), function (k, s) { if (typeof s !== \'string\') return s; var m = /^\\d{4}-\\d{2}-\\d{2}(T[\\d:.]+Z)?$/.exec(s); if (!m) return s; var n = new Date(Date.parse(m[1] ? s : s + \'T00:00:00Z\') + d).toISOString(); return m[1] ? n : n.slice(0, 10); }); }\n'
  + '  window.ZYB_POC = (window.ZYB_POC || []).concat([{ re: /^\\/api\\/itam\\/falcon$/, pages: [\'crowdstrike.html\'], data: function () { return shift(V); } }]);\n})();\n';
fs.writeFileSync(path.join(ROOT, 'ui/vendor/zyb-poc-falcon.js'), out);
console.log('wrote ui/vendor/zyb-poc-falcon.js: score ' + v.score + ', ' + v.kpis.hosts + ' hosts, ' + v.kpis.open_alerts + ' open alerts, ' + v.findings.length + ' findings');
