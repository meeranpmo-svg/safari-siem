#!/usr/bin/env node
// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * gen-hw.js - writes ui/vendor/zyb-poc-hw.js: the POC data of Server Hardware (server-hardware.html: HPE Blade Console and the iLO,
 * iDRAC & Supermicro Consoles), made by the REAL normalisers and analysis (backend/itam/engine/server-hardware.js) over SYNTHETIC
 * answers: a c7000 at head office with ten BL460c blades (one supply failed so the redundancy is no longer real, an unpaired
 * interconnect, one Onboard Administrator, a blade running hot for its load, two on old firmware, one without a server profile), a
 * Synergy frame in the data centre, a Gen9 blade read through its own iLO 4 with a DIMM throwing corrected errors, Dell PowerEdge rack
 * servers through iDRAC (one on a single working power supply with a failed fan, an R730 on iDRAC 8), Supermicro GPU servers through
 * their BMC, 4 days of hourly history. Every name is invented.   node tools/poc/gen-hw.js
 */
const fs = require('fs'), path = require('path');
const ROOT = path.resolve(__dirname, '../..'), X = require(path.join(ROOT, 'backend/itam/engine/server-hardware.js'));
let seed = 11; const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
const NOW = Date.parse('2026-11-29T09:00:00Z'), H = 36e5, t = (h) => new Date(NOW - h * H).toISOString();
const U = (i) => '37130000-aaaa-4bbb-8ccc-' + String(i).padStart(12, '0');
// ---- OneView: one c7000, one Synergy 12000
const E1 = '/rest/enclosures/0000A1', E2 = '/rest/enclosures/0000B2', hw = [], per = {};
const hwOf = (i, enc, bay, o = {}) => { hw.push(Object.assign({ uri: '/rest/server-hardware/' + U(i), name: (enc === E1 ? 'HQ-ENC-01' : 'DC-SYN-01') + ', bay ' + bay, serverName: o.host || 'HQHV' + String(i).padStart(2, '0') + '.safari.poc', serialNumber: 'CZPOC' + String(1000 + i), model: o.model || 'ProLiant BL460c Gen10', generation: 'Gen10',
  locationUri: enc, position: bay, formFactor: 'HalfHeight', powerState: o.off ? 'Off' : 'On', status: o.status || 'OK', uidState: o.uid ? 'On' : 'Off', processorCount: 2, processorCoreCount: 24, processorType: 'Intel Xeon Gold 6240R', memoryMb: 524288, mpModel: o.mp || 'iLO5', mpFirmwareVersion: o.ilo || '3.04 Feb 15 2024',
  romVersion: o.rom || 'I41 v2.90 (02/22/2024)', mpHostInfo: { mpHostName: 'ilo-poc-' + i }, serverProfileUri: o.noProfile ? null : '/rest/server-profiles/p' + i, state: o.noProfile ? 'NoProfileApplied' : 'ProfileApplied' }));
  per[U(i)] = { firmware: [{ componentName: 'HPE Smart Array P204i-c SR Gen10', componentVersion: o.sa || '5.61' }, { componentName: 'HPE FlexFabric 20Gb 2-port 650FLB Adapter', componentVersion: '14.0.499.31' }],
    utilization: [{ metricName: 'AmbientTemperature', metricSamples: [[NOW - 6e5, o.inlet || 22]] }, { metricName: 'AveragePower', metricSamples: [[NOW - 6e5, o.off ? 0 : o.w]] }] }; };
const W1 = [312, 287, 341, 298, 356, 270, 330, 0, 305, 318];
W1.forEach((w, k) => hwOf(k + 1, E1, k + 1, { w, off: k === 7, status: k === 2 ? 'Warning' : 'OK', ilo: k === 4 || k === 6 ? '2.78 Apr 28 2023' : undefined, rom: k === 4 ? 'I41 v2.72 (09/22/2022)' : undefined, noProfile: k === 9, uid: k === 5, host: k === 9 ? 'HQAPP10.safari.poc' : undefined, inlet: 21 + (k % 3) }));
[1, 2, 3, 4, 5, 6].forEach((b) => hwOf(20 + b, E2, b, { model: 'Synergy 480 Gen10 Plus', w: 410 + b * 12, host: 'DCHV' + String(b).padStart(2, '0') + '.safari.poc', inlet: 24 }));
const ov = { enclosures: [
  { uri: E1, name: 'HQ-ENC-01', enclosureType: 'C7000', enclosureModel: 'BladeSystem c7000 Enclosure G3', serialNumber: 'POCENC0001', status: 'Critical', deviceBayCount: 16,
    deviceBays: Array.from({ length: 16 }, (_, k) => ({ bayNumber: k + 1, devicePresence: k < 10 ? 'Present' : 'Absent', deviceUri: k < 10 ? '/rest/server-hardware/' + U(k + 1) : null })),
    fanBays: Array.from({ length: 10 }, (_, k) => ({ bayNumber: k + 1, devicePresence: 'Present', status: 'OK' })), powerSupplyBays: Array.from({ length: 6 }, (_, k) => ({ bayNumber: k + 1, devicePresence: k === 5 ? 'Absent' : 'Present', status: k === 2 ? 'Critical' : 'OK', outputCapacityWatts: 2650 })),
    interconnectBays: [1, 2, 3, 4, 5].map((b) => ({ bayNumber: b, interconnectUri: '/rest/interconnects/hq' + b })).concat([6, 7, 8].map((b) => ({ bayNumber: b, interconnectUri: null }))),
    oa: [{ bayNumber: 1, role: 'Active', state: 'OK', fwVersion: '4.97' }], powerMode: 'RedundantPowerFeed', powerCapacityWatts: 13250, powerAllocatedWatts: 5480 },
  { uri: E2, name: 'DC-SYN-01', enclosureType: 'SY12000', enclosureModel: 'Synergy 12000 Frame', serialNumber: 'POCSYN0001', status: 'OK', deviceBayCount: 12,
    deviceBays: Array.from({ length: 12 }, (_, k) => ({ bayNumber: k + 1, devicePresence: k < 6 ? 'Present' : 'Absent', deviceUri: k < 6 ? '/rest/server-hardware/' + U(21 + k) : null })),
    fanBays: Array.from({ length: 10 }, (_, k) => ({ bayNumber: k + 1, devicePresence: 'Present', status: 'OK' })), powerSupplyBays: Array.from({ length: 6 }, (_, k) => ({ bayNumber: k + 1, devicePresence: 'Present', status: 'OK', outputCapacityWatts: 2650 })),
    interconnectBays: [3, 6].map((b) => ({ bayNumber: b, interconnectUri: '/rest/interconnects/dc' + b })), managerBays: [{ bayNumber: 1, role: 'Active', status: 'OK', fwVersion: '2.40' }, { bayNumber: 2, role: 'Standby', status: 'OK', fwVersion: '2.40' }], powerMode: 'RedundantPowerFeed', powerCapacityWatts: 15900, powerAllocatedWatts: 4100 }],
  hardware: hw, per,
  interconnects: [1, 2].map((b) => ({ uri: '/rest/interconnects/hq' + b, name: 'HQ-ENC-01 VC FlexFabric ' + b, model: 'VC FlexFabric-20/40 F8 Module', status: 'OK' })).concat([3, 4].map((b) => ({ uri: '/rest/interconnects/hq' + b, name: 'HQ-ENC-01 SAN ' + b, model: 'Brocade 16Gb/28c SAN Switch', status: 'OK' })), [{ uri: '/rest/interconnects/hq5', name: 'HQ-ENC-01 1GbE 5', model: 'HPE 6125XLG Ethernet Blade Switch', status: 'OK' }],
    [3, 6].map((b) => ({ uri: '/rest/interconnects/dc' + b, name: 'DC-SYN-01 VC SE 40Gb F8 ' + b, model: 'Virtual Connect SE 40Gb F8 Module for Synergy', status: 'OK' }))),
  alerts: [{ resourceUri: '/rest/server-hardware/' + U(3), severity: 'Warning', description: 'Smart Array: drive in bay 2 is predicted to fail (POC)', correctiveAction: 'Replace the drive in bay 2 under warranty (POC)', created: t(9), alertState: 'Active' },
    { resourceUri: E1, severity: 'Critical', description: 'Power supply 3 failed (POC)', correctiveAction: 'Replace power supply 3 (POC)', created: t(30), alertState: 'Active' }] };
const N1 = X.fromOneView({ id: 'hw-001', kind: 'oneview', label: 'OneView HQ (POC)' }, ov);
// ---- Redfish: a Gen9 blade by its own iLO 4, iDRAC rack servers, Supermicro BMCs, iLO rack servers
const rf = (o) => ({ system: { Model: o.model, SerialNumber: o.sn, SKU: o.tag, PowerState: o.off ? 'Off' : 'On', IndicatorLED: 'Off', HostName: o.host, Status: { HealthRollup: o.health || 'OK' }, ProcessorSummary: { Count: 2, Model: o.cpu || 'Intel Xeon Gold 5318Y' }, MemorySummary: { TotalSystemMemoryGiB: o.mem || 256 }, BiosVersion: o.bios },
  manager: { Model: o.mgr, FirmwareVersion: o.bmc }, chassis: {},
  thermal: { Temperatures: [{ Name: o.inName || 'System Board Inlet Temp', ReadingCelsius: o.inlet || 23, UpperThresholdCritical: 42 }, { Name: o.cpuName || 'CPU1 Temp', ReadingCelsius: o.cpuC, UpperThresholdCritical: 90 }],
    Fans: (o.fans || [1, 2, 3, 4]).map((f, i) => ({ Name: 'Fan ' + (i + 1), Reading: f === 'bad' ? 0 : 7200, ReadingUnits: 'RPM', Status: { Health: f === 'bad' ? 'Critical' : 'OK' } })) },
  power: { PowerControl: [{ PowerConsumedWatts: o.w }], PowerSupplies: (o.psu || ['OK', 'OK']).map((h, i) => ({ Name: 'PS' + (i + 1), PowerCapacityWatts: 1100, Status: { Health: h } })) },
  memory: (o.dimms || ['A1', 'A2', 'B1', 'B2']).map((d) => ({ DeviceLocator: d, CapacityMiB: 32768, Status: { Health: o.badDimm === d ? 'Warning' : 'OK', State: 'Enabled' } })),
  firmware: o.fw, iml: o.log || [] });
const memlog = []; for (let d = 0; d < 14; d++) for (let k = 0; k < Math.max(0, d - 6); k++) memlog.push({ Created: t(24 * (13 - d) + k * 2 + 1), Severity: 'Warning', Message: 'Corrected Memory Error threshold exceeded (Processor 2, DIMM 7) (POC)' });
const RF = [
  [{ id: 'hw-002', kind: 'ilo', label: 'HQ-ENC-02 bay 4 (POC)', host: 'ilo-hqenc02-b4.safari.poc', enclosure: 'HQ-ENC-02', bay: 4 }, rf({ model: 'ProLiant BL460c Gen9', sn: 'CZPOC2004', host: 'HQSQL02.safari.poc', mgr: 'iLO 4', bmc: 'iLO 4 v2.82', bios: 'I36 v2.96 (07/21/2023)', inName: '01-Inlet Ambient', cpuName: '02-CPU 1', cpuC: 58, w: 265, dimms: ['PROC 1 DIMM 1', 'PROC 1 DIMM 4', 'PROC 2 DIMM 7', 'PROC 2 DIMM 10'], fw: [{ Name: 'iLO', Version: '2.82 Feb 06 2023' }, { Name: 'System ROM', Version: 'I36 v2.96 (07/21/2023)' }], log: memlog.concat([{ Created: t(3), Severity: 'OK', Message: 'Server power restored (POC)' }]), psu: [], fans: [] })],
  [{ id: 'hw-003', kind: 'ilo', label: 'HQ DL380 01 (POC)', host: 'ilo-hqdl01.safari.poc', location: 'HQ server room · rack R2' }, rf({ model: 'ProLiant DL380 Gen10 Plus', sn: 'CZPOC3001', host: 'HQFS01.safari.poc', mgr: 'iLO 5', bmc: 'iLO 5 v3.04', bios: 'U46 v2.90 (02/22/2024)', inName: '01-Inlet Ambient', cpuName: '02-CPU 1', cpuC: 54, w: 342, fw: [{ Name: 'iLO 5', Version: '3.04 Feb 15 2024' }, { Name: 'System ROM', Version: 'U46 v2.90 (02/22/2024)' }, { Name: 'HPE MR416i-p Gen10+', Version: '52.26.3-5250' }] })],
  [{ id: 'hw-004', kind: 'ilo', label: 'HQ DL380 02 (POC)', host: 'ilo-hqdl02.safari.poc', location: 'HQ server room · rack R2' }, rf({ model: 'ProLiant DL380 Gen10 Plus', sn: 'CZPOC3002', host: 'HQFS02.safari.poc', mgr: 'iLO 5', bmc: 'iLO 5 v2.72', bios: 'U46 v2.60 (11/04/2022)', inName: '01-Inlet Ambient', cpuName: '02-CPU 1', cpuC: 56, w: 330, fw: [{ Name: 'iLO 5', Version: '2.72 Sep 04 2022' }, { Name: 'System ROM', Version: 'U46 v2.60 (11/04/2022)' }, { Name: 'HPE MR416i-p Gen10+', Version: '52.24.3-4948' }] })],
];
const dell = [['R740-01', 'PowerEdge R740', 52, 268], ['R740-02', 'PowerEdge R740', 55, 301], ['R740-03', 'PowerEdge R740', 58, 334], ['R740-04', 'PowerEdge R740', 74, 289], ['R750-01', 'PowerEdge R750', 57, 402], ['R730-01', 'PowerEdge R730', 61, 280]];
dell.forEach(([nm, model, cpuC, w], i) => { const old = /R730/.test(model);
  RF.push([{ id: 'hw-0' + (10 + i), kind: 'idrac', label: nm + ' (POC)', host: 'idrac-' + nm.toLowerCase() + '.safari.poc', location: 'DC hall A · rack ' + (i < 3 ? 'A3' : 'A4') }, rf({ model, sn: 'CNPOC' + (500 + i), tag: 'POC' + (7100 + i), host: 'DC' + nm.replace('-', '') + '.safari.poc', mgr: old ? '13G Monolithic' : '14G Monolithic', bmc: old ? '2.83.83.83' : i === 2 ? '6.10.30.00' : '7.00.00.171', bios: old ? '2.17.0' : i === 2 ? '2.15.1' : '2.19.1',
    cpuC, w, psu: i === 1 ? ['OK', 'Critical'] : ['OK', 'OK'], fans: i === 1 ? [1, 'bad', 3, 4, 5, 6] : [1, 2, 3, 4, 5, 6], dimms: ['DIMM.Socket.A1', 'DIMM.Socket.A2', 'DIMM.Socket.B1', 'DIMM.Socket.B2'],
    fw: [{ Name: 'Integrated Dell Remote Access Controller', Version: old ? '2.83.83.83' : i === 2 ? '6.10.30.00' : '7.00.00.171' }, { Name: 'BIOS', Version: old ? '2.17.0' : i === 2 ? '2.15.1' : '2.19.1' }, { Name: 'PERC H740P Mini', Version: i === 2 ? '51.14.0-3900' : '51.16.0-4076' }, { Name: 'Broadcom Gigabit Ethernet BCM5720', Version: '22.31.6' }],
    log: i === 3 ? [{ Created: t(5), Severity: 'Warning', Message: 'The system inlet temperature is greater than the upper warning threshold. (POC)' }] : [] })]); });
[['GPU-01', 71, 1380], ['GPU-02', 69, 1420]].forEach(([nm, cpuC, w], i) => RF.push([{ id: 'hw-0' + (20 + i), kind: 'supermicro', label: 'SMC ' + nm + ' (POC)', host: 'bmc-' + nm.toLowerCase() + '.safari.poc', location: 'DC hall A · rack A6' },
  rf({ model: 'X12DPG-OA6', sn: 'SMPOC' + (80 + i), host: 'DCAI' + nm.replace('-', '') + '.safari.poc', mgr: 'ASPEED', bmc: i ? '01.01.10' : '01.02.04', bios: '1.4', inName: 'Inlet Temp', cpuName: 'CPU1 Temp', cpuC, w, mem: 1024, psu: ['OK', 'OK', 'OK', 'OK'], fans: [1, 2, 3, 4, 5, 6, 7, 8], fw: [{ Name: 'BMC', Version: i ? '01.01.10' : '01.02.04' }, { Name: 'BIOS', Version: '1.4' }] })]));
let enclosures = N1.enclosures, blades = N1.blades;
for (const [src, S] of RF) { const N = X.fromRedfish(src, S); blades = blades.concat(N.blades); }
// a blade hot for its load: bay 5 of HQ-ENC-01 (OneView reports only the inlet; give the c7000 blades a CPU reading from their iLO)
for (const b of blades) if (b.source_kind === 'oneview' && b.power === 'On') b.cpu_c = Math.round(28 + b.power_w * 0.085 + (b.bay === 5 && b.enclosure_name === 'HQ-ENC-01' ? 14 : 0) + rnd() * 2);
// 4 days of hourly history; the R740-04 inlet is 31 °C now against a usual 23 °C
const history = [];
for (const b of blades) for (let h = 96; h >= 1; h--) { if (b.power !== 'On') continue;   history.push({ blade: b.id, t: NOW - h * H, inlet_c: (/R74004/.test(b.name) ? 23 : (b.inlet_c || 22)) + Math.round(rnd() * 10) / 10, cpu_c: b.cpu_c == null ? null : b.cpu_c - 2 + Math.round(rnd() * 30) / 10, power_w: b.power_w == null ? null : Math.round(b.power_w * (0.9 + rnd() * 0.15) - h * 0.2) }); }
for (const b of blades) if (/R74004/.test(b.name)) b.inlet_c = 31;
const hyperv = blades.filter((b) => /HV\d/.test(b.hostname || '')).map((b, i) => ({ name: b.hostname, cpu_pct: 30 + (i * 7) % 40, vms: Array.from({ length: 3 + (i % 4) }, (_, k) => ({ name: (b.hostname.slice(0, 4) + '-VM' + (k + 1)).toUpperCase(), state: k === 0 && i === 2 ? 'off' : 'running' })) }));
const v = X.analyse({ enclosures, blades, history, hyperv, now: NOW, sources: [] });
v.sources = [{ id: 'hw-001', kind: 'oneview', label: 'OneView HQ (POC)', read_at: t(0.2) }].concat(RF.map(([s0]) => ({ id: s0.id, kind: s0.kind, label: s0.label, read_at: t(0.2) })));
v.action_names = X.ACTIONS; v.ai = { enabled: true };
v.actions = [{ id: 'HPA-00001', blade: 'rf:hw-002', name: 'HQSQL02.safari.poc', action: 'uid_on', reason: 'find the blade for the DIMM 7 swap with the HPE engineer (POC)', vms: [], status: 'proposed', proposed_by: 'ai:hw-engineer', on_behalf_of: 'nora.poc', at: t(1) },
  { id: 'HPA-00002', blade: 'rf:hw-011', name: 'DCR74002.safari.poc', action: 'shutdown', reason: 'replace PS2 and Fan 2 in the maintenance window (POC)', vms: [], status: 'approved', proposed_by: 'omar.poc', decided_by: 'sara.poc', note: 'No action login is set for this source: do it in the iDRAC web interface, then mark it done here.', at: t(20) }];
v.insights = ['POC: illustrative enclosures, servers and figures (synthetic).'].concat(v.insights);
const out = '// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.\n'
  + '/* zyb-poc-hw.js - GENERATED by tools/poc/gen-hw.js (the real server-hardware analysis over SYNTHETIC answers) - do not edit by hand. POC mode only. */\n'
  + '(function () {\n  var V = ' + JSON.stringify(v) + ';\n'
  + '  window.ZYB_POC = (window.ZYB_POC || []).concat([{ re: /^\\/api\\/itam\\/hw$/, pages: [\'server-hardware.html\'], data: function () { return V; } }]);\n})();\n';
fs.writeFileSync(path.join(ROOT, 'ui/vendor/zyb-poc-hw.js'), out);
console.log('wrote ui/vendor/zyb-poc-hw.js: ' + v.kpis.blades + ' servers, ' + v.kpis.enclosures + ' enclosures, score ' + v.score + ', ' + v.findings.length + ' findings; anomalies: ' + v.anomalies.map((a) => a.name.split('.')[0] + ' ' + a.metric).join(', '));
