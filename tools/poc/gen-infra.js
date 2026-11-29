#!/usr/bin/env node
// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * gen-infra.js - writes ui/vendor/zyb-poc-infra.js: the POC data of the Servers, Hyper-V & Azure Command Center (infra-command.html),
 * made by the REAL composition (backend/itam/engine/infra-unified.js compose) over: the Server Hardware POC view (zyb-poc-hw.js -
 * run tools/poc/gen-hw.js first), SYNTHETIC Hyper-V hosts on those blades (HQHV01-09, DCHV01-06) and two in Jeddah whose hardware is not
 * connected, the REAL Hyper-V Optimization analysis over the same hosts, and a SYNTHETIC Azure view. Every name is invented.
 *   node tools/poc/gen-infra.js
 */
const fs = require('fs'), path = require('path');
const ROOT = path.resolve(__dirname, '../..'), U = require(path.join(ROOT, 'backend/itam/engine/infra-unified.js')), O = require(path.join(ROOT, 'backend/itam/engine/hyperv-optimize.js'));
const NOW = Date.parse('2026-11-29T09:00:00Z');
let seed = 23; const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
const win = {}; new Function('window', fs.readFileSync(path.join(ROOT, 'ui/vendor/zyb-poc-hw.js'), 'utf8'))(win); const hw = win.ZYB_POC[0].data();
// Hyper-V hosts on the blades, and two whose hardware is not connected
const APPS = ['ERP', 'SQL', 'FS', 'EXCH-HYB', 'PRINT', 'WEB', 'APP', 'CRM', 'HR', 'BI', 'FILE', 'DEV', 'TEST', 'RDS', 'PKI', 'WSUS'];
const host = (name, totalGb, usedPct, n, site) => { const vms = []; for (let i = 0; i < n; i++) { const gb = [8, 16, 24, 32, 48, 64][Math.floor(rnd() * 6)], st = rnd() < 0.12 ? 'off' : 'running';
    vms.push({ name: (site + '-' + APPS[(i + name.length) % APPS.length] + '-' + String(i + 1).padStart(2, '0') + ' (POC)').toUpperCase(), state: st, os: 'Windows Server 2022', vcpus: [2, 4, 8][i % 3], cpu_pct: Math.round(rnd() * 60),
      mem_assigned_mb: gb * 1024, mem_demand_mb: Math.round(gb * 1024 * (0.4 + rnd() * 0.55)), heartbeat: st === 'running' ? 'ok' : null, checkpoints: i % 7 === 0 ? [{ name: 'before patch', created: new Date(NOW - 20 * 864e5).toISOString() }] : [], replication: null, uptime_s: 864000 }); }
  return { host: { name, cores: 48, cpu_pct: Math.round(20 + rnd() * 50), mem_total_mb: totalGb * 1024, mem_free_mb: Math.round(totalGb * 1024 * (1 - usedPct / 100)), volumes: [{ name: 'C:\\ClusterStorage\\Volume1', size_gb: 4000, free_gb: Math.round(400 + rnd() * 1500) }] }, vms };
};
const latest = [];
for (let i = 1; i <= 9; i++) latest.push(host('HQHV' + String(i).padStart(2, '0'), 512, i === 1 ? 88 : 45 + (i * 7) % 30, 6 + (i % 4), 'HQ'));
for (let i = 1; i <= 6; i++) latest.push(host('DCHV' + String(i).padStart(2, '0'), 768, 50 + (i * 5) % 25, 8 + (i % 3), 'DC'));
latest.push(host('JEDHV01', 256, 82, 7, 'JED'), host('JEDHV02', 256, 35, 4, 'JED'));
latest.push(host('HQSQL02', 384, 70, 5, 'HQ'));   // the Gen9 blade with the DIMM predicted to fail runs Hyper-V too
latest[0].vms[0].name = 'HQ-ERP-01 (POC)'; latest[0].vms[0].state = 'running';
const hv = { hosts: latest.map((r) => Object.assign({ name: r.host.name, cpu_pct: r.host.cpu_pct, mem_total_mb: r.host.mem_total_mb, mem_free_mb: r.host.mem_free_mb, volumes: r.host.volumes, findings: [] },
  { vms: r.vms.map((v) => ({ name: v.name, state: v.state, vcpus: v.vcpus, cpu_pct: v.cpu_pct, mem_assigned_mb: v.mem_assigned_mb, mem_demand_mb: v.mem_demand_mb, heartbeat: v.heartbeat })) })) };
hv.hosts.find((h) => h.name === 'JEDHV01').findings.push({ severity: 'high', kind: 'volume', title: 'C:\\ClusterStorage\\Volume1 full in 9 days', why: 'used space grows 1.4 % a day (POC)', fix: 'free space or extend the CSV' });
let opt = null; try { opt = O.analyse({ latest: latest.map((r) => Object.assign({ id: r.host.name.toLowerCase(), at: new Date(NOW).toISOString() }, r)), daily: [], samples: [], now: NOW }); } catch (e) { console.warn('hyperv-optimize over the POC hosts:', e.message); }
// Azure (synthetic view in the shape of engine/azure-cloud.js)
const azv = (name, risk, reasons, o) => Object.assign({ id: '/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/rg-poc/providers/microsoft.compute/virtualmachines/' + name.toLowerCase(), name, location: 'uaenorth', size: 'Standard_D4s_v5', power: 'running', os_type: 'Windows', risk, reasons,
  public_ips: [], open_ports: [], backup: { age_days: 0 }, patches: { critical: 0, security: 0 }, defender: { high: 0 }, advisor: [] }, o || {});
const az = { configured: true, vms: [azv('HQ-ERP-01', 58, ['RDP 3389 open to the internet on a public IP', 'not protected by Azure Backup'], { public_ips: ['20.74.10.5'], open_ports: [{ label: 'RDP 3389' }], backup: null }),
  azv('AZ-WEB-01', 32, ['2 critical patch(es) waiting', 'no owner tag'], { patches: { critical: 2, security: 3 } }), azv('AZ-APP-02', 12, ['stopped but not deallocated - compute still billed'], { power: 'stopped', advisor: [{ category: 'Cost', savings: 140, currency: 'USD' }] }),
  azv('AZ-DC-01', 3, ['no owner tag']), azv('AZ-SQL-01', 8, ['backup 3 days old'], { backup: { age_days: 3 } }), azv('AZ-AVD-01', 5, ['no owner tag'])],
  totals: { vms: 6, running: 5, exposed: 1, no_backup: 1, advisor_savings: 140, currency: 'USD' }, insights: [{ level: 'crit', title: '1 server(s) reachable from the internet on a management port', detail: 'RDP open on a public IP (POC)' }] };
az.vms = az.vms.map((v) => Object.assign(v, { name: v.name + ' (POC)' })); az.vms[0].name = 'HQ-ERP-01 (POC)';
const v = U.compose({ hw, hv, opt, az, now: NOW });
v.ai = { enabled: true }; v.action_names = hw.action_names; v.insights = ['POC: illustrative servers, hosts, VMs and Azure (synthetic).'].concat(v.insights);
const out = '// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.\n'
  + '/* zyb-poc-infra.js - GENERATED by tools/poc/gen-infra.js (the real unified composition over SYNTHETIC sources) - do not edit by hand. POC mode only. */\n'
  + '(function () {\n  var V = ' + JSON.stringify(v) + ';\n'
  + '  window.ZYB_POC = (window.ZYB_POC || []).concat([{ re: /^\\/api\\/itam\\/infra\\/unified$/, pages: [\'infra-command.html\'], data: function () { return V; } }]);\n})();\n';
fs.writeFileSync(path.join(ROOT, 'ui/vendor/zyb-poc-infra.js'), out);
console.log('wrote ui/vendor/zyb-poc-infra.js: score ' + v.score + ', ' + v.kpis.physical + ' servers, ' + v.kpis.hosts + ' hosts, ' + v.kpis.running + ' running VMs, ' + v.kpis.azure_vms + ' Azure VMs, at risk ' + v.kpis.at_risk + ', plans ' + v.plans.length + ', failover ' + v.failover.map((f) => f.group + ':' + (f.ok ? 'ok' : 'NO')).join(', '));
