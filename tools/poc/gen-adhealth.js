#!/usr/bin/env node
// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * gen-adhealth.js - writes ui/vendor/zyb-poc-adhealth.js: the POC data of AD & DNS Health (ad-dns-health.html), made by the REAL engine
 * (backend/siem engine/sysadmin/ad-dns-health.js, its view, history and ML) over 48 SYNTHETIC health polls 15 minutes apart: the head
 * office pair (DC01 holding PDC / RID / Infrastructure, DC02 losing replication and then its DC locator record), the data centre DC whose
 * DNS query rate jumps, a project-site DC drifting off time, a read-only DC at Yanbu the platform does not read. Every name is invented.
 *   node tools/poc/gen-adhealth.js
 */
const fs = require('fs'), os = require('os'), path = require('path');
const ROOT = path.resolve(__dirname, '../..'), AH = require(path.join(ROOT, 'backend/siem/engine/sysadmin/ad-dns-health.js')), { createState } = require(path.join(ROOT, 'backend/siem/engine/soc/state'));
const START = Date.parse('2026-11-27T21:00:00Z'), MIN = 6e4, N = 48;
const REPL = (rows) => 'Source DSA          largest delta    fails/total %%   error\n' + rows.map((r) => ' ' + r.join('   ')).join('\n') + '\n\nDestination DSA     largest delta    fails/total %%   error\n';
const SITES = { available: true, sites: [{ name: 'HQ-Dammam' }, { name: 'Data-Centre' }, { name: 'Jubail' }, { name: 'Yanbu' }],
  subnets: [{ subnet: '10.20.0.0/16', site: 'HQ-Dammam' }, { subnet: '10.30.0.0/16', site: 'Data-Centre' }, { subnet: '10.40.0.0/16', site: 'Jubail' }],
  links: [{ name: 'HQ-DC', cost: 50, interval: 15, sites: ['HQ-Dammam', 'Data-Centre'] }, { name: 'HQ-Jubail', cost: 100, interval: 60, sites: ['HQ-Dammam', 'Jubail'] }, { name: 'HQ-Yanbu', cost: 200, interval: 240, sites: ['HQ-Dammam', 'Yanbu'] }],
  dcs: [{ name: 'hqpadcmsfp1.safari.poc', site: 'HQ-Dammam', ip: '10.20.0.10', gc: true, os: 'Windows Server 2022' }, { name: 'hqvadcmsfp1.safari.poc', site: 'HQ-Dammam', ip: '10.20.0.11', gc: true, os: 'Windows Server 2022' },
    { name: 'hqvadcmsfp2.safari.poc', site: 'Data-Centre', ip: '10.30.0.10', gc: true, os: 'Windows Server 2019' }, { name: 'jbdc01.safari.poc', site: 'Jubail', ip: '10.40.0.10', gc: false, os: 'Windows Server 2019' }, { name: 'ybrodc01.safari.poc', site: 'Yanbu', ip: '10.60.0.10', gc: true, rodc: true, os: 'Windows Server 2022' }] };
const FSMO = { available: true, domain: 'safari.poc', domain_mode: 'Windows2016Domain', forest_mode: 'Windows2016Forest', pdc: 'hqpadcmsfp1.safari.poc', rid: 'hqpadcmsfp1.safari.poc', infrastructure: 'hqpadcmsfp1.safari.poc', schema: 'hqvadcmsfp2.safari.poc', naming: 'hqvadcmsfp2.safari.poc' };
const ZONES = [{ zone: 'safari.poc', type: 'Primary', ad_integrated: true, dynamic: 'Secure' }, { zone: '_msdcs.safari.poc', type: 'Primary', ad_integrated: true, dynamic: 'Secure' }, { zone: '20.10.in-addr.arpa', type: 'Primary', ad_integrated: true, dynamic: 'Secure', reverse: true }, { zone: 'lab.safari.poc', type: 'Primary', ad_integrated: true, dynamic: 'NonsecureAndSecure' }];
const T = [{ id: 'dc01', name: 'HQPADCMSFP1', host: 'hqpadcmsfp1.safari.poc', site: 'HQ-Dammam' }, { id: 'dc02', name: 'HQVADCMSFP1', host: 'hqvadcmsfp1.safari.poc', site: 'HQ-Dammam' }, { id: 'dc03', name: 'HQVADCMSFP2', host: 'hqvadcmsfp2.safari.poc', site: 'Data-Centre' }, { id: 'dc04', name: 'JBDC01', host: 'jbdc01.safari.poc', site: 'Jubail' }];
const C = { dc01: { q: 2e6, f: 900 }, dc02: { q: 1.5e6, f: 600 }, dc03: { q: 1e6, f: 300 }, dc04: { q: 4e5, f: 120 } };
function snapsAt(i, at) {
  const R = (data) => ({ at, data }), res = (fail, ms) => ({ domain: 'safari.poc', forwarders: ['10.0.1.1', '10.0.1.2'], tests: [{ name: '_ldap._tcp.dc._msdcs.safari.poc', type: 'SRV', ok: !fail, ms: ms, error: fail ? 'DNS name does not exist' : undefined }, { name: 'self.safari.poc', type: 'A', ok: true, ms: ms - 1 }, { name: 'www.microsoft.com', type: 'A', ok: true, ms: ms + 30 }] });
  const late = i >= 36, drift = Math.round((0.05 + Math.max(0, i - 24) * 0.35) * 100) / 100, spike = i >= 44;
  for (const k of Object.keys(C)) { C[k].q += (k === 'dc03' && spike ? 9 : 1) * 2800 * 15 * 60 / 60; C[k].f += k === 'dc02' && late ? 900 : 5; }
  const base = (id, extra) => Object.assign({ dc_dcdiag: R({ available: true, failed: 0, tests: [] }), dc_sysvol: R({ available: true, migration: 'Eliminated', folders: [{ folder: 'SYSVOL Share', state: 4 }] }), dc_dns: R({ available: true, service: 'Running', zones: ZONES }), dns_stats: R({ available: true, uptime_s: 864000 + i * 900, queries: Math.round(C[id].q), servfail: C[id].f, recursion_failures: 0, recursion_timeouts: 0 }), disks: R([{ drive: 'C:', free_pct: id === 'dc04' ? 14 : 41 }]), system_info: R({ memory_free_pct: 35 }) }, extra);
  return {
    dc01: { id: 'dc01', kinds: ['dc'], results: base('dc01', { dc_replication: R({ summary: REPL([['HQVADCMSFP1', (10 + i % 5) + 'm:00s', '0 /  12', '0'], ['HQVADCMSFP2', (8 + i % 3) + 'm:00s', '0 /  12', '0']]) }), dc_time: R({ source: 'time.windows.com,0x9', offset_s: 0.03 }), dc_fsmo: R(FSMO), dc_sites: R(SITES), dns_resolve: R(res(false, 3)) }) },
    dc02: { id: 'dc02', kinds: ['dc'], results: base('dc02', { dc_dcdiag: R({ available: true, failed: late ? 2 : 0, tests: late ? [{ test: 'Replications', target: 'HQVADCMSFP1', result: 'failed' }, { test: 'Advertising', target: 'HQVADCMSFP1', result: 'failed' }] : [] }),
      dc_replication: R({ summary: REPL([['HQPADCMSFP1', (12 + i % 3) + 'm:00s', '0 /  12', '0'], ['HQVADCMSFP2', i < 20 ? (11 + i % 4) + 'm:00s' : String(Math.floor((i - 10) * 9 / 60)).padStart(2, '0') + 'h:' + String((i * 9) % 60).padStart(2, '0') + 'm:00s', (late ? '4' : '0') + ' /  12', late ? '33  (1722) The RPC server is unavailable.' : '0']]) }),
      dc_time: R({ source: 'hqpadcmsfp1.safari.poc', offset_s: 0.1 }), dns_resolve: R(res(late, 5)) }) },
    dc03: { id: 'dc03', kinds: ['dc'], results: base('dc03', { dc_replication: R({ summary: REPL([['HQPADCMSFP1', (9 + i % 4) + 'm:00s', '0 /  12', '0']]) }), dc_time: R({ source: 'hqpadcmsfp1.safari.poc', offset_s: 0.08 }), dns_resolve: R(res(false, 4)) }) },
    dc04: { id: 'dc04', kinds: ['dc'], results: base('dc04', { dc_replication: R({ summary: REPL([['HQPADCMSFP1', (40 + i % 9) + 'm:00s', '0 /  6', '0']]) }), dc_time: R({ source: 'VM IC Time Synchronization Provider', offset_s: drift }), dns_resolve: R(res(false, 18 + (i % 4))) }) },
  };
}
(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'poc-adh-')), state = await createState({ dir });
  let now = START, S = {};
  const sys = { targets: { list: () => T }, health: { snapshot: (id) => S[id] || null }, runner: { status: async () => ({ available: true }) } };
  const X = AH.createAdDnsHealth({ state, sysadmin: sys, now: () => now, config: {} });
  for (let i = 0; i < N; i++) { now = START + i * 15 * MIN; S = snapsAt(i, now - 2 * MIN); X.sample(); }
  const v = X.view(); v.ai = { enabled: true }; v.insights = ['POC: illustrative domain controllers and figures (synthetic).'].concat(v.insights);
  fs.rmSync(dir, { recursive: true, force: true });
  const out = '// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.\n'
    + '/* zyb-poc-adhealth.js - GENERATED by tools/poc/gen-adhealth.js (the real engine over SYNTHETIC health polls) - do not edit by hand. POC mode only. */\n'
    + '(function () {\n  var V = ' + JSON.stringify(v) + ';\n'
    + '  window.ZYB_POC = (window.ZYB_POC || []).concat([{ re: /^\\/api\\/soc\\/sysadmin\\/ad-health$/, pages: [\'ad-dns-health.html\'], data: function () { return V; } }]);\n})();\n';
  fs.writeFileSync(path.join(ROOT, 'ui/vendor/zyb-poc-adhealth.js'), out);
  console.log('wrote ui/vendor/zyb-poc-adhealth.js: ' + v.kpis.dcs + ' DCs, score ' + v.kpis.score + ', ' + v.findings.length + ' findings, anomalies: ' + v.anomalies.map((a) => a.dc + ' ' + a.metric).join(', '));
})().catch((e) => { console.error(e); process.exit(1); });
