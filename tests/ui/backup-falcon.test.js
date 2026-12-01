// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Backup Coverage (backup.html) - the CrowdStrike Falcon sensor (vendor/zyb-edr.js): on each backup server (Veeam / NetBackup run on
// Windows or Linux - a prime ransomware target) and on each server / VM being backed up; a Cohesity appliance and a NAS are not asked
// ("—", Falcon does not run on them); asked once; escaped. Stubbed API, synthetic data only.
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const asked = [];
const now = new Date().toISOString();
const PLATS = [{ id: 'bp1', kind: 'veeam', label: 'VBR SYN', base_url: 'https://vbr-syn-01.corp.syn:9419', credentials_set: true, last_sync: { at: now, ok: true, objects: 40, jobs: 6 } },
  { id: 'bp2', kind: 'cohesity', label: 'Cohesity SYN', base_url: 'https://10.0.5.9', credentials_set: true, last_sync: { at: now, ok: true, objects: 10, jobs: 2 } }];
const ASSETS = [{ asset_id: 'a1', name: 'SYN-APP-01', type: 'server', site: 'HQ', status: 'protected', last_success: now, age_hours: 5, mgmt_ip: '10.0.0.1', jobs: ['Daily-SYN'], platforms: ['VBR SYN'] },
  { asset_id: 'a2', name: 'SYN-DB-02', type: 'vm', site: 'HQ', status: 'stale', last_success: now, age_hours: 50, jobs: [], platforms: [] },
  { asset_id: 'a3', name: 'SYN-NAS-03', type: 'storage', site: 'HQ', status: 'none', last_success: null, age_hours: null, jobs: [], platforms: [] }];
const STATE = { 'vbr-syn-01': { state: 'none', why: 'no Falcon sensor <b>x</b>' }, 'syn-app-01': { state: 'protected', why: 'online' }, 'syn-db-02': { state: 'outdated', why: 'sensor 2 releases behind' } };
(async () => {
  const srv = http.createServer((q, r) => { const u = q.url.split('?')[0], j = (c, o) => { r.writeHead(c, { 'Content-Type': 'application/json' }); r.end(JSON.stringify(o)); };
    if (u.endsWith('whoami.json')) return j(200, { user: 'nora.syn', role: 'operator' });
    if (u === '/api/itam/backup' && q.method === 'GET') return j(200, { settings: { target_hours: 26, window_days: 7 }, kinds: { netbackup: 'Veritas NetBackup', veeam: 'Veeam Backup & Replication', cohesity: 'Cohesity' }, platforms: PLATS, assets: ASSETS, items: [], unmatched: [], vm_names: { by_uuid: 0, resolved: 0 }, failed_jobs: [], summary: { coverage_pct: 33, failed: 0, none: 1, stale: 1, protected: 1, assets: 3, failed_jobs_24h: 0 } });
    if (u === '/api/itam/falcon/presence') { let b = ''; q.on('data', (d) => { b += d; }); q.on('end', () => { const x = JSON.parse(b); asked.push(x.machines); j(200, { connected: true, machines: x.machines.map((m) => STATE[String(m.name).toLowerCase().split('.')[0]] || { state: 'none', why: 'none' }) }); }); return; }
    if (u.startsWith('/api/')) return j(404, {});
    const f = path.join(DASH, u.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { r.writeHead(403); return r.end(); }
    fs.readFile(f, (e, d) => { if (e) { r.writeHead(404); return r.end(); } r.writeHead(200, { 'Content-Type': u.endsWith('.js') ? 'application/javascript' : u.endsWith('.css') ? 'text/css' : 'text/html' }); r.end(d); });
  });
  await new Promise((res) => srv.listen(0, '127.0.0.1', res));
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  try {
    const p = await browser.newPage({ viewport: { width: 1600, height: 1000 } }); p.on('pageerror', (e) => errs.push(e.message));
    await p.goto('http://127.0.0.1:' + srv.address().port + '/dashboards/backup.html?standalone=1');
    const filled = () => p.waitForFunction(() => document.querySelectorAll('[data-edr-n] .zedr').length >= 2, null, { timeout: 15000 }).then(() => true, () => false);
    // the servers / VMs being backed up
    ok(await filled(), 'the coverage list: a Falcon cell per server / VM');
    const cov = await p.$eval('#cov', (e) => e.innerText.replace(/\s+/g, ' ')).catch(() => p.$eval('body', (e) => e.innerText.replace(/\s+/g, ' ')));
    ok(/SYN-APP-01 .*● Falcon/.test(cov) && /SYN-DB-02 .*Falcon outdated/.test(cov), 'a protected server, a VM with an outdated sensor');
    ok(!(await p.$('[data-edr-n="SYN-NAS-03"]')), 'a NAS is not asked (Falcon protects computers)');
    // the backup systems: the Veeam server asked by its host name; Cohesity not
    await p.click('[data-tab="plat"]').catch(() => { /* the systems may already be on screen */ });
    await p.waitForFunction(() => !!document.querySelector('[data-edr-n="vbr-syn-01.corp.syn"] .zedr'), null, { timeout: 15000 }).catch(() => { /* checked below */ });
    ok(/No Falcon sensor/.test(await p.$eval('[data-edr-n="vbr-syn-01.corp.syn"]', (e) => e.textContent).catch(() => '')), 'the Veeam server without a sensor - said (a ransomware target)');
    ok(await p.$eval('[data-edr-n="vbr-syn-01.corp.syn"] .zedr', (a) => /<b>x<\/b>/.test(a.title)).catch(() => false) && !(await p.$('[data-edr-n] b')), 'why on hover, escaped');
    ok(!(await p.$('[data-edr-n="10.0.5.9"]')) && asked.flat().every((m) => m.name !== '10.0.5.9'), 'the Cohesity appliance is not asked');
    ok((await p.$$eval('th', (L) => L.map((x) => x.textContent))).filter((t) => t === 'Falcon').length === 2, 'a Falcon column in both tables');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
