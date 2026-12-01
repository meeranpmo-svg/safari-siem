// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// The CrowdStrike Falcon column (vendor/zyb-edr.js over POST /api/itam/falcon/presence) on Server Availability and End-User Devices:
// each server / computer with its sensor state, asked once per page; phones and printers are not asked (Falcon protects computers);
// Falcon not answering = "Falcon ?", never "no sensor"; the why on hover, escaped; the cell opens CrowdStrike Falcon EDR.
// Stubbed API, synthetic data only.
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
let FALCON_UP = true; const asked = [];
const AV = { summary: { total: 2, online: 1, offline: 1, unknown: 0, reboot_overdue: 0, spof: 0, no_dr: 0, degraded: 0, longest_offline_s: 0, siem_receiving: 1, siem_not: 1 },
  items: [{ id: 'h1', name: 'syn-app-01', ip: '10.0.0.1', site: 'Riyadh', status: 'online', duration_s: 3600, flags: [], availability: { d1: 100, d7: 99.9, d30: 99.8 }, group: null, siem: { state: 'receiving', last_log: Date.now() - 300000, events_24h: 1520 } },
    { id: 'h2', name: 'syn-dc01', ip: '10.0.0.10', site: 'Riyadh', status: 'offline', duration_s: 60, flags: [], availability: { d1: 90, d7: 99, d30: 99.5 }, group: null, siem: { state: 'none', why: 'x' } }],
  groups: [], settings: { reboot_max_days: 30, subnets: [] }, scanner: { interval_s: 60 } };
const ASSETS = { workstation: [{ id: 'w1', name: 'PC-SYN-01', type: 'workstation', status: 'in_use', owner: 'sara.user', last_seen: new Date().toISOString() }],
  laptop: [{ id: 'l1', name: 'LT-SYN-02', type: 'laptop', status: 'in_use', owner: 'omar.user', last_seen: new Date().toISOString() }],
  printer: [{ id: 'p1', name: 'PRN-SYN-03', type: 'printer', status: 'in_use', last_seen: new Date().toISOString() }] };
const STATE = { 'syn-app-01': { state: 'protected', why: 'online, sensor 7.18' }, 'syn-dc01': { state: 'stale', why: 'not seen for 9 day(s) <b>x</b>' }, 'pc-syn-01': { state: 'protected', why: 'online' }, 'lt-syn-02': { state: 'none', why: 'no Falcon sensor with this name' } };
(async () => {
  const srv = http.createServer((q, r) => {
    const u = q.url.split('?')[0], j = (c, o) => { r.writeHead(c, { 'Content-Type': 'application/json' }); r.end(JSON.stringify(o)); };
    if (u === '/dashboards/whoami.json') return j(200, { user: 'nora.syn', role: 'operator' });
    if (u === '/api/soc/netops/avail') return j(200, AV);
    if (u === '/api/itam/assets') { const t = new URL(q.url, 'http://x').searchParams.get('type'); return j(200, { assets: ASSETS[t] || [] }); }
    if (u === '/api/itam/falcon/presence') { let b = ''; q.on('data', (d) => { b += d; }); q.on('end', () => { const x = JSON.parse(b); asked.push(x.machines);
      if (!FALCON_UP) return j(502, { error: 'down (synthetic)' });
      j(200, { connected: true, at: new Date().toISOString(), machines: x.machines.map((m) => STATE[String(m.name).toLowerCase()] || { state: 'none', why: 'none' }) }); }); return; }
    if (u.startsWith('/api/')) return j(404, { error: 'not in this test' });
    const f = path.join(DASH, u.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { r.writeHead(403); return r.end(); }
    fs.readFile(f, (e, d) => { if (e) { r.writeHead(404); return r.end(); } r.writeHead(200, { 'Content-Type': u.endsWith('.js') ? 'application/javascript' : u.endsWith('.css') ? 'text/css' : 'text/html' }); r.end(d); });
  });
  await new Promise((res) => srv.listen(0, '127.0.0.1', res));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  const wait = (p, fn) => p.waitForFunction(fn, null, { timeout: 15000 }).then(() => true, () => false);
  const cell = (p, nm) => p.$eval('[data-edr-n="' + nm + '"]', (e) => e.textContent.trim());
  try {
    // Server Availability: a Falcon column after SIEM
    let p = await browser.newPage({ viewport: { width: 1600, height: 1000 } }); p.on('pageerror', (e) => errs.push(e.message));
    await p.goto(base + 'server-availability.html?standalone=1');
    ok(await wait(p, () => document.querySelectorAll('#srv [data-edr-n] .zedr').length === 2), 'Server Availability: a Falcon cell per server');
    const hd = await p.$$eval('#srv thead th', (L) => L.map((x) => x.textContent)); ok(hd[hd.indexOf('SIEM') + 1] === 'Falcon', 'the Falcon column after SIEM: ' + hd.join(','));
    ok(/● Falcon/.test(await cell(p, 'syn-app-01')) && /Falcon stale/.test(await cell(p, 'syn-dc01')), 'protected and stale');
    ok(await p.$eval('[data-edr-n="syn-dc01"] .zedr', (a) => /<b>x<\/b>/.test(a.title) && a.getAttribute('href') === 'crowdstrike.html') && !(await p.$('[data-edr-n] b')), 'why on hover, escaped; opens Falcon EDR');
    ok(asked.length === 1 && asked[0].length === 2 && asked[0][0].ip === '10.0.0.1', 'asked once, by name and IP');
    await p.close();
    // End-User Devices: computers asked, phones / printers not
    asked.length = 0; p = await browser.newPage({ viewport: { width: 1600, height: 1000 } }); p.on('pageerror', (e) => errs.push(e.message));
    await p.goto(base + 'end-user-devices.html?standalone=1');
    ok(await wait(p, () => document.querySelectorAll('#tbl [data-edr-n] .zedr').length === 2), 'End-User Devices: a Falcon cell per computer');
    ok(/● Falcon/.test(await cell(p, 'PC-SYN-01')) && /No Falcon sensor/.test(await cell(p, 'LT-SYN-02')), 'a PC protected, a laptop without a sensor');
    ok(!(await p.$('[data-edr-n="PRN-SYN-03"]')) && asked.flat().every((m) => m.name !== 'PRN-SYN-03'), 'a printer is not asked (Falcon protects computers)');
    await p.close();
    // Falcon check not answering: unknown, never "no sensor"
    FALCON_UP = false; p = await browser.newPage({ viewport: { width: 1600, height: 1000 } }); p.on('pageerror', (e) => errs.push(e.message));
    await p.goto(base + 'server-availability.html?standalone=1');
    ok(await wait(p, () => document.querySelectorAll('#srv [data-edr-n] .zedr').length === 2) && !/No Falcon sensor/.test(await p.textContent('#srv')) && /Falcon \?/.test(await cell(p, 'syn-app-01')), 'Falcon check down: "Falcon ?", never "no sensor"');
    await p.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
