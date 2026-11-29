// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Server Availability → Connect to SIEM when IT Asset Management already holds the server under its name (recorded without this IP, or
// with another one): the asset is found by its host name and reused - no second record; when creating still meets "an asset named ...
// already exists (as_x)", the window offers that asset (Use the existing asset) or, if the person says it is another machine, adds it
// with allow_duplicate. Stub APIs; names, addresses and ids are SYNTHETIC.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node server-availability-siem-connect.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
let FIND = 'byname'; const calls = [];
const ASSET = { id: 'as_804266cb8abb', name: 'HQPADCMSFP1.safari.example', mgmt_ip: '', site: 'Riyadh HQ (SYN)', status: 'in_use', type: 'server' };
const AV = { summary: { total: 1, online: 1, offline: 0, unknown: 0, reboot_overdue: 0, spof: 0, no_dr: 0, degraded: 0, longest_offline_s: 0, siem_receiving: 0, siem_not: 1 },
  items: [{ id: 'h1', name: 'hqpadcmsfp1', ip: '10.0.1.12', site: '', status: 'online', duration_s: 900, flags: ['no-siem-logs'], availability: { d1: 100, d7: 100, d30: 100 }, group: null, siem: { state: 'none', why: 'no log in 30 days' } }],
  groups: [], settings: { reboot_max_days: 30, subnets: [] }, scanner: { interval_s: 60 } };
(async () => {
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    const body = (fn) => { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const j = b ? JSON.parse(b) : {}; calls.push([req.method, u.pathname, j]); fn(j); }); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, { user: 'syed.syn', role: 'admin' });
    if (u.pathname === '/api/soc/netops/avail') return json(200, AV);
    if (u.pathname === '/api/soc/netops/health/types') return json(200, { types: [] });
    if (u.pathname === '/api/soc/onboard/catalog') return json(200, { siem: { host: 'siem.safari.example', ip: '10.0.0.50' } });
    if (u.pathname === '/api/itam/assets' && req.method === 'GET') { calls.push(['GET', u.pathname, { q: u.searchParams.get('q') }]); return json(200, { assets: FIND === 'byname' ? [ASSET] : [] }); }
    if (u.pathname === '/api/itam/assets' && req.method === 'POST') return body((b) => (b.allow_duplicate ? json(200, { asset: Object.assign({}, b, { id: 'as_new000001' }) }) : json(409, { error: 'an asset named ' + ASSET.name + ' already exists (' + ASSET.id + ') - open it and update it, or confirm this is a different machine' })));
    if (u.pathname === '/api/itam/assets/' + ASSET.id && req.method === 'GET') return json(200, { asset: ASSET });
    if (/^\/api\/itam\/assets\/as_/.test(u.pathname) && req.method === 'POST') return body(() => json(200, { ok: true }));
    if (u.pathname === '/api/itam/discovery/connect' && req.method === 'GET') return json(200, { connections: [] });
    if (u.pathname === '/api/itam/discovery/connect' && req.method === 'POST') return body((b) => json(200, { source_id: 'win-hqpadcmsfp1', instructions: [{ title: 'Install', command: 'synthetic command' }] }));
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/server-availability.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1500, height: 950 } }); p.on('pageerror', (x) => errs.push(x.message));
    await p.addInitScript(() => { Object.defineProperty(window, 'ZYB_ORG', { configurable: true, set(v) { this._o = Object.assign({}, v, { sites: [{ name: 'Riyadh HQ (SYN)', kind: 'main' }] }); }, get() { return this._o; } }); });
    await p.goto(base); await p.waitForSelector('#srv [data-a="siem"]'); await p.click('#srv [data-a="siem"]'); await p.waitForSelector('[data-a="siemgo"]'); return p; };
  try {
    // 1. the asset is recorded without this IP: found by its host name, reused - nothing created
    let p = await open();
    ok(/asset HQPADCMSFP1\.safari\.example/.test(await p.evaluate(() => document.body.innerText)), 'the existing asset is found by its host name');
    calls.length = 0; await p.click('[data-a="siemgo"]'); await p.waitForFunction(() => /Connected as win-hqpadcmsfp1/.test(document.body.innerText));
    ok(!calls.some((c) => c[0] === 'POST' && c[1] === '/api/itam/assets') && calls.some((c) => c[1] === '/api/itam/discovery/connect' && c[2].asset_id === ASSET.id), 'connected through the existing asset - no second record: ' + JSON.stringify(calls.map((c) => c[0] + ' ' + c[1])));
    await p.close();
    // 2. not found, and creating meets the 409: Use the existing asset
    FIND = 'none'; p = await open(); calls.length = 0; await p.click('[data-a="siemgo"]'); await p.waitForSelector('[data-a="siemuse"]');
    ok(/already exists \(as_804266cb8abb\)/.test(await p.textContent('#sc-out')) && /Use the existing asset as_804266cb8abb/.test(await p.textContent('#sc-out')), 'the conflict offers the existing asset');
    await p.click('[data-a="siemuse"]'); await p.waitForFunction(() => /Connected as win-hqpadcmsfp1/.test(document.body.innerText));
    ok(calls.filter((c) => c[0] === 'POST' && c[1] === '/api/itam/assets').length === 1 && calls.some((c) => c[1] === '/api/itam/discovery/connect' && c[2].asset_id === ASSET.id), 'connected through the existing asset after the person chose it');
    await p.close();
    // 3. the person says it is another machine: added with allow_duplicate
    p = await open(); calls.length = 0; await p.click('[data-a="siemgo"]'); await p.waitForSelector('[data-a="siemnew"]'); await p.click('[data-a="siemnew"]');
    await p.waitForFunction(() => /Connected as win-hqpadcmsfp1/.test(document.body.innerText));
    const posts = calls.filter((c) => c[0] === 'POST' && c[1] === '/api/itam/assets');
    ok(posts.length === 2 && posts[1][2].allow_duplicate === true && calls.some((c) => c[1] === '/api/itam/discovery/connect' && c[2].asset_id === 'as_new000001'), 'a different machine: added on purpose, then connected');
    await p.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' server-availability-siem-connect checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
