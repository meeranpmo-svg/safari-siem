// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// End-User Devices (end-user-devices.html): the six asset types are read at most two at a time (the inventory takes one type per
// query), every type once per sync, the requests are quiet (the page shows its own message), a sync never starts while one runs,
// and an inventory outage gives one message the page writes itself. Stubbed API, synthetic data only.
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const now = () => new Date().toISOString();
const ASSETS = {
  workstation: [{ id: 'w1', name: 'PC-SYN-01', type: 'workstation', status: 'in_use', owner: 'sara.syn', last_seen: now() }],
  laptop: [{ id: 'l1', name: 'LT-SYN-02', type: 'laptop', status: 'in_use', owner: 'omar.syn', last_seen: now() }],
  printer: [{ id: 'p1', name: 'PRN-SYN-03 <img src=x>', type: 'printer', status: 'in_use', last_seen: now() }] };
let inflight = 0, peak = 0, DOWN = false; const byType = {};
(async () => {
  const srv = http.createServer((q, r) => {
    const u = q.url.split('?')[0], j = (c, o) => { r.writeHead(c, { 'Content-Type': 'application/json' }); r.end(JSON.stringify(o)); };
    if (u === '/dashboards/whoami.json') return j(200, { user: 'nora.syn', role: 'operator' });
    if (u === '/api/itam/assets') { const t = new URL(q.url, 'http://x').searchParams.get('type'); byType[t] = (byType[t] || 0) + 1;
      if (DOWN) return j(503, { error: 'synthetic outage' });
      inflight++; peak = Math.max(peak, inflight); return setTimeout(() => { inflight--; j(200, { assets: ASSETS[t] || [] }); }, 300); }
    if (u.startsWith('/api/')) return j(404, { error: 'not in this test' });
    const f = path.join(DASH, u.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { r.writeHead(403); return r.end(); }
    fs.readFile(f, (e, d) => { if (e) { r.writeHead(404); return r.end(); } r.writeHead(200, { 'Content-Type': u.endsWith('.js') ? 'application/javascript' : u.endsWith('.css') ? 'text/css' : 'text/html' }); r.end(d); });
  });
  await new Promise((res) => srv.listen(0, '127.0.0.1', res));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/end-user-devices.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  const wait = (p, fn) => p.waitForFunction(fn, null, { timeout: 15000 }).then(() => true, () => false);
  try {
    const p = await browser.newPage({ viewport: { width: 1500, height: 1000 } }); p.on('pageerror', (e) => errs.push(e.message));
    await p.addInitScript(() => { window.__loud = []; const o = XMLHttpRequest.prototype.open, sd = XMLHttpRequest.prototype.send;
      XMLHttpRequest.prototype.open = function (m, u) { this.__u = u; return o.apply(this, arguments); };
      XMLHttpRequest.prototype.send = function () { if (/^\/api\/itam\/(assets|discovery)/.test(this.__u || '') && !this.zybQuiet) window.__loud.push(this.__u); return sd.apply(this, arguments); }; });
    await p.goto(base);
    ok(await wait(p, () => /PC-SYN-01/.test(document.getElementById('tbl').textContent) && /LT-SYN-02/.test(document.getElementById('tbl').textContent)), 'the devices are drawn');
    ok(peak <= 2 && peak >= 1, 'the asset types read at most two at a time (peak ' + peak + ')');
    ok(['workstation', 'laptop', 'mobile', 'printer', 'phone', 'peripheral'].every((t) => byType[t] === 1), 'every type read once: ' + JSON.stringify(byType));
    ok(!(await p.$('#tbl img')) && /PRN-SYN-03 <img src=x>/.test(await p.textContent('#tbl')), 'a name is shown as text, not markup');
    ok((await p.evaluate(() => window.__loud)).length === 0, 'the inventory reads are quiet (the page writes its own message)');
    // an outage: one message from the page, the table emptied
    DOWN = true; await p.reload();
    ok(await wait(p, () => /Cannot load devices from IT Asset Management/.test(document.getElementById('msg').textContent)), 'an outage: the page says the inventory did not answer');
    ok(!/PC-SYN-01/.test(await p.textContent('#tbl')), 'no stale or invented row on an outage');
    DOWN = false;
    // phone width: no horizontal scroll of the page
    const ph = await browser.newPage({ viewport: { width: 390, height: 900 } }); ph.on('pageerror', (e) => errs.push(e.message)); await ph.goto(base);
    await wait(ph, () => /PC-SYN-01/.test(document.getElementById('tbl').textContent));
    ok(await ph.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'phone width: the page does not scroll sideways'); await ph.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' end-user-devices checks');
  process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
