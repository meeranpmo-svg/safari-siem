// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// The data-freshness indicator (vendor/zyb-display.js, bottom-left on every page): an answer about the request - not set up yet
// (409 / 424), refused value (400), not found - does NOT make the page "out of date" (the Integration Hub's "No connection yet" cards
// showed it red); a source that does not answer, fails (5xx), times out (408) or throttles (429) does, named; its next good answer
// clears it. Stub API, SYNTHETIC paths only.   Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node zyb-display.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const CODE = { '/api/syn/ok': 200, '/api/syn/not-set-up': 409, '/api/syn/needs-cert': 424, '/api/syn/bad-value': 400, '/api/syn/down': 502, '/api/syn/slow': 408, '/api/syn/busy': 429 };
let downNow = 502;
(async () => {
  const srv = http.createServer((req, res) => { const u = req.url.split('?')[0];
    if (u === '/t.html') { res.writeHead(200, { 'Content-Type': 'text/html' }); return res.end('<!doctype html><html><head><script src="/vendor/zyb-display.js"></script></head><body><main>synthetic</main></body></html>'); }
    if (u === '/vendor/zyb-display.js') { res.writeHead(200, { 'Content-Type': 'application/javascript' }); return res.end(fs.readFileSync(path.join(DASH, 'vendor/zyb-display.js'))); }
    if (u in CODE) { const c = u === '/api/syn/down' ? downNow : CODE[u]; res.writeHead(c, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify(c < 400 ? { ok: true } : { error: 'synthetic ' + c })); }
    res.writeHead(404); res.end(); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  try {
    const p = await browser.newPage(); p.on('pageerror', (x) => errs.push(x.message));
    await p.goto('http://127.0.0.1:' + srv.address().port + '/t.html'); await p.waitForSelector('#zdp .zdp-st');
    const get = (u) => p.evaluate((u) => fetch(u).then((r) => r.status), u);
    const st = () => p.$eval('#zdp .zdp-st', (e) => e.className + '|' + e.textContent);
    await get('/api/syn/ok'); await get('/api/syn/not-set-up'); await get('/api/syn/needs-cert'); await get('/api/syn/bad-value');
    await p.evaluate(() => new Promise((r) => { const x = new XMLHttpRequest(); x.open('GET', '/api/syn/not-set-up'); x.onloadend = r; x.send(); }));
    let s = await st(); ok(/\bok\b/.test(s) && /Live/.test(s) && !/out of date/.test(s), 'answers about the request (409, 424, 400) are not "out of date": ' + s);
    await get('/api/syn/down'); s = await st(); ok(/\bbad\b/.test(s) && /Data may be out of date/.test(s), 'a failing source (502) is: ' + s);
    await p.click('#zdp .zdp-st'); ok(/\/api\/syn\/down/.test(await p.textContent('#zdp-pop')), 'and it is named');
    downNow = 200; await get('/api/syn/down'); s = await st(); ok(!/\bbad\b/.test(s), 'its next good answer clears it: ' + s);
    await get('/api/syn/slow'); ok(/\bbad\b/.test(await st()), 'a timeout (408) counts');
    await p.reload(); await p.waitForSelector('#zdp .zdp-st'); await get('/api/syn/busy'); ok(/\bbad\b/.test(await st()), 'throttling (429) counts');
    await p.reload(); await p.waitForSelector('#zdp .zdp-st'); await p.evaluate(() => fetch('http://127.0.0.1:1/api/syn/x').catch(() => null)); await get('/api/syn/ok');
    ok(/\bok\b/.test(await st()), 'another origin is not watched');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
