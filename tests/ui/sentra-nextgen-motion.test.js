// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Sentra Next-Gen SIEM (sentra-nextgen.html), the graphics in the two cases that left them blank or still on a customer server:
// the SIEM answer fails (500, 404, not reachable) - the wheel is still drawn (empty, "not read") with the reason, and a failure after a
// good reading keeps the last reading; and a computer with animations switched off (Windows Server's default, reduced motion) - the
// page says why the movement is off and its Motion switch turns it on (remembered in this browser) or off again. SYNTHETIC data.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node sentra-nextgen-motion.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), N = require(path.resolve(__dirname, '../../backend/siem/engine/soc/nextgen'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const GOOD = N.analyse({ sources: [{ status: 'ok' }], pipeline: { eps: 120, total: 9000 }, detector: { rules: 40 }, intel: { indicators: 500 }, search: true, alerts: [], alertStats: {}, cases: [], soarRuns: [], dutyItems: [], aiLedger: [] }, Date.now());
let MODE = 'ok';
(async () => {
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, { user: 'syed.syn', role: 'admin' });
    if (u.pathname === '/api/soc/soc/nextgen') return MODE === '500' ? json(500, { error: 'internal error' }) : MODE === '404' ? json(404, { error: 'no route' }) : json(200, GOOD);
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'down (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/sentra-nextgen.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  try {
    // the SIEM fails: the wheel is still there, empty, with the reason
    for (const m of ['500', '404']) {
      MODE = m; const p = await browser.newPage(); p.on('pageerror', (x) => errs.push(x.message)); await p.goto(base); await p.waitForTimeout(1200);
      ok(await p.$('#wheel svg') && !(await p.$eval('#main', (e) => e.hidden)) && (await p.$$('#wheel [data-seg]')).length >= 6, m + ': the wheel is drawn');
      ok(m === '404' ? /run the platform update/.test(await p.textContent('#err')) : /could not give the figures/.test(await p.textContent('#err')), m + ': the reason is shown');
      ok(/not read/.test(await p.textContent('#pillars')) || /–/.test(await p.textContent('#wheel')), m + ': empty figures, marked'); await p.close();
    }
    // a good reading, then a failure: the last reading stays
    MODE = 'ok'; let p = await browser.newPage(); p.on('pageerror', (x) => errs.push(x.message)); await p.goto(base); await p.waitForSelector('#wheel svg');
    const before = await p.textContent('#wheel'); MODE = '500'; await p.click('#refresh'); await p.waitForTimeout(600);
    ok((await p.textContent('#wheel')) === before && /last reading/.test(await p.textContent('#err')), 'a failure after a good reading keeps the last reading');
    ok(await p.$('#wheel animateMotion') && /Motion: on/.test(await p.textContent('#motion')), 'normal computer: movement on'); await p.close();
    // animations switched off on the computer (Windows Server default): explained, and the switch turns the movement on
    MODE = 'ok'; const ctx = await browser.newContext({ reducedMotion: 'reduce' }); p = await ctx.newPage(); p.on('pageerror', (x) => errs.push(x.message)); await p.goto(base); await p.waitForSelector('#wheel svg');
    ok(!(await p.$('#wheel animateMotion')) && !(await p.$eval('#mo', (e) => e.hidden)) && /animations switched off/.test(await p.textContent('#mo')), 'reduced motion: still, and the page says why');
    await p.click('#mo-on'); await p.waitForTimeout(300);
    ok(await p.$('#wheel animateMotion') && await p.$eval('#mo', (e) => e.hidden) && /Motion: on/.test(await p.textContent('#motion')) && !(await p.evaluate(() => document.body.classList.contains('ng-still'))), 'turned on: the wheel moves');
    await p.reload(); await p.waitForSelector('#wheel svg'); ok(await p.$('#wheel animateMotion'), 'remembered in this browser');
    await p.click('#motion'); await p.waitForTimeout(300); ok(!(await p.$('#wheel animateMotion')) && /Motion: off/.test(await p.textContent('#motion')) && await p.$eval('#mo', (e) => e.hidden), 'switched off again, no note (the person chose it)');
    await ctx.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' nextgen graphics checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
