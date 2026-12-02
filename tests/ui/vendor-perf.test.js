// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Shared page scripts no longer flood the server (from the field: slow pages). Stubbed API, SYNTHETIC answers:
//  - the job role (/api/itam/roles/me) is read ONCE per page although zyb-dash.js and zyb-modules.js both need it;
//  - the four status helpers (zybWlan, zybDynPerf, zybDyn, zybSso) give callers at the same moment one request, keep a result
//    for a while, do not keep a failure, and load({ fresh: true }) reads again;
//  - zyb-siem.js builds the open-alert view once for callers at the same moment, and does not refresh while the tab is hidden;
//  - zyb-m365.js re-checks the page when it changes (MutationObserver), not on a timer, and not while the tab is hidden.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node vendor-perf.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const HITS = {}; let WLAN_FAIL = false;
const hits = (p) => HITS[p] || 0;
const HOST = (scripts) => '<!doctype html><html><head><meta charset="utf-8"><title>synthetic host</title></head><body><main id="m"></main>'
  + scripts.map((s) => '<script src="/dashboards/vendor/' + s + '"></script>').join('') + '</body></html>';
const PAGES = {
  '/t/helpers.html': HOST(['zyb-wlan.js', 'zyb-dyn-perf.js', 'zyb-dyn-status.js', 'zyb-sso-status.js']),
  '/t/siem.html': HOST(['zyb-siem.js']),
  '/t/m365.html': HOST(['zyb-m365.js']),
};
(async () => {
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    HITS[u.pathname] = (HITS[u.pathname] || 0) + 1;
    if (PAGES[u.pathname]) { res.writeHead(200, { 'Content-Type': 'text/html' }); return res.end(PAGES[u.pathname]); }
    if (u.pathname === '/dashboards/whoami.json' || u.pathname === '/auth/whoami') return json(200, { user: 'syn.admin', role: 'admin' });
    if (u.pathname === '/auth/org') return json(200, { modules: null, edition: 'Enterprise' });
    if (u.pathname === '/api/itam/roles/me') return json(200, { role: { id: 'syn-role', approves: [] } });
    if (u.pathname === '/api/soc/netops/h3c-wlan') return WLAN_FAIL ? json(500, { error: 'synthetic failure' }) : json(200, { controllers: [] });
    if (u.pathname === '/api/soc/alerts') return json(200, { items: [{ id: 'syn-a1', severity: 4, rule_name: 'Synthetic rule', host: 'syn-host-01', ts_last: Date.now() }], total: 1 });
    if (u.pathname === '/api/soc/onboard/sources') return json(200, { sources: [] });
    if (u.pathname.startsWith('/api/') || u.pathname.startsWith('/auth/')) return json(404, { error: 'not in this test' });
    const f = path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const origin = 'http://127.0.0.1:' + srv.address().port;
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  const wait = (p, fn, arg) => p.waitForFunction(fn, arg, { timeout: 15000 }).then(() => true, () => false);
  const hide = () => { Object.defineProperty(document, 'hidden', { configurable: true, get: () => !!window.__synHidden }); window.__synHidden = true; };
  try {
    const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 } });

    // 1. one job-role read per page
    let p = await ctx.newPage(); p.on('pageerror', (x) => errs.push('exec: ' + x.message));
    await p.goto(origin + '/dashboards/executive-dashboard.html?standalone=1');
    await p.waitForTimeout(3000);
    ok(await p.evaluate(() => typeof window.zybRolesMe === 'function'), 'the shared role lookup is on the page');
    ok(hits('/api/itam/roles/me') === 1, 'the job role is read once per page: ' + hits('/api/itam/roles/me'));
    await p.close();

    // 2. the status helpers share one request and keep the answer a while
    p = await ctx.newPage(); p.on('pageerror', (x) => errs.push('helpers: ' + x.message));
    await p.goto(origin + '/t/helpers.html');
    const w0 = hits('/api/soc/netops/h3c-wlan');
    await p.evaluate(() => Promise.all([window.zybWlan.load(), window.zybWlan.load(), window.zybWlan.load()]));
    ok(hits('/api/soc/netops/h3c-wlan') === w0 + 1, 'three callers at the same moment: one request (' + (hits('/api/soc/netops/h3c-wlan') - w0) + ')');
    await p.evaluate(() => window.zybWlan.load());
    ok(hits('/api/soc/netops/h3c-wlan') === w0 + 1, 'a caller a moment later gets the kept answer');
    await p.evaluate(() => window.zybWlan.load({ fresh: true }));
    ok(hits('/api/soc/netops/h3c-wlan') === w0 + 2, 'load({ fresh: true }) reads again');
    ok(await p.evaluate(() => ['zybDynPerf', 'zybDyn', 'zybSso'].every((k) => window[k] && typeof window[k].load === 'function')), 'the other three helpers are on the page');
    await p.close();
    // a failure is not kept
    WLAN_FAIL = true;
    p = await ctx.newPage(); p.on('pageerror', (x) => errs.push('helpers2: ' + x.message));
    await p.goto(origin + '/t/helpers.html');
    const w1 = hits('/api/soc/netops/h3c-wlan');
    await p.evaluate(() => window.zybWlan.load()); await p.evaluate(() => window.zybWlan.load());
    ok(hits('/api/soc/netops/h3c-wlan') === w1 + 2, 'a failed read is not kept: the next caller asks again (' + (hits('/api/soc/netops/h3c-wlan') - w1) + ')');
    WLAN_FAIL = false;
    await p.close();

    // 3. zyb-siem.js: one build for callers at the same moment; nothing while the tab is hidden
    p = await ctx.newPage(); p.on('pageerror', (x) => errs.push('siem: ' + x.message));
    await p.addInitScript(() => { window.__pulls = 0; window.pullWazuh = function () { window.__pulls++; return Promise.resolve(); }; });
    await p.clock.install();
    await p.goto(origin + '/t/siem.html');
    const a0 = hits('/api/soc/alerts');
    const counts = await p.evaluate(() => Promise.all([fetch('/api/wazuh'), fetch('/api/wazuh'), fetch('/api/wazuh')]).then((R) => Promise.all(R.map((r) => r.status))));
    ok(counts.every((s) => s === 200), 'the SIEM view answers every caller: ' + counts);
    ok(hits('/api/soc/alerts') === a0 + 1, 'three callers at the same moment: one alert read (' + (hits('/api/soc/alerts') - a0) + ')');
    await p.clock.runFor(25000);
    ok(await p.evaluate(() => window.__pulls) === 4, 'visible: the early refreshes run (' + await p.evaluate(() => window.__pulls) + ')');
    await p.close();
    p = await ctx.newPage(); p.on('pageerror', (x) => errs.push('siem-hidden: ' + x.message));
    await p.addInitScript(() => { window.__pulls = 0; window.pullWazuh = function () { window.__pulls++; return Promise.resolve(); }; });
    await p.addInitScript(hide);
    await p.clock.install();
    await p.goto(origin + '/t/siem.html');
    await p.clock.runFor(130000);
    ok(await p.evaluate(() => window.__pulls) === 0, 'hidden tab: no SIEM refresh (' + await p.evaluate(() => window.__pulls) + ')');
    await p.close();

    // 4. zyb-m365.js: re-checks on a page change, not while hidden
    p = await ctx.newPage(); p.on('pageerror', (x) => errs.push('m365: ' + x.message));
    await p.addInitScript(hide);
    await p.goto(origin + '/t/m365.html');
    await p.evaluate(() => { const d = document.createElement('div'); d.textContent = 'Not connected - auto-sync credentials are not configured (synthetic)'; document.getElementById('m').appendChild(d); });
    await p.waitForTimeout(2500);
    ok(!(await p.$('a[href="/dashboards/m365.html#config"]')), 'hidden tab: the page is not re-checked');
    await p.evaluate(() => { window.__synHidden = false; document.dispatchEvent(new Event('visibilitychange')); });
    ok(await wait(p, () => !!document.querySelector('a[href="/dashboards/m365.html#config"]')), 'shown again: the change is picked up');
    await p.evaluate(() => { const d = document.createElement('p'); d.textContent = 'Second panel: auto-sync credentials are not configured (synthetic)'; document.getElementById('m').appendChild(d); });
    ok(await wait(p, () => document.querySelectorAll('a[href="/dashboards/m365.html#config"]').length === 2), 'a later change is picked up without a timer');
    await p.close();

    ok(errs.length === 0, 'no page errors: ' + errs.join(' | '));
  } catch (e) { bad++; console.log('FAIL exception', e); } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n);
  process.exit(bad ? 1 : 0);
})();
