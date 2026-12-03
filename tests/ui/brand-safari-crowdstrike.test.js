// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// The REAL brand setting (ui/vendor/zyb-org.js as committed - NOT the all-modules copy the other page tests use): the organisation's
// endpoint protection is CrowdStrike Falcon, not Kaspersky, so the Kaspersky engineer page is off and everything about endpoint
// protection opens CrowdStrike Falcon EDR:
//   brand      pages_off holds ai-ksc-engineer; zybPageFor sends it to crowdstrike.html (anchor kept)
//   bookmark   ai-ksc-engineer.html opened directly lands on CrowdStrike Falcon EDR
//   links      a link to the Kaspersky page drawn inside a page opens CrowdStrike instead; the menu has CrowdStrike Falcon EDR only
//   wall       the Operations wall's Security posture strip shows "endpoints without Falcon" from IT Asset Management (counts only) and
//              links to crowdstrike.html#gaps; Kaspersky is never asked
//   security   the Security Center's endpoint card is Falcon and never asks Kaspersky
// The REAL IT Asset Management engine (duty modules, the Falcon manager with a SYNTHETIC reading), stub SIEM. Refuses the all-modules copy.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node brand-safari-crowdstrike.test.js
const http = require('http'), fs = require('fs'), path = require('path'), os = require('os');
const ITAM = path.join(__dirname, '..', '..', 'backend', 'itam'), DASH = path.join(__dirname, '..', '..', 'ui');
const H = require(path.join(ITAM, 'tests', 'helpers'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const ORG = fs.readFileSync(path.join(DASH, 'vendor/zyb-org.js'), 'utf8');
if (/"pages_off":\[\]/.test(ORG)) { console.log('FAIL this test needs the REAL brand copy: run node tools/brand/apply-brand.js first'); process.exit(1); }
const T = new Date().toISOString(), Dd = (k) => String(k).padStart(32, 'd');
const host = (k, o) => Object.assign({ device_id: Dd(k), hostname: 'PC-SYN-' + k, platform_name: 'Windows', agent_version: '7.18.1.0', last_seen: T, status: 'normal', device_policies: { prevention: { policy_id: 'p1', applied: true }, sensor_update: { policy_id: 'u1', applied: true } } }, o || {});
const SNAP = { at: T, hosts: [host(1), host(2)], alerts: [], prevention: [{ id: 'p1', name: 'Standard (synthetic)', enabled: true, prevention_settings: [] }], sensorUpdate: [{ id: 'u1', name: 'N-1 (synthetic)', settings: { build: 'n-1|tagged' } }] };
(async () => {
  const e = await H.startApp({ noAi: true });
  const W = { soc: { sources: [{ id: 'soc', name: 'SOC metrics', state: 'live' }], posture: { overall: 80, grade: 'adequate' }, soc: { open_by_severity: { 0: 0, 1: 1, 2: 1, 3: 0, 4: 0 }, alerts_by_day: [] }, decisions: [] },
    platform: null, notify: null, inventory: null, health: null };
  const src = {}; for (const k of Object.keys(W)) src[k] = () => W[k];
  require(path.join(ITAM, 'engine/duty')).registerDuty(e.app.srv, e.app, { noTimer: true, owSources: src, falconRead: async () => SNAP });
  if (e.app.addons.updateHealth) e.app.addons.updateHealth.view = () => ({ pages: [] });
  const X = e.app.addons.falcon; X.setConnection({ cloud: 'eu-1', client_id: '0123456789abcdef0123456789abcdef', client_secret: 'Synthetic-READ-secret-0001' }, { user: 'syed.syn', role: 'admin' }); await X.sync(null);
  e.app.store.collection('assets').put({ id: 'g1', name: 'NOSENSOR-SYN', type: 'laptop', status: 'in_use' });
  const asked = [];
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), p = u.pathname, json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); }; asked.push(p);
    if (p === '/dashboards/whoami.json' || p === '/auth/whoami') return json(200, { user: 'nora.syn', role: 'operator' });
    if (p === '/auth/org') return json(200, { modules: null, updated: null });
    if (p.startsWith('/api/itam/')) {
      const h = Object.assign({}, req.headers, { 'x-sentra-proxy-secret': H.SECRET, 'x-auth-user': 'nora.syn', 'x-auth-role': 'operator' });
      const up = http.request({ host: '127.0.0.1', port: e.port, method: req.method, path: req.url, headers: h }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); }); req.pipe(up); return; }
    if (p === '/api/soc/ksc/overview') return json(200, { servers: [{ id: 'ksc-syn', last: { summary: { hosts: 9, unprotected: 9, infected: 9 } } }] });   // must never be asked
    if (p.startsWith('/api/') || p.startsWith('/auth/')) return json(404, { error: 'not in this test' });
    const f = path.join(DASH, p.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': f.endsWith('.js') ? 'application/javascript' : f.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port;
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const page = async () => { const p = await browser.newPage({ viewport: { width: 1920, height: 1080 } }); p.on('pageerror', (x) => errs.push(x.message)); return p; };
  const wait = (p, fn, ms) => p.waitForFunction(fn, null, { timeout: ms || 15000 }).then(() => true, () => false);
  try {
    // brand
    let p = await page(); await p.goto(base + '/dashboards/crowdstrike.html?standalone=1'); await p.waitForSelector('#main:not([hidden])', { timeout: 15000 });
    const b = await p.evaluate(() => ({ off: window.ZYB_ORG.pages_off, k: window.zybPageFor('ai-ksc-engineer.html'), a: window.zybPageFor('ai-ksc-engineer.html#hosts'), c: window.zybPageFor('crowdstrike.html') }));
    ok(b.off.includes('ai-ksc-engineer') && b.k === 'crowdstrike.html' && b.a === 'crowdstrike.html#hosts' && b.c === 'crowdstrike.html', 'Kaspersky page off, sent to CrowdStrike: ' + JSON.stringify({ k: b.k, a: b.a }));
    // a link to the Kaspersky page drawn in a page opens CrowdStrike (zyb-modules, through zybPageFor)
    await p.evaluate(() => { const a = document.createElement('a'); a.id = 'kscl'; a.href = 'ai-ksc-engineer.html'; a.textContent = 'endpoint protection'; document.querySelector('main').appendChild(a); });
    ok(await wait(p, () => document.getElementById('kscl').getAttribute('href') === 'crowdstrike.html', 5000), 'a link to the Kaspersky page opens CrowdStrike Falcon EDR');
    const nav = await p.evaluate(() => (window.ZYB_NAV || []).reduce((a, x) => a.concat(x.pages.map((q) => q.h)), []));
    ok(nav.includes('crowdstrike.html') && !nav.includes('ai-ksc-engineer.html'), 'menu: CrowdStrike Falcon EDR, no Kaspersky page');
    await p.close();
    // a bookmark to the Kaspersky page lands on CrowdStrike
    p = await page(); await p.goto(base + '/dashboards/ai-ksc-engineer.html'); await p.waitForURL(/\/crowdstrike\.html$/, { timeout: 10000 }).catch(() => null);
    ok(/\/crowdstrike\.html$/.test(new URL(p.url()).pathname), 'bookmark ai-ksc-engineer.html → ' + p.url()); await p.close();
    // the Operations wall: Falcon in the Security posture strip
    p = await page(); await p.goto(base + '/dashboards/ops-wall.html'); await p.waitForSelector('[data-view="soc"]', { timeout: 15000 }); await p.click('[data-view="soc"]');
    ok(await wait(p, () => /endpoints without Falcon/.test(document.getElementById('view').textContent)), 'the wall shows endpoints without Falcon');
    const tile = await p.evaluate(() => { const a = [...document.querySelectorAll('#view .secs a')].find((x) => /endpoints without Falcon/.test(x.textContent)); return a && { href: a.getAttribute('href'), text: a.textContent }; });
    ok(tile && tile.href === 'crowdstrike.html#gaps' && /^\s*1\s*endpoints without Falcon/.test(tile.text), 'the tile: 1 computer without a sensor, opens crowdstrike.html#gaps: ' + JSON.stringify(tile));
    ok(!(await p.$('#view a[href^="ai-ksc-engineer"]')), 'no link to the Kaspersky page on the wall');
    await p.close();
    // the Security Center: Falcon
    p = await page(); await p.goto(base + '/dashboards/security-center.html'); ok(await wait(p, () => /endpoints/.test(document.getElementById('ep').textContent)), 'the Security Center endpoint card reads Falcon');
    ok((await p.getAttribute('#epl', 'href')) === 'crowdstrike.html' && /CrowdStrike Falcon EDR/.test(await p.textContent('#eph')), 'the card is CrowdStrike Falcon EDR');
    await p.close();
    ok(!asked.includes('/api/soc/ksc/overview'), 'Kaspersky is never asked for this organisation');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); await e.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' brand-safari-crowdstrike checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
