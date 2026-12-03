// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// The REAL brand setting (ui/vendor/zyb-org.js as committed - NOT the all-modules copy the other page tests use): the organisation
// has no FortiManager and its wireless is H3C, so FortiGate Fleet and the generic Wireless page are switched off and every way to
// them opens the page that does the job instead:
//   brand      pages_off holds fortigate-fleet and wireless; zybPageFor maps them to fortigate-admin / h3c-wireless (anchor kept)
//   portal     the portal's "Wireless" view opens H3C Wireless (a synthetic portal nav with the real zyb-org / zyb-early / zyb-menu)
//   bookmark   fortigate-fleet.html and wireless.html opened directly land on FortiGate Administration / H3C Wireless
//   pages      Operations Command (its FortiGate tiles, the firmware tile, attention items) and Network Estate (plans, suggestions,
//              Manage links) link to fortigate-admin.html, never to the off page; links still work (they open the page)
//   menu       the left menu has H3C Wireless and FortiGate Administration, not Wireless Networks / FortiGate Fleet
// Stub APIs, SYNTHETIC data. Run with the committed brand copy (it refuses to run on the all-modules copy).
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node brand-safari-links.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), E = require(path.resolve(__dirname, '../../backend/siem/engine/netops/estate'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const ORG = fs.readFileSync(path.join(DASH, 'vendor/zyb-org.js'), 'utf8');
if (/"pages_off":\[\]/.test(ORG)) { console.log('FAIL this test needs the REAL brand copy: run node tools/brand/apply-brand.js first'); process.exit(1); }
const T0 = Date.now(), day = (d) => new Date(T0 + d * 86400000).toISOString().slice(0, 10);
const FLEET = { status: { configured: true, fortimanager: false, standalone: 2 }, kpis: { devices: 2, ok: 1, watch: 0, attention: 1, down: 0, tunnels: { up: 2, down: 0 }, links_down: 0, firmware_behind: 1, licences_due: 0 },
  devices: [{ name: 'FGT-SYN-01', ip: '10.20.0.1', via: 'direct', model: 'FortiGate-60F', metrics: { cpu: 35, mem: 40, sessions: 9000 }, firmware: '7.2.6', conn: 'up', health: 'attention', findings: [{ code: 'firmware', severity: 'medium', title: 'FortiOS behind' }], licences: [{ name: 'forticare', expires: day(100) }], links: [], ha_mode: 'standalone', ha_members: [] },
    { name: 'FGT-SYN-02', ip: '10.20.0.2', via: 'direct', model: 'FortiGate-60F', metrics: { cpu: 10, mem: 30, sessions: 100 }, firmware: '7.2.10', conn: 'up', health: 'ok', findings: [], licences: [{ name: 'forticare', expires: day(200) }], links: [], ha_mode: 'standalone', ha_members: [] }],
  models: [{ model: 'FortiGate-60F', devices: 2, target: '7.2.10', versions: { '7.2.6': 1, '7.2.10': 1 } }], findings: [{ device: 'FGT-SYN-01', severity: 'medium', code: 'firmware', title: 'FortiOS behind' }], links: [], changes_open: 1 };
const CHANGES = [{ id: 'FGCH-000001', type: 'firmware-upgrade', status: 'proposed', version: '7.2.10', devices: ['FGT-SYN-01'], proposed_by: 'omar.syn', executed_here: false }];
const fmg = { status: () => FLEET.status, fleet: () => FLEET, changes: () => CHANGES };
(async () => {
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), p = u.pathname, json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (p === '/dashboards/whoami.json' || p === '/auth/whoami') return json(200, { user: 'nora.syn', role: 'admin' });
    if (p === '/auth/org') return json(200, { modules: null, updated: null });
    if (p === '/api/soc/fortimanager/fleet') return json(200, FLEET);
    if (p === '/api/soc/fortimanager/changes') return json(200, { changes: CHANGES, types: {} });
    if (p === '/api/soc/netops/estate') return json(200, E.createEstate({ fmgApi: fmg, now: () => T0 }).build());   // the engine with the REAL brand (util/brand.default.json)
    if (p.startsWith('/api/soc/ui/menu')) return json(200, { order: null, favorites: [], can_edit_order: true });
    if (p.startsWith('/api/') || p.startsWith('/auth/')) return json(404, { error: 'not in this test' });
    if (p === '/') { res.writeHead(200, { 'Content-Type': 'text/html' });   // a synthetic portal: its own nav with the Wireless view, our scripts as the installer adds them
      return res.end('<!doctype html><html><head><script src="/dashboards/vendor/zyb-org.js"></script><script src="/dashboards/vendor/zyb-early.js"></script></head><body><aside class="side"><ul class="nav"><li class="nav-group" data-en="Network">Network</li><li data-view="wireless" data-en="Wireless Networks"><span class="ico">📡</span> Wireless Networks</li><li data-view="netperf" data-en="Performance">Performance</li></ul></aside><main id="viewFocus"></main><script src="/dashboards/vendor/zyb-menu.js"></script></body></html>'); }
    const f = path.join(DASH, p.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': f.endsWith('.js') ? 'application/javascript' : f.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port;
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const page = async () => { const p = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); return p; };
  const linksOf = (p) => p.$$eval('main a[href], main [data-go]', (L) => L.filter((a) => a.offsetParent !== null).map((a) => a.getAttribute('href') || a.getAttribute('data-go')));
  try {
    // brand
    let p = await page(); await p.goto(base + '/dashboards/index.html?standalone=1').catch(() => null);
    const b = await p.evaluate(() => ({ off: window.ZYB_ORG.pages_off, f: window.zybPageFor('fortigate-fleet.html#FGT-SYN-01'), w: window.zybPageFor('wireless.html'), h: window.zybPageFor('h3c-switches.html'), c: window.zybPageFor('cisco-update.html'), n: window.zybPageFor('cisco-network.html') }));
    ok(b.off.includes('fortigate-fleet') && b.off.includes('wireless'), 'pages_off: fortigate-fleet and wireless');
    ok(b.f === 'fortigate-admin.html#FGT-SYN-01' && b.w === 'h3c-wireless.html' && b.h === 'h3c-switches.html', 'zybPageFor: ' + JSON.stringify(b));
    ok(b.c === 'h3c-switches.html' && b.n === 'h3c-switches.html', 'the Cisco switch pages (off) → H3C Switch Manager');
    await p.close();
    // the portal's Wireless view opens H3C Wireless
    p = await page(); await p.goto(base + '/'); await p.waitForFunction(() => { const li = document.querySelector('li[data-view="wireless"]'); return li && li.getAttribute('data-zyb-href'); }, null, { timeout: 10000 }).catch(() => null);
    const wh = await p.evaluate(() => { const li = document.querySelector('li[data-view="wireless"]'); return li && li.getAttribute('data-zyb-href'); });
    ok(wh === '/dashboards/h3c-wireless.html', 'portal Wireless → H3C Wireless: ' + wh);
    await p.close();
    // a bookmark to an off page lands on the page doing its job
    for (const [from, to] of [['fortigate-fleet.html', /\/fortigate-admin\.html$/], ['wireless.html', /\/h3c-wireless\.html$/]]) {
      p = await page(); await p.goto(base + '/dashboards/' + from); await p.waitForURL(to, { timeout: 10000 }).catch(() => null); ok(to.test(new URL(p.url()).pathname), 'bookmark ' + from + ' → ' + p.url()); await p.close(); }
    // Operations Command: the FortiGate tiles / firmware / attention links go to FortiGate Administration
    p = await page(); await p.goto(base + '/dashboards/ops-command.html'); await p.waitForFunction(() => document.querySelectorAll('#kp [data-go]').length > 0, null, { timeout: 20000 }).catch(() => null); await p.waitForTimeout(800);
    let L = await linksOf(p);
    ok(L.length && !L.some((h) => /fortigate-fleet\.html/.test(h)), 'Operations Command: no link to the off fleet page: ' + L.filter((h) => /fortigate/.test(h)).join(','));
    ok(L.some((h) => /^fortigate-admin\.html/.test(h)), 'Operations Command: FortiGate links open FortiGate Administration');
    const go = await p.$('#kp [data-go^="fortigate-admin.html"]'); if (go) { await go.click(); await p.waitForURL(/fortigate-admin\.html/, { timeout: 8000 }).catch(() => null); ok(/fortigate-admin\.html/.test(p.url()), 'the link works: ' + p.url()); } else ok(false, 'a FortiGate tile to click');
    await p.close();
    // Network Estate: plans, suggestions, Manage links
    p = await page(); await p.goto(base + '/dashboards/network-estate.html'); await p.waitForTimeout(2500);
    L = await linksOf(p); const html = await p.content();
    ok(!L.some((h) => /fortigate-fleet\.html/.test(h)), 'Network Estate: no link to the off fleet page: ' + L.filter((h) => /fortigate/.test(h)).join(','));
    ok(L.some((h) => /^fortigate-admin\.html/.test(h)) || /fortigate-admin\.html/.test(html), 'Network Estate: FortiGate links open FortiGate Administration');
    // the left menu: H3C Wireless and FortiGate Administration, not the two off pages
    const nav = await p.evaluate(() => (window.ZYB_NAV || []).reduce((a, x) => a.concat(x.pages.map((q) => q.h)), []));
    ok(nav.includes('h3c-wireless.html') && nav.includes('fortigate-admin.html') && !nav.includes('wireless.html') && !nav.includes('fortigate-fleet.html'), 'menu: one wireless entry (H3C), FortiGate Administration, no fleet page');
    await p.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' brand-safari-links checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
