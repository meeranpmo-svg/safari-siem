// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Browser test for the "Infrastructure health by device type" panel on server-availability.html (GET /api/soc/netops/health/types,
// engine/netops/synthetic-routes.js healthByType): one row per type with total / up / down / unknown / not monitored and the names of
// what is down; a type with none in the inventory shows 0, not an invented number; the engine without the route says so; the rest
// of the page still works; values escaped. API answers are SYNTHETIC.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node server-availability-health.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const AV = { summary: { total: 1, online: 1, offline: 0, unknown: 0, reboot_overdue: 0, spof: 0, no_dr: 0, degraded: 0, longest_offline_s: 0, siem_receiving: 1, siem_not: 1 },
  items: [{ id: 'h1', name: 'syn-app-01', ip: '10.0.0.1', site: 'Riyadh', status: 'online', duration_s: 3600, flags: [], availability: { d1: 100, d7: 99.9, d30: 99.8 }, group: null, siem: { state: 'receiving', last_log: Date.now() - 5 * 60000, events_24h: 1520, source: { id: 'win-syn-app-01', kind: 'windows' } } },
    { id: 'h2', name: 'syn-dc01', ip: '10.0.0.10', site: 'Riyadh', status: 'offline', duration_s: 60, flags: ['single-server', 'no-siem-logs'], availability: { d1: 90, d7: 99, d30: 99.5 }, group: null, siem: { state: 'none', why: 'no log from this server in 30 days and no log source set up for it <b>x</b>' } }], groups: [], settings: { reboot_max_days: 30, subnets: [] }, scanner: { interval_s: 60 } };
const TYPES = { types: [{ type: 'servers', label: 'Servers', total: 40, up: 38, down: 1, unknown: 1, unmonitored: 0, down_items: [{ name: 'syn-erp-02', ip: '10.0.0.9' }] },
  { type: 'domain_controllers', label: 'Domain controllers', total: 4, up: 4, down: 0, unknown: 0, unmonitored: 0, down_items: [] },
  { type: 'wlcs', label: 'Wireless LAN controllers', total: 0, up: 0, down: 0, unknown: 0, unmonitored: 0, down_items: [] },
  { type: 'fc_switches', label: 'FC switches', total: 2, up: 1, down: 1, unknown: 0, unmonitored: 0, down_items: [{ name: '<i>SYN-FC-B</i>', ip: '10.0.7.2', why: 'snmp: timeout' }] }], note: 'SYNTHETIC note' };
let MODE = 'ok';
(async () => {
  let AVN = 0, AVHOLD = false; const HELD = [];
  const srv = http.createServer((q, r) => {
    const u = q.url.split('?')[0], j = (c, o) => { r.writeHead(c, { 'Content-Type': 'application/json' }); r.end(JSON.stringify(o)); };
    if (u === '/dashboards/whoami.json') return j(200, { user: 'syn.viewer', role: 'viewer' });
    if (u === '/api/soc/netops/avail') { AVN++; if (AVHOLD) { HELD.push(() => j(200, AV)); return; } return j(200, AV); }
    const hm = /^\/api\/soc\/netops\/avail\/hosts\/([^/]+)$/.exec(u); if (hm) { const h = AV.items.find((x) => x.id === decodeURIComponent(hm[1])); return h ? j(200, { host: h, events: [], group: null }) : j(404, { error: 'not found' }); }
    if (u === '/api/soc/netops/health/types') return MODE === 'ok' ? j(200, TYPES) : MODE === 'missing' ? j(404, { error: 'not found' }) : j(503, { error: 'network operations are not running in the SIEM engine' });
    if (u.startsWith('/api/')) return j(404, { error: 'not in this test' });
    const f = path.join(DASH, u.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { r.writeHead(403); return r.end(); }
    fs.readFile(f, (e, d) => { if (e) { r.writeHead(404); return r.end(); } r.writeHead(200, { 'Content-Type': u.endsWith('.js') ? 'application/javascript' : u.endsWith('.css') ? 'text/css' : 'text/html' }); r.end(d); });
  });
  await new Promise((res) => srv.listen(0, '127.0.0.1', res));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1500, height: 950 } }); p.on('pageerror', (e) => errs.push(e.message)); p.on('dialog', (d) => { errs.push('dialog ' + d.message()); d.dismiss(); }); await p.goto(base + 'server-availability.html?standalone=1'); return p; };
  const txt = (p, sel) => p.evaluate((s) => (document.querySelector(s) || {}).textContent || '', sel);
  try {
    // performance: one availability read at a time - while one is unanswered the 30 s refresh does not start another
    { const pc = await browser.newPage(); pc.on('pageerror', (e) => errs.push(e.message)); await pc.clock.install(); await pc.addInitScript(() => { window.__av = 0; const o = XMLHttpRequest.prototype.open; XMLHttpRequest.prototype.open = function (m, u) { if (u === '/api/soc/netops/avail') window.__av++; return o.apply(this, arguments); }; });
      const AVP = () => pc.evaluate(() => window.__av);
      await pc.goto(base + 'server-availability.html?standalone=1'); await pc.waitForSelector('#srv table, #srv .err, #srv tr', { timeout: 15000 }).catch(() => null);
      await pc.waitForTimeout(500); const n0 = await AVP(); AVHOLD = true;
      await pc.clock.runFor(31000); await pc.waitForTimeout(500); const n1 = await AVP();
      await pc.clock.runFor(95000); await pc.waitForTimeout(500); const n2 = await AVP();
      ok(n1 - n0 === 1 && n2 === n1, 'no overlapping refresh: one read while the previous is unanswered (' + n0 + ' → ' + n1 + ' → ' + n2 + ')');
      AVHOLD = false; HELD.splice(0).forEach((f) => f()); await pc.close(); }
    let p = await open(); await p.waitForSelector('#hbt-b tr[data-type]');
    const rows = await p.$$eval('#hbt-b tr[data-type]', (l) => l.map((r) => [...r.cells].slice(0, 6).map((c, i) => (i ? c.textContent : c.querySelector('b').textContent).trim()).join('|')));
    ok(JSON.stringify(rows) === JSON.stringify(['Servers|40|38|1|1|0', 'Domain controllers|4|4|0|0|0', 'Wireless LAN controllers|0|0|0|0|0', 'FC switches|2|1|1|0|0']), 'one row per type: ' + JSON.stringify(rows));
    const fc = await txt(p, '#hbt-b tr[data-type="fc_switches"]');
    ok(/<i>SYN-FC-B<\/i>/.test(fc) && !(await p.$('#hbt-b i')), 'what is down, named and escaped');
    ok(/syn-erp-02/.test(await txt(p, '#hbt-b tr[data-type="servers"]')), 'down server named');
    ok(await p.$eval('#hbt-b tr[data-type="fc_switches"] td:last-child .pill.bad', (e) => /snmp: timeout/.test(e.title)), 'why it is down on hover');
    ok(/SYNTHETIC note/.test(await txt(p, '#hbt-b')), 'where the numbers come from');
    await p.waitForSelector('#srv tr[data-k]'); ok(/syn-app-01/.test(await txt(p, '#srv')), 'the server list still works');
    // clickable: a device-type row shows those in the list (a count shows that status), a tile filters the list, the chip clears it
    const rowsShown = () => p.$$eval('#srv tr[data-k]', (l) => l.map((r) => r.cells[0].textContent.trim()));
    await p.click('#hbt-b tr[data-type="domain_controllers"] td:first-child'); ok(JSON.stringify(await rowsShown()) === '["syn-dc01"]' && /Domain controllers/.test(await txt(p, '#fchip')), 'a device-type row shows those servers, the chip says so');
    await p.click('#fclr'); ok((await rowsShown()).length === 2 && await p.$eval('#fchip', (e) => e.hidden), 'show all clears it');
    await p.click('#hbt-b tr[data-type="servers"] td[data-st="up"]'); ok(JSON.stringify(await rowsShown()) === '["syn-app-01"]', 'a count shows that status');
    await p.click('#kpi .t[data-f="single-server"]'); ok(JSON.stringify(await rowsShown()) === '["syn-dc01"]' && /Single point of failure/.test(await txt(p, '#fchip')), 'a tile filters the list and says so');
    // SIEM: connected or not, per server; a tile and a filter for it
    await p.click('#fclr');
    const sc = await p.$$eval('#srv tr[data-k]', (l) => l.map((r) => r.cells[0].textContent.trim() + '|' + r.cells[9].textContent.replace(/\s+/g, ' ').trim()));
    ok(sc.some((x) => /^syn-app-01\|● Connected 5 min ago · 1,520 in 24 h$/.test(x)) && sc.some((x) => /^syn-dc01\|● Not connected$/.test(x)), 'SIEM column: connected with the last log and the count, or not connected: ' + JSON.stringify(sc));
    ok(/^SIEM$/.test(await p.$eval('#srv thead th:nth-child(10)', (e) => e.textContent)), 'the SIEM column header');
    ok(!(await p.$('#srv [data-a="siem"]')), 'a viewer is not offered Connect');
    ok(/Connected to SIEM\s*1\s*1 not sending logs/.test(await txt(p, '#kpi')), 'the tile counts');
    await p.click('#kpi .t[data-f="no-siem-logs"]'); ok(JSON.stringify(await rowsShown()) === '["syn-dc01"]' && /Not sending logs to the SIEM/.test(await txt(p, '#fchip')), 'the tile shows the servers not sending logs');
    await p.selectOption('#ffl', 'siem-receiving'); await p.dispatchEvent('#ffl', 'change'); ok(JSON.stringify(await rowsShown()) === '["syn-app-01"]', 'filter: connected to the SIEM');
    await p.click('#fclr'); await p.click('#srv tr[data-k="h2"] [data-a="det"]'); ok(await p.waitForFunction(() => /no log from this server in 30 days/.test(document.body.innerText)).then(() => true, () => false) && !(await p.$('.zd b, #zd b')), 'Details: the SIEM state and why, escaped');
    await p.keyboard.press('Escape');
    ok(await p.$eval('#hbt-b tr[data-type="wlcs"]', (e) => /open/.test(e.textContent)), 'network devices open their own page');
    await Promise.all([p.waitForURL(/storage\.html/), p.click('#hbt-b tr[data-type="fc_switches"] td:first-child')]); ok(/storage\.html/.test(p.url()), 'FC switches open Storage');
    await p.close();
    MODE = 'missing'; p = await open(); await p.waitForFunction(() => /not installed in the SIEM engine yet/.test((document.getElementById('hbt-b') || {}).textContent || ''));
    ok(!(await p.$('#hbt-b table')), 'engine without the route: says so, no table'); await p.close();
    MODE = 'down'; p = await open(); await p.waitForFunction(() => /not available from the SIEM engine/.test((document.getElementById('hbt-b') || {}).textContent || ''));
    ok(/network operations are not running/.test(await txt(p, '#hbt-b')), 'engine error: shows its reason'); await p.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' + bad + ' of ' : 'OK ') + n + ' checks');
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
