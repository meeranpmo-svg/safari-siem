// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// SOC Overview - "Security by location" (soc-overview.html): every site the SIEM knows - its configured sites, the sites of its log
// sources, the IP address plan - on the Saudi map, coloured by state; the map shows open alerts, log sources or events in 24 h;
// an alert is placed by the log source that raised it (its site), else by an address in a site's subnet; totals and a coloured
// card per site; a site with nothing shows 0, never an invented figure; names escaped. Stubbed API, synthetic data only.
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror="window.__x=1">';
const SITES = [{ id: 'hq', name: 'Riyadh HQ (synthetic)' }, { id: 'jed', name: 'Jeddah branch (synthetic)' }, { id: 'dmm', name: 'Dammam site ' + XSS }];
const SOURCES = [
  { id: 'fw-hq', site: 'hq', state: 'receiving', events_24h: 120000 }, { id: 'dc-hq', site: 'hq', state: 'receiving', events_24h: 30000 },
  { id: 'nev-jed', site: 'jed', state: 'silent', events_24h: 500 }, { id: 'sw-jed', site: 'jed', state: 'receiving', events_24h: 1500 }];
const ALERTS = [
  { id: 'A1', severity: 4, src_id: 'fw-hq', group: {} }, { id: 'A2', severity: 3, src_id: 'dc-hq', group: {} }, { id: 'A3', severity: 2, src_id: 'fw-hq', group: {} },
  { id: 'A4', severity: 3, src_id: '', group: { src_ip: '10.30.0.7' } },   // no source site: placed by the Jeddah subnet
  { id: 'A5', severity: 2, src_id: 'unknown', group: { src_ip: '192.0.2.9' } }];   // nowhere: counted as not linked
(async () => {
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, { user: 'nora.syn', role: 'analyst' });
    if (u.pathname === '/api/soc/alerts') return json(200, { items: ALERTS });
    if (u.pathname === '/api/soc/onboard/sources') return json(200, { sources: SOURCES, sites: SITES });
    if (u.pathname === '/api/itam/ipam') return json(200, { subnets: [{ cidr: '10.30.0.0/24', site: 'Jeddah branch (synthetic)' }] });
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    const f = path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + srv.address().port + '/soc-overview.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  const wait = (p, fn) => p.waitForFunction(fn, null, { timeout: 20000 }).then(() => true, () => false);
  try {
    const p = await browser.newPage({ viewport: { width: 1500, height: 1100 } }); p.on('pageerror', (e) => errs.push(e.message));
    await p.goto(url);
    ok(await wait(p, () => document.querySelectorAll('#ksa .zksa-pt').length === 3), 'every site on the map, also one with nothing');
    const st = await p.$eval('#mstat', (e) => e.innerText.replace(/\s+/g, ' '));
    ok(/1 critical open/.test(st) && /2 high open/.test(st) && /3 \/ 4 log sources receiving · 1 silent/.test(st) && /152,000 events in 24 h/.test(st), 'totals: critical, high, sources receiving / silent, events: ' + st);
    const hq = await p.$eval('.so-site2[data-site^="Riyadh"]', (e) => e.innerText.replace(/\s+/g, ' '));
    ok(/^Riyadh HQ \(synthetic\) 3 /.test(hq) && /1 critical/.test(hq) && /1 high/.test(hq) && /1 medium/.test(hq) && /2\/2 receiving/.test(hq) && /150,000 events 24 h/.test(hq), 'Riyadh: alerts placed by their log source, by severity: ' + hq);
    const jed = await p.$eval('.so-site2[data-site^="Jeddah"]', (e) => e.innerText.replace(/\s+/g, ' '));
    ok(/Jeddah branch \(synthetic\) 1 /.test(jed) && /1 high/.test(jed) && /1 silent/.test(jed) && /1\/2 receiving/.test(jed), 'Jeddah: an alert placed by its address in the subnet; a silent source shown: ' + jed);
    const dm = await p.$eval('.so-site2[data-site^="Dammam"]', (e) => e.innerText.replace(/\s+/g, ' '));
    ok(/ 0 /.test(dm + ' ') && /no open alert/.test(dm) && /no log source/.test(dm), 'Dammam: nothing there - 0, said plainly: ' + dm);
    ok(/1 open alert\(s\) are not linked to a site/.test(await p.textContent('#mapn')), 'an alert with no site: counted, not dropped');
    ok(await p.$eval('.so-site2[data-site^="Riyadh"]', (e) => getComputedStyle(e).borderLeftColor) === 'rgb(255, 92, 108)', 'Riyadh coloured critical');
    // log sources and events
    await p.click('[data-mm="sources"]'); ok(await wait(p, () => /bubble = log sources/.test(document.getElementById('mapsub').textContent)), 'map: log sources');
    ok(await p.$eval('.so-site2[data-site^="Jeddah"]', (e) => getComputedStyle(e).borderLeftColor) === 'rgb(255, 176, 32)' && await p.$eval('.so-site2[data-site^="Riyadh"]', (e) => getComputedStyle(e).borderLeftColor) === 'rgb(47, 212, 122)', 'sources: a silent one amber, all receiving green');
    await p.click('[data-mm="events"]'); ok(await wait(p, () => /bubble = events in 24 h/.test(document.getElementById('mapsub').textContent)), 'map: events in 24 h');
    ok(/^Riyadh HQ \(synthetic\) 150,000/.test(await p.$eval('#bysite .so-site2', (e) => e.innerText.replace(/\s+/g, ' '))), 'sites ranked by what the map shows');
    ok(!(await p.evaluate(() => window.__x)) && /<img/.test(await p.textContent('#bysite')), 'a site name stays text');
    const ph = await browser.newPage({ viewport: { width: 390, height: 900 } }); await ph.goto(url); await wait(ph, () => document.querySelectorAll('#ksa .zksa-pt').length === 3);
    ok(await ph.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), 'phone width: no sideways scroll'); await ph.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
