// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Browser test for Unified Patch Management (ui/patch-management.html) against the REAL ITAM engine (patch-hub.js via duty.js)
// with a STUBBED SIEM patch feed and SYNTHETIC assets / devices: every chart draws (a Chart.js instance on each visible canvas:
// a compliance ring per class, status by class, days behind, velocity with its forecast band, a donut per platform, the
// end-of-life timeline), the heat map, KPI tiles, ring / bar / heat-map clicks filter the asset table, the wireless class with the
// "parser not yet verified" note, the FortiGate certificate case ("Re-pin certificate"), brand-aware links (never a page the
// organisation switched off), per-source coverage; an administrator sets a baseline and the firewall becomes current; an operator
// requests an exception, the requester cannot approve it, a different administrator approves it; a viewer has no actions; a
// hostile asset and device name stays text; phone width has no sideways scroll; the menu entry and the installer.
// Run: node tools/brand/apply-brand.js --all-modules && (cd tests/ui && PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node patch-management.test.js); node tools/brand/apply-brand.js
const http = require('http'), fs = require('fs'), path = require('path');
const ITAM = path.join(__dirname, '..', '..', 'backend', 'itam'), DASH = path.join(__dirname, '..', '..', 'ui');
const H = require(path.join(ITAM, 'tests', 'helpers'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror="window.__xss=1">';
const D = 86400000, NOW = Date.now(), day = (k) => new Date(NOW - k * D).toISOString().slice(0, 10);
// the SIEM's patch feed (GET /api/soc/netops/patch-feed) - SYNTHETIC devices
const FEED = { at: new Date(NOW).toISOString(),
  switches: { state: 'live', items: [
    { id: 'sw-core', name: 'CORE-SW1', ip: '10.9.1.2', site: 'Head Office', model: 'S5130S-28S-EI', version: '7.1.070, Release 6343P03', release: 'R6343P03', target: 'R6343P05', behind: true, can_read: true, plan: { id: 'H3FW-000002', status: 'approved', target: 'R6343P05' } },
    { id: 'sw-acc', name: 'ACC-SW2', ip: '10.9.1.3', site: 'Head Office', model: 'S5130S-28S-EI', version: '7.1.070, Release 6343P05', release: 'R6343P05', target: 'R6343P05', behind: false, can_read: true },
    { id: 'sw-prj', name: 'SITE-SW7', ip: '10.9.7.2', site: 'Project sites', model: 'S5120V3-28P', version: '7.1.070, Release 6329', release: 'R6329', target: 'R6343P05', behind: true, can_read: true }] },
  fortigates: { state: 'live', items: [
    { id: 'FG1', name: 'FGT-HQ' + XSS, model: 'FortiGate-200F', firmware: '7.2.8', via: 'fortimanager', conn: 'up', site: 'Head Office', ip: '10.9.0.1', target: '7.2.10', offered_branch: '7.2.11', licences: [{ name: 'antivirus', expires: day(4) }], error: '', cert_error: false, plan: null },
    { id: 'direct:FGT-BR2', name: 'FGT-BR2', model: '', firmware: '', via: 'direct', conn: 'down', site: 'Project sites', ip: 'br2.example.invalid', licences: [], error: 'device certificate does not match the pinned fingerprint', cert_error: true },
    { id: 'lan:fw-dc', name: 'FGT-DC', model: 'FortiGate-60F', firmware: 'v7.4.4', via: 'lan', conn: 'up', site: 'Data Centre', ip: '10.9.2.1', licences: [], error: '' }],
    advisories: { connected: false, why: 'FortiGuard PSIRT advisory feed not connected - the target per model and the administrator\'s baseline / minimum per FortiOS train stand in' } },
  wireless: { state: 'live', verified: false, note: 'Versions are parsed by key names - the parser is not yet verified against a real WX2880X.',
    controllers: [{ id: 'wx-syn', name: 'WX2880X-SYN', ip: '10.9.3.2', site: 'Head Office', ssh: true, hostkey: true, model: 'WX2880X', version: 'R5447P03', parsed: true, note: '', error: '' }],
    aps: [{ name: 'AP-01', controller: 'wx-syn', model: 'WA6320', state: 'up', version: 'R2448P02' }, { name: 'AP-02', controller: 'wx-syn', model: 'WA6320', state: 'up', version: 'R2448P01' }],
    ap_versions: { parsed: true, rows: 2, note: '' } } };
(async () => {
  const e = await H.startApp({ noAi: true });
  for (const a of [
    { id: 'a-win1', name: 'WIN-APP01', type: 'server', os: 'Windows Server 2019', criticality: 'critical', environment: 'production', site: 'Data Centre' },
    { id: 'a-sol', name: 'SOL-DB01', type: 'server', os: 'Oracle Solaris 11.4', environment: 'production', site: 'Data Centre' },
    { id: 'a-pc1', name: 'FIN-PC-07' + XSS, type: 'laptop', os: 'Windows 11 Pro', site: 'Head Office' },
    { id: 'a-pc3', name: 'OLD-PC-01', type: 'desktop', os: 'Windows 7 Professional', site: 'Head Office' },
    { id: 'a-fw2', name: 'FW-BR3', type: 'firewall', vendor: 'Fortinet', model: 'FortiGate 60F', firmware: '7.4.5', site: 'Project sites' },
    { id: 'a-cis', name: 'CIS-SW1', type: 'switch', vendor: 'Cisco', os: 'IOS-XE 17.6.4', site: 'Head Office' },
  ]) e.app.store.collection('assets').put(Object.assign({ status: 'in_use' }, a));
  // the platform's own history (SYNTHETIC): 20 daily snapshots so the velocity has a forecast, and when two assets fell behind
  for (let k = 20; k >= 1; k--) e.app.store.collection('patch_hub_snaps').put({ id: day(k), at: new Date(NOW - k * D).toISOString(), all: { pct: 30 + (20 - k) * 1.5, current: 4 + (20 - k) },
    classes: { network: { pct: 20 + (20 - k) * 2, current: 1 }, firewall: { pct: 10, current: 0 } } });
  e.app.store.collection('patch_seen').put({ id: 'siem:h3c:sw-prj', behind_since: new Date(NOW - 75 * D).toISOString(), fix_since: new Date(NOW - 60 * D).toISOString(), fix_version: 'R6343P05' });
  e.app.store.collection('patch_seen').put({ id: 'asset:a-win1', behind_since: new Date(NOW - 12 * D).toISOString() });
  let FAIL_SIEM = false;
  require(path.join(ITAM, 'engine/duty')).registerDuty(e.app.srv, e.app, { noTimer: true, usHosts: () => [], patchFeedMs: 0, patchPagesOff: ['cisco-update', 'cisco-network'],
    patchSiem: async () => (FAIL_SIEM ? Promise.reject(new Error('connect ECONNREFUSED')) : { status: 200, json: FEED }),
    usEc: () => ({ computers: [{ name: 'WIN-APP01', asset_id: 'a-win1', missing: 6, critical: 2, installed: 90, last_contact: NOW - D }], patches: [] }) });
  e.app.addons.manageengine = { computers: () => ({ computers: [{ name: 'FIN-PC-07', asset_id: 'a-pc1', missing: 3, critical: 1, last_contact: NOW - D }] }) };
  let WHO = { user: 'nora.syn', role: 'operator' };
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname.startsWith('/api/itam/')) {
      const h = Object.assign({}, req.headers, { 'x-sentra-proxy-secret': H.SECRET, 'x-auth-user': WHO.user, 'x-auth-role': WHO.role });
      const up = http.request({ host: '127.0.0.1', port: e.port, method: req.method, path: req.url, headers: h }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
      req.pipe(up); return;
    }
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    const f = path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/patch-management.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  const wait = (p, fn, arg) => p.waitForFunction(fn, arg, { timeout: 15000 }).then(() => true, () => false);
  const rows = (p) => p.$$eval('#items tbody tr', (l) => l.length);
  const row = (p, name) => p.evaluate((nm) => { const r = [...document.querySelectorAll('#items tbody tr')].find((tr) => tr.querySelector('td:nth-child(2) b').textContent.startsWith(nm)); return r ? r.textContent : null; }, name);
  // click the centre of one bar / slice of a chart (Chart.js element geometry)
  const clickChart = (p, id, ds, idx) => p.evaluate(([cid, d, i]) => { const c = document.getElementById(cid); c.scrollIntoView({ block: 'center' }); const ch = window.Chart.getChart(c), el = ch.getDatasetMeta(d).data[i], r = c.getBoundingClientRect(), pos = el.getCenterPoint ? el.getCenterPoint() : el;
    return { x: r.left + pos.x, y: r.top + pos.y }; }, [id, ds, idx]).then((pt) => p.mouse.click(pt.x, pt.y));
  try {
    const p = await browser.newPage({ viewport: { width: 1500, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message));
    await p.goto(url); ok(await wait(p, () => !document.getElementById('main').hidden && document.querySelectorAll('#items tbody tr').length > 10), 'opens with the register assets and the SIEM devices');
    const total = await rows(p);
    ok((await p.$$('#kpis .kpi')).length === 8, 'eight KPI tiles');
    // every chart draws: one Chart.js instance on every visible canvas
    const charts = await p.evaluate(() => { const cs = [...document.querySelectorAll('canvas')].filter((c) => !c.hidden); return { visible: cs.length, drawn: cs.filter((c) => window.Chart.getChart(c)).length, ids: cs.filter((c) => !window.Chart.getChart(c)).map((c) => c.id) }; });
    ok(charts.visible >= 14 && charts.drawn === charts.visible, 'a Chart per canvas (' + charts.drawn + '/' + charts.visible + ', missing ' + charts.ids.join(',') + ')');
    for (const id of ['c-stack', 'c-age', 'c-vel', 'c-eol', 'ring-network', 'ring-wireless', 'ring-firewall', 'ring-server', 'ring-desktop', 'dn-0'])
      ok(await p.evaluate((x) => !!window.Chart.getChart(document.getElementById(x)), id), id + ' draws');
    ok(await p.evaluate(() => window.Chart.getChart(document.getElementById('c-vel')).data.datasets.some((d) => d.label === 'Band (95 %)' && d.fill === '-1')), 'the velocity has its forecast band');
    ok(/needs 14 days/.test(await p.evaluate(() => { const s = document.getElementById('vc'); s.value = 'database'; s.dispatchEvent(new Event('change')); return document.querySelector('#c-vel').parentNode.textContent; })), 'a class without 14 days of history: no forecast, says why');
    await p.selectOption('#vc', 'all');
    // the tiles, the heat map, the sources
    const tiles = await p.textContent('#tiles'); ok(/Wireless \(controllers & APs\)/.test(tiles) && /Firewalls/.test(tiles) && /Switches & routers/.test(tiles), 'a tile per class, wireless included');
    ok(await p.$('#tiles a[href="h3c-wireless.html"]') && await p.$('#tiles a[href="h3c-switches.html"]') && await p.$('#tiles a[href="fortigate-admin.html"]'), 'each class links to its vendor page');
    ok(!(await p.$('main a[href*="cisco-update"]')), 'never a link to a page the organisation switched off (Cisco Update Manager)');
    ok(/lifecycle\.html/.test(await p.evaluate(() => [...document.querySelectorAll('#items tr')].find((tr) => /CIS-SW1/.test(tr.textContent)).querySelector('a').getAttribute('href'))), 'the Cisco switch links to End of life instead');
    ok(/R6343P03 is behind the target R6343P05/.test(await row(p, 'CORE-SW1')) && /H3FW-000002/.test(await row(p, 'CORE-SW1')), 'an H3C switch: behind its target, with its upgrade plan');
    ok(/not measured/.test(await row(p, 'FGT-BR2')) && /Re-pin certificate/.test(await row(p, 'FGT-BR2')), 'the FortiGate certificate case: not measured - Re-pin certificate');
    ok(/antivirus expired/.test(await row(p, 'FGT-HQ')), 'FortiGuard licence expiry');
    ok(/parser not yet verified/.test(await row(p, 'AP-02')) && /not yet verified against a real WX2880X/.test(await p.textContent('#feed')), 'wireless: the parser is said to be unverified');
    ok(/advisory feed not connected/.test(await p.textContent('#feed')), 'the PSIRT feed is said to be not connected');
    ok(/75 d/.test(await row(p, 'SITE-SW7')) && /fix known 60 d/.test(await row(p, 'SITE-SW7')), 'days behind and days a fix is known');
    const src = await p.textContent('#srcs'); ok(/H3C Switch Manager \(SIEM\)/.test(src) && /FortiGate fleet \(SIEM\)/.test(src) && /H3C Wireless \(SIEM\)/.test(src) && /Vulnerability scanner/.test(src), 'per-source coverage');
    ok((await p.$$('#heat td.h')).length >= 5, 'the heat map has its cells');
    // filters: KPI, ring chip, heat-map cell, stacked bar, histogram, search, clear
    await p.click('[data-kf="eol"]'); ok(await wait(p, () => document.querySelectorAll('#items tbody tr').length === 1), 'KPI tile filters to end of life');
    await p.click('[data-clr="*"]'); ok(await wait(p, (t) => document.querySelectorAll('#items tbody tr').length === t, total), 'clear all');
    await p.click('[data-cf="wireless"][data-sf="not_measured"]'); ok(await wait(p, () => { const r = [...document.querySelectorAll('#items tbody tr')]; return r.length === 3 && r.every((x) => /Wireless/.test(x.textContent) && /not measured/.test(x.textContent)); }), 'a class tile chip filters class + status (wireless with no baseline yet: not measured)');
    await p.click('[data-hs="Project sites"][data-hc="network"]'); ok(await wait(p, () => { const r = [...document.querySelectorAll('#items tbody tr')]; return r.length === 1 && /SITE-SW7/.test(r[0].textContent); }), 'a heat-map cell filters site + class');
    await p.click('[data-clr="*"]');
    const netIdx = await p.evaluate(() => window.Chart.getChart(document.getElementById('c-stack')).data.labels.indexOf('Switches & routers'));
    await clickChart(p, 'c-stack', 1, netIdx); ok(await wait(p, () => document.getElementById('fc').value === 'network' && document.getElementById('fs').value === 'behind'), 'a bar of the stacked chart filters class + status');
    ok(await wait(p, () => [...document.querySelectorAll('#items tbody tr')].every((tr) => /behind/.test(tr.textContent))), 'only those assets');
    await p.click('[data-clr="*"]');
    await clickChart(p, 'c-age', 0, 2); ok(await wait(p, () => { const r = [...document.querySelectorAll('#items tbody tr')]; return r.length === 1 && /SITE-SW7/.test(r[0].textContent); }), 'a histogram bar filters by days behind');
    await p.click('[data-clr="*"]');
    await p.selectOption('#fc', 'desktop'); ok(await wait(p, () => document.querySelectorAll('#items tbody tr').length === 2), 'class filter');
    await p.selectOption('#fc', ''); await p.fill('#q', 'fw-br3'); ok(await wait(p, () => document.querySelectorAll('#items tbody tr').length === 1), 'search');
    await p.fill('#q', ''); await p.waitForTimeout(300);
    ok(!(await p.evaluate(() => window.__xss)) && /<img src=x/.test(await p.textContent('#items')), 'a hostile asset or device name stays text');
    ok(!(await p.$('#psave')) && /Administrators set the policy/.test(await p.textContent('#pol')), 'an operator does not set the policy');
    ok(/advisor is off/.test(await p.textContent('#ask')), 'the advisor says why it is off');
    // operator: exception for the Solaris server
    await p.click('[data-exc="asset:a-sol"]');
    await p.fill('#xr', 'core insurance vendor has not certified the patch (synthetic)'); await p.fill('#xc', 'isolated VLAN, no internet access'); await p.click('#dok');
    ok(await wait(p, () => /PX-00001/.test(document.getElementById('exc').textContent) && /pending/.test(document.getElementById('exc').textContent)), 'exception requested, pending');
    WHO = { user: 'nora.syn', role: 'admin' }; await p.goto(url); await wait(p, () => !document.getElementById('main').hidden);
    ok(!(await p.$('[data-dec="approved"]')) && /another person decides/.test(await p.textContent('#exc')), 'the requester cannot approve');
    WHO = { user: 'adam.syn', role: 'admin' }; await p.goto(url); await wait(p, () => document.getElementById('psave'));
    ok(/7\.4\.5 ×1/.test(await p.textContent('#pol')) && /fortigate 7\.4/.test(await p.textContent('#pol')) && /h3c wx2880x/.test(await p.textContent('#pol')), 'the versions running per platform and FortiOS train; wireless rows');
    await p.evaluate(() => { const tr = [...document.querySelectorAll('#bl tr[data-bl]')].find((x) => x.querySelector('[data-f="platform"]').value === 'fortigate 7.4'); tr.querySelector('[data-f="target"]').value = '7.4.5'; });
    await p.click('#psave');
    ok(await wait(p, () => { const r = [...document.querySelectorAll('#items tbody tr')].find((tr) => /FW-BR3/.test(tr.textContent)); return r && /current/.test(r.textContent) && /meets the baseline 7\.4\.5 for fortigate 7\.4/.test(r.textContent); }), 'the firewall meets its train baseline');
    await p.click('[data-dec="approved"]'); await p.fill('#xm', 'until the vendor certifies'); await p.click('#dok');
    ok(await wait(p, () => /active until/.test(document.getElementById('exc').textContent)), 'approved by a different person');
    ok(/excepted/.test(await row(p, 'SOL-DB01')), 'the asset shows as excepted');
    const au = e.app.store.auditTail(50).map((a) => a.action); ok(['patching.policy', 'patching.exception.request', 'patching.exception.approved'].every((k) => au.includes(k)), 'audited');
    // viewer
    WHO = { user: 'vera.syn', role: 'viewer' }; await p.goto(url); await wait(p, () => !document.getElementById('main').hidden);
    ok(!(await p.$('[data-exc]')) && !(await p.$('[data-rev]')) && !(await p.$('#psave')) && !(await p.$('#ago')), 'a viewer has no actions');
    // the SIEM down: those devices not measured, said once in the banner
    FAIL_SIEM = true;
    await p.click('#refresh'); ok(await wait(p, () => /SIEM patch feed: unavailable/.test(document.getElementById('feed').textContent)), 'the SIEM unavailable is said');
    ok(/not measured/.test(await row(p, 'FW-BR3')), 'a FortiGate in the register is not measured while the SIEM does not answer');
    FAIL_SIEM = false;
    const ph = await browser.newPage({ viewport: { width: 390, height: 900 } }); ph.on('pageerror', (x) => errs.push(x.message)); await ph.goto(url); await wait(ph, () => !document.getElementById('main').hidden);
    ok(await ph.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), 'phone width: no sideways scroll'); await ph.close();
    const nav = fs.readFileSync(path.join(DASH, 'vendor', 'zyb-nav.js'), 'utf8');
    ok(/"h": "patch-management.html"/.test(nav) && / patch-management\.html /.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(!/\son[a-z]+=/i.test(fs.readFileSync(path.join(DASH, 'patch-management.html'), 'utf8').replace(/<!--[\s\S]*?-->/g, '')), 'no inline event handler');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); await e.close(); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n);
  process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
