// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// H3C Wireless as the ONE place for the wireless: the REAL engines (netops routes, h3c-wlan.js, net-onboard.js, the NCM backup) over
// the SIMULATED WX controller (backend/siem/tests/h3c-wlan-fixtures.js, SYNTHETIC; one AP renamed to a hostile name) behind a stub
// server; Unified Patch Management stubbed (synthetic baselines). Checked: the Controllers card (state, CPU / memory "not read" until
// read, software against the baseline, APs up, clients, backup, change account, changes off, where it syncs), "+ Add controller"
// (the assistant for a WX), Maintain (Sync now, Test, Back up now, the manual firmware plan, Set the change account / Switch changes
// on → the Settings forms), the Access points table worst first with group / model / state / controller filters and the AP box on
// click, a viewer's read-only view, hostile text stays text, no page error.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node h3c-wireless-overview.test.js
const http = require('http'), fs = require('fs'), os = require('os'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), SIEM = path.resolve(__dirname, '../../backend/siem');
const { createState } = require(path.join(SIEM, 'engine/soc/state')), routes = require(path.join(SIEM, 'engine/netops/routes')), WL = require(path.join(SIEM, 'engine/netops/h3c-wlan')), NO = require(path.join(SIEM, 'engine/netops/net-onboard'));
const { fakeWx } = require(path.join(SIEM, 'tests/h3c-wlan-fixtures')), { fakeApi } = require(path.join(SIEM, 'tests/soc-fakes'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const HOSTILE = 'AP-<b>x</b><img/src=x/onerror=window.PWN=1>';
(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wlanov-ui-')), secrets = path.join(dir, 'secrets.json'); fs.writeFileSync(secrets, '{}', { mode: 0o600 });
  const state = await createState({ dir: path.join(dir, 'state') }), config = { netops: { enabled: false, platform_ip: '10.0.0.50' }, state_dir: path.join(dir, 'state') };
  Object.defineProperty(config, 'secrets', { value: { netops: {} }, enumerable: false, writable: true }); Object.defineProperty(config, '_paths', { value: { secrets }, enumerable: false });
  const wx = fakeWx(); wx.aps[5][0] = HOSTILE; wx.radios.forEach((r) => { if (r[0] === 'AP-06') r[0] = HOSTILE; });
  wx.S.override['display current-configuration'] = '#\n sysname WX2880X-SYN\n#\nreturn';
  const log = { info() {}, warn() {}, error() {}, every() {} }, poller = { snapshot: () => null, snapshots: () => ({}), stats: () => ({}), forget() {}, start() {}, pollDevice: async () => ({}) };
  const N = routes.createNetops({ state, config, log, poller, cliRunner: wx.fn }), api = fakeApi({ realRanks: true }), deps = { state, config, log, netops: N, noTimers: true, netProbe: async () => ({ ok: true, ms: 3 }) };
  routes.register(api, deps); WL.register(api, deps); NO.register(api, deps);
  N.inventory.put({ id: 'wx-syn', name: 'WX2880X-SYN', vendor: 'h3c-comware', ip: '10.20.30.2', site: 'HQ (synthetic)', role: 'wlc' }, 'admin');
  N.inventory.setCredentials('wx-syn', { ssh: { username: 'zyb-ro', password: 'Read-only-1' } }, 'admin'); await N.cli.fetchHostKey('wx-syn'); N.cli.trustHostKey('wx-syn', 'SHA256:wx2880x', 'admin');
  await api.call('POST', '/api/soc/netops/h3c-wlan/controllers/wx-syn/read', { role: 'operator', user: 'omar.syn' });
  const PATCH = { items: [{ class: 'wireless', kind: 'wlc', name: 'WX2880X-SYN', status: 'current' }, { class: 'wireless', kind: 'ap', name: 'AP-05', status: 'behind', fix_version: 'E2480P01' }] };
  let WHO = { user: 'admin.syn', role: 'admin' };
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/itam/patching') return json(200, PATCH);
    if (u.pathname.startsWith('/api/soc/')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', async () => { const r = await api.call(req.method, u.pathname + u.search, { role: WHO.role, user: WHO.user, body: b ? JSON.parse(b) : undefined }); json(r.status, r.body); }); return; }
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/h3c-wireless.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1600, height: 1100 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept());
    await p.goto(base); await p.waitForSelector('#main:not([hidden]) #cto table', { timeout: 15000 }); await p.waitForTimeout(500); return p; };
  const toast = (p, re) => p.waitForFunction((s) => [...document.querySelectorAll('.toast')].some((t) => new RegExp(s).test(t.textContent)), re.source, { timeout: 10000 }).then(() => true, () => false);
  const aps = (p) => p.$$eval('#aps tbody tr', (L) => L.map((r) => r.getAttribute('data-ap')));
  try {
    let p = await open();
    const ct = (await p.textContent('#cto')).replace(/\s+/g, ' ');
    ok(/WX2880X-SYN/.test(ct) && /not read · not read/.test(ct) && /R5447P03/.test(ct) && /on baseline/.test(ct) && /\d \/ 6/.test(ct) && /not set/.test(ct) && /changes off/.test(ct), 'the controller row: ' + ct.slice(0, 400));
    await p.waitForFunction(() => /H3C Wireless|Wireless/.test((document.querySelector('#cto td.w:last-of-type') || document.getElementById('cto')).textContent), null, { timeout: 8000 }).catch(() => null);
    ok(await p.isVisible('#addwlc') && (await p.getAttribute('#addwlc', 'href')) === 'connections.html?onboard=new&type=h3c-wlc#netonboard', '+ Add controller opens the assistant for a WX');
    // the AP table: worst first, filters, baseline, the AP box
    let A = await aps(p); ok(A[0] === 'AP-03' && A.length === 6, 'AP-03 (down) first: ' + A.join(','));
    ok(!(await p.evaluate(() => window.PWN)) && !(await p.$('#aps img, #aps b b, #cto img')) && /AP-bx/.test(await p.textContent('#aps')), 'a hostile AP name stays text (the parser also strips what an AP name cannot hold)');
    ok(/behind → E2480P01/.test(await p.textContent('#aps')), 'the software against the baseline');
    await p.selectOption('#apgrp', 'office'); A = await aps(p); ok(A.length === 3 && A.every((x) => ['AP-03', 'AP-04', 'AP-05'].includes(x)), 'filter: AP group ' + A.join(','));
    await p.selectOption('#apgrp', ''); await p.selectOption('#apmod', 'WA6338'); ok((await aps(p)).length === 2, 'filter: model'); await p.selectOption('#apmod', '');
    await p.selectOption('#apst', 'down'); ok((await aps(p)).join() === 'AP-03', 'filter: state'); await p.selectOption('#apst', '');
    await p.selectOption('#apctl', 'wx-syn'); ok((await aps(p)).length === 6, 'filter: controller'); await p.selectOption('#apctl', '');
    await p.click('#aps tr[data-ap="AP-05"]'); ok(await p.waitForFunction(() => /AP-05/.test(document.getElementById('apTitle').textContent + document.getElementById('apBox').textContent), null, { timeout: 5000 }).then(() => true, () => false), 'a click opens the AP box');
    // Maintain
    await p.click('[data-wmtest="wx-syn"]'); ok(await toast(p, /wx-syn: test/), 'Test (display version)');
    await p.click('[data-wmsync="wx-syn"]'); ok(await toast(p, /wx-syn:/), 'Sync now');
    await p.click('[data-wmbk="wx-syn"]'); ok(await toast(p, /configuration read and kept/), 'Back up now');
    await p.waitForFunction(() => /ok/.test(document.getElementById('cto').textContent), null, { timeout: 8000 }).catch(() => null);
    await p.click('[data-wmfw="wx-syn"]'); await p.fill('#wfT', 'R5447P05'); await p.fill('#wfW', '2026-12-20T02:00'); await p.fill('#wfR', 'behind the baseline (synthetic)'); await p.click('[data-wmfwgo]');
    ok(await toast(p, /proposed - waiting for a different person/), 'firmware plan proposed (manual, four-eyes)');
    ok(api.audits.some((a) => a.action === 'netops.h3cwlan.propose' && a.detail.type === 'upgrade') && api.audits.some((a) => a.action === 'netops.h3cwlan.backup'), 'audited');
    await p.waitForSelector('[data-wmacct="wx-syn"]'); await p.click('[data-wmacct="wx-syn"]'); ok(await p.evaluate(() => !document.getElementById('setc').hidden && document.activeElement && document.activeElement.id === 'wUser'), 'Set the change account → the Settings form');
    await p.click('[data-wmon="wx-syn"]'); ok(await p.evaluate(() => document.activeElement && document.activeElement.id === 'sChg'), 'Switch changes on → the Settings switch');
    await p.close();
    // a viewer
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open();
    ok(!(await p.isVisible('#addwlc')) && !(await p.$('[data-wmbk]')) && !(await p.$('[data-wmacct]')) && (await aps(p)).length === 6, 'viewer: read only');
    await p.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); fs.rmSync(dir, { recursive: true, force: true }); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' h3c-wireless-overview checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
