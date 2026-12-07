// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// The REAL brand setting (a page copy built from brand/brand.json for this test - not the all-modules copy the other page tests use):
// Azure Cloud Servers is ON for the organisation and every place that mentions Azure VMs links to it through the brand helper:
//   brand       azure-cloud is not in pages_off, zybPageFor keeps it, the menu lists it, the page opens (not "not used here")
//   hub         the Integration Hub shows the Azure card (connections_off does not hold it) with "Connect Azure"
//   links       Unified Patch Management (an Azure VM's "Patch →"), the asset register (an Azure VM's link), Capacity Planning and the
//               Servers, Hyper-V & Azure Command Center open azure-cloud.html
// The REAL IT Asset Management engine with a fake Azure (SYNTHETIC servers). Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node brand-safari-azure.test.js
const http = require('http'), fs = require('fs'), os = require('os'), path = require('path'), { execFileSync } = require('child_process');
const ROOT = path.resolve(__dirname, '../..'), DASH = path.join(ROOT, 'ui'), ITAM = path.join(ROOT, 'backend', 'itam');
const H = require(path.join(ITAM, 'tests/helpers')), AZ = require(path.join(ITAM, 'tests/azure-fake'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
(async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'brand-azure-')), ORGJS = path.join(tmp, 'zyb-org.js');
  execFileSync(process.execPath, [path.join(ROOT, 'tools/brand/apply-brand.js'), '--ui-out', ORGJS]);
  const real = JSON.parse(fs.readFileSync(path.join(ROOT, 'brand/brand.json'), 'utf8'));
  ok(!real.pages_off.includes('azure-cloud') && !(real.connections_off || []).includes('azure'), 'the brand setting keeps Azure Cloud Servers and the Azure card on');
  const e = await H.startApp({ noAi: true }), calls = [];
  require(path.join(ITAM, 'engine/duty')).registerDuty(e.app.srv, e.app, { noTimer: true, azureRequest: AZ.fakeAzure(calls, {}), azureEgress: async () => ({ code: 'open', ms: 3 }) });
  const X = e.app.addons.azureCloud, ADM = { user: 'admin.syn', role: 'admin' };
  const cr = e.app.discovery.createCredential({ kind: 'azure', label: 'syn', target: { tenant_id: AZ.TEN, client_id: AZ.APP, subscriptions: [AZ.SUB] }, secret: { client_secret: 'Synthetic-Read-1' } }, ADM);
  X.putSettings({ credential_id: cr.credential ? cr.credential.id : cr.id }, ADM); await X.refresh(ADM);
  X.register({ ids: [AZ.VM('web-syn')] }, { user: 'op.syn', role: 'operator' });
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), p = u.pathname, json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (p === '/dashboards/whoami.json' || p === '/auth/whoami') return json(200, { user: 'admin.syn', role: 'admin' });
    if (p === '/auth/org') return json(200, { modules: null, updated: null });
    if (p.startsWith('/api/itam/')) { const h = Object.assign({}, req.headers, { 'x-sentra-proxy-secret': H.SECRET, 'x-auth-user': 'admin.syn', 'x-auth-role': 'admin' });
      const up = http.request({ host: '127.0.0.1', port: e.port, method: req.method, path: req.url, headers: h }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); }); req.pipe(up); return; }
    if (p.startsWith('/api/') || p.startsWith('/auth/')) return json(404, { error: 'not in this test' });
    const rel = p.replace(/^\/dashboards\//, '/'), f = rel === '/vendor/zyb-org.js' ? ORGJS : path.join(DASH, rel);
    if (f !== ORGJS && !f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': f.endsWith('.js') ? 'application/javascript' : f.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const page = async (u, sel) => { const p = await browser.newPage({ viewport: { width: 1600, height: 1100 } }); p.on('pageerror', (x) => errs.push(u + ': ' + x.message)); await p.goto(base + u); if (sel) await p.waitForSelector(sel, { timeout: 15000 }); return p; };
  try {
    let p = await page('azure-cloud.html', '#main:not([hidden])');
    const b = await p.evaluate(() => ({ off: window.ZYB_ORG.pages_off, short: window.ZYB_ORG.short, a: window.zybPageFor('azure-cloud.html?connect=1'), nav: (window.ZYB_NAV || []).reduce((a, x) => a.concat(x.pages.map((q) => q.h)), []) }));
    ok(b.off.length > 10 && !b.off.includes('azure-cloud') && b.short === real.short, 'the REAL brand copy is served (' + b.off.length + ' pages off)');
    ok(b.a === 'azure-cloud.html?connect=1' && b.nav.includes('azure-cloud.html'), 'zybPageFor keeps Azure Cloud Servers; the menu lists it');
    ok(/Servers 3/.test((await p.$eval('#kp', (x) => x.innerText)).replace(/\s+/g, ' ')), 'the page opens and reads');
    await p.close();
    p = await page('connections.html', '#cn-azure');
    ok(/Microsoft Azure \(cloud servers\)/.test(await p.textContent('#cn-azure')) && /Connect Azure/.test(await p.textContent('#cn-azure')), 'the Integration Hub shows the Azure card with Connect Azure');
    await p.close();
    p = await page('patch-management.html'); await p.waitForFunction(() => /web-syn/.test(document.body.textContent), null, { timeout: 15000 });
    const ph = await p.evaluate(() => [...document.querySelectorAll('a')].filter((a) => /azure-cloud\.html/.test(a.getAttribute('href') || '')).map((a) => a.getAttribute('href')));
    ok(ph.length > 0 && ph.every((h) => h === 'azure-cloud.html'), 'Unified Patch Management: the Azure VM links Azure Cloud Servers: ' + JSON.stringify(ph));
    await p.close();
    p = await page('inventory.html'); await p.waitForFunction(() => /web-syn/.test(document.body.textContent), null, { timeout: 15000 });
    ok((await p.$$eval('a', (L) => L.filter((a) => a.getAttribute('href') === 'azure-cloud.html' && /Azure VM/.test(a.textContent)).length)) >= 1, 'the asset register: the Azure VM links Azure Cloud Servers');
    await p.close();
    p = await page('capacity.html'); await p.waitForFunction(() => /Azure/.test((document.getElementById('az') || {}).textContent || ''), null, { timeout: 15000 });
    ok((await p.$$eval('#az a', (L) => L.map((a) => a.getAttribute('href')))).some((h) => /^azure-cloud\.html/.test(h)), 'Capacity Planning links Azure Cloud Servers');
    await p.close();
    p = await page('infra-command.html', '#azl'); await p.waitForTimeout(1500);
    ok((await p.getAttribute('#azl', 'href')) === 'azure-cloud.html', 'the Servers, Hyper-V & Azure Command Center links Azure Cloud Servers');
    await p.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); await e.close(); fs.rmSync(tmp, { recursive: true, force: true }); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' brand-safari-azure checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
