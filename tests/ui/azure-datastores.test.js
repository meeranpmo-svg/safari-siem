// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Azure data stores on azure-cloud.html (#datastores) against the REAL IT Asset Management engine with a fake Azure (Resource Graph),
// SYNTHETIC stores of every kind (tests/azure-fake.js dataStoresFixture): the Coverage line, the tiles (total, public, outside the
// Kingdom, high findings), kind badges, the filters (kind, subscription, region, in the Kingdom, public, finding) with "no match", the
// per-store drawer (each finding with its reason, firewall rules, databases with TDE, tags for operators only), a store plan proposed from
// a finding (four-eyes: the proposer cannot approve, another administrator can), the kingdom regions setting, a hostile store name stays
// text, a viewer sees no tags and no plan buttons, and before the data stores were read the page says to press Refresh (no sample stores).
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node azure-datastores.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), ITAM = path.resolve(__dirname, '../../backend/itam');
const H = require(path.join(ITAM, 'tests/helpers')), AZ = require(path.join(ITAM, 'tests/azure-fake'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const HOSTILE = 'stsyn<img src=x onerror="window.PWN=1">';
(async () => {
  const e = await H.startApp({ noAi: true }), calls = [];
  const DSX = AZ.dataStoresFixture({ tags: { owner: 'a.syn', costcentre: 'cc-syn' } });
  const O = { vms: [{ id: AZ.VM('app-syn'), name: 'app-syn', location: 'saudiarabiacentral', resourceGroup: 'rg-syn', subscriptionId: AZ.SUB, tags: {}, osType: 'Linux', vmSize: 'Standard_D2s_v5', powerState: 'PowerState/running' }],
    nics: [], backups: [], patches: [], dataStores: null };
  require(path.join(ITAM, 'engine/duty')).registerDuty(e.app.srv, e.app, { noTimer: true, azureRequest: AZ.fakeAzure(calls, O), azureEgress: async () => ({ code: 'open', ms: 3 }) });
  const X = e.app.addons.azureCloud, ADM = { user: 'admin.syn', role: 'admin' };
  const cr = e.app.discovery.createCredential({ kind: 'azure', label: 'syn', target: { tenant_id: AZ.TEN, client_id: AZ.APP, subscriptions: [AZ.SUB] }, secret: { client_secret: 'Synthetic-Read-1' } }, ADM);
  X.putSettings({ credential_id: cr.credential ? cr.credential.id : cr.id }, ADM);
  // first read: every data-store section refused (no Reader on the data services) - the page says so, no sample store
  O.dsStatus = Object.fromEntries(Object.keys(require(path.join(ITAM, 'engine/azure-datastores')).DQ).map((k) => [k, 403]));
  await X.refresh(ADM);
  let WHO = { user: 'op.syn', role: 'operator' }, PROMPT = 'public blob access found in the data-store read (synthetic)';
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x');
    if (u.pathname === '/dashboards/whoami.json') { res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify(WHO)); }
    if (u.pathname.startsWith('/api/itam/')) { const h = Object.assign({}, req.headers, { 'x-sentra-proxy-secret': H.SECRET, 'x-auth-user': WHO.user, 'x-auth-role': WHO.role });
      const up = http.request({ host: '127.0.0.1', port: e.port, method: req.method, path: req.url, headers: h }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); }); req.pipe(up); return; }
    if (u.pathname.startsWith('/api/')) { res.writeHead(404, { 'Content-Type': 'application/json' }); return res.end('{}'); }
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/azure-cloud.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async (h) => { const p = await browser.newPage({ viewport: { width: 1600, height: 1100 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept(d.type() === 'prompt' ? PROMPT : undefined)); await p.goto(url + (h || '')); await p.waitForSelector('#main:not([hidden])', { timeout: 15000 }); return p; };
  const txt = async (p, s) => ((await p.textContent(s)) || '').replace(/\s+/g, ' ');
  const names = (p) => p.$$eval('#ds tbody tr', (L) => L.map((r) => r.querySelector('b').textContent));
  const tiles = (p) => p.$$eval('#dsk .t', (L) => L.map((t) => t.querySelector('.l').textContent + ' ' + t.querySelector('.v').textContent).join(' | '));
  const wait = (p, fn, arg) => p.waitForFunction(fn, arg, { timeout: 15000 }).then(() => true, () => false);
  try {
    let p = await open('#datastores');
    ok(/The data stores were not read: no Reader on the data services/.test(await txt(p, '#dsnone')) && !(await p.$('#ds tbody tr')), 'refused: the page says what to give, no sample store');
    ok(/Data stores not read \(no Reader on the data services\)/.test(await txt(p, '#covds')), 'Coverage line: not read and why');
    await p.close();

    // the data stores readable now, one hostile name among them
    delete O.dsStatus; DSX.ds_mysql[0].name = HOSTILE; O.dataStores = DSX; await X.refresh(ADM);
    p = await open('#datastores');
    ok(/10 data store\(s\) in 1 subscription\(s\); every kind read/.test(await txt(p, '#covds')), 'Coverage: ' + await txt(p, '#covds'));
    const k = await tiles(p); ok(k === 'Data stores 10 | Public 5 | Outside the Kingdom 6 | High findings 3', 'tiles: ' + k);
    const t = await txt(p, '#ds');
    ok(['Storage', 'SQL', 'SQL MI', 'Cosmos DB', 'PostgreSQL', 'MySQL', 'Key Vault', 'Backup vault'].every((b) => t.includes(b)), 'kind badges for every kind');
    ok((await names(p)).length === 10 && (await names(p))[0] !== 'kv-syn', 'all ten stores, worst first');
    ok(t.includes(HOSTILE) && !(await p.$('#ds img')) && (await p.evaluate(() => window.PWN)) === undefined, 'a hostile store name stays text');
    // filters
    await p.selectOption('[data-dsf="kind"]', 'storage'); ok((await names(p)).length === 3, 'filter: kind storage');
    await p.selectOption('[data-dsf="public"]', 'yes'); ok(JSON.stringify(await names(p)) === '["stpublicsyn"]', 'filter: storage and public');
    await p.selectOption('[data-dsf="in_kingdom"]', 'yes'); ok(/No data store matches these filters/.test(await txt(p, '#dsnomatch')), 'no match said');
    await p.selectOption('[data-dsf="kind"]', ''); await p.selectOption('[data-dsf="public"]', ''); await p.selectOption('[data-dsf="in_kingdom"]', '');
    await p.selectOption('[data-dsf="finding"]', 'sql_firewall_open'); ok(JSON.stringify(await names(p)) === '["sql-syn"]', 'filter: SQL firewall open');
    await p.selectOption('[data-dsf="finding"]', ''); await p.selectOption('[data-dsf="region"]', 'uaenorth'); ok((await names(p)).includes('sql-syn') && !(await names(p)).includes('stksasyn'), 'filter: region');
    await p.selectOption('[data-dsf="region"]', '');
    await p.selectOption('[data-dsf="subscription"]', AZ.SUB); ok((await names(p)).length === 10, 'filter: subscription');
    // the drawer: SQL with its firewall and databases
    await p.click('[data-ds="' + AZ.DSID.sql.toLowerCase() + '"]'); await p.waitForSelector('#dst');
    const dr = await txt(p, '#pdb');
    ok(/SQL firewall open to the whole internet/.test(dr) && /AllowAll|0\.0\.0\.0/.test(dr) && /255\.255\.255\.255/.test(dr), 'drawer: the finding with its reason and the firewall rules');
    ok(/Databases/.test(dr) && /Disabled/.test(dr), 'drawer: databases with TDE');
    await p.click('[data-pdx]');
    // the public storage account: tags for an operator, a plan from its finding
    await p.click('[data-ds="' + AZ.DSID.pub.toLowerCase() + '"]'); await p.waitForSelector('#dst');
    const pd = await txt(p, '#pdb'); ok(/allowBlobPublicAccess is true/.test(pd) && /costcentre/.test(pd), 'drawer: reason and tags for an operator');
    await p.click('#pdb [data-plan="store-public-off"]');
    ok(await wait(p, () => /proposed - another administrator approves/.test(document.body.textContent)), 'an operator proposes the plan from the finding');
    await p.waitForFunction(() => /stpublicsyn/.test(document.getElementById('plans').textContent));
    ok(/Disallow anonymous blob access/.test(await txt(p, '#plans')) && /another administrator approves/.test(await txt(p, '#plans')), 'the plan is listed; the proposer cannot approve');
    const pl = X.view('admin').plans.find((x) => x.kind === 'store-public-off');
    ok(pl && pl.finding === 'public_blob' && pl.proposed_by === 'op.syn', 'the plan carries its finding');
    await p.close();
    WHO = { user: 'admin2.syn', role: 'admin' }; p = await open('#datastores');
    ok(!!(await p.$('[data-pd="approved"]')), 'another administrator can approve');
    // settings: kingdom regions (admin)
    await p.fill('#sf [name="kingdom_regions"]', 'saudiarabiacentral, uaenorth'); await p.click('#sf button[type=submit]');
    ok(await wait(p, () => /Saved/.test(document.body.textContent)), 'kingdom regions saved');
    await p.close(); await X.refresh(ADM);
    p = await open('#datastores'); ok(/Outside the Kingdom 1 \|/.test(await tiles(p)) && /saudiarabia\* regions and saudiarabiacentral, uaenorth/.test(await txt(p, '#ds')), 'uaenorth now counted in the Kingdom: ' + await tiles(p));
    await p.close();
    // a viewer: no tags, no plan buttons
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open('#datastores');
    await p.click('[data-ds="' + AZ.DSID.pub.toLowerCase() + '"]'); await p.waitForSelector('#dst');
    const vd = await txt(p, '#pdb'); ok(!/costcentre/.test(vd) && /operators see them/.test(vd) && !(await p.$('#pdb [data-plan]')), 'a viewer: no tags, no plan button');
  } finally { await browser.close(); srv.close(); await e.close(); }
  ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
