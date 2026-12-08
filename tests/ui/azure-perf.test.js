// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Azure coverage and performance on azure-cloud.html against the REAL IT Asset Management engine with a fake Azure (Resource Graph,
// ARM, Azure Monitor), SYNTHETIC servers: kind badges and the kind filter (scale-set instance, Arc, classic), the Coverage card ("You see
// N of M servers", a subscription without Reader with its CLI fix, the tenant unknowable), metrics "not read yet" with what to do (never
// zeros), the operator reads them, the fleet's Use column (CPU p95, free memory, sparkline) with "not read" where nothing came back, the
// performance drawer (7 days; 24 hours read on demand), Maintain → Right-size & schedule proposing resize and schedule plans (four-eyes:
// the proposer cannot approve), a hostile Arc machine name stays text, and a viewer sees no schedule (tags) and no plan buttons.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node azure-perf.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), ITAM = path.resolve(__dirname, '../../backend/itam');
const H = require(path.join(ITAM, 'tests/helpers')), AZ = require(path.join(ITAM, 'tests/azure-fake'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const GB = 1073741824, MB = 1048576, HOSTILE = 'ONPREM-<img src=x onerror="window.PWN=1">';
const RGP = '/subscriptions/' + AZ.SUB + '/resourceGroups/', SS = RGP + 'rg-syn/providers/Microsoft.Compute/virtualMachineScaleSets/vmss-web';
const ARC = RGP + 'rg-arc/providers/Microsoft.HybridCompute/machines/onprem-syn';
const R = (nm, size, power, tags) => ({ id: AZ.VM(nm), name: nm, location: 'uaenorth', resourceGroup: 'rg-syn', subscriptionId: AZ.SUB, tags: tags || {}, osType: 'Linux', vmSize: size, powerState: 'PowerState/' + power });
const lh = (t) => new Date(t + 3 * 3600000);
const USE = { 'big-syn': () => ({ cpu: 5, mem: 28 * GB, netIn: 30 * MB, netOut: 20 * MB }), 'hot-syn': () => ({ cpu: 92, mem: 0.5 * GB, netIn: 300 * MB, netOut: 100 * MB }),
  'dev-syn': (i, t) => { const d = lh(t), w = d.getUTCDay() <= 4 && d.getUTCHours() >= 7 && d.getUTCHours() < 19; return w ? { cpu: 45, mem: 4 * GB, netIn: 80 * MB, netOut: 40 * MB } : { cpu: 1, mem: 6 * GB, netIn: MB, netOut: MB }; } };
(async () => {
  const e = await H.startApp({ noAi: true }), calls = [];
  const O = { vms: [R('big-syn', 'Standard_D8s_v5', 'running'), R('hot-syn', 'Standard_D2s_v5', 'running'), R('dev-syn', 'Standard_D2s_v5', 'running', { env: 'dev' }), R('fail-syn', 'Standard_D2s_v5', 'running')],
    vmssVms: [{ id: SS + '/virtualMachines/0', name: 'vmss-web_0', location: 'uaenorth', resourceGroup: 'rg-syn', subscriptionId: AZ.SUB, tags: {}, osType: 'Linux', vmSize: 'Standard_D2s_v5', powerState: 'PowerState/running' }],
    scaleSets: [{ id: SS, name: 'vmss-web', location: 'uaenorth', resourceGroup: 'rg-syn', subscriptionId: AZ.SUB, tags: {}, sku: 'Standard_D2s_v5', capacity: 1, mode: 'Uniform' }],
    arc: [{ id: ARC, name: 'onprem-syn', location: 'uaenorth', resourceGroup: 'rg-arc', subscriptionId: AZ.SUB, tags: {}, status: 'Disconnected', lastChange: '2026-11-30T08:00:00Z', osType: 'linux', agent: '1.45', machine: HOSTILE }],
    classic: [{ id: RGP + 'rg-old/providers/Microsoft.ClassicCompute/virtualMachines/legacy-syn', name: 'legacy-syn', location: 'westeurope', resourceGroup: 'rg-old', subscriptionId: AZ.SUB, tags: {}, size: 'Small', status: 'ReadyRole', osType: 'Windows' }],
    nics: [], backups: [], patches: [], visible: [{ id: AZ.SUB, name: 'Production (synthetic)' }, { id: AZ.SUB2, name: 'Dev (synthetic)' }],
    sizes: [['Standard_D2s_v5', 2, 8192], ['Standard_D4s_v5', 4, 16384], ['Standard_D8s_v5', 8, 32768]].map(([name, c, m]) => ({ name, numberOfCores: c, memoryInMB: m })),
    metrics: async (id, params) => { const nm = id.split('/').pop(); if (nm === 'fail-syn') return { status: 403, json: {} }; return AZ.metricsAnswer(params, USE[nm] || (() => ({ cpu: 20, mem: 4 * GB, netIn: MB, netOut: MB }))); } };
  require(path.join(ITAM, 'engine/duty')).registerDuty(e.app.srv, e.app, { noTimer: true, azureRequest: AZ.fakeAzure(calls, O), azureEgress: async () => ({ code: 'open', ms: 3 }) });
  const X = e.app.addons.azureCloud, ADM = { user: 'admin.syn', role: 'admin' };
  const cr = e.app.discovery.createCredential({ kind: 'azure', label: 'syn', target: { tenant_id: AZ.TEN, client_id: AZ.APP, subscriptions: [AZ.SUB, AZ.SUB2] }, secret: { client_secret: 'Synthetic-Read-1' } }, ADM);
  X.putSettings({ credential_id: cr.credential ? cr.credential.id : cr.id }, ADM); await X.refresh(ADM);
  let WHO = { user: 'op.syn', role: 'operator' }, PROMPT = 'measured use over 7 days (synthetic)';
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
  const rows = (p) => p.$$eval('#vms tbody tr', (L) => L.map((r) => r.querySelector('b').textContent));
  const txt = async (p, s) => (await p.textContent(s)).replace(/\s+/g, ' ');
  try {
    let p = await open('#performance');
    // kinds: badges and the filter
    const vt = await txt(p, '#vms'); ok(/VMSS/.test(vt) && /ARC/.test(vt) && /CLASSIC/.test(vt) && /scale set vmss-web/.test(vt) && /retired/.test(vt), 'kind badges: ' + vt.slice(0, 200));
    ok(/on-premises ONPREM-<img src=x onerror="window\.PWN=1">/.test(vt) && !(await p.$('#vms img')) && (await p.evaluate(() => window.PWN)) === undefined, 'a hostile Arc machine name stays text');
    await p.selectOption('[data-fl="kind"]', 'arc'); ok(JSON.stringify(await rows(p)) === '["onprem-syn"]', 'filter: kind Arc');
    await p.selectOption('[data-fl="kind"]', ''); ok((await rows(p)).length === 7, 'all kinds');
    ok(/on-premises: power it there/.test(vt) && (await p.$$('#vms [data-act]')).length === 4, 'power proposals only on the 4 standalone VMs');
    // coverage: N of M, the subscription without Reader and its fix, the tenant unknowable
    const cv = await txt(p, '#cov'); ok(/You see 7 of 7 server\(s\) - and an unknown number in 1 subscription\(s\) the app cannot read/.test(cv), 'coverage headline: ' + cv.slice(0, 200));
    ok(/Dev \(synthetic\): the app sees it, but Resource Graph returned nothing/.test(cv) && /--role Reader --scope \/subscriptions\/55555555/.test(cv), 'the subscription without Reader, with the CLI');
    ok(/Arc server\(s\) disconnected/.test(cv) && /managementGroups\/<mg-id>/.test(cv) && /cannot be counted/.test(cv), 'Arc disconnected and the tenant: unknowable, with the management-group fix');
    // performance: nothing read yet → what to do, never zeros
    let pf = await txt(p, '#perf'); ok(/Metrics have not been read yet/.test(pf) && /Microsoft\.Insights\/metrics\/read/.test(pf) && /management\.azure\.com/.test(pf) && !/\b0 read\b/.test(pf), 'not read yet: guidance, no zeros');
    ok(/not read/.test(await p.$eval('#vms tbody tr', (r) => r.innerText)), 'the Use column says "not read"');
    await p.click('#pfr'); await p.waitForFunction(() => /Last read/.test(document.getElementById('perf').textContent), null, { timeout: 20000 });
    pf = await txt(p, '#perf'); ok(/3 read · 3 not read · 1 not collected/.test(pf) && /errors 403 × 1/.test(pf), 'after the read: counts and the error: ' + pf.slice(0, 200));
    ok(/Over-used: Standard_D2s_v5 → Standard_D4s_v5/.test(pf) && /p95 CPU > 85 %/.test(pf), 'needs attention: the over-used VM with its thresholds');
    ok(/fail-syn.*HTTP 403/.test(pf), 'the VM not read, and why');
    const big = (await p.$$eval('#vms tbody tr', (L) => L.map((r) => r.innerText.replace(/\s+/g, ' ')))).find((x) => /big-syn/.test(x));
    ok(/CPU p95 5 % · 87\.5 % free/.test(big) && (await p.$$('#vms svg.spk')).length >= 3, 'the Use column: CPU p95, free memory, sparkline: ' + big);
    // the drawer: 7 days, then 24 hours read on demand
    await p.click('[data-perf="' + AZ.VM('hot-syn') + '"]'); await p.waitForSelector('#pdt', { timeout: 10000 });
    let dr = await txt(p, '#pdb'); ok(/7 days, hourly/.test(dr) && /p95 92 %/.test(dr) && /Over-used/.test(dr) && (await p.$('#pdb canvas, #pdb p.muted')), 'drawer: 7 days with the advice');
    const before = calls.filter((c) => /PT5M/.test(c.url)).length; await p.click('[data-p24]'); await p.waitForFunction(() => /every 5 minutes/.test(document.getElementById('pdb').textContent), null, { timeout: 10000 });
    ok(calls.filter((c) => /PT5M/.test(c.url)).length === before + 1, 'the 24-hour view read Azure once'); await p.click('[data-pdx]'); ok(await p.$eval('#pdrw', (x) => x.hidden), 'drawer closed');
    // Maintain → Right-size & schedule: propose a resize and a schedule (manual plans)
    await p.click('[data-mt="rightsize"]'); const rt = await txt(p, '#mbody');
    ok(/Under-used: Standard_D8s_v5 → Standard_D4s_v5/.test(rt) && /saving: see Advisor \/ pricing/.test(rt) && /Dev \/ test VM idle out of hours/.test(rt), 'right-size & schedule list: ' + rt.slice(0, 300));
    await p.click('#mbody [data-plan="resize"][data-t="' + AZ.VM('big-syn') + '"]'); await p.waitForFunction(() => /AZP-00001/.test(document.getElementById('plans').textContent), null, { timeout: 10000 });
    await p.click('[data-mt="rightsize"]'); await p.click('#mbody [data-plan="schedule"]'); await p.waitForFunction(() => /AZP-00002/.test(document.getElementById('plans').textContent), null, { timeout: 10000 });
    const pl = await txt(p, '#plans'); ok(/Resize the VM/.test(pl) && /→ Standard_D4s_v5/.test(pl) && /Start \/ stop schedule/.test(pl) && /another administrator approves/.test(pl), 'the plans: ' + pl.slice(0, 300));
    const P2 = e.app.store.collection('azure_cloud_plans').get('AZP-00002'); ok(P2 && P2.stop_at === '19:00' && P2.days.join(',') === 'sun,mon,tue,wed,thu', 'the schedule plan carries the hours');
    ok(!(await p.$('#plans [data-pd]')), 'the proposer cannot approve');
    await p.close();
    // a viewer: no schedule (it comes from tags), no plan buttons; the coverage without server names
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open();
    ok(!(await p.$('[data-plan]')) && !(await p.$('#pfr')) && /Under-used \(measured\)/.test(await txt(p, '#mbody')), 'a viewer: counts, no plan buttons, no Read now');
    ok(!/Dev \/ test VM idle/.test(await txt(p, '#main')), 'a viewer sees no schedule advice');
    await p.close();
    ok(!calls.some((c) => !(c.method === 'POST' && /oauth2|ResourceGraph/.test(c.url)) && c.method !== 'GET'), 'nothing written to Azure');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); await e.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' azure-perf checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
