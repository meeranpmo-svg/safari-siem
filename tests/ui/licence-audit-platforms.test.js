// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Licensing Audit (licence-audit.html) for an organisation without Oracle Database and VMware (the brand's platforms_off, as Safari):
// the core-based tab shows Windows Server only - no Oracle or VMware product row, no Oracle deployments card, tile, filter, rules or
// settings, no Oracle / VMware entitlement product; Windows Server stays. With the platforms on, the Oracle parts are shown.
// SYNTHETIC answer in the shape of /api/itam/core-licensing behind a stub server.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node licence-audit-platforms.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), CL = require(path.resolve(__dirname, '../../backend/itam/engine/core-licensing'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const P = CL.PRODUCTS, KEYS = Object.keys(P);
const VIEW = { settings: CL.DEFAULTS, products_catalogue: P, scopes: {}, unknown: [],
  summary: KEYS.map((k) => ({ product: k, name: P[k].name, unit: P[k].unit, required: 16, owned: 8, delta: -8, status: 'shortfall', cores_unknown: 0, expiring: [] })),
  products: Object.fromEntries(KEYS.map((k) => [k, { required: 16, rows: [] }])),
  deployments: [{ name: 'ORA-SYN-01', edition: 'ee', vm: false, runs_on: 'HV-SYN-01', hosts: ['HV-SYN-01'] }],
  hosts: [{ id: 'h1', name: 'HV-SYN-01', cores: 32, sockets: 2, cores_per_socket: 16, vms: [], site: 'HQ (synthetic)' }],
  entitlements: [{ id: 'e1', product: KEYS.find((k) => /^oracle/.test(k)), quantity: 4 }, { id: 'e2', product: KEYS.find((k) => /win/.test(k)), quantity: 16 }],
  counts: { physical: 1, esxi: 0, vms: 3, vms_without_host: 0, cores_unknown: 0 } };
let OFF = true;
(async () => {
  const org = fs.readFileSync(path.join(DASH, 'vendor/zyb-org.js'), 'utf8');
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, { user: 'syed.syn', role: 'admin' });
    if (u.pathname === '/api/itam/core-licensing') return json(200, VIEW);
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'down (synthetic)' });
    if (u.pathname.endsWith('/vendor/zyb-org.js') && !OFF) { res.writeHead(200, { 'Content-Type': 'application/javascript' }); return res.end(org.replace(/"platforms_off":\[[^\]]*\]/, '"platforms_off":[]')); }
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/licence-audit.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  try {
    ok(/"platforms_off":\[[^\]]*"oracle-db"[^\]]*\]/.test(org) && /"vmware"/.test(org.match(/"platforms_off":\[[^\]]*\]/)[0]), 'the brand switches Oracle Database and VMware off');
    let p = await browser.newPage({ viewport: { width: 1400, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message));
    await p.goto(base); await p.waitForFunction(() => document.querySelectorAll('#csum tbody tr').length > 0, null, { timeout: 15000 });
    const sum = await p.textContent('#csum');
    ok(/Windows Server/.test(sum) && !/Oracle/i.test(sum) && !/VMware/i.test(sum), 'the product table: Windows Server only');
    ok(/Windows Server\)/.test(await p.textContent('[data-tab="core"]')) && !/Oracle|VMware/.test(await p.textContent('[data-tab="core"]')), 'the tab names Windows Server only');
    ok(await p.$eval('#deps', (e) => e.closest('.card').hidden) && !/Oracle/.test(await p.textContent('#kk')), 'no Oracle deployments card or tile');
    ok(!(await p.$('#hf option[value="oracle"]')) && !(await p.$('#hf option[value="esxi"]')), 'no Oracle / ESXi filter');
    ok(!/Oracle|VMware/.test(await p.textContent('#crules')) && /Windows Server/.test(await p.textContent('#crules')), 'the rules: Windows Server only');
    ok(!/Oracle|VMware/.test(await p.$eval('#e-p', (e) => e.innerText)) && !/Oracle/.test(await p.textContent('#ents')), 'no Oracle / VMware entitlement product or record');
    await p.close();
    OFF = false; p = await browser.newPage({ viewport: { width: 1400, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message));
    await p.goto(base); await p.waitForFunction(() => document.querySelectorAll('#csum tbody tr').length > 0, null, { timeout: 15000 });
    ok(/Oracle/.test(await p.textContent('#csum')) && !(await p.$eval('#deps', (e) => e.closest('.card').hidden)), 'with the platforms on, Oracle is audited');
    await p.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' licence-audit platform checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
