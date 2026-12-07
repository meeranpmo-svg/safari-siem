// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// "Connect Azure" (azure-cloud.html?connect=1 and the Integration Hub's Azure card) against the REAL IT Asset Management engine with a
// fake Azure and a fake egress probe, SYNTHETIC tenant: the steps in order with the portal clicks and the CLI as an alternative, the
// person confirms the app registration, a wrong GUID is refused naming the field, the credential saved sealed (the secret never on the
// page again), the egress check timing out with the fix naming the platform server and FortiGate Administration, a wrong secret mapped
// from AADSTS7000215 without the secret on the page, the subscriptions with Reader, the optional data checks, the action app skipped, the
// first read with where Azure appears; the Integration Hub card opens the assistant and its Test signs in; a viewer sees no assistant.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node azure-connect.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), ITAM = path.resolve(__dirname, '../../backend/itam');
const H = require(path.join(ITAM, 'tests/helpers')), AZ = require(path.join(ITAM, 'tests/azure-fake'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const SECRET_BAD = 'Wrong-Synthetic~Secret.0001', SECRET = 'Synthetic-Read-1';
(async () => {
  const e = await H.startApp({ noAi: true }), calls = [], O = { aadsts: 7000215 }, EG = { code: 'timeout' };
  require(path.join(ITAM, 'engine/duty')).registerDuty(e.app.srv, e.app, { noTimer: true, azureRequest: AZ.fakeAzure(calls, O), azureEgress: async () => ({ code: EG.code, ms: 9 }) });
  let WHO = { user: 'admin.syn', role: 'admin' };
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json' || u.pathname === '/auth/whoami') return json(200, WHO);
    if (u.pathname.startsWith('/api/itam/')) { const h = Object.assign({}, req.headers, { 'x-sentra-proxy-secret': H.SECRET, 'x-auth-user': WHO.user, 'x-auth-role': WHO.role });
      const up = http.request({ host: '127.0.0.1', port: e.port, method: req.method, path: req.url, headers: h }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); }); req.pipe(up); return; }
    if (u.pathname.startsWith('/api/') || u.pathname.startsWith('/auth/')) return json(404, { error: 'not in this test' });
    const f = path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': f.endsWith('.js') ? 'application/javascript' : f.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async (u, sel) => { const p = await browser.newPage({ viewport: { width: 1500, height: 1100 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept());
    await p.goto(base + u); await p.waitForSelector(sel, { timeout: 15000 }); return p; };
  const step = (p, k) => p.textContent('#cxbody li[data-step="' + k + '"]');
  const toast = (p, re) => p.waitForFunction((s) => [...document.querySelectorAll('.toast, .toast-zyb')].some((x) => new RegExp(s).test(x.textContent)), re.source, { timeout: 10000 }).then(() => true, () => false);
  const openIs = (p, k) => p.waitForSelector('#cxbody li.cur[data-step="' + k + '"]', { timeout: 10000 }).then(() => true, () => false);
  try {
    // the Integration Hub card: not connected yet → Connect Azure opens the assistant on Azure Cloud Servers
    let p = await open('connections.html?standalone=1', '#cn-azure');
    ok(/Microsoft Azure \(cloud servers\)/.test(await p.textContent('#cn-azure')) && /No connection yet/.test(await p.textContent('#cn-azure')), 'Integration Hub: the Azure card, nothing connected yet');
    await p.click('#cn-azure [data-act="add"]'); await p.waitForURL(/azure-cloud\.html\?connect=1/, { timeout: 10000 });
    await p.waitForSelector('#cx:not([hidden]) li.cur[data-step="app"]', { timeout: 15000 });
    const s1 = await step(p, 'app');
    ok(/App registrations → \+ New registration/.test(s1) && /zyb-azure-read/.test(s1) && /VALUE column/.test(s1) && /az ad sp create-for-rbac --name zyb-azure-read --role Reader --scopes \/subscriptions\/<subscription-id>/.test(s1), 'step 1: the portal clicks and the CLI');
    ok(/never signs in to Azure as you/.test(s1) && /shown ONCE/.test(s1) && /alternative/.test(s1), 'step 1 says the person runs it and the secret is pasted only here');
    ok((await p.$$('#cxbody [data-copy]')).length >= 3, 'copy buttons for the CLI');
    await p.click('[data-cx="app-done"]'); ok(await openIs(p, 'credentials'), 'confirmed: on to step 2');
    // step 2: a wrong GUID is refused, naming the field; the right one saved sealed
    await p.fill('#cxf [name=tenant_id]', 'not-a-guid'); await p.fill('#cxf [name=client_id]', AZ.APP); await p.fill('#cxf [name=client_secret]', SECRET_BAD); await p.click('#cxf button[type=submit]');
    ok(await toast(p, /^tenant_id: the Directory \(tenant\) ID/), 'a wrong tenant ID: the field named');
    ok((await p.inputValue('#cxf [name=client_secret]')) === '', 'the secret field is emptied after the attempt');
    await p.fill('#cxf [name=tenant_id]', AZ.TEN); await p.fill('#cxf [name=client_secret]', SECRET_BAD); await p.fill('#cxf [name=subscriptions]', AZ.SUB); await p.click('#cxf button[type=submit]');
    ok(await openIs(p, 'egress'), 'saved: on to step 3');
    ok(!(await p.content()).includes(SECRET_BAD), 'the secret is nowhere on the page');
    // step 3: egress times out → the fix names the platform server, the two hosts and FortiGate Administration
    await p.click('[data-cx="egress"]'); await p.waitForFunction(() => /Fix:/.test(document.querySelector('#cxbody li[data-step="egress"]').textContent), null, { timeout: 10000 });
    const s3 = await step(p, 'egress');
    ok(/timed out/.test(s3) && /10\.0\.1\.49/.test(s3) && /login\.microsoftonline\.com and management\.azure\.com/.test(s3) && /four-eyes/.test(s3), 'egress fix: ' + s3.slice(0, 300));
    ok((await p.getAttribute('#cxbody li[data-step="egress"] .fix a', 'href')) === 'fortigate-admin.html', 'a link to FortiGate Administration');
    EG.code = 'open'; await p.click('[data-cx="egress"]'); ok(await openIs(p, 'signin'), 'egress passes: on to the sign-in');
    // step 4: the wrong secret → AADSTS7000215 mapped, the secret never shown
    await p.click('[data-cx="signin"]'); await p.waitForFunction(() => /AADSTS7000215/.test(document.querySelector('#cxbody li[data-step="signin"]').textContent), null, { timeout: 10000 });
    const s4 = await step(p, 'signin'); ok(/"Secret ID" was copied instead of the secret's VALUE/.test(s4) && !s4.includes(SECRET_BAD), 'AADSTS7000215 explained, no secret');
    delete O.aadsts; await p.click('[data-cxo="credentials"]'); await p.fill('#cxf [name=client_secret]', SECRET); await p.click('#cxf button[type=submit]');
    ok(await openIs(p, 'signin'), 'a new secret: the sign-in is checked again (the egress still stands)');
    await p.click('[data-cx="signin"]'); ok(await openIs(p, 'subscriptions'), 'signed in: on to the subscriptions');
    await p.click('[data-cx="subscriptions"]'); ok(await openIs(p, 'first_read'), 'Reader OK: the optional steps can wait, next is the first read');
    ok(/passed/.test(await step(p, 'subscriptions')), 'subscriptions passed');
    // the optional steps: data checks, the action app skipped
    await p.click('[data-cxo="data"]'); await p.click('[data-cx="data"]'); await p.waitForFunction(() => /passed/.test(document.querySelector('#cxbody li[data-step="data"]').textContent), null, { timeout: 10000 });
    await p.click('[data-cxo="data"]'); ok(/present/.test(await step(p, 'data')) && /Defender for Cloud/.test(await step(p, 'data')), 'the data checks: each present');
    await p.click('[data-cxo="action"]'); ok(/Virtual Machine Contributor/.test(await step(p, 'action')) && /Optional/.test(await step(p, 'action')), 'step 7: clearly optional');
    await p.click('[data-cx="action-skip"]'); await p.waitForFunction(() => /skipped/.test(document.querySelector('#cxbody li[data-step="action"]').textContent), null, { timeout: 10000 });
    // step 8: the first read and where Azure appears
    await p.click('[data-cxo="first_read"]'); await p.click('[data-cx="first_read"]'); await p.waitForSelector('#main:not([hidden])', { timeout: 15000 });
    await p.waitForFunction(() => /every step passed/.test(document.getElementById('cxs').textContent), null, { timeout: 10000 });
    await p.click('[data-cxo="first_read"]'); const s8 = await step(p, 'first_read');
    ok(/Azure Cloud Servers/.test(s8) && /Unified Patch Management/.test(s8) && /Asset register/.test(s8) && /0 of 3 VM\(s\) in the register/.test(s8), 'where Azure appears: ' + s8.slice(0, 200));
    ok((await p.$$eval('#cxbody li[data-step="first_read"] a', (L) => L.map((a) => a.getAttribute('href')))).includes('patch-management.html'), 'with links');
    ok(/Servers 3/.test((await p.$eval('#kp', (x) => x.innerText)).replace(/\s+/g, ' ')), 'the overview is read');
    await p.close();
    // the card again: connected, Test signs in
    p = await open('connections.html?standalone=1', '#cn-azure table');
    ok(/tenant 22222222-2222-4222-8222-222222222222/.test(await p.textContent('#cn-azure')) && /3 VM\(s\)/.test(await p.textContent('#cn-azure')), 'the card shows the connection');
    await p.click('#cn-azure [data-act="test"]'); ok(await toast(p, /Signed in to Azure/), 'Test on the card = the sign-in test');
    ok(/Feeds: .*Azure Cloud Servers.*Unified Patch Management/.test(await p.textContent('#cn-azure')), 'the card says what it feeds');
    await p.close();
    // a viewer: no assistant, no buttons
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open('azure-cloud.html?connect=1&standalone=1', '#main:not([hidden])');
    ok(await p.$eval('#cx', (x) => x.hidden) && await p.$eval('#cxb', (x) => x.hidden), 'a viewer sees no assistant');
    await p.close();
    ok(!JSON.stringify(e.app.store.auditTail(300)).includes(SECRET_BAD) && !JSON.stringify(e.app.store.auditTail(300)).includes(SECRET), 'no secret in the audit trail');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); await e.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' azure-connect checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
