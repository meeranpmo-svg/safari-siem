// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// LDAPS Clients (ldaps-clients.html) with the REAL inventory (generated POC data over SYNTHETIC traffic and read-outs) behind a stub
// server: not ready, with what blocks it; tiles that filter the clients; LDAPS apart from LDAP to check; an operator edits owner,
// action and status and adds a client; an administrator sets the domain controllers (filled from the directory connection), downloads
// the read-only script and uploads a read-out; a hostile name stays text; an analyst reads only; a viewer sees the refusal; POC mode;
// menu and installer.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node ldaps-clients.test.js
const http = require('http'), fs = require('fs'), path = require('path'), os = require('os');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>';
const win = {}; new Function('window', fs.readFileSync(path.join(DASH, 'vendor/zyb-poc-ldapsclients.js'), 'utf8'))(win);
const BASE = win.ZYB_POC[0].data();
let WHO = { user: 'nora.poc', role: 'operator' }, posted = [];
function view() { const v = JSON.parse(JSON.stringify(BASE)); v.clients.find((c) => c.ip === '10.40.2.15').name = XSS; return v; }
(async () => {
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/soc/ldaps-clients' && req.method === 'GET') return WHO.role === 'viewer' ? json(403, { error: 'forbidden' }) : json(200, view());
    if (u.pathname === '/api/soc/ldaps-clients/script') return json(200, { file: 'sentra-ldaps-clients-readout.ps1', script: '# read-only (synthetic)\nGet-NetTCPConnection' });
    if (u.pathname === '/api/itam/onboarding/ad') return json(200, { servers: ['ldaps://dc01.safari.poc:636', 'ldaps://dc02.safari.poc:636'], server_ips: { 'dc01.safari.poc': '10.20.0.10', 'dc02.safari.poc': '10.20.0.11' } });
    if (u.pathname.startsWith('/api/soc/ldaps-clients/')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const body = b ? JSON.parse(b) : {}; posted.push({ url: u.pathname, method: req.method, body });
      if (/\/scan$/.test(u.pathname)) return json(200, view());
      if (/\/readout$/.test(u.pathname)) return json(200, { dc: 'dc03.safari.poc', at: '2026-11-28T08:00:00Z', connections: 4, view: view() });
      if (/\/client$/.test(u.pathname)) return json(200, { client: { ip: body.ip }, added: false });
      return json(200, { ok: true }); }); return; }
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'down (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/ldaps-clients.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async (q, sel) => { const ctx = await browser.newContext({ viewport: { width: 1440, height: 1000 }, acceptDownloads: true }), p = await ctx.newPage(); p.on('pageerror', (x) => errs.push(x.message));
    await p.goto(base + (q || '?standalone=1')); await p.waitForSelector(sel || '#main:not([hidden])', { timeout: 15000 }); await p.waitForTimeout(300); return p; };
  const rows = (p) => p.$$eval('#list tbody tr[data-ip]', (r) => r.map((x) => x.getAttribute('data-ip')));
  try {
    let p = await open();
    const K = BASE.kpis, rd = await p.textContent('#ready');
    ok(/Not ready for the certificate switch/.test(rd) && /dc03\.safari\.poc/.test(rd) && /LDAPS client\(s\) still open/.test(rd), 'not ready, and why: ' + rd.slice(0, 200));
    const kp = (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' '); ok(new RegExp('LDAPS clients ' + K.ldaps).test(kp) && new RegExp('Open ' + K.open).test(kp) && /DC read-outs 2 \/ 3/.test(kp), 'tiles: ' + kp);
    ok((await rows(p)).length === BASE.clients.length, 'every client listed');
    await p.click('#kp [data-f="unsettled|ldaps"]'); let L = await rows(p); ok(L.length === K.open && L.every((ip) => BASE.clients.find((c) => c.ip === ip).kind === 'ldaps'), 'Open: the unsettled LDAPS clients (' + L.join(', ') + ')');
    await p.click('#kp [data-f="unsettled|ldaps"]'); await p.selectOption('#fk', 'check'); L = await rows(p); ok(L.includes('10.40.2.15') && L.every((ip) => BASE.clients.find((c) => c.ip === ip).kind === 'check') && /StartTLS/.test(await p.textContent('#list')), 'LDAP to check for StartTLS, said why');
    ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(await p.textContent('#list')), 'a hostile name stays text');
    await p.selectOption('#fk', ''); await p.fill('#fq', 'mfp'); L = await rows(p); ok(L.length === 1 && L[0] === '10.20.0.55', 'search finds the printer seen only on the DC'); ok(BASE.clients.find((c) => c.ip === '10.20.0.55').sources.join() === 'dc', 'the printer came from the read-out'); await p.fill('#fq', '');
    ok(/verified by syed\.poc/.test(await p.textContent('#list')), 'who verified is shown');
    await p.click('[data-edit="10.30.0.9"]'); await p.fill('#eo', 'Network team'); await p.selectOption('#ea', 'import-root'); await p.selectOption('#es', 'done'); await p.fill('#en', 'root imported (synthetic)'); await p.click('[data-save="10.30.0.9"]'); await p.waitForTimeout(300);
    let pr = posted.find((x) => /\/client$/.test(x.url)); ok(pr && pr.body.ip === '10.30.0.9' && pr.body.action === 'import-root' && pr.body.status === 'done' && /root imported/.test(pr.body.note), 'an operator records owner, action, status');
    await p.fill('#na', '10.50.9.9'); await p.fill('#nn', 'Door controller'); await p.click('#addb'); await p.waitForTimeout(300);
    pr = posted.filter((x) => /\/client$/.test(x.url)).pop(); ok(pr.body.ip === '10.50.9.9' && pr.body.name === 'Door controller', 'a client added by hand');
    ok(!(await p.$('#scanb[hidden]')) && await p.$eval('#setc', (e) => e.hidden) && await p.$eval('#dcadm', (e) => e.hidden) && !(await p.$('[data-rm]')), 'an operator: look now and edit, no settings, script or remove');
    await p.click('#scanb'); await p.waitForTimeout(300); ok(posted.some((x) => /\/scan$/.test(x.url)), 'look in the SIEM'); await p.close();

    WHO = { user: 'syed.poc', role: 'admin' }; p = await open();
    ok(!(await p.$eval('#setc', (e) => e.hidden)) && /dc01\.safari\.poc 10\.20\.0\.10/.test(await p.$eval('#sd', (e) => e.value)), 'settings filled with the current DCs');
    await p.click('#pre'); await p.waitForTimeout(300); ok(/dc02\.safari\.poc 10\.20\.0\.11/.test(await p.$eval('#sd', (e) => e.value)), 'filled from the directory connection');
    await p.fill('#sd', 'dc01.safari.poc 10.20.0.10\nbroken-line'); await p.click('#saves'); ok(/full name, then its IP address/.test(await p.textContent('#err')), 'a line without an address refused on the page');
    await p.fill('#sd', 'dc01.safari.poc 10.20.0.10\ndc02.safari.poc, 10.20.0.11'); await p.fill('#sy', '7'); await p.click('#saves'); await p.waitForTimeout(300);
    pr = posted.find((x) => /\/settings$/.test(x.url)); ok(pr && pr.method === 'PUT' && pr.body.dcs.length === 2 && pr.body.dcs[1].ip === '10.20.0.11' && pr.body.days === 7, 'settings saved');
    const [dl] = await Promise.all([p.waitForEvent('download'), p.click('#dls')]); ok(dl.suggestedFilename() === 'sentra-ldaps-clients-readout.ps1', 'the read-only script downloads');
    const f = path.join(os.tmpdir(), 'ldaps-readout-synthetic.json'); fs.writeFileSync(f, JSON.stringify({ generated_by: 'sentra-ldaps-clients', dc: 'dc03.safari.poc', at: '2026-11-28T08:00:00Z', connections: [] }));
    await p.setInputFiles('#upf', f); await p.waitForTimeout(400); pr = posted.find((x) => /\/readout$/.test(x.url)); ok(pr && /sentra-ldaps-clients/.test(pr.body.readout) && /dc03\.safari\.poc uploaded: 4/.test(await p.textContent('#err')), 'a read-out uploaded'); fs.unlinkSync(f);
    ok(!!(await p.$('[data-rm="10.50.1.4"]')) && !(await p.$('[data-rm="10.30.0.1"]')), 'an administrator removes only a client added by hand'); await p.close();

    WHO = { user: 'ana.poc', role: 'analyst' }; p = await open(); ok(await p.$eval('#scanb', (e) => e.hidden) && !(await p.$('[data-edit]')) && await p.$eval('#addc', (e) => e.hidden), 'an analyst reads only'); await p.close();
    WHO = { user: 'vera.poc', role: 'viewer' }; p = await open('?standalone=1', '#err .err'); ok(/analysts and above/.test(await p.textContent('#err')), 'a viewer: the refusal'); await p.close();
    WHO = { user: 'nora.poc', role: 'operator' }; p = await open('?poc=1&standalone=1'); ok((await p.$$('.zyb-poc-r.br')).length === 1, 'POC mode, one ribbon'); await p.close();
    ok(fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8').includes('"h": "ldaps-clients.html"') && / ldaps-clients\.html( |$)/m.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' ldaps-clients checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
