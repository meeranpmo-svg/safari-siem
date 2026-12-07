// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Microsoft 365 Backup (m365-backup.html) against the REAL IT Asset Management engine (engine/m365-backup.js behind its real routes,
// roles and validation) with a SYNTHETIC Microsoft Graph (tests/helpers/m365-backup-fakes.js) and a temporary NAS folder:
//   admin      Settings: the backup app and a NAS target saved through the form (the secret never shown again)
//   operator   "Back up now"; the tiles, the coverage cards and chart, RPO, runs with names (audited), storage, the scope list; a restore
//              proposed through the form; the proposer gets no Approve button
//   admin #2   approves: the restore runs into a Restored-<date> folder (the fake Graph shows it)
//   viewer     counts only - no names, no request form, no settings, no Ask
//   hostile    a user display name carrying markup stays text
//   brand off  an organisation whose brand does not switch the module on: the engine answers "not part of this installation"
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node m365-backup.test.js
const http = require('http'), fs = require('fs'), path = require('path'), os = require('os');
const DASH = path.resolve(__dirname, '../../ui'), ITAM = path.resolve(__dirname, '../../backend/itam');
const M = require(path.join(ITAM, 'engine/m365-backup')), FK = require(path.join(ITAM, 'tests/helpers/m365-backup-fakes')), { startApp } = require(path.join(ITAM, 'tests/helpers'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>';
let WHO = { user: 'syed.syn', role: 'admin' };
(async () => {
  const g = await FK.startFakeGraph({ users: [{ id: 'u1', upn: 'alice.syn@example.test', name: 'Alice Synthetic' }, { id: 'u2', upn: 'bob.syn@example.test', name: 'Bob ' + XSS }] });
  const e = await startApp({ noAi: true }), nas = fs.mkdtempSync(path.join(os.tmpdir(), 'm365bk-ui-'));
  const X = M.createM365Backup(e.app, { graphBase: g.base, loginBase: g.base, sleep: async () => {}, dir: path.join(e.dir, 'm365bk') });
  M.registerM365Backup(e.app.srv, e.app, X, { noTimer: true });
  const other = require(path.join(ITAM, 'engine/brand')).check(Object.assign({}, JSON.parse(fs.readFileSync(path.join(ITAM, 'engine/brand.default.json'), 'utf8')), { modules_on: [] }), 'synthetic other organisation');
  const XO = M.createM365Backup(e.app, { brand: other, dir: path.join(e.dir, 'm365bk-off') });
  let OFF = false;
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname.startsWith('/api/itam/m365-backup')) {
      if (OFF) { try { XO.view(WHO); } catch (x) { return json(x.status || 500, { error: x.message }); } }
      let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => {
        e.req(req.method, u.pathname + u.search, { body: b ? JSON.parse(b) : undefined, user: WHO.user, role: WHO.role }).then((r) => { res.writeHead(r.status, { 'Content-Type': r.headers['content-type'] || 'application/json' }); res.end(r.text); }, () => json(502, { error: 'engine down' })); }); return; }
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'not in this test (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/m365-backup.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async (wait) => { const p = await browser.newPage({ viewport: { width: 1500, height: 1000 } }); p.on('pageerror', (x) => { errs.push(x.message); if (process.env.DBG) console.log('PAGEERR', x.message, x.stack); }); p.on('dialog', (d) => d.accept('synthetic reason for the test'));
    await p.goto(base); await p.waitForSelector(wait || '#main:not([hidden])', { timeout: 15000 }); await p.waitForTimeout(300); return p; };
  const audits = () => e.app.store.auditTail(500);
  try {
    // an administrator sets it up through Settings
    let p = await open('#err .empty');
    ok(/not set up yet - connect the backup app and a storage target/.test(await p.textContent('#err')), 'not set up: says what to connect');
    ok(!(await p.$eval('#settings', (x) => x.hidden)), 'administrators see Settings');
    await p.fill('#a-backup-t', FK.T); await p.fill('#a-backup-c', FK.C); await p.fill('#a-backup-s', 'Synthetic-secret-0001'); await p.click('[data-app="backup"]'); await p.waitForTimeout(500);
    await p.selectOption('#tk', 'local'); await p.fill('#tid', 'nas1'); await p.fill('#tlabel', 'NAS SYN'); await p.fill('#tpath', nas); await p.click('#tsave'); await p.waitForTimeout(500);
    ok(e.app.store.collection('m365bk_cfg').get('app:backup') && e.app.store.collection('m365bk_cfg').get('target:nas1'), 'the app and the target saved by the engine');
    ok(!(await p.content()).includes('Synthetic-secret-0001'), 'the secret is never shown again');
    await p.close();
    // an operator backs up now and reads the page
    WHO = { user: 'nora.syn', role: 'operator' }; p = await open();
    await p.click('#runb'); await p.waitForFunction(() => /100%/.test(document.getElementById('kp').textContent) || /\S/.test(document.getElementById('err').textContent), null, { timeout: 30000 }).catch(() => null); await p.waitForTimeout(400);
    if (process.env.DBG) console.log('RUNS', JSON.stringify(e.app.store.collection('m365bk_runs').all()).slice(0, 600), await p.textContent('#err'));
    const kp = (await p.$eval('#kp', (x) => x.innerText)).replace(/\s+/g, ' ');
    ok(/Protected 100%/.test(kp) && /Mailboxes 2 \/ 2/.test(kp) && /SharePoint 1 \/ 1/.test(kp), 'the tiles: ' + kp);
    ok(await p.$eval('#cv-cov', (c) => !!(window.Chart && window.Chart.getChart(c))), 'the coverage chart is drawn');
    ok(/on target/.test(await p.textContent('#rpo')), 'RPO on target');
    ok(/Alice Synthetic/.test(await p.textContent('#runs')) && /ok/.test(await p.textContent('#runs')), 'runs with names for operators');
    ok(/NAS SYN/.test(await p.textContent('#storage')) && /off/.test(await p.textContent('#storage')), 'storage: the target, immutability off');
    ok(!(await p.$eval('#scopes', (x) => x.hidden)) && /alice\.syn@example\.test/.test(await p.textContent('#scopes')), 'the scope list for operators');
    ok(!(await p.evaluate(() => window.PWN)) && (await p.textContent('#scopes')).includes('Bob <img'), 'a hostile display name stays text');
    ok(audits().some((a) => a.action === 'm365backup.read.names' && a.by === 'nora.syn'), 'the read with names is audited');
    // propose a restore
    await p.selectOption('#rs', 'mail:u1'); await p.fill('#rr', 'restore the inbox after a mistake (synthetic)'); await p.click('#rgo');
    await p.waitForFunction(() => /MBR-00001/.test(document.getElementById('requests').textContent), null, { timeout: 8000 });
    ok(!(await p.$('[data-dec]')), 'the proposer sees no Approve button');
    ok(e.app.store.collection('m365bk_requests').get('MBR-00001').status === 'proposed', 'proposed in the engine');
    ok(await p.$('[data-q]') && !(await p.$eval('#ask', (x) => x.hidden)), 'operators can ask'); await p.close();
    // a different administrator approves: the restore runs into a Restored folder
    X.setApp('restore', { tenant_id: FK.T, client_id: FK.C, client_secret: 'Synthetic-secret-0001' }, { user: 'syed.syn', role: 'admin' });
    WHO = { user: 'huda.syn', role: 'admin' }; p = await open();
    await p.click('[data-dec="approved"]'); await p.waitForFunction(() => /restored to Restored-/.test(document.getElementById('requests').textContent), null, { timeout: 15000 });
    ok(g.created.some((x) => x.kind === 'mailFolder' && /^Restored-/.test(x.name)), 'the restore wrote only into a Restored folder');
    ok(audits().some((a) => a.action === 'm365backup.request.approve' && a.by === 'huda.syn'), 'the approval is audited'); await p.close();
    // a viewer: counts only
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open();
    const body = await p.textContent('body');
    ok(!/Alice Synthetic|alice\.syn|Bob </.test(body), 'a viewer sees no names');
    ok(await p.$eval('#scopes', (x) => x.hidden) && await p.$eval('#settings', (x) => x.hidden) && !(await p.$('#rgo')) && await p.$eval('#ask', (x) => x.hidden) && await p.$eval('#runb', (x) => x.hidden), 'no scope list, settings, request form, Ask or run button');
    ok(/Mailboxes 2 \/ 2/.test((await p.$eval('#kp', (x) => x.innerText)).replace(/\s+/g, ' ')), 'the counts are there');
    ok(!audits().some((a) => a.action === 'm365backup.read.names' && a.by === 'vera.syn'), 'a viewer read is not a names read'); await p.close();
    // an organisation without the module
    OFF = true; WHO = { user: 'syed.syn', role: 'admin' }; p = await open('#err .err');
    ok(/not part of this installation/.test(await p.textContent('#err')) && await p.$eval('#main', (x) => x.hidden), 'brand off: the page says it is not part of this installation'); await p.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); await e.close(); await g.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' m365-backup checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
