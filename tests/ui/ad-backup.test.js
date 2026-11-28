// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// AD Object Backup & Recovery (ad-backup.html) with the REAL comparison and anomaly detection (generated POC data over SYNTHETIC
// snapshots) behind a stub server: the hero (newest snapshot, Recycle Bin), tiles, the changes-per-day chart with the unusual day
// marked, the anomalies with why and the SIEM query; a snapshot's changes filtered; one object across the snapshots and "restore as it
// was"; undo selected changes; submit a plan; an administrator approves another person's Recycle Bin restore (not their own) and sees
// the script; a hostile name stays text; the AI answer; a viewer sees counts only; no snapshot yet; POC mode; menu and installer.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node ad-backup.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>';
const win = {}; new Function('window', fs.readFileSync(path.join(DASH, 'vendor/zyb-poc-adbackup.js'), 'utf8'))(win);
const [PV, PC, PO] = win.ZYB_POC, BASE = PV.data();
let WHO = { user: 'omar.poc', role: 'operator' }, posted = [], MODE = 'ok';
function view() { if (MODE === 'empty') return Object.assign({}, BASE, { latest: null, kpis: null, snapshots: [], trend: [], anomalies: [], plans: [], findings: [{ sev: 'high', text: 'No snapshot yet - take one (it needs the directory connection).' }] }); const v = JSON.parse(JSON.stringify(BASE)); if (WHO.role === 'viewer') { v.plans = []; v.anomalies = v.anomalies.map((a) => Object.assign({}, a, { why: a.why.replace(/: .*$/, '') })); } return v; }
(async () => {
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/itam/ad-backup' && req.method === 'GET') return json(200, view());
    if (/\/changes$/.test(u.pathname)) { const r = PC.data(u); if (r.changes[0]) r.changes[0] = Object.assign({}, r.changes[0], { name: XSS, sam: XSS }); return json(200, r); }
    if (u.pathname === '/api/itam/ad-backup/object') return json(200, PO.data(u));
    if (/\/script$/.test(u.pathname)) return json(200, { id: 'ADR-00002', script: 'Get-ADObject -Filter ... | Restore-ADObject (synthetic)', sha256: 'b'.repeat(64) });
    if (u.pathname.startsWith('/api/itam/ad-backup/')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const body = b ? JSON.parse(b) : {}; posted.push({ url: u.pathname, method: req.method, body });
      if (/\/snapshot$/.test(u.pathname)) return json(200, { id: 'ADB-SYN', counts: { objects: 233 }, change: { total: 4, anomalies: [] } });
      if (/\/plans$/.test(u.pathname)) return json(200, { id: 'ADR-00009', actions: [{}, {}], objects: body.changes ? body.changes.length : 1 });
      if (/\/submit$/.test(u.pathname)) return json(200, { id: 'ADR-00001', status: 'submitted', requests: [{ request: 'adr_1', status: 'pending' }] });
      if (/\/ask$/.test(u.pathname)) return json(200, { answer: 'A script disabled 38 accounts in Jubail: ' + XSS, drafted: ['ADR-00010'], injection_signals: [] });
      return json(200, { ok: true }); }); return; }
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'down (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/ad-backup.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const answers = [];
  const open = async (q, sel) => { const p = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept(answers.shift() || 'restored after the night script (synthetic)'));
    await p.goto(base + (q || '?standalone=1')); await p.waitForSelector(sel || '#main:not([hidden])', { timeout: 15000 }); await p.waitForTimeout(300); return p; };
  const txt = (p, s) => p.$eval(s, (e) => e.innerText.replace(/\s+/g, ' '));
  try {
    let p = await open();
    const hero = await txt(p, '#hero'); ok(/Newest snapshot/.test(hero) && /AD Recycle Bin: on/.test(hero) && /users · 60 computers/.test(hero), 'the hero: newest snapshot, counts, Recycle Bin: ' + hero.slice(0, 160));
    const kp = await txt(p, '#kp'); ok(new RegExp('Snapshots kept ' + BASE.kpis.snapshots).test(kp) && /Unusual \(30 days\) 3/.test(kp), 'tiles: ' + kp);
    ok((await p.$$('#chart rect')).length > 10 && /◆/.test(await p.textContent('#chart')) && /disabled/.test(await p.textContent('#lg')), 'the chart, the unusual day marked, the legend');
    const an = await txt(p, '#an'); ok(/\d+ disabled in 24 h - typically/.test(an) && /event_code:4725/.test(an) && /Domain Admins/.test(an) && /one OU/.test(an), 'anomalies: why, the SIEM query, privileged, concentrated');
    await p.click('#an [data-snap]'); await p.waitForFunction(() => /change\(s\) since/.test(document.getElementById('chct').textContent));
    ok(/disabled/.test(await txt(p, '#chs')) && !(await p.evaluate(() => window.PWN)) && /<img/.test(await txt(p, '#chs')), 'a snapshot\'s changes; a hostile name stays text');
    await p.selectOption('#ft', 'privileged'); await p.waitForFunction(() => document.querySelectorAll('#chs tbody tr').length === 1); ok(/Domain Admins/.test(await txt(p, '#chs')), 'filtered to the privileged change');
    await p.click('#undo'); ok(/Select the changes/.test(await p.textContent('#err')), 'nothing selected - said');
    await p.check('#chs [data-pick="0"]'); await p.click('#undo'); ok(/Clear the filter/.test(await p.textContent('#err')), 'undo counts in the full list - asked to clear the filter');
    await p.selectOption('#ft', ''); await p.waitForFunction(() => document.querySelectorAll('#chs tbody tr').length > 5); await p.check('#chs [data-pick="1"]'); await p.check('#chs [data-pick="2"]'); await p.click('#undo'); await p.waitForTimeout(300);
    let pr = posted.find((x) => /\/plans$/.test(x.url)); ok(pr && pr.body.changes.join() === '1,2' && pr.body.snapshot && /night script/.test(pr.body.reason), 'undo the selected changes: a plan from the snapshot before');
    await p.fill('#oq', 'lama31'); await p.click('#ob'); await p.waitForSelector('#obj .tl'); ok(/deleted since/.test(await txt(p, '#obj')) && (await p.$$('#obj .v.gone')).length >= 1, 'one object across the snapshots: deleted since');
    await p.click('#obj [data-rest]'); await p.waitForTimeout(300); pr = posted.filter((x) => /\/plans$/.test(x.url)).pop(); ok(pr.body.guid && pr.body.snapshot, 'restore as it was: a plan for that object');
    ok(!(await p.$('[data-sub="ADR-00001"]')), 'a submitted plan has no Submit');
    ok(!(await p.$('[data-dec]')) && !(await p.$('[data-sc]')), 'an operator does not decide and does not see scripts');
    ok(/Restore .* from the AD Recycle Bin/.test(await txt(p, '#plans')) && /by hand|AD Management/.test(await txt(p, '#plans')), 'plans: the Recycle Bin restore and the requests');
    await p.fill('#q', 'why were so many accounts disabled?'); await p.click('#askb'); await p.waitForFunction(() => /disabled 38/.test(document.getElementById('ans').textContent));
    ok(!(await p.evaluate(() => window.PWN)) && /ADR-00010/.test(await p.textContent('#ans')), 'the AI answer stays text; its draft is named');
    ok(await p.$eval('#setc', (e) => e.hidden), 'settings are for administrators');
    await p.click('#snapb'); await p.waitForTimeout(300); ok(posted.some((x) => /\/snapshot$/.test(x.url)) && /Snapshot ADB-SYN: 233 objects/.test(await p.textContent('#err')), 'snapshot now'); await p.close();

    WHO = { user: 'syed.poc', role: 'admin' }; p = await open();
    ok(!!(await p.$('[data-dec="approved"][data-id="ADR-00002"]')), 'an administrator approves another person\'s Recycle Bin restore');
    await p.click('[data-dec="approved"][data-id="ADR-00002"]'); await p.waitForTimeout(300); ok(posted.some((x) => /ADR-00002\/decide$/.test(x.url) && x.body.decision === 'approved'), 'approved');
    ok(!(await p.$eval('#setc', (e) => e.hidden)) && await p.$eval('#sk', (e) => e.value) === '35', 'settings for administrators');
    await p.fill('#sk', '60'); await p.click('#saves'); await p.waitForTimeout(300); ok(posted.some((x) => /\/settings$/.test(x.url) && x.method === 'PUT' && x.body.keep_days === 60), 'settings saved'); await p.close();
    WHO = { user: 'nora.poc', role: 'admin' }; p = await open(); ok(!(await p.$('[data-dec][data-id="ADR-00002"]')), 'no Approve for the person who planned and submitted it'); await p.close();

    WHO = { user: 'vera.poc', role: 'viewer' }; p = await open();
    ok(await p.$eval('#objc', (e) => e.hidden) && await p.$eval('#plc', (e) => e.hidden) && await p.$eval('#snapb', (e) => e.hidden) && !/saad|lama/i.test(await txt(p, '#an')), 'a viewer: counts and kinds, no names, no recovery'); await p.close();
    WHO = { user: 'omar.poc', role: 'operator' }; MODE = 'empty'; p = await open(); ok(/No snapshot yet/.test(await txt(p, '#hero')) && /Snapshot now/.test(await txt(p, '#hero')), 'no snapshot yet: what to do'); await p.close(); MODE = 'ok';
    p = await open('?poc=1&standalone=1'); ok((await p.$$('.zyb-poc-r.br')).length === 1, 'POC mode, one ribbon'); await p.fill('#oq', 'saad'); await p.click('#ob'); await p.waitForSelector('#obj .tl'); ok(/Saad/.test(await txt(p, '#obj')), 'POC: an object from the POC data'); await p.close();
    ok(fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8').includes('"h": "ad-backup.html"') && / ad-backup\.html( |$)/m.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' ad-backup checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
