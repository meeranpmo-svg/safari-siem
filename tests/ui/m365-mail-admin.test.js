// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// M365 Email Administration (m365-mail-admin.html) with the REAL analysis (generated POC data over SYNTHETIC Exchange Online) behind a
// stub server: the score and tiles that open the filtered tab; findings that open the mailbox / rule; the mailboxes with quota bars and
// filters; the inbox rules with the forwarding-outside one; proposing a rule disable and a sign-in block with a reason; an approver
// approves another person's action, the person who asked the AI gets no Approve; the AI answer and a hostile rule name stay text; the
// action app form is for administrators and never shows a secret; a viewer sees counts only; not connected says what to do; POC mode;
// menu and installer.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node m365-mail-admin.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>';
const win = {}; new Function('window', fs.readFileSync(path.join(DASH, 'vendor/zyb-poc-m365mail.js'), 'utf8'))(win);
const BASE = win.ZYB_POC[0].data();
let WHO = { user: 'nora.poc', role: 'operator' }, posted = [], MODE = 'ok';
function view() { const v = JSON.parse(JSON.stringify(BASE)); v.role = WHO.role; v.rules[0].rule = XSS;
  if (MODE === 'off') { v.connected = false; v.at = null; }
  if (WHO.role === 'viewer') { delete v.mailboxes; delete v.rules; v.actions = 1; v.findings = v.findings.map((f) => Object.assign({}, f, { title: 'A mailbox: synthetic', user: undefined })); } return v; }
(async () => {
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/soc/m365/mailadmin' && req.method === 'GET') return json(200, view());
    if (u.pathname.startsWith('/api/soc/m365/mailadmin')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const body = b ? JSON.parse(b) : {}; posted.push({ url: u.pathname, method: req.method, body });
      if (/\/ask$/.test(u.pathname)) return json(200, { answer: 'A rule forwards outside: ' + XSS, proposed: ['MXA-00009'] });
      if (/\/actions$/.test(u.pathname)) return json(200, { id: 'MXA-00009', action: body.action, label: 'synthetic', status: 'proposed' });
      if (/\/read$/.test(u.pathname)) return json(200, { ok: true, mailboxes: 24, rules_read: 20, errors: {} });
      return json(200, { id: 'MXA-00002', status: 'approved', note: 'No action app is set' }); }); return; }
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'down (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/m365-mail-admin.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async (q) => { const p = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept(/rejected/.test(d.message()) ? 'not now (synthetic)' : 'forwards to a personal address, user confirmed it is not theirs (synthetic)'));
    await p.goto(base + (q || '?standalone=1')); await p.waitForSelector('#main:not([hidden])', { timeout: 15000 }); await p.waitForTimeout(300); return p; };
  try {
    let p = await open();
    const kp = (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/Mailboxes 24/.test(kp) && /Forwarding outside 1/.test(kp) && /Near their quota 4/.test(kp), 'tiles: ' + kp.slice(0, 200));
    ok(/mail health/.test(await p.textContent('#gauge')) && /forward/.test(await p.textContent('#ins')), 'score and insights');
    await p.click('#kp [data-go="mbx:near_quota"]'); ok((await p.$$('#tab tbody tr')).length === 4 && await p.$eval('#mf', (e) => e.value) === 'near_quota', 'a tile opens the filtered mailboxes');
    await p.click('#kp [data-go="rules:external-forward"]'); ok((await p.$$('#tab tbody tr')).length === 1 && /gmail\.com/.test(await p.textContent('#tab')), 'forwarding outside: the rule');
    ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(await p.textContent('#tab')), 'a hostile rule name stays text');
    await p.click('#tab [data-a="disable-rule"]'); await p.waitForTimeout(300);
    let pr = posted.find((x) => /\/actions$/.test(x.url)); ok(pr && pr.body.action === 'disable-rule' && /^[0-9a-f-]{36}$/.test(pr.body.user_id) && pr.body.rule_id && /not theirs/.test(pr.body.reason), 'a rule disable proposed with a reason');
    await p.click('#tabs [data-tab="rules"]'); await p.click('#tab [data-a="block-signin"]'); await p.waitForTimeout(300);
    pr = posted.filter((x) => /\/actions$/.test(x.url)).pop(); ok(pr.body.action === 'block-signin', 'a sign-in block proposed');
    await p.click('#find tr[data-fi="0"]'); ok(await p.$eval('#tabs [data-tab="rules"]', (b) => b.classList.contains('on')) || await p.$eval('#tabs [data-tab="mbx"]', (b) => b.classList.contains('on')), 'a finding opens its list');
    await p.click('#tabs [data-tab="health"]'); ok(/EX912345/.test(await p.textContent('#tab')) && /186420/.test(await p.textContent('#tab')), 'service health and the mail flow');
    await p.click('#tabs [data-tab="acts"]'); ok(!(await p.$('#tab [data-dec][data-id="MXA-00002"]')), 'the person who asked the AI gets no Approve');
    await p.fill('#q', 'anything forwarding outside?'); await p.click('#askb'); await p.waitForFunction(() => /forwards outside/.test(document.getElementById('ans').textContent));
    ok(!(await p.evaluate(() => window.PWN)) && /different person/.test(await p.textContent('#ans')), 'the AI answer stays text');
    ok(await p.$eval('#setc', (e) => e.hidden), 'the action app is for administrators'); await p.click('#readb'); await p.waitForTimeout(300); ok(posted.some((x) => /\/read$/.test(x.url)), 'read now'); await p.close();
    WHO = { user: 'syed.poc', role: 'admin' }; p = await open(); await p.click('#tabs [data-tab="acts"]'); await p.click('#tab [data-dec="approved"][data-id="MXA-00002"]'); await p.waitForTimeout(300);
    ok(posted.some((x) => /MXA-00002\/decide$/.test(x.url) && x.body.decision === 'approved'), 'an administrator approves another person\'s action');
    ok(!(await p.$eval('#setc', (e) => e.hidden)) && (await p.$eval('#as', (e) => e.type)) === 'password' && (await p.$eval('#as', (e) => e.value)) === '', 'the action app form, no secret shown');
    await p.fill('#ai', 'bbbbbbbb-1111-4222-8333-444444444444'); await p.fill('#as', 'Synthetic-ACT-secret-1'); await p.click('#savea'); await p.waitForTimeout(300);
    ok(posted.some((x) => /action-app$/.test(x.url) && x.method === 'PUT' && x.body.client_id.length === 36), 'the action app saved'); await p.close();
    WHO = { user: 'vera.poc', role: 'viewer' }; p = await open();
    const vt = await p.textContent('#tab'), vh = [await p.$eval('#readb', (e) => e.hidden), await p.$eval('#askc', (e) => e.hidden), !(await p.$('#main [data-a]'))];
    ok(/analysts and above/.test(vt) && vh.every(Boolean), 'a viewer: counts only, no actions (' + vt.slice(0, 80) + ' ' + vh.join(',') + ')'); await p.close();
    WHO = { user: 'nora.poc', role: 'operator' }; MODE = 'off'; p = await open(); ok(/not connected/.test(await p.textContent('#err')), 'not connected: what to do'); await p.close(); MODE = 'ok';
    p = await open('?poc=1&standalone=1'); ok((await p.$$('.zyb-poc-r.br')).length === 1, 'POC mode, one ribbon'); await p.close();
    ok(fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8').includes('"h": "m365-mail-admin.html"') && / m365-mail-admin\.html( |$)/m.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' m365-mail-admin checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
