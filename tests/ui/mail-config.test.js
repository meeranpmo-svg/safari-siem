// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Email Configuration Assistant (mail-config.html) with the REAL checks (generated POC data over SYNTHETIC DNS, Exchange Online and
// Mimecast) behind a stub server: the score and tiles that filter the checks; the area cards; "fix these first" opens the check with its
// evidence, why and fix with Copy PowerShell; search; an administrator confirms a Mimecast setting, accepts a risk with an end date,
// saves the domains, downloads the read-only script and uploads the read-out; an operator gets Check now and the AI box but no admin
// forms; a hostile evidence line and AI answer stay text; an analyst reads only; a viewer sees the refusal; POC mode; menu and installer.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node mail-config.test.js
const http = require('http'), fs = require('fs'), path = require('path'), os = require('os');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>';
const win = {}; new Function('window', fs.readFileSync(path.join(DASH, 'vendor/zyb-poc-mailcfg.js'), 'utf8'))(win);
const BASE = win.ZYB_POC[0].data();
let WHO = { user: 'nora.poc', role: 'operator' }, posted = [];
function view() { const v = JSON.parse(JSON.stringify(BASE)); v.checks.find((c) => c.id === 'EXO-INCONN').evidence.push(XSS); return v; }
(async () => {
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/soc/mail-config' && req.method === 'GET') return WHO.role === 'viewer' ? json(403, { error: 'forbidden' }) : json(200, view());
    if (u.pathname === '/api/soc/mail-config/script') return json(200, { file: 'sentra-mail-config-readout.ps1', script: '# read-only (synthetic)\nGet-OrganizationConfig' });
    if (u.pathname.startsWith('/api/soc/mail-config/')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const body = b ? JSON.parse(b) : {}; posted.push({ url: u.pathname, method: req.method, body });
      if (/\/ask$/.test(u.pathname)) return json(200, { answer: 'Move DMARC to reject after two weeks of clean reports: ' + XSS, injection_signals: [] });
      if (/\/check$/.test(u.pathname)) return json(200, view());
      if (/\/exo$/.test(u.pathname)) return json(200, { at: '2026-11-28T08:00:00Z', connectors: 2, view: view() });
      return json(200, { ok: true, until: body.until || '' }); }); return; }
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'down (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/mail-config.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const answers = [];
  const open = async (q, sel) => { const ctx = await browser.newContext({ viewport: { width: 1440, height: 1000 }, acceptDownloads: true }), p = await ctx.newPage(); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept(answers.shift() || 'synthetic'));
    await p.goto(base + (q || '?standalone=1')); await p.waitForSelector(sel || '#main:not([hidden])', { timeout: 15000 }); await p.waitForTimeout(300); return p; };
  try {
    let p = await open();
    const K = BASE.kpis, kp = (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(new RegExp('Fail ' + K.fail).test(kp) && new RegExp('Warn ' + K.warn).test(kp) && new RegExp('Not checked ' + K.not_checked).test(kp), 'tiles: ' + kp.slice(0, 160));
    ok(new RegExp(String(BASE.score)).test(await p.textContent('#gauge')), 'the score');
    ok((await p.$$('#steps li.done')).length >= 3 && /safari\.poc/.test(await p.textContent('#steps')), 'the four steps');
    await p.click('#kp [data-f="fail"]'); let rows = await p.$$('#list .ck'); ok(rows.length === K.fail && await p.$eval('#fs', (e) => e.value) === 'fail', 'a tile filters the checks (' + rows.length + ')');
    await p.click('#clr'); ok((await p.$$('#list .ck')).length === BASE.checks.length, 'show all');
    await p.click('#areas [data-area="Mimecast"]'); ok((await p.$$('#list .ck')).length === BASE.checks.filter((c) => c.area === 'Mimecast').length && !/Exchange Online/.test(await p.textContent('#list')), 'an area card filters');
    await p.click('#areas [data-area="Mimecast"]');
    const first = BASE.next[0]; await p.click('#next [data-go="' + first.id + '"]');
    const box = await p.textContent('#ck-' + first.id); ok(/Why it matters/.test(box) && /How to fix/.test(box), 'fix-first opens the check with why and fix');
    ok(!!(await p.$('#ck-' + first.id + ' [data-copy]')) === !!BASE.checks.find((c) => c.id === first.id).fix.ps, 'Copy PowerShell when there is a script');
    await p.click('#ck-EXO-INCONN [data-ck]'); ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(await p.textContent('#ck-EXO-INCONN')), 'a hostile evidence line stays text');
    await p.fill('#fq', 'smtp'); ok((await p.$$('#list .ck')).length >= 1 && (await p.$$('#list .ck')).length < BASE.checks.length, 'search'); await p.fill('#fq', '');
    ok(!(await p.$('#checkb[hidden]')) && !(await p.$eval('#askc', (e) => e.hidden)) && await p.$eval('#setc', (e) => e.hidden) && !(await p.$('[data-confirm],[data-accept]')), 'an operator: Check now and the AI, no admin forms');
    await p.click('#checkb'); await p.waitForTimeout(300); ok(posted.some((x) => /\/check$/.test(x.url)), 'check now');
    await p.fill('#q', 'how do I move DMARC to reject?'); await p.click('#askb'); await p.waitForFunction(() => /reject after/.test(document.getElementById('ans').textContent));
    ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(await p.textContent('#ans')), 'the AI answer stays text'); await p.close();

    WHO = { user: 'syed.poc', role: 'admin' }; p = await open();
    await p.click('#kp [data-f="not_checked"]'); const man = BASE.checks.find((c) => c.manual && c.status === 'not_checked');
    await p.click('#ck-' + man.id + ' [data-ck]'); answers.push('Gateway policy: Anti-Spoofing with SPF-based bypass for our domains (synthetic)'); await p.click('#ck-' + man.id + ' [data-confirm]'); await p.waitForTimeout(300);
    let pr = posted.find((x) => /\/confirm$/.test(x.url)); ok(pr && pr.body.check === man.id && /Anti-Spoofing/.test(pr.body.note), 'an administrator confirms a Mimecast setting');
    await p.click('#kp [data-f="warn"]'); const w = BASE.checks.find((c) => c.status === 'warn' && c.severity !== 'critical');
    await p.click('#ck-' + w.id + ' [data-ck]'); answers.push('the project domain is being retired in January (synthetic)', '2027-01-31'); await p.click('#ck-' + w.id + ' [data-accept]'); await p.waitForTimeout(300);
    pr = posted.find((x) => /\/accept$/.test(x.url)); ok(pr && pr.body.check === w.id && pr.body.until === '2027-01-31' && /retired/.test(pr.body.reason), 'a risk accepted with an end date');
    ok(!(await p.$eval('#setc', (e) => e.hidden)) && /safari-projects\.poc/.test(await p.$eval('#sd', (e) => e.value)), 'the settings form for administrators');
    await p.fill('#sd', 'safari.poc\nnew-domain.poc'); await p.fill('#ss', 'mc2026, mc2027'); await p.click('#saves'); await p.waitForTimeout(300);
    pr = posted.find((x) => /\/settings$/.test(x.url)); ok(pr && pr.method === 'PUT' && pr.body.domains.join() === 'safari.poc,new-domain.poc' && pr.body.mimecast_dkim_selectors.length === 2 && pr.body.gateway === 'mimecast', 'settings saved');
    const [dl] = await Promise.all([p.waitForEvent('download'), p.click('#dls')]); ok(dl.suggestedFilename() === 'sentra-mail-config-readout.ps1', 'the read-only script downloads');
    const f = path.join(os.tmpdir(), 'sentra-mail-config-synthetic.json'); fs.writeFileSync(f, JSON.stringify({ generated_by: 'sentra-mail-config', version: 1, at: '2026-11-28T08:00:00Z' }));
    await p.setInputFiles('#upf', f); await p.waitForTimeout(400); pr = posted.find((x) => /\/exo$/.test(x.url)); ok(pr && /sentra-mail-config/.test(pr.body.readout) && /uploaded/.test(await p.textContent('#err')), 'the read-out uploaded'); fs.unlinkSync(f); await p.close();

    WHO = { user: 'ali.poc', role: 'analyst' }; p = await open();
    ok(await p.$eval('#checkb', (e) => e.hidden) && await p.$eval('#askc', (e) => e.hidden) && await p.$eval('#setc', (e) => e.hidden), 'an analyst reads only'); await p.close();
    WHO = { user: 'vera.poc', role: 'viewer' }; p = await open('?standalone=1', '#err .err'); ok(/analysts and above/.test(await p.textContent('#err')) && await p.$eval('#main', (e) => e.hidden), 'a viewer: the refusal'); await p.close();
    WHO = { user: 'nora.poc', role: 'operator' }; p = await open('?poc=1&standalone=1'); ok((await p.$$('.zyb-poc-r.br')).length === 1, 'POC mode, one ribbon'); await p.close();
    ok(fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8').includes('"h": "mail-config.html"') && / mail-config\.html( |$)/m.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' mail-config checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
