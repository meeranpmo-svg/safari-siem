// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// FortiGate Traffic Logging (fortigate-logging.html) with the REAL analysis (generated POC data over a SYNTHETIC estate) behind a stub
// server: tiles that filter the rules; FortiGates worst first with their findings, log destinations and what arrived; watched rules
// named; an operator selects rules and proposes "log all sessions" with a reason (refused without either); a standalone FortiGate
// gets the FortiOS commands, not a proposal; a hostile rule name stays text; an administrator's settings; an analyst reads only; a
// viewer sees the refusal; not checked yet; POC mode; menu and installer.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node fortigate-logging.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>';
const win = {}; new Function('window', fs.readFileSync(path.join(DASH, 'vendor/zyb-poc-fgtlogging.js'), 'utf8'))(win);
const BASE = win.ZYB_POC[0].data();
let WHO = { user: 'nora.poc', role: 'operator' }, posted = [], MODE = 'ok';
function view() { if (MODE === 'empty') return { at: null, devices: [], kpis: null, settings: BASE.settings, watch_resolved: [] }; const v = JSON.parse(JSON.stringify(BASE)); v.devices.find((d) => d.name === 'FGT-HQ-POC').rules.find((r) => r.id === 17).name = XSS; return v; }
(async () => {
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/soc/netops/fgt-logging' && req.method === 'GET') return WHO.role === 'viewer' ? json(403, { error: 'forbidden' }) : json(200, view());
    if (u.pathname.startsWith('/api/soc/netops/fgt-logging/')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const body = b ? JSON.parse(b) : {}; posted.push({ url: u.pathname, method: req.method, body });
      if (/\/check$/.test(u.pathname)) return json(200, view());
      if (/\/propose$/.test(u.pathname)) return json(200, { proposed: body.policyids.map((id, i) => ({ id: 'CHG-00' + (i + 1), status: 'proposed' })), note: 'A different person with the firewall approval scope approves each change in FortiGate Fleet -> Changes.' });
      return json(200, { ok: true }); }); return; }
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'down (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/fortigate-logging.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async (q, sel) => { const p = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message));
    await p.goto(base + (q || '?standalone=1')); await p.waitForSelector(sel || '#main:not([hidden])', { timeout: 15000 }); await p.waitForTimeout(300); return p; };
  try {
    let p = await open();
    const K = BASE.kpis, kp = (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(new RegExp('Watched rules not logging all ' + K.watched_bad).test(kp) && new RegExp('Security events only ' + K.utm).test(kp) && /Nothing arriving 1/.test(kp), 'tiles: ' + kp);
    ok(/dc01\.safari\.poc/.test(await p.textContent('#watch')) && /389, 636, 3268, 3269/.test(await p.textContent('#watch')), 'what is watched, on which ports');
    const order = await p.$$eval('#list .dv', (d) => d.map((x) => x.id.replace('dv-', ''))); ok(order[order.length - 1] === 'FGT-DC-POC', 'the FortiGate that logs everything last: ' + order.join(', '));
    await p.click('#kp [data-f="bad"]'); let rows = await p.$$eval('#list tbody tr', (r) => r.length); ok(rows === K.watched_bad && /carries/.test(await p.textContent('#list')), 'a tile filters to the watched rules not logging all (' + rows + ')');
    ok(/Users to AD/.test(await p.textContent('#dv-FGT-HQ-POC')) && /security events only/.test(await p.textContent('#dv-FGT-HQ-POC')), 'the HQ rule to the DCs logs security events only');
    ok(/SIEM 24 h: 0 traffic, 310 other/.test(await p.textContent('#dv-FGT-SITE-POC')) && /no traffic log/.test(await p.textContent('#dv-FGT-SITE-POC')), 'only security events arriving from the site');
    ok(/forward them to the SIEM/.test(await p.textContent('#dv-FGT-SITE-POC')), 'FortiAnalyzer must forward');
    await p.click('#kp [data-f="bad"]'); await p.click('#dv-FGT-HQ-POC [data-dv]');
    ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(await p.textContent('#dv-FGT-HQ-POC')), 'a hostile rule name stays text');
    ok(/this platform/.test(await p.textContent('#dv-FGT-HQ-POC')), 'syslog to this platform said');
    await p.click('[data-prop="FGT-HQ-POC"]'); ok(/Select the rules/.test(await p.textContent('#err')), 'nothing selected - said');
    await p.check('[data-sel="FGT-HQ-POC|12"]'); await p.check('[data-sel="FGT-HQ-POC|13"]'); ok(!(await p.$('[data-sel="FGT-HQ-POC|14"]')), 'a rule logging all has no box');
    await p.fill('#rs-FGT-HQ-POC', 'short'); await p.click('[data-prop="FGT-HQ-POC"]'); ok(/at least 10 characters/.test(await p.textContent('#err')), 'a reason is required');
    await p.fill('#rs-FGT-HQ-POC', 'LDAPS to the domain controllers must reach the SIEM (synthetic)'); await p.click('[data-prop="FGT-HQ-POC"]'); await p.waitForTimeout(300);
    const pr = posted.find((x) => /\/propose$/.test(x.url)); ok(pr && pr.body.device === 'FGT-HQ-POC' && pr.body.policyids.join() === '12,13' && /reach the SIEM/.test(pr.body.reason), 'proposed with the rules and the reason: ' + JSON.stringify(pr && pr.body));
    ok(/2 change\(s\) proposed: CHG-001, CHG-002/.test(await p.textContent('#err')) && /different person/.test(await p.textContent('#err')), 'the changes and who approves');
    await p.click('#dv-FGT-BR-POC [data-dv]'); const br = await p.textContent('#dv-FGT-BR-POC');
    ok(/Standalone FortiGate/.test(br) && /edit 2\s+set logtraffic all/.test(await p.textContent('#cli-FGT-BR-POC')) && !(await p.$('[data-prop="FGT-BR-POC"]')) && !(await p.$('#dv-FGT-BR-POC [data-sel]')), 'a standalone FortiGate: the commands, no proposal');
    await p.fill('#fq', 'erp'); ok((await p.$$('#list .dv')).length === 1, 'search finds the FortiGate with the ERP rule'); await p.fill('#fq', '');
    ok(await p.$eval('#setc', (e) => e.hidden), 'settings are for administrators');
    await p.click('#checkb'); await p.waitForTimeout(300); ok(posted.some((x) => /\/check$/.test(x.url)), 'check now'); await p.close();

    WHO = { user: 'syed.poc', role: 'admin' }; p = await open();
    await p.fill('#sw', '10.20.5.0/24\n10.20.6.7'); await p.fill('#sp', '389, 636'); await p.uncheck('#su'); await p.click('#saves'); await p.waitForTimeout(300);
    const st = posted.find((x) => /\/settings$/.test(x.url)); ok(st && st.method === 'PUT' && st.body.watch.join() === '10.20.5.0/24,10.20.6.7' && st.body.ports.join() === '389,636' && st.body.use_dcs === false, 'settings saved'); await p.close();
    WHO = { user: 'ana.poc', role: 'analyst' }; p = await open(); await p.click('#dv-FGT-HQ-POC [data-dv]');
    ok(await p.$eval('#checkb', (e) => e.hidden) && !(await p.$('[data-sel]')) && !(await p.$('[data-prop]')), 'an analyst reads only'); await p.close();
    WHO = { user: 'vera.poc', role: 'viewer' }; p = await open('?standalone=1', '#err .err'); ok(/analysts and above/.test(await p.textContent('#err')), 'a viewer: the refusal'); await p.close();
    WHO = { user: 'nora.poc', role: 'operator' }; MODE = 'empty'; p = await open(); ok(/Not checked yet - press Check now/.test(await p.textContent('#list')), 'not checked yet: what to do'); await p.close(); MODE = 'ok';
    p = await open('?poc=1&standalone=1'); ok((await p.$$('.zyb-poc-r.br')).length === 1, 'POC mode, one ribbon'); await p.close();
    ok(fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8').includes('"h": "fortigate-logging.html"') && / fortigate-logging\.html( |$)/m.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' fortigate-logging checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
