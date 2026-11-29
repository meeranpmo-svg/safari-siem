// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Server Hardware (server-hardware.html) with the REAL engine (generated POC data over SYNTHETIC answers) behind a stub server: the
// HPE Blade Console - every enclosure drawn (bays by health, a powered-off blade, the UID light, the failed power supply on the rear,
// power against the usable redundant capacity); a bay clicked opens the blade; the iLO, iDRAC & Supermicro Consoles - a card per
// server, filters by vendor / health / text; a Dell server's detail (deductions, the failed supply and fan, firmware against the
// target, trends); proposing an action (a reason, the VMs acknowledged on a Hyper-V blade); approve and mark done; the unusual
// readings with why; findings with the fix; a hostile name stays text; the AI answer stays text; the sources for an administrator
// (Test, pin the certificate Test showed, the action login); an analyst reads only; a viewer sees the refusal; POC mode; menu,
// installer and the Integration Hub card.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node server-hardware.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>';
const win = {}; new Function('window', fs.readFileSync(path.join(DASH, 'vendor/zyb-poc-hw.js'), 'utf8'))(win);
const BASE = win.ZYB_POC[0].data();
let WHO = { user: 'nora.poc', role: 'operator' }, posted = [], SIEMUP = true, NOHOST = false; const siemAsked = [];
const SRC = [{ id: 'hw-010', kind: 'idrac', label: 'R740-01 (POC)', host: 'idrac-r740-01.safari.poc', pinned: false, presented: { fingerprint256: 'ab'.repeat(32), subject: 'CN=idrac' }, action_login: false, read_at: null, error: null },
  { id: 'hw-001', kind: 'oneview', label: 'OneView HQ (POC)', host: 'oneview.safari.poc', pinned: true, action_login: true, read_at: new Date().toISOString(), error: null }];
function view() { const v = JSON.parse(JSON.stringify(BASE)); if (NOHOST) v.blades[0].hostname = ''; v.findings[0].title += ' ' + XSS; v.blades[0].events.unshift({ at: new Date().toISOString(), severity: 'Warning', text: 'IML ' + XSS }); if (WHO.role === 'admin') v.sources = SRC; return v; }
(async () => {
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/itam/hw' && req.method === 'GET') return WHO.role === 'viewer' ? json(403, { error: 'forbidden' }) : json(200, view());
    if (u.pathname.startsWith('/api/itam/hw/')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const body = b ? JSON.parse(b) : {}; posted.push({ url: u.pathname, method: req.method, body });
      if (/\/actions$/.test(u.pathname)) return json(200, Object.assign({ id: 'HPA-00009', status: 'proposed' }, body));
      if (/\/ask$/.test(u.pathname)) return json(200, { answer: 'PS2 on DCR74002 failed: ' + XSS, proposed: [] });
      if (/\/test$/.test(u.pathname)) return json(200, { ok: false, message: 'certificate not trusted (synthetic)', presented: SRC[0].presented });
      if (/\/sync$/.test(u.pathname)) return json(200, { sources: [{ id: 'hw-010', label: 'R740-01 (POC)', ok: false, error: 'iDRAC rejected the login (HTTP 401)' }] });
      return json(200, { ok: true }); }); return; }
    // connected to the SIEM or not, by the host name each controller reports: HQHV01 sends logs, HQHV02 is silent, the rest not (synthetic)
    if (u.pathname === '/api/soc/netops/siem-presence' && req.method === 'POST') { if (!SIEMUP) return json(502, { error: 'down' }); let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const q = JSON.parse(b); siemAsked.push(q);
      json(200, { servers: q.servers.map((x) => Object.assign({ name: x.name, ip: x.ip }, /^HQHV01\./.test(x.name) ? { state: 'receiving', last_log: Date.now() - 120000, events_24h: 3100 } : /^HQHV02\./.test(x.name) ? { state: 'silent', last_log: Date.now() - 50 * 3600000, why: 'no log for 50 h <b>x</b>' } : { state: 'none', why: 'no log from this server in 30 days' })) }); }); return; }
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'down (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/server-hardware.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async (q, sel) => { const p = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept(d.type() === 'prompt' ? 'done in the iDRAC web interface' : undefined)); await p.goto(base + (q || '?view=blades&standalone=1')); await p.waitForSelector(sel || '#main:not([hidden])', { timeout: 15000 }); await p.waitForTimeout(300); return p; };
  const txt = (p, s) => p.$eval(s, (e) => e.innerText.replace(/\s+/g, ' '));
  try {
    let p = await open();
    const K = BASE.kpis, kp = await txt(p, '#kp'); ok(new RegExp('Servers ' + K.blades).test(kp) && new RegExp('Enclosures ' + K.enclosures).test(kp) && new RegExp('Unusual ' + K.anomalies).test(kp), 'tiles: ' + kp);
    ok(new RegExp('\\b' + BASE.score + '\\b').test(await p.textContent('#gauge')), 'the overall score'); ok(/HPE Blade Console/.test(await p.textContent('#ttl')), 'the blade view');
    ok((await p.$$('#encs svg')).length === 3 && /HQ-ENC-01/.test(await p.textContent('#encs')) && /DC-SYN-01/.test(await p.textContent('#encs')), 'three enclosures drawn');
    ok((await p.$$('#encs g.bay[data-b]')).length === 17, 'every blade in its bay: ' + (await p.$$('#encs g.bay[data-b]')).length);
    ok(/OFF/.test(await p.textContent('#encs')) && (await p.$$('#encs circle[fill="#58a6ff"]')).length >= 1, 'a powered-off blade, the UID light');
    ok((await p.$$('#encs rect[stroke="#ff7b72"]')).length >= 1, 'the failed power supply on the rear');
    ok(/allocated 5480 W of 5300 W usable after a failure/.test(await txt(p, '#encs')), 'power against the usable redundant capacity');
    ok(/read through each blade's iLO only/.test(await txt(p, '#encs')), 'an enclosure seen only through iLO says what to connect');
    await p.click('#encs g.bay[data-b="rf:hw-002"]'); await p.waitForSelector('#det:not([hidden]) h2'); let det = await txt(p, '#det');
    ok(/HQSQL02/.test(det) && /Why the score/.test(det) && /PROC 2 DIMM 7/.test(det) && /Corrected Memory Error/.test(det), 'a bay clicked: the blade, its DIMMs and IML');
    const an = await txt(p, '#an'); ok(/memory errors/.test(an) && /Theil-Sen/.test(an) && /hot for its load/.test(an) && /inlet temperature/.test(an), 'unusual readings with why: ' + an.slice(0, 160));
    const fi = await txt(p, '#fi'); ok(/power redundancy is not real/.test(fi) && /no partner/.test(fi) && /likely to fail/.test(fi) && /Replace/.test(fi), 'findings with the fix');
    ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(fi), 'a hostile name stays text');
    ok(/Behind/.test(await txt(p, '#fw')) && /DCR74003/.test(await txt(p, '#fw')), 'firmware drift');
    // the consoles
    await p.click('#tb-servers'); await p.waitForTimeout(200); ok(/iLO, iDRAC & Supermicro Consoles/.test(await p.textContent('#ttl')) && /view=servers/.test(p.url()), 'the consoles tab');
    ok((await p.$$('#cards .sv')).length === K.blades, 'a card per server');
    await p.selectOption('#fv', 'Dell'); ok((await p.$$('#cards .sv')).length === 6, 'Dell only'); await p.selectOption('#fv', 'Supermicro'); ok((await p.$$('#cards .sv')).length === 2, 'Supermicro only');
    await p.selectOption('#fv', ''); await p.fill('#fq', 'DL380'); ok((await p.$$('#cards .sv')).length === 2, 'search'); await p.fill('#fq', '');
    await p.click('#cards .sv[data-b="rf:hw-011"]'); await p.waitForFunction(() => /DCR74002/.test(document.querySelector('#det h2').textContent)); det = await txt(p, '#det');
    ok(/power supply\(ies\) not OK/.test(det) && /PS2 · 1100 W Critical/.test(det) && /Fan 2 · 0 rpm Critical/.test(det) && /service tag POC7101/.test(det) && /iDRAC9/.test(det), 'a Dell server: deductions, the failed supply and fan');
    ok((await p.$$('#det .trend svg polyline')).length === 3, 'its trends drawn');
    await p.selectOption('#act', 'uid_on'); await p.fill('#why', 'short'); await p.click('#prop'); ok(/at least 10 characters/.test(await p.textContent('#err')) && !posted.length, 'a reason is required');
    await p.fill('#why', 'find it for the PS2 swap (synthetic)'); await p.click('#prop'); await p.waitForTimeout(300);
    ok(posted.some((x) => x.url === '/api/itam/hw/actions' && x.body.blade === 'rf:hw-011' && x.body.action === 'uid_on'), 'an action proposed');
    const hvB = BASE.blades.find((b) => b.hyperv && b.hyperv.running.length && b.power === 'On'); await p.click('#cards .sv[data-b="' + hvB.id + '"]'); await p.waitForSelector('#vack');
    await p.selectOption('#act', 'shutdown'); await p.check('#vack'); await p.fill('#why', 'DIMM swap in the window (synthetic)'); await p.click('#prop'); await p.waitForTimeout(300);
    ok(posted.some((x) => x.body.blade === hvB.id && x.body.action === 'shutdown' && x.body.vms_ack === true), 'the VMs acknowledged for a shutdown');
    await p.click('[data-done="HPA-00002"]'); await p.waitForTimeout(300); ok(posted.some((x) => /HPA-00002\/done$/.test(x.url) && /iDRAC/.test(x.body.note)), 'an approved action marked done');
    await p.fill('#q', 'what failed on DCR74002?'); await p.click('#askb'); await p.waitForFunction(() => /PS2 on/.test(document.getElementById('ans').textContent)); ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(await p.textContent('#ans')), 'the AI answer stays text');
    ok(await p.$eval('#srcc', (e) => e.hidden) && !(await p.$('[data-dec]')), 'an operator: no sources, no approval');
    await p.click('#sync'); await p.waitForTimeout(300); ok(/not read: R740-01 \(POC\) \(iDRAC rejected the login/.test(await p.textContent('#err')), 'read now: who could not be read');
    await p.close();
    // an administrator: approve, the sources
    // connected to the SIEM or not: each server's operating system, by the host name its controller reports
    p = await open('?view=servers&standalone=1'); await p.waitForFunction(() => /\d+ \/ \d+/.test((document.querySelector('#siemt .v') || {}).textContent || ''));
    const sq = siemAsked[siemAsked.length - 1].servers; ok(sq.length === BASE.blades.filter((b) => b.hostname).length && sq.some((x) => x.name === 'HQHV01.safari.poc'), 'one question, by the reported host names: ' + sq.length);
    ok(/SIEM connected/.test(await p.textContent('#cards')) && /SIEM silent/.test(await p.textContent('#cards')) && /not in SIEM/.test(await p.textContent('#cards')), 'each card: its SIEM state');
    ok(/1 \/ \d+/.test(await txt(p, '#siemt .v')) && /not sending logs/.test(await txt(p, '#siemt')), 'the tile: ' + await txt(p, '#siemt'));
    await p.click('#cards .sv[data-b="' + BASE.blades.find((b) => /^HQHV02\./.test(b.hostname)).id + '"]'); await p.waitForSelector('#det:not([hidden])');
    ok(/SIEM silent no log for 50 h <b>x<\/b>/.test(await txt(p, '#det')) && !(await p.$('#det p b')), 'the server: the state and why, escaped'); await p.close();
    NOHOST = true; p = await open('?view=servers&standalone=1'); await p.waitForFunction(() => /\d+ \/ \d+/.test((document.querySelector('#siemt .v') || {}).textContent || ''));
    ok(/SIEM: host name not known/.test(await p.textContent('#cards')) && /1 without a host name/.test(await txt(p, '#siemt')), 'a controller that reports no host name: said, not "not in SIEM"'); await p.close(); NOHOST = false;
    SIEMUP = false; p = await open('?view=servers&standalone=1'); await p.waitForFunction(() => /SIEM unknown/.test(document.getElementById('cards').textContent));
    ok(!/not in SIEM/.test(await p.textContent('#cards')), 'the SIEM not answering: unknown, never "not in SIEM"'); await p.close(); SIEMUP = true;
    WHO = { user: 'sara.poc', role: 'admin' }; p = await open('?view=servers&standalone=1');
    await p.click('[data-dec="approved"][data-id="HPA-00001"]'); await p.waitForTimeout(300); ok(posted.some((x) => /HPA-00001\/decide$/.test(x.url) && x.body.decision === 'approved'), 'an administrator approves');
    ok(!(await p.$eval('#srcc', (e) => e.hidden)) && /idrac-r740-01\.safari\.poc/.test(await txt(p, '#srcs')), 'the sources for an administrator');
    await p.click('[data-pin="hw-010"]'); await p.waitForTimeout(300); ok(posted.some((x) => /hw-010\/pin$/.test(x.url) && x.body.fingerprint === 'ab'.repeat(32)), 'pin the certificate Test showed');
    await p.fill('[data-u="hw-010"]', 'act-idrac'); await p.fill('[data-p="hw-010"]', 'Synthetic-Act-1'); await p.click('[data-setact="hw-010"]'); await p.waitForTimeout(300);
    ok(posted.some((x) => /hw-010\/action-login$/.test(x.url) && x.method === 'PUT' && x.body.username === 'act-idrac'), 'the action login set');
    await p.click('[data-test="hw-010"]'); await p.waitForTimeout(300); ok(posted.some((x) => /hw-010\/test$/.test(x.url)), 'Test'); await p.close();
    WHO = { user: 'ana.poc', role: 'analyst' }; p = await open('?view=servers&standalone=1'); await p.click('#cards .sv'); await p.waitForSelector('#det:not([hidden])');
    ok(await p.$eval('#askc', (e) => e.hidden) && !(await p.$('#prop')) && await p.$eval('#sync', (e) => e.hidden), 'an analyst reads only'); await p.close();
    WHO = { user: 'vera.poc', role: 'viewer' }; p = await open('?standalone=1', '#err .err'); ok(/viewers and above|forbidden/.test(await p.textContent('#err')), 'a viewer: the refusal shown'); await p.close();
    WHO = { user: 'nora.poc', role: 'operator' }; p = await open('?poc=1&view=blades&standalone=1'); ok((await p.$$('.zyb-poc-r.br')).length === 1, 'POC mode, one ribbon'); await p.close();
    const nav = fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8');
    ok(nav.includes('"h": "server-hardware.html?view=blades"') && nav.includes('"h": "server-hardware.html?view=servers"') && / server-hardware\.html( |$)/m.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entries and installer');
    ok(/id:'srvhw'/.test(fs.readFileSync(path.join(DASH, 'connections.html'), 'utf8')), 'the Integration Hub card');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' server-hardware checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
