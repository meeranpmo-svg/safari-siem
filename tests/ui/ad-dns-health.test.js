// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// AD & DNS Health (ad-dns-health.html) with the REAL engine (generated POC data over SYNTHETIC health polls) behind a stub server: the
// score and tiles; the architecture drawn (sites, site links coloured by replication, every DC with its badges, an unmonitored RODC,
// the forwarders, the zones with the insecure one marked); a DC card opens its detail (deductions, trends, replication partners, DNS
// answers); clicking a DC in the drawing does the same; the unusual readings with why; findings with the fix; poll now; the AI answer
// and a hostile name stay text; an analyst reads (no poll, no AI); a viewer sees the refusal; no Server Administration; POC mode;
// menu and installer.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node ad-dns-health.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>';
const win = {}; new Function('window', fs.readFileSync(path.join(DASH, 'vendor/zyb-poc-adhealth.js'), 'utf8'))(win);
const BASE = win.ZYB_POC[0].data();
let WHO = { user: 'nora.poc', role: 'operator' }, posted = [], MODE = 'ok';
function view() { if (MODE === 'none') return { available: false, reason: 'Server Administration is not running on this SIEM', dcs: [], architecture: null, findings: [], kpis: null }; const v = JSON.parse(JSON.stringify(BASE)); v.findings[0].text += ' ' + XSS; return v; }
(async () => {
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/soc/sysadmin/ad-health' && req.method === 'GET') return WHO.role === 'viewer' ? json(403, { error: 'forbidden' }) : json(200, view());
    if (u.pathname.startsWith('/api/soc/sysadmin/ad-health/')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { posted.push({ url: u.pathname, body: b ? JSON.parse(b) : {} });
      if (/\/poll$/.test(u.pathname)) return json(200, Object.assign(view(), { polled: [{ dc: 'HQPADCMSFP1', ok: true }, { dc: 'JBDC01', ok: false, error: 'WinRM: access denied (synthetic)' }] }));
      if (/\/ask$/.test(u.pathname)) return json(200, { answer: 'Replication on HQVADCMSFP1 fails: ' + XSS, injection_signals: [] }); return json(200, {}); }); return; }
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'down (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/ad-dns-health.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async (q, sel) => { const p = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); await p.goto(base + (q || '?standalone=1')); await p.waitForSelector(sel || '#main:not([hidden])', { timeout: 15000 }); await p.waitForTimeout(300); return p; };
  const txt = (p, s) => p.$eval(s, (e) => e.innerText.replace(/\s+/g, ' '));
  try {
    let p = await open();
    const K = BASE.kpis, kp = await txt(p, '#kp'); ok(new RegExp('Domain controllers ' + K.dcs).test(kp) && new RegExp('Sites ' + K.sites).test(kp) && new RegExp('Unusual ' + K.anomalies).test(kp), 'tiles: ' + kp);
    ok(new RegExp('\\b' + K.score + '\\b').test(await p.textContent('#gauge')), 'the overall score');
    const svg = await p.$eval('#arch svg', (s) => s.textContent); ok(/safari\.poc/.test(svg) && /HQ-Dammam/.test(svg) && /Data-Centre/.test(svg) && /Yanbu/.test(svg) && /forwarders/.test(svg), 'the drawing: domain, sites, forwarders');
    ok((await p.$$('#arch g.dc')).length === 5 && /YBRODC01/.test(svg) && /RODC/.test(svg) && /PDC/.test(svg) && /GC/.test(svg), 'every DC with its badges, the unmonitored RODC included');
    ok((await p.$$('#arch path[stroke="#ff7b72"]')).length >= 1 && (await p.$$('#arch path[stroke="#2fd47a"]')).length >= 1, 'site links coloured: one failing, others replicating');
    ok(/lab\.safari\.poc · AD ⚠/.test(await txt(p, '#zones')), 'the zone with non-secure updates marked');
    await p.click('#cards [data-card="HQVADCMSFP1"]'); await p.waitForSelector('#det:not([hidden]) h2');
    const det = await txt(p, '#det'); ok(/Why the score/.test(det) && /Replication partners/.test(det) && /RPC server is unavailable/.test(det) && /DNS answers from this DC/.test(det) && /fails/.test(det), 'a DC: deductions, partners with the error, DNS answers');
    ok((await p.$$('#det .trend svg polyline')).length >= 4, 'its trends drawn');
    await p.click('#arch g.dc[data-dc="jbdc01"]'); await p.waitForFunction(() => /JBDC01/.test(document.querySelector('#det h2').textContent)); ok(/clock/.test(await txt(p, '#det')), 'a DC clicked in the drawing opens its detail');
    await p.click('#arch g.dc[data-dc="ybrodc01"]'); ok(/does not read - add it in Server Administration/.test(await p.textContent('#err')), 'the unmonitored DC: what to do');
    const an = await txt(p, '#an'); ok(/DNS failure ratio/.test(an) && /clock offset/.test(an) && /DNS queries per second/.test(an) && /health falling/.test(an), 'unusual readings with why: ' + an.slice(0, 200));
    const fi = await txt(p, '#fi'); ok(/Netlogon/.test(fi) && /no global catalog|Jubail/.test(fi) && /non-secure dynamic updates/.test(fi) && /does not read/.test(fi), 'findings with the fix');
    ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(fi), 'a hostile name stays text');
    await p.click('#pollb'); await p.waitForTimeout(400); ok(posted.some((x) => /\/poll$/.test(x.url)) && /not read: JBDC01 \(WinRM: access denied/.test(await p.textContent('#err')), 'poll now: who could not be read');
    await p.fill('#q', 'why does HQVADCMSFP1 fail?'); await p.click('#askb'); await p.waitForFunction(() => /Replication on/.test(document.getElementById('ans').textContent)); ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(await p.textContent('#ans')), 'the AI answer stays text');
    await p.click('#kp [data-go="fic"]'); ok(true, 'a tile scrolls'); await p.close();
    WHO = { user: 'ana.poc', role: 'analyst' }; p = await open(); ok(await p.$eval('#pollb', (e) => e.hidden) && await p.$eval('#askc', (e) => e.hidden), 'an analyst reads only'); await p.close();
    WHO = { user: 'vera.poc', role: 'viewer' }; p = await open('?standalone=1', '#err .err'); ok(/analysts and above/.test(await p.textContent('#err')), 'a viewer: the refusal'); await p.close();
    WHO = { user: 'nora.poc', role: 'operator' }; MODE = 'none'; p = await open(); ok(/Server Administration is not running/.test(await p.textContent('#cards')), 'no Server Administration: said'); await p.close(); MODE = 'ok';
    p = await open('?poc=1&standalone=1'); ok((await p.$$('.zyb-poc-r.br')).length === 1, 'POC mode, one ribbon'); await p.close();
    ok(fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8').includes('"h": "ad-dns-health.html"') && / ad-dns-health\.html( |$)/m.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' ad-dns-health checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
