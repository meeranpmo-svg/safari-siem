// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Group Policy Editor (gpo-editor.html) with the REAL analysis (generated POC data over a SYNTHETIC domain) behind a stub server: the
// overview tiles open their tab; a GPO's settings, links and similar GPOs; an OU's GPOs in order, conflicts and the winning values;
// the baseline with "Propose the fix" prefilled; the ML merge clusters and outliers; the change form (simulate, then propose with a
// reason); an administrator approves another person's change but not their own, views the frozen script; drift between read-outs;
// the AI answer and a hostile GPO name stay text; the read-out upload; a viewer reads only; no read-out yet; POC mode; menu and installer.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node gpo-editor.test.js
const http = require('http'), fs = require('fs'), path = require('path'), os = require('os');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>';
const win = {}; new Function('window', fs.readFileSync(path.join(DASH, 'vendor/zyb-poc-gpo.js'), 'utf8'))(win);
const [PV, PG, PO] = win.ZYB_POC, BASE = PV.data();
const HOST = 'http://x';
let WHO = { user: 'nora.poc', role: 'operator' }, posted = [], MODE = 'ok';
function view() { if (MODE === 'empty') return Object.assign({}, BASE, { at: null, kpis: null }); const v = JSON.parse(JSON.stringify(BASE)); v.gpos.find((g) => /Printer/.test(g.name)).name = 'TEST - Printer ' + XSS; return v; }
(async () => {
  const srv = http.createServer((req, res) => { const u = new URL(req.url, HOST), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/itam/gpo' && req.method === 'GET') return json(200, view());
    if (/^\/api\/itam\/gpo\/gpos\//.test(u.pathname)) return json(200, PG.data(u));
    if (u.pathname === '/api/itam/gpo/ou') return json(200, PO.data(u));
    if (/\/script$/.test(u.pathname) && req.method === 'GET') return json(200, /changes/.test(u.pathname) ? { id: 'GPC-00002', file: 'sentra-GPC-00002.ps1', script: 'Backup-GPO -Guid x\nSet-GPRegistryValue (synthetic)', sha256: 'a'.repeat(64) } : { file: 'sentra-gpo-readout.ps1', script: '# read-only (synthetic)' });
    if (u.pathname.startsWith('/api/itam/gpo/')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const body = b ? JSON.parse(b) : {}; posted.push({ url: u.pathname, method: req.method, body });
      if (/\/simulate$/.test(u.pathname)) return json(200, { title: 'Set "LAN Manager authentication level" (synthetic)', risk: 'high', note: '3 OU(s) change - 400 computer(s), INCLUDING the domain controllers.', ous: [{ ou: 'Jubail', computers: 96, users: 380, diffs: [{ setting: 'HKLM\\...\\LmCompatibilityLevel', before: '3', after: '5' }], more: 0 }] });
      if (/\/changes$/.test(u.pathname)) return json(200, { id: 'GPC-00009', status: 'proposed', risk: 'high', impact: { note: '3 OU(s) change (synthetic).' } });
      if (/\/readout$/.test(u.pathname)) return json(200, { domain: 'safari.poc', gpos: 13, ous: 11, verified: [{ id: 'GPC-00002', ok: true }], view: view() });
      if (/\/ask$/.test(u.pathname)) return json(200, { answer: 'Merge the two workstation GPOs: ' + XSS, proposed: ['GPC-00010'], injection_signals: [] });
      return json(200, { ok: true, status: body.decision || 'done' }); }); return; }
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'down (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/gpo-editor.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async (q, sel) => { const ctx = await browser.newContext({ viewport: { width: 1440, height: 1000 }, acceptDownloads: true }), p = await ctx.newPage(); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept('ran on the management server, it printed the new value (synthetic)'));
    await p.goto(base + (q || '?standalone=1')); await p.waitForSelector(sel || '#main:not([hidden])', { timeout: 15000 }); await p.waitForTimeout(300); return p; };
  const txt = (p, s) => p.$eval(s, (e) => e.innerText.replace(/\s+/g, ' '));
  try {
    let p = await open();
    const K = BASE.kpis, ov = await txt(p, '#tab');
    ok(new RegExp('GPOs ' + K.gpos).test(ov) && new RegExp('Baseline fails ' + K.baseline_fail).test(ov) && new RegExp('Conflicts ' + K.conflicts).test(ov) && /policy health/.test(await p.textContent('#tab svg')), 'overview tiles and score: ' + ov.slice(0, 200));
    ok(/OLD - Hardening 2016/.test(ov) && /Active Directory and SYSVOL versions differ/.test(ov), 'findings name the GPO and say why');
    await p.click('#tab .k [data-tab="baseline"]'); ok(await p.$eval('#tabs [data-tab="baseline"]', (b) => b.classList.contains('on')) && /LAN Manager|LM and NTLMv1/.test(await txt(p, '#tab')), 'a tile opens its tab');
    await p.click('#tab [data-fix="ldap-signing-dc"]'); ok(!(await p.$eval('#chg', (e) => e.hidden)) && await p.$eval('#cset', (e) => e.value) === 'ldap-signing-dc' && await p.$eval('#cval', (e) => e.value) === '2' && /Default Domain Controllers/.test(await p.$eval('#cgpo', (e) => e.options[e.selectedIndex].text)), 'Propose the fix: the setting, the recommended value and the DC GPO prefilled');
    await p.click('#simb'); await p.waitForSelector('#imp .imp'); ok(/high risk/.test(await p.textContent('#imp')) && /Jubail/.test(await p.textContent('#imp')) && /3 → 5/.test(await p.textContent('#imp')), 'the simulation: risk, OUs, before → after');
    await p.click('#propb'); ok(/at least 10 characters/.test(await p.textContent('#imp')), 'a reason is required');
    await p.fill('#crs', 'NCA ECC 2-2-3: require LDAP signing on the domain controllers (synthetic)'); await p.click('#propb'); await p.waitForTimeout(400);
    let pr = posted.find((x) => /\/changes$/.test(x.url)); ok(pr && pr.body.op === 'set-registry' && pr.body.setting === 'ldap-signing-dc' && pr.body.value === '2' && /LDAP signing/.test(pr.body.reason), 'proposed with the catalogue setting and the reason: ' + JSON.stringify(pr && pr.body));
    ok(/GPC-00009 proposed \(high risk\)/.test(await p.textContent('#err')) && await p.$eval('#tabs [data-tab="changes"]', (b) => b.classList.contains('on')), 'proposal said, the Changes tab opens');
    await p.click('#tabs [data-tab="gpos"]'); await p.click('#tab tr[data-g="6e1f0000-0000-4000-8000-000000000001"]'); await p.waitForSelector('#gd h2');
    const gd = await txt(p, '#gd'); ok(/SEC - Workstation Hardening 2024/.test(gd) && /LmCompatibilityLevel/.test(gd) && /Similar GPOs/.test(gd) && /contained|near-duplicate/.test(gd) && /Linked to/.test(gd), 'a GPO: settings, links, similar GPOs');
    ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(await txt(p, '#tab')), 'a hostile GPO name stays text');
    await p.click('#tabs [data-tab="ous"]'); await p.click('#tab tr[data-ou="OU=Servers,OU=HQ,DC=safari,DC=poc"]'); await p.waitForSelector('#od h2');
    const od = await txt(p, '#od'); ok(/blocks inheritance/.test(od) && /SRV - Server Baseline/.test(od) && /DOM - Enforced Security/.test(od) && !/OLD - Hardening 2016/.test(od.split('Computer settings')[0]), 'an OU: blocked inheritance, its own GPO and the enforced one only');
    await p.click('#tab tr[data-ou="OU=Computers,OU=HQ,DC=safari,DC=poc"]'); await p.waitForFunction(() => /Computers/.test(document.querySelector('#od h2').textContent));
    ok(/Conflicts/.test(await txt(p, '#od')) && /wins over/.test(await txt(p, '#od')), 'conflicts: who wins over whom');
    await p.click('#tabs [data-tab="ml"]'); const ml = await txt(p, '#tab'); ok(/GPOs to merge/.test(ml) && /Workstation Hardening 2024 \(copy\)/.test(ml) && /differ from their peers/i.test(ml) && /PRJ - Site Laptops/.test(ml), 'ML: merge candidates and outliers');
    await p.click('#tabs [data-tab="changes"]'); const ch = await txt(p, '#tab');
    ok(/Changed since the read-out of 2026-11-14/.test(ch) && /PRJ - Site Laptops changed/.test(ch) && /outside this platform/.test(ch), 'drift: the GPO changed outside the platform since the last read-out');
    ok(/GPC-00003/.test(ch) && /for nora\.poc/.test(ch) && /verified/.test(ch), 'changes: the AI proposal on behalf of a person, a verified change');
    ok(!(await p.$('[data-dec]')), 'an operator does not decide'); ok(!(await p.$('[data-sc]')), 'the script is for administrators');
    await p.click('[data-done="GPC-00002"]'); await p.waitForTimeout(300); ok(posted.some((x) => /GPC-00002\/done$/.test(x.url) && /management server/.test(x.body.note)), 'an approved change marked done with a note');
    await p.click('#tabs [data-tab="ask"]'); await p.fill('#aq', 'which GPOs can I merge?'); await p.click('#askb'); await p.waitForFunction(() => /Merge the two/.test(document.getElementById('ans').textContent));
    ok(!(await p.evaluate(() => window.PWN)) && /GPC-00010/.test(await p.textContent('#ans')) && /different administrator/.test(await p.textContent('#ans')), 'the AI answer stays text; its proposal is named');
    ok(!(await p.$('#tabs [data-tab="readout"]')), 'the read-out is for administrators'); await p.close();

    WHO = { user: 'syed.poc', role: 'admin' }; p = await open(); await p.click('#tabs [data-tab="changes"]');
    ok(!!(await p.$('[data-dec="approved"][data-id="GPC-00003"]')), 'an administrator approves another person\'s (the AI\'s, for nora) change');
    await p.click('[data-dec="approved"][data-id="GPC-00003"]'); await p.waitForTimeout(300); ok(posted.some((x) => /GPC-00003\/decide$/.test(x.url) && x.body.decision === 'approved'), 'approved');
    await p.click('[data-sc="GPC-00002"]'); await p.waitForSelector('#scx'); ok(/Backup-GPO/.test(await p.textContent('#scx')) && /SHA-256 a{64}/.test(await txt(p, '#scv')), 'the frozen script with its SHA-256');
    await p.click('#tabs [data-tab="readout"]'); const [dl] = await Promise.all([p.waitForEvent('download'), p.click('#dls')]); ok(dl.suggestedFilename() === 'sentra-gpo-readout.ps1', 'the read-only script downloads');
    const f = path.join(os.tmpdir(), 'gpo-readout-synthetic.json'); fs.writeFileSync(f, JSON.stringify({ generated_by: 'sentra-gpo-readout', domain_dn: 'DC=safari,DC=poc', at: '2026-11-28T08:00:00Z', gpos: [], ous: [] }));
    await p.setInputFiles('#upf', f); await p.waitForTimeout(400); ok(posted.some((x) => /\/readout$/.test(x.url)) && /1 of 1 change\(s\) verified/.test(await p.textContent('#err')), 'a read-out uploaded; the change verified'); fs.unlinkSync(f); await p.close();
    WHO = { user: 'syed.poc', role: 'admin' }; p = await open(); await p.click('#tabs [data-tab="changes"]');
    const own = BASE.changes.find((c) => c.proposed_by === 'syed.poc'); ok(!own || !(await p.$('[data-dec][data-id="' + own.id + '"]')), 'no Approve on one\'s own change'); await p.close();

    WHO = { user: 'vera.poc', role: 'viewer' }; p = await open(); await p.click('#tabs [data-tab="baseline"]');
    ok(!(await p.$('[data-fix]')) && !(await p.$('#aq')), 'a viewer reads only'); await p.click('#tabs [data-tab="changes"]'); ok(!(await p.$('#newc')) && !(await p.$('[data-done]')), 'a viewer: no new change, no done'); await p.close();
    WHO = { user: 'syed.poc', role: 'admin' }; MODE = 'empty'; p = await open(); ok(/No read-out yet/.test(await txt(p, '#tab')) && /download the read-only script/.test(await txt(p, '#tab')), 'no read-out yet: what to do'); await p.close(); MODE = 'ok';
    WHO = { user: 'nora.poc', role: 'operator' }; p = await open('?poc=1&standalone=1'); ok((await p.$$('.zyb-poc-r.br')).length === 1, 'POC mode, one ribbon');
    await p.click('#tabs [data-tab="ous"]'); await p.click('#tab tr[data-ou="OU=Kiosks,DC=safari,DC=poc"]'); await p.waitForSelector('#od h2'); ok(/Kiosks/.test(await txt(p, '#od')), 'POC: an OU opens from the POC data'); await p.close();
    ok(fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8').includes('"h": "gpo-editor.html"') && / gpo-editor\.html( |$)/m.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' gpo-editor checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
