// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Email Signatures (email-signatures.html) against the REAL IT Asset Management engine (engine/email-signatures.js through duty.js) with a
// fake Exchange Online, AD and Entra ID - SYNTHETIC people (corp.syn). Clicks through: the overview tiles; settings and "Read the directory
// now"; a new template, the editor (a script typed in is removed by the server), the preview at desktop and mobile widths with a person whose
// title is hostile (it stays text in the sandboxed frame), versions and the diff; four-eyes (the author sees "a different administrator
// approves", the second administrator approves); who gets which; data quality with the AD Management link; dry-run, propose, approve by the
// other administrator, the deployment verified and read back; a viewer sees counts and templates but no person's attribute; the menu entry
// and the installer list. Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node email-signatures.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const ITAM = path.join(__dirname, '..', '..', 'backend', 'itam'), DASH = path.join(__dirname, '..', '..', 'ui');
const H = require(path.join(ITAM, 'tests', 'helpers'));
const E = require(path.join(ITAM, 'engine', 'exo'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror="window.PWN=1">';
const U = (sam, a) => ({ dn: 'CN=' + sam + ',OU=Staff,DC=corp,DC=syn', sam, upn: sam + '@corp.syn', enabled: true, created: '2026-11-30T00:00:00Z', groups: [], attrs: Object.assign({ mail: sam + '@corp.syn', displayName: sam + ' Synthetic' }, a) });
const USERS = [U('ali.syn', { title: 'Engineer', department: 'Projects', mobile: '+966500000001' }), U('mal.syn', { title: XSS, department: 'Projects', mobile: '0500 000' }), U('nod.syn', { department: '' }), U('syed', { title: 'IT Admin', department: 'IT' }), U('admin2.syn', { title: 'IT Admin', department: 'IT' })];
(async () => {
  const e = await H.startApp({ noAi: true });
  const rules = new Map();
  const exo = { enabled: () => true, view: () => ({ organization: 'corp.onmicrosoft.com', last_test: { ok: true, at: '2026-12-07T08:00:00Z' } }), run: async (op, p) => {
    const why = E.sigCheck(op, p); if (why) return { ok: false, error: why };
    if (op === 'sig-set-rule') { rules.set(p.name, { name: p.name, state: 'Enabled', html: p.html }); return { ok: true, data: { name: p.name, state: 'Enabled', html: p.html } }; }
    if (op === 'sig-get-rules') return { ok: true, data: { rules: [...rules.values()], others: [] } };
    return { ok: true, data: { items: [] } }; } };
  const ad = { cfg: () => ({ bind_enc: 'x', servers: ['ldaps://dc.corp.syn'], base_dn: 'DC=corp,DC=syn' }), writer: () => ({ signatureUsers: async () => ({ users: JSON.parse(JSON.stringify(USERS)) }) }) };
  require(path.join(ITAM, 'engine/duty')).registerDuty(e.app.srv, e.app, { noTimer: true, sigAd: ad, sigEntra: { connected: () => false }, sigExo: exo, sigRelay: async () => ({ ok: true }) });
  let WHO = { user: 'syed', role: 'admin' };
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), p = u.pathname, json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (p === '/dashboards/whoami.json' || p === '/auth/whoami') return json(200, WHO);
    if (p.startsWith('/api/itam/')) {
      const h = Object.assign({}, req.headers, { 'x-sentra-proxy-secret': H.SECRET, 'x-auth-user': WHO.user, 'x-auth-role': WHO.role });
      const up = http.request({ host: '127.0.0.1', port: e.port, method: req.method, path: req.url, headers: h }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); }); req.pipe(up); return; }
    if (p.startsWith('/api/') || p.startsWith('/auth/')) return json(404, { error: 'not in this test' });
    const f = path.join(DASH, p.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': f.endsWith('.js') ? 'application/javascript' : f.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/email-signatures.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async (hash) => { const p = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept('not this time (synthetic)'));
    await p.goto(base + '?standalone=1' + (hash || '')); await p.waitForSelector('#main:not([hidden])', { timeout: 15000 }); await p.waitForTimeout(250); return p; };
  const txt = (p, s) => p.$eval(s, (x) => x.innerText.replace(/\s+/g, ' '));
  const waitText = (p, sel, re) => p.waitForFunction(([s, r]) => new RegExp(r).test(((document.querySelector(s) || {}).innerText || '').replace(/\s+/g, ' ')), [sel, re.source], { timeout: 10000 }).then(() => true, () => false);
  try {
    // not set up yet: no template; Exchange Online is set up here, so the overview shows tiles
    let p = await open();
    ok(/Coverage/.test(await txt(p, '#tab')) && /Transport rules/.test(await txt(p, '#tab')) && /Transport rule \(recommended\)/.test(await txt(p, '#tab')), 'overview: tiles and the two methods with their limits');
    // settings: read the directory
    await p.click('#tabs [data-tab="settings"]'); ok(/Field mapping/.test(await txt(p, '#tab')) && /%%DisplayName%%/.test(await txt(p, '#tab')), 'settings: the mapping with the Exchange tokens');
    await p.fill('#st-logo', 'https://cdn.corp.syn/logo.png'); await p.click('#st-save'); ok(await waitText(p, '#err', /Settings saved/), 'settings saved');
    await p.click('#dir-read'); ok(await waitText(p, '#err', /Directory read: 5 mailboxes/), 'directory read');
    // a new template, then the editor
    await p.click('#tabs [data-tab="templates"]'); await p.fill('#nt-name', 'Projects ' + XSS); await p.selectOption('#nt-method', 'transport'); await p.selectOption('#nt-type', 'department'); await p.fill('#nt-value', 'Projects'); await p.click('#nt-go');
    ok(await waitText(p, '#err', /created as a draft/), 'template created');
    ok(!(await p.evaluate(() => window.PWN)) && /Projects <img/.test(await txt(p, '#tab')), 'a hostile template name stays text');
    await p.fill('#ed-html', '<div><b>{{displayName}}</b></div>{{#if title}}<div>{{title}}</div>{{/if}}<script>window.PWN=2</script><img src="https://cdn.corp.syn/x.png" onerror="window.PWN=3">');
    await p.fill('#ed-disc', 'Confidential (synthetic disclaimer).'); await p.fill('#ed-note', 'v2 with a title line');
    await p.click('#ed-save'); ok(await waitText(p, '#err', /Saved as v2.*removed by the safe subset: <script>/), 'saved as v2; the script removed by the server: ' + await txt(p, '#err'));
    await p.click('[data-load="2"]'); ok(!/script/.test(await p.$eval('#ed-html', (x) => x.value)), 'the stored version has no script');
    await p.click('[data-diff="2"]'); ok(await waitText(p, '#td', /Diff v1 → v2/) && /disclaimer changed/.test(await txt(p, '#td')), 'diff v1 -> v2');
    // preview with a hostile person: escaped text inside a sandboxed frame
    await p.click('#pv-load'); await p.waitForSelector('#pv-user option[value="mal.syn@corp.syn"]', { state: 'attached', timeout: 10000 });
    await p.selectOption('#pv-user', 'mal.syn@corp.syn'); await p.click('#pv-go'); await p.waitForSelector('#pv iframe.desk', { timeout: 10000 });
    const fr = await p.$eval('#pv iframe.desk', (f) => ({ sandbox: f.getAttribute('sandbox'), w: f.getBoundingClientRect().width, src: f.getAttribute('srcdoc') }));
    const mob = await p.$eval('#pv iframe.mob', (f) => f.getBoundingClientRect().width);
    ok(fr.sandbox === '' && fr.w > 600 && mob <= 360, 'desktop and mobile widths, a sandboxed frame without scripts');
    ok(/&lt;img src=x onerror=/.test(fr.src) && !/<img src=x/.test(fr.src), 'the hostile title is escaped in the signature');
    const inner = await (await (await p.$('#pv iframe.desk')).contentFrame()).evaluate(() => ({ imgs: [...document.images].map((i) => i.getAttribute('src')), text: document.body.innerText }));
    ok(inner.imgs.every((s) => /^https:/.test(s)) && /<img src=x onerror/.test(inner.text), 'inside the frame: the title is text, no injected image');
    ok(!(await p.evaluate(() => window.PWN)), 'nothing ran');
    ok(/of 5120 characters/.test(await txt(p, '#pv')), 'transport rule size against the 5120 limit');
    // four-eyes on the version
    await p.click('[data-submit="2"]'); ok(await waitText(p, '#err', /submitted/), 'submitted');
    await p.click('#tab tr[data-t]'); ok(/a different administrator approves/.test(await txt(p, '#td')) && !(await p.$('[data-vdec="approve"][data-v="2"]')), 'the author cannot approve their own version');
    await p.close();
    WHO = { user: 'admin2.syn', role: 'admin' }; p = await open('#templates'); await p.click('#tab tr[data-t]');
    await p.click('[data-vdec="approve"][data-v="2"]'); ok(await waitText(p, '#err', /Version 2 approved/), 'a different administrator approves');
    // who gets which, data quality
    await p.click('#tabs [data-tab="rules"]'); ok(await waitText(p, '#tab', /ali\.syn Synthetic.*Projects/) && /not deployed/.test(await txt(p, '#tab')), 'who gets which template, with the state: ' + (await txt(p, '#tab')).slice(0, 300));
    ok(/New joiners \(last 30 days\)/.test(await txt(p, '#tab')), 'new joiners listed');
    await p.click('#tabs [data-tab="quality"]'); ok(await waitText(p, '#tab', /Missing title/), 'data quality');
    ok(/nod\.syn/.test(await txt(p, '#tab')) && /international format/.test(await txt(p, '#tab')) && !!(await p.$('#tab a[href="ad-manage.html"]')), 'the list to fix, with the AD Management link');
    // deploy: dry-run, propose, the proposer cannot approve; the other administrator approves; verified; read back
    await p.click('#tabs [data-tab="deploy"]'); await p.click('#dp-dry'); ok(await waitText(p, '#dry', /1 rule would change/) && /ZYB-SIG-T0001/.test(await txt(p, '#dry')) && /Department contains Projects/.test(await txt(p, '#dry')), 'dry-run: the rule, its scope');
    ok(rules.size === 0, 'the dry-run changed nothing');
    await p.fill('#dp-r', 'first deployment of the projects signature (synthetic)'); await p.click('#dp-prop'); ok(await waitText(p, '#err', /SIG-0001 proposed/), 'proposed');
    ok(/a different administrator approves/.test(await txt(p, '#tab')) && !(await p.$('[data-ddec="approve"]')), 'the proposer does not approve'); await p.close();
    WHO = { user: 'syed', role: 'admin' }; p = await open('#deploy');
    await p.click('[data-ddec="approve"][data-id="SIG-0001"]'); ok(await waitText(p, '#err', /approved/), 'approved by the other administrator');
    for (let i = 0; i < 20 && !rules.size; i++) await p.waitForTimeout(100);
    ok(rules.has('ZYB-SIG-T0001') && /%%DisplayName%%/.test(rules.get('ZYB-SIG-T0001').html), 'the rule is in (fake) Exchange with the tokens');
    await p.click('#rb-go'); ok(await waitText(p, '#tab', /ZYB-SIG-T0001 in sync/), 'read back: in sync ' + (await txt(p, '#tab')).slice(-600));
    await p.click('[data-dep="SIG-0001"]'); ok(await waitText(p, '#tab', /verified/), 'deployment details: verified');
    await p.click('#tabs [data-tab="history"]'); ok(/SIG-0001 approved by syed/.test(await txt(p, '#tab')) && /v2 approved by admin2\.syn/.test(await txt(p, '#tab')), 'history');
    await p.close();
    // a viewer: counts and templates, no person's attributes, no people tabs
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open();
    const tabs = await p.$$eval('#tabs button', (l) => l.map((b) => b.dataset.tab));
    ok(!tabs.includes('rules') && !tabs.includes('quality') && !tabs.includes('ask'), 'a viewer has no people tabs: ' + tabs.join(','));
    await p.click('#tabs [data-tab="templates"]'); await p.click('#tab tr[data-t]');
    ok(!(await p.$('#pv-user')) && !(await p.$('#ed-save')), 'a viewer cannot preview a person or save');
    const all = await p.evaluate(() => document.body.innerText);
    ok(!/Engineer|\+9665|0500 000|ali\.syn/.test(all), 'no person\'s attribute on the viewer\'s page');
    await p.close();
    // menu and installer
    const nav = fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8'), inst = fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8'), mods = fs.readFileSync(path.join(DASH, 'vendor/zyb-modules.js'), 'utf8');
    ok(/"h": "m365-mail-admin\.html"[^\n]*\n\s*\{"h": "email-signatures\.html", "s": "Email Signatures"/.test(nav), 'menu: next to M365 Email Administration');
    ok(/ email-signatures\.html /.test(inst) && /"email-signatures": "m365"/.test(mods), 'installer list and module map');
    const src = fs.readFileSync(path.join(DASH, 'email-signatures.html'), 'utf8');
    ok(!/\son[a-z]+=["']/i.test(src.replace(/<script>[\s\S]*<\/script>/, '')), 'no inline handlers');
  } catch (x) { bad++; console.log('FAIL exception', x && x.stack); }
  ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  await browser.close(); srv.close(); await e.close();
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n); process.exit(bad ? 1 : 0);
})();
