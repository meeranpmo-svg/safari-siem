// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// FortiGate Administration as the ONE place for every firewall WITHOUT FortiManager ("we don't have a FortiManager", "add all the
// firewalls and manage and maintain from one place"): the REAL engines (fmg.js direct poll, fgt-admin.js, fgt-config.js,
// net-onboard.js) over SYNTHETIC FortiGates (backend/siem/tests/fgt-direct-fixtures.js: two standalone, one on the LAN, plus a LAN
// FortiGate with a hostile name) behind a stub server. Checked: the fleet overview (worst first, filters, nothing says FortiManager
// is missing), "+ Add firewalls" (the onboarding assistant), Bulk add (a bad line refused with the line and field, then added with
// the assistant link per FortiGate), Firmware targets (admin), Maintain (Back up now, Firmware plan, Licences, Re-pin with the
// certificate shown first), a viewer's view, a hostile name stays text, no page error.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node fortigate-admin-direct.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), SIEM = path.resolve(__dirname, '../../backend/siem');
const FX = require(path.join(SIEM, 'tests/fgt-direct-fixtures'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = 'FGT-X<img src=x onerror=window.PWN=1>';
const NEWFP = Array.from({ length: 32 }, () => 'CD').join(':');
(async () => {
  const W = await FX.setup({ now: Date.now, lan: [{ id: 'fgt-xss', name: XSS, ip: '10.0.200.9', site: 'Lab <b>x</b>', snap: { ok: true, sources: ['api'], errors: [], system: { model: 'FortiGate 40F', version: 'v7.2.8', cpu_pct: 10, mem_pct: 20, sessions: 10 }, tunnels: [], paths: [], interfaces: [] } }],
    tlsPeek: async (host, port) => ({ fingerprint256: NEWFP, subject: { CN: 'br-fw.synthetic.test' }, issuer: { CN: 'Synthetic CA' }, valid_to: 'Dec 31 00:00:00 2027 GMT', host, port }) });
  let WHO = { user: 'admin.syn', role: 'admin' }; const calls = [];
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname.startsWith('/api/soc/')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', async () => { calls.push([req.method, u.pathname]);
      const r = await W.api.call(req.method, u.pathname.replace(/^\/api\/soc/, '/api/soc') + u.search, { role: WHO.role, user: WHO.user, body: b ? JSON.parse(b) : undefined }); json(r.status, r.body); }); return; }
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/fortigate-admin.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [], dialogs = [];
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1600, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => { dialogs.push(d.message()); d.accept(); });
    await p.goto(base); await p.waitForSelector('#ovc:not([hidden])', { timeout: 15000 }); await p.waitForTimeout(200); return p; };
  const rows = (p) => p.$$eval('#ov tbody tr', (L) => L.map((r) => r.querySelector('td').innerText.split('\n')[0]));
  const flash = (p, re) => p.waitForFunction((s) => new RegExp(s).test(document.getElementById('err').textContent), re.source, { timeout: 10000 }).then(() => true, () => false);
  try {
    let p = await open();
    // the overview: every FortiGate read directly, worst first; nothing says FortiManager is missing
    let R = await rows(p);
    ok(R.length === 4 && R[0] === 'FGT-BR-SYN', 'four FortiGates, the unreadable one first: ' + R.join(','));
    const ovt = (await p.textContent('#ovc')).replace(/\s+/g, ' ');
    ok(/no FortiManager - each read directly/.test(ovt) && /re-pin/.test(ovt) && /forticare 12 d|forticare 1[12] d/.test(ovt) && /1 up · 1 down/.test(ovt), 'overview cells: ' + ovt.slice(0, 300));
    ok(/managed here directly \(no FortiManager\)/.test(await p.textContent('#sub')) && !/FortiManager (is )?not (connected|set up)/i.test(await p.textContent('main')), 'no FortiManager wording required');
    ok(!(await p.evaluate(() => window.PWN)) && !(await p.$('#ov img')) && /FGT-X/.test(await p.textContent('#ov')), 'a hostile FortiGate name stays text (the inventory also strips the brackets)');
    // filters
    await p.selectOption('#ovf', 'down'); ok((await rows(p)).join() === 'FGT-BR-SYN', 'filter: down');
    await p.selectOption('#ovf', ''); await p.selectOption('#ovv', 'lan'); ok((await rows(p)).length === 2, 'filter: LAN');
    await p.selectOption('#ovv', ''); await p.fill('#ovq', 'HQ-SYN'); ok((await rows(p)).join() === 'FGT-HQ-SYN', 'search'); await p.fill('#ovq', '');
    // + Add firewalls → the onboarding assistant for a FortiGate
    ok(await p.isVisible('#addfw') && (await p.getAttribute('#addfw', 'href')) === 'connections.html?onboard=new&type=fortigate#netonboard', '+ Add firewalls opens the assistant');
    // Bulk add: a bad line refuses the list (line and field named), then two are added with the assistant link each
    await p.click('#bulkb'); await p.fill('#bulk-t', 'FGT-SITE-A, 10.30.0.1, Site A\nFGT-SITE-B, not-an-ip'); await p.click('#bulk-go');
    ok(await flash(p, /devices\[1\]\.ip/), 'bulk add: the bad line and field named');
    ok(!W.N.inventory.get('fgt-site-a'), 'nothing added while a line is wrong');
    await p.fill('#bulk-t', 'FGT-SITE-A, 10.30.0.1, Site A\nFGT-SITE-B 10.31.0.1'); await p.click('#bulk-go');
    ok(await flash(p, /2 FortiGate\(s\) added/), 'bulk add: added');
    const links = await p.$$eval('#bulk-res a', (L) => L.map((a) => a.getAttribute('href')));
    ok(links.join() === 'connections.html?onboard=fgt-site-a&step=reach#netonboard,connections.html?onboard=fgt-site-b&step=reach#netonboard' && W.N.inventory.get('fgt-site-a').site === 'Site A', 'each in the assistant: ' + links.join());
    ok(W.api.audits.some((a) => a.action === 'netops.fortigate_admin.bulk_add'), 'bulk add audited');
    // Firmware targets (admin) → the overview shows FortiOS behind
    await p.click('#tgtb'); await p.waitForSelector('[data-tgm="FortiGate-60F"]'); await p.fill('[data-tgm="FortiGate-60F"]', '7.2.10'); await p.click('#tgtsave');
    ok(await flash(p, /Firmware targets saved/), 'targets saved');
    await p.waitForFunction(() => /behind 7\.2\.10/.test(document.getElementById('ov').textContent), null, { timeout: 10000 }).catch(() => null);
    ok(/behind 7\.2\.10/.test(await p.textContent('#ov')), 'the overview: FortiOS behind the target');
    // Maintain: Back up now (a read) on the standalone FortiGate
    await p.click('[data-mbk="FGT-HQ-SYN"]'); ok(await flash(p, /FGT-HQ-SYN: revision 1 kept/), 'back up now');
    await p.waitForFunction(() => !/none yet/.test([...document.querySelectorAll('#ov tbody tr')].find((r) => /FGT-HQ-SYN/.test(r.textContent)).textContent), null, { timeout: 8000 }).catch(() => null);
    ok(/ago/.test(await p.$eval('#ov tbody', (b) => [...b.querySelectorAll('tr')].find((r) => /FGT-HQ-SYN/.test(r.textContent)).textContent)), 'the last backup shows');
    // Maintain: Re-pin - the certificate shown first, pinned on confirmation, the key kept
    await p.click('[data-mpin="FGT-BR-SYN"]'); ok(await flash(p, /new certificate pinned/), 're-pin');
    ok(dialogs.some((d) => /SHA-256 CD:CD/.test(d) && /br-fw\.synthetic\.test/.test(d)) && W.config.fortimanager.direct.find((x) => x.name === 'FGT-BR-SYN').tls_fingerprint === NEWFP, 'the certificate was shown, then pinned');
    ok(!!(W.config.secrets.fortimanager.direct || {})['FGT-BR-SYN'], 'the API key kept');
    // Maintain: Firmware plan → the FortiGate's plan form with the target; proposed as a four-eyes plan
    await p.click('[data-mfw="FGT-HQ-SYN"]'); await p.waitForSelector('#dev:not([hidden]) #pt');
    ok((await p.inputValue('#pt')) === 'firmware-upgrade' && (await p.inputValue('#pv')) === '7.2.10' && !(await p.$('#pt option[value="install-package"]')), 'firmware plan: preset, no FortiManager-only options');
    await p.fill('#pw', '2026-12-20T02:00'); await p.fill('#pr', 'FortiOS behind the target (synthetic)'); await p.click('#pgo');
    ok(await flash(p, /recorded/), 'firmware plan proposed');
    await p.click('#back'); await p.waitForSelector('#fleet:not([hidden])');
    // Maintain: Licences → the licence tab
    await p.click('[data-mlic="FGT-HQ-SYN"]'); await p.waitForSelector('#dev:not([hidden])'); await p.waitForTimeout(200);
    ok(/forticare/i.test(await p.textContent('#tab')), 'licences: the FortiGate\'s licence tab');
    await p.close();
    // a viewer: the overview, no add / maintain controls that change anything
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open();
    ok(!(await p.isVisible('#addfw')) && !(await p.isVisible('#bulkb')) && !(await p.$('[data-mbk]')) && !(await p.$('[data-mpin]')) && !!(await p.$('[data-mlic]')), 'viewer: read only');
    await p.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); W.done(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' fortigate-admin-direct checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
