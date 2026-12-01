// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Dynamics 365 Diagnosis (dynamics-diagnosis.html) against the REAL engine (engine/netops/dynamics-diag.js through its routes) with a
// stubbed FortiGate fleet / configuration and synthetic checks (SYNTHETIC data): what was measured, the causes ranked with their
// evidence and fix (Microsoft's side first, then SSL inspection), an administrator picks the SSL exemption list, an operator
// proposes the FortiGate change (posted, never written), a hostile check name stays text, an analyst is told it is for
// operators; menu and installer.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node dynamics-diagnosis.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), SIEM = path.resolve(__dirname, '../../backend/siem');
const D = require(path.join(SIEM, 'engine/netops/dynamics-diag')), { fakeApi, tmpDir, quietLog } = require(path.join(SIEM, 'tests/soc-fakes')), { createState } = require(path.join(SIEM, 'engine/soc/state'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror="window.__xss=1">';
(async () => {
  const dir = tmpDir(), state = createState({ dir, log: quietLog }), proposed = [];
  const fmgApi = { status: () => ({ configured: true }), fleet: () => ({ devices: [{ name: 'FGT-SYN-HQ', via: 'direct', adom: 'standalone', metrics: { cpu: 30, mem: 40 }, links: [] }] }),
    readAudit: async () => [{ dev: { name: 'FGT-SYN-HQ' }, sections: { ssl_profiles: [{ name: 'deep-inspection', https: { status: 'deep-inspection' } }], policies: [{ policyid: 7, name: 'LAN to Internet', action: 'accept', status: 'enable', 'ssl-ssh-profile': 'deep-inspection', dstaddr: [{ name: 'all' }] }] } }],
    propose: (p, by) => { proposed.push([p, by]); return { id: 'FGCH-00000' + proposed.length, title: 'Add ' + p.value, status: 'proposed' }; } };
  const syntheticInstance = { view: () => ({ checks: [{ name: 'Dynamics 365 - syn-live.operations.dynamics.com ' + XSS, app: 'Microsoft Dynamics 365', url: 'https://syn-live.operations.dynamics.com/', status: 'degraded', d1: { uptime_pct: 99.9 }, last: { ok: true },
    where: { verdict: 'service', rtt_now: 92, rtt_base: 90, wait_now: 2400, wait_base: 300 } }] }) };
  const deps = { state, log: quietLog, fmgApi, syntheticInstance, config: { fortimanager: { access_lists: [{ id: 'ssl-exempt', kind: 'address', adom: 'standalone', target: 'SSL-EXEMPT', label: 'SSL exemptions' }] } } };
  const api = fakeApi({ realRanks: true }); D.register(api, deps);
  let WHO = { user: 'syed.syn', role: 'admin' };
  const srv = http.createServer((q, r) => { const u = q.url.split('?')[0], j = (c, o) => { r.writeHead(c, { 'Content-Type': 'application/json' }); r.end(JSON.stringify(o)); };
    if (u === '/dashboards/whoami.json') return j(200, WHO);
    if (u.startsWith('/api/soc/')) { let b = ''; q.on('data', (d) => { b += d; }); q.on('end', async () => { const x = await api.call(q.method, u, { role: WHO.role, user: WHO.user, body: b ? JSON.parse(b) : undefined }); j(x.status, x.body); }); return; }
    if (u.startsWith('/api/')) return j(404, { error: 'not in this test' });
    fs.readFile(path.join(DASH, u.replace(/^\/dashboards\//, '/')), (e, d) => { if (e) { r.writeHead(404); return r.end(); } r.writeHead(200, { 'Content-Type': u.endsWith('.js') ? 'application/javascript' : u.endsWith('.css') ? 'text/css' : 'text/html' }); r.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/dynamics-diagnosis.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const wait = (p, fn) => p.waitForFunction(fn, null, { timeout: 15000 }).then(() => true, () => false);
  try {
    let p = await browser.newPage({ viewport: { width: 1400, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message));
    await p.goto(url); ok(await wait(p, () => !document.getElementById('main').hidden), 'diagnoses on open');
    const me = await p.textContent('#meas'); ok(/syn-live\.operations\.dynamics\.com/.test(me) && /2400 ms \(normally 300 ms\)/.test(me) && /92 ms \(normally 90 ms\)/.test(me) && /1 FortiGate configuration/.test(me), 'what was measured');
    const ids = await p.$$eval('[data-cause]', (L) => L.map((x) => x.getAttribute('data-cause'))); ok(ids[0] === 'microsoft' && ids.includes('ssl-inspection'), 'causes ranked: ' + ids.join(','));
    ok(/Raise it with Microsoft/.test(await p.textContent('[data-cause="microsoft"]')) && /rule 7 "LAN to Internet" uses deep-inspection/.test(await p.textContent('[data-cause="ssl-inspection"]')), 'evidence and fixes');
    ok(!(await p.$('[data-propose]')) && /picks the SSL-exemption address group/.test(await p.textContent('[data-cause="ssl-inspection"]')), 'no list chosen: says what to do');
    await p.selectOption('#sx', 'ssl-exempt'); ok(await wait(p, () => !!document.querySelector('[data-propose="ssl-exempt"]')), 'the administrator picks the list; the fix can be proposed');
    await p.click('[data-propose="ssl-exempt"]'); await p.waitForTimeout(400);
    ok(proposed.length === 2 && proposed[0][0].value === 'syn-live.operations.dynamics.com' && proposed[1][0].value === 'login.microsoftonline.com' && proposed[0][1] === 'syed.syn', 'proposed as FortiGate changes, for a second person');
    ok(/a second person approves/.test(await p.$eval('body', (b) => b.innerText)), 'says who approves next');
    ok(!(await p.evaluate(() => window.__xss)), 'a hostile check name stays text'); await p.close();
    WHO = { user: 'ana.syn', role: 'analyst' }; p = await browser.newPage(); p.on('pageerror', (x) => errs.push(x.message)); await p.goto(url);
    ok(await wait(p, () => /for operators and above/.test(document.getElementById('err').textContent)), 'an analyst: it reads the FortiGate configuration, so operators and above'); await p.close();
    ok(fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8').includes('"h": "dynamics-diagnosis.html"') && / dynamics-diagnosis\.html /.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); fs.rmSync(dir, { recursive: true, force: true }); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' dynamics diagnosis checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
