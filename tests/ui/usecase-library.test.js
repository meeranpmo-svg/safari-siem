// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Use Case Library (usecase-library.html) against the REAL engine (backend/siem engine/soc/usecases.js buildUseCases + the
// real playbooks) over SYNTHETIC rules, sources and alerts: the tiles (coverage, blind spots, noisy), coverage by tactic (a bar
// filters the list), what to do next, the log sources with what they unlock (a row filters), the ML / AI analytics, the
// list with chips / search / tactic, a use case opened (what, why, how, data, 30 days, the fix as approval requests), a
// hostile rule name stays text, an engine without the module says to update; menu and installer.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node usecase-library.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), SIEM = path.resolve(__dirname, '../../backend/siem');
const U = require(path.join(SIEM, 'engine/soc/usecases')), PB = require(path.join(SIEM, 'engine/soc/playbooks'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror="window.__xss=1">', NOW = Date.now(), H = 3600e3;
const R = (id, o) => Object.assign({ id, name: id + ' (synthetic)', enabled: true, severity: 3, mitre: ['T1110.001'], tactic: 'credential-access', type: 'threshold', description: 'synthetic description of ' + id }, o || {});
const rules = [R('SENTRA-AUTH-001', { name: 'Brute force against one account ' + XSS }), R('SENTRA-AUTH-002', { type: 'distinct' }), R('SENTRA-FGT-001', { tactic: 'initial-access', type: 'single', mitre: ['T1190'], severity: 4 }),
  R('SENTRA-EXO-001', { tactic: 'collection', mitre: ['T1114.003'] }), R('SENTRA-SCH-002', { tactic: 'defense-impairment', type: 'scheduled' }), R('SENTRA-ORA-001', { enabled: false })];
const alerts = []; for (let i = 0; i < 6; i++) alerts.push({ rule_id: 'SENTRA-AUTH-001', created: NOW - i * H, closed_at: NOW - i * H + 20 * 60000, status: i < 4 ? 'closed-false-positive' : 'closed-true-positive' });
const sources = [{ kind: 'dc', type: 'windows', state: 'receiving' }, { kind: 'fortigate', type: 'fortigate', state: 'silent' }];
const analytics = [{ id: 'ueba', name: 'User & entity behaviour (UEBA)', how: 'baseline', on: true, page: 'soc-ueba.html' }, { id: 'ndr', name: 'Network detection (NDR)', how: 'traffic', on: false, page: 'ndr.html' }];
let MISSING = false;
(async () => {
  const srv = http.createServer((q, r) => { const u = q.url.split('?')[0], j = (c, o) => { r.writeHead(c, { 'Content-Type': 'application/json' }); r.end(JSON.stringify(o)); };
    if (u === '/dashboards/whoami.json') return j(200, { user: 'vera.syn', role: 'viewer' });
    if (u === '/api/soc/soc/usecases') return MISSING ? j(404, { error: 'not found' }) : j(200, U.buildUseCases({ rules, alerts, sources, playbooks: PB, analytics, now: NOW }));
    if (u.startsWith('/api/')) return j(404, { error: 'not in this test' });
    fs.readFile(path.join(DASH, u.replace(/^\/dashboards\//, '/')), (e, d) => { if (e) { r.writeHead(404); return r.end(); } r.writeHead(200, { 'Content-Type': u.endsWith('.js') ? 'application/javascript' : u.endsWith('.css') ? 'text/css' : 'text/html' }); r.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/usecase-library.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const wait = (p, fn) => p.waitForFunction(fn, null, { timeout: 15000 }).then(() => true, () => false);
  try {
    const p = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message));
    await p.goto(url); ok(await wait(p, () => !document.getElementById('main').hidden), 'loads');
    const kp = (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/Use cases 6 5 switched on/.test(kp) && /Working now 3/.test(kp) && /Coverage 60%/.test(kp) && /Blind spots 2/.test(kp) && /Noisy rules 1/.test(kp), 'tiles: ' + kp.slice(0, 220));
    ok(JSON.stringify(await p.evaluate(() => Chart.getChart(document.getElementById('cv-tac')).data.labels)) === JSON.stringify(['Initial access', 'Defence evasion', 'Credential access', 'Collection']), 'coverage by tactic, in ATT&CK order');
    const nx = await p.textContent('#next'); ok(/Connect Firewalls & network devices - unlocks 1 use case\(s\) \(configured, but nothing is being received\)/.test(nx) && /noisy: 67 %/.test(nx), 'next steps: connect, tune');
    ok(/Firewalls & network devices/.test(await p.textContent('#src')) && /not connected/.test(await p.textContent('#src')), 'log sources with their state');
    ok(/UEBA/.test(await p.textContent('#an')) && /not running/.test(await p.textContent('#an')), 'ML / AI analytics and whether each runs');
    ok(/6 of 6/.test(await p.textContent('#cnt')) && !(await p.evaluate(() => window.__xss)), 'every use case listed; a hostile name stays text');
    await p.click('[data-chip="nodata"]'); ok(/2 of 6/.test(await p.textContent('#cnt')), 'chip: no data');
    await p.click('[data-chip=""]'); await p.fill('#q', 'T1114'); ok(/1 of 6/.test(await p.textContent('#cnt')) && /SENTRA-EXO-001/.test(await p.textContent('#list')), 'search by ATT&CK id');
    await p.fill('#q', ''); await p.click('#src tr[data-src="firewall"]'); ok(/1 of 6/.test(await p.textContent('#cnt')) && /SENTRA-FGT-001/.test(await p.textContent('#list')), 'a log source row filters the list');
    await p.selectOption('#fs', ''); await p.click('[data-uc="SENTRA-AUTH-001"] summary'); const uc = await p.textContent('[data-uc="SENTRA-AUTH-001"]');
    ok(/What it detects/.test(uc) && /Credential access - Stealing or guessing passwords/.test(uc) && /Rate threshold - Too many/.test(uc) && /Windows & Active Directory/.test(uc)
      && /6 alert\(s\) · 2 true · 4 false positive/.test(uc) && /closed in 20 min on average/.test(uc) && /Brute force \/ password spraying/.test(uc) && /an approval request a named person decides/.test(uc), 'a use case opened: ' + uc.slice(0, 200));
    await p.click('#kp [data-st="noisy"]'); ok(/1 of 6/.test(await p.textContent('#cnt')), 'a tile filters');
    MISSING = true; await p.goto(url); ok(await wait(p, () => /run the platform update/.test(document.getElementById('err').textContent)), 'an engine without the module says to update'); MISSING = false;
    ok(fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8').includes('"h": "usecase-library.html"') && / usecase-library\.html /.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' use case library checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
