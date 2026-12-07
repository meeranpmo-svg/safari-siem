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
let MISSING = false, WF = false;
// Dynamics 365 performance through the real engine over SYNTHETIC telemetry (an XSS form name, a person slower than colleagues)
const DPF = require(path.join(SIEM, 'tests/dynamics-perf-fixtures')), { fakeApi, tmpDir, quietLog } = require(path.join(SIEM, 'tests/soc-fakes')), { createState } = require(path.join(SIEM, 'engine/soc/state'));
const dpDir = tmpDir(), dpW = DPF.world(); dpW['users = dcount(u) by f'][0].f = 'PayrollReport ' + XSS;
const dpApi = fakeApi({ realRanks: true }); require(path.join(SIEM, 'engine/netops/dynamics-perf')).register(dpApi, { state: createState({ dir: dpDir, log: quietLog }), log: quietLog, config: { _paths: { secrets: path.join(dpDir, 'secrets.json') }, secrets: {} }, now: () => DPF.NOW, dynPerfFetch: DPF.fakeFetch(dpW, []) });
let DPON = false;
// the web filtering use cases (real rule ids) and browsing through the real browsing model over synthetic web-filter rows
const WFR = [R('SENTRA-WFL-001', { name: 'Web filter let a malicious or phishing site through', tactic: 'initial-access', type: 'single', mitre: ['T1566.002'] }), R('SENTRA-WFL-004', { name: 'A host keeps calling blocked malicious sites', tactic: 'command-and-control', mitre: ['T1071.001'] })];
const BWM = require(path.join(SIEM, 'engine/soc/browsing'));
const BWR = { bw_src: [{ s: 'fortigate', n: 900, last: '2026-11-01 09:59:00' }], bw_tot: [{ n: 1500, blk: 75, users: 40, devices: 44, sites: 300, last5: 9 }],
  bw_risky: [{ cat: 'Phishing ' + XSS, site: 'login-syn.example', blk: 12, ok: 3, u: 2 }], bw_new: [{ site: 'new-saas.example', first: '2026-10-31 14:00:00', n: 60, u: 9, cat: 'Business' }], bw_users: [{ who: 'nora.syn', n: 1 }] };
const bwCh = { query: async (sql) => (BWR[/^\/\*q:([a-z_0-9]+)\*\//.exec(sql)[1]] || []).map((x) => Object.assign({}, x)) };
// H3C Wireless through the real engine over the simulated WX controller (synthetic); WLX null = not installed (404)
const { wlan } = require('./wlan-stub'); let WLX = null;
// Azure Cloud Servers' summary - SYNTHETIC (fixtures/azure-summary.js); AZV null = not installed (404)
const AZF = require('./fixtures/azure-summary'); let AZV = null;
(async () => {
  const srv = http.createServer((q, r) => { const u = q.url.split('?')[0], j = (c, o) => { r.writeHead(c, { 'Content-Type': 'application/json' }); r.end(JSON.stringify(o)); };
    if (u === '/dashboards/whoami.json') return j(200, { user: 'vera.syn', role: 'viewer' });
    if (u === '/api/soc/netops/h3c-wlan') return MISSING || !WLX ? j(404, { error: 'not found' }) : WLX.get('viewer').then((x) => j(x.status, x.body));
    if (u === '/api/soc/netops/dynamics/perf') return MISSING ? j(404, { error: 'not found' }) : dpApi.call('GET', '/api/soc/netops/dynamics/perf', { role: 'viewer', user: 'vera.syn' }).then((x) => j(x.status, x.body));
    if (u === '/api/soc/web/browsing') return MISSING ? j(404, { error: 'not found' }) : BWM.model(bwCh, 'siem', BWM.options({ hours: 24 }, NOW, false), false).then((m) => j(200, m));
    if (u === '/api/soc/soc/usecases') return MISSING ? j(404, { error: 'not found' }) : j(200, U.buildUseCases({ rules: WF ? rules.concat(WFR) : rules, alerts, sources, playbooks: PB, analytics, now: NOW }));
    if (u === '/api/itam/azure-cloud/summary') return AZV ? j(200, AZV) : j(404, { error: 'not found' });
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
    // browsing & web filtering: the counts (24 h, the gap) beside the web filtering use cases, their data state, a filter to them
    WF = true; await p.goto(url); ok(await wait(p, () => !document.getElementById('bwc').hidden && /Risky let through/.test(document.getElementById('bw').textContent)), 'the browsing card');
    const bw = (await p.$eval('#bw', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/Requests 1,500 5% blocked/.test(bw) && /Risky let through 3/.test(bw) && /Risky blocked 12/.test(bw) && /First-seen sites 1/.test(bw) && /login-syn\.example \(3\)/.test(bw), 'counts and the gap: ' + bw.slice(0, 200));
    ok(/Web filter let a malicious or phishing site through/.test(bw) && /no data \(source silent\)/.test(bw) && /log webfilter/.test(bw) && !/nora\.syn/.test(bw) && !(await p.evaluate(() => window.__xss)), 'the web filtering use cases, their data state and how to connect; no name, no markup');
    await p.click('#bw [data-src="webfilter"]'); ok(/2 of 8/.test(await p.textContent('#cnt')) && /SENTRA-WFL-004/.test(await p.textContent('#list')), 'Show the web filtering use cases filters the list');
    ok(/Web filtering \(browsing\)/.test(await p.textContent('#src')), 'Web filtering is a log source of its own'); WF = false;
    // Dynamics 365 performance: not connected says what to connect; connected - where it sits, the findings, counts, no person
    ok(await wait(p, () => !document.getElementById('dpc').hidden && /Monitoring and telemetry parameters/.test(document.getElementById('dp').textContent)), 'Dynamics not connected: what to connect');
    const st = await dpApi.call('PUT', '/api/soc/netops/dynamics/perf/settings', { role: 'admin', user: 'ada.syn', body: DPF.SET }); ok(st.status === 200, 'synthetic connection saved');
    await p.goto(url); ok(await wait(p, () => /Slowest loads \(p95\)/.test(document.getElementById('dp').textContent)), 'the Dynamics 365 performance card');
    const dp = (await p.$eval('#dp', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/People slower than usual 1/.test(dp) && /Slow queries 2/.test(dp) && /Particular forms are slow for everyone|Everything is slower/.test(dp) && /A form is slower than its own normal[^:]*: PayrollReport/.test(dp) && /A heavy batch job runs during business hours: Payroll calculation/.test(dp) && !/nora\.syn|omar\.syn|sara\.syn/.test(dp) && !(await p.evaluate(() => window.__xss)), 'where it sits, the findings, counts; no person, no markup: ' + dp.slice(0, 300));
    ok(!!(await p.$('#dp a[href="dynamics-performance.html"]')) && !!(await p.$('#dp a[href="dynamics-diagnosis.html"]')), 'links to both Dynamics pages');
    // Wireless: no module → no card; read → APs up, clients (staff / guest), rogue radios, open SSIDs, findings, and the honest line that
    // no use case reads the wireless controller's logs yet; not connected → what to connect
    await p.waitForTimeout(300); ok(await p.$eval('#wlc', (x) => x.hidden), 'no wireless module: no card');
    WLX = await wlan(); await p.goto(url); ok(await wait(p, () => /APs up/.test(document.getElementById('wl').textContent)), 'the wireless card');
    const wlx = (await p.$eval('#wl', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/APs up 5 \/ 6 1 down/.test(wlx) && /Clients 16 10 staff · 6 guest/.test(wlx) && /Rogue \/ foreign radios 1/.test(wlx) && /Open SSIDs 0/.test(wlx) && /AP-03 is not running/.test(wlx) && /no use case yet/.test(wlx) && /rogue AP, client authentication failures/.test(wlx), 'APs, clients, rogue, open SSIDs, findings, no use case yet said: ' + wlx.slice(0, 300));
    ok(!/0a1b-2c3d|nora\.syn|user\d+\.syn/.test(wlx) && !(await p.evaluate(() => window.__xss)), 'no client identity, no markup');
    WLX.cleanup(); WLX = await wlan({ configured: false }); await p.goto(url); ok(await wait(p, () => /No H3C wireless controller yet/.test(document.getElementById('wl').textContent)), 'wireless not connected: what to connect'); WLX.cleanup(); WLX = null;
    // Azure / cloud: the family with each use case, its data source and state; posture labelled apart; the Azure connection state; links;
    // the Activity Log arriving → "collected - no rule yet", never detected; nothing hostile reaches the card
    AZV = AZF.azNotConnected(); await p.goto(url); ok(await wait(p, () => !document.getElementById('azuc').hidden && /Azure not connected yet - Connect Azure/.test(document.getElementById('azu').textContent)), 'the Azure card: not connected');
    { const t = (await p.textContent('#azu')).replace(/\s+/g, ' ');
      ok((await p.$$('#azu [data-azuc]')).length === 7 && /0 of 7 detectable today · Azure Activity Log: not collected · Defender for Cloud alerts: not collected/.test(t) && /5 covered by posture, not by event detection · 2 not covered/.test(t), 'the family, the states: ' + t.slice(0, 300));
      ok(await p.$eval('#azu [data-azuc="AZ-UC-005"]', (r) => /needs a data source/.test(r.textContent) && /not covered/.test(r.textContent) && /Diagnostic settings/.test(r.textContent)) && await p.$eval('#azu [data-azuc="AZ-UC-001"]', (r) => /covered by posture, not by event detection/.test(r.textContent)), 'a use case: needs a data source with what to connect; posture labelled');
      ok(await p.$eval('#azu a[href="azure-cloud.html"]', () => true).catch(() => false) && await p.$eval('#azu a[href="connections.html#cn-azure"]', () => true).catch(() => false), 'links to Azure Cloud Servers and the Integration Hub'); }
    AZV = AZF.azView(); sources.push({ kind: 'azure-activity', state: 'receiving', label: 'Azure activity ' + XSS }); await p.goto(url);
    ok(await wait(p, () => /connected, read /.test(document.getElementById('azu').textContent) && /Azure Activity Log: receiving/.test(document.getElementById('azu').textContent)), 'connected; the Activity Log receiving');
    ok(await p.$eval('#azu [data-azuc="AZ-UC-002"]', (r) => /collected - no rule yet/.test(r.textContent)) && !(await p.$('#azu img')) && !(await p.evaluate(() => window.__xss)) && /0 of 7 detectable today/.test(await p.textContent('#azu')), 'collected without a rule: never "detected"; no markup');
    sources.pop(); AZV = null;
    MISSING = true; await p.goto(url); ok(await wait(p, () => /run the platform update/.test(document.getElementById('err').textContent)), 'an engine without the module says to update'); MISSING = false;
    ok(fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8').includes('"h": "usecase-library.html"') && / usecase-library\.html /.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); fs.rmSync(dpDir, { recursive: true, force: true }); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' use case library checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
