// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// dynamics-performance.html against the REAL engine (backend/siem engine/netops/dynamics-perf.js) reading a FAKE Application
// Insights with SYNTHETIC telemetry, and the REAL SOC Copilot with a SCRIPTED model: not connected says what to switch on; an
// administrator saves the IDs (the secret never comes back) and tests the connection; the KPIs, findings with what to do,
// forms, slow queries by total time (a password in a statement redacted), batch jobs; a form name with markup stays text; a
// viewer sees no person; "Ask the AI" answers from the read-only dynamics_performance tool; menu entry and installer.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node dynamics-performance.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const SIEM = path.resolve(__dirname, '../../backend/siem'), DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror="window.__xss=1">';
const { createState } = require(path.join(SIEM, 'engine/soc/state'));
const { createAlerts } = require(path.join(SIEM, 'engine/soc/alerts'));
const { createCases } = require(path.join(SIEM, 'engine/soc/cases'));
const { fakeApi, tmpDir, quietLog } = require(path.join(SIEM, 'tests/soc-fakes'));
const FX = require(path.join(SIEM, 'tests/dynamics-perf-fixtures'));
const use = (id, name, input) => ({ type: 'tool_use', id, name, input });
const turn = (content, stop = 'tool_use') => ({ content, stop_reason: stop, usage: { input_tokens: 50, output_tokens: 10 } });
const say = (text) => turn([{ type: 'text', text }], 'end_turn');
(async () => {
  const dir = tmpDir(), state = createState({ dir, log: quietLog }), alerts = createAlerts({ state, log: quietLog }), cases = createCases({ state, alerts, log: quietLog });
  const W = FX.world(); W['users = dcount(u) by f'].push({ f: 'Evil' + XSS, n: 5, avg: 100, p50: 90, p95: 120, slow: 0, users: 1 });
  let script = [];
  class FakeAnthropic { constructor() { this.messages = { create: async () => { const r = script.shift(); if (!r) throw new Error('script ended'); return r; } }; } }
  const config = { _paths: { secrets: path.join(dir, 'secrets.json') }, secrets: { netops: { anthropic_api_key: 'sk-ant-synthetic-for-tests' } }, soc_analyst: {}, ai_limits: { per_user_hour: 100, per_user_day: 1000, daily_tokens: 1e9, max_prompt_chars: 1e6 } };
  const api = fakeApi({ realRanks: true }), deps = { state, alerts, cases, config, log: quietLog, sdk: FakeAnthropic, noTimers: true, dynPerfFetch: FX.fakeFetch(W, []) };
  require(path.join(SIEM, 'engine/netops/dynamics-perf')).register(api, deps);
  require(path.join(SIEM, 'engine/soc/copilot-routes')).register(api, deps);
  let WHO = { user: 'syed.syn', role: 'admin' };
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname.startsWith('/api/soc/')) { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', async () => { const r = await api.call(req.method, u.pathname + u.search, { role: WHO.role, user: WHO.user, body: b ? JSON.parse(b) : undefined }); json(r.status, r.body); }); return; }
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    const f = path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/dynamics-performance.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  const wait = (p, fn) => p.waitForFunction(fn, null, { timeout: 15000 }).then(() => true, () => false);
  try {
    let p = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message));
    await p.goto(url);
    ok(await wait(p, () => !document.getElementById('empty').hidden && /Monitoring and telemetry parameters/.test(document.getElementById('emptyb').textContent)), 'not connected: what to switch on');
    ok(await wait(p, () => !document.getElementById('setc').hidden && !!document.getElementById('s-app_id')), 'an administrator gets the settings');
    // a bad ID is refused naming the field
    await p.fill('#s-app_id', 'nope'); await p.click('#save'); ok(await wait(p, () => /app_id must be the Application ID/.test(document.body.textContent)), 'a bad Application ID: 400 naming the field');
    await p.fill('#s-app_id', FX.SET.app_id); await p.fill('#s-tenant_id', FX.SET.tenant_id); await p.fill('#s-client_id', FX.SET.client_id); await p.fill('#s-client_secret', FX.SET.client_secret);
    await p.click('#save');
    ok(await wait(p, () => !document.getElementById('main').hidden && /Form loads/.test(document.getElementById('kp').textContent)), 'saved: the view reads Application Insights');
    ok(!(await p.content()).includes(FX.SET.client_secret) && /set - type to replace/.test(await p.$eval('#s-client_secret', (e) => e.placeholder)), 'the secret never comes back');
    ok(api.audits.some((a) => a.action === 'netops.dynamics.perf.settings' && a.detail.secret_changed), 'settings audited');
    await p.click('#test'); ok(await wait(p, () => /Connected - 1,234 telemetry events/.test(document.body.textContent)), 'test the connection');
    const kp = (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/Forms slower than normal 1/.test(kp) && /Heavy batch in work hours 1/.test(kp) && /People slower than normal 1 of 3 active/.test(kp), 'KPIs: ' + kp.slice(0, 200));
    const fd = await p.textContent('#find');
    ok(/A form is slower than its own normal/.test(fd) && /PayrollReport/.test(fd) && /Trace parser/.test(fd) && /Reschedule it out of hours/.test(fd) && /nora\.syn/.test(fd) && /PC and connection/.test(fd), 'findings with what to do (an administrator sees who)');
    ok(/PAYROLLWORKER/.test(await p.textContent('#qs')) && !/Sup3rS3cret/.test(await p.textContent('#qs')), 'slow queries, a password in a statement redacted');
    ok(/Payroll calculation/.test(await p.textContent('#batch')), 'batch jobs');
    ok(/Evil<img/.test(await p.textContent('#forms')) && !(await p.evaluate(() => window.__xss)), 'a form name with markup stays text');
    ok(/nora\.syn/.test(await p.textContent('#users')), 'people for an administrator');
    // Ask the AI: answered from the read-only tool
    script = [turn([use('a1', 'dynamics_performance', {})]), say('PayrollReport is slow for everyone (p95 9000 ms vs 2000 ms) - give the PAYROLLWORKER query to the partner. ' + XSS)];
    await p.click('[data-aiq="0"]');
    ok(await wait(p, () => /PayrollReport is slow for everyone/.test(document.getElementById('aia').textContent) && /read: dynamics_performance/.test(document.getElementById('aia').textContent)), 'Ask the AI: answered from the Dynamics performance');
    ok(!(await p.evaluate(() => window.__xss)) && !(await p.$('#aia .ans a')), 'model text stays text');
    await p.close();
    // a viewer: counts and forms, no person, no settings, no AI
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await browser.newPage(); p.on('pageerror', (x) => errs.push(x.message)); await p.goto(url);
    ok(await wait(p, () => !document.getElementById('main').hidden && /PayrollReport/.test(document.getElementById('forms').textContent)), 'a viewer sees the forms');
    ok(/shown to operators and administrators \(PDPL\)/.test(await p.textContent('#users')) && !/nora\.syn/.test(await p.textContent('main')), 'a viewer sees no person');
    ok(await p.$eval('#setc', (e) => e.hidden) && await p.$eval('#aic', (e) => e.hidden), 'no settings, no AI for a viewer');
    await p.close();
    const nav = fs.readFileSync(path.join(DASH, 'vendor', 'zyb-nav.js'), 'utf8');
    ok(/"h": "dynamics-performance.html"/.test(nav) && / dynamics-performance\.html /.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(/href="dynamics-performance.html"/.test(fs.readFileSync(path.join(DASH, 'dynamics-diagnosis.html'), 'utf8')), 'linked from Dynamics 365 Slowness - Fix');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); fs.rmSync(dir, { recursive: true, force: true }); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' dynamics performance checks');
  process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
