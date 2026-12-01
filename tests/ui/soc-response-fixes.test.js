// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Incident Response (soc-response.html) → Approvals: carrying an APPROVED action out (engine soc/fixes.js) behind a stub API,
// SYNTHETIC data: "Run fix" for an approved FortiGate block (confirmed, posted, the row then says carried out), "Open crowdstrike"
// for a hand-off with the target, "Mark done" with a note, a failed fix shown with its error, a pending action has no fix
// buttons, an administrator picks the SOC block list, a hostile target stays text; a viewer gets no fix buttons.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node soc-response-fixes.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror="window.__xss=1">';
let ROLE = 'admin'; const posts = [];
const A = (id, o) => Object.assign({ id, case_id: 'CASE-000001', action_id: 'fw.block_ip', title: 'Block external IP on FortiGate', target_type: 'ips_external', targets: ['203.0.113.77'], rationale: 'synthetic', status: 'approved', requested_by: 'omar.syn', requested_at: Date.now() - 3600e3, decided_by: 'syed.syn', decided_at: Date.now() - 1800e3 }, o || {});
let APRS = [A('APR-000001'), A('APR-000002', { action_id: 'edr.isolate_host', title: 'Network-isolate the endpoint (EDR)', target_type: 'hosts', targets: ['pc-syn-7'] }), A('APR-000003', { action_id: 'm365.revoke_sessions', title: 'Revoke sessions', targets: ['bob@syn.example ' + XSS] }),
  A('APR-000004', { status: 'pending', decided_by: '' }), A('APR-000005')];
const fixes = () => ({ settings: { block_list: 'soc-block' }, lists: [{ id: 'soc-block', label: 'SOC block list', adom: 'standalone' }], fixes: APRS.filter((a) => a.status === 'approved').map((a) => Object.assign({}, a, {
  fix: a.action_id === 'fw.block_ip' ? { mode: 'run', how: 'Added to the SOC block list' } : a.action_id === 'edr.isolate_host' ? { mode: 'handoff', page: 'crowdstrike.html', how: 'contain in Falcon' } : { mode: 'person', how: 'Entra admin center → Revoke sessions' },
  execution: a.id === 'APR-000005' ? { status: 'failed', results: [{ ip: '203.0.113.77', error: 'the FortiGate refused the API key (HTTP 401)' }] } : a.execution || null })) });
(async () => {
  const srv = http.createServer((q, r) => { const u = q.url.split('?')[0], j = (c, o) => { r.writeHead(c, { 'Content-Type': 'application/json' }); r.end(JSON.stringify(o)); };
    const body = (fn) => { let b = ''; q.on('data', (d) => { b += d; }); q.on('end', () => { const x = b ? JSON.parse(b) : {}; posts.push([q.method, u, x]); fn(x); }); };
    if (u === '/dashboards/whoami.json') return j(200, { user: 'nora.syn', role: ROLE });
    if (u === '/api/soc/playbooks') return j(200, { items: [], actions: {} });
    if (u === '/api/soc/cases') return j(200, { items: [], total: 0 });
    if (u === '/api/soc/approvals') return j(200, { items: APRS });
    if (u === '/api/soc/soc/fixes' && q.method === 'GET') return ROLE === 'viewer' ? j(403, { error: 'requires operator' }) : j(200, fixes());
    if (u === '/api/soc/soc/fixes/settings') return body((x) => j(200, x));
    let m = /^\/api\/soc\/soc\/fixes\/(APR-\d+)\/run$/.exec(u); if (m) return body(() => { const a = APRS.find((y) => y.id === m[1]); a.execution = { status: 'done', by: 'nora.syn', at: Date.now(), how: 'FortiGate block list SOC block list' }; j(200, Object.assign({}, a)); });
    m = /^\/api\/soc\/soc\/fixes\/(APR-\d+)\/done$/.exec(u); if (m) return body((x) => { const a = APRS.find((y) => y.id === m[1]); a.execution = { status: 'done', by: 'nora.syn', at: Date.now(), how: 'carried out by a person: ' + x.note }; j(200, a); });
    if (u.startsWith('/api/')) return j(404, { error: 'not in this test' });
    fs.readFile(path.join(DASH, u.replace(/^\/dashboards\//, '/')), (e, d) => { if (e) { r.writeHead(404); return r.end(); } r.writeHead(200, { 'Content-Type': u.endsWith('.js') ? 'application/javascript' : u.endsWith('.css') ? 'text/css' : 'text/html' }); r.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/soc-response.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const wait = (p, fn) => p.waitForFunction(fn, null, { timeout: 15000 }).then(() => true, () => false);
  let answer = '';
  try {
    let p = await browser.newPage({ viewport: { width: 1500, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept(answer));
    await p.goto(url); await p.waitForSelector('#a-st'); await p.selectOption('#a-st', ''); ok(await wait(p, () => !!document.querySelector('[data-fixrun="APR-000001"]')), 'Run fix on an approved FortiGate block');
    ok(!!(await p.$('a[href="crowdstrike.html#pc-syn-7"]')), 'a hand-off opens Falcon with the host');
    ok(/Entra admin center/.test(await p.textContent('#aprs')) && !!(await p.$('[data-fixdone="APR-000003"]')), 'a person action says where, with Mark done');
    ok(!(await p.$('[data-fixrun="APR-000004"]')) && !(await p.$('[data-fixdone="APR-000004"]')), 'a pending action has no fix buttons');
    ok(/fix failed/.test(await p.textContent('#aprs')) && /refused the API key/.test(await p.textContent('#aprs')), 'a failed fix with its error');
    ok(!(await p.evaluate(() => window.__xss)), 'a hostile target stays text');
    ok(await p.$eval('#fixbl', (s) => s.value) === 'soc-block', 'the administrator sees the SOC block list'); await p.selectOption('#fixbl', ''); await p.waitForTimeout(300);
    ok(posts.some((x) => x[1] === '/api/soc/soc/fixes/settings' && x[0] === 'PUT'), 'the block list is saved');
    answer = ''; await p.click('[data-fixrun="APR-000001"]'); ok(await wait(p, () => /carried out/.test(document.querySelector('[data-fixrun="APR-000001"]') ? '' : document.getElementById('aprs').textContent)), 'Run fix: posted, the row says carried out');
    ok(posts.some((x) => x[1] === '/api/soc/soc/fixes/APR-000001/run'), 'the run was posted');
    answer = 'revoked in Entra, ticket SYN-42'; await p.click('[data-fixdone="APR-000003"]'); ok(await wait(p, () => /revoked in Entra, ticket SYN-42/.test(document.getElementById('aprs').textContent)), 'Mark done with a note');
    await p.close();
    ROLE = 'viewer'; p = await browser.newPage(); p.on('pageerror', (x) => errs.push(x.message)); await p.goto(url); await p.waitForTimeout(1500);
    ok(!(await p.$('[data-fixrun]')) && !(await p.$('[data-fixdone]')), 'a viewer gets no fix buttons'); await p.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' fix checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
