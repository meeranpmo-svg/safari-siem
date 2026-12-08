// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// ai-security-swarm.html against the REAL swarm routes (backend/siem engine/soc/swarm + the existing approval endpoint) with a SCRIPTED
// model and SYNTHETIC data: an alert sent to the swarm from a link (?alert=), the live run view (agent cards with state, steps, tools,
// tokens, cited / unverified claims), the merged case draft (verdict, risk points, attack chain, entity graph, timeline, missing data,
// proposed actions), a hostile name / model text that stays text (no links from model text), an analyst sees pseudonyms and cannot
// decide, an operator sees names and accepts, the accepter's Approve is refused and a DIFFERENT person approves, a viewer sees no names
// and cannot start, the admin settings, phone width, the menu entry and the installer. Brand rule: tests/ui/README.md (all-modules copy).
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node ai-security-swarm.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const SIEM = process.env.SENTRA_SIEM_DIR || path.resolve(__dirname, '../../backend/siem');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror="window.__xss=1">';
const { createState } = require(path.join(SIEM, 'engine/soc/state'));
const { createAlerts } = require(path.join(SIEM, 'engine/soc/alerts'));
const { createCases } = require(path.join(SIEM, 'engine/soc/cases'));
const { createCopilot } = require(path.join(SIEM, 'engine/soc/copilot'));
const { fakeApi, tmpDir, quietLog } = require(path.join(SIEM, 'tests/soc-fakes'));
const H = 36e5, NOW = Date.now();
const use = (id, name, input) => ({ type: 'tool_use', id, name, input });
const turn = (content) => ({ content, stop_reason: 'tool_use', usage: { input_tokens: 120, output_tokens: 30 } });
const whoIs = (p) => (/You are the correlator/.test(p.system) ? 'correlator' : ((/Your domain: (identity|endpoints|threat intelligence)/.exec(p.system) || [])[1] || 'other'));
(async () => {
  const dir = tmpDir(), state = createState({ dir, log: quietLog }), alerts = createAlerts({ state, log: quietLog }), cases = createCases({ state, alerts, log: quietLog });
  const SCRIPTS = {
    identity: [turn([use('i1', 'identity_posture', {})]), turn([use('i2', 'submit_finding', { summary: 'dave.syn has a dormant privileged flag ' + XSS, confidence: 'medium', claims: [{ text: 'dave.syn is a flagged privileged account', record: 'identity#1', value: 'dave.syn' }, { text: 'a sign-in from nowhere https://evil.example/x', record: 'identity#7' }], entities: [{ type: 'user', value: 'dave.syn' }] })])],
    endpoints: [turn([use('e1', 'falcon_hosts', { hosts: ['pc-syn-17'] })]), turn([use('e2', 'submit_finding', { summary: 'pc-syn-17 is contained', confidence: 'high', claims: [{ text: 'pc-syn-17 contained in Falcon', record: 'endpoint#1', value: 'pc-syn-17', at: new Date(NOW - H / 2).toISOString() }], entities: [{ type: 'host', value: 'pc-syn-17' }] })])],
    'threat intelligence': [turn([use('t1', 'intel_lookup', { value: '203.0.113.66' })]), turn([use('t2', 'submit_finding', { summary: 'listed IP', confidence: 'high', claims: [{ text: '203.0.113.66 on abuse-syn', record: 'intel#1', value: '203.0.113.66' }], entities: [{ type: 'ip', value: '203.0.113.66' }], tactics: ['initial-access'] })])],
    correlator: [turn([use('c1', 'submit_case', { verdict: 'true_positive', confidence: 'high', summary: 'Brute force then success for dave.syn from a listed IP. ' + XSS + ' See https://evil.example/phish',
      attack_chain: [{ tactic: 'credential-access', record: 'identity#1' }, { tactic: 'initial-access', record: 'intel#1' }],
      actions: [{ playbook_id: 'PB-ACCOUNT-COMPROMISE', action_id: 'm365.revoke_sessions', targets: ['dave.syn'], reason: 'revoke the sessions' }, { playbook_id: 'PB-BRUTE-FORCE', action_id: 'fw.block_ip', targets: ['203.0.113.66'], reason: 'block the listed source' }] })])],
  };
  class FakeAnthropic { constructor() { this.messages = { create: async (p) => { const w = whoIs(p), k = p.messages.filter((m) => m.role === 'assistant').length, s = SCRIPTS[w];
    await new Promise((r) => setTimeout(r, 300));   // slow enough for the live view to show the agents running
    return (s && s[k]) || turn([use('z' + k, 'submit_finding', { summary: 'nothing in my domain (synthetic)', confidence: 'low', claims: [] })]); } }; } }
  const config = { soc_analyst: {}, secrets: { netops: { anthropic_api_key: 'sk-ant-synthetic-for-tests' } }, ai_limits: { per_user_hour: 1000, per_user_day: 10000, daily_tokens: 1e12, max_prompt_chars: 1e7 } };
  const deps = { state, alerts, cases, config, log: quietLog, sdk: FakeAnthropic, noTimers: true,
    intel: { lookup: (v) => (v === '203.0.113.66' ? ['abuse-syn'] : []) },
    emailAdInstance: { view: async (role) => ({ named: role === 'operator' || role === 'admin', identity: { ad: { state: 'ok', counts: { users: 40, privileged: 4 }, privileged_groups: [], names: { privileged_flagged: [{ account: 'dave.syn', flags: ['dormant'] }] } }, entra: { state: 'unavailable', why: 'Graph not connected (synthetic)' } }, mailbox_security: {}, email: {} }) },
    swarmItam: { falconPresence: async (m) => ({ connected: true, machines: m.map(() => ({ state: 'contained', why: 'network-contained', hostname: 'PC-SYN-17' })) }), falconSummary: async () => ({ connected: false }) },
    watchlist: { criticalFor: (e) => (e === 'host:pc-syn-17' ? 'critical' : null) } };
  deps.copilot = createCopilot(deps);
  const api = fakeApi({ realRanks: true });
  require(path.join(SIEM, 'engine/soc/swarm/routes')).register(api, deps); require(path.join(SIEM, 'engine/soc/routes')).register(api, deps);
  const a1 = alerts.raise({ rule_id: 'SENTRA-AUTH-001', rule_name: 'Brute force then success ' + XSS, severity: 3, tactic: 'credential-access', host: 'pc-syn-17', group: { user: 'dave.syn' }, fields: { src_ip: '203.0.113.66' }, summary: 'synthetic', ts_first: NOW - 2 * H, ts_last: NOW - H, source: 'engine', count: 3 }).alert;
  let WHO = { user: 'ana.syn', role: 'analyst' };
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname.startsWith('/api/soc/')) { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', async () => { const r = await api.call(req.method, u.pathname.replace(/^\/api\/soc/, '/api/soc') + u.search, { role: WHO.role, user: WHO.user, body: b ? JSON.parse(b) : undefined }); json(r.status, r.body); }); return; }
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    const f = path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/ai-security-swarm.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  const wait = (p, fn, arg) => p.waitForFunction(fn, arg, { timeout: 20000 }).then(() => true, () => false);
  try {
    let p = await browser.newPage({ viewport: { width: 1500, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message));
    await p.goto(base + '?alert=' + encodeURIComponent(a1.id));
    ok(await wait(p, () => /AI on/.test(document.getElementById('aist').textContent)), 'the AI status chip');
    ok(await p.$eval('#kind', (s) => s.value) === 'alert' && await p.$eval('#tid', (i) => i.value) === a1.id, '"Send to the swarm" from a link fills the form');
    ok(/Swarm runs today/.test(await p.textContent('#kpis')) && /Daily hunt/.test(await p.textContent('#kpis')), 'the budget tiles');
    await p.click('#go');
    ok(await wait(p, () => document.querySelectorAll('#agents .ag .st.running').length > 0), 'the live view: agents running');
    ok(await wait(p, () => /done/.test(document.getElementById('runh').textContent) && !document.getElementById('draftp').hidden), 'the run finishes and the draft appears (polling)');
    const agents = await p.textContent('#agents');
    ok(/Identity/.test(agents) && /Endpoint/.test(agents) && /Threat intel/.test(agents) && /tools: endpoint#1 falcon_hosts/.test(agents) && /tokens/.test(agents), 'agent cards: name, tools with record ids, tokens');
    ok(/unverified/.test(agents) && /cited/.test(agents), 'cited and unverified claims are marked');
    ok(/True positive/.test(await p.textContent('#verdict')), 'the verdict');
    ok(/asset criticality - host:pc-syn-17 is rated critical/.test(await p.textContent('#risk')) && /threat intel/.test(await p.textContent('#risk')), 'risk: every point named');
    ok(/initial-access\s*→\s*credential-access/.test(await p.textContent('#chain')), 'the attack chain in ATT&CK order');
    ok(await p.$$eval('#graph svg circle', (c) => c.length) >= 3, 'the entity graph');
    ok(/Graph not connected/.test(await p.textContent('#missing')), 'what is missing');
    ok(!(await p.evaluate(() => window.__xss)) && !(await p.$('#summary a')) && !(await p.$('#agents a')) && /evil\.example/.test(await p.textContent('#summary')), 'model text stays text: no markup, no link');
    const txtA = await p.textContent('main');
    ok(!/dave\.syn/.test(txtA) && /P-[0-9a-f]{8}/.test(txtA), 'an analyst sees pseudonyms, not names');
    ok(!(await p.$('#accept')) && /operator or administrator accepts/.test(await p.textContent('#decide')), 'an analyst cannot decide');
    ok(await p.$$eval('#history tr[data-run]', (r) => r.length) === 1, 'run history');
    ok(state.collection('cases').all().length === 0, 'nothing opened by the swarm');
    const runId = await p.$eval('#history tr[data-run]', (r) => r.getAttribute('data-run'));
    // an operator: names (audited), accepts; the accepter's Approve is refused; a different person approves
    WHO = { user: 'omar.syn', role: 'operator' };
    await p.goto(base + '?run=' + runId);
    ok(await wait(p, () => !document.getElementById('draftp').hidden && /dave\.syn/.test(document.getElementById('actions').textContent)), 'an operator sees names');
    ok(api.audits.some((x) => x.action === 'soc.swarm.read.names' && x.user === 'omar.syn'), 'that read is audited');
    ok(await p.$$eval('#actions [data-act]', (c) => c.length) === 2, 'two proposals from the fixed playbook list');
    await p.fill('#dnote', 'agree (synthetic)'); await p.click('#accept');
    ok(await wait(p, () => /Accepted by omar\.syn/.test(document.getElementById('decide').textContent) && document.querySelectorAll('[data-apr]').length === 4), 'accepted: the case opens, each action waits for approval');
    ok(state.collection('cases').all().length === 1 && state.collection('approvals').all().length === 2, 'one case, two approval requests');
    ok(/not ana\.syn \(asked\), not omar\.syn \(accepted\), never an AI/.test(await p.textContent('#actions')), 'who may not approve is said');
    await p.click('[data-apr="approved"]');
    ok(await wait(p, () => /a different person must decide|another administrator must decide|needs an administrator/.test(document.body.textContent)), 'the accepter cannot approve');
    WHO = { user: 'nora.syn', role: 'admin' };
    await p.goto(base + '?run=' + runId);
    ok(await wait(p, () => document.querySelectorAll('[data-apr]').length === 4), 'the approver opens the run');
    await p.click('[data-apr="approved"]');
    ok(await wait(p, () => /approved/.test(document.getElementById('actions').textContent)) || state.collection('approvals').all().some((x) => x.status === 'approved' && x.decided_by === 'nora.syn'), 'a different named person approves');
    ok(state.collection('approvals').all().some((x) => x.status === 'approved' && x.decided_by === 'nora.syn'), 'recorded on the existing approval');
    // admin settings
    ok(await wait(p, () => !document.getElementById('setp').hidden), 'settings for administrators');
    await p.check('#set-auto'); await p.click('#save');
    ok(await wait(p, () => /Automatic runs\s*on/.test(document.getElementById('kpis').textContent)), 'automatic runs switched on, audited');
    ok(api.audits.some((x) => x.action === 'soc.swarm.settings'), 'the settings change is audited');
    // a viewer: no names, cannot start
    WHO = { user: 'v.syn', role: 'viewer' };
    await p.goto(base + '?run=' + runId);
    ok(await wait(p, () => !document.getElementById('draftp').hidden), 'a viewer can watch');
    ok(!/dave\.syn/.test(await p.textContent('main')), 'a viewer sees no names');
    ok(await p.$eval('#go', (b) => b.disabled) && await p.$eval('#ask', (b) => b.disabled), 'a viewer cannot start a swarm');
    ok(await p.$('#setp[hidden]') !== null, 'no settings for a viewer');
    // phone width
    const ph = await browser.newPage({ viewport: { width: 390, height: 800 } }); ph.on('pageerror', (x) => errs.push(x.message));
    await ph.goto(base + '?run=' + runId);
    ok(await wait(ph, () => !document.getElementById('draftp').hidden), 'phone: the draft loads');
    ok(await ph.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), 'phone: no horizontal scroll');
    // menu and installer
    const nav = fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8'), inst = fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8');
    ok(/"h": "ai-security-swarm\.html"/.test(nav) && nav.indexOf('ai-security-swarm.html') > nav.indexOf('"h": "ai-soc-analyst.html"'), 'the menu entry, next to the AI SOC Analyst');
    ok(/ ai-security-swarm\.html /.test(inst), 'in the installer list');
    ok(/PAGE\["ai-security-swarm"\] = "ai-swarm"/.test(fs.readFileSync(path.join(DASH, 'vendor/zyb-modules.js'), 'utf8')), 'its own module in the catalogue');
    ok(errs.length === 0, 'no page errors: ' + errs.join(' | '));
  } catch (e) { bad++; console.log('FAIL exception', e && e.stack); } finally { await browser.close(); srv.close(); fs.rmSync(dir, { recursive: true, force: true }); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n);
  process.exit(bad ? 1 : 0);
})();
