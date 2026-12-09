// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// ai-soc-analyst.html against the REAL SOC Copilot (sentra-siem engine/soc/copilot.js + copilot-routes.js) with a SCRIPTED model and
// SYNTHETIC alerts: a quick question is asked in the context of an alert, the answer is shown as text (a hostile answer stays text,
// no links from model text), the proposed case waits on the right and an operator accepts it (the case opens as that person); the
// conversation is listed and reopened; an incident report is drafted (marked as an AI draft, copy / download offered); a viewer is
// refused with the reason; the menu entry, installer and the old portal's "AI SOC Analyst" redirect.
// Run: SENTRA_SIEM_DIR=/home/user/sentra-siem PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node ai-soc-analyst.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const SIEM = process.env.SENTRA_SIEM_DIR || path.resolve(__dirname, '../../backend/siem');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror="window.__xss=1">';
const { createState } = require(path.join(SIEM, 'engine/soc/state'));
const { createAlerts } = require(path.join(SIEM, 'engine/soc/alerts'));
const { createCases } = require(path.join(SIEM, 'engine/soc/cases'));
const { fakeApi, tmpDir, quietLog } = require(path.join(SIEM, 'tests/soc-fakes'));
const H = 36e5, NOW = Date.now();
const use = (id, name, input) => ({ type: 'tool_use', id, name, input });
const turn = (content, stop = 'tool_use') => ({ content, stop_reason: stop, usage: { input_tokens: 50, output_tokens: 10 } });
const say = (text) => turn([{ type: 'text', text }], 'end_turn');
(async () => {
  const dir = tmpDir(), state = createState({ dir, log: quietLog }), alerts = createAlerts({ state, log: quietLog }), cases = createCases({ state, alerts, log: quietLog });
  let script = [];
  class FakeAnthropic { constructor() { this.messages = { create: async () => { const r = script.shift(); if (!r) throw new Error('script ended'); return r; } }; } }
  const config = { soc_analyst: {}, secrets: { netops: { anthropic_api_key: 'sk-ant-synthetic-for-tests' } }, ai_limits: { per_user_hour: 100, per_user_day: 1000, daily_tokens: 1e9, max_prompt_chars: 1e6 } };
  // Microsoft Dynamics 365 seen from here (synthetic): the front door slower on the service side - for the card and the copilot's dynamics_status tool
  const SYNV = { checks: [{ id: 'dyn365-syn', name: 'Dynamics 365 - syn-live.operations.dynamics.com', app: 'Microsoft Dynamics 365', url: 'https://syn-live.operations.dynamics.com/', status: 'degraded', d1: { uptime_pct: 99.9 }, d7: { uptime_pct: 99.8 }, last: { at: NOW, ok: true, status: 302 },
    where: { verdict: 'service', text: 'The service is slower: wait 2400 ms (normally 300 ms)', rtt_now: 92, rtt_base: 90, wait_now: 2400, wait_base: 300 }, recent: [] }] };
  // the FortiGate fleet (synthetic): HQ standalone with high CPU and a tunnel down, a failed poll - for the card and the copilot's fortigate_status tool
  const FLEET = { status: { last_poll_at: new Date(NOW - 5 * 60000).toISOString(), last_error: 'FGT-SYN-JED: refused the API key (HTTP 401) <img src=x onerror="window.__xss=1">', standalone: 1 }, kpis: { devices: 2, ok: 1, attention: 1, down: 0, tunnels: { up: 3, down: 1 } },
    devices: [{ name: 'FGT-SYN-HQ', via: 'direct', health: 'attention', conn: 'up', metrics: { cpu: 91, mem: 64 }, tunnels: [{ name: 'to-jed', up: false }], links: [], findings: [{ severity: 'high', code: 'cpu', title: 'CPU 91 %', fix: 'Check top sessions' }] },
      { name: 'FGT-SYN-BR', health: 'ok', conn: 'up', metrics: { cpu: 5, mem: 20 }, tunnels: [], links: [], findings: [] }] };
  // the Use Case Library (real engine, synthetic rules): the ransomware rule has no data (no Windows source), the firewall rule does
  const UCM = require(path.join(SIEM, 'engine/soc/usecases'));
  const UCV = () => UCM.buildUseCases({ rules: [{ id: 'SENTRA-RAN-001', name: 'Ransomware preparation ' + XSS, enabled: true, severity: 4, tactic: 'impact', type: 'single', mitre: ['T1490'], description: 'shadow copies deleted' },
    { id: 'SENTRA-FGT-001', name: 'IPS detection', enabled: true, severity: 4, tactic: 'initial-access', type: 'single', mitre: ['T1190'], description: 'IPS' }], alerts: [], sources: [{ kind: 'fortigate', type: 'fortigate', state: 'receiving' }] });
  // browsing (synthetic web-filter rows by query tag) for the real browsing route and the copilot's browsing_traffic tool
  const BWR = { bw_src: [{ s: 'fortigate', n: 900, last: '2026-11-01 09:59:00' }], bw_tot: [{ n: 1200, blk: 60, users: 40, devices: 44, sites: 300, last5: 9 }],
    bw_risky: [{ cat: 'Proxy Avoidance', site: 'free-proxy.example', blk: 10, ok: 30, u: 3 }], bw_new: [{ site: 'new-saas.example', first: '2026-10-31 14:00:00', n: 60, u: 9, cat: 'Business' }],
    bw_apps: [{ app: 'Tor ' + XSS, cat: 'Proxy', n: 12, blk: 12, bytes: 1000, u: 1 }, { app: 'YouTube', cat: 'Video/Audio', n: 900, blk: 0, bytes: 5e9, u: 40 }], bw_users: [{ who: 'nora.syn', n: 1200 }] };
  const BWQ = []; const ch = { query: async (sql) => { const t = /^\/\*q:([a-z_0-9]+)\*\//.exec(sql)[1]; BWQ.push(t); return (BWR[t] || []).map((x) => Object.assign({}, x)); } };
  // Dynamics 365 performance through the real engine (synthetic telemetry), for the card and the copilot's dynamics_performance tool
  const { dynPerf } = require('./dynperf-stub'); let DPX = dynPerf();
  // H3C Wireless through the real engine over the simulated WX controller (synthetic) - for the card and the copilot's wireless_status tool
  const { wlan } = require('./wlan-stub'); let WLX = await wlan(), WLOFF = null;
  // DLP Detection & Response overview (the engine's shape) - SYNTHETIC counts, for the card and the copilot's dlp_status tool
  // Microsoft 365 backup summary (GET /api/itam/m365-backup/summary, the engine's shape) - SYNTHETIC counts with one critical anomaly and a
  // hostile target label, for the card and the copilot's m365_backup_status tool; M365OFF: a scratch brand copy without the module
  const { m365View, offOrgJs } = require('./m365bk-stub');
  let MBV = m365View({ anomalies: { open: 1, worst: 'critical', latest: [{ workload: 'sharepoint', at: new Date(NOW).toISOString(), severity: 'critical', pinned: true }] }, approvals_waiting: 1 }), M365OFF = false;
  // Azure Cloud Servers' summary - SYNTHETIC (fixtures/azure-summary.js), for the card and the copilot's azure_status tool
  const AZF = require('./fixtures/azure-summary'); let AZV = AZF.azView();
  // Post-quantum readiness summary (GET /api/itam/certs/pqc/summary, counts only) - SYNTHETIC (fixtures/pqc-summary.js), for the card and pqc_status
  const PQF = require('./fixtures/pqc-summary'); let PQV = PQF.pqView(), PQFAIL = false;
  // ISP load summary (GET /api/soc/netops/isp-load/summary, counts and ISP link names only) - SYNTHETIC (fixtures/isp-summary.js); null = 404, 'fail' = 500
  const ISF = require('./fixtures/isp-summary'); let ISV = null;
  const ispLoad = { parseLink: (v) => { const m = /^(.+)\/(.+)$/.exec(String(v)); return { fortigate: m[1], interface: m[2], id: v }; }, summary: async () => ISV, view: async () => ({ links: [], findings: [] }) };
  const DLPV = { at: new Date(NOW).toISOString(), window_h: 24, role: 'viewer', named: false, kpis: { open: 4, high: 1, medium: 2, people: 2, proposals_waiting: 1 }, proposals: 1, connected: { actions_enabled: false },
    channels: [['email', 'Outbound email', 'ok', 1, 0], ['sharing', 'OneDrive / SharePoint sharing', 'ok', 1, 0], ['web', 'Web uploads (FortiGate)', 'ok', 2, 1], ['usb', 'USB / removable media', 'no data', 0, 0],
      ['print', 'Printing ' + XSS, 'not connected', 0, 0], ['at_rest', 'Files at rest', 'ok', 0, 0], ['camera', 'Photos (deterrence)', 'off', 0, 0]]
      .map(([channel, name, state, findings, high]) => ({ channel, name, state, findings, high, error: null, connect: state === 'ok' ? null : 'Forward the synthetic ' + channel + ' logs' })),
    types: [{ type: 'card', name: 'Payment card', findings: 1, items: 3 }], trend: [], top_users: { hidden: true }, note: 'Indicators, not proof.' };
  // Email Signatures summary (GET /api/itam/email-signatures/summary, the engine's shape) - SYNTHETIC counts, a hostile template name; for the
  // card and the copilot's email_signature_status tool
  const SIG0 = { set_up: true, at: new Date(NOW).toISOString(), templates: { total: 2, active: 2, waiting_approval: 1, names: [{ id: 'T0001', name: 'Default ' + XSS, method: 'transport', active: true }] },
    transport: { rules: 2, in_sync: 1, drifted: 1, missing: 0, failed: 0, extra_sig: 0, not_deployed: 0 }, mailbox: { in_scope: 10, in_sync: 9, out_of_date: 1, failed: 0, not_deployed: 0 },
    coverage: { in_scope: 40, applied: 34, pct: 85 }, data_quality: { users: 40, with_issue: 3, missing_title: 2, missing_department: 0, missing_phone: 1, missing_name_ar: 2, bad_phone: 0, mismatches: 1 },
    approvals_waiting: { versions: 1, deployments: 0, total: 1 }, deployments: { failed: 0 }, last_deploy: { at: '2026-12-06T10:00:00.000Z', ok: true },
    last_readback: { at: '2026-12-07T08:00:00.000Z', ok: true, error_kind: null, other_rules: 3, other_rules_changed_7d: 1, other_rules_redirecting: 0, last_rule_change: '2026-12-06T22:15:00.000Z', drifted_changed_at: '2026-12-06T22:14:00.000Z' },
    exo: { ready: true, runner: { state: 'ok' } }, logo: { set: true, reachable: true } };
  let SIGV = SIG0;
  const api = fakeApi({ realRanks: true }); require(path.join(SIEM, 'engine/soc/browsing')).register(api, { ch, config, log: quietLog, now: () => NOW });
  require(path.join(SIEM, 'engine/soc/copilot-routes')).register(api, { dynPerf: DPX.engine, h3cWlan: WLX.engine, dlpInstance: { overview: () => DLPV }, azureSummary: async () => AZV, pqcSummary: async () => PQV, ispLoad, m365Backup: async () => MBV, emailSignatures: async () => SIGV, ch, useCases: { view: async () => UCV() }, state, alerts, cases, config, log: quietLog, sdk: FakeAnthropic, noTimers: true, syntheticInstance: { view: () => SYNV }, fmgApi: { fleet: () => FLEET } });
  // the real analyst routes too: the automatic triage settings (GET / PUT /soc/analyst/settings, admin to change, audited)
  require(path.join(SIEM, 'engine/soc/analyst-routes')).register(api, { state, alerts, cases, config, log: quietLog, sdk: FakeAnthropic, noTimers: true });
  const a1 = alerts.raise({ rule_id: 'SENTRA-AUTH-001', rule_name: 'Brute force then success', severity: 3, group: { user: 'dave' }, fields: {}, summary: 'synthetic', ts_first: NOW - 2 * H, ts_last: NOW - H, source: 'engine', count: 3 }).alert;
  let WHO = { user: 'omar.syn', role: 'operator' };
  const ORDER = []; let STSLOW = 0;
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/soc/netops/synthetic') return json(200, SYNV);
    if (u.pathname === '/api/itam/azure-cloud/summary') return json(200, AZV);
    if (u.pathname === '/api/soc/netops/isp-load/summary') return ISV === 'fail' ? json(500, { error: 'internal error' }) : ISV ? json(200, ISV) : json(404, { error: 'not here' });
    if (u.pathname === '/api/itam/certs/pqc/summary') return PQFAIL ? json(500, { error: 'internal error' }) : json(200, PQV);
    if (u.pathname === '/api/soc/dlp') return json(200, DLPV);
    if (u.pathname === '/api/itam/m365-backup/summary') return json(200, MBV);
    if (M365OFF && /\/vendor\/zyb-org\.js$/.test(u.pathname)) { res.writeHead(200, { 'Content-Type': 'application/javascript' }); return res.end(offOrgJs()); }
    if (u.pathname === '/api/itam/email-signatures/summary') return json(200, SIGV);
    if (u.pathname === '/api/soc/netops/h3c-wlan') return (WLOFF || WLX).get(WHO.role).then((r) => json(r.status, r.body));
    if (u.pathname === '/api/soc/netops/dynamics/perf') return DPX.get(WHO.role).then((r) => json(r.status, r.body));
    if (u.pathname === '/api/soc/soc/usecases') { ORDER.push('usecases'); return json(200, UCV()); }
    if (u.pathname === '/api/soc/soc/copilot/status' && STSLOW) { ORDER.push('status?'); return setTimeout(() => { ORDER.push('status'); api.call('GET', u.pathname, { role: WHO.role, user: WHO.user }).then((r) => json(r.status, r.body)); }, STSLOW); }
    if (u.pathname === '/api/soc/fortimanager/fleet') return json(200, FLEET);
    if (u.pathname.startsWith('/api/soc/')) { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', async () => { const r = await api.call(req.method, u.pathname + u.search, { role: WHO.role, user: WHO.user, body: b ? JSON.parse(b) : undefined }); json(r.status, r.body); }); return; }
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    const f = path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/ai-soc-analyst.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  const wait = (p, fn, arg) => p.waitForFunction(fn, arg, { timeout: 20000 }).then(() => true, () => false);
  try {
    const p = await browser.newPage({ viewport: { width: 1500, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept(''));
    // performance: the side cards wait for the analyst's own status (here held 1.5 s) - the use cases are read after it
    { STSLOW = 1500; await p.goto(url); await wait(p, () => !document.getElementById('ucc').hidden); STSLOW = 0;
      const o = ORDER.join(','); ok(o.indexOf(',status') > 0 && o.indexOf('usecases') > o.indexOf(',status'), 'side cards start after the status has drawn: ' + o); }
    await p.goto(url + '?kind=alert&id=' + a1.id); ok(await wait(p, () => !document.getElementById('main').hidden && /AI on/.test(document.getElementById('st').textContent)), 'opens with the AI on');
    ok(await p.$eval('#ck', (s) => s.value) === 'alert' && await p.$eval('#cid', (i) => i.value) !== '', 'the alert from the link is the context');
    ok(await p.$eval('#toswarm', (a) => !a.hidden && a.getAttribute('href')) === 'ai-security-swarm.html?alert=' + encodeURIComponent(a1.id), 'Send to the swarm: the alert in context, a link built by the page');
    ok((await p.$$('#quick button')).length === 7, 'seven quick questions');
    script = [turn([use('c1', 'get_alert', { id: a1.id })]), turn([use('c2', 'propose_open_case', { title: 'Account compromise dave (synthetic)', alert_ids: [a1.id], reason: 'brute force then success' })]),
      say('Work ' + a1.id + ' first: a brute force then success for dave. ' + XSS + ' I proposed opening a case.')];
    await p.click('#quick button[data-qk="0"]');
    ok(await wait(p, () => /Work ALR-/.test(document.getElementById('chat').textContent) && /proposed opening a case/.test(document.getElementById('chat').textContent)), 'the answer appears, citing the alert');
    ok(/read: get_alert/.test(await p.textContent('#chat')), 'which records it read');
    ok(!(await p.evaluate(() => window.__xss)) && !(await p.$('#chat a')), 'model text stays text: no markup, no links');
    ok(await wait(p, () => /open case/.test(document.getElementById('props').textContent)), 'the proposed case waits on the right');
    ok(state.collection('cases').all().length === 0, 'nothing opened before a person accepts');
    await p.click('[data-dec="accept"]'); ok(await wait(p, () => /Accepted - done as you: open case/.test(document.body.textContent)), 'an operator accepts');
    ok(state.collection('cases').all().length === 1, 'the case is opened as that person');
    ok(await wait(p, () => document.querySelectorAll('#convs .conv').length === 1), 'the conversation is listed');
    await p.click('#new'); ok(/Ask a question/.test(await p.textContent('#chat')), 'a new conversation starts empty');
    await p.click('#convs .conv'); ok(await wait(p, () => /Work ALR-/.test(document.getElementById('chat').textContent)), 'a past conversation reopens');
    // Microsoft Dynamics 365: the card (slow, the figures against its normal) and "Ask the AI about it" - answered from dynamics_status
    ok(await wait(p, () => !document.getElementById('dync').hidden && /slow/.test(document.getElementById('dynb').textContent)), 'the Dynamics card: slow');
    ok(/round trip 92 ms \(normally 90\) · service wait 2400 ms \(normally 300\)/.test(await p.textContent('#dynb')) && /Dynamics 365 is answering slower than usual/.test(await p.textContent('#dynb')), 'the figures and the finding');
    script = [turn([use('y1', 'dynamics_status', {})]), say('Dynamics 365 is slower on Microsoft\'s side: the service waits 2400 ms against 300 ms normally; the network round trip is normal (92 ms).')];
    await p.click('#dynask');
    ok(await wait(p, () => /slower on Microsoft's side/.test(document.getElementById('chat').textContent) && /read: dynamics_status/.test(document.getElementById('chat').textContent)), 'asked: answered from the Dynamics checks');
    // FortiGate firewalls: the card (1 of 2 healthy, the poll error as text, the firewall that needs a look) and "Ask the AI about them"
    ok(await wait(p, () => !document.getElementById('fgc').hidden && /1 of 2 healthy/.test(document.getElementById('fgb').textContent)), 'the FortiGate card');
    const fgt = await p.textContent('#fgb');
    ok(/tunnels 3 up, 1 down/.test(fgt) && /Last poll had errors: FGT-SYN-JED: refused the API key/.test(fgt) && /FGT-SYN-HQ · CPU 91% · memory 64% - CPU 91 %/.test(fgt) && !/FGT-SYN-BR/.test(fgt) && !(await p.evaluate(() => window.__xss)), 'the poll, the firewall that needs a look (not the healthy one), text only');
    ok(await p.$eval('#fgb a[href^="fortigate-admin.html#"]', (a) => a.getAttribute('href')) === 'fortigate-admin.html#FGT-SYN-HQ', 'it opens that firewall');
    script = [turn([use('z1', 'fortigate_status', {})]), say('FGT-SYN-HQ needs attention: CPU 91 % and the tunnel to-jed is down; the last poll could not read FGT-SYN-JED (API key refused).')];
    await p.click('#fgask');
    ok(await wait(p, () => /FGT-SYN-HQ needs attention/.test(document.getElementById('chat').textContent) && /read: fortigate_status/.test(document.getElementById('chat').textContent)), 'asked: answered from the FortiGate status');
    // detection coverage: the card (50 %, the weakest stage, the source to connect) and a one-click question answered from use_cases
    ok(await wait(p, () => !document.getElementById('ucc').hidden && /50% coverage/.test(document.getElementById('ucb').textContent)), 'the detection coverage card');
    const ucb = await p.textContent('#ucb');
    ok(/1 of 2 use cases have their data · 1 blind spot/.test(ucb) && /Weakest stages: Impact \(1 without data\)/.test(ucb) && /Connect Windows & Active Directory - unlocks 1 use case/.test(ucb) && !(await p.evaluate(() => window.__xss)), 'coverage, the weakest stage, what to connect');
    script = [turn([use('uq1', 'use_cases', { q: 'ransomware' })]), say('Not yet: the ransomware use case has no data - connect the Windows agent on the servers.')];
    await p.click('[data-ucq="ransom"]');
    ok(await wait(p, () => /ransomware use case has no data/.test(document.getElementById('chat').textContent) && /read: use_cases/.test(document.getElementById('chat').textContent)), 'Covered for ransomware? answered from the Use Case Library');
    // browsing traffic: the card (counts, the policy gap, top applications - escaped) and a one-click question answered from browsing_traffic
    ok(await wait(p, () => !document.getElementById('bwc').hidden && /30 risky let through/.test(document.getElementById('bwb').textContent)), 'the browsing card');
    const bwb = await p.textContent('#bwb');
    ok(/1,200 requests · 5% blocked · 40 users · 300 sites · 1 first-seen site/.test(bwb) && /Proxy Avoidance - free-proxy\.example · 30 allowed/.test(bwb) && /YouTube/.test(bwb) && !/nora\.syn/.test(bwb) && !(await p.evaluate(() => window.__xss)), 'counts, the gap, applications; no name, no markup');
    script = [turn([use('bw1', 'browsing_traffic', {})]), say('Yes: 30 proxy-avoidance requests to free-proxy.example were let through - block the Proxy Avoidance category in the web filter profile.')];
    await p.click('[data-bwq="gap"]');
    ok(await wait(p, () => /30 proxy-avoidance requests/.test(document.getElementById('chat').textContent) && /read: browsing_traffic/.test(document.getElementById('chat').textContent)), 'Anything risky let through? answered from the browsing counts');
    // Dynamics 365 performance: the card (where, counts, findings with what to do - no person, the hostile form name nowhere as
    // markup) and a one-click question answered from dynamics_performance (the model gets no person's name)
    ok(await wait(p, () => !document.getElementById('dpc').hidden && /One form is slow for everyone/.test(document.getElementById('dpb').textContent)), 'the Dynamics performance card');
    const dpb = await p.textContent('#dpb');
    ok(/p95 form load 1,600 ms \(normally 1,500 ms\) · 1 slow form\(s\) · 2 slow quer\(ies\) · 1 person\(s\) slower than usual · 1 heavy batch job\(s\) in business hours/.test(dpb) && /Ask the Dynamics partner to trace this form/.test(dpb) && !/nora\.syn|sara\.syn/.test(dpb) && !(await p.evaluate(() => window.__xss)), 'counts and findings; no person; no markup');
    script = [turn([use('dp1', 'dynamics_performance', {})]), say('PayrollReport is slow for everyone (p95 9,000 ms against 2,000 ms) - its query costs most; ask the partner to trace it.')];
    await p.click('[data-dpq="why"]');
    ok(await wait(p, () => /PayrollReport is slow for everyone/.test(document.getElementById('chat').textContent) && /read: dynamics_performance/.test(document.getElementById('chat').textContent)), 'Why is Dynamics slow? answered from dynamics_performance');
    // Wireless: the card (status, the security side: rogue radios, open SSIDs, the AP that dropped off; findings with what to do - client
    // counts only, no markup) and a one-click question answered from the copilot's read-only wireless_status tool
    ok(await wait(p, () => !document.getElementById('wlc').hidden && /AP\(s\) up/.test(document.getElementById('wlb').textContent)), 'the wireless card');
    const wlb = await p.textContent('#wlb');
    ok(/5 of 6 AP\(s\) up · 16 client\(s\) · 2 co-channel overlap\(s\) · 25% on a weak signal/.test(wlb) && /1 rogue \/ foreign radio\(s\) seen near our APs · 0 open SSID\(s\) · 1 AP\(s\) dropped off: AP-03/.test(wlb) && /AP-03 is not running/.test(wlb), 'status and security: ' + wlb.slice(0, 260));
    ok(!/0a1b-2c3d|nora\.syn|user\d+\.syn/.test(wlb) && !(await p.evaluate(() => window.__xss)) && (await p.$$('[data-wlq]')).length === 4, 'no client identity, no markup; four questions');
    script = [turn([use('wl1', 'wireless_status', {})]), say('One rogue radio is near AP-04 on channel 11; no SSID is open. AP-03 has dropped off - check its PoE port.')];
    await p.click('[data-wlq="rogue"]');
    ok(await wait(p, () => /One rogue radio is near AP-04/.test(document.getElementById('chat').textContent) && /read: wireless_status/.test(document.getElementById('chat').textContent)), 'Are there rogue access points? answered from wireless_status');
    // DLP: the card (state, risk counts, channels reading, data types, what is not reading, high-risk findings and approvals - counts
    // only, no markup) and a one-click question answered from the copilot's read-only dlp_status tool
    ok(await wait(p, () => !document.getElementById('dlc').hidden && /open finding/.test(document.getElementById('dlb').textContent)), 'the DLP card');
    const dlb = (await p.textContent('#dlb')).replace(/\s+/g, ' ');
    ok(/4 open finding\(s\) · 1 high risk · 2 medium · 4 of 6 channel\(s\) reading · 1 proposal\(s\) waiting for approval/.test(dlb) && /Web uploads \(FortiGate\) 2 \(1 high\)/.test(dlb) && /Payment card 3/.test(dlb) && /USB \/ removable media \(no data\)/.test(dlb) && /1 high-risk DLP finding\(s\) - Web uploads/.test(dlb), 'DLP status: ' + dlb.slice(0, 300));
    ok(!(await p.evaluate(() => window.__xss)) && (await p.$$('[data-dlq]')).length === 3 && await p.$eval('#dlb a[href="dlp-center.html"]', () => true).catch(() => false), 'no markup; three questions; links to DLP Detection & Response');
    script = [turn([use('dl1', 'dlp_status', { channel: 'web' })]), say('2 web-upload findings, 1 high risk - review them on DLP Detection & Response.')];
    await p.click('[data-dlq="web"]');
    ok(await wait(p, () => /2 web-upload findings, 1 high risk/.test(document.getElementById('chat').textContent) && /read: dlp_status/.test(document.getElementById('chat').textContent)), 'What is uploaded to cloud / AI sites? answered from dlp_status');
    // Azure: the card (exposure, Defender "not read", recovery and patching, approvals, the last read - counts only, links to the Maintain
    // tabs) and the three questions answered from the copilot's read-only azure_status tool; a hostile VM name never reaches the card
    ok(await wait(p, () => !document.getElementById('azc').hidden && /Exposure/.test(document.getElementById('azb').textContent)), 'the Azure card');
    const azb = (await p.textContent('#azb')).replace(/\s+/g, ' ');
    ok(/1 VM\(s\) with a management port \(RDP \/ SSH \/ WinRM\) open to the internet · 1 VM\(s\) with a public IP/.test(azb) && /Defender for Cloud: not read/.test(azb) && /1 VM\(s\) without backup \(no ransomware recovery\) · 1 failed · 1 VM\(s\) with critical patches waiting/.test(azb) && /Approvals waiting: 2/.test(azb) && /2 of 4 VM\(s\) running/.test(azb), 'Azure status: ' + azb.slice(0, 300));
    ok(!(await p.evaluate(() => window.__xss)) && !azb.includes('vm-<img') && (await p.$$('[data-azq]')).length === 3 && await p.$eval('#azb a[href="azure-cloud.html#maintain=ports"]', () => true).catch(() => false), 'no markup, no VM name; three questions; links to the Open ports tab');
    for (const [k, said] of [['exposed', '1 Azure VM has RDP open to the internet (synthetic).'], ['risk', 'One VM is at high risk: RDP open, no backup (synthetic).'], ['protected', 'No: 1 VM has no backup, 1 waits for critical patches (synthetic).']]) {
      script = [turn([use('az-' + k, 'azure_status', { focus: k === 'exposed' ? 'exposure' : k === 'risk' ? 'risk' : 'backup' })]), say(said)];
      await p.click('[data-azq="' + k + '"]');
      ok(await wait(p, (x) => document.getElementById('chat').textContent.includes(x) && /read: azure_status/.test(document.getElementById('chat').textContent), said), k + ': answered from azure_status');
    }
    // Post-quantum & TLS: the card (counts only, tone: on track when nothing is F or high priority - PQ not deployed yet is not red),
    // links to Post-Quantum Readiness, three questions answered from the copilot's read-only pqc_status tool
    ok(await wait(p, () => !document.getElementById('pqcc').hidden && /Algorithms/.test(document.getElementById('pqcb').textContent)), 'the post-quantum card');
    let pqb = (await p.textContent('#pqcb')).replace(/\s+/g, ' ');
    ok(/on track/.test(pqb) && (await p.getAttribute('#pqcb [data-pq]', 'data-pq')) === 'ok' && /34 crypto asset\(s\) read, 5 not read/.test(pqb) && /70.5% quantum-vulnerable · 15.4% hybrid · 0% post-quantum/.test(pqb)
      && /F 0 · C 0 · TLS 1.0 \/ 1.1 0 of 12 endpoint\(s\)/.test(pqb) && /3 of 4 IPsec tunnel\(s\) on classical-only DH/.test(pqb) && /phase 1 of 5 \(Inventory, 66.7%\)/.test(pqb) && !(await p.$('[data-pq-att]')), 'healthy: counts, green, no attention: ' + pqb.slice(0, 300));
    ok((await p.$$('[data-pqq]')).length === 3 && await p.$eval('#pqcb a[href="pqc-readiness.html"]', () => true).catch(() => false), 'three questions; links to Post-Quantum Readiness');
    script = [turn([use('pq1', 'pqc_status', {})]), say('70.5% of the crypto read is quantum-vulnerable; no TLS endpoint is graded F (synthetic).')];
    await p.click('[data-pqq="ready"]');
    ok(await wait(p, () => /no TLS endpoint is graded F/.test(document.getElementById('chat').textContent) && /read: pqc_status/.test(document.getElementById('chat').textContent)), 'Ready for post-quantum? answered from pqc_status');
    PQV = PQF.pqBad(); await p.goto(url);
    ok(await wait(p, () => !document.getElementById('pqcc').hidden && !!document.querySelector('#pqcb [data-pq="bad"]')), 'an F grade: red');
    pqb = (await p.textContent('#pqcb')).replace(/\s+/g, ' ');
    ok(/2 TLS endpoint\(s\) graded F/.test(pqb) && /4 high-priority asset\(s\) on quantum-vulnerable cryptography/.test(pqb) && (await p.$$('[data-pq-att]')).length === 2 && await p.$eval('#pqcb a[href="certificates.html#tls"]', () => true).catch(() => false), 'attention: the F grades and the high-priority assets, each with where to fix it');
    PQV = PQF.pqView({ high_priority_vulnerable: 2 }); await p.goto(url);
    ok(await wait(p, () => !!document.querySelector('#pqcb [data-pq="warn"]')) && (await p.$$('[data-pq-att]')).length === 1, 'high-priority vulnerable only: amber');
    PQV = PQF.pqNone(); await p.goto(url);
    ok(await wait(p, () => !document.getElementById('pqcc').hidden && !!document.querySelector('#pqcb [data-pq-guide]')), 'nothing read: guidance');
    pqb = (await p.textContent('#pqcb')).replace(/\s+/g, ' ');
    ok(/run a TLS scan on Certificates/.test(pqb) && !/\b0%|F 0/.test(pqb) && !(await p.$('[data-pqq]')), 'nothing read: what to connect, never zeros, no questions');
    PQFAIL = true; await p.goto(url); await wait(p, () => !document.getElementById('azc').hidden); await p.waitForTimeout(600);
    ok(await p.$eval('#pqcc', (x) => x.hidden) && !(await p.$eval('#azc', (x) => x.hidden)), 'the summary failing: the card is hidden, the rest of the page renders');
    PQFAIL = false; PQV = PQF.pqView(); await p.goto(url); await wait(p, () => !document.getElementById('main').hidden);
    // ISP load (zyb-isp.js): no engine → no card; healthy → counts and ISP link names, green, a link to ISP Load, three questions answered from
    // the copilot's read-only isp_load_status tool; saturated + forecast → red with the findings; hostile ISP name stays text; not connected → guide; failing → hidden
    ok(await p.$eval('#ispc', (x) => x.hidden), 'no ISP load summary: no card');
    ISV = ISF.isView(); await p.goto(url);
    ok(await wait(p, () => !document.getElementById('ispc').hidden && !!document.querySelector('#ispb [data-isp]')), 'the ISP load card');
    let isb = (await p.textContent('#ispb')).replace(/\s+/g, ' ');
    ok((await p.getAttribute('#ispb [data-isp]', 'data-isp')) === 'ok' && /2 of 2 ISP link\(s\) up · busiest ISP-SYN fibre \(FGT-SYN-01\) 42 %/.test(isb) && /0 out of SLA · 0 saturated · 0 saturation forecast\(s\) · 0 FortiGate\(s\) imbalanced/.test(isb) && !(await p.$('[data-isp-att]')), 'ISP healthy: counts, green, no attention: ' + isb.slice(0, 240));
    ok((await p.$$('[data-isq]')).length === 3 && await p.$eval('#ispb a[href="isp-load.html"]', () => true).catch(() => false), 'three questions; links to ISP Load');
    script = [turn([use('is1', 'isp_load_status', {})]), say('The busiest ISP is ISP-SYN fibre at 42 % (synthetic).')];
    await p.click('[data-isq="busy"]');
    ok(await wait(p, () => /busiest ISP is ISP-SYN fibre at 42 %/.test(document.getElementById('chat').textContent) && /read: isp_load_status/.test(document.getElementById('chat').textContent)), 'Is our internet saturated? answered from isp_load_status');
    ISV = ISF.isBad('ISP-SYN <img src=x onerror=window.__xss=1>'); await p.goto(url);
    ok(await wait(p, () => !!document.querySelector('#ispb [data-isp="bad"]')), 'a saturated link: red');
    isb = (await p.textContent('#ispb')).replace(/\s+/g, ' ');
    ok((await p.$$('[data-isp-att]')).length === 2 && /at 96 % \(95th percentile\)/.test(isb) && /reaches 90 % in about 12 days/.test(isb), 'attention: saturated and the forecast');
    ok(/ISP-SYN <img src=x onerror=window.__xss=1>/.test(isb) && !(await p.$('#ispb img')) && !(await p.evaluate(() => window.__xss)), 'a hostile ISP name stays text');
    ISV = ISF.isNone(); await p.goto(url);
    ok(await wait(p, () => !document.getElementById('ispc').hidden && !!document.querySelector('#ispb [data-isp-guide]')), 'ISP not connected: guidance');
    isb = (await p.textContent('#ispb')).replace(/\s+/g, ' ');
    ok(/Not measured yet - Send the FortiGate traffic logs/.test(isb) && !/0 of 0/.test(isb) && !(await p.$('[data-isq]')), 'not connected: what to connect, no zeros, no questions');
    ISV = 'fail'; await p.goto(url); await wait(p, () => !document.getElementById('pqcc').hidden); await p.waitForTimeout(600);
    ok(await p.$eval('#ispc', (x) => x.hidden) && !(await p.$eval('#pqcc', (x) => x.hidden)), 'the ISP summary failing: the card is hidden, the rest of the page renders');
    ISV = null; await p.goto(url); await wait(p, () => !document.getElementById('main').hidden);
    // Email signatures: the card (coverage, rules in sync / drifted / missing, last read-back, approvals - counts only, no markup), links to
    // Email Signatures and M365 & AD Audit, and three one-click questions answered from the copilot's read-only email_signature_status tool
    ok(await wait(p, () => !document.getElementById('sgc').hidden && /coverage/.test(document.getElementById('sgb').textContent)), 'the email signatures card');
    const sgb = (await p.textContent('#sgb')).replace(/\s+/g, ' ');
    ok(/85% coverage \(34 of 40\) · rules: 1 in sync, 1 drifted, 0 missing · last read-back 2026-12-07 08:00 ok · 1 approval\(s\) waiting/.test(sgb) && /1 ZYB-SIG- transport rule\(s\) changed outside the platform/.test(sgb), 'coverage, rules, read-back, approvals, the drift: ' + sgb.slice(0, 260));
    ok(!(await p.evaluate(() => window.__xss)) && !(await p.$('#sgb img')) && (await p.$$('[data-sgq]')).length === 3 && await p.$eval('#sgb a[href="email-signatures.html"]', () => true).catch(() => false) && await p.$eval('#sgb a[href="m365-ad-audit.html"]', () => true).catch(() => false), 'no markup; three questions; links to Email Signatures and M365 & AD Audit');
    script = [turn([use('sg1', 'email_signature_status', {})]), say('One ZYB-SIG- rule changed outside the platform on 6 Dec at 22:14 - compare it with the approved version and review the change on M365 & AD Audit.')];
    await p.click('[data-sgq="chg"]');
    ok(await wait(p, () => /One ZYB-SIG- rule changed outside the platform/.test(document.getElementById('chat').textContent) && /read: email_signature_status/.test(document.getElementById('chat').textContent)), 'Changed outside the platform? answered from email_signature_status');
    script = [turn([use('sg2', 'email_signature_status', {})]), say('34 of 40 people have the right signature; 1 mailbox is out of date.')];
    await p.click('[data-sgq="ok"]'); ok(await wait(p, () => /34 of 40 people have the right signature/.test(document.getElementById('chat').textContent)), 'Everyone on the right signature? answered');
    script = [turn([use('sg3', 'email_signature_status', {})]), say('3 people miss details: 2 titles, 1 phone, 2 Arabic names - fix them in AD Management.')];
    await p.click('[data-sgq="dq"]'); ok(await wait(p, () => /3 people miss details/.test(document.getElementById('chat').textContent)), 'Who misses AD details? answered (counts only)');
    SIGV = { set_up: false, templates: { total: 0 } }; await p.goto(url);
    ok(await wait(p, () => !document.getElementById('sgc').hidden && /Email signatures not set up yet/.test(document.getElementById('sgb').textContent)) && !(await p.$('[data-sgq]')), 'not set up: what to do, no questions');
    SIGV = SIG0; await p.goto(url); await wait(p, () => !document.getElementById('main').hidden);
    // a draft
    script = [turn([use('d1', 'get_alert', { id: a1.id })]), say('AI DRAFT - review before use\nINCIDENT REPORT\nSummary: brute force then success for dave (' + a1.id + ').\nRoot cause: not yet established.')];
    await p.selectOption('#dk', 'incident_report'); await p.click('#draft');
    ok(await wait(p, () => /INCIDENT REPORT/.test(document.getElementById('dout').textContent)), 'an incident report is drafted from the alert');
    ok(/AI draft - review before use/.test(await p.textContent('#dout')) && await p.$('#dcopy') && await p.$('#ddl'), 'marked as a draft; copy and download offered');
    const [dl] = await Promise.all([p.waitForEvent('download', { timeout: 10000 }), p.click('#ddl')]); ok(/^incident_report-\d{4}-\d{2}-\d{2}\.txt$/.test(dl.suggestedFilename()), 'download as a text file');
    // phone
    const ph = await browser.newPage({ viewport: { width: 390, height: 900 } }); await ph.goto(url); await wait(ph, () => !document.getElementById('main').hidden);
    ok(await ph.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), 'phone width: no sideways scroll'); await ph.close();
    // works on its own: automatic triage - off by default; an operator sees it but cannot change it; an administrator switches it on
    ok(await wait(p, () => /off - alerts wait for a person/.test(document.getElementById('autob').textContent)), 'automatic triage: off by default, said plainly');
    ok(!(await p.$('#a-save')) && /An administrator switches this on/.test(await p.textContent('#autob')), 'an operator: read only');
    WHO = { user: 'adam.syn', role: 'admin' }; await p.goto(url); ok(await wait(p, () => !!document.getElementById('a-save')), 'an administrator: the switch');
    await p.fill('#a-max', '0'); await p.click('#a-save'); ok(await wait(p, () => /At most per hour: a number from 1 to 60/.test(document.body.textContent)), 'a bad hourly limit: refused, naming the field');
    await p.check('#a-on'); await p.selectOption('#a-sev', '2'); await p.fill('#a-max', '10'); await p.click('#a-save');
    ok(await wait(p, () => /on - triaging new alerts/.test(document.getElementById('autob').textContent) && /medium and above · at most 10 an hour/.test(document.getElementById('autob').textContent) && /set by adam\.syn/.test(document.getElementById('autob').textContent)), 'switched on: medium and above, 10 an hour, by whom');
    const sv = state.collection('soc_ai_settings').get('settings'); ok(sv && sv.auto === true && sv.min_severity === 2 && sv.max_per_hour === 10 && sv.updated_by === 'adam.syn', 'saved in the engine');
    ok(/notify-center\.html/.test(await p.$eval('#autob', (e) => e.innerHTML)), 'points to Notification & Escalation for e-mail to the IT team');
    WHO = { user: 'omar.syn', role: 'operator' };
    const r403 = await p.evaluate(() => fetch('/api/soc/soc/analyst/settings', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ auto: false }) }).then((r) => r.status));
    ok(r403 === 403 && state.collection('soc_ai_settings').get('settings').auto === true, 'the engine refuses an operator (403), the setting unchanged');
    // Microsoft 365 backup: the card (verdict, coverage, RPO, anomalies, approvals, storage, restore test - counts only, a hostile target
    // name stays text), three questions answered from the copilot's read-only m365_backup_status tool, links into the sections; module off: no card
    await p.goto(url); ok(await wait(p, () => !document.getElementById('mbc').hidden && /anomaly flag/.test(document.getElementById('mbb').textContent)), 'the Microsoft 365 backup card');
    { const mb = (await p.textContent('#mbb')).replace(/\s+/g, ' ');
      ok(/Mailboxes 116\/120 · OneDrive 118\/118 · SharePoint 28\/30 · 1 anomaly flag\(s\) \(critical\) · 1 approval\(s\) waiting/.test(mb) && /RPO: Mailboxes 10 h · OneDrive 10 h · SharePoint 11 h/.test(mb) && /restore test: passed/.test(mb) && /first target is full in 200 day/.test(mb), 'the card: ' + mb.slice(0, 300));
      ok(/1 ransomware-like change pattern\(s\) in Microsoft 365 backup runs - SharePoint/.test(mb) && await p.$eval('#mbb a[href="m365-backup.html#anomalies"]', () => true).catch(() => false) && await p.$eval('#mbb a[href="m365-backup.html#storage"]', () => true).catch(() => false), 'the anomaly with its link, links into the sections');
      ok(!(await p.evaluate(() => window.__xss)) && (await p.$$('[data-mbq]')).length === 3, 'no markup; three questions'); }
    script = [turn([use('mb1', 'm365_backup_status', {})]), say('One critical ransomware-like flag in SharePoint backups; the last good point is pinned - check EDR alerts the same day.')];
    await p.click('[data-mbq="rw"]');
    ok(await wait(p, () => /critical ransomware-like flag in SharePoint backups/.test(document.getElementById('chat').textContent) && /read: m365_backup_status/.test(document.getElementById('chat').textContent)), 'Any ransomware signs? answered from m365_backup_status');
    script = [turn([use('mb2', 'm365_backup_status', { workload: 'mail' })]), say('Mailboxes: 116 of 120 protected.')]; await p.click('[data-mbq="cov"]');
    ok(await wait(p, () => /Mailboxes: 116 of 120 protected/.test(document.getElementById('chat').textContent)), 'Are all mailboxes protected? answered');
    script = [turn([use('mb3', 'm365_backup_status', {})]), say('The NAS fills in about 200 days.')]; await p.click('[data-mbq="st"]');
    ok(await wait(p, () => /fills in about 200 days/.test(document.getElementById('chat').textContent)), 'When will storage run out? answered');
    M365OFF = true; await p.goto(url); await wait(p, () => !document.getElementById('main').hidden); await p.waitForTimeout(800);
    ok(await p.$eval('#mbc', (x) => x.hidden) && !(await p.$('[data-mbq]')), 'module off (brand): no card');
    await p.goto(url + '?kind=alert&id=' + a1.id); await wait(p, () => !document.getElementById('main').hidden);
    ok(await p.$eval('#toswarm', (a) => a.hidden), 'the AI Security Swarm off (brand): no Send to the swarm'); M365OFF = false;
    // Dynamics 365 performance not connected: what to connect, no questions
    DPX.cleanup(); DPX = dynPerf({ configured: false }); await p.goto(url);
    ok(await wait(p, () => !document.getElementById('dpc').hidden && /Not connected yet/.test(document.getElementById('dpb').textContent)) && !(await p.$('[data-dpq]')), 'Dynamics performance not connected: what to connect');
    DPX.cleanup();
    // wireless not connected: what to connect, no questions
    WLOFF = await wlan({ configured: false }); await p.goto(url);
    ok(await wait(p, () => !document.getElementById('wlc').hidden && /No H3C wireless controller yet/.test(document.getElementById('wlb').textContent)) && !(await p.$('[data-wlq]')), 'wireless not connected: what to connect'); WLOFF.cleanup(); WLOFF = null;
    // Azure not connected: one line, Connect Azure, no questions
    AZV = AZF.azNotConnected(); await p.goto(url);
    ok(await wait(p, () => !document.getElementById('azc').hidden && /Azure is not connected - Connect Azure/.test(document.getElementById('azb').textContent)) && !(await p.$('[data-azq]')), 'Azure not connected: Connect Azure, no questions');
    // viewer
    WHO = { user: 'vera.syn', role: 'viewer' }; await p.goto(url);
    ok(await wait(p, () => /for analysts and above/.test(document.getElementById('err').textContent)), 'a viewer is refused with the reason (PDPL)');
    const nav = fs.readFileSync(path.join(DASH, 'vendor', 'zyb-nav.js'), 'utf8');
    ok(/"h": "ai-soc-analyst.html"/.test(nav) && / ai-soc-analyst\.html /.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(/aisoc: 'ai-soc-analyst\.html'/.test(fs.readFileSync(path.join(DASH, 'vendor', 'zyb-menu.js'), 'utf8')) && /aisoc: 'ai-soc-analyst\.html'/.test(fs.readFileSync(path.join(DASH, 'vendor', 'zyb-early.js'), 'utf8')), 'the old portal\'s "AI SOC Analyst" opens this page');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); fs.rmSync(dir, { recursive: true, force: true }); WLX.cleanup(); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n);
  process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
