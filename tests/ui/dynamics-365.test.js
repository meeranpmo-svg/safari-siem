// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// dynamics-365.html against the REAL engine (backend/siem engine/netops/dynamics-365.js, with the real Dynamics 365 Performance engine
// over its SYNTHETIC Application Insights world and the real Synthetic Monitoring routes over a fake check store), a fake Microsoft
// Graph snapshot, a fake log store and a SCRIPTED model - SYNTHETIC data only: the verdict and its reasons, every chart draws, the
// sources say what to connect, a hostile form / check name stays text, an operator sees the licensed people and records an incident
// (validated, audited), a viewer sees counts and no name, an administrator adds the Dynamics checks through the existing synthetic
// routes, the AI's answer stays text, nothing connected says what to connect, phone width, the menu entry, installer and helper link.
// The brand copy is a scratch all-modules copy (tools/brand/apply-brand.js --all-modules --ui-out), so the real one is never touched.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node dynamics-365.test.js
const http = require('http'), fs = require('fs'), os = require('os'), path = require('path'), { execFileSync } = require('child_process');
const ROOT = path.resolve(__dirname, '../..'), SIEM = path.join(ROOT, 'backend/siem'), DASH = path.join(ROOT, 'ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror="window.__xss=1">';
const { createState } = require(path.join(SIEM, 'engine/soc/state'));
const { fakeApi, tmpDir, quietLog } = require(path.join(SIEM, 'tests/soc-fakes'));
const FX = require(path.join(SIEM, 'tests/dynamics-perf-fixtures'));
const DAY = 86400000, NOW = FX.NOW, at = (d) => new Date(NOW - d * DAY).toISOString();
const turn = (content, stop = 'tool_use') => ({ content, stop_reason: stop, usage: { input_tokens: 50, output_tokens: 10 } });

function graphData() {
  const sign = []; for (let d = 0; d < 20; d++) for (let i = 0; i < 3 + (d % 2); i++) sign.push({ time: new Date(NOW - d * DAY - i * 600000).toISOString(), upn: 'amal.syn@corp.syn', app: 'Microsoft Dynamics ERP', status: i === 0 && d === 1 ? 'Failed' : 'Success', location: d === 1 && i === 1 ? 'Cairo, EG' : 'Riyadh, SA' });
  return { configured: true, updated: new Date(NOW - 60000).toISOString(), sync: { interval_s: 900 }, blocks: {},
    licenses: [{ sku: 'DYN365_FINANCE', total: 20, consumed: 18, renews: '2027-03-01', days: 90 }, { sku: 'DYN365_TEAM_MEMBERS', total: 10, consumed: 4 }],
    users: { list: [{ name: 'Amal Synthetic', upn: 'amal.syn@corp.syn', skus: ['DYN365_FINANCE'], enabled: true, last: at(0.1) }, { name: 'Badr Synthetic', upn: 'badr.syn@corp.syn', skus: ['DYN365_FINANCE'], enabled: true, last: at(120) },
      { name: 'Dana Synthetic', upn: 'dana.syn@corp.syn', skus: ['DYN365_TEAM_MEMBERS'], enabled: false, last: at(3) }, { name: 'Eman Synthetic', upn: 'eman.syn@corp.syn', skus: ['DYN365_FINANCE'], enabled: true, last: at(40) }] },
    signinsOk: true, signins: sign,
    serviceHealth: { ok: true, services: [{ service: 'Dynamics 365 Apps', status: 'serviceDegradation' }], issues: [{ service: 'Dynamics 365 Apps', classification: 'incident', title: 'Reports slow for some users ' + XSS, start: at(0.2), isResolved: false }] } };
}
function synthetic(checks) {
  const S = { puts: [], runs: [], st: { allow: [], allow_private: false, default_t_ms: 500 }, checks,
    view: () => ({ checks: S.checks, summary: {} }), settings: () => S.st, get: (id) => S.checks.find((c) => c.id === id) || null,
    put: (b) => { S.puts.push(b); return { check: Object.assign({ steps: [] }, b), before: null }; }, remove: (id) => ({ removed: id }), runNow: async (id) => { S.runs.push(id); return { ok: true }; },
    setSettings: (b) => { const before = S.st; S.st = Object.assign({}, S.st, b); return { before, settings: S.st }; }, start() {} };
  return S;
}
const CHECK = (o) => Object.assign({ id: 'dyn365-syn-live', name: 'Dynamics 365 - syn-live ' + XSS, app: 'Microsoft Dynamics 365', url: 'https://syn-live.operations.dynamics.com/', status: 'up', interval_s: 120,
  d1: { uptime_pct: 99.4, p95_ms: 750 }, d7: { uptime_pct: 99.9 }, last: { at: NOW - 60000, ok: true }, where: { verdict: 'service', text: 'Service slower: service wait 2400 ms (normally 290 ms)', rtt_now: 40, rtt_base: 38, wait_now: 2400, wait_base: 290 },
  recent: Array.from({ length: 12 }, (_, i) => ({ at: NOW - (12 - i) * 120000, ok: true, rtt: 38 + i, wait: 300 + i * 150 })) }, o || {});
const SIGNIN = CHECK({ id: 'ms-signin', name: 'Microsoft sign-in', url: 'https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration', where: {}, recent: [] });

function engine({ empty } = {}) {
  const dir = tmpDir(), state = createState({ dir, log: quietLog }); let script = [];
  class FakeAnthropic { constructor() { this.messages = { create: async () => { const r = script.shift(); if (!r) throw new Error('script ended'); return r; } }; } }
  const W = JSON.parse(JSON.stringify(FX.world()).split('PayrollReport').join('PayrollReport ' + XSS.replace(/"/g, '\\"')));
  const config = { secrets: { dynamics_perf: { client_secret: FX.SET.client_secret }, netops: { anthropic_api_key: 'sk-ant-synthetic-for-tests' } }, ai_limits: { per_user_hour: 100, per_user_day: 1000, daily_tokens: 1e9, max_prompt_chars: 1e6 } };
  const S = synthetic(empty ? [] : [CHECK(), SIGNIN]);
  const ch = { async query(sql) { if (/dyn365_net_h/.test(sql)) return Array.from({ length: 12 }, (_, i) => ({ h: (NOW - (12 - i) * 3600000) / 1000, n: 100 + i * 10, blk: i === 5 ? 3 : 0, u: 10 + i })); if (/dyn365_net_d/.test(sql)) return [{ d: '2026-11-29', n: 1500 }, { d: '2026-11-30', n: 1700 }]; return []; } };
  const deps = { state, log: quietLog, config, now: () => NOW, noTimers: true, sdk: FakeAnthropic, synthetic: S };
  const api = fakeApi({ realRanks: true });
  require(path.join(SIEM, 'engine/netops/synthetic-routes')).register(api, deps);
  if (!empty) {
    deps.dynPerfFetch = FX.fakeFetch(W, []); require(path.join(SIEM, 'engine/netops/dynamics-perf')).register(api, deps);
    deps.dynPerf.setSettings({ app_id: FX.SET.app_id, tenant_id: FX.SET.tenant_id, client_id: FX.SET.client_id }, 'syed.syn');
    deps.m365Graph = { data: graphData }; deps.ch = ch;
    deps.dynDiag = { last: () => ({ at: at(0.05), verdict: 'microsoft', causes: [{ id: 'microsoft', title: 'Dynamics itself is answering slower than usual (Microsoft\'s side)', confidence: 'high', evidence: ['Service wait 2400 ms now, normally 290 ms'] }] }) };
  }
  require(path.join(SIEM, 'engine/netops/dynamics-365')).register(api, deps);
  return { api, S, setScript: (s) => { script = s; }, done: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

// Azure Cloud Servers' summary - SYNTHETIC (fixtures/azure-summary.js); AZV null = not installed (404)
const AZF = require('./fixtures/azure-summary'); let AZV = null;
(async () => {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'dyn365-ui-')), ORGJS = path.join(scratch, 'zyb-org.js');
  execFileSync(process.execPath, [path.join(ROOT, 'tools/brand/apply-brand.js'), '--all-modules', '--ui-out', ORGJS], { stdio: 'ignore' });
  let E = engine(), WHO = { user: 'omar.syn', role: 'operator' }, renewalsCalls = 0;
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/itam/m365-renewals') { renewalsCalls++; return json(200, { named: WHO.role !== 'viewer', kpis: { currency: 'SAR' }, rows: [{ part: 'DYN365_FINANCE', name: 'Dynamics 365 Finance', seats: 20, assigned: 18, date: '2027-03-01', days: 88, status: 'Enabled', price: WHO.role !== 'viewer' ? 700 : undefined }, { part: 'SPE_E3', name: 'Microsoft 365 E3', seats: 300, date: '2027-01-01', days: 29, status: 'Enabled' }] }); }
    if (u.pathname === '/api/itam/azure-cloud/summary') return AZV ? json(200, AZV) : json(404, { error: 'not found' });
    if (u.pathname.startsWith('/api/soc/')) { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', async () => { const r = await E.api.call(req.method, u.pathname + u.search, { role: WHO.role, user: WHO.user, body: b ? JSON.parse(b) : undefined }); json(r.status, r.body); }); return; }
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    if (u.pathname === '/dashboards/vendor/zyb-org.js') { res.writeHead(200, { 'Content-Type': 'application/javascript' }); return res.end(fs.readFileSync(ORGJS)); }
    const f = path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/dynamics-365.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  // toasts and messages are read from what is SHOWN (body.textContent would also read the page's own script)
  const shown = (p, re) => wait(p, (src) => [].some.call(document.querySelectorAll('.toast, main'), (e) => new RegExp(src).test(e.innerText)), re.source);
  const wait = (p, fn, arg) => p.waitForFunction(fn, arg, { timeout: 15000 }).then(() => true, () => false);
  const open = async (o) => { const p = await browser.newPage(o || { viewport: { width: 1440, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.dismiss()); await p.goto(url); await wait(p, () => !document.getElementById('main').hidden); return p; };
  const CHARTS = ['c-rt', 'c-h', 'c-f', 'c-lic', 'c-waste', 'c-si', 'c-cty', 'c-net'];
  const drawn = (p) => p.evaluate((ids) => ids.filter((i) => { const c = document.getElementById(i); return !(c && window.Chart && window.Chart.getChart(c)); }), CHARTS);
  try {
    // ---- an operator: everything, with the licensed people
    let p = await open();
    ok(await wait(p, () => /slow/.test(document.getElementById('verdict').textContent) && /Service slower/.test(document.getElementById('vd').textContent) && /Microsoft reports Dynamics 365 Apps: serviceDegradation/.test(document.getElementById('vd').textContent)), 'the verdict with its reasons');
    ok(/ERP: Microsoft Dynamics - migrating to Oracle Fusion Cloud ERP/.test(await p.textContent('#erp')), 'the ERP context from the brand setting');
    const kp = (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/Availability 24 h 99.4%/.test(kp) && /7 days: 99.9%/.test(kp) && /Where it sits Microsoft/.test(kp) && /Licence waste 2/.test(kp), 'the KPIs: ' + kp.slice(0, 260));
    ok(await wait(p, (ids) => ids.every((i) => { const c = document.getElementById(i); return c && window.Chart && window.Chart.getChart(c); }), CHARTS), 'every chart draws: missing ' + (await drawn(p)).join(','));
    ok(/Synthetic checks/.test(await p.textContent('#src')) && /ok/.test(await p.textContent('#src')), 'the sources and their age');
    ok((await p.textContent('#chk')).includes('Dynamics 365 - syn-live <img') && (await p.textContent('#hl')).includes('Reports slow for some users <img') && (await p.textContent('#pf')).length > 0 && !(await p.evaluate(() => window.__xss)), 'hostile check / issue / form names stay text');
    ok(/A form is slower than its own normal/.test(await p.textContent('#pf')) && /PAYROLLWORKER|[0-9a-f]{12}/.test(await p.textContent('#qs')) && /Payroll calculation/.test(await p.textContent('#bt')), 'performance summaries');
    ok(/microsoft/.test(await p.textContent('#dg')) && /Service wait 2400 ms/.test(await p.textContent('#dg')), 'the diagnosis and its evidence');
    const ppl = await p.textContent('#ppl');
    ok(/Badr Synthetic/.test(ppl) && /Dana Synthetic/.test(ppl) && /90 days/.test(ppl) && /disabled/.test(ppl), 'an operator sees who holds an unused licence');
    ok(/Dynamics 365 Finance/.test(await p.textContent('#ren')) && /2027-03-01/.test(await p.textContent('#ren')) && !/Microsoft 365 E3/.test(await p.textContent('#ren')) && /700 SAR/.test(await p.textContent('#ren')), 'renewals from M365 Renewals (Dynamics only) and what the waste costs');
    ok(/usual|unusual|learning/.test(await p.textContent('#sa')), 'the sign-in anomaly line');
    ok(/Microsoft/.test(await p.textContent('#side')) && /requests/.test(await p.textContent('#nnote')), 'the network path');
    const links = await p.$$eval('main a[href]', (L) => L.map((a) => a.getAttribute('href')));
    ok(['dynamics-performance.html', 'dynamics-diagnosis.html', 'synthetic.html', 'connections.html', 'hr-offboarding.html', 'm365-licences.html', 'https://admin.microsoft.com/'].every((h) => links.includes(h)) && links.every((h) => /^[a-z0-9-]+\.html$|^https:\/\/admin\.microsoft\.com\/$/.test(h)), 'only the page\'s own links: ' + links.join(' '));
    const draft = await p.$eval('#draft', (e) => e.value);
    ok(/Environment: syn-live\.operations\.dynamics\.com/.test(draft) && draft.includes('PayrollReport <img') && /Where it sits: Microsoft's side/.test(draft), 'the prefilled incident text, with a hostile name as plain text');
    // record an incident: validated on the server, recorded, listed, audited
    await p.fill('#r-ref', ''); await p.click('#r-go');
    ok(await shown(p, /reference is required/), 'no reference: 400 naming the field');
    await p.fill('#r-ref', '2612010040001234'); await p.selectOption('#r-to', 'microsoft'); await p.click('#r-go');
    ok(await wait(p, () => /DYI-000001/.test(document.getElementById('incs').textContent) && /omar\.syn/.test(document.getElementById('incs').textContent)), 'the incident recorded and listed with who raised it');
    ok(E.api.audits.some((a) => a.action === 'dynamics365.incident.raise' && a.detail.reference === '2612010040001234'), 'raising is audited');
    await p.click('[data-run="dyn365-syn-live"]'); ok(await shown(p, /Ran - the result is in/) && E.S.runs.includes('dyn365-syn-live'), 'Run now through the existing synthetic route');
    ok(await p.$eval('#adddyn', () => true).catch(() => false) === false, 'adding checks is for administrators');
    // Ask about Dynamics: the answer stays text, no link
    E.setScript([turn([{ type: 'tool_use', id: 'a1', name: 'status', input: {} }]), turn([{ type: 'text', text: 'Dynamics is slow on Microsoft\'s side. ' + XSS + ' <a href="https://evil.example">sign in</a>' }], 'end_turn')]);
    await p.click('[data-aiq="0"]');
    ok(await wait(p, () => /slow on Microsoft's side/.test(document.getElementById('aia').textContent) && /read: status/.test(document.getElementById('aia').textContent)), 'Ask about Dynamics answers from the read-only tools');
    ok(!(await p.evaluate(() => window.__xss)) && !(await p.$('#aia a')), 'model text stays text, no link');
    if (process.env.SHOT) await p.screenshot({ path: process.env.SHOT, fullPage: true });   // a picture of the page for review
    ok(E.api.audits.some((a) => a.action === 'dynamics365.overview.view' && a.detail.named === true), 'the named view is audited');
    await p.close();
    // ---- a viewer: counts, no name, no recording, no AI
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open();
    ok(await wait(p, () => /shown to operators and administrators \(PDPL\)/.test(document.getElementById('ppl').textContent)), 'a viewer is told who sees the names');
    const main = await p.textContent('main');
    ok(!/Badr Synthetic|badr\.syn|Dana Synthetic|omar\.syn/.test(main), 'a viewer sees no person (licences, incidents)');
    ok(/Recording a raised incident is for operators/.test(await p.textContent('#raise')) && !(await p.$('[data-run]')) && await p.$eval('#aic', (e) => e.hidden), 'a viewer cannot record, run or ask');
    ok(/Licence waste 2/.test((await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ')), 'a viewer sees the counts');
    await p.close();
    // ---- an administrator: the Dynamics checks through the existing synthetic routes
    WHO = { user: 'syed.syn', role: 'admin' }; p = await open();
    await p.fill('#dynh', 'evil.example.com'); await p.click('#adddyn'); ok(await shown(p, /A Dynamics 365 address such as/), 'a non-Dynamics address is refused');
    await p.fill('#dynh', 'https://syn-new.operations.dynamics.com/'); await p.click('#adddyn');
    ok(await shown(p, /Dynamics 365 checks saved/), 'checks saved');
    ok(E.S.puts.map((x) => x.id).join() === 'dyn365-syn-new,ms-signin' && E.S.st.allow.includes('*.dynamics.com') && E.S.st.allow.includes('login.microsoftonline.com'), 'front door + sign-in checks and the allowed hosts, through the synthetic routes');
    ok(E.api.audits.some((a) => a.action === 'netops.synthetic.check.create') && E.api.audits.some((a) => a.action === 'netops.synthetic.settings'), 'audited by the synthetic routes');
    await p.close();
    // ---- phone width
    WHO = { user: 'omar.syn', role: 'operator' }; p = await open({ viewport: { width: 390, height: 844 } });
    await wait(p, () => document.getElementById('verdict'));
    ok(await p.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), 'no horizontal scroll at phone width (' + await p.evaluate(() => document.documentElement.scrollWidth) + ')');
    await p.close();
    // ---- nothing connected: each part says what to connect; never a blank page
    E.done(); E = engine({ empty: true }); p = await open();
    ok(await wait(p, () => /not measured/.test(document.getElementById('verdict').textContent)), 'nothing connected: not measured');
    ok(/Ready-made: Microsoft Dynamics 365/.test(await p.textContent('#chk')) && /Monitoring and telemetry parameters/.test(await p.textContent('#pf')) && /Integration Hub/.test(await p.textContent('#hl')), 'each part says what to connect');
    ok(await p.evaluate(() => ['c-rt', 'c-h', 'c-lic', 'c-si', 'c-net'].every((i) => { const c = document.getElementById(i); return c && !(window.Chart && window.Chart.getChart(c) && window.Chart.getChart(c).data.datasets.some((d) => d.data.some((x) => x))); })), 'empty charts draw no figures');
    ok(!/Badr|Amal/.test(await p.textContent('main')), 'no sample data when nothing is connected');
    await p.close();
    // ---- Azure: no summary → no card; not connected → one quiet line; read → the verdict and VM count, the egress (shared sign-in host), the
    // integration VMs by tag (a hostile VM name as text); the shared sign-in path note ONLY when the Azure egress to login.microsoftonline.com
    // failed and the Dynamics sign-in check is down within the same hour; no tag → "not linked"; the Dynamics verdict unchanged
    p = await open(); await p.waitForTimeout(2000); const V0 = await p.textContent('#verdict'); ok(await p.$eval('#azd', (x) => x.hidden), 'no Azure summary: no card'); await p.close();
    AZV = AZF.azNotConnected(); p = await open(); ok(await wait(p, () => !document.getElementById('azd').hidden && /Azure not connected yet - Connect Azure/.test(document.getElementById('azdb').textContent)), 'Azure not connected: one quiet line'); await p.close();
    const DYNV = (o) => AZF.azView(Object.assign({ dynamics: { tag: 'role=dynamics', vms: [{ name: AZF.HOST_VM, power: 'running', risk_band: 'high', backup_state: 'none' }], note: '' } }, o || {}));
    AZV = DYNV(); p = await open(); ok(await wait(p, () => /Integration VMs/.test(document.getElementById('azdb').textContent)), 'the Azure card');
    { const t = (await p.textContent('#azdb')).replace(/\s+/g, ' ');
      ok(/at risk/.test(t) && /4 Azure VM\(s\)/.test(t) && /login\.microsoftonline\.com ok · management\.azure\.com TLS inspected - login\.microsoftonline\.com is also the Dynamics sign-in/.test(t), 'the verdict, the VM count, the egress: ' + t.slice(0, 260));
      ok((await p.$$('#azdb [data-azdvm]')).length === 1 && t.includes(AZF.HOST_VM) && /running\s+high\s+none/.test(await p.$eval('#azdb', (x) => x.innerText)) && /tag role=dynamics/.test(t) && !(await p.evaluate(() => window.__xss)), 'the integration VMs by tag; a hostile name as text');
      ok(!(await p.$('#azdb [data-azshared]')), 'no shared-path note: the Azure sign-in egress is fine');
      await p.waitForTimeout(2000); ok((await p.textContent('#verdict')) === V0, 'the Dynamics verdict is unchanged by the Azure card'); }
    await p.close();
    const FAILEG = (atMs) => ({ network: Object.assign({}, AZF.azView().network, { egress: { state: 'fail', at: new Date(atMs).toISOString(), hosts: [{ host: 'login.microsoftonline.com', state: 'fail', code: 'timeout' }, { host: 'management.azure.com', state: 'pass', code: 'open' }] } }) });
    SIGNIN.status = 'down'; SIGNIN.last = { at: NOW - 5 * 60000, ok: false, error: 'timed out (synthetic)' }; E.done(); E = engine();
    AZV = DYNV(FAILEG(NOW - 10 * 60000)); p = await open(); ok(await wait(p, () => !!document.querySelector('#azdb [data-azshared]')) && /A shared Microsoft sign-in path problem is likely/.test(await p.textContent('#azdb')), 'both failed within the hour: the shared sign-in path note'); await p.close();
    AZV = DYNV(FAILEG(NOW - 5 * 3600000)); p = await open(); await wait(p, () => /Integration VMs/.test(document.getElementById('azdb').textContent)); ok(!(await p.$('#azdb [data-azshared]')), 'five hours apart: no claim'); await p.close();
    SIGNIN.status = 'up'; SIGNIN.last = { at: NOW - 60000, ok: true }; E.done(); E = engine();
    AZV = AZF.azView({ dynamics: { tag: null, vms: null, note: 'not linked - tag the integration VMs, e.g. role=dynamics, and set that tag on Azure Cloud Servers' } }); p = await open();
    ok(await wait(p, () => /not linked - tag the integration VMs, e.g\. role=dynamics/.test(document.getElementById('azdb').textContent)), 'no tag: not linked'); await p.close(); AZV = null;
    // ---- registry, installer, module, helper link
    global.window = {}; delete require.cache[require.resolve(path.join(DASH, 'vendor/zyb-nav.js'))]; require(path.join(DASH, 'vendor/zyb-nav.js'));
    const app = global.window.ZYB_NAV.find((a) => a.id === 'app'), e = app && app.pages.find((x) => x.h === 'dynamics-365.html');
    ok(e && e.s === 'Dynamics 365' && e.g === 'Applications' && ['dynamics-performance.html', 'dynamics-diagnosis.html', 'synthetic.html'].every((h) => app.pages.some((x) => x.h === h)), 'the menu entry (Applications), with its depth pages in the same section');
    ok(/ dynamics-365\.html /.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'installer');
    ok(/"dynamics-365", "dynamics-performance", "dynamics-diagnosis"\]\.forEach\(function \(k\) \{ PAGE\[k\] = "apps"; \}\)/.test(fs.readFileSync(path.join(DASH, 'vendor/zyb-modules.js'), 'utf8')), 'module: Applications & performance');
    const brand = JSON.parse(fs.readFileSync(path.join(ROOT, 'brand/brand.json'), 'utf8'));
    ok(!(brand.pages_off || []).some((k) => /^dynamics|^synthetic$/.test(k)), 'not switched off for the organisation');
    global.window = {}; require(path.join(DASH, 'vendor/zyb-dyn-perf.js'));
    ok(global.window.zybDynPerf.summary({ configured: true, kpis: { p95_normal: 1 }, findings: [] }).page === 'dynamics-365.html', 'the shared Dynamics card opens the hub');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); E.done(); fs.rmSync(scratch, { recursive: true, force: true }); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' Dynamics 365 hub checks');
  process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
