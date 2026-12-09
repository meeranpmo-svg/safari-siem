// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Browser test for the Executive Dashboard (dashboards/server/executive-dashboard.html) against the REAL ITAM engine
// (engine/exec-dashboard.js) with SYNTHETIC Reporting Center / AI CISO / Risk Studio sources: index ring with grade, trend and
// forecast after 10 recorded days, five pillar cards (one NOT measured, linking to its page), the history chart and its line
// toggles, the ranked "needs the executive" list, movers, coverage (a not-installed area said), Record today (admin only), the AI
// brief (operator; asked through the Reporting Center with the executive report), Excel, a hostile decision title stays text,
// the menu entry and the portal redirect (view "ciso").
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node executive-dashboard.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const ITAM = path.join(__dirname, '..', '..', 'backend', 'itam'), DASH = path.join(__dirname, '..', '..', 'ui');
const H = require(path.join(ITAM, 'tests', 'helpers'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror="window.__xss=1">';
const K = (key, label, value, unit) => ({ key, label, value, unit: unit || '', good: 'up' });

(async () => {
  const e = await H.startApp({ noAi: true });
  require(path.join(ITAM, 'engine/duty')).registerDuty(e.app.srv, e.app, { noTimer: true });
  const asked = [];
  e.app.addons.reportCenter = {
    build: async () => ({ id: 'executive', sections: [
      { id: 'compliance', title: 'Compliance posture', state: 'ok', kpis: [K('compliance.sama', 'SAMA CSF + IA score', 70, '%'), K('compliance.nca', 'NCA ECC score', 80, '%')] },
      { id: 'resilience', title: 'DR & backup', state: 'ok', kpis: [K('dr.readiness', 'DR readiness', 90, '%'), K('backup.coverage', 'Backup coverage', 70, '%')] },
      { id: 'security', title: 'Vulnerabilities', state: 'not_installed', note: 'Connect VAPT Studio (FireCompass / Tenable) or Greenbone scans.', kpis: [] },
      { id: 'assets', title: 'Asset register', state: 'ok', kpis: [K('assets.health', 'Register health', 84, '%')] },
      { id: 'platform', title: 'Platform health', state: 'ok', kpis: [K('platform.pages_working', 'Checked pages working', 95), K('platform.pages_down', 'Pages not working', 5)] }] }),
    insights: async () => ({ ok: true, days: 10, kpis: [{ key: 'dr.readiness', label: 'DR readiness', verdict: 'worsening', change: { delta: -6 }, forecast: 82 }], notable: [{ key: 'dr.readiness', label: 'DR readiness', why: 'worse than last week', text: '96 → 90' }] }),
    aiStatus: () => ({ enabled: true, model: 'm' }), ask: async (b, who) => { asked.push({ b, who }); return { answer: 'Headline: posture adequate, DR readiness slipping.', steps: [{ tool: 'report' }, { tool: 'insights' }] }; },
  };
  e.app.addons.ciso = { overview: async () => ({ posture: { overall: 72, domains: [{ name: 'Detection & response', score: 65, measured: true }] }, decisions: [{ severity: 'high', title: 'Approve firewall change ' + XSS, who: 'admin', from: 'AI network engineer', link: 'network-engineer.html' }] }) };
  { // Workflow Automation (the real engine): one change waiting for approval, one request overdue with the DBA team, one fulfilled on time
    const W = e.app.addons.workflow, col = e.app.store.collection('wf_requests');
    W.settingsSave({ version: 0, teams: { dba: ['dba.syn'], network: ['net.syn'] } }, { user: 'syed', role: 'admin', ip: '' });
    W.create({ type: 'net-change', from: 'admin', title: 'Open 443 for the <img src=x onerror=window.__xss=1> portal', details: 'new portal' }, { user: 'adm2.syn', role: 'admin', ip: '' });
    const late = W.create({ type: 'db-user-review', from: 'audit', title: 'Q4 DB accounts', details: 'all DBA accounts' }, { user: 'aud.syn', role: 'viewer', ip: '' });
    const lr = col.get(late.id); lr.due = new Date(Date.now() - 3600000).toISOString(); col.put(lr);
    const ok1 = W.create({ type: 'db-licence', from: 'governance', title: 'Oracle licence position', details: 'Q4' }, { user: 'gov.syn', role: 'viewer', ip: '' });
    W.act(ok1.id, 'fulfil', { response: 'attached' }, { user: 'dba.syn', role: 'operator', ip: '' }); }
  // no Risk Studio: the risk pillar is NOT measured
  delete e.app.addons.riskStudio;
  const day = (d) => new Date(Date.now() + 3 * 3600000 - d * 86400000).toISOString().slice(0, 10);
  for (let d = 10; d >= 1; d--) e.app.store.collection('exec_hist').put({ id: day(d), day: day(d), at: Date.now() - d * 86400000, index: 70 + (10 - d) * 0.6, pillars: { cyber: 70, compliance: 70 + (10 - d), resilience: 82, operations: 86, risk: null } });
  let WHO = { user: 'syed', role: 'admin' };
  // Dynamics 365 (ERP) through the real Dynamics 365 Performance engine over SYNTHETIC telemetry; off (404) by default
  const { dynPerf } = require('./dynperf-stub'); const DPS = { forms: dynPerf(), everything: dynPerf({ everything: true }), none: dynPerf({ configured: false }) }; let DPM = null;
  // H3C Wireless through the real engine over the simulated WX controller (synthetic); WLX null = not installed (404)
  const { wlan } = require('./wlan-stub'); let WLX = null;
  // Azure Cloud Servers' summary - SYNTHETIC (fixtures/azure-summary.js); AZV null = not installed (404)
  const AZF = require('./fixtures/azure-summary'); let AZV = null;
  // Post-quantum readiness summary - SYNTHETIC (fixtures/pqc-summary.js); PQV null = the real engine (nothing read), PQFAIL = the request fails
  const PQF = require('./fixtures/pqc-summary'); let PQV = null, PQFAIL = false;
  // ISP load summary (GET /api/soc/netops/isp-load/summary) - SYNTHETIC counts (fixtures/isp-summary.js); ISV null = 404 (not installed), 'fail' = 500
  const ISF = require('./fixtures/isp-summary'); let ISV = null;
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/itam/azure-cloud/summary') return AZV ? json(200, AZV) : json(404, { error: 'not found' });
    if (u.pathname === '/api/soc/netops/isp-load/summary') return ISV === 'fail' ? json(500, { error: 'internal error' }) : ISV ? json(200, ISV) : json(404, { error: 'not here' });
    if (u.pathname === '/api/itam/certs/pqc/summary' && (PQFAIL || PQV)) return PQFAIL ? json(500, { error: 'internal error' }) : json(200, PQV);
    if (u.pathname.startsWith('/api/itam/')) {
      const h = Object.assign({}, req.headers, { 'x-sentra-proxy-secret': H.SECRET, 'x-auth-user': WHO.user, 'x-auth-role': WHO.role });
      const up = http.request({ host: '127.0.0.1', port: e.port, method: req.method, path: req.url, headers: h }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
      req.pipe(up); return;
    }
    if (u.pathname === '/api/soc/netops/h3c-wlan') return WLX ? WLX.get(WHO.role).then((x) => json(x.status, x.body)) : json(404, { error: 'not found' });
    if (u.pathname === '/api/soc/netops/dynamics/perf') return DPM ? DPS[DPM].get(WHO.role).then((x) => json(x.status, x.body)) : json(404, { error: 'not found' });
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    const f = path.join(DASH, u.pathname.replace(/^\/dashboards\//, '')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': f.endsWith('.js') ? 'application/javascript' : f.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/executive-dashboard.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const wait = (p, fn, arg) => p.waitForFunction(fn, arg, { timeout: 15000 }).then(() => true, () => false);
  try {
    const ctx = await browser.newContext({ viewport: { width: 1500, height: 1000 }, acceptDownloads: true });
    const p = await ctx.newPage(); p.on('pageerror', (x) => errs.push(x.message));
    await p.goto(url); ok(await wait(p, () => document.querySelectorAll('.pl').length === 5), 'five pillar cards');
    if (process.env.SHOT) await p.screenshot({ path: process.env.SHOT, fullPage: true });   // optional: a picture for review
    const idx = await p.textContent('#idx'); ok(/adequate/.test(idx) && /improving/.test(idx) && /in 30 days ≈/.test(idx) && /4 of 5 pillars measured/.test(idx), 'index, grade, trend, forecast, measured count');
    ok(/Enterprise IT risk[\s\S]*—[\s\S]*not measured: Risk Studio not installed/.test(await p.textContent('#pills')), 'a pillar with no source is not measured, with its reason');
    ok((await p.getAttribute('.pl[data-pid="resilience"]', 'href')) === 'dr-studio.html', 'pillar links to its page');
    ok(await p.$('#chart svg polyline') !== null, 'history chart');
    await p.click('#lg [data-line="compliance"]'); ok((await p.$$('#chart svg polyline')).length === 2, 'a pillar line toggles on');
    { const w = await p.textContent('#wf');
      ok(/100 %\s*fulfilled on time \(1 of 1\)/i.test(w) && /1\s*overdue across the IT teams/i.test(w) && /2\s*open with the IT teams/i.test(w) && /1\s*waiting for your approval/i.test(w), 'Workflow Automation: on time, overdue, open, approvals - from the real engine: ' + w.replace(/\s+/g, ' ').slice(0, 240));
      ok(w.indexOf('Database team') < w.indexOf('Network team') && /Request approval/i.test(w) && /Open 443 for the <img/.test(w) && !!(await p.$('#wf a[href^="workflow-automation.html#req=REQ-"]')), 'Workflow: teams most overdue first, the approval ranked and linked, a hostile title stays text'); }
    const att = await p.textContent('#att'); ok(/Approve firewall change/.test(att) && /DR readiness/.test(att) && /Enterprise IT risk is not measured/.test(att), 'ranked attention: decision, worsening KPI, gap');
    ok(/DR readiness[\s\S]*worsening[\s\S]*-6/.test(await p.textContent('#movers')), 'movers');
    ok(/Vulnerabilities[\s\S]*not installed/.test(await p.textContent('#cov')), 'coverage says what is not installed');
    ok(await p.isVisible('#snap'), 'admin sees Record today'); await p.click('#snap'); ok(await wait(p, () => /Recorded \d+ for/.test(document.body.textContent)), 'Record today');
    ok(e.app.store.auditTail(50).some((a) => a.action === 'exec.snapshot' && a.by === 'syed'), 'snapshot audited');
    await p.click('#brief'); ok(await wait(p, () => /DR readiness slipping/.test(document.getElementById('ai').textContent)), 'AI brief');
    ok(asked[0] && asked[0].b.report === 'executive' && asked[0].who.user === 'syed', 'brief asked through the Reporting Center as the person');
    const [dl] = await Promise.all([p.waitForEvent('download', { timeout: 10000 }), p.click('#xls')]);
    ok(/^executive-dashboard-\d{4}-\d{2}-\d{2}\.xlsx$/.test(dl.suggestedFilename()), 'Excel export');
    ok(!(await p.evaluate(() => window.__xss)), 'hostile title stayed text');
    WHO = { user: 'vera.syn', role: 'viewer' }; const q = await ctx.newPage(); await q.goto(url); await wait(q, () => document.querySelectorAll('.pl').length === 5);
    ok(!(await q.isVisible('#snap')) && /for operators and administrators/.test(await q.textContent('#ai')), 'viewer: no Record today, no AI brief');
    const nav = fs.readFileSync(path.join(DASH, 'vendor', 'zyb-nav.js'), 'utf8');
    ok(/"h": "executive-dashboard.html"/.test(nav) && /executive-dashboard\.html/.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(/ciso: 'executive-dashboard\.html'/.test(fs.readFileSync(path.join(DASH, 'vendor', 'zyb-menu.js'), 'utf8')) && /ciso: 'executive-dashboard\.html'/.test(fs.readFileSync(path.join(DASH, 'vendor', 'zyb-early.js'), 'utf8')), 'the portal\'s Executive Dashboard opens this page');
    // Dynamics 365 (ERP) experience: no engine - no card; not connected - not measured; everything slower - seconds, x normal,
    // who acts, the findings; one form - the Dynamics partner; counts only, markup as text
    ok(!(await q.isVisible('#dpcard')), 'no Dynamics 365 Performance: no card'); await q.close();
    const dpPage = async (m, re) => { DPM = m; const r = await ctx.newPage(); r.on('pageerror', (x) => errs.push(x.message)); await r.goto(url); const okk = await wait(r, (x) => new RegExp(x).test((document.getElementById('dp') || {}).textContent || ''), re); return [r, okk]; };
    WHO = { user: 'syed', role: 'admin' };
    let [r, okk] = await dpPage('none', 'Not measured yet: Dynamics 365 telemetry is not connected'); ok(okk, 'not connected: not measured, nothing invented'); await r.close();
    [r, okk] = await dpPage('everything', 'Who acts: IT network team with Microsoft'); const dtx = await r.textContent('#dp');
    ok(okk && /slowest screens \(p95\) · normally 1\.5 s/.test(dtx) && /against the normal/.test(dtx) && /screens opened in 24 h/.test(dtx) && /Everything is slower than its own normal at once/.test(dtx), 'everything slower: seconds, x normal, where, who acts: ' + dtx.slice(0, 220));
    ok(!/nora\.syn|omar\.syn|sara\.syn/.test(dtx) && !(await r.evaluate(() => window.__xss)) && (await r.$$('#dp .att a')).length >= 1, 'findings to act on; no person, no markup'); await r.close();
    [r, okk] = await dpPage('forms', 'Who acts: the Dynamics partner'); ok(okk && /One form is slow for everyone/.test(await r.textContent('#dp')), 'one form: the Dynamics partner acts'); await r.close(); DPM = null;
    // Wi-Fi experience: no module → no card; not connected → not measured; read → availability, staff / guest devices, good-signal share,
    // who acts, the top issues - counts only, no markup
    const wlPage = async (re) => { const w = await ctx.newPage(); w.on('pageerror', (x) => errs.push(x.message)); await w.goto(url); const okw = await wait(w, (x) => new RegExp(x).test((document.getElementById('wl') || {}).textContent || ''), re); return [w, okw]; };
    { const w0 = await ctx.newPage(); await w0.goto(url); await w0.waitForTimeout(800); ok(!(await w0.isVisible('#wlcard')), 'no wireless module: no card'); await w0.close(); }
    WLX = await wlan({ configured: false }); let [w, okw] = await wlPage('Not measured yet'); ok(okw && /No H3C wireless controller yet/.test(await w.textContent('#wl')), 'not connected: not measured, nothing invented'); await w.close(); WLX.cleanup();
    WLX = await wlan(); [w, okw] = await wlPage('access points available'); const wx = await w.textContent('#wl');
    ok(okw && /5 of 6 · 83%\s*access points available/.test(wx) && /10\s*staff devices now/.test(wx) && /6\s*guest devices now/.test(wx) && /75%\s*devices with a good signal/.test(wx) && /Who acts: the IT network team/.test(wx) && /AP-03 is not running/.test(wx), 'availability, staff / guest, good signal, who acts, issues: ' + wx.slice(0, 260));
    ok(!/0a1b-2c3d|nora\.syn|user\d+\.syn/.test(wx) && !(await w.evaluate(() => window.__xss)) && /not measured yet - today's share only/.test(wx), 'no client identity, no markup; no invented baseline'); await w.close(); WLX.cleanup(); WLX = null;
    // Azure cloud: no module → no card; not connected → one quiet line; read → the statement and its reasons in plain words, servers running,
    // the protection rates ("not measured" for a section not read), cost-saving counts and Advisor's own figure, changes waiting - counts only
    const azPage = async (re) => { const a = await ctx.newPage(); a.on('pageerror', (x) => errs.push(x.message)); await a.goto(url); const oka = await wait(a, (x) => new RegExp(x).test((document.getElementById('az') || {}).textContent || ''), re); return [a, oka]; };
    { const a0 = await ctx.newPage(); await a0.goto(url); await a0.waitForTimeout(800); ok(!(await a0.isVisible('#azcard')), 'no Azure module: no card'); await a0.close(); }
    AZV = AZF.azNotConnected(); let [a, oka] = await azPage('Azure not connected yet'); ok(oka && !(await a.$('#az .v-bad')), 'Azure not connected: one quiet line, no alarm'); await a.close();
    AZV = AZF.azView(); [a, oka] = await azPage('servers running'); const ax = (await a.$eval('#az', (x) => x.innerText)).replace(/\s+/g, ' ');
    ok(oka && /at risk/.test(await a.textContent('#azv')) && /1 server reachable from the internet on remote-access ports \(remote desktop \/ SSH\); 1 server with a failed backup; 1 server waiting for critical security updates\./.test(ax), 'the statement and its three reasons in plain words: ' + ax.slice(0, 260));
    ok(/2 of 4 servers running/.test(ax) && /50% servers backed up/.test(ax) && /75% servers without critical updates waiting/.test(ax) && /75% servers not open to the internet/.test(ax) && /2 changes waiting for approval/.test(ax), 'running, the protection rates, approvals');
    ok(/2 unused disk\(s\) · 1 unused public address\(es\) · 1 server\(s\) stopped but still billed · 1 server\(s\) larger than needed · Azure Advisor reports possible savings of 120 USD a month/.test(ax), 'the cost-saving counts and Advisor\'s own figure');
    ok(!/vm-<img|nsg-<b|sub-<script/.test(ax) && !(await a.evaluate(() => window.__xss)) && (await a.getAttribute('#azlink', 'href')) === 'azure-cloud.html', 'counts only, no markup; links Azure Cloud Servers'); await a.close();
    AZV = AZF.azView({ backup: null }); [a, oka] = await azPage('servers running'); ok(/not measured\s*servers backed up/.test(await a.textContent('#az')), 'a section not read: "not measured", never 0 %'); await a.close();
    AZV = AZF.azClean(); [a, oka] = await azPage('servers running'); ok(/healthy/.test(await a.textContent('#azv')) && /Nothing needs attention/.test(await a.textContent('#azv')), 'all clear: healthy'); await a.close(); AZV = null;
    // Cryptography & post-quantum: the real engine with nothing read -> short guidance, never zeros; healthy -> on track (PQ not
    // deployed yet is not red); F grades -> red with the verdict; high-priority only -> amber; the summary failing -> card hidden
    const pqPage = async (re) => { const g = await ctx.newPage(); g.on('pageerror', (x) => errs.push(x.message)); await g.goto(url); const okg = await wait(g, (x) => new RegExp(x).test((document.getElementById('pq') || {}).textContent || ''), re); return [g, okg]; };
    let [g, okg] = await pqPage('Not measured yet');
    ok(okg && await g.isVisible('#pqcard') && !(await g.$('#pq [data-pq]')) && !/\b0%|F 0/.test(await g.textContent('#pq')), 'post-quantum not read: short guidance, no zeros, no alarm'); await g.close();
    PQV = PQF.pqView(); [g, okg] = await pqPage('Cryptography: on track');
    let gx = (await g.$eval('#pq', (x) => x.innerText)).replace(/\s+/g, ' ');
    ok(okg && (await g.getAttribute('#pq [data-pq]', 'data-pq')) === 'ok' && /no failing TLS, no high-priority system exposed; post-quantum roadmap phase 1 of 5 \(66.7%\)/.test(gx), 'healthy: on track, the roadmap phase: ' + gx.slice(0, 220));
    ok(/70.5% \/ 15.4% \/ 0%/.test(gx) && /F 0 · C 0/.test(gx) && /services still on TLS 1.0 \/ 1.1/.test(gx) && !/example|192\.0\.2/.test(gx), 'percentages and counts only - no host or certificate name');
    ok(/pqc-readiness\.html$/.test(await g.getAttribute('#pqlink', 'href')), 'Detail opens Post-Quantum Readiness'); await g.close();
    PQV = PQF.pqBad(); [g, okg] = await pqPage('action needed');
    gx = (await g.$eval('#pq', (x) => x.innerText)).replace(/\s+/g, ' ');
    ok(okg && (await g.getAttribute('#pq [data-pq]', 'data-pq')) === 'bad' && /Cryptography: action needed - 2 service\(s\) on failing TLS \(grade F\); 4 high-priority system\(s\) on quantum-vulnerable encryption; post-quantum roadmap phase 1 of 5/.test(gx), 'attention: red with the reasons in business terms: ' + gx.slice(0, 260));
    ok(/F 2 · C 1/.test(gx) && /\b3\s*services still on TLS 1.0 \/ 1.1/.test(gx), 'TLS F / C and legacy TLS counts'); await g.close();
    PQV = PQF.pqView({ high_priority_vulnerable: 2 }); [g, okg] = await pqPage('needs a look');
    ok(okg && (await g.getAttribute('#pq [data-pq]', 'data-pq')) === 'warn', 'high-priority vulnerable only: amber, not red'); await g.close();
    PQFAIL = true; { const g0 = await ctx.newPage(); g0.on('pageerror', (x) => errs.push(x.message)); await g0.goto(url); await wait(g0, () => document.querySelectorAll('.pl').length === 5); await g0.waitForTimeout(800);
      ok(!(await g0.isVisible('#pqcard')) && (await g0.$$('.pl')).length === 5, 'the summary failing: the card is hidden, the rest of the page renders'); await g0.close(); }
    PQFAIL = false; PQV = null;
    // Internet links (ISP): no engine → no card; healthy → "Internet capacity healthy", counts only, no forecast sentence; saturated +
    // forecast → "Act now" with "forecast to reach capacity within 30 days" and the strip item; a hostile ISP name never shows (counts only);
    // not connected → "Not measured yet", no zeros; failing → hidden
    const isPage = async (re) => { const g = await ctx.newPage(); g.on('pageerror', (x) => errs.push(x.message)); await g.goto(url); const okg = await wait(g, (x) => new RegExp(x).test((document.getElementById('isp') || {}).textContent || ''), re); return [g, okg]; };
    { const g0 = await ctx.newPage(); g0.on('pageerror', (x) => errs.push(x.message)); await g0.goto(url); await wait(g0, () => document.querySelectorAll('.pl').length === 5); await g0.waitForTimeout(600);
      ok(!(await g0.isVisible('#ispcard')), 'no ISP load summary: no internet links card'); await g0.close(); }
    ISV = ISF.isView(); [g, okg] = await isPage('Internet capacity healthy');
    gx = (await g.$eval('#isp', (x) => x.innerText)).replace(/\s+/g, ' ');
    ok(okg && (await g.getAttribute('#isp [data-isp]', 'data-isp')) === 'ok' && /Internet capacity healthy - 2 of 2 internet link\(s\) up, the busiest at 42% of its capacity\./.test(gx), 'ISP healthy: the verdict in business terms: ' + gx.slice(0, 220));
    ok(!/forecast/i.test(gx) && /0\s*links below their quality target/.test(gx) && !/ISP-SYN|FGT-SYN/.test(gx), 'no forecast sentence without a forecast; counts only, no link or device name');
    ok(/isp-load\.html$/.test(await g.getAttribute('#isplink', 'href')), 'Detail opens ISP Load'); await g.close();
    ISV = ISF.isBad('ISP-SYN <img src=x onerror=window.__xss=1>'); [g, okg] = await isPage('Act now');
    gx = (await g.$eval('#isp', (x) => x.innerText)).replace(/\s+/g, ' ');
    ok(okg && (await g.getAttribute('#isp [data-isp]', 'data-isp')) === 'bad' && /1 link\(s\) at capacity; 1 link\(s\) below their quality target; 1 link\(s\) forecast to reach capacity within 30 days/.test(gx), 'saturated + forecast: Act now, the forecast said: ' + gx.slice(0, 260));
    ok(!/ISP-SYN|<img/.test(gx) && !(await g.$('#isp img')) && !(await g.evaluate(() => window.__xss)), 'a hostile ISP name never reaches the executive card');
    ok(await wait(g, () => /Internet links: 1 link\(s\) at capacity/.test(document.getElementById('ex-ins').textContent)), 'the ISP rule item in the AI insights strip'); await g.close();
    ISV = ISF.isView({ kpis: { forecasts: 1 } }); [g, okg] = await isPage('Needs a look');
    ok(okg && /1 link\(s\) forecast to reach capacity within 30 days/.test(await g.textContent('#isp')), 'a forecast only: needs a look, with the forecast'); await g.close();
    ISV = ISF.isNone(); [g, okg] = await isPage('Not measured yet');
    gx = await g.textContent('#isp'); ok(okg && /connects the FortiGate traffic logs \/ polling/.test(gx) && !(await g.$('#isp [data-isp]')) && !/0 \/ 0|0%/.test(gx), 'ISP not connected: not measured, no zeros'); await g.close();
    ISV = 'fail'; { const g0 = await ctx.newPage(); g0.on('pageerror', (x) => errs.push(x.message)); await g0.goto(url); await wait(g0, () => document.querySelectorAll('.pl').length === 5); await g0.waitForTimeout(800);
      ok(!(await g0.isVisible('#ispcard')) && (await g0.$$('.pl')).length === 5, 'the ISP summary failing: the card is hidden, the rest of the page renders'); await g0.close(); }
    ISV = null;
    // the one-glance verdict, the trend at a glance (vendor/zyb-viz.js) and the AI insights strip (vendor/zyb-insights.js) from the
    // dashboard's own SYNTHETIC daily history: the verdict in business words; the index with its usual range and the pillars as small
    // multiples; a rising index found with its method and window; a pillar not measured said, never scored; cryptography's
    // internet-facing count from the summary; an unusual day flagged and the forecast held; a short history says "needs more days"
    const kit = async (g) => g.evaluate(() => ({ tone: document.getElementById('ex-verdict').getAttribute('data-tone'), v: document.getElementById('ex-verdict').textContent.replace(/\s+/g, ' '),
      ts: !!document.querySelector('#ex-ts figure[data-zv="timeseries"]'), band: !!document.querySelector('#ex-ts [data-zv-band]'), anom: document.querySelectorAll('#ex-ts [data-zv-anomaly]').length, held: !!document.querySelector('#ex-ts [data-zv-held]'),
      need: (document.querySelector('#ex-ts [data-zv-need]') || {}).textContent || '', sm: document.querySelectorAll('#ex-sm .zv-sm > [role=listitem]').length, nr: !!document.querySelector('#ex-ts figure[data-state="not-read"]'),
      ins: (document.getElementById('ex-ins').innerText || '').replace(/\s+/g, ' '), n: document.querySelectorAll('#ex-ins li').length, pq: (document.getElementById('pq').innerText || '').replace(/\s+/g, ' ') }));
    const exPage = async (re) => { const g = await ctx.newPage(); g.on('pageerror', (x) => errs.push(x.message)); await g.goto(url); await wait(g, (x) => new RegExp(x).test((document.getElementById('ex-ins') || {}).textContent || ''), re || 'computed from your data'); return g; };
    { const g = await exPage('Executive health index'); const X = await kit(g);
      ok(X.tone === 'ok' && /✓ On track/.test(X.v) && /Adequate - \d+(\.\d+)? of 100, improving/.test(X.v) && /1 decision\(s\) waiting for you/.test(X.v) && /1 area\(s\) not measured: Enterprise IT risk/.test(X.v), 'the one-glance verdict in business words: ' + X.v);
      ok(X.ts && X.band && X.sm === 5 && !X.nr, 'the index with its usual range, the five pillars as small multiples');
      ok(/Executive health index is rising/.test(X.ins) && /Method: Theil-Sen/.test(X.ins) && /Window: 11 day\(s\), daily/.test(X.ins) && /computed from your data/.test(X.ins) && X.n >= 1 && X.n <= 5, 'insights: the rising index with its method and window: ' + X.ins.slice(0, 300));
      ok(/Enterprise IT risk is not measured/.test(X.ins) && /never scored as good or bad/.test(X.ins), 'insights: a pillar not measured is said, never scored');
      ok(/needs 3 more days of history \(11 of 14\)/.test(X.need), 'the forecast says how many more days it needs: ' + X.need);
      ok(!(await g.evaluate(() => window.__xss)) && !(await g.$('#ex-ins img')), 'the strip writes text only'); await g.close(); }
    PQV = PQF.pqView(); { const g = await exPage('Cryptography'); await wait(g, () => /internet-facing/.test(document.getElementById('pq').textContent)); const X = await kit(g);
      ok(/; 2 internet-facing system\(s\) quantum-vulnerable\./.test(X.pq) && /\b2\s*internet-facing systems quantum-vulnerable/.test(X.pq), 'cryptography: the internet-facing count from the summary, in the verdict and as a tile: ' + X.pq.slice(0, 260));
      ok(/Cryptography: no history is kept yet/.test(X.ins), 'insights: cryptography has no history yet - needs more data: ' + X.ins); await g.close(); }
    PQV = PQF.pqNone(); { const g = await exPage(); await wait(g, () => /Not measured yet/.test(document.getElementById('pq').textContent)); ok(!/internet-facing/.test(await g.textContent('#pq')), 'nothing read: no internet-facing figure invented'); await g.close(); }
    PQV = null;
    const HC = e.app.store.collection('exec_hist'), today = HC.get(day(0));
    HC.put(Object.assign({}, today, { index: 40 }));
    { const g = await exPage('unusually low'); const X = await kit(g);
      ok(/Executive health index is 40 - unusually low against its own history/.test(X.ins) && /Method: robust z-score/.test(X.ins) && X.anom >= 1, 'a synthetic drop today: flagged with its usual range and method, the point marked: ' + X.ins.slice(0, 260));
      ok(!X.held && /needs 3 more days of history \(11 of 14\)/.test(X.need), 'eleven days: no forecast drawn yet, the chart says how many more days it needs');
      ok(X.tone === 'bad' || X.tone === 'warn', 'the verdict is no longer on track: ' + X.v); await g.close(); }
    for (const h of HC.all(() => true)) HC.remove(h.id);
    { const g = await exPage('needs'); const X = await kit(g);
      ok(/Executive health index: needs 8 more days of history \(1 of 9\)/.test(X.ins) && /Needs more data/i.test(X.ins), 'a short history: needs N more days, nothing invented: ' + X.ins);
      ok(/needs 13 more days of history \(1 of 14\)/.test(X.need) || X.ts, 'one day kept: drawn, the forecast waits'); await g.close(); }
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); await e.close(); Object.values(DPS).forEach((d) => d.cleanup()); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n);
  process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
