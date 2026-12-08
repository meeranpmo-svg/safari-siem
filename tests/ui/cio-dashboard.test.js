// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Browser test for cio-dashboard.html (stubbed API, synthetic data): with sources connected every figure is the live one -
// budget envelopes from the IT budget, last year's spend only when imported, renewals and unused licence seats, posture /
// SAMA / risks / decisions / team / SOC / brief from the AI CISO overview, Applications Manager monitors; with nothing
// connected every card says what to connect (no 0 %, no NaN, no sample); a viewer sees renewals as a count (no cost).
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node cio-dashboard.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
let MODE = 'live', WHO = { user: 'cio.syn', role: 'operator' };
// Dynamics 365 (ERP) through the real Dynamics 365 Performance engine over SYNTHETIC telemetry; DPM null = not installed (404)
const { dynPerf } = require('./dynperf-stub'); const DPS = { forms: dynPerf(), everything: dynPerf({ everything: true }), none: dynPerf({ configured: false }) }; let DPM = null;
const NOW = Date.now();
const D = {
  '/api/itam/budget': { fy: 2027, currency: 'SAR', summary: { lines: 40, unpriced: 3, total: 71200000, envelope_total: 96000000 },
    envelopes: [{ id: 'it_ops', name: 'IT Operations (Infrastructure & Applications)', envelope: 66000000, proposed: 52300000, capex: 30100000, opex: 22200000, unpriced: 2, over: 0 },
      { id: 'cyber', name: 'Cyber Security', envelope: 30000000, proposed: 18900000, capex: 9000000, opex: 9900000, unpriced: 1, over: 0 }],
    previous: { fy: 2026, approved: 48000000, spent: 36000000 } },
  '/api/itam/ciso/overview': { posture: { overall: 72, grade: 'adequate', measured: 5, of: 6, withheld_why: null, domains: [{ id: 'governance', name: 'Governance', measured: true, score: 80 }, { id: 'sama', name: 'SAMA CSF', measured: true, score: 64 }, { id: 'exposure', name: 'Exposure', measured: false, score: null }] },
    risks: [{ severity: 'critical', title: 'x' }, { severity: 'high' }, { severity: 'high' }], risks_total: 3,
    decisions: [{ title: 'Approve IOS upgrade SW-SYN-01', from: 'AI network engineer', who: 'operator / admin (not the requester)' }],
    team: [{ engine: 'siem', state: 'live', name: 'AI Network Engineer', open: 4, critical: 1, resolved_24h: 6 }, { engine: 'itam', state: 'not_connected' }],
    soc: { mttd_s: 540, mttr_s: 14400, sla: { resolve_compliance_pct: 91.5, breaching_now: 2 } },
    compliance: { sama: null, frameworks: ['nca', 'aramco'], nca: { score: 66 }, aramco: { score: 78, stages_done: 3, stages: 8, days_left: null } }, last_brief: { at: new Date(NOW).toISOString(), kind: 'ai', headline: 'Posture 72/100 - <b>1</b> critical risk' } },
  '/api/itam/support-contracts': { contracts: [{ vendor: 'Cisco', product: 'SmartNet SYN', state: 'expiring', days_left: 20, end: '2026-11-13', cost: 420000 }, { vendor: 'Dell', state: 'active', days_left: 300 }], summary: { contracts: 2, expiring: 1, expired: 0, renewal_cost_90d: 420000 } },
  '/api/itam/licences': { licences: [{ product: 'Visio SYN', seats: 50, used: 30, cost: 100000, compliance: 'under' }, { product: 'Office SYN', seats: 100, used: 100, compliance: 'ok' }] },
  '/api/soc/integrations/apm/status': { configured: true },
  // the Operations Wall (engine/ops-wall.js) in its shape, SYNTHETIC: the organisation's estate
  '/api/itam/ops-wall': { samples: 400, anomalies: [{ metric: 'fw_down', why: 'FortiGates down is 2 - usually 0 at this time of day (21 readings over 7 days)' }], panels: {
    firewalls: { id: 'firewalls', link: 'fortigate-fleet.html', state: 'bad', figures: { devices: 80, ok: 76, down: 2, links_down: 1 } },
    access: { id: 'access', link: 'fortigate-nac.html', state: 'warn', figures: { endpoints: 900, at_risk: 7, ndr_high: 0 } },
    servers: { id: 'servers', link: 'hyperv.html', state: 'not_connected', why: 'not installed or nothing reported yet', figures: null },
    ai: { id: 'ai', link: 'ai-team.html', state: 'warn', figures: { open: 6, high: 2 }, by_engineer: [{ engineer: 'AI Firewall Engineer (FortiGate)', open: 4, high: 2 }, { engineer: 'AI Hyper-V Administrator', open: 2, high: 0 }] } } },
  '/api/soc/integrations/apm/monitors': { items: [{ name: 'IIRIS Portal', availability: 'up', managed: true }, { name: 'Claims API', availability: 'down', managed: true }] },
  // Workflow Automation attention(who), synthetic, in the engine's shape
  '/api/itam/workflow/attention': { summary: { approvals: 1, queue_open: 0, overdue: 0, at_risk: 0, to_accept: 0, raised_open: 1, raised_late: 1, functions: ['governance'], all_overdue: 3, recurring: 0,
    teams: [{ team: 'dba', name: 'Database team (DBA)', open: 2, overdue: 2, n: 6, on_time: 5, rate: 0.75 }, { team: 'network', name: 'Network team', open: 1, overdue: 1, n: 2, on_time: 1, rate: 0.5 }, { team: 'apps', name: 'Applications', open: 0, overdue: 0, n: 0, on_time: 0, rate: 0.5 }], items: [] },
    priorities: [{ kind: 'Request approval', ref: 'REQ-2026-0011', text: 'New server for the <b>claims</b> portal - from Administration', page: 'workflow-automation.html#req=REQ-2026-0011', why: [['a business request waiting for your approval', 45]] }] },
};
// Azure Cloud Servers' summary - SYNTHETIC (fixtures/azure-summary.js); AZV null = not installed (404)
const AZF = require('./fixtures/azure-summary'); let AZV = null;
// Post-quantum & TLS summary - SYNTHETIC counts (fixtures/pqc-summary.js); PQV null = not installed (404), 'fail' = 500
const PQF = require('./fixtures/pqc-summary'); let PQV = null;
// the AI CISO's daily posture history (ciso overview .trend) - SYNTHETIC; CTR null = none kept yet
let CTR = null; const DAY = 86400000;
const ctrend = (n, o) => { o = o || {}; return Array.from({ length: n }, (_, i) => ({ day: 'd' + i, at: NOW - (n - 1 - i) * DAY, overall: i === n - 1 && o.drop ? 40 : 70 + (i % 3), risks: 3 + (i % 2), critical: 1, decisions: 1 })); };
// the Operations Wall hourly history (GET /api/itam/ops-wall/history) - SYNTHETIC; OWH null = not installed (404)
let OWH = null;
const owHist = (spike) => { const H = 3600000, t1 = Math.floor(NOW / H) * H, B = Array.from({ length: 168 }, (_, i) => t1 - (167 - i) * H);
  return { days: 7, step: 'hour', buckets: B.map((t) => new Date(t).toISOString()), samples: B.map(() => 6), total_samples: 1008, series: { fw_down: B.map((t, i) => (spike && i === 167 ? 8 : 0)) }, labels: { fw_down: 'FortiGates down' }, bad_when: { fw_down: 'up' } }; };
(async () => {
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname.startsWith('/api/')) {
      if (MODE === 'none') return json(404, { error: 'not found' });
      if (u.pathname === '/api/itam/certs/pqc/summary') return PQV === 'fail' ? json(500, { error: 'internal error' }) : PQV ? json(200, PQV) : json(404, { error: 'not found' });
      if (u.pathname === '/api/itam/ops-wall/history') return OWH ? json(200, OWH) : json(404, { error: 'not found' });
      if (u.pathname === '/api/itam/ciso/overview' && CTR) return json(200, Object.assign({}, D[u.pathname], { trend: CTR }));
      if (u.pathname === '/api/itam/azure-cloud/summary') return AZV ? json(200, AZV) : json(404, { error: 'not found' });
      if (u.pathname === '/api/soc/netops/dynamics/perf') return DPM ? DPS[DPM].get(WHO.role).then((x) => json(x.status, x.body)) : json(404, { error: 'not found' });
      let b = D[u.pathname]; if (!b) return json(404, { error: 'not in this test' });
      if (WHO.role === 'viewer' && u.pathname === '/api/itam/support-contracts') b = Object.assign({}, b, { summary: Object.assign({}, b.summary, { renewal_cost_90d: undefined }), contracts: b.contracts.map((c) => Object.assign({}, c, { cost: undefined })) });
      return json(200, b);
    }
    const f = path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (e, d) => { if (e) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': f.endsWith('.js') ? 'application/javascript' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  let page;
  const open = async () => { if (page) await page.close(); page = await browser.newPage({ viewport: { width: 1400, height: 1000 } }); page.on('pageerror', (x) => errs.push(x.message)); await page.goto('http://127.0.0.1:' + srv.address().port + '/dashboards/cio-dashboard.html'); await page.waitForFunction(() => /updated/.test(document.getElementById('up').textContent), null, { timeout: 15000 }); };
  const T = (s) => page.innerText(s), cards = async () => (await T('#rings')) + (await T('#kk')) + (await T('.g'));
  try {
    await open();
    const k = await T('#kk'), rg = await T('#rings');
    ok(/SAR 96\.0M/.test(k) && /SAR 71\.2M proposed from the register · 3 lines need a price/.test(k), 'budget tile from the IT budget');
    ok(/LAST YEAR SPENT\s*75%/i.test(k) && /FY 2026/.test(k), 'last year spent 36 of 48');
    ok(/RENEWALS ≤ 90 DAYS\s*SAR 420k/i.test(k), 'renewal cost for an operator');
    ok(/UNUSED LICENCE SEATS\s*20/i.test(k) && /about SAR 40k a year/.test(k), 'unused seats and their value from the licence cost');
    ok(/CRITICAL RISKS\s*1\s*2 high/i.test(k) && /WAITING FOR A DECISION\s*1/i.test(k), 'risks and decisions from the AI CISO overview');
    ok(/95%/.test(rg) && /76 of 80 firewalls/.test(rg) && /78%/.test(rg) && /ARAMCO CCC/i.test(rg) && /66%/.test(rg) && /NCA ECC/i.test(rg) && !/SAMA/i.test(rg) && /72/.test(rg) && /adequate · 5 of 6 domains/.test(rg), 'rings: FortiGates, Aramco CCC, NCA ECC (no SAMA), posture: ' + rg.replace(/\s+/g, ' '));
    const es = await T('#est');
    ok(/FORTIGATES\s*76\/80/i.test(es) && /2 down/.test(es) && /ENDPOINTS AT RISK\s*7/i.test(es) && /not connected/.test(es) && /usually 0 at this time of day/.test(es), 'estate health from the Operations Wall: ' + es.replace(/\s+/g, ' ').slice(0, 300));
    ok(await page.$eval('#estai', (c) => c.getAttribute('role') === 'img' && /Firewall Engineer/.test(c.getAttribute('aria-label'))), 'AI engineers open work chart');
    ok(await page.$eval('#appsc', (c) => c.hidden), 'Applications Manager card hidden where the organisation does not use it');
    ok(/Cyber Security/.test(await T('#bud')) && /CAPEX SAR 9\.0M/.test(await T('#bud')), 'budget by envelope');
    ok(/Exposure\s*not measured/.test(await T('#pos')), 'an unmeasured domain says so');
    ok(/Claims API/.test(await T('#apps')) && /Approve IOS upgrade/.test(await T('#dec')) && /Cisco/.test(await T('#ren')) && /Visio SYN \(20 unused\)/.test(await T('#ren')), 'services, decisions, renewals, licences');
    ok(/AI Network Engineer/.test(await T('#team')) && /itam engine: not connected/.test(await T('#team')), 'team, a disconnected engine named');
    ok(/9 min/.test(await T('#soc')) && /4\.0 h/.test(await T('#soc')) && /91\.5%/.test(await T('#soc')), 'SOC MTTD / MTTR / SLA');
    { const w = await T('#wf'); ok(/3\s*overdue across the IT teams/.test(w) && /75 %\s*fulfilled on time \(6 of 8\)/.test(w) && /1\s*waiting for your approval/.test(w) && /1\s*your requests late/.test(w), 'Workflow Automation: overdue, on time across the teams, approvals, own late: ' + w.replace(/\s+/g, ' ').slice(0, 220));
      ok(w.indexOf('Database team') < w.indexOf('Network team') && !/Applications/.test(w) && /<b>claims<\/b>/.test(w) && !(await page.$('#wf b')) && !!(await page.$('#wf a[href="workflow-automation.html#req=REQ-2026-0011"]')), 'Workflow: teams with work, most overdue first; a hostile title stays text; links to the request'); }
    ok(/<b>1<\/b>/.test(await T('#brief')) && !(await page.$('#brief b b')), 'brief headline shown as text');
    { const cc = await cards(); ok(!/\bNaN\b|\bundefined\b|\bnull\b|[Ss]ample/.test(cc) && await page.isVisible('#live'), 'no NaN / sample; live badge: ' + JSON.stringify((cc.match(/[\s\S]{0,40}(NaN|undefined|null|sample)[\s\S]{0,40}/i) || []).slice(0, 2))); }
    await page.click('#kk [data-go="budget.html"]'); await page.waitForURL(/budget\.html/); ok(true, 'a tile opens its page');

    MODE = 'none'; await open();
    const c = await cards();
    ok(/not measured/.test(await T('#rings')) && !/\b0%/.test(await T('#rings')), 'rings not measured, never 0 %');
    ok(/Workflow Automation is not installed on the server/.test(c), 'Workflow Automation not installed: said, never zeros');
    ok(/IT budget is not installed/.test(c) && /AI CISO overview is not installed/.test(c) && /import last year/.test(c), 'every card says what is missing');
    ok(!/\bNaN\b|\bundefined\b|\bnull\b|[Ss]ample/.test(c) && !(await page.isVisible('#live')), 'no NaN / sample, no live badge');

    MODE = 'live'; WHO = { user: 'nora.syn', role: 'viewer' }; await open();
    ok(/RENEWALS ≤ 90 DAYS\s*1\s/i.test(await T('#kk')) && !/420/.test(await T('#ren')), 'viewer: renewals as a count, no cost');
    // Dynamics 365 (ERP) experience: not installed / not connected say so; everything slower - seconds, x normal, who acts;
    // one form - the Dynamics partner; counts only, markup as text
    ok(/Dynamics 365 Performance is not installed on the server/.test(await T('#dp')), 'Dynamics: not installed, said');
    DPM = 'none'; await open(); await page.waitForFunction(() => /Not measured yet/.test(document.getElementById('dp').textContent)); ok(/Monitoring and telemetry parameters/.test(await T('#dp')), 'Dynamics not connected: not measured, what to connect');
    DPM = 'everything'; WHO = { user: 'cio.syn', role: 'operator' }; await open(); await page.waitForFunction(() => /Who acts/.test(document.getElementById('dp').textContent));
    const dt2 = await T('#dp');
    ok(/SLOWEST SCREENS \(P95\)\s*8\.0 s\s*normally 1\.5 s/i.test(dt2) && /AGAINST THE NORMAL\s*×5\.3/i.test(dt2) && /IT network team with Microsoft/.test(dt2) && /HEAVY BATCH IN BUSINESS HOURS\s*1/i.test(dt2), 'everything slower: seconds, x normal, who acts, batch: ' + dt2.slice(0, 260));
    ok(!/nora\.syn|omar\.syn|sara\.syn/.test(dt2) && !(await page.evaluate(() => window.__xss)), 'no person, no markup');
    await page.click('#dp [data-go="dynamics-performance.html"]'); await page.waitForURL(/dynamics-performance\.html/); ok(true, 'a tile opens Dynamics 365 Performance');
    DPM = 'forms'; await open(); await page.waitForFunction(() => /Who acts/.test(document.getElementById('dp').textContent)); ok(/One form is slow for everyone/.test(await T('#dp')) && /the Dynamics partner/.test(await T('#dp')), 'one form: the Dynamics partner acts'); DPM = null;
    // Azure cloud: not installed said; not connected - one line with Connect Azure; read - the verdict and reasons, the five sections, the
    // tiles opening their Maintain tab, "not read" for a section not read, a hostile subscription name as text
    ok(/Azure Cloud Servers is not installed on the server/.test(await T('#azd')), 'Azure: not installed, said');
    AZV = AZF.azNotConnected(); await open(); await page.waitForFunction(() => /Azure not connected yet/.test(document.getElementById('azd').textContent));
    ok(/Azure not connected yet - Connect Azure/.test(await T('#azd')) && (await page.getAttribute('#azd a', 'href')) === 'azure-cloud.html?connect=1', 'Azure not connected: one line, Connect Azure');
    AZV = AZF.azView(); await open(); await page.waitForFunction(() => /Governance/.test(document.getElementById('azd').textContent)); const az = (await T('#azd')).replace(/\s+/g, ' ');
    ok(/at risk/.test(await T('#azv')) && /1 server reachable from the internet on remote-access ports/.test(az), 'the verdict and its reasons');
    ok(/Operations VMS RUNNING 2 \/ 4/i.test(az) && /SUBSCRIPTIONS MONITORED 1 \/ 2 1 without Reader/i.test(az) && /RISK 1 high 1 medium · 2 low/i.test(az), 'operations: running, Reader coverage, risk: ' + az.slice(0, 400));
    ok(/BACKUP COVERAGE 50% 1 failed · 0 old/i.test(az) && /CRITICAL-PATCH COVERAGE 75%/i.test(az) && /DEFENDER HIGH FINDINGS not read/i.test(az), 'resilience, Defender not read (never 0)');
    ok(/MANAGEMENT PORTS OPEN TO THE INTERNET 1/i.test(az) && await page.$eval('#azd [data-go="azure-cloud.html#maintain=ports"]', (t) => /bad/.test(t.className)), 'exposure: red when any');
    ok(/UNUSED DISKS \/ IPS 2 \/ 1/i.test(az) && /STOPPED BUT BILLED 1/i.test(az) && /Advisor: 120 USD a month/i.test(az) && /PLANS WAITING FOR APPROVAL 1/i.test(az) && /PLANS DONE THIS MONTH 2 1 verified/i.test(az) && /VMS NOT IN THE ASSET REGISTER 2/i.test(az) && /No trend yet/.test(az), 'cost, governance, no invented trend');
    ok(az.includes(AZF.HOST_SUB + ': 4 VM(s), 2 running, 1 high risk') && !(await page.evaluate(() => window.__xss)) && !(await page.$('#azd script')), 'a hostile subscription name stays text');
    await page.click('#azd [data-go="azure-cloud.html#maintain=backup"]'); await page.waitForURL(/azure-cloud\.html#maintain=backup/); ok(true, 'a tile opens its Maintain tab');
    AZV = null;
    // Post-quantum & TLS (vendor/zyb-pqc.js, counts only): not installed - card hidden; healthy - the share vulnerable / hybrid / PQ, the
    // tiles, the roadmap phase X of 5; attention - red for a TLS grade F, amber for high-priority vulnerable; not read - what to run,
    // never zeros; the summary failing - the card hidden, the rest draws. Post-quantum not deployed is never red on its own.
    const pq = async () => page.evaluate(() => { const c = document.getElementById('pqcc'), t = (l) => [...document.querySelectorAll('#pqc .zv-kpi')].find((k) => k.querySelector('.zv-kl span').textContent === l);
      const tile = (l) => { const k = t(l); return k ? (k.getAttribute('data-tone') || '') + ':' + k.querySelector('.zv-kv').textContent : null; };
      return { hidden: c.hidden, text: (document.getElementById('pqc').innerText || '').replace(/\s+/g, ' '), donut: !!document.querySelector('#pqc figure[data-zv="donut"]'), nr: !!document.querySelector('#pqc figure[data-state="not-read"]'),
        hp: tile('High-priority vulnerable'), f: tile('TLS grade F'), c: tile('TLS grade C'), legacy: tile('TLS 1.0 / 1.1 accepted'), go: document.getElementById('pqgo').getAttribute('data-go'),
        links: [...document.querySelectorAll('#pqc a')].map((a) => a.getAttribute('href')), ins: (document.getElementById('cio-ins').innerText || '').replace(/\s+/g, ' ') }; });
    await open(); let Q = await pq();
    ok(Q.hidden, 'post-quantum not installed (404): the card is hidden');
    PQV = PQF.pqView(); await open(); await page.waitForSelector('#pqc figure'); Q = await pq();
    ok(!Q.hidden && Q.donut && /Quantum-vulnerable/.test(Q.text) && /70\.5%/.test(Q.text) && /Hybrid/.test(Q.text) && /34 crypto assets read/.test(Q.text), 'healthy: the share vulnerable / hybrid / PQ and the assets read: ' + Q.text.slice(0, 200));
    ok(Q.hp === 'good:0' && Q.f === 'good:0' && Q.c === ':0' && Q.legacy === ':0', 'healthy: tiles - high priority and F fine, C and TLS 1.0 / 1.1 listed: ' + [Q.hp, Q.f, Q.c, Q.legacy]);
    ok(/Roadmap: phase 1 of 5 - Inventory/.test(Q.text) && /Phase 1 of 5/.test(Q.text) && /66\.7%/.test(Q.text) && /On track/.test(Q.text) && /expected today/.test(Q.text), 'healthy: roadmap phase X of 5 with %, on track (PQ not deployed is not red)');
    ok(Q.go === 'pqc-readiness.html' && Q.links.length && Q.links.every((h) => h === 'pqc-readiness.html'), 'the card opens Post-Quantum Readiness');
    ok(/Post-quantum & TLS: no history is kept yet/.test(Q.ins), 'insights: post-quantum has no history yet - needs more data');
    PQV = PQF.pqBad(); await open(); await page.waitForSelector('#pqc figure'); Q = await pq();
    ok(Q.f === 'crit:2' && Q.hp === 'warn:4' && Q.c === ':1' && Q.legacy === ':3', 'attention: F red, high priority amber, C and TLS 1.0 / 1.1 counted: ' + [Q.hp, Q.f, Q.c, Q.legacy]);
    ok(/HIGH Post-quantum & TLS: 2 TLS endpoint\(s\) graded F/.test(Q.ins) && /Method: rule: any TLS grade F is red/.test(Q.ins), 'attention: the F grade in the insights, with its rule');
    PQV = PQF.pqNone(); await open(); await page.waitForSelector('#pqc figure'); Q = await pq();
    ok(!Q.hidden && Q.nr && /Nothing read yet - run a TLS scan/.test(Q.text) && !Q.donut && !Q.hp && !/\b0%|\b0\b/.test(Q.text), 'not read: what to run, never zeros: ' + Q.text.slice(0, 160));
    PQV = 'fail'; await open(); Q = await pq();
    ok(Q.hidden && /SAR 96\.0M/.test(await T('#kk')) && /Cyber Security/.test(await T('#bud')), 'the summary failing: the card hidden, the rest of the page draws');
    PQV = null;
    // trends and the AI insights strip: no posture history - "needs more data", nothing invented; a short history - needs N more days;
    // 20 days with a drop - the drop flagged with its usual range, the band and the forecast cone drawn; the estate's hourly history
    const tr = async () => page.evaluate(() => ({ ts: (document.querySelector('#cio-ts figure') || { getAttribute: () => null }).getAttribute('data-state'), band: !!document.querySelector('#cio-ts [data-zv-band]'),
      anom: document.querySelectorAll('#cio-ts [data-zv-anomaly]').length, cone: !!document.querySelector('#cio-ts [data-zv-cone]'), held: !!document.querySelector('#cio-ts [data-zv-held]'), sm: document.querySelectorAll('#cio-sm .zv-sm > [role=listitem]').length,
      ins: (document.getElementById('cio-ins').innerText || '').replace(/\s+/g, ' '), n: document.querySelectorAll('#cio-ins li').length }));
    await open(); let TR = await tr();
    ok(TR.ts === 'not-read' && /Security posture: needs 9 more days of history \(0 of 9\)/.test(TR.ins) && /Estate trends: the Operations Wall history is not available/.test(TR.ins), 'no history: needs more data, the chart says why: ' + TR.ins.slice(0, 300));
    CTR = ctrend(5); await open(); TR = await tr();
    ok(/Security posture: needs 4 more days of history \(5 of 9\)/.test(TR.ins) && TR.ts !== 'not-read', 'a short history: needs N more days, the days kept still drawn');
    CTR = ctrend(20, { drop: true }); OWH = owHist(true); await open(); TR = await tr();
    ok(/Security posture is 40 - unusually low against its own history/.test(TR.ins) && /Window: 20 day\(s\), daily/.test(TR.ins) && /Method: robust z-score/.test(TR.ins), 'the posture drop found, with its window and method: ' + TR.ins.slice(0, 300));
    ok(!TR.cone && TR.held && /no forecast while the latest reading is unusual/.test(TR.ins), 'a forecast is withheld while the latest reading is unusual (it would steer it)');
    CTR = ctrend(20); await open(); { const T2 = await tr(); ok(T2.cone && /Security posture: about 7\d(\.\d)? expected in 7 days \(80% range/.test(T2.ins), 'a settled 20-day history: the forecast cone and the expected value with its range: ' + T2.ins.slice(0, 300)); }
    CTR = ctrend(20, { drop: true }); await open(); TR = await tr();
    ok(TR.band && TR.anom >= 1 && TR.sm >= 3, 'the usual-range band, the anomaly point, the forecast cone, risks and decisions as small multiples: ' + JSON.stringify([TR.band, TR.anom, TR.cone, TR.sm]));
    ok(/FortiGates down is 8 - unusually high/.test(TR.ins) && TR.n <= 5 && /computed from your data/.test(TR.ins), 'the estate\'s hourly history in the insights, at most 5 shown');
    if (process.env.SHOTS) { PQV = PQF.pqBad(); await open(); await page.waitForSelector('#pqc figure'); await page.screenshot({ path: process.env.SHOTS + '/cio.png', fullPage: true }); PQV = null; }
    CTR = null; OWH = null;
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); Object.values(DPS).forEach((d) => d.cleanup()); }
  console.log(bad ? 'FAILED ' + bad + '/' + n + ' checks' : 'OK ' + n + '/' + n + ' checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
