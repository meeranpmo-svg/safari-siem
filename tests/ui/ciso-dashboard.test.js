// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Browser test for the CISO Dashboard (dashboards/server/ciso-dashboard.html) against the REAL ITAM engine (engine/ciso.js +
// pyengine/ciso_insights_rules.py; the SIEM link stubbed with SYNTHETIC records) and a stubbed SOC alert API: posture ring, grade,
// trend with its forecast, KPIs, the domain radar (now and 7 days ago), what moved, focus, alerts per day with the unusual-day flag
// and the 7-day forecast, response times, risks, decisions, the board brief; the LIVE alert feed - synced on its own, a new alert
// appears without a reload and is highlighted, the severity filter, the SOC going down shows "not reachable · retrying" and comes
// back; a hostile alert name stays text; the portal's CISO view and the menu point here.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node ciso-dashboard.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const ITAM = path.join(__dirname, '..', '..', 'backend', 'itam'), DASH = path.join(__dirname, '..', '..', 'ui');
const H = require(path.join(ITAM, 'tests', 'helpers'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=alert(1)>';
const DAY = 86400000;
// Post-quantum & TLS summary - SYNTHETIC counts (fixtures/pqc-summary.js); PQV null = not installed (404), 'fail' = 500
const PQF = require('./fixtures/pqc-summary'); let PQV = null;

(async () => {
  const e = await H.startApp({ noAi: true, config: { ciso: { all_frameworks: false } } });   // the organisation's frameworks (Safari: NCA ECC, Aramco CCC - not SAMA)
  const NOW = Date.now(), day = (i) => new Date(NOW - i * DAY).toISOString().slice(0, 10);
  const byDay = []; for (let i = 20; i >= 1; i--) byDay.push({ day: day(i), total: 6 + (i % 3) }); byDay.push({ day: day(0), total: 45 });
  const siem = (method, p) => {
    if (p === '/duty/engineers') return Promise.resolve({ engineers: [{ id: 'network', name: 'AI Network Engineer', open: 1, critical: 1, high: 0 }] });
    if (p.startsWith('/duty/items')) return Promise.resolve({ items: [{ id: 'DW-1', engineer: 'network', severity: 'critical', status: 'awaiting-approval', title: 'core-sw (synthetic): uplink errors', site: 'HQ', detected_at: NOW - 3600000 }] });
    if (p === '/metrics') return Promise.resolve({ open_by_severity: { 4: 2, 3: 4 }, mttd_s: 300, mttr_s: 7200, sla: { breaching_now: [{ id: 'C-1' }], ack_compliance_pct: 92, resolve_compliance_pct: 81 }, alerts_by_day: byDay });
    if (p === '/compliance/sama') return Promise.resolve({ summary: { coverage_pct: 68, counts: { covered: 17, partial: 8, gap: 5 } }, controls: [{ id: '3.3.14', title: 'Event management (synthetic)', status: 'gap' }] });
    if (p === '/collection/assurance') return Promise.resolve({ summary: { required: 20, covered: 15, silent: 2, coverage_pct: 75 }, inventory: { connected: true }, collector: { quiet: false }, unknown_senders: [] });
    if (p.startsWith('/approvals')) return Promise.resolve({ items: [] });
    return Promise.reject(new Error('unexpected ' + p));
  };
  // the compliance engines (stubbed, SYNTHETIC scores) and the Operations Wall with the estate (SYNTHETIC)
  e.app.addons = e.app.addons || {};
  e.app.addons.ncaEcc = { view: async () => ({ score: 71, counts: {} }) };
  e.app.addons.aramcoCcc = { view: () => ({ controls_total: 40, score: 58, assessed: 30, applicable: 40, stages: [{ done: true }, { done: true }, { done: false }], days_left: 45 }) };
  require(path.join(ITAM, 'engine/ciso')).registerCiso(e.app.srv, e.app, { siem, python: process.env.PYTHON || 'python3' });
  { const OW = require(path.join(ITAM, 'engine/ops-wall'));
    OW.registerOpsWall(e.app.srv, e.app, OW.createOpsWall(e.app, { noTimer: true, sources: {
      fw: () => ({ kpis: { devices: 80, ok: 75, watch: 1, attention: 2, down: 2, links_down: 1, links_out_of_sla: 0, firmware_behind: 6, tunnels: { up: 150, down: 3 }, licences_due: 1 }, findings: [{ severity: 'critical', device: 'FGT-SYN-09', title: 'offline <img src=x onerror=window.__fwx=1>' }] }),
      nac: () => ({ total: 300, learning: false, endpoints: [{ mac: '02:00:00:00:00:01', risk: 75 }], sites: [{ site: 'Head Office', endpoints: 200, risky: 1 }, { site: 'Project SYN-A', endpoints: 100, risky: 0 }] }),
      ndr: () => ({ ran: true, detections: [{ kind: 'beacon', severity: 'high', host: '10.9.9.9' }, { kind: 'lateral', severity: 'medium', host: '10.9.9.8' }] }) } })); }
  { // Workflow Automation (the real engine): the CISO office's request late with the security team, another fulfilled and waiting for acceptance
    const WFM = require(path.join(ITAM, 'engine/workflow-auto')), W = WFM.createWorkflow(e.app, { noTimer: true }); WFM.registerWorkflow(e.app.srv, e.app, W);
    W.settingsSave({ version: 0, functions: { ciso: ['syed', 'deputy.syn'] }, teams: { security: ['sec.syn'], identity: ['idm.syn'] } }, { user: 'syed', role: 'admin', ip: '' });
    const late = W.create({ type: 'vuln-remediation', from: 'ciso', title: 'Criticals on the DMZ <img src=x onerror=window.__wfx=1>', details: 'status', priority: 'high' }, { user: 'deputy.syn', role: 'viewer', ip: '' });
    const col = e.app.store.collection('wf_requests'), lr = col.get(late.id); lr.due = new Date(Date.now() - 3600000).toISOString(); col.put(lr);
    const done = W.create({ type: 'priv-access-list', from: 'ciso', title: 'Privileged accounts list Q4', details: 'all domain admins' }, { user: 'syed', role: 'admin', ip: '' });
    W.act(done.id, 'evidence', { kind: 'note', text: 'exported' }, { user: 'idm.syn', role: 'operator', ip: '' }); W.act(done.id, 'fulfil', { response: 'attached' }, { user: 'idm.syn', role: 'operator', ip: '' }); }
  const Hc = e.app.store.collection('ciso_history');
  for (let i = 12; i >= 1; i--) Hc.put({ id: day(i), day: day(i), at: NOW - i * DAY, overall: 82 - (12 - i) * 1.5, domains: { detection: 88 - (12 - i) * 3, compliance: 68, governance: 70 } });
  const ALERTS = [{ id: 'A-1', rule_name: 'Brute force on VPN (synthetic)', summary: '120 failed logons', host: 'vpn01', severity: 4, ts_last: NOW - 60000, count: 120 },
    { id: 'A-2', rule_name: XSS, summary: 'synthetic', host: 'ws-22', severity: 3, ts_last: NOW - 300000, count: 1 },
    { id: 'A-3', rule_name: 'Port scan (synthetic)', summary: 'internal', severity: 2, ts_last: NOW - 600000, count: 3 }];
  const socCalls = []; let socUp = true;
  let WHO = { user: 'syed', role: 'admin' };
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/itam/certs/pqc/summary') return PQV === 'fail' ? json(500, { error: 'internal error' }) : PQV ? json(200, PQV) : json(404, { error: 'not found' });
    if (u.pathname.startsWith('/api/itam/')) {
      const h = Object.assign({}, req.headers, { 'x-sentra-proxy-secret': H.SECRET, 'x-auth-user': WHO.user, 'x-auth-role': WHO.role });
      const up = http.request({ host: '127.0.0.1', port: e.port, method: req.method, path: req.url, headers: h }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
      req.pipe(up); return;
    }
    if (u.pathname === '/api/soc/alerts') { socCalls.push(u.search); if (!socUp) return json(503, { error: 'down' }); const min = Number(u.searchParams.get('min_severity') || 0); const items = ALERTS.filter((a) => a.severity >= min); return json(200, { total: items.length, items }); }
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    const f = path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  const wait = (p, fn, arg) => p.waitForFunction(fn, arg, { timeout: 20000 }).then(() => true, () => false);
  try {
    const p = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message));
    p.on('dialog', (d) => { errs.push('dialog: ' + d.message()); d.dismiss(); });
    await p.clock.install();
    await p.goto(base + 'dashboards/ciso-dashboard.html');
    ok(await wait(p, () => !document.getElementById('main').hidden), 'page loads');
    ok(/^\d+$/.test((await p.textContent('#ring b')).trim()) && (await p.textContent('#grade')).trim().length > 0, 'posture ring and grade');
    ok((await p.$$('#trend polyline')).length === 1 && (await p.$$('#trend line')).length === 1 && /falling/.test(await p.textContent('#fct')), 'trend with a falling forecast');
    const k = await p.textContent('#kpis'); ok(/2critical alerts open/.test(k) && /58%Aramco CCC readiness/.test(k) && /71%NCA ECC/.test(k) && !/SAMA/.test(k), 'KPIs: critical alerts, Aramco CCC and NCA ECC (no SAMA): ' + k);
    await p.waitForSelector('#fwring[role="img"]', { timeout: 10000 });
    const fw = await p.textContent('#fwsec'), acs = await p.textContent('#acsec'), cm = await p.textContent('#cmsec');
    ok(/2down/.test(fw) && /6firmware behind/.test(fw) && /3tunnels down/.test(fw) && /FGT-SYN-09/.test(fw), 'firewall fleet security from the wall: ' + fw.slice(0, 200));
    ok(!(await p.evaluate(() => window.__fwx)) && !(await p.$('#fwsec img')), 'hostile device text stays text');
    ok(/1endpoints at risk/.test(acs) && /1NDR high/.test(acs) && /2NDR detections/.test(acs), 'network access and NDR: ' + acs);
    ok(await p.$eval('#acbar', (c) => /Head Office/.test(c.getAttribute('aria-label'))) && await p.$eval('#ndrbar', (c) => /beacon/.test(c.getAttribute('aria-label'))), 'NAC by site and NDR by kind charts');
    ok(/2\/3 stages · 45 days to expiry/.test(cm) && /NCA ECC register/.test(cm) && await p.$eval('#arring', (c) => /58/.test(c.getAttribute('aria-label'))), 'compliance rings for NCA ECC and Aramco CCC: ' + cm);
    ok((await p.$$('#radar polygon')).length === 6, 'domain radar: grid, now and 7 days ago');
    ok(/Detection/.test(await p.textContent('#movers')) && /−|-/.test(await p.textContent('#movers')), 'what moved');
    ok(/unusual/.test(await p.textContent('#focus')) && /2 critical alert/.test(await p.textContent('#focus')), 'focus from the ML');
    ok((await p.$$('#aline polyline')).length === 2 && /unusual/.test(await p.textContent('#alt')) && /expected in the next 7 days/.test(await p.textContent('#alt')), 'alerts per day with anomaly and forecast');
    { const w = await p.textContent('#wfcard');
      ok(await wait(p, () => !document.getElementById('wfcard').hidden) && /1\s*open with the IT teams/.test(w) && /1\s*late with the IT teams/.test(w) && /1\s*results for you to accept/.test(w) && /100 %\s*IT teams on time \(1 of 1\)/.test(w), 'Workflow Automation: open, late, to accept, on time - from the real engine: ' + w.replace(/\s+/g, ' ').slice(0, 260));
      ok(w.indexOf('Criticals on the DMZ') < w.indexOf('Privileged accounts list') && /Criticals on the DMZ <img/.test(w) && !(await p.$('#wfcard img')) && !(await p.evaluate(() => window.__wfx)) && /late with the IT team \+35, high priority \+10/.test(w) && !!(await p.$('#wfcard a[href="workflow-automation.html#tab=new"]')), 'Workflow: ranked by points with the reasons, a hostile title stays text, New request'); }
    ok(/Mean time to resolve/.test(await p.textContent('#resp')) && /81%/.test(await p.textContent('#resp')), 'response times');
    ok(/core-sw \(synthetic\)/.test(await p.textContent('#risks')) || /SAMA/.test(await p.textContent('#risks')), 'top risks');
    ok((await p.$$('#dec .rk')).length >= 1, 'decisions waiting');
    // live feed
    ok(await wait(p, () => document.querySelectorAll('#feed a.al').length === 2), 'live feed: high and critical by default');
    ok((await p.textContent('#feed')).includes(XSS) && !(await p.$('#feed img')), 'a hostile alert name stays text');
    ok(/live · synced/.test(await p.textContent('#livet')), 'live indicator');
    ALERTS.unshift({ id: 'A-9', rule_name: 'Ransomware behaviour (synthetic)', summary: 'mass rename', host: 'fs01', severity: 4, ts_last: Date.now(), count: 1 });
    await p.clock.runFor(10500);
    ok(await wait(p, () => document.querySelectorAll('#feed a.al').length === 3 && !!document.querySelector('#feed a.al.new')), 'a new alert appears on its own (no reload), highlighted');
    ok(/1 new since you opened/.test(await p.textContent('#newc')), 'new-alert counter');
    ok((await p.getAttribute('#feed a.al.new', 'href')) === 'soc-alerts.html?id=A-9', 'it opens in the alert queue');
    await p.selectOption('#minsev', '2'); ok(await wait(p, () => document.querySelectorAll('#feed a.al').length === 4), 'severity filter');
    await p.selectOption('#minsev', '4'); ok(await wait(p, () => document.querySelectorAll('#feed a.al').length === 2), 'critical only');
    socUp = false; await p.clock.runFor(10500);
    ok(await wait(p, () => /SOC not reachable · retrying in/.test(document.getElementById('livet').textContent) && document.getElementById('live').classList.contains('off')), 'the SOC down is shown, with a retry');
    socUp = true; await p.clock.runFor(25000);
    ok(await wait(p, () => /live · synced/.test(document.getElementById('livet').textContent)), 'it recovers on its own');
    ok(socCalls.length >= 5 && socCalls.every((q) => /status=open/.test(q)), 'polled the open alerts repeatedly');
    // the kit (vendor/zyb-viz.js) and the AI insights strip (vendor/zyb-insights.js): posture and alerts with their usual range, the
    // unusual day flagged, the forecast only with 14 days (and not while the latest day is unusual); insights from the page's own history
    const q = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); q.on('pageerror', (x) => errs.push(x.message));
    const qo = async () => { await q.goto(base + 'dashboards/ciso-dashboard.html'); await wait(q, () => !document.getElementById('main').hidden); await wait(q, () => !!document.querySelector('#ci-ins [data-zi]'));
      return q.evaluate(() => { const t = (l) => [...document.querySelectorAll('#pqc .zv-kpi')].find((k) => k.querySelector('.zv-kl span').textContent === l), tile = (l) => { const k = t(l); return k ? (k.getAttribute('data-tone') || '') + ':' + k.querySelector('.zv-kv').textContent : null; };
        return { ins: (document.getElementById('ci-ins').innerText || '').replace(/\s+/g, ' '), n: document.querySelectorAll('#ci-ins li').length,
          ts: !!document.querySelector('#ci-ts figure[data-zv="timeseries"] [data-zv-band]'), tsNeed: (document.querySelector('#ci-ts [data-zv-need]') || {}).textContent || '',
          alAn: document.querySelectorAll('#ci-al [data-zv-anomaly]').length, alHeld: !!document.querySelector('#ci-al [data-zv-held]'), alCone: !!document.querySelector('#ci-al [data-zv-cone]'),
          old: document.querySelectorAll('#trend polyline').length + document.querySelectorAll('#aline polyline').length,
          hidden: document.getElementById('pqcc').hidden, head: document.querySelector('#pqcc h2').textContent, text: (document.getElementById('pqc').innerText || '').replace(/\s+/g, ' '),
          bars: document.querySelector('#pqc figure[data-zv="bars"]') ? [...document.querySelectorAll('#pqc figure[data-zv="bars"] table tr')].map((r) => [...r.children].map((c) => c.textContent).join(' ')).join(' | ') + ' | ' + [...document.querySelectorAll('#pqc .zv-legend li')].map((l) => l.textContent).join(',') : null,
          nr: !!document.querySelector('#pqc figure[data-state="not-read"]'), legacy: tile('TLS 1.0 / 1.1 accepted'), inet: tile('Internet-facing, quantum-vulnerable'), hp: tile('High-priority vulnerable'), vend: tile('Vendor support not recorded'),
          go: document.getElementById('pqgo').getAttribute('href'), cm: document.getElementById('cmsec').textContent, kpis: document.getElementById('kpis').textContent }; }); };
    let Q = await qo();
    ok(/Alerts per day is 45 - unusually high against its own history/.test(Q.ins) && /Security posture is falling/.test(Q.ins) && /Window: \d+ day\(s\), daily/.test(Q.ins) && /Method: robust z-score/.test(Q.ins) && Q.n >= 3 && Q.n <= 5, 'insights: the unusual alert day and the falling posture, each with its window and method: ' + Q.ins.slice(0, 400));
    ok(Q.ts && /needs \d+ more days? of history \(1[23] of 14\)/.test(Q.tsNeed) && Q.old === 3, 'posture with its usual range; the forecast needs more history (said); the existing trend charts kept: ' + Q.tsNeed);
    ok(Q.alAn >= 1 && Q.alHeld && !Q.alCone, 'alerts: the unusual day marked, no forecast while the latest day is unusual');
    ok(Q.hidden, 'post-quantum not installed (404): the card is hidden');
    PQV = PQF.pqView(); Q = await qo(); await wait(q, () => !document.getElementById('pqcc').hidden); Q = await qo();
    ok(!Q.hidden && /NCA ECC 2-8 Cryptography · NCS-1:2020/.test(Q.head) && /NCA ECC 2-8 \(Cryptography\) and NCS-1:2020/.test(Q.text) && /Cryptography \(NCA ECC 2-8, NCS-1:2020\)/.test(Q.cm), 'the card maps to NCA ECC 2-8 and NCS, and the compliance card points to it');
    ok(Q.bars && /Category A B C F \| Endpoints 6 5 0 0/.test(Q.bars) && /11 graded/.test(Q.text), 'healthy: the TLS grade distribution as a stacked bar: ' + Q.bars);
    ok(Q.legacy === ':0' && Q.inet === ':2' && Q.hp === 'good:0' && Q.vend === ':3' && /of 8 product\(s\)/.test(Q.text), 'healthy: TLS 1.0 / 1.1, internet-facing vulnerable, high priority, vendor support missing: ' + [Q.legacy, Q.inet, Q.hp, Q.vend]);
    ok(/Roadmap: phase 1 of 5 - Inventory/.test(Q.text) && /66\.7%/.test(Q.text) && /On track/.test(Q.text) && Q.go === 'pqc-readiness.html', 'healthy: roadmap, on track (PQ not deployed is not red), opens Post-Quantum Readiness');
    PQV = PQF.pqBad(); await qo(); await wait(q, () => !!document.querySelector('#pqc figure[data-zv="bars"]')); Q = await qo();
    ok(Q.hp === 'warn:4' && Q.legacy === ':3' && /Endpoints 5 3 1 2/.test(Q.bars), 'attention: high priority amber, TLS 1.0 / 1.1 counted, F and C in the grade bar: ' + Q.bars);
    ok(/HIGH Post-quantum & TLS: 2 TLS endpoint\(s\) graded F/.test(Q.ins) && /Method: rule: any TLS grade F is red/.test(Q.ins), 'attention: the F grade in the insights, with its rule');
    if (process.env.SHOTS) await q.screenshot({ path: process.env.SHOTS + '/ciso.png', fullPage: true });
    PQV = PQF.pqNone(); await qo(); await wait(q, () => !!document.querySelector('#pqc figure')); Q = await qo();
    ok(!Q.hidden && Q.nr && /Nothing read yet - run a TLS scan/.test(Q.text) && !Q.bars && !Q.hp && !/\b0%|\b0\b/.test(Q.text), 'not read: what to run, never zeros: ' + Q.text.slice(0, 160));
    PQV = 'fail'; Q = await qo();
    ok(Q.hidden && /critical alerts open/.test(Q.kpis) && Q.old === 3, 'the summary failing: the card hidden, the rest of the page draws');
    PQV = null; await q.close();
    // menu
    ok(await p.evaluate(() => { const a = (window.ZYB_NAV || []).find((x) => x.id === 'cmd'); return !!(a && a.pages.some((x) => x.h === 'ciso-dashboard.html')); }), 'CISO Dashboard is in Command & Leadership');
    const early = fs.readFileSync(path.join(DASH, 'vendor/zyb-early.js'), 'utf8'); ok(/cisodash: 'ciso-dashboard\.html'/.test(early), 'the portal\'s CISO view opens it');
  } finally { await browser.close(); srv.close(); await e.close(); }
  ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' checks');
  process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
