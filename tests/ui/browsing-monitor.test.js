// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Browsing Traffic (browsing-monitor.html) against the REAL SIEM module (sentra-siem engine/soc/browsing.js) over a stubbed ClickHouse with
// SYNTHETIC web-filter rows: tiles, the allowed / blocked chart, policy gaps, top sites / categories, first-seen sites, click-to-filter
// (a filter chip; the filter reaches the SIEM as a parameter), operators see users and unusual volume, viewers do not (PDPL), the live
// feed refreshes by itself and pauses, AI off says why, Excel without names, a hostile site name stays text, not connected, the menu
// entry and the portal redirect.
// Run: SENTRA_SIEM_DIR=/home/user/sentra-siem PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node browsing-monitor.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
const SIEM = process.env.SENTRA_SIEM_DIR || path.resolve(__dirname, '../../backend/siem');
const bw = require(path.join(SIEM, 'engine/soc/browsing'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror="window.__xss=1">';
const NOW = Date.now(), cur = Math.floor((NOW - 3600000) / 3600000) * 3600;
const spike = []; for (let h = cur - 168 * 3600; h < cur; h += 3600) spike.push({ who: 'nora.syn', h, n: 10 }); spike.push({ who: 'nora.syn', h: cur, n: 800 });
let A = {
  bw_src: [{ s: 'fortigate', n: 50000, last: '2026-11-01 09:59:00' }],
  bw_tot: [{ n: 12000, blk: 600, users: 140, devices: 160, sites: 900, last5: 85 }],
  bw_series: [{ k: 0, ok: 400, blk: 20 }, { k: 23, ok: 700, blk: 40 }],
  bw_sites: [{ site: 'outlook.office365.com', n: 3000, blk: 0, u: 120, cat: 'Information Technology' }, { site: 'free-proxy.example' + XSS, n: 40, blk: 10, u: 3, cat: 'Proxy Avoidance' }],
  bw_cats: [{ cat: 'Information Technology', n: 8000, blk: 0, u: 130 }, { cat: 'Proxy Avoidance', n: 40, blk: 10, u: 3 }],
  bw_risky: [{ cat: 'Proxy Avoidance', site: 'free-proxy.example', blk: 10, ok: 30, u: 3 }],
  bw_new: [{ site: 'new-saas.example', first: '2026-10-31 14:00:00', n: 60, u: 9, cat: 'Business' }],
  bw_tail: [{ ts: '2026-11-01 09:59:58', who: 'nora.syn', site: 'free-proxy.example', cat: 'Proxy Avoidance', blocked: 0, s: 'fortigate' }],
  bw_users: [{ who: 'nora.syn', n: 1200, blk: 30, risky: 25, sites: 80 }], bw_spike: spike,
  bw_apps: [{ app: 'YouTube', cat: 'Video/Audio', n: 900, blk: 0, bytes: 5e9, u: 40 }, { app: 'Tor <img src=x onerror="window.__xss=1">', cat: 'Proxy', n: 12, blk: 12, bytes: 1000, u: 1 }],
  bw_appusers: [{ who: 'nora.syn', n: 300, blk: 0, bytes: 2e9 }],
};
const CALLS = [];
const ch = { query: async (sql, p) => { const tag = /^\/\*q:([a-z_0-9]+)\*\//.exec(sql)[1]; CALLS.push({ tag, p }); return (A[tag] || []).map((r) => Object.assign({}, r)); } };
const routes = {}; bw.register({ route: (m, pth, fn) => { routes[m + ' ' + pth] = fn; } }, { ch, now: () => Date.now(), config: {} });
let ROLE = 'operator';
// Dynamics 365 performance through the real engine over SYNTHETIC telemetry; DPALL makes every form slower at once
const DPF = require(path.join(SIEM, 'tests/dynamics-perf-fixtures')), { fakeApi, tmpDir, quietLog } = require(path.join(SIEM, 'tests/soc-fakes')), { createState } = require(path.join(SIEM, 'engine/soc/state'));
const dpDir = tmpDir(), dpW = DPF.world(), dpAll = DPF.world();
dpAll["by key = 'all', day"] = DPF.days('all', [1500, 1520, 1480, 1510, 1500, 1495, 1505], 6000, 300);
dpAll['by key = f, day'] = [...DPF.days('CustTable', [800, 820, 790, 810, 805, 800, 815], 4000), ...DPF.days('PayrollReport', [2000, 2100, 1900, 2050, 2000, 1950, 2100], 9000), ...DPF.days('LedgerJournal', [1000, 1020, 990, 1010, 1000, 1005, 995], 5000)];
let DPALL = false, DPCONF = true;
const mkDp = (W) => { const a = fakeApi({ realRanks: true }), d = path.join(dpDir, String(Math.random()).slice(2)); fs.mkdirSync(d); require(path.join(SIEM, 'engine/netops/dynamics-perf')).register(a, { state: createState({ dir: d, log: quietLog }), log: quietLog, config: { _paths: { secrets: path.join(d, 'secrets.json') }, secrets: {} }, now: () => DPF.NOW, dynPerfFetch: DPF.fakeFetch(W, []) }); return a; };
const dpApi = mkDp(dpW), dpApiAll = mkDp(dpAll), dpNone = mkDp(dpW);
const RANK = { viewer: 1, analyst: 2, operator: 3, admin: 4 };

// H3C Wireless through the real engine over the simulated WX controller (synthetic: AP-05 5 GHz busy at 82 %, 25 % of clients weak)
const { wlan } = require('./wlan-stub'); let WLX = null;
(async () => {
  const srv = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x'), u = url.pathname, json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u === '/dashboards/whoami.json' || u === '/auth/whoami') return json(200, { user: ROLE + '.syn', role: ROLE });
    const key = req.method + ' ' + u;
    if (routes[key]) { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', async () => { let out = null;
      const ctx = { query: Object.fromEntries(url.searchParams), body: b ? JSON.parse(b) : {}, role: ROLE, user: ROLE + '.syn', path: u, ok: (x) => { out = [200, x]; return out; }, fail: (s, m) => { out = [s, { error: m }]; return out; },
        need: (r) => { if ((RANK[ROLE] || 0) < RANK[r]) { out = [403, { error: 'requires role ' + r }]; return false; } return true; }, audit() {} };
      await routes[key](ctx); json(out[0], out[1]); }); return; }
    if (u === '/api/soc/netops/h3c-wlan') return WLX ? WLX.get(ROLE).then((x) => json(x.status, x.body)) : json(404, { error: 'not found' });
    if (u === '/api/soc/netops/dynamics/perf') return (DPCONF ? (DPALL ? dpApiAll : dpApi) : dpNone).call('GET', u, { role: ROLE, user: ROLE + '.syn' }).then((x) => json(x.status, x.body));
    if (u.startsWith('/api/')) return json(404, { error: 'not in this test' });
    const f = path.join(DASH, u.replace(/^\/dashboards\//, '')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (e, d) => { if (e) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': f.endsWith('.js') ? 'application/javascript' : f.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/browsing-monitor.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const wait = (p, fn, arg, ms) => p.waitForFunction(fn, arg, { timeout: ms || 15000 }).then(() => true, () => false);
  try {
    const ctx = await browser.newContext({ viewport: { width: 1500, height: 1000 }, acceptDownloads: true });
    const p = await ctx.newPage(); p.on('pageerror', (e) => errs.push(e.message));
    await p.goto(url); ok(await wait(p, () => /12,000/.test(document.getElementById('kk').textContent)), 'tiles load');
    const k = await p.textContent('#kk'); ok(/Right now\s*85/.test(k) && /Risky allowed\s*30/.test(k) && /5 %/.test(k), 'tiles: live rate, risky allowed, blocked share');
    ok((await p.$$('#bars i')).length === 24, 'hourly chart');
    ok(/free-proxy\.example/.test(await p.textContent('#gaps')) && /Proxy Avoidance/.test(await p.textContent('#gaps')), 'policy gap listed');
    ok(/new-saas\.example/.test(await p.textContent('#newsites')), 'first-seen site');
    ok(await p.isVisible('#usercard') && /nora\.syn/.test(await p.textContent('#users')) && /800 requests in the last hour/.test(await p.textContent('#unusual')), 'operator: users and unusual volume');
    ok(/nora\.syn/.test(await p.textContent('#tail')), 'operator: names in the live feed');
    // click to filter
    await p.click('#cats tr[data-cat="Proxy Avoidance"]');
    ok(await wait(p, () => /cat: Proxy Avoidance/.test(document.getElementById('flt').textContent)), 'category filter chip');
    ok(CALLS.some((c) => c.tag === 'bw_tot' && c.p.cat.value === 'Proxy Avoidance'), 'the filter reaches the SIEM as a parameter');
    await p.click('[data-clear="cat"]'); ok(await wait(p, () => !document.getElementById('flt').textContent.trim()), 'filter cleared');
    // by application: the table (sessions, data, risky flagged), click one: the filter chip and who used it; then clear
    ok(/YouTube/.test(await p.textContent('#apps')) && /5\.0 GB/.test(await p.textContent('#apps')) && /risky/.test(await p.textContent('#apps')), 'applications with data moved; a proxy flagged risky');
    await p.click('#apps tr[data-app="YouTube"]');
    ok(await wait(p, () => /app: YouTube/.test(document.getElementById('flt').textContent) && !document.getElementById('appucard').hidden && /nora\.syn/.test(document.getElementById('appusers').textContent)), 'an application: its chip and who used it');
    ok(CALLS.some((c) => c.tag === 'bw_appusers' && c.p.app.value === 'YouTube'), 'the application reaches the SIEM as a parameter');
    await p.click('[data-clear="app"]'); ok(await wait(p, () => document.getElementById('appucard').hidden), 'cleared');
    // by user: click a user - their sites and their applications
    await p.click('#users tr[data-user="nora.syn"]'); ok(await wait(p, () => /user: nora\.syn/.test(document.getElementById('flt').textContent)), 'a user chip');
    ok(CALLS.some((c) => c.tag === 'bw_apps' && c.p.user.value === 'nora.syn') && CALLS.some((c) => c.tag === 'bw_sites' && c.p.user.value === 'nora.syn'), 'one person: their sites and applications');
    await p.click('[data-clear="user"]'); await wait(p, () => !/user:/.test(document.getElementById('flt').textContent));
    // Dynamics 365 and the internet line: normal (forms / people, not the line); everything slower → the applications that used the line
    await Promise.all([dpApi, dpApiAll].map((a) => a.call('PUT', '/api/soc/netops/dynamics/perf/settings', { role: 'admin', user: 'ada.syn', body: DPF.SET })));
    await p.reload(); ok(await wait(p, () => !document.getElementById('dpcard').hidden && /Slowest loads \(p95\)/.test(document.getElementById('dp').textContent)), 'the Dynamics card');
    ok(/Particular forms are slow for everyone[^]*the internet line is not the cause/.test(await p.textContent('#dp')) && !/nora\.syn/.test(await p.textContent('#dp')), 'forms slow: not the line; no person');
    DPALL = true; const p2 = await p.context().newPage(); p2.on('pageerror', (x) => errs.push(x.message)); await p2.goto(p.url());
    ok(await wait(p2, () => /Every form is slower at once/.test(document.getElementById('dp').textContent) && /YouTube/.test(document.getElementById('dp').textContent)), 'everything slower: the applications on the line');
    const d2 = await p2.textContent('#dp'); ok(/YouTube\s*5\.0 GB/.test(d2) && /SD-WAN rule or traffic shaping/.test(d2) && /a second person approves/.test(d2) && !(await p2.evaluate(() => window.__xss)), 'data moved, the fix as a plan; no markup');
    await p2.click('#dp tr[data-app="YouTube"]'); ok(await wait(p2, () => /app: YouTube/.test(document.getElementById('flt').textContent)), 'an application row filters the page'); await p2.close(); DPALL = false;
    DPCONF = false; const p3 = await p.context().newPage(); await p3.goto(p.url()); ok(await wait(p3, () => /Monitoring and telemetry parameters/.test(document.getElementById('dp').textContent)), 'not connected: what to connect'); await p3.close(); DPCONF = true;
    // Wi-Fi and the internet line: no module → no card; a busy radio → the Wi-Fi is the bottleneck; radios fine (busy threshold raised
    // to 90 %) and two applications move all the data → the internet line, those applications listed; not connected → what to connect
    { const q0 = await p.context().newPage(); await q0.goto(p.url()); await q0.waitForTimeout(800); ok(await q0.$eval('#wlcard', (x) => x.hidden), 'no wireless module: no card'); await q0.close(); }
    WLX = await wlan(); let wq = await p.context().newPage(); wq.on('pageerror', (x) => errs.push(x.message)); await wq.goto(p.url());
    ok(await wait(wq, () => /The Wi-Fi is the bottleneck/.test(document.getElementById('wlb').textContent)), 'a busy radio: the Wi-Fi is the bottleneck');
    const w1 = await wq.textContent('#wlb');
    ok(/16 Wi-Fi client\(s\) now/.test(w1) && /Safari-Staff 10 \(staff\) · Safari-Guest 6 \(guest\)/.test(w1) && /1 radio\(s\) busy above 70% \(busiest AP-05 5 GHz 82%\)/.test(w1) && /channel \/ power advice on H3C Wireless/.test(w1) && !/0a1b-2c3d|nora\.syn|user\d+\.syn/.test(w1), 'clients per SSID, the busy radio, the fix: ' + w1.slice(0, 260)); await wq.close();
    await WLX.api.call('PUT', '/api/soc/netops/h3c-wlan/settings', { role: 'admin', user: 'ada.syn', body: { busy_util_pct: 90 } });
    wq = await p.context().newPage(); wq.on('pageerror', (x) => errs.push(x.message)); await wq.goto(p.url());
    ok(await wait(wq, () => /the internet line is the likely bottleneck/.test(document.getElementById('wlb').textContent)), 'radios fine: the internet line');
    const w2 = await wq.textContent('#wlb'); ok(/100% of the data in this period is from 2 application\(s\)/.test(w2) && /YouTube\s*5\.0 GB/.test(w2) && /a second person approves/.test(w2) && !(await wq.evaluate(() => window.__xss)), 'the applications that fill the line; no markup'); await wq.close();
    WLX.cleanup(); WLX = await wlan({ configured: false }); wq = await p.context().newPage(); await wq.goto(p.url());
    ok(await wait(wq, () => /No H3C wireless controller yet/.test(document.getElementById('wlb').textContent)), 'wireless not connected: what to connect'); await wq.close(); WLX.cleanup(); WLX = null;
    // live refresh and pause
    const before = CALLS.filter((c) => c.tag === 'bw_tot').length;
    ok(await wait(p, (b) => true, before, 100), 'tick');
    await p.waitForTimeout(16000); const after = CALLS.filter((c) => c.tag === 'bw_tot').length;
    ok(after > before, 'refreshes by itself every 15 s');
    await p.click('#pause'); const paused = CALLS.filter((c) => c.tag === 'bw_tot').length; await p.waitForTimeout(16000);
    ok(CALLS.filter((c) => c.tag === 'bw_tot').length === paused && /Resume/.test(await p.textContent('#pause')), 'pause stops the refresh');
    ok(/AI analyst is off/.test(await p.textContent('#ai')), 'AI off says why');
    const [dl] = await Promise.all([p.waitForEvent('download', { timeout: 10000 }), p.click('#xls')]);
    ok(/^browsing-traffic-\d{4}-\d{2}-\d{2}\.xlsx$/.test(dl.suggestedFilename()), 'Excel export');
    ok(!(await p.evaluate(() => window.__xss)), 'hostile site name stayed text');
    // viewer: counts only
    ROLE = 'viewer'; const q = await ctx.newPage(); q.on('pageerror', (e) => errs.push(e.message)); await q.goto(url); await wait(q, () => /12,000/.test(document.getElementById('kk').textContent));
    ok(!(await q.isVisible('#usercard')) && !(await q.isVisible('#unucard')) && !/nora\.syn/.test(await q.textContent('#tail')), 'viewer: no names anywhere (PDPL)');
    // not connected
    A = { bw_src: [] }; ROLE = 'operator'; const r = await ctx.newPage(); await r.goto(url);
    ok(await wait(r, () => /No web-filter log has reached the SIEM/.test(document.getElementById('nc').textContent)), 'not connected says what to send');
    const nav = fs.readFileSync(path.join(DASH, 'vendor', 'zyb-nav.js'), 'utf8');
    ok(/"h": "browsing-monitor.html"/.test(nav) && /browsing-monitor\.html/.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(/browsing: 'browsing-monitor\.html'/.test(fs.readFileSync(path.join(DASH, 'vendor', 'zyb-menu.js'), 'utf8')) && /browsing: 'browsing-monitor\.html'/.test(fs.readFileSync(path.join(DASH, 'vendor', 'zyb-early.js'), 'utf8')), 'the portal\'s Browsing Traffic opens this page');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); fs.rmSync(dpDir, { recursive: true, force: true }); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n);
  process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
