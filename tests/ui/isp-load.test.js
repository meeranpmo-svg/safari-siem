// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// ISP Load & SD-WAN Usage (isp-load.html) on a STUBBED API with SYNTHETIC data in the engine's shape (engine/netops/isp-load.js):
// the tiles, one card per ISP link (gauge, p95 bullet, throughput series, forecast, SLA, top apps), the AI insights strip, the
// applications view (treemap, list, app x link matrix, detail), users as a viewer (counts + why) and as an operator (names, unusual,
// detail), not connected / not installed states that say what to connect, a hostile name staying text, the link filter (click and
// ?link=), and no page error.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node isp-load.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const HOSTILE = '<img src=x onerror=window.__ispx=1>';
const NOW = Date.now(), MB = 1048576, B15 = 900000, FROM = NOW - 24 * 3600000;
const st = (cur, avg, peak, p95) => ({ current: cur, avg, peak, p95, n: 96 });
const ser = (f) => Array.from({ length: 96 }, (_, i) => f(i));
function link(o) {
  return Object.assign({ fortigate: 'FGT-SYN-01', member: true, zone: 'virtual-wan-link', cost: 0, status: 'enable', state: 'up', basis: 'poll', basis_text: 'measured: the interface counters of the network poller', util_of: 'contract',
    contract: { down_mbps: 100, up_mbps: 20 }, util: { in: st(95, 45.7, 95, 95), out: st(25, 25, 25, 25) }, mbps: { in: st(95, 45.7, 95, 95), out: st(5, 5, 5, 5) },
    series: { from: FROM, bucket_ms: B15, in_mbps: ser((i) => (i >= 86 ? 95 : 40 + (i % 3))), out_mbps: ser(() => 5), util_in: ser((i) => (i >= 86 ? 95 : 40)), util_out: ser(() => 25) },
    sla: { health_checks: [{ health_check: 'hc-syn', state: 'up', latency_ms: 20, jitter_ms: 2, loss_pct: 0, targets: [], met: true }], latency_ms: 20, jitter_ms: 2, loss_pct: 0, out_of_sla: false, read: true },
    bytes: 10000 * MB, bytes_in: 9000 * MB, bytes_out: 1000 * MB, share_pct: 99.5, sessions: 5000, users: 6, top_apps: [{ app: 'YouTube', bytes: 6000 * MB, share_pct: 60 }, { app: 'Teams' + HOSTILE, bytes: 2000 * MB, share_pct: 20 }],
    down_events: 0, down_seen: false, flags: ['saturated', 'imbalance'], forecast: { ok: true, days: 14, cross_in_days: 6, text: 'reaches 90 % in about 6 days (+2 %/day over 14 days, p = 0.0001)', method: 'Theil-Sen slope of the daily peak-hour utilisation' } }, o);
}
function links() {
  const w1 = link({ id: 'FGT-SYN-01/wan1', interface: 'wan1', isp_name: 'ISP-SYN fibre' + HOSTILE });
  const w2 = link({ id: 'FGT-SYN-01/wan2', interface: 'wan2', isp_name: 'ISP-SYN LTE', basis: 'logs', basis_text: 'approximate: bytes of the logged sessions per bucket', contract: { down_mbps: 50, up_mbps: 10 },
    util: { in: st(2, 2, 2, 2), out: st(0, 0, 0, 0) }, mbps: { in: st(1, 1, 1, 1), out: st(0, 0, 0, 0) }, series: { from: FROM, bucket_ms: B15, in_mbps: ser(() => 1), out_mbps: ser(() => 0), util_in: ser(() => 2), util_out: ser(() => 0) },
    sla: { health_checks: [{ health_check: 'hc-syn', state: 'up', latency_ms: 250, jitter_ms: 5, loss_pct: 0, targets: [{ id: 1, met: false, why: ['latency 250 ms > 150'] }], met: false }], latency_ms: 250, jitter_ms: 5, loss_pct: 0, out_of_sla: true, read: true },
    bytes: 50 * MB, share_pct: 0.5, sessions: 300, users: 2, top_apps: [], flags: ['out-of-sla', 'failover-seen', 'imbalance'], forecast: { ok: false, days: 4, need: 6, text: 'needs 6 more days of history (4 of 10)', method: 'Theil-Sen' } });
  return { configured: true, hours: 24, from: FROM, to: NOW, role: 'viewer', settings: { busy_pct: 80, forecast_pct: 90, forecast_days: 30, imbalance_share_pct: 85, idle_share_pct: 5, min_imbalance_mb: 500 },
    sources: { log_store: true, traffic_logs: true, sdwan_fields: true, polled: true, health_checks: true, sdwan_read: true, contracts: 2 }, connect: [],
    kpis: { fortigates: 1, links: 2, up: 2, down: 0, unknown: 0, out_of_sla: 1, saturated: 1, imbalanced: 1, failover_seen: 1, forecasts: 1, judged: 2, busiest: { id: 'FGT-SYN-01/wan1', name: 'ISP-SYN fibre', fortigate: 'FGT-SYN-01', pct: 95, of: 'contract' }, users: 7, users_online: 3 },
    links: [w1, w2], imbalance: {}, findings: [
      { kind: 'saturated', severity: 'high', link: w1.id, title: 'ISP-SYN fibre (FGT-SYN-01/wan1) at 95 % (95th percentile) of its contracted bandwidth', evidence: { p95_in_pct: 95, busy_pct: 80 }, page: 'sdwan-steering.html', advisory: true },
      { kind: 'forecast', severity: 'high', link: w1.id, title: 'ISP-SYN fibre reaches 90 % in about 6 days', evidence: { slope_pct_per_day: 2, days: 14 }, method: 'Theil-Sen slope with a Mann-Kendall test', page: 'sdwan-steering.html', advisory: true },
      { kind: 'app-mix', severity: 'low', link: w1.id, title: 'FGT-SYN-01/wan1: YouTube is 75 % of the link in the last 24 h against 14.3 % over its 7-day baseline', evidence: { share_pct: 75, baseline_pct: 14.3 }, window: 'last 24 h against the 7 days before', page: 'sdwan-steering.html', advisory: true }],
    ml: { anomalies: [], mix: [] }, steering: 'sdwan-steering.html' };
}
const APPS = { configured: true, hours: 24, apps: [{ app: 'YouTube', category: 'Video/Audio', risk: 'elevated', bytes: 6010 * MB, sessions: 909, users: 5, links: [{ link: 'FGT-SYN-01/wan1', bytes: 6000 * MB }, { link: 'FGT-SYN-01/wan2', bytes: 10 * MB }], trend: { series: ser((i) => i * MB), bucket_ms: B15, previous_bytes: 3000 * MB, change_pct: 100.3 } },
  { app: 'Teams' + HOSTILE, category: 'Collaboration', risk: 'low', bytes: 2000 * MB, sessions: 400, users: 4, links: [{ link: 'FGT-SYN-01/wan1', bytes: 2000 * MB }], trend: { series: ser(() => MB), bucket_ms: B15, previous_bytes: 0, change_pct: null } }],
  per_link: [{ link: 'FGT-SYN-01/wan1', app: 'YouTube', bytes: 6000 * MB }, { link: 'FGT-SYN-01/wan2', app: 'YouTube', bytes: 10 * MB }, { link: 'FGT-SYN-01/wan1', app: 'Teams' + HOSTILE, bytes: 2000 * MB }], links: ['FGT-SYN-01/wan1', 'FGT-SYN-01/wan2'], note: 'synthetic' };
const UCOUNT = [{ link: 'FGT-SYN-01/wan1', isp_name: 'ISP-SYN fibre', users: 6, distribution: { under_100mb: 2, mb100_to_1gb: 2, gb1_to_10gb: 1, over_10gb: 1 }, no_identity: { bytes: 1000 * MB, share_pct: 10, ips: 4 } }];
const NOTE = 'Behavioural indicators, not proof: synthetic.';
const UV = { configured: true, named: false, links: UCOUNT, top: { hidden: true, why: 'Who uses each link is personal data (PDPL): operators and administrators see names.' }, note: NOTE };
const UO = { configured: true, named: true, links: UCOUNT, note: NOTE, top: { 'FGT-SYN-01/wan1': [{ who: 'user.syn', bytes: 5100 * MB, upload: 100 * MB, download: 5000 * MB, sessions: 800, top_apps: [{ app: 'YouTube', bytes: 4000 * MB }], unusual: { z: 8.1, why: '900 MB in the last hour against 20 MB' } }, { who: 'nora' + HOSTILE, bytes: 10 * MB, upload: MB, download: 9 * MB, sessions: 20, top_apps: [], unusual: null }] },
  unusual: { rows: [] } };
const ONE = Object.assign({}, UO, { user: { who: 'user.syn', links: [{ link: 'FGT-SYN-01/wan1', upload: 100 * MB, download: 5000 * MB, bytes: 5100 * MB, sessions: 800 }], apps: [{ link: 'FGT-SYN-01/wan1', app: 'YouTube', bytes: 4000 * MB }], series: ser((i) => i), bucket_ms: B15, unusual: null } });
const hist = (m) => { const buckets = Array.from({ length: 24 }, (_, i) => new Date(NOW - (23 - i) * 3600000).toISOString()); return { days: 1, step: 'hour', buckets, samples: buckets.map(() => 1), series: { 'FGT-SYN-01/wan1': buckets.map((_, i) => (m === 'latency_ms' ? 20 + (i % 4) : 1)) }, labels: {}, bad_when: {}, total_samples: 24 }; };
const NC = { configured: false, hours: 24, role: 'viewer', settings: { busy_pct: 80, forecast_pct: 90, forecast_days: 30 }, sources: {}, links: [], findings: [], kpis: { links: 0, users: null, users_online: null },
  connect: [{ what: 'traffic logs', text: 'No FortiGate traffic log in 7 days. Send the FortiGate traffic logs ... "Log Allowed Traffic: All Sessions" ...' }, { what: 'sd-wan read', text: 'Read the SD-WAN configuration with the FortiGate\'s read key (SD-WAN steering → Read now).' }, { what: 'polling', text: 'Poll the FortiGate (Integration Hub → Fortinet FortiGate on the LAN).' }] };
let MODE = 'live', ROLE = 'viewer'; const seen = [];
(async () => {
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json' || u.pathname === '/auth/whoami') return json(200, { user: 'net.syn', role: ROLE });
    if (u.pathname.startsWith('/api/soc/netops/isp-load/')) {
      seen.push(u.pathname + u.search); const p = u.pathname.slice('/api/soc/netops/isp-load'.length);
      if (MODE === 'none') return json(404, { error: 'not found' });
      if (p === '/links') return json(200, MODE === 'nc' ? NC : Object.assign(links(), { role: ROLE }));
      if (p === '/apps') return json(200, MODE === 'nc' ? { configured: false, connect: NC.connect } : APPS);
      if (p === '/users') { if (u.searchParams.get('user')) return ROLE === 'operator' ? json(200, ONE) : json(403, { error: 'one user\'s traffic is for operators' }); return json(200, MODE === 'nc' ? { configured: false, connect: NC.connect } : ROLE === 'operator' ? UO : UV); }
      if (p === '/history') return json(200, hist(u.searchParams.get('metric')));
      return json(404, { error: 'not in this test' });
    }
    if (u.pathname.startsWith('/api/') || u.pathname.startsWith('/auth/')) return json(404, { error: 'not in this test' });
    const f = path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/isp-load.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  try {
    const p = await browser.newPage({ viewport: { width: 1440, height: 1100 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => { errs.push('dialog: ' + d.message()); d.dismiss(); });
    const wait = (fn, a) => p.waitForFunction(fn, a, { timeout: 10000 }).then(() => true, () => false);
    // a condition on what the stub server saw (Node side), polled until true or 10 s - no fixed sleep
    const until = async (f) => { const t0 = Date.now(); while (Date.now() - t0 < 10000) { if (f()) return true; await new Promise((r) => setTimeout(r, 50)); } return f(); };
    await p.goto(base);
    ok(await wait(() => document.querySelectorAll('#links .lc').length === 2), 'one card per ISP link');
    ok(await p.evaluate(() => document.title) === 'ISP Load & SD-WAN Usage', 'the title');
    const k = (await p.textContent('#kk')).replace(/\s+/g, ' ');
    ok(/Links up \/ down.*2 \/ 0/.test(k) && /Busiest ISP.*95.*ISP-SYN fibre/.test(k) && /Links out of SLA.*1/.test(k) && /Saturation forecasts.*1/.test(k) && /Users online.*3/.test(k), 'the tiles: ' + k.slice(0, 300));
    const c1 = await p.evaluate(() => { const c = document.querySelector('.lc[data-link="FGT-SYN-01/wan1"]'); return { g: !!c.querySelector('figure[data-zv="gauge"][data-state="read"]'), b: !!c.querySelector('figure[data-zv="bullet"]'), ts: !!c.querySelector('figure[data-zv="timeseries"]'), band: !!c.querySelector('[data-zv-band]'),
      fc: c.querySelector('[data-k="fc"]').textContent, flags: [...c.querySelectorAll('[data-flag]')].map((x) => x.getAttribute('data-flag')), apps: c.querySelector('[data-k="apps"]').textContent, facts: c.querySelector('[data-k="facts"]').textContent, h3: c.querySelector('h3').textContent }; });
    ok(c1.g && c1.b && c1.ts && c1.band, 'the card: gauge, p95 bullet against the busy threshold, throughput series with the usual band');
    ok(/Forecast reaches 90 % in about 6 days/.test(c1.fc) && /Theil-Sen/.test(c1.fc), 'the forecast with its method: ' + c1.fc);
    ok(c1.flags.join() === 'saturated,imbalance' && /YouTube/.test(c1.apps) && /Share of the SD-WAN bytes: 99.5 %/.test(c1.facts) && /6 user\(s\)/.test(c1.facts), 'flags, top apps, share, user count');
    ok(await wait(() => !!document.querySelector('.lc[data-link="FGT-SYN-01/wan1"] [data-k="slat"] figure[data-zv="spark"]')), 'SLA sparklines from the health-check history');
    const c2 = await p.evaluate(() => document.querySelector('.lc[data-link="FGT-SYN-01/wan2"]').textContent);
    ok(/needs 6 more days of history/.test(c2) && /Out of SLA/.test(c2) && /Failover seen/.test(c2), 'too-short forecast history and the SLA / failover flags');
    ok(c1.h3.indexOf('<img') >= 0 && !(await p.$('#links img')) && !(await p.evaluate(() => window.__ispx)), 'a hostile ISP name stays text');
    const ins = (await p.textContent('#isp-ins')).replace(/\s+/g, ' ');
    ok(/95 % \(95th percentile\)/.test(ins) && /reaches 90 % in about 6 days/.test(ins) && /computed from your data/.test(ins), 'AI insights strip: ' + ins.slice(0, 300));
    // applications
    ok(await wait(() => !!document.querySelector('#apps-tm figure[data-zv="treemap"]') && document.querySelectorAll('#apps-list .app-row').length === 2), 'the applications treemap and list');
    const mx = (await p.textContent('#apps-mx')).replace(/\s+/g, ' '); ok(/YouTube/.test(mx) && /ISP-SYN LTE/.test(mx) && /5.9 GB/.test(mx), 'the app × link matrix: ' + mx.slice(0, 200));
    await p.click('#apps-list .app-row[data-app="YouTube"]'); ok(await wait(() => /previous window 2.9 GB/.test((document.getElementById('app-detail') || {}).textContent || '')), 'clicking an app opens its detail');
    // users as a viewer: counts and why
    const uv = (await p.textContent('#users')).replace(/\s+/g, ' ');
    ok(/ISP-SYN fibre/.test(uv) && /10 % of bytes/.test(uv) && /PDPL/.test(uv) && !/user\.syn/.test(uv) && !!(await p.$('#users-why')) && !(await p.$('.user-row')), 'a viewer sees counts and why, no names: ' + uv.slice(0, 200));
    // the link filter: click a card, the apps and users requests carry the link; the bar shows it; clear
    seen.length = 0; await p.click('.lc[data-link="FGT-SYN-01/wan2"] h3');
    ok(await wait(() => document.querySelector('.lc[data-link="FGT-SYN-01/wan2"]').classList.contains('on') && document.getElementById('flt').classList.contains('on')), 'clicking a link card selects it');
    const f2 = encodeURIComponent('FGT-SYN-01/wan2');
    ok(await until(() => seen.some((s) => s.startsWith('/api/soc/netops/isp-load/apps') && s.includes('link=' + f2)) && seen.some((s) => s.startsWith('/api/soc/netops/isp-load/users') && s.includes('link=' + f2))) && seen.some((s) => s.startsWith('/api/soc/netops/isp-load/apps') && s.includes('link=' + f2)) && seen.some((s) => s.startsWith('/api/soc/netops/isp-load/users') && s.includes('link=' + f2)), 'the apps and users are filtered to that link: ' + seen.join(' '));
    ok(await wait(() => /on FGT-SYN-01\/wan2/.test(document.getElementById('appn').textContent)), 'the apps view says which link');
    await p.click('#fltx'); ok(await wait(() => !document.getElementById('flt').classList.contains('on')), 'Show all links clears the filter');
    seen.length = 0; await p.goto(base + '&link=' + encodeURIComponent('FGT-SYN-01/wan1')); await wait(() => document.querySelectorAll('#links .lc').length === 2);
    ok(await until(() => seen.some((s) => s.startsWith('/api/soc/netops/isp-load/apps') && s.includes('link=' + encodeURIComponent('FGT-SYN-01/wan1')))) && seen.some((s) => s.startsWith('/api/soc/netops/isp-load/apps') && s.includes('link=' + encodeURIComponent('FGT-SYN-01/wan1'))) && await p.evaluate(() => document.querySelector('.lc[data-link="FGT-SYN-01/wan1"]').classList.contains('on')), '?link= opens the page filtered to that link');
    // users as an operator: names, unusual flag (indicator, not proof), detail; a hostile name stays text
    ROLE = 'operator'; await p.goto(base);
    ok(await wait(() => document.querySelectorAll('.user-row').length === 2), 'an operator sees names');
    const uo = (await p.textContent('#users')).replace(/\s+/g, ' ');
    ok(/user\.syn/.test(uo) && /an indicator, not proof/.test(uo) && /audit log/.test(uo) && !(await p.$('#users img')), 'names, the unusual flag, the audit note; hostile name text');
    await p.click('.user-row[data-user="user.syn"]'); ok(await wait(() => /this view is audited/.test((document.getElementById('user-detail') || {}).textContent || '')), 'clicking a user opens the detail');
    ok(seen.some((s) => /\/users\?.*user=user\.syn/.test(s)), 'the detail asks for that user');
    ok(await p.evaluate(() => document.getElementById('setb').hidden), 'Settings is for administrators');
    ROLE = 'admin'; await p.goto(base); await wait(() => document.querySelectorAll('#links .lc').length === 2);
    ok(!(await p.evaluate(() => document.getElementById('setb').hidden)), 'an administrator sees Settings');
    await p.click('#setb'); ok(await wait(() => document.querySelectorAll('#set tr[data-fgt]').length === 2), 'the settings table per link');
    ROLE = 'viewer';
    // not connected: what to connect, no zeros
    MODE = 'nc'; await p.goto(base); ok(await wait(() => /What to connect/.test(document.getElementById('con').textContent)), 'not connected: what to connect');
    const nc = await p.evaluate(() => ({ con: document.getElementById('con').textContent, nr: document.querySelectorAll('#kk [data-state="not-read"]').length, kk: document.getElementById('kk').textContent, empty: !!document.querySelector('#links figure[data-state="not-read"]'), ins: document.getElementById('isp-ins').textContent }));
    ok(/All Sessions/.test(nc.con) && /read key/.test(nc.con) && /Poll the FortiGate/.test(nc.con), 'the traffic logs, the SD-WAN read key, polling');
    ok(nc.nr === 5 && !/\b0\b/.test(nc.kk) && nc.empty && /No ISP link is measured yet/.test(nc.ins), 'tiles not read (never 0), the cards say not read, the strip says what is missing');
    MODE = 'none'; await p.goto(base); ok(await wait(() => /not on this SIEM yet - run the update/.test(document.getElementById('kk').textContent)), 'not installed: said');
    MODE = 'live';
    ok(!(await p.evaluate(() => window.__ispx)), 'no markup executed');
    ok(!errs.length, 'no page errors or dialogs: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
