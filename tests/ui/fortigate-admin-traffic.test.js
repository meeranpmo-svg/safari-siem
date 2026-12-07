// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// FortiGate Administration → Users & Traffic, the REAL engines (fmg.js direct poll, fgt-admin.js, fgt-traffic.js) over SYNTHETIC data:
// a fake log store answering the traffic queries (users, applications, SD-WAN links / rules, a hostile user name and application
// name), the standalone FortiGates of backend/siem/tests/fgt-direct-fixtures.js (one with an SD-WAN link out of SLA) and a fake AD
// identity record. Checked: per-user and per-app tables and charts, the SD-WAN traffic charts and the SLA next to the traffic, one
// user's detail, the AD group membership flow (the group chosen from the user's AD record, the existing four-eyes list change, the
// note on group match + AD Management), a viewer sees counts and no names, a hostile user / app name stays text, no page error.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node fortigate-admin-traffic.test.js   (ZYB_UI_DIR=<a page copy> optional)
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(process.env.ZYB_UI_DIR || path.join(__dirname, '../../ui')), SIEM = path.resolve(__dirname, '../../backend/siem');
const FX = require(path.join(SIEM, 'tests/fgt-direct-fixtures'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>', MB = 1048576;
(async () => {
  const now = Date.now();
  const R = {
    ft_src: [{ n: 50000, last: '2026-12-07 07:59:00' }],
    ft_tot: [{ bytes: 6000 * MB, n: 9000, blk: 120, users: 2, noid_ips: 4, noid_n: 600, noid_bytes: 600 * MB, apps: 3, sdw_n: 7000 }],
    ft_series: Array.from({ length: 24 }, (_, k) => ({ k, bytes: (50 + k * 10) * MB, n: 300 })),
    ft_users: [{ who: 'nora.syn', sent: 300 * MB, rcvd: 1700 * MB, n: 3000, blk: 12, apps: 4, ips: ['10.1.20.7'], fws: ['FGT-HQ-SYN'], links: ['wan1'], slots: 48 },
      { who: 'evil' + XSS, sent: 1 * MB, rcvd: 2 * MB, n: 10, blk: 0, apps: 1, ips: ['10.1.20.66'], fws: ['FGT-HQ-SYN'], links: [], slots: 1 }],
    ft_noid: [{ ip: '10.1.30.5', bytes: 300 * MB, n: 500, fw: 'FGT-HQ-SYN' }],
    ft_apps: [{ app: 'YouTube', cat: 'Video/Audio', risk: 'elevated', bytes: 2500 * MB, n: 900, blk: 0, u: 2 }, { app: 'Microsoft.Teams', cat: 'Collaboration', risk: 'low', bytes: 1200 * MB, n: 2000, blk: 0, u: 2 }, { app: 'Tor' + XSS, cat: 'Proxy', risk: 'critical', bytes: 5 * MB, n: 9, blk: 9, u: 1 }],
    ft_apptrend: [{ k: 23, app: 'YouTube', bytes: 400 * MB }, { k: 20, app: 'Microsoft.Teams', bytes: 100 * MB }],
    ft_links: [{ fw: 'FGT-HQ-SYN', link: 'wan1', bytes: 4000 * MB, n: 5000, u: 2 }, { fw: 'FGT-HQ-SYN', link: 'wan2', bytes: 300 * MB, n: 1000, u: 1 }],
    ft_rules: [{ fw: 'FGT-HQ-SYN', sdwan_rule: 'Internet-Video', link: 'wan1', bytes: 2500 * MB, n: 900 }],
    ft_linkapps: [{ fw: 'FGT-HQ-SYN', link: 'wan1', app: 'YouTube', bytes: 2500 * MB }],
    ft_linktrend: [{ k: 23, fw: 'FGT-HQ-SYN', link: 'wan1', bytes: 800 * MB }, { k: 22, fw: 'FGT-HQ-SYN', link: 'wan2', bytes: 50 * MB }],
    ft_spikes: [],
    ft_u_who: [{ bytes: 2000 * MB, n: 3000, blk: 12, ips: ['10.1.20.7'], fws: ['FGT-HQ-SYN'], links: ['wan1'], slots: 48 }],
    ft_u_apps: [{ app: 'YouTube', cat: 'Video/Audio', bytes: 1800 * MB, n: 700, blk: 0 }],
    ft_u_series: [{ k: 23, bytes: 900 * MB }],
    ft_u_sites: [{ site: 'proxy-syn.example', n: 4, blk: 0, cat: 'Proxy Avoidance', risky_ok: 4 }],
  };
  const W = await FX.setup({ now: () => now });
  W.deps.ch = { query: async (sql) => { const m = /^\/\*q:(\w+)\*\//.exec(sql); return JSON.parse(JSON.stringify((m && R[m[1]]) || [])); } };
  W.deps.identity = { lookup: (u) => (String(u).toLowerCase() === 'nora.syn' ? { sam: 'nora.syn', name: 'Nora (synthetic)', dn: 'CN=Nora Syn,OU=Staff,DC=corp,DC=syn', member_of: ['CN=Social-Media-Users,OU=Groups,DC=corp,DC=syn', 'CN=Claims-Team,OU=Groups,DC=corp,DC=syn'] } : null) };
  W.config.fortimanager.access_lists = [{ id: 'inet-blocked', kind: 'usergroup', adom: 'standalone', target: 'Internet-Blocked', label: 'Internet-Blocked', ldap_server: 'AD-SYN' }];
  W.config.secrets.fortimanager.direct_write = { 'FGT-HQ-SYN': 'write-hq-syn' };
  let WHO = { user: 'omar.syn', role: 'operator' };
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname.startsWith('/api/soc/')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', async () => {
      const r = await W.api.call(req.method, u.pathname + u.search, { role: WHO.role, user: WHO.user, body: b ? JSON.parse(b) : undefined, query: Object.fromEntries(u.searchParams) }); json(r.status, r.body); }); return; }
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/fortigate-admin.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1600, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); await p.goto(base); await p.waitForSelector('#utc:not([hidden]) #utk .t', { timeout: 15000 }); await p.waitForTimeout(200); return p; };
  const flash = (p, re) => p.waitForFunction((s) => new RegExp(s).test(document.getElementById('err').textContent), re.source, { timeout: 10000 }).then(() => true, () => false);
  try {
    let p = await open();
    const kp = await p.textContent('#utk'); ok(/5\.9 GB/.test(kp) && /10%/.test(kp), 'KPIs: traffic and without identity: ' + kp.replace(/\s+/g, ' ').slice(0, 200));
    // per user: chart and table
    ok(await p.$$eval('#utusers svg[data-utchart="users by bandwidth"] rect.bar', (L) => L.length) === 2, 'users bar chart drawn');
    ok((await p.$$eval('#utusers [data-utuser]', (L) => L.map((b) => b.textContent))).join('|') === 'nora.syn|evil' + XSS, 'users table, hostile name as text');
    // per app: chart, table with category and risk, the trend
    ok(await p.$$eval('svg[data-utchart="applications by bandwidth"] rect.bar', (L) => L.length) === 3 && await p.$$eval('svg[data-utchart="applications trend"] polyline.ln', (L) => L.length) === 3, 'application charts drawn');
    ok(/YouTubeVideo\/AudioelevatedMB|YouTube.*Video\/Audio.*elevated/.test(await p.textContent('#ut')), 'application table with category and risk');
    // SD-WAN: per link chart and trend, the rule, the SLA next to the traffic
    ok(await p.$$eval('svg[data-utchart="traffic per SD-WAN link"] rect.bar', (L) => L.length) === 2 && await p.$$eval('svg[data-utchart="SD-WAN link trend"] polyline.ln', (L) => L.length) === 2, 'SD-WAN charts drawn');
    const sd = await p.textContent('#utsd'); ok(/Internet-Video/.test(sd) && (await p.getAttribute('#utsd a', 'href')) === 'sdwan.html', 'per SD-WAN rule; links the SD-WAN page');
    const slaT = (await p.$eval('#utsla', (t) => t.innerText)).replace(/\s+/g, ' ');
    ok(/hc-internet wan1 up 20 ms · 2 ms · 0% 3\.9 GB - YouTube/.test(slaT) && /wan2 out of SLA .* 300 MB/.test(slaT), 'SLA rows next to the traffic: ' + slaT.slice(0, 300));
    ok(/FSSO/.test(await p.textContent('#ut')), 'traffic without identity explained');
    ok(!(await p.evaluate(() => window.PWN)) && !(await p.$('#utc img')), 'hostile user / app names stay text');
    // one user's detail, then the AD group membership flow
    await p.click('#utusers [data-utuser="nora.syn"]'); await p.waitForSelector('#utdet');
    ok(/proxy-syn\.example/.test(await p.textContent('#utdet')) && !!(await p.$('#utdet svg[data-utchart="user trend"]')), 'the user\'s sites, apps and trend');
    await p.click('#utgb'); await p.waitForSelector('#utgg');
    ok((await p.$$eval('#utgg option', (L) => L.map((o) => o.textContent))).join() === 'Social-Media-Users,Claims-Team' && !(await p.$('#utgrp input#utgg')), 'the group is chosen from the user\'s AD record - no DN box');
    ok(/Active Directory GROUPS/.test(await p.textContent('#utgrp')) && (await p.getAttribute('#utgrp a', 'href')) === 'ad-manage.html', 'group match explained, AD Management offered for one person');
    await p.fill('#utgr', 'social media blocked for this group (synthetic)'); await p.click('#utgp');
    ok(await flash(p, /FGCH-\d+ recorded/), 'the four-eyes list change recorded');
    const ch = W.deps.fmgApi.changes()[0]; ok(ch && ch.type === 'access-list' && ch.value === 'CN=Social-Media-Users,OU=Groups,DC=corp,DC=syn' && ch.proposed_by === 'omar.syn' && ch.status === 'proposed', 'the existing list change, the DN from AD');
    ok(W.api.audits.some((a) => a.action === 'netops.fortigate_traffic.group_change.propose') && W.api.audits.some((a) => a.action === 'netops.fortigate_traffic.view'), 'the change and the named view audited');
    await p.close();
    // a viewer: counts, no names, no controls
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open();
    const t = await p.textContent('#utc'); ok(!/nora\.syn/.test(t) && /names are shown to operators/i.test(t) && !(await p.$('#utc [data-utuser]')), 'viewer: counts and no names');
    await p.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); W.done(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' fortigate-admin-traffic checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
