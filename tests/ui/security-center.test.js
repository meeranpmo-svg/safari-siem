// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// security-center.html with a stubbed SIEM (SYNTHETIC answers in the shapes of /soc/overview, /histogram + /top, /itam/falcon (the REAL
// Falcon analysis over synthetic hosts and alerts),
// /m365/security, /netops/rogue and /sources): the threat level with its reasons, the KPI row with each figure linking to its page,
// blocked and detected events by source / kind / host, act-now alerts, CrowdStrike Falcon (hosts, open / not-blocked alerts, contained,
// sensor issues, without a sensor - every figure and alert row opens crowdstrike.html filtered), Secure Score and
// MFA, rogue devices, silent sources; every KPI, row and bar links to the filtered page (alert queue by severity / id, hunt by query); one source failing shows its own message while the rest render; with nothing connected the
// cards say what to connect; a viewer (refused raw-event counts) still sees the rest; hostile text stays text; menu, installer,
// portal redirect.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node security-center.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), FM = require(path.resolve(__dirname, '../../backend/itam/engine/falcon-manager'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror="window.__xss=1">';
const NOW = Date.now(), H = 3600000;
let MODE = 'full', WHO = { user: 'nora.syn', role: 'analyst' };
const D32 = (k) => String(k).padStart(32, 'e'), host = (k, o) => Object.assign({ device_id: D32(k), hostname: 'PC-SYN-' + k, platform_name: 'Windows', product_type_desc: 'Workstation', agent_version: '7.18.1.0', last_seen: new Date(NOW - H).toISOString(), status: 'normal', device_policies: {} }, o || {});
function falcon(on) { const snap = { at: new Date(NOW).toISOString(), hosts: [host(1), host(2, { status: 'contained' }), host(3, { last_seen: new Date(NOW - 10 * 24 * H).toISOString() })],
    alerts: [{ composite_id: 'syn:ind:' + D32(1) + ':x1', display_name: 'Credential dumping ' + XSS, severity: 95, severity_name: 'Critical', status: 'new', tactic: 'Credential Access', device: { device_id: D32(1), hostname: 'PC-SYN-1' }, pattern_disposition_description: 'Detection, standard detection.', created_timestamp: new Date(NOW - 2 * H).toISOString() }], prevention: [], sensorUpdate: [] };
  const v = FM.analyse({ snap: on ? snap : null, assets: [{ id: 'a', name: 'NOSENSOR-SYN', type: 'laptop', status: 'in_use' }], now: NOW, role: 'viewer', conn: on ? {} : null });
  v.connection = on ? { cloud: 'eu-1', label: 'Falcon (synthetic)', action_login: false } : null; v.clouds = Object.keys(FM.CLOUDS); v.action_names = FM.ACTIONS; v.actions = []; v.ai = { enabled: false, reason: 'off' }; return v; }
const A = {
  '/api/soc/soc/overview': () => ({ open: { total: 9, by_severity: [1, 2, 3, 2, 1], unassigned: 4, new_24h: 5 }, act_now: [{ id: 'ALR-1', rule_name: 'Beacon to C2 ' + XSS, priority: 92, severity: 4, entities: ['pc-9', '198.51.100.9'] }],
    top_entities: [{ key: 'pc-9', count: 4 }, { key: 'dave.syn', count: 2 }], tactics: [{ key: 'Command and Control', count: 3 }], sources: [{ key: 'fortigate', count: 5 }, { key: 'windows', count: 4 }] }),
  '/api/soc/histogram': () => ({ buckets: Array.from({ length: 24 }, (_, i) => ({ t: NOW - (24 - i) * H, n: i % 6 })), step_ms: H }),
  '/api/soc/top': (b) => ({ values: b.field === 'src_type' ? [{ v: 'fortigate', n: 40 }, { v: 'edr-cef', n: 13 }] : b.field === 'action' ? [{ v: 'blocked', n: 41 }, { v: 'ips-detection', n: 9 }, { v: 'av-detection', n: 3 }] : [{ v: '10.0.5.77', n: 12 }] }),
  '/api/itam/falcon': () => falcon(true),
  '/api/soc/m365/security': () => ({ configured: true, score: { current: 61.5, max: 100, pct: 62 }, mfa: { users: 400, registered: 380, pct: 95, not_registered: 20 }, actions: [{ title: '20 user(s) without MFA' }], coverage: [{ label: 'Risky users', ok: false, perm: 'IdentityRiskyUser.Read.All' }] }),
  '/api/soc/netops/rogue': () => ({ kpis: { devices: 140, rogue: 2, suspicious: 5, trusted: 120, unverified: 13, guest: 0, expired_guests: 0, unmanaged_ports: 1 } }),
  '/api/soc/netops/avail': () => ({ items: [{ name: 'SRV-SYN-01', siem: { state: 'receiving' } }, { name: 'SRV-SYN-02', siem: { state: 'silent' } }, { name: 'SRV-SYN-03 <img src=x onerror=window.PWN=1>', siem: { state: 'none' } }] }),
  '/api/soc/fortimanager/fleet': () => ({ devices: [{ name: 'FGT-SYN-01', ip: '10.20.0.1' }, { name: 'FGT-SYN-02', ip: '10.20.0.2' }] }),
  '/api/soc/netops/h3c': () => ({ switches: [{ id: 'sw1', name: 'SW-SYN-01', ip: '10.30.0.1' }] }),
  '/api/soc/netops/siem-presence': (b) => ({ servers: b.servers.map((x) => Object.assign({ name: x.name, ip: x.ip }, x.name === 'FGT-SYN-01' || x.name === 'SW-SYN-01' ? { state: 'receiving' } : { state: 'none' })) }),
  '/api/soc/sources': () => ({ sources: [{ src_id: 'fw-hq', src_type: 'fortigate', status: 'ok' }, { src_id: 'dc01', src_type: 'windows', status: 'ok' }, { src_id: 'falcon-connector', src_type: 'crowdstrike-falcon', status: 'silent', last_seen: NOW - 5 * H }] }),
};
(async () => {
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname.startsWith('/api/')) {
      let b = ''; req.on('data', (c) => { b += c; }); req.on('end', () => {
        const body = b ? JSON.parse(b) : {};
        if (MODE === 'none') { if (u.pathname === '/api/soc/m365/security') return json(200, { configured: false, note: 'Microsoft 365 is not connected to the SIEM - connect it in Connections & Setup.' }); if (u.pathname === '/api/itam/falcon') return json(200, falcon(false)); if (u.pathname === '/api/soc/netops/rogue') return json(200, { kpis: { devices: 0, rogue: 0, suspicious: 0, trusted: 0 } }); if (u.pathname === '/api/soc/sources') return json(200, { sources: [] }); if (/histogram/.test(u.pathname)) return json(200, { buckets: [], step_ms: H }); if (/top/.test(u.pathname)) return json(200, { values: [] }); if (/overview/.test(u.pathname)) return json(200, { open: { total: 0, by_severity: [0, 0, 0, 0, 0], new_24h: 0 }, act_now: [], top_entities: [], tactics: [], sources: [] }); }
        if (MODE === 'falcondown' && u.pathname === '/api/itam/falcon') return json(500, { error: 'internal error' });
        if (WHO.role === 'viewer' && /\/api\/soc\/(histogram|top)$/.test(u.pathname)) return json(403, { error: 'requires role analyst' });
        const f = A[u.pathname]; return f ? json(200, f(body)) : json(404, { error: 'not found' });
      }); return;
    }
    const f = path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/security-center.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  const wait = (p, fn, arg) => p.waitForFunction(fn, arg, { timeout: 15000 }).then(() => true, () => false);
  const T = (p, id) => p.textContent('#' + id);
  try {
    const p = await browser.newPage({ viewport: { width: 1500, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message));
    await p.goto(url); ok(await wait(p, () => /Updated/.test(document.getElementById('up').textContent)), 'every card read');
    const LV = await T(p, 'lvl'); ok(/critical/i.test(LV.slice(0, 10)) && /1 critical alert\(s\) open/.test(await T(p, 'lvl')) && /1 high \/ critical CrowdStrike alert\(s\) detected but NOT blocked/.test(await T(p, 'lvl')) && /1 endpoint\(s\) network-contained/.test(await T(p, 'lvl')) && /2 rogue device/.test(await T(p, 'lvl')) && /1 log source\(s\) silent/.test(await T(p, 'lvl')), 'threat level with every reason: ' + LV);
    const K = await T(p, 'kpis');
    ok(/9\s*open alerts/.test(K) && /60\s*blocked \/ detected 24 h/.test(K.replace(/,/g, '')) && /1\s*endpoints without Falcon/.test(K) && /62%\s*Secure Score/.test(K) && /20\s*users without MFA/.test(K) && /2\s*rogue devices/.test(K) && /1\s*silent log sources/.test(K), 'KPI row from every source: ' + K.replace(/\s+/g, ' '));
    ok(await p.$eval('.kpi[href="rogue-detection.html"]', (a) => !!a) && await p.$eval('.kpi[href="m365-security.html"]', (a) => !!a), 'each figure links to its page');
    ok(/blocked by policy/.test(await T(p, 'blk')) && /IPS detection/.test(await T(p, 'blk')) && /10\.0\.5\.77/.test(await T(p, 'blk')) && await p.$('#blk svg.h rect'), 'blocked / detected: chart, source, kind, host');
    const EP = (await p.$eval('#ep', (e) => e.innerText)).replace(/\s+/g, ' ').toLowerCase();
    ok(/3\s*endpoints/.test(EP) && /67%\s*seen in 24 h/.test(EP) && /1\s*open alerts/.test(EP) && /1\s*not blocked/.test(EP) && /1\s*contained/.test(EP) && /1\s*sensor issues/.test(EP) && /1\s*without sensor/.test(EP) && /credential dumping/.test(EP) && !/Kaspersky/i.test(await p.$eval('main', (m) => m.innerText)), 'CrowdStrike Falcon figures, no Kaspersky: ' + EP.slice(0, 200));
    // everything clickable, to the filtered page
    ok(await p.$('.kpi[href="soc-alerts.html?severity=4&status=open"]') && await p.$('.kpi[href="soc-alerts.html?severity=3&status=open"]') && await p.$('.kpi[href="crowdstrike.html#gaps"]'), 'KPIs open the filtered alert queue / Falcon');
    ok(await p.$('#act a.li[href="soc-alerts.html?id=ALR-1&status=all"]') && await p.$('#ent a.bar[href*="soc-alerts.html?q=pc-9"]') && await p.$('#bysrc a.bar[href*="q=fortigate"]') && await p.$('#ent a[href*="Command%20and%20Control"]'), 'act-now rows, entities, tactics and sources open the alert queue');
    ok(await p.$('#blk a.bar[href^="soc-hunt.html?q="][href*="src_type%3Aedr-cef"]') && await p.$('#blk svg a rect') && await p.$('#blk a.bar[href*="host%3A%2210.0.5.77%22"]'), 'blocked bars and the chart open the hunt');
    ok(await p.$('#ep a.fig[href="crowdstrike.html#alerts:not_prevented"]') && await p.$('#ep a.fig[href="crowdstrike.html#hosts:contained"]') && await p.$('#ep a.li[href^="crowdstrike.html#alert="]'), 'Falcon figures and alert rows open crowdstrike.html filtered');
    // the devices and servers sending their own logs: servers, FortiGates, H3C switches - each opens its page; what does not send is named
    ok(await p.waitForFunction(() => /Servers: 1 of 3 sending/.test((document.getElementById('devcov') || {}).innerText || '')).then(() => true, () => false), 'servers in the SIEM: ' + await p.$eval('#devcov', (e) => e.innerText));
    const dc = await p.$eval('#devcov', (e) => e.innerText);
    ok(/SRV-SYN-02 \(stopped\)/.test(dc) && /FortiGates: 1 of 2 sending - FGT-SYN-02/.test(dc) && /H3C switches: 1 of 1 sending/.test(dc), 'FortiGates and switches, what does not send named: ' + dc);
    ok(JSON.stringify(await p.$$eval('#devcov a', (L) => L.map((a) => a.getAttribute('href')))) === JSON.stringify(['server-availability.html', 'fortigate-fleet.html', 'h3c-switches.html']) && !(await p.evaluate(() => window.PWN)), 'each line opens its page; names stay text');
    ok(await p.$('#m365 a.fig[href="m365-security.html"]') && await p.$('#rg a.fig[href="rogue-detection.html"]') && await p.$('#src a.li[href="soc-sources.html"]'), 'M365, rogue and source figures open their pages');
    await Promise.all([p.waitForNavigation(), p.click('#ep a.fig[href="crowdstrike.html#alerts:not_prevented"]')]);
    ok(await wait(p, () => document.getElementById('af') && document.getElementById('af').value === 'not_prevented' && document.querySelectorAll('#tab tbody tr').length === 1), 'the Falcon page opens with the not-blocked alerts');
    await p.goto(url + '#x'); await wait(p, () => /Updated/.test(document.getElementById('up').textContent));
    await Promise.all([p.waitForNavigation(), p.click('#ep a.li')]);
    ok(await wait(p, () => !document.getElementById('drawer').hidden && /Credential dumping/.test(document.getElementById('drawer').textContent)), 'an alert row opens that alert on the Falcon page');
    ok(!(await p.evaluate(() => window.__xss)), 'a hostile alert name stayed text on both pages');
    await p.goto(url); await wait(p, () => /Updated/.test(document.getElementById('up').textContent));
    ok(/62%/.test(await T(p, 'm365')) && /95%/.test(await T(p, 'm365')) && /IdentityRiskyUser\.Read\.All/.test(await T(p, 'm365')), 'Secure Score, MFA and what is not read with its permission');
    ok(/falcon-connector/.test(await T(p, 'src')) && /silent/.test(await T(p, 'src')), 'silent source named');
    ok(/Beacon to C2/.test(await T(p, 'act')) && /Command and Control/.test(await T(p, 'ent')) && /fortigate/.test(await T(p, 'bysrc')), 'act now, entities / tactics, alerts by source');
    ok(!(await p.evaluate(() => window.__xss)), 'hostile text stayed text');
    // one source failing: its own message, the rest render
    MODE = 'falcondown'; await p.click('#refresh'); ok(await wait(p, () => /Could not be read/.test(document.getElementById('ep').textContent) && /internal error/.test(document.getElementById('ep').textContent)), 'a failing source says so');
    ok(/62%/.test(await T(p, 'm365')) && /—\s*endpoints without Falcon/.test(await T(p, 'kpis')), 'the others still render; its KPI reads —');
    // nothing connected
    MODE = 'none'; await p.click('#refresh'); await wait(p, () => /CrowdStrike Falcon is not connected/.test(document.getElementById('ep').textContent));
    ok(await p.$('#ep a.btn[href="crowdstrike.html"]'), 'not connected: a button to connect Falcon');
    ok(/Microsoft 365 is not connected/.test(await T(p, 'm365')) && /No device seen yet/.test(await T(p, 'rg')) && /No log source configured/.test(await T(p, 'src')) && /Nothing blocked or detected in 24 hours/.test(await T(p, 'blk')), 'empty states say what to connect');
    ok(/^\s*normal/i.test(await T(p, 'lvl')), 'nothing open: normal');
    // viewer: raw-event counts refused, the rest shown
    MODE = 'full'; WHO = { user: 'vera.syn', role: 'viewer' }; await p.goto(url); await wait(p, () => /Updated/.test(document.getElementById('up').textContent));
    ok(/analysts and above/.test(await T(p, 'blk')) && /62%/.test(await T(p, 'm365')), 'viewer: blocked counts need analyst, the rest is shown');
    const ph = await browser.newPage({ viewport: { width: 390, height: 900 } }); await ph.goto(url); await wait(ph, () => /Updated/.test(document.getElementById('up').textContent));
    ok(await ph.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), 'phone width: no sideways scroll'); await ph.close();
    const nav = fs.readFileSync(path.join(DASH, 'vendor', 'zyb-nav.js'), 'utf8');
    ok(/"h": "security-center.html"/.test(nav) && / security-center\.html /.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(/security: 'security-center\.html', soc: 'security-center\.html'/.test(fs.readFileSync(path.join(DASH, 'vendor', 'zyb-menu.js'), 'utf8')), 'the portal\'s old "Security Center" and "SOC - Security Center" open this page');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n);
  process.exit(bad ? 1 : 0);
})();
