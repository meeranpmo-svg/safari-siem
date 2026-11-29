// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Add Server → "What was found": is the server connected to the SIEM (the same state as Server Availability and Hyper-V Servers,
// asked of the SIEM by name and IP) - connected with the last log and the 24 h count; not connected with what to do (the agent for a
// server); the SIEM not answering is said, never "not connected". The whole Linux add-and-scan flow runs against a stub; every name,
// address and login is SYNTHETIC.   Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node add-server-siem.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
let SIEM = 'receiving'; const asked = [];
(async () => {
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    const body = (fn) => { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => fn(b ? JSON.parse(b) : {})); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, { user: 'syed.syn', role: 'admin' });
    const D = '/api/itam/discovery';
    if (u.pathname === D + '/scopes' && req.method === 'GET') return json(200, { scopes: [], sites: ['Riyadh HQ (SYN)'] });
    if (u.pathname === D + '/credentials' && req.method === 'POST') return body(() => json(200, { credential: { id: 'cr-1' } }));
    if (u.pathname === D + '/scopes' && req.method === 'POST') return body(() => json(200, { scope: { id: 'sc-1', status: 'active' } }));
    if (/^\/api\/itam\/discovery\/scopes\/sc-1\/(checklist|enable)$/.test(u.pathname)) return body(() => json(200, { scope: { id: 'sc-1', status: 'active' } }));
    if (u.pathname === D + '/scopes/sc-1/run') return body(() => json(200, { run: { id: 'run-1' } }));
    if (u.pathname === D + '/runs/run-1') return json(200, { run: { status: 'finished', progress: { hosts_done: 1, hosts_total: 1 } } });
    if (u.pathname === D + '/trust') return json(200, { items: [] });
    if (u.pathname === D + '/results') return json(200, { devices: [{ id: 'dv-1', ip: '10.0.9.21' }] });
    if (u.pathname === D + '/results/dv-1') return json(200, { device: { id: 'dv-1', ip: '10.0.9.21', hostname: 'app-syn-21', type: 'server', os: 'Red Hat Enterprise Linux 9', status: 'new', methods_seen: ['ping', 'ssh'], extra: {} } });
    if (u.pathname === '/api/soc/netops/siem-presence' && req.method === 'POST') return body((b) => { asked.push(b);
      if (SIEM === 'down') return json(502, { error: 'down (synthetic)' });
      const r = SIEM === 'receiving' ? { state: 'receiving', last_log: Date.now() - 3 * 60000, events_24h: 2400, source: { id: 'linux-app-syn-21' } } : { state: 'none', why: 'no log from this server in 30 days and no log source set up for it <b>x</b>' };
      json(200, { servers: b.servers.map((x) => Object.assign({ name: x.name, ip: x.ip }, r)) }); });
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/add-server.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const run = async () => {
    const p = await browser.newPage({ viewport: { width: 1400, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message));
    await p.goto(base); await p.waitForFunction(() => /Riyadh HQ/.test(document.getElementById('site').innerHTML));
    await p.selectOption('#dtype', 'server'); await p.fill('#ip', '10.0.9.21'); await p.fill('#nm', 'app-syn-21'); await p.selectOption('#site', 'Riyadh HQ (SYN)');
    await p.fill('#su', 'zyb-ro'); await p.fill('#sp', 'Synthetic-Pw-1'); await p.check('#fw'); await p.fill('#soc', 'SOC SYN'); await p.fill('#socd', '2026-11-29'); await p.fill('#appr', 'Approver SYN');
    await p.click('#go'); await p.waitForSelector('#res:not([hidden]) #siemst', { timeout: 20000 });
    await p.waitForFunction(() => !/checking/.test(document.getElementById('siemst').textContent), null, { timeout: 10000 }).catch(() => null);
    return p;
  };
  try {
    let p = await run(); let t = await p.textContent('#siemst');
    ok(/● Connected/.test(t) && /last log 3 min ago · 2,400 in 24 h/.test(t), 'connected: the last log and the 24 h count: ' + t);
    ok(asked.length === 1 && asked[0].servers.length === 1 && asked[0].servers[0].ip === '10.0.9.21' && asked[0].servers[0].name === 'app-syn-21', 'asked by name and IP: ' + JSON.stringify(asked[0]));
    ok(/SIEM/.test(await p.textContent('#found .kv')), 'a SIEM row in What was found'); await p.close();
    SIEM = 'none'; p = await run(); t = await p.textContent('#siemst');
    ok(/● Not connected/.test(t) && (await p.$eval('#siemst a', (a) => a.getAttribute('href'))) === 'agents.html' && !(await p.$('#siemst b')), 'not connected: what to do (the agent), the reason escaped: ' + t); await p.close();
    SIEM = 'down'; p = await run(); t = await p.textContent('#siemst');
    ok(/\? Unknown/.test(t) && !/Not connected/.test(t), 'the SIEM not answering: unknown, never "not connected": ' + t); await p.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' add-server-siem checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
