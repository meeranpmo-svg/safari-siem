// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// H3C Switch Manager (h3c-switches.html) with the REAL engine output (backend/siem engine/netops/h3c.js, through the generated POC
// data of SYNTHETIC switches) behind a stub server: the fleet tiles, insights and cards filter on click; a site filter; a switch's
// front panel with every port; the port drawer with counters and optics; guided troubleshooting (the real troubleshoot()) and a
// fix turned into a change plan with a reason; an uplink cannot be shut down from here; find a device by MAC; an administrator
// approves another person's plan and runs an approved one; the AI answer and a hostile switch name / description stay text; a
// viewer has no read / troubleshoot / find / MAC list; no switch yet says how to add one; POC mode; menu and installer.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node h3c-switches.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), H = require(path.resolve(__dirname, '../../backend/siem/engine/netops/h3c'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>';
const win = {}; new Function('window', fs.readFileSync(path.join(DASH, 'vendor/zyb-poc-h3c.js'), 'utf8'))(win);
const FLEET = win.ZYB_POC[0].data(), VIEW = (id) => win.ZYB_POC[1].data({ pathname: '/api/soc/netops/h3c/switches/' + id });
// Dynamics 365 performance through the real engine (synthetic telemetry)
const { dynPerf } = require('./dynperf-stub'); let DPX = dynPerf();
// Wireless: the REAL engine's apLinks (h3c.js) over the REAL H3C Wireless view (simulated WX controller, synthetic) - AP-03 (down)
// on HQ-CORE-01 GE1/0/10 whose port is down, AP-05 on HQ-FL1-ACC GE1/0/5 (up); WIRE null until set (= no wireless view)
const { wlan } = require('./wlan-stub'); let WIRE = null, WLNONE = null;
async function wireOf() { const W = await wlan(), v = (await W.get('viewer')).body; W.cleanup();
  return require(path.resolve(__dirname, '../../backend/siem/engine/netops/h3c.js')).apLinks(
    [{ id: 'hq-core-01', ports: [{ name: 'GigabitEthernet1/0/10', state: 'down' }] }, { id: 'hq-fl1-acc', ports: [{ name: 'GigabitEthernet1/0/5', state: 'up' }] }],
    [{ id: 'hq-core-01', name: 'HQ-CORE-01', lldp: [{ port: 'GigabitEthernet1/0/10', system: 'AP-03' }] }, { id: 'hq-fl1-acc', name: 'HQ-FL1-ACC', lldp: [{ port: 'GigabitEthernet1/0/5', system: 'ap-05.wlan.example' }] }], v); }
let PARTIAL = false; let WHO = { user: 'nora.syn', role: 'operator' }, posted = [], EMPTY = false, NOPORTS = false, SIEMUP = true; const siemQ = [];
function fleet() { if (EMPTY) return Object.assign({}, FLEET, { switches: [], sites: [], insights: [], kpis: Object.assign({}, FLEET.kpis, { switches: 0, score: null }) });
  const f = JSON.parse(JSON.stringify(FLEET)); f.switches[1].name = XSS;
  // the FortiGate the core connects to (synthetic): attention, CPU high; another not seen by any switch
  f.switches.find((x) => x.id === 'hq-core-01').fortigates = [{ name: 'FGT-SYN-HQ', health: 'attention', port: 'GigabitEthernet1/0/48', short: 'GE1/0/48' }];
  f.fortigates = { poll: { at: new Date().toISOString(), error: 'FGT-SYN-JED: refused the API key (HTTP 401) ' + XSS, stale: false }, summary: { devices: 2, ok: 1, attention: 1, down: 0, linked: 1 },
    items: [{ name: 'FGT-SYN-HQ', site: 'Riyadh HQ', health: 'attention', reached: 'standalone', cpu: 91, mem: 64, tunnels_down: 1, sdwan_down: 0, finding: 'CPU 91 %', links: [{ switch: 'hq-core-01', switch_name: 'HQ-CORE-01', port: 'GigabitEthernet1/0/48', short: 'GE1/0/48' }] },
      { name: 'FGT-SYN-JED', site: 'Jeddah', health: 'ok', reached: 'FortiManager', cpu: 5, mem: 20, tunnels_down: 0, sdwan_down: 0, finding: null, links: [] }] };
  f.insights.push({ severity: 'medium', text: '1 FortiGate(s) these switches connect to need attention: FGT-SYN-HQ (attention - CPU 91 %)', filter: 'fortigate' });
  if (WIRE) { f.wireless = { at: WIRE.at, items: WIRE.items, summary: WIRE.summary }; for (const sw of f.switches) sw.aps = WIRE.by_switch[sw.id] || []; }
  return f; }
function view(id) { const v = VIEW(id); if (WIRE) v.aps = WIRE.by_switch[id] || []; if (id === 'hq-fl1-acc') v.ports[0].description = XSS; if (PARTIAL && id === 'hq-fl2-acc') Object.assign(v, { warning: 'display stp brief: not run in time · display mac-address: the SSH session took longer than 270 s - kept the last good read of 2 view(s) ' + XSS, stale: ['display stp brief', 'display mac-address'], interrupted_at: Date.now(), timings: [{ command: 'display interface brief', ms: 95000, state: 'ok' }, { command: 'display stp brief', ms: 0, state: 'skipped' }] }); if (NOPORTS && id === 'hq-fl2-acc') { v.ports = []; v.no_ports = { code: 'read_failed', text: 'the last read failed: Authentication failed (synthetic) ' + XSS, fix: 'Check the SSH user and password on the switch (local-user ... service-type ssh).' }; } return v; }
// Azure Cloud Servers' summary - SYNTHETIC (fixtures/azure-summary.js); AZV null = not installed (404)
const AZF = require('./fixtures/azure-summary'); let AZV = null;
(async () => {
  const SIDEN = {};
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (req.method === 'GET' && /^\/api\/soc\/(soc\/usecases|web\/browsing)$/.test(u.pathname)) SIDEN[u.pathname] = (SIDEN[u.pathname] || 0) + 1;
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/soc/netops/h3c' && req.method === 'GET') return json(200, fleet());
    if (u.pathname === '/api/soc/netops/h3c-wlan') return WLNONE ? WLNONE.get(WHO.role).then((r) => json(r.status, r.body)) : json(404, { error: 'not found' });
    // the Use Case Library through the real engine and the real rule pack: no switch sends its logs yet (synthetic)
    if (u.pathname === '/api/soc/soc/usecases') { const UCM = require(path.resolve(__dirname, '../../backend/siem/engine/soc/usecases')), RS = require(path.resolve(__dirname, '../../backend/siem/engine/detect/ruleset'));
      return json(200, UCM.buildUseCases({ rules: RS.loadBuiltinRules(), alerts: [{ rule_id: 'SENTRA-SW-002', created: Date.now() - 3600e3, status: 'new' }], sources: [] })); }
    let m = /^\/api\/soc\/netops\/h3c\/switches\/([a-z0-9-]+)\/setup$/.exec(u.pathname); if (m && req.method === 'GET') return WHO.role === 'operator' || WHO.role === 'admin' ? json(200, win.ZYB_POC[2].data({ pathname: u.pathname })) : json(403, { error: 'forbidden' });
    m = /^\/api\/soc\/netops\/h3c\/switches\/([a-z0-9-]+)$/.exec(u.pathname); if (m && req.method === 'GET') return json(200, view(m[1]));
    // does each switch send syslog to the SIEM (synthetic: the core does, FL2 stopped, the rest not)
    if (u.pathname === '/api/soc/netops/siem-presence' && req.method === 'POST') { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const q = JSON.parse(b); siemQ.push(q); if (!SIEMUP) return json(502, { error: 'down' });
      json(200, { servers: q.servers.map((x) => Object.assign({ name: x.name, ip: x.ip }, /^HQ-CORE-01/.test(x.name) ? { state: 'receiving', last_log: Date.now() - 60000, events_24h: 5400 } : /^HQ-FL2-ACC/.test(x.name) ? { state: 'silent', last_log: Date.now() - 26 * 3600000, why: 'no log for 26 h <b>x</b>' } : { state: 'none', why: 'no log from this switch in 30 days' })) }); }); return; }
    // like the SIEM's server: a write that is not marked JSON is refused - a body-less POST (Read now) included
    if (req.method !== 'GET' && u.pathname.startsWith('/api/') && !/^application\/json/.test(req.headers['content-type'] || '')) { res.writeHead(415, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify({ error: 'Content-Type must be application/json' })); }
    if (u.pathname.startsWith('/api/soc/netops/') && req.method === 'POST') { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const body = b ? JSON.parse(b) : {}; posted.push({ url: u.pathname, body });
      if ((m = /\/h3c\/switches\/([a-z0-9-]+)\/troubleshoot$/.exec(u.pathname))) { try { return json(200, H.troubleshoot(view(m[1]), body.kind, body.port)); } catch (e) { return json(e.status || 500, { error: e.message }); } }
      if (/\/port$/.test(u.pathname)) return json(200, { port: body.port, state: 'UP', protocol: 'UP', speed_duplex: '10Gbps-speed mode, full-duplex mode', last_flap: '2 hours', input: { bps: 8e8 }, output: { bps: 3e8 }, in_errors: 0, crc: 41, out_errors: 0, optics: { rx_dbm: -15.2, tx_dbm: -2.1, temp_c: 37 }, hints: ['41 CRC errors: replace the patch lead / cable, clean or replace the SFP', 'RX power -15.2 dBm is too weak (below -14 dBm)'] });
      if (/\/find$/.test(u.pathname)) return json(200, { q: body.q, mac: '0a01-0010-0001', connected_at: { switch: 'hq-fl1-acc', name: 'HQ-FL1-ACC (POC)', port: 'GigabitEthernet1/0/1', short: 'GE1/0/1', vlan: 10, edge: true }, seen: [], verdict: 'connected to HQ-FL1-ACC (POC) port GE1/0/1 (VLAN 10).' });
      if (/\/changes$/.test(u.pathname)) return json(200, { id: 'NCHG-000099', title: 'Shut down (synthetic)', status: 'proposed' });
      if (/\/ask$/.test(u.pathname)) return json(200, { answer: 'GE1/0/33 has a loop: ' + XSS });
      if (/\/execute$/.test(u.pathname)) return json(200, { id: 'NCHG-000039', status: 'validated', validation: { summary: 'port enabled' } });
      return json(200, { ok: true }); }); return; }
    // browsing per FortiGate through the real browsing model (counts, no names) over synthetic web-filter rows
    if (u.pathname === '/api/itam/azure-cloud/summary') return AZV ? json(200, AZV) : json(404, { error: 'not found' });
    if (u.pathname === '/api/soc/netops/dynamics/perf') return DPX.get(WHO.role).then((r) => json(r.status, r.body));
    if (u.pathname === '/api/soc/web/browsing' && !EMPTY) { const BWR = { bw_src: [{ s: 'fortigate', n: 900, last: '2026-11-01 09:59:00' }], bw_tot: [{ n: 1500, blk: 75, users: 40, devices: 44, sites: 300, last5: 9 }],
      bw_risky: [{ cat: 'Proxy Avoidance', site: 'free-proxy.example', blk: 10, ok: 30, u: 3 }], bw_apps: [{ app: 'YouTube', cat: 'Video/Audio', n: 900, blk: 0, bytes: 5e9, u: 40 }, { app: 'BitTorrent ' + XSS, cat: 'P2P', n: 9, blk: 0, bytes: 2e6, u: 1 }],
      bw_devs: [{ dev: 'FGT-SYN-HQ', n: 1200, blk: 60, gap: 30, u: 40, last: '2026-11-01 09:59:58' }, { dev: 'FGT-SYN-JED', n: 200, blk: 10, gap: 0, u: 4, last: '2026-11-01' }, { dev: 'FGT-SYN-X', n: 100, blk: 5, gap: 0, u: 1, last: '2026-11-01' }], bw_users: [{ who: 'nora.syn', n: 1 }] };
      const BWM = require(path.resolve(__dirname, '../../backend/siem/engine/soc/browsing')), ch = { query: async (sql) => (BWR[/^\/\*q:([a-z_0-9]+)\*\//.exec(sql)[1]] || []).map((x) => Object.assign({}, x)) };
      return BWM.model(ch, 'siem', BWM.options({ hours: 24 }, Date.now(), false), false).then((m) => json(200, m)); }
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'down (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/h3c-switches.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async (q, sel) => { const p = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => (d.type() === 'confirm' ? d.accept() : d.accept(/description/i.test(d.message()) ? 'Desk 9 (synthetic)' : /VLAN/i.test(d.message()) ? '20' : 'loop behind the meeting-room wall port (synthetic)')));
    await p.goto(base + (q || '?standalone=1')); await p.waitForSelector(sel || '#fleet:not([hidden])', { timeout: 15000 }); await p.waitForTimeout(300); return p; };
  try {
    let p = await open();
    // SIEM: does each switch send syslog - on each card, a tile
    await p.waitForFunction(() => /\d+ \/ \d+/.test((document.querySelector('#siemt .v') || {}).textContent || ''));
    ok(/SIEM ✓/.test(await p.textContent('#cards [data-sw="hq-core-01"]')) && /SIEM silent/.test(await p.textContent('#cards [data-sw="hq-fl2-acc"]')) && /not in SIEM/.test(await p.textContent('#cards [data-sw="jed-br-acc"]')), 'each card: syslog in the SIEM or not');
    ok(/1 \/ 6/.test(await p.textContent('#siemt')) && /5 not sending syslog/.test(await p.textContent('#siemt')), 'the tile');
    ok(siemQ[0].servers.some((x) => x.ip === '10.20.0.1') && siemQ[0].servers.length === 6, 'asked once for the fleet, by name and IP');
    ok(/no log for 26 h <b>x<\/b>/.test(await p.getAttribute('#cards [data-sw="hq-fl2-acc"] .siemp', 'title')), 'why on hover, escaped');
    // every page (vendor/zyb-errors.js): a write with a JSON body but no Content-Type is sent as JSON - a body-less POST ('{}') included
    const st415 = await p.evaluate(() => new Promise((r) => { const x = new XMLHttpRequest(); x.open('POST', '/api/soc/netops/find'); x.onload = () => r(x.status); x.send('{}'); }));
    ok(st415 !== 415, 'a body-less POST is sent as JSON (got ' + st415 + ')');
    const kp = (await p.$eval('#kp', (x) => x.innerText)).replace(/\s+/g, ' ');
    ok(/Switches 6/.test(kp) && /Not reachable 1/.test(kp) && /Ports with errors 1/.test(kp), 'tiles: ' + kp.slice(0, 160));
    ok((await p.$$('#cards .swc')).length === 6 && (await p.$$('canvas')).length === 2, 'six switch cards and two charts');
    ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(await p.textContent('#cards')), 'a hostile switch name stays text');
    // FortiGates: the card (health, load, the switch port, the poll error as text), the switch card names its firewall, the insight filters
    await p.waitForSelector('#fgts:not([hidden])'); const fg = await p.textContent('#fgts');
    ok(/FGT-SYN-HQ/.test(fg) && /91% \/ 64%/.test(fg) && /1 tunnel\(s\) down/.test(fg) && /HQ-CORE-01 GE1\/0\/48/.test(fg) && /no switch sees it over LLDP/.test(fg) && /refused the API key/.test(fg), 'the FortiGate card');
    ok(/FGT-SYN-HQ on GE1\/0\/48\s*attention/.test(await p.textContent('#cards [data-sw="hq-core-01"]')), 'the switch card names the FortiGate it connects to');
    // browsing through the FortiGates: per firewall, the gap, the switch port it hangs off (opens the switch), the uplink applications
    await p.waitForSelector('#bws:not([hidden])'); const bw = await p.textContent('#bws');
    ok(/1,500 requests · 5% blocked · 40 users · 300 sites/.test(bw) && /30 risky let through/.test(bw) && /FGT-SYN-HQ\s*1,200\s*60\s*30 - a policy gap/.test(bw) && /no switch sees it over LLDP/.test(bw) && /not a polled FortiGate/.test(bw)
      && /Proxy Avoidance - free-proxy\.example \(30\)/.test(bw) && /YouTube 5\.0 GB/.test(bw) && /risky/.test(bw) && !/nora\.syn/.test(bw) && !(await p.evaluate(() => window.__xss)), 'the browsing card: per FortiGate, the gap, the switch port, applications; no name, no markup');
    ok(!!(await p.$('#bws button[data-sw="hq-core-01"]')), 'the FortiGate\'s switch port is a button to the switch');
    // Dynamics 365 speed: one form slow for everyone - the switches are not implicated; counts only, no person, no markup
    await p.waitForSelector('#dps:not([hidden])'); let dp = await p.textContent('#dps');
    ok(/One form is slow for everyone/.test(dp) && /A Dynamics form is slow for everyone - the switches are not implicated/.test(dp) && /p95 form load 1,600 ms \(normally 1,500 ms\) · 1 slow form\(s\) · 1 person\(s\) slower than usual/.test(dp) && !/nora\.syn|omar\.syn|sara\.syn/.test(dp) && !(await p.evaluate(() => window.__xss)), 'Dynamics: one form - not the switches');
    await p.click('#ins li[data-f="fortigate"]'); ok((await p.$$('#cards .swc')).length === 1, 'the FortiGate insight filters to the switch it hangs off'); await p.click('#clr');
    // detections from switch logs: the H3C-reading use cases, none with data yet, how to send the logs
    await p.waitForSelector('#ucs:not([hidden])'); const uct = await p.textContent('#ucs');
    ok(/0 of 7 switch detections have their data · 1 alert\(s\) in 30 days/.test(uct) && /Network loop: MAC address flapping/.test(uct) && /Duplicate IP or ARP spoofing/.test(uct) && /Firewall administrator login failure burst/.test(uct) && /info-center loghost/.test(uct) && /no data - switches not sending/.test(uct), 'detections from switch logs: ' + uct.slice(0, 160));
    await p.click('#ins li[data-f="down"]'); ok((await p.$$('#cards .swc')).length === 1 && /NEOM-SITE-ACC/.test(await p.textContent('#cards')), 'an insight filters the cards');
    await p.click('#clr'); ok((await p.$$('#cards .swc')).length === 6, '✕ show all');
    await p.click('#kp [data-f="errors"]'); ok((await p.$$('#cards .swc')).length === 1, 'a tile filters'); await p.click('#clr');
    await p.selectOption('#fs', 'Riyadh HQ (POC)'); ok((await p.$$('#cards .swc')).length === 4, 'site filter'); await p.click('#clr');
    await p.fill('#fq', '0a01.0010.0001'); await p.click('#fb'); await p.waitForFunction(() => /connected to HQ-FL1-ACC/.test(document.getElementById('fr').textContent));
    ok(posted.some((x) => /\/h3c\/find$/.test(x.url) && x.body.q === '0a01.0010.0001'), 'find a device by MAC');
    await p.click('#fr button[data-sw]'); await p.waitForSelector('#sw:not([hidden])'); await p.waitForSelector('#drawer:not([hidden])');
    ok(/GE1\/0\/1/.test(await p.textContent('#drawer h2')), 'Open goes to the switch and the port');
    ok(!(await p.evaluate(() => window.PWN)), 'a hostile port description stays text'); await p.click('#dx');
    const side0 = JSON.stringify(SIDEN);
    const V2 = VIEW('hq-fl2-acc'); await p.click('#back'); await p.waitForSelector('#fleet:not([hidden])');
    // performance: Back to the fleet redraws the side cards from what was read (kept 5 minutes), it does not read them again
    await p.waitForTimeout(600); ok(JSON.stringify(SIDEN) === side0 && Object.keys(SIDEN).length === 2, 'Back: use cases and browsing not read again (kept 5 minutes): ' + side0 + ' → ' + JSON.stringify(SIDEN));
    await p.click('.swc[data-sw="hq-fl2-acc"]'); await p.waitForSelector('#sw:not([hidden])');
    ok((await p.$$('#panel .pt')).length === V2.ports.length && (await p.$$('#panel .pt.adm')).length >= 1 && (await p.$$('#panel .pt.ul')).length >= 2, 'front panel: every port, shut down and uplinks marked');
    ok(/HQ-FL2-ACC/.test(await p.textContent('#h1')) && /CPU 87%/.test(await p.textContent('#sfind')), 'switch header and findings');
    await p.click('#tsc [data-ts="loop"]'); await p.waitForFunction(() => /Loop signs point at GE1\/0\/33/.test(document.getElementById('tsr').textContent));
    ok(/0a03-00c1-1a2b moved GE1\/0\/12 → GE1\/0\/33/.test(await p.textContent('#tsr')) && (await p.$$('#tsr .cmd')).length >= 3, 'loop troubleshooting: evidence and the next commands');
    await p.click('#tsr [data-fix]'); await p.waitForTimeout(400);
    const pr = posted.find((x) => /\/h3c\/switches\/hq-fl2-acc\/changes$/.test(x.url)); ok(pr && pr.body.action === 'disable' && pr.body.port === 'GigabitEthernet1/0/33' && /wall port/.test(pr.body.reason), 'the fix becomes a change plan with a reason');
    ok(/waiting for a second person/.test(await p.textContent('#err')), 'says who approves next');
    const up = V2.ports.find((x) => x.uplink); await p.click('#panel .pt[data-port="' + up.name + '"]'); await p.waitForSelector('#drawer:not([hidden])');
    ok(await p.$eval('#drawer [data-act="disable"]', (b) => b.disabled) && /uplink/.test(await p.textContent('#drawer')), 'an uplink cannot be shut down from here');
    await p.click('#pdb'); await p.waitForFunction(() => /RX -15.2 dBm/.test(document.getElementById('pd').textContent));
    ok(/41 CRC/.test(await p.textContent('#pd')), 'port counters and optics with what they mean');
    await p.click('#drawer [data-act="description"]'); await p.waitForTimeout(300);
    ok(posted.some((x) => /\/changes$/.test(x.url) && x.body.action === 'description' && x.body.description === 'Desk 9 (synthetic)'), 'a description change from the drawer'); await p.click('#dx');
    await p.click('#tabs [data-tab="macs"]'); ok((await p.$$('#tab tbody tr')).length > 5, 'MAC table for an operator');
    await p.fill('#q', 'why is the CPU high?'); await p.click('#askb'); await p.waitForFunction(() => /has a loop/.test(document.getElementById('ans').textContent));
    ok(posted.some((x) => /\/netops\/ask$/.test(x.url) && /hq-fl2-acc/.test(x.body.question)) && !(await p.evaluate(() => window.PWN)), 'the AI is asked about this switch and its answer stays text');
    ok(!(await p.$('#tab [data-dec]')), 'an operator does not approve'); await p.close();
    WHO = { user: 'syed.syn', role: 'admin' }; p = await open('?standalone=1#hq-fl2-acc', '#sw:not([hidden])');
    ok(await p.waitForFunction(() => /SIEM silent/.test(document.getElementById('h1').textContent)).then(() => true, () => false), 'a switch opened from a link: its SIEM state in the header');
    await p.click('#tabs [data-tab="plans"]'); await p.click('#tab [data-dec="approved"]'); await p.waitForTimeout(300);
    ok(posted.some((x) => x.url === '/api/soc/netops/changes/NCHG-000041/decide' && x.body.decision === 'approved'), 'an administrator approves another person\'s plan'); await p.close();
    // the set-up commands: for this switch's Comware, the platform address filled in, passwords as placeholders; both versions when not read yet
    p = await open('?standalone=1#hq-core-01', '#sw:not([hidden])'); await p.click('#tabs [data-tab="setup"]'); await p.waitForSelector('#cp-snmp');
    let st = await p.textContent('#tab'); ok(/rule 5 permit source 10\.20\.0\.250 0/.test(st) && /acl basic 2090/.test(st) && /privacy-mode aes128 <PRIV_PASS>/.test(st) && /user-role network-operator/.test(st) && /undo acl basic 2090/.test(st), 'set-up: SNMPv3 and SSH for this switch, the platform address filled in');
    ok(!(await p.$('#cwpick')) && /SSH: reading/.test(await p.textContent('#setst')) && /SNMP: not set/.test(await p.textContent('#setst')) && /Flows: flow collection is off/.test(await p.textContent('#setst')), 'set-up: the version known, what is set up already');
    ok(/info-center loghost 10\.20\.0\.250 port 5514 facility local7/.test(st) && /sflow collector 1 ip 10\.20\.0\.250 port 6343/.test(st) && /sflow agent ip 10\.20\.0\.1/.test(st) && /undo sflow collector 1/.test(st), 'set-up: syslog and sFlow to the SIEM, the addresses filled in');
    ok(st.indexOf('2. Read-only SSH user') < st.indexOf('3. Syslog') && st.indexOf('3. Syslog') < st.indexOf('5. SNMPv3') && /\(optional\)/.test(st), 'set-up: SSH first, SNMP optional');
    ok(/Log Sources & Agents/.test(await p.textContent('#tab')) && /NetFlow Analytics/.test(await p.textContent('#sf-notes')), 'set-up: where to register the switch in the platform');
    ok(/\nsnmp-agent sys-info version v3\n/.test(await p.getAttribute('#cp-snmp', 'data-copy')), 'set-up: the whole block copied'); await p.close();
    p = await open('?standalone=1#nm-site-acc', '#sw:not([hidden])'); await p.click('#tabs [data-tab="setup"]'); await p.waitForSelector('#cwpick');
    ok(/user-role network-operator/.test(await p.textContent('#tab')), 'not read yet: Comware 7 first'); await p.click('#cwpick [data-cw="5"]'); await p.waitForTimeout(100);
    st = await p.textContent('#tab'); ok(/authorization-attribute level 1/.test(st) && /acl number 2090/.test(st) && !/simple authentication-mode/.test(st), 'Comware 5 picked: its wording'); await p.close();
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open();
    ok(await p.$eval('#findc', (e) => e.hidden), 'a viewer cannot search for devices'); await p.click('.swc[data-sw="hq-fl1-acc"]'); await p.waitForSelector('#sw:not([hidden])');
    ok(await p.$eval('#readb', (e) => e.hidden) && await p.$eval('#tsc', (e) => e.hidden) && await p.$eval('#tb-setup', (e) => e.hidden), 'a viewer has no Read now / troubleshooting / set-up');
    await p.click('#tabs [data-tab="macs"]'); ok(/for analysts and above/.test(await p.textContent('#tab')), 'a viewer gets counts, not MAC addresses');
    await p.click('#panel .pt'); ok(!(await p.$('#drawer [data-act]')) && !(await p.$('#pdb')), 'a viewer has no change or read buttons'); await p.close();
    NOPORTS = true; p = await open('?standalone=1#hq-fl2-acc', '#sw:not([hidden])'); await p.waitForSelector('#noports');
    ok(/No ports: the last read failed: Authentication failed/.test(await p.textContent('#noports')) && /local-user/.test(await p.textContent('#noports')) && !(await p.evaluate(() => window.PWN)), 'no ports: why, and what to check (as text)'); await p.close(); NOPORTS = false;
    // a partial read (essentials first, the rest kept from the last good read) and a read interrupted by a restart: said calmly, with each command's time
    PARTIAL = true; p = await open('?standalone=1#hq-fl2-acc', '#sw:not([hidden])'); await p.waitForSelector('#readnote:not([hidden])');
    ok(/Partly read: display stp brief: not run in time/.test(await p.textContent('#rn-part')) && /stale: display stp brief, display mac-address/.test(await p.textContent('#rn-part')), 'partly read: what and which views are stale');
    ok(/interrupted by a restart of the SIEM service/.test(await p.textContent('#rn-int')) && /display interface brief 95 s · display stp brief not run in time/.test(await p.textContent('#rn-times')), 'interrupted said calmly; the time per command');
    ok(!(await p.evaluate(() => window.PWN)) && !(await p.$('#readnote img')), 'the note stays text'); await p.close(); PARTIAL = false;
    // Dynamics 365: everything slower at once - the switch findings that can slow every path, to rule in or out (a button opens
    // the switch); one person slower - their PC and access port, a count, no name; not connected - what to connect
    DPX.cleanup(); DPX = dynPerf({ everything: true }); p = await open(); await p.waitForSelector('#dps:not([hidden])'); let dq = await p.textContent('#dps');
    ok(/Everything is slower than its own normal at once/.test(dq) && /Rule these in or out first/.test(dq) && /GE1\/0\/7: 18 errors \/ min/.test(dq) && /Uplink XGE1\/0\/25 at 88%/.test(dq) && !/Configuration backup stale/.test(dq) && !!(await p.$('#dps button[data-sw="jed-br-acc"]')), 'Dynamics: everything slow - the switch suspects'); await p.close();
    DPX.cleanup(); DPX = dynPerf({ userOnly: true }); p = await open(); await p.waitForSelector('#dps:not([hidden])'); dq = await p.textContent('#dps');
    ok(/One person is slow on forms their colleagues open at usual speed/.test(dq) && /1 person\(s\) slower than their own normal while colleagues are not: check that person's PC and the access port/.test(dq) && /GE1\/0\/7: 18 errors/.test(dq) && !/Uplink XGE1/.test(dq) && !/nora\.syn/.test(dq), 'Dynamics: one person - PC and access port, ports with errors, no name'); await p.close();
    DPX.cleanup(); DPX = dynPerf({ configured: false }); p = await open(); await p.waitForSelector('#dps:not([hidden])');
    ok(/Not connected yet/.test(await p.textContent('#dps')), 'Dynamics not connected: what to connect'); await p.close(); DPX.cleanup(); DPX = dynPerf();
    // the path to Azure: no summary → no card; not connected → one quiet line; read → the egress state (TLS inspected), the hybrid link not
    // read, the open-port and public-IP counts, the VMs and high risk, links to Connection / Open ports; the fleet overview still drawn
    p = await open(); ok(await p.$eval('#azs', (x) => x.hidden), 'no Azure summary: no card'); await p.close();
    AZV = AZF.azNotConnected(); p = await open(); await p.waitForSelector('#azs:not([hidden])'); ok(/Azure not connected yet - Connect Azure/.test(await p.textContent('#az')) && !(await p.$('#az .pill.bad')), 'Azure not connected: one quiet line'); await p.close();
    AZV = AZF.azView(); p = await open(); await p.waitForSelector('#azs:not([hidden])'); { const az = (await p.textContent('#az')).replace(/\s+/g, ' ');
      ok(/its path through the core switches and the FortiGate/.test(az) && await p.$eval('#az [data-azeg="management.azure.com"]', (x) => /TLS inspected/.test(x.textContent)) && await p.$eval('#az [data-azeg="login.microsoftonline.com"]', (x) => /ok/.test(x.textContent)), 'the egress state per endpoint');
      ok(/Hybrid link \(VPN \/ ExpressRoute gateways\): not read/.test(az) && /1 Azure VM\(s\) with a management port open to the internet · 1 with a public IP/.test(az) && /4 Azure VM\(s\), 1 at high risk/.test(az), 'hybrid not read; the counts: ' + az.slice(0, 260));
      ok(!az.includes('vm-<img') && !(await p.evaluate(() => window.__xss)) && await p.$eval('#az a[href="azure-cloud.html#maintain=connection"]', () => true).catch(() => false) && await p.$eval('#az a[href="azure-cloud.html#maintain=ports"]', () => true).catch(() => false), 'counts only, no markup; links to Connection and Open ports');
      ok(!(await p.$eval('#fleet', (x) => x.hidden)) && (await p.$$('#cards .swc')).length > 0, 'the fleet is still drawn'); }
    await p.close(); AZV = null;
    EMPTY = true; p = await open(); ok(/Integration Hub → H3C switches/.test(await p.textContent('#cards')) && /SNMPv3 is optional/.test(await p.textContent('#cards')), 'no switch yet: how to add one (in the Integration Hub)'); await p.close(); EMPTY = false;
    p = await open('?poc=1&standalone=1'); ok((await p.$$('.zyb-poc-r.br')).length === 1 && (await p.$$('#cards .swc')).length === 6, 'POC: illustrative switches, one ribbon'); await p.close();
    ok(fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8').includes('"h": "h3c-switches.html"') && / h3c-switches\.html( |$)/m.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    // Wireless access points on these switches: no wireless view → no card; with it → each AP, its state, clients, the switch port
    // (a button to that switch) with the port's state and what to check; the switch detail lists the APs on its ports
    p = await open(); await p.waitForTimeout(500); ok(await p.$eval('#wls', (x) => x.hidden), 'no wireless controller module: no card'); await p.close();
    WIRE = await wireOf(); p = await open(); await p.waitForSelector('#wls:not([hidden])'); const wlt = await p.textContent('#wls');
    ok(/5 of 6 AP\(s\) up · 2 seen on a switch port · 16 client\(s\)/.test(wlt) && /AP-03[\s\S]*down[\s\S]*HQ-CORE-01 GE1\/0\/10[\s\S]*Its switch port HQ-CORE-01 GE1\/0\/10 is down - check the cable \/ patch and the port \(and PoE power\)/.test(wlt), 'AP-03 down on a port that is down: check the cable / port: ' + wlt.slice(0, 300));
    ok(/AP-05[\s\S]*HQ-FL1-ACC GE1\/0\/5/.test(wlt) && /AP-01[\s\S]*not seen on a switch port/.test(wlt) && !/0a1b-2c3d|nora\.syn|user\d+\.syn/.test(wlt) && !(await p.evaluate(() => window.__xss)), 'AP-05 on its port (LLDP name with a domain), the others not seen; no client identity');
    await p.click('#wls [data-sw="hq-core-01"]'); await p.waitForSelector('#sw:not([hidden])');
    ok(await p.waitForFunction(() => /📶 AP-03 on GE1\/0\/10 - down/.test(document.getElementById('sfind').textContent)).then(() => true, () => false) && /check the cable/.test(await p.textContent('#sfind')), 'the switch detail: the AP on its port, down, what to check'); await p.close();
    WIRE = null; WLNONE = await wlan({ configured: false }); p = await open(); await p.waitForSelector('#wls:not([hidden])');
    ok(/No H3C wireless controller yet/.test(await p.textContent('#wls')), 'wireless not connected: what to connect'); await p.close(); WLNONE.cleanup(); WLNONE = null;
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' h3c checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
