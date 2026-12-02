// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// network-map.html against the REAL SIEM network-map engine (sentra-siem engine/netops/netmap.js via routes.js; the polls stubbed and
// the port map's neighbour reads written as a SYNTHETIC network): the map draws the devices in layers with their links; a device
// opens with its detail and links; "what fails with it" highlights what is cut off; a path is traced hop by hop; findings name the
// single point of failure, the down switch, the unmanaged switch and the one-sided link and open on the map; a snapshot then a
// change shows under Changes; an operator drags a device and saves the layout; a hostile device name stays text; a viewer sees no
// IP and no impact / path; with nothing read the page says where the map comes from; the menu entry, installer and portal redirect.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node network-map.test.js
const http = require('http'), fs = require('fs'), os = require('os'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
const SIEM = process.env.SENTRA_SIEM || path.resolve(__dirname, '../..', 'backend', 'siem');
const routes = require(path.join(SIEM, 'engine/netops/routes'));
const { createState } = require(path.join(SIEM, 'engine/soc/state'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror="window.__xss=1">';

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nm-page-')), secrets = path.join(dir, 'secrets.json'); fs.writeFileSync(secrets, '{}', { mode: 0o600 });
  const state = await createState({ dir: path.join(dir, 'state') });
  const config = { netops: { enabled: false } };
  Object.defineProperty(config, 'secrets', { value: {}, enumerable: false, writable: true }); Object.defineProperty(config, '_paths', { value: { secrets }, enumerable: false });
  const now = Date.now();
  const snaps = {
    'fw-syn': { at: now, ok: true, sources: ['ping'], reach: { sent: 3, received: 3, rtt_avg_ms: 1 } },
    'core-syn': { at: now, ok: true, sources: ['ping', 'snmp'], reach: { sent: 3, received: 3 }, interfaces: [{ name: 'TenGigabitEthernet1/1/1', oper: 'up', util_in: 12, util_out: 30 }, { name: 'TenGigabitEthernet1/1/2', oper: 'down' }] },
    'acc-a': { at: now, ok: true, sources: ['ping'], reach: { sent: 3, received: 3 } },
    'acc-b': { at: now, ok: false, sources: ['ping'], reach: { sent: 3, received: 0 } },
  };
  const poller = { snapshot: (id) => snaps[id] || null, snapshots: () => snaps, stats: () => ({}), forget() {}, start() {} };
  // the FortiGate fleet (synthetic): FW-SYN's address is the HQ FortiGate (standalone, CPU high, a tunnel down); JED is not on the map
  const FLEET = { status: { last_poll_at: new Date(now - 5 * 60000).toISOString(), last_error: '' }, devices: [
    { name: 'FGT-SYN-HQ ' + XSS, ip: '10.0.0.1', via: 'direct', health: 'attention', conn: 'up', metrics: { cpu: 91, mem: 64, sessions: 42000 }, tunnels: [{ up: true }, { up: false }], links: [], findings: [{ severity: 'high', title: 'CPU 91 %' }] },
    { name: 'FGT-SYN-JED', ip: '10.8.0.1', health: 'down', conn: 'down', tunnels: [], links: [], findings: [] }] };
  const N = routes.createNetops({ state, config, log: { info() {}, warn() {}, error() {} }, poller, fmgApi: { status: () => ({ configured: true }), fleet: () => FLEET } });
  const put = (d) => N.inventory.put(d, 'test');
  put({ id: 'fw-syn', name: 'FW-SYN', vendor: 'paloalto', ip: '10.0.0.1', site: 'Riyadh HQ', role: 'firewall' });
  put({ id: 'core-syn', name: 'CORE-SYN', vendor: 'cisco-ios', ip: '10.0.0.2', site: 'Riyadh HQ', role: 'core' });
  put({ id: 'acc-a', name: 'ACC-A-SYN', vendor: 'cisco-ios', ip: '10.0.5.2', site: 'Riyadh HQ', role: 'access' });
  put({ id: 'acc-b', name: 'ACC-B-SYN', vendor: 'cisco-ios', ip: '10.0.5.3', site: 'Riyadh HQ', role: 'access' });
  put({ id: 'lonely', name: 'LONELY-SYN', vendor: 'fortigate', ip: '10.9.9.9', site: 'Jeddah', role: 'branch-router' });
  const nb = (local, name, ip, caps, remote_port) => ({ local, name, ip, caps, remote_port, platform: '', via: 'cdp' });
  const reads = state.collection('portmap_reads');
  const R = []; routes.register({ route: (m, p, h) => { R.push({ m, re: new RegExp('^' + p.replace(/:[a-z]+/g, '([^/]+)') + '$'), keys: (p.match(/:[a-z]+/g) || []).map((k) => k.slice(1)), h }); } }, { fmgApi: { status: () => ({ configured: true }), fleet: () => FLEET }, state, config, log: { error() {}, info() {} }, netops: N, noTimers: true });
  const RANK = { viewer: 0, analyst: 1, operator: 2, admin: 3 };
  async function dispatch(method, pathname, query, body, role, user) {
    const r = R.find((x) => x.m === method && x.re.test(pathname)); if (!r) return { c: 404, b: { error: 'not found' } };
    const mm = r.re.exec(pathname), params = {}; r.keys.forEach((k, i) => { params[k] = decodeURIComponent(mm[i + 1]); });
    const out = {}, ctx = { role, user, body, params, query, path: pathname, need(x) { if (RANK[role] < RANK[x]) { out.c = 403; out.e = 'requires ' + x; return false; } return true; }, audit() {}, fail(c, e) { out.c = c; out.e = e; } };
    const rv = await r.h(ctx); return out.c ? { c: out.c, b: { error: out.e } } : { c: 200, b: rv };
  }
  // Dynamics 365 performance through the real engine (synthetic telemetry)
  const { dynPerf } = require('./dynperf-stub'); let DPX = dynPerf();
  // H3C Wireless through the real engine over the simulated WX controller (synthetic); null = not installed (404) until set below
  const { wlan } = require('./wlan-stub'); let WLX = null;
  let WHO = { user: 'nora.syn', role: 'operator' };
  const UCM = require(path.join(SIEM, 'engine/soc/usecases'));
  const SOURCES = [{ id: 'fw-syn-src', label: 'FW-SYN syslog', kind: 'palo-alto', type: 'syslog', match_ip: '10.0.0.1', state: 'receiving' }, { id: 'core-src', label: 'Core switches', kind: 'cisco', type: 'cisco', match_ip: '10.0.0.0/30', state: 'silent' }];
  let SLOW = 0;
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/soc/netops/h3c-wlan') return WLX ? WLX.get(WHO.role).then((r) => json(r.status, r.body)) : json(404, { error: 'not found' });
    if (u.pathname === '/api/soc/netops/dynamics/perf') return DPX.get(WHO.role).then((r) => json(r.status, r.body));
    if (u.pathname.startsWith('/api/soc/netops/')) { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', async () => { const r = await dispatch(req.method, u.pathname, Object.fromEntries(u.searchParams), b ? JSON.parse(b) : {}, WHO.role, WHO.user); json(r.c, r.b); }); return; }
    // the log sources (FW-SYN sends its logs; CORE-SYN's source is silent) and the Use Case Library through the real engine
    if (u.pathname === '/api/soc/onboard/sources') return SLOW ? setTimeout(() => json(200, { sources: SOURCES }), SLOW) : json(200, { sources: SOURCES });
    if (u.pathname === '/api/soc/soc/usecases') return json(200, UCM.buildUseCases({ rules: [{ id: 'SENTRA-FGT-001', name: 'IPS detection ' + XSS, enabled: true, severity: 4, tactic: 'initial-access', type: 'single', mitre: ['T1190'], description: 'IPS' },
      { id: 'SENTRA-INTEL-002', name: 'Traffic to an IOC IP', enabled: true, severity: 3, tactic: 'command-and-control', type: 'single', mitre: ['T1071'], description: 'IOC' }, { id: 'SENTRA-AUTH-001', name: 'Brute force', enabled: true, severity: 3, tactic: 'credential-access', type: 'threshold', mitre: ['T1110'], description: 'x' }], alerts: [], sources: SOURCES }));
    // browsing per FortiGate through the real browsing model (counts, no names) over synthetic web-filter rows
    if (u.pathname === '/api/soc/web/browsing') { const BWR = { bw_src: [{ s: 'fortigate', n: 900, last: '2026-11-01 09:59:00' }], bw_tot: [{ n: 1500, blk: 75, users: 40, devices: 44, sites: 300, last5: 9 }],
      bw_risky: [{ cat: 'Proxy Avoidance', site: 'free-proxy.example', blk: 10, ok: 30, u: 3 }], bw_apps: [{ app: 'YouTube', cat: 'Video/Audio', n: 900, blk: 0, bytes: 5e9, u: 40 }],
      bw_devs: [{ dev: 'FW-SYN', n: 1200, blk: 60, gap: 30, u: 40, last: '2026-11-01 09:59:58' }, { dev: 'FGT-SYN-BR ' + XSS, n: 300, blk: 15, gap: 0, u: 5, last: '2026-11-01 09:59:58' }], bw_users: [{ who: 'nora.syn', n: 1 }] };
      const BWM = require(path.join(SIEM, 'engine/soc/browsing')), ch = { query: async (sql) => (BWR[/^\/\*q:([a-z_0-9]+)\*\//.exec(sql)[1]] || []).map((x) => Object.assign({}, x)) };
      return BWM.model(ch, 'siem', BWM.options({ hours: 24 }, Date.now(), false), false).then((m) => json(200, m)); }
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not found' });
    const f = path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/network-map.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  const wait = (p, fn, arg) => p.waitForFunction(fn, arg, { timeout: 15000 }).then(() => true, () => false);
  try {
    const ctx = await browser.newContext({ viewport: { width: 1500, height: 1000 } });
    const p = await ctx.newPage(); p.on('pageerror', (x) => errs.push(x.message));
    // nothing read yet: says where the map comes from, lists the inventory as not placed
    await p.goto(url); await wait(p, () => !document.getElementById('main').hidden);
    ok(/No link discovered yet/.test(await p.textContent('#view')) && /Switch Port Map/.test(await p.textContent('#view')), 'empty: says the map comes from the switches\' neighbour tables');
    await p.click('[data-tab="placed"]'); ok(/LONELY-SYN/.test(await p.textContent('#view')) && /not read yet on the Switch Port Map/.test(await p.textContent('#view')), 'not placed, with why');
    // the synthetic network is read
    reads.put({ id: 'core-syn', at: now - 3600000, ports: [], trunks: [], macs: [], errors: [], neighbours: [nb('Gi1/0/1', 'fw-syn', '10.0.0.1', ['Router'], 'ethernet1/3'), nb('Te1/1/1', 'ACC-A-SYN.as.local', '', ['Switch'], 'Te1/1/1'), nb('Te1/1/2', 'x', '10.0.5.3', ['Switch'], 'Te1/1/1')] });
    reads.put({ id: 'acc-a', at: now - 3600000, ports: [], trunks: [], macs: [{ port: 'Gi1/0/1', mac: 'a' }], errors: [], neighbours: [nb('Te1/1/1', 'CORE-SYN', '10.0.0.2', ['Router', 'Switch'], 'Te1/1/1'), nb('Gi1/0/8', XSS, '10.0.9.9', ['Switch'], 'Gi0/1'), nb('Gi1/0/2', 'SEP001122334455', '10.20.0.5', ['Host', 'Phone'], 'Port 1')] });
    reads.put({ id: 'acc-b', at: now - 3600000, ports: [], trunks: [], macs: [], errors: [], neighbours: [] });
    await p.click('#refresh'); await p.click('[data-tab="map"]');
    ok(await wait(p, () => document.querySelectorAll('#map .node').length === 5), 'five connected devices drawn (phone counted, not drawn)');
    ok((await p.$$('#map .lnk')).length === 4, 'four links');
    ok(/4 \/ 5/.test(await p.textContent('#kpis')) && /1\s*devices down/i.test(await p.textContent('#kpis')), 'KPIs: placed and down');
    const stroke = (id) => p.$eval('#map .node[data-node="' + id + '"] rect.b', (r) => r.getAttribute('stroke'));
    ok((await stroke('acc-b')) === '#e5484d' && (await stroke('core-syn')) === '#2fb344', 'state colours');
    ok(await p.$('#map .node[data-node="core-syn"] rect[stroke="#f59f00"]'), 'the core is ringed as a single point of failure');
    // FortiGate status on the map: the firewall node has its health dot; its detail; the FortiGates tab with the one not on the map
    ok(/0 \/ 2\s*FortiGates healthy/i.test(await p.textContent('#kpis')), 'KPI: FortiGates healthy (attention and down are not healthy)');
    ok(await p.$eval('#map .node[data-node="fw-syn"] circle', (c) => c.getAttribute('fill')) === '#f59f00', 'the firewall node carries its FortiGate health (attention = amber)');
    await p.click('#map .node[data-node="fw-syn"]');
    ok(await wait(p, () => /CPU \/ memory91% \/ 64% · 42000 sessions/.test(document.getElementById('side').textContent.replace(/\s+/g, ' ').replace(/memory /, 'memory'))) && /1 up, 1 down/.test(await p.textContent('#side')) && /CPU 91 %/.test(await p.textContent('#side')), 'the node detail: the FortiGate status');
    ok(!(await p.evaluate(() => window.__xss)), 'a hostile FortiGate name stays text');
    await p.click('[data-tab="fgt"]'); const ft = await p.textContent('#view');
    ok(/FGT-SYN-JED/.test(ft) && /not on the map - add it to the network inventory/.test(ft) && !!(await p.$('[data-fgtnode="fw-syn"]')), 'the FortiGates tab: on the map or not');
    await p.click('[data-fgtnode="fw-syn"]'); ok(await wait(p, () => !!document.querySelector('#map .node.sel[data-node="fw-syn"]')), 'Show on the map selects it');
    // logs & detections: which device sends its logs (FW-SYN receiving; the core's subnet source silent; access switches not sending)
    ok(/1 \/ \d+\s*network devices sending logs/i.test(await p.textContent('#kpis')), 'KPI: network devices sending logs');
    ok(await p.$eval('#map .node[data-node="fw-syn"] .logdot', (c) => c.getAttribute('data-log')) === 'receiving' && await p.$eval('#map .node[data-node="core-syn"] .logdot', (c) => c.getAttribute('data-log')) === 'silent', 'a log dot per device: receiving / silent (subnet match)');
    await p.click('[data-tab="logs"]'); const lv = await p.textContent('#view');
    ok(/Firewalls & network devices/.test(lv) && /ACC-A-SYN/.test(lv) && /not sending/.test(lv) && !/Brute force/.test(lv), 'the Logs & detections tab: network sources and devices');
    await p.click('[data-fgtnode="core-syn"]'); await p.waitForTimeout(200); await p.click('#map .node[data-node="core-syn"]');
    ok(await wait(p, () => /Logs & detections/.test(document.getElementById('side').textContent) && /configured, nothing received \(Core switches\)/.test(document.getElementById('side').textContent)), 'the node detail: its log state and the detections that read it');
    ok(!(await p.evaluate(() => window.__xss)), 'a hostile rule name stays text');
    // browsing per FortiGate: the KPI, the Browsing tab (per firewall, the gap, Show on the map) and the node detail - counts, no names
    ok(/30\s*risky browsing let through/i.test(await p.textContent('#kpis')), 'KPI: risky browsing let through');
    await p.click('[data-tab="web"]'); const wv = await p.textContent('#view');
    ok(/1,500 requests · 5% blocked · 40 users · 300 sites/.test(wv) && /FW-SYN\s*1,200\s*60\s*30 - a policy gap/.test(wv) && /Proxy Avoidance - free-proxy\.example · 30 allowed/.test(wv) && /not on the map/.test(wv) && /YouTube/.test(wv) && !/nora\.syn/.test(wv) && !(await p.evaluate(() => window.__xss)), 'the Browsing tab: per FortiGate, the gap, applications; no name, no markup');
    await p.click('#view [data-fgtnode="fw-syn"]'); ok(await wait(p, () => !!document.querySelector('#map .node.sel[data-node="fw-syn"]')), 'Show on the map selects the FortiGate');
    await p.click('#map .node[data-node="fw-syn"]');
    ok(await wait(p, () => /Browsing through it/.test(document.getElementById('side').textContent) && /30 - a web-filter policy gap/.test(document.getElementById('side').textContent)), 'the node detail: browsing through that FortiGate');
    // Dynamics 365 performance: the KPI, the Dynamics tab (one form slow for everyone - not the network; counts, findings, no
    // person, the hostile form name nowhere as markup); the FortiGate's detail says nothing about Dynamics while it is one form
    ok(/1,600 ms\s*Dynamics 365 p95/.test(await p.textContent('#kpis')), 'KPI: Dynamics 365 p95');
    await p.click('[data-tab="dyn"]'); const dv = await p.textContent('#view');
    ok(/One form is slow for everyone who opens it/.test(dv) && /1 slow form\(s\) · 2 slow quer\(ies\) · 1 person\(s\) slower than usual/.test(dv) && /Ask the Dynamics partner to trace this form/.test(dv) && !/nora\.syn|omar\.syn|sara\.syn/.test(dv) && !(await p.evaluate(() => window.__xss)), 'the Dynamics tab: where, counts, findings; no person, no markup');
    await p.click('[data-tab="map"]'); await p.click('#map .node[data-node="fw-syn"]'); await wait(p, () => /FortiGate/.test(document.getElementById('side').textContent));
    ok(!/Dynamics 365 through here/.test(await p.textContent('#side')), 'one form slow: nothing on the FortiGate');
    // everything slower at once: the internet path - the FortiGate's detail says so and links to the path check
    DPX.cleanup(); DPX = dynPerf({ everything: true }); await p.goto(url); await wait(p, () => !document.getElementById('main').hidden);
    await p.click('#map .node[data-node="fw-syn"]');
    ok(await wait(p, () => /Dynamics 365 through here/.test(document.getElementById('side').textContent) && /Everything is slower than its own normal at once/.test(document.getElementById('side').textContent)) && !!(await p.$('#side a[href="dynamics-diagnosis.html"]')), 'everything slow: the FortiGate detail points at the path');
    // not connected: the tab says what to connect, no KPI
    DPX.cleanup(); DPX = dynPerf({ configured: false }); await p.goto(url); await wait(p, () => !document.getElementById('main').hidden);
    ok(!/Dynamics 365 p95/.test(await p.textContent('#kpis')), 'not connected: no KPI'); await p.click('[data-tab="dyn"]');
    ok(/Not connected yet/.test(await p.textContent('#view')), 'not connected: what to connect'); await p.click('[data-tab="map"]');
    DPX.cleanup(); DPX = dynPerf();
    // a device
    await p.click('#map .node[data-node="core-syn"]');
    ok(await wait(p, () => /CORE-SYN/.test(document.getElementById('side').textContent) && /10\.0\.0\.2/.test(document.getElementById('side').textContent)), 'device detail with IP for an operator');
    ok(/Te1\/1\/2/.test(await p.textContent('#side')) && /one side/.test(await p.textContent('#side')), 'links with ports, one-sided flagged');
    await p.click('#impact');
    ok(await wait(p, () => /lose their path if CORE-SYN fails/.test(document.getElementById('side').textContent)), 'what fails with it');
    ok((await p.$$('#map .node.hit')).length === 3, 'the cut-off devices are highlighted');
    await p.click('#clearhit');
    // path
    await p.click('#map .node[data-node="fw-syn"]'); await wait(p, () => document.getElementById('pf'));
    await p.selectOption('#pf', 'fw-syn'); await p.selectOption('#pt', 'acc-b'); await p.click('#pgo');
    ok(await wait(p, () => document.querySelectorAll('.hop').length === 2), 'path hop by hop');
    ok(/ACC-B-SYN is down|link CORE-SYN Te1\/1\/2 is down/.test(await p.textContent('#pout')), 'the path says what is down on it');
    // findings
    await p.click('[data-tab="findings"]'); const F = await p.textContent('#view');
    ok(/CORE-SYN is a single point of failure/.test(F) && /ACC-B-SYN is down/.test(F) && /Unmanaged switch/.test(F) && /seen only by CORE-SYN/.test(F), 'findings');
    await p.click('[data-tab="spof"]'); ok(/CORE-SYN/.test(await p.textContent('#view')) && /ACC-A-SYN/.test(await p.textContent('#view')), 'single points of failure table');
    await p.click('[data-tab="findings"]'); await p.click('.li[data-fnode="core-syn"]');
    ok(await wait(p, () => document.querySelector('#map') && /cut off/.test(document.getElementById('view').textContent)), 'a finding opens on the map with what it cuts off');
    // changes
    await p.click('[data-tab="changes"]'); ok(/No snapshot recorded yet/.test(await p.textContent('#view')), 'no snapshot yet');
    await p.click('#snap'); ok(await wait(p, () => /Snapshot recorded: 6 devices, 4 links/.test(document.body.textContent)), 'snapshot');
    reads.put(Object.assign({}, reads.get('acc-a'), { neighbours: reads.get('acc-a').neighbours.filter((x) => x.name !== XSS) }));
    await p.click('#refresh'); await p.click('[data-tab="changes"]');
    ok(await wait(p, () => /Link gone/.test(document.getElementById('view').textContent)), 'a removed link shows under Changes');
    // layout: drag and save
    await p.click('[data-tab="map"]'); ok(await wait(p, () => document.querySelector('#map .node[data-node="lonely"]') === null && document.querySelector('#map .node[data-node="acc-a"]')), 'a device with no link is not drawn (it is under Not on the map)');
    await p.$eval('.mapwrap', (e) => e.scrollIntoView());
    const box = await p.$eval('#map .node[data-node="acc-a"] rect.b', (r) => { const b = r.getBoundingClientRect(); return { x: b.x + b.width / 2, y: b.y + b.height / 2 }; });
    await p.mouse.move(box.x, box.y); await p.mouse.down(); await p.mouse.move(box.x + 80, box.y + 40, { steps: 5 }); await p.mouse.up();
    ok(!(await p.$eval('#savelay', (b) => b.disabled)), 'drag enables Save layout');
    await p.click('#savelay'); ok(await wait(p, () => /Layout saved \(1 moved\)/.test(document.body.textContent)), 'layout saved');
    ok(await wait(p, () => document.getElementById('resetlay')), 'reset offered once a layout is saved');
    ok(!(await p.evaluate(() => window.__xss)), 'a hostile device name stayed text');
    // viewer
    // performance: the map is read alongside the side data and drawn first - a slow side read (log sources, 4 s here) adds its
    // detail afterwards instead of holding the whole map back
    { SLOW = 4000; const t0 = Date.now(); await p.goto(url); const drawn = await wait(p, () => document.querySelector('#map .node')), dt = Date.now() - t0;
      const before = await p.$eval('#kpis', (e) => e.textContent); SLOW = 0;
      ok(drawn && dt < 3500 && !/sending logs/.test(before), 'the map draws before the slow side read finishes (' + dt + ' ms)');
      ok(await wait(p, () => /network devices sending logs/.test(document.getElementById('kpis').textContent)), 'the side detail is added when it arrives'); }
    WHO = { user: 'vera.syn', role: 'viewer' }; await p.goto(url); await wait(p, () => document.querySelector('#map .node'));
    ok(await p.$eval('#snap', (b) => b.hidden), 'viewer: no snapshot button');
    await p.click('#map .node[data-node="core-syn"]'); await wait(p, () => /CORE-SYN/.test(document.getElementById('side').textContent));
    ok(!/10\.0\.0\.2/.test(await p.textContent('#side')) && !(await p.$('#impact')) && !(await p.$('#pgo')), 'viewer: no IP, no impact, no path');
    ok(!(await p.$('#savelay')), 'viewer: cannot arrange the layout');
    // Wireless: the controller on the map (by its inventory id / IP) with an APs-up / clients badge coloured by health, its detail, the
    // Wireless tab - AP-05 on ACC-B's port (CDP / LLDP, exact name) with a button to that switch, the others grouped by AP group; KPI
    WLX = await wlan(); put({ id: 'wx-syn', name: 'WX2880X-SYN', vendor: 'h3c-comware', ip: '10.20.30.2', site: 'Riyadh HQ', role: 'wlc' });
    reads.put(Object.assign({}, reads.get('core-syn'), { neighbours: reads.get('core-syn').neighbours.concat([nb('Gi1/0/20', 'WX2880X-SYN', '10.20.30.2', ['Router'], 'GE1/0/1')]) }));
    reads.put(Object.assign({}, reads.get('acc-b'), { neighbours: (reads.get('acc-b').neighbours || []).concat([nb('Gi1/0/5', 'AP-05', '10.20.30.15', ['WLAN'], 'GE1/0/1')]) }));
    WHO = { user: 'nora.syn', role: 'operator' }; await p.goto(url); await wait(p, () => !document.getElementById('main').hidden);
    ok(/5 \/ 6\s*Wi-Fi APs up/i.test(await p.textContent('#kpis')), 'KPI: Wi-Fi APs up');
    ok(await wait(p, () => !!document.querySelector('#map .node[data-node="wx-syn"] .wlbadge')) && await p.$eval('#map .node[data-node="wx-syn"] .wlbadge', (g) => g.getAttribute('data-wl') === 'bad' && /Wi-Fi 5\/6 · 16/.test(g.textContent)), 'the controller node: a red APs-up / clients badge');
    await p.click('#map .node[data-node="wx-syn"]');
    ok(await wait(p, () => /Wireless controller/.test(document.getElementById('side').textContent) && /5 of 6 up/.test(document.getElementById('side').textContent) && /AP-05 5 GHz 82%/.test(document.getElementById('side').textContent)), 'the controller detail: APs, busiest radios, overlaps, rogue');
    await p.click('[data-tab="wifi"]'); const wfv = await p.textContent('#view');
    ok(/On a switch port/.test(wfv) && /AP-05[\s\S]*ACC-B-SYN Gi1\/0\/5/.test(wfv) && /AP group office/.test(wfv) && /AP-03[\s\S]*down/.test(wfv) && !/0a1b-2c3d|user\d+\.syn/.test(wfv) && !(await p.evaluate(() => window.__xss)), 'the Wireless tab: AP-05 on its switch port, the others by AP group; no client identity: ' + wfv.slice(0, 500));
    await p.click('#view [data-fgtnode="acc-b"]'); ok(await wait(p, () => !!document.querySelector('#map .node.sel[data-node="acc-b"]')), 'Show the switch selects it on the map');
    WLX.cleanup(); WLX = await wlan({ configured: false }); await p.goto(url); await wait(p, () => !document.getElementById('main').hidden);
    await p.click('[data-tab="wifi"]'); ok(/No H3C wireless controller yet/.test(await p.textContent('#view')) && !/Wi-Fi APs up/.test(await p.textContent('#kpis')), 'wireless not connected: what to connect, no KPI'); WLX.cleanup(); WLX = null;
    // narrow screen does not break
    const ph = await browser.newPage({ viewport: { width: 390, height: 900 } }); await ph.goto(url); await wait(ph, () => document.querySelector('#map .node'));
    ok(await ph.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), 'phone width: no sideways scroll (the map pans in its box)'); await ph.close();
    // menu, installer, portal redirect
    const nav = fs.readFileSync(path.join(DASH, 'vendor', 'zyb-nav.js'), 'utf8');
    ok(/"h": "network-map.html"/.test(nav) && / network-map\.html /.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(/topology: 'network-map\.html'/.test(fs.readFileSync(path.join(DASH, 'vendor', 'zyb-menu.js'), 'utf8')), 'the portal\'s old "Intelligent Network Map" opens this page');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n);
  process.exit(bad ? 1 : 0);
})();
