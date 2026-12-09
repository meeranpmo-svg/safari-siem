// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Network Estate & Licensing page (network-estate.html) against the REAL engine (engine/netops/estate.js) over a SYNTHETIC
// FortiManager fleet and switch poller: tiles, six charts, what the AI noticed, next steps, risk with reasons, licences with
// filter chips and the devices without support, FortiGates and switches with Manage links into the four-eyes workflows; hostile
// names stay text; nothing connected says where to connect; menu entry and installer.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node network-estate.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), E = require(path.resolve(__dirname, '../../backend/siem/engine/netops/estate'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>', T0 = Date.now(), day = (d) => new Date(T0 + d * 86400000).toISOString().slice(0, 10);
const FW = (name, o) => Object.assign({ name, serial: 'FG' + name.length, site: 'Riyadh', model: 'FortiGate-60F', firmware: '7.2.8', health: 'ok', conn: 'up', conf: 'in-sync', ha_mode: 'standalone', ha_members: [], links: [], findings: [], z: {}, res: { cpu: 20, mem: 40 },
  licences: [{ name: 'forticare', expires: day(200) }, { name: 'antivirus', expires: day(45) }] }, o || {});
// the Use Case Library through the REAL engine (synthetic rules): firewall receiving, DNS not connected, a Windows rule (not network)
const UCM = require(path.resolve(__dirname, '../../backend/siem/engine/soc/usecases'));
const UCV = () => UCM.buildUseCases({ rules: [{ id: 'SENTRA-FGT-001', name: 'IPS detection ' + XSS, enabled: true, severity: 4, tactic: 'initial-access', type: 'single', mitre: ['T1190'], description: 'IPS' },
  { id: 'SENTRA-DNS-001', name: 'DNS tunnelling', enabled: true, severity: 3, tactic: 'command-and-control', type: 'single', mitre: ['T1071.004'], description: 'long names' },
  { id: 'SENTRA-AUTH-001', name: 'Brute force', enabled: true, severity: 3, tactic: 'credential-access', type: 'threshold', mitre: ['T1110'], description: 'failures' }],
  alerts: [{ rule_id: 'SENTRA-FGT-001', created: Date.now() - 3600e3, status: 'new' }], sources: [{ kind: 'palo-alto', type: 'syslog', state: 'receiving' }] });   // a firewall whose logs carry no DNS queries
let DYNV = { checks: [
  { id: 'dyn365-syn', name: 'Dynamics 365 - syn-live.operations.dynamics.com', app: 'Microsoft Dynamics 365', url: 'https://syn-live.operations.dynamics.com/', status: 'up', d1: { uptime_pct: 99.9 }, last: { ok: true },
    where: { verdict: 'network', text: 'The network is slower: round trip 240 ms (normally 90 ms) - check the internet link', rtt_now: 240, rtt_base: 90, wait_now: 310, wait_base: 300 }, recent: [] },
  { id: 'ms-signin', name: 'Microsoft sign-in <img src=x onerror=window.PWN=1>', app: 'Microsoft Dynamics 365', url: 'https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration', status: 'up', d1: { uptime_pct: 100 }, last: { ok: true }, where: { verdict: 'normal', text: 'As usual' }, recent: [] },
  { id: 'syn-other', name: 'Other app', app: 'Other', url: 'https://other.syn.test/', status: 'down', d1: {}, last: { ok: false }, recent: [] }] };
let SSOCFG = { enabled: true, provider: 'ADFS', issuer: 'https://sts.synthetic.test/adfs', clientId: 'syn', hasSecret: true, requireMfa: true, defaultRole: 'viewer', roleMap: { 'SENTRA-Net': 'operator', 'SENTRA-NetAdm': 'admin', 'SENTRA-View': 'viewer' } };
// Dynamics 365 performance through the real engine (synthetic telemetry): a form slow for everyone, one person slower
const { dynPerf } = require('./dynperf-stub'); let DPX = dynPerf(), DPOFF = false;
// H3C Wireless through the real engine over the simulated WX controller (synthetic); null = not installed (404)
const { wlan } = require('./wlan-stub'); let WLX = null;
// Email Signatures summary (GET /api/itam/email-signatures/summary, the engine's shape) - SYNTHETIC counts only; null = not installed (404)
let SIGV = null;
const sigView = (o) => Object.assign({ set_up: true, templates: { total: 1, active: 1, waiting_approval: 0, names: [{ id: 'T0001', name: 'Default <img src=x onerror=window.__xss=1>', method: 'transport', active: true }] },
  transport: { rules: 2, in_sync: 1, drifted: 0, missing: 1, failed: 0, not_deployed: 0, extra_sig: 0 }, mailbox: { in_scope: 10, in_sync: 8, out_of_date: 2, failed: 0, not_deployed: 0 },
  coverage: { in_scope: 50, applied: 40, pct: 80 }, data_quality: { users: 50, with_issue: 4, missing_title: 2, missing_department: 1, missing_phone: 1, missing_name_ar: 3, bad_phone: 1, pct_with_issue: 8 },
  approvals_waiting: { versions: 0, deployments: 1, total: 1 }, deployments: { failed: 0 }, last_deploy: { at: '2026-12-06T10:00:00Z', ok: true }, last_readback: { at: '2026-12-07T06:00:00Z', ok: false, error_kind: 'timeout' },
  exo: { ready: true, runner: { state: 'failed', at: '2026-12-07T06:00:00Z', why: 'timeout' } }, logo: { set: true, reachable: false, checked_at: '2026-12-07T06:00:00Z', why: 'HTTP 404' },
  throughput: { mailboxes: 50, seconds: 100, per_minute: 30 } }, o || {});
// DLP Detection & Response overview (GET /api/soc/dlp, the engine's shape) - SYNTHETIC counts; null = not installed (404)
let DLPV = null;
// Azure Cloud Servers' summary (GET /api/itam/azure-cloud/summary) - SYNTHETIC (fixtures/azure-summary.js); null = not installed (404)
// the Operations Wall history (GET /api/itam/ops-wall/history) - SYNTHETIC (fixtures/ops-wall-history.js); OWH null = not installed (404)
const OW = require('./fixtures/ops-wall-history'); let OWH = null;
let PQV = null; const PQF = require('./fixtures/pqc-summary');
// the ISP load summary (GET /api/soc/netops/isp-load/summary) - SYNTHETIC (fixtures/isp-summary.js); null = 404, 'fail' = 500
let ISV = null; const ISF = require('./fixtures/isp-summary');
let AZV = null, AZFAIL = false; const AZF = require('./fixtures/azure-summary');
const dlpView = (o) => Object.assign({ at: new Date().toISOString(), window_h: 24, role: 'operator', named: true,
  kpis: { open: 4, high: 1, medium: 2, people: 3, exposed_files: 1, proposals_waiting: 1 },
  channels: [['email', 'Outbound email', 'ok', 1, 0], ['sharing', 'OneDrive / SharePoint sharing', 'ok', 1, 0], ['web', 'Web uploads (FortiGate)', 'ok', 2, 1],
    ['usb', 'USB / removable media', 'no data', 0, 0], ['print', 'Printing', 'not connected', 0, 0], ['at_rest', 'Files at rest', 'ok', 0, 0], ['camera', 'Photos (deterrence)', 'off', 0, 0]]
    .map(([channel, name, state, findings, high]) => ({ channel, name, state, findings, high, error: null, connect: state === 'ok' ? null : 'Forward the synthetic ' + channel + ' logs <img src=x onerror=window.__xss=1>' })),
  types: [{ type: 'card', name: 'Payment card', findings: 1, items: 3 }], trend: [], errors: {},
  top_users: [{ user: 'omar.syn@safari.syn' }], proposals: [{ id: 'DLPA-00001', label: 'Customers.xlsx' }], note: 'Indicators, not proof.' }, o || {});
// Microsoft 365 backup summary (GET /api/itam/m365-backup/summary, the engine's shape) - SYNTHETIC counts (m365bk-stub.js); null = 404;
// M365OFF = a scratch brand copy for an organisation without the module (no card, no request)
const { m365View, offOrgJs } = require('./m365bk-stub'); let MBV = null, M365OFF = false; const mbQ = [];
let CONNECTED = true, WHO = { user: 'op.syn', role: 'operator' }; const POSTS = []; let FCH = [];
const H3CFW = { kpis: { switches: 4, behind: 1, no_target: 1, open_plans: 1 }, models: [{ model: 'S5130S-28S-EI', switches: 3, releases: { R6616P01: 1, R6728: 2 }, target: 'R6728', behind: 1 }, { model: 'S6520X-30QC-EI', switches: 1, releases: { R6635: 1 }, target: null, behind: 0 }],
  plans: [{ id: 'H3FW-000001', status: 'failed', target: 'R6728', model: 'S5130S-28S-EI', names: ['SYN-ACC-A'], window: '2026-11-20T01:00', error: 'not on R6728 48 h after the upgrade: SYN-ACC-A ' + XSS }] };
const deps = () => ({ now: () => T0, h3cInstance: CONNECTED ? { firmware: () => H3CFW } : null, fmgApi: CONNECTED ? { status: () => ({ configured: true }), changes: () => FCH, fleet: () => ({ status: { last_poll_at: new Date(T0 - 5 * 60000).toISOString(), last_error: 'FW-SYN-RUH: no answer from 10.0.100.2:8443 within 8 s ' + XSS, fortimanager: true, standalone: 1 }, kpis: { tunnels: { up: 40, down: 2 } }, changes_open: 1, models: [{ model: 'FortiGate-60F', devices: 3, target: '7.2.8', versions: { '7.2.8': 2, '7.0.12': 1 }, offered_branch: '7.2.10', offered_latest: '7.4.7' }],
  devices: [FW('FW-SYN-RUH', { conn: 'down', health: 'down', licences: [{ name: 'forticare', expires: day(-3) }] }), FW(XSS, { conf: 'modified' }), FW('FW-SYN-JED', { via: 'direct', metrics: { cpu: 44, mem: 71 }, firmware: '7.0.12', findings: [{ code: 'firmware', severity: 'medium' }] })] }) } : null,
  netopsInstance: CONNECTED ? { inventory: { list: () => [{ id: 's2', name: 'SW-SYN-CISCO', vendor: 'cisco-ios', role: 'access', site: 'Jeddah', ip: '10.1.0.9' }, { id: 's1', name: 'SW-SYN-01', vendor: 'h3c-comware', role: 'access', site: 'Riyadh', ip: '10.0.0.9' }] }, poller: { snapshot: () => ({ ok: true, at: 'x', system: { cpu_pct: 10, mem_pct: 20 }, interfaces: [{ name: 'GE1/0/1', oper: 'up', err_per_min: 2 }] }) } } : null });
(async () => {
  const NREAD = { estate: 0, uc: 0 }; let ESLOW = 0;
  const srv = http.createServer((q, r) => { const u = decodeURIComponent(q.url.split('?')[0]), j = (c, o) => { r.writeHead(c, { 'Content-Type': 'application/json' }); r.end(JSON.stringify(o)); };
    if (u.endsWith('whoami.json')) return j(200, WHO);
    const body = (fn) => { let b = ''; q.on('data', (d) => { b += d; }); q.on('end', () => { const x = b ? JSON.parse(b) : {}; POSTS.push([q.method, u, x, WHO.user]); fn(x); }); };
    if (u === '/api/soc/fortimanager/changes' && q.method === 'GET') return j(200, { changes: FCH, types: { 'firmware-upgrade': 'Upgrade FortiOS', 'retrieve-config': 'Retrieve the configuration into FortiManager', 'install-package': 'Install a policy package' }, write_enabled: true });
    if (u === '/api/soc/fortimanager/changes') return body((x) => { const c = Object.assign({ id: 'FGCH-00000' + (FCH.length + 1), status: 'proposed', proposed_by: WHO.user, title: 'Upgrade FortiOS' }, x); FCH.push(c); j(200, c); });
    { const m = /^\/api\/soc\/fortimanager\/changes\/([^/]+)\/(decide|run)$/.exec(u); if (m) return body((x) => { const c = FCH.find((y) => y.id === m[1]); if (m[2] === 'decide') { if (c.proposed_by === WHO.user) return j(403, { error: 'four-eyes: the person who proposed a change does not approve it' }); c.status = x.decision; c.decided_by = WHO.user; } else c.status = 'done'; j(200, c); }); }
    if (u === '/api/soc/netops/changes') return j(200, { items: [] });
    if (u === '/api/soc/netops/tasks/catalogue') return j(200, { types: [{ type: 'port-shutdown', risk: 'medium' }, { type: 'port-description', risk: 'low' }] });
    if (u === '/api/soc/netops/tasks') return body((x) => j(200, { id: 'NCH-1', status: 'proposed', device: x.device }));
    if (u === '/api/soc/netops/ncm/backup') return body(() => j(200, { started: true }));
    // single sign-on (synthetic): administrators read the sign-in configuration, operators the AD group mapping
    if (u === '/api/soc/soc/usecases') { NREAD.uc++; return j(200, UCV()); }
    // browsing per firewall (synthetic): the Riyadh FortiGate lets a risky category through; Jeddah sends no web-filter log
    if (u === '/api/soc/web/browsing') return j(200, { configured: true, totals: { requests: 12000, blocked_pct: 5 }, devices: [{ device: 'fw-syn-ruh', requests: 9000, blocked: 450, risky_allowed: 30, users: 120 }, { device: 'FGT-OTHER-SYN ' + XSS, requests: 10, blocked: 0, risky_allowed: 0, users: 1 }], apps: [{ app: 'YouTube' }, { app: 'Teams' }] });
    if (u === '/api/itam/email-signatures/summary') return SIGV ? j(200, SIGV) : j(404, { error: 'not here' });
    if (u === '/api/itam/m365-backup/summary') { mbQ.push(u); return MBV ? j(200, MBV) : j(404, { error: 'Microsoft 365 Backup is not part of this installation' }); }
    if (M365OFF && /\/vendor\/zyb-org\.js$/.test(u)) { r.writeHead(200, { 'Content-Type': 'application/javascript' }); return r.end(offOrgJs()); }
    if (u === '/api/soc/netops/isp-load/summary') return ISV === 'fail' ? j(500, { error: 'internal error' }) : ISV ? j(200, ISV) : j(404, { error: 'not here' });
    if (u === '/api/itam/certs/pqc/summary') return PQV === 'fail' ? j(500, { error: 'internal error' }) : PQV ? j(200, PQV) : j(404, { error: 'not here' });
    if (u === '/api/itam/azure-cloud/summary') return AZFAIL ? j(500, { error: 'internal error' }) : AZV ? j(200, AZV) : j(404, { error: 'not here' });
    if (u === '/api/soc/dlp') return DLPV ? j(200, DLPV) : j(404, { error: 'not here' });
    if (u === '/api/soc/netops/h3c-wlan') return WLX ? WLX.get(WHO.role).then((r) => j(r.status, r.body)) : j(404, { error: 'not here' });
    if (u === '/api/soc/netops/dynamics/perf') return DPOFF ? j(404, { error: 'not here' }) : DPX.get(WHO.role).then((r) => j(r.status, r.body));
    if (u === '/api/soc/netops/synthetic') return DYNV ? j(200, DYNV) : j(404, { error: 'not here' });
    if (u === '/auth/admin/config') return WHO.role === 'admin' ? j(200, { sso: SSOCFG }) : j(403, { error: 'administrators only' });
    if (u === '/api/itam/sso-groups') return WHO.role === 'viewer' ? j(403, { error: 'requires operator' }) : j(200, { open: { id: 'SSG-000003', status: 'proposed', by: 'omar.syn' }, applied: { mappings: [{ group: 'SENTRA-Net', role: 'operator' }, { group: 'SENTRA-NetAdm', role: 'admin' }] } });
    if (u === '/api/itam/ops-wall/history') return OWH ? j(200, OWH) : j(404, { error: 'not found' });
    if (u === '/api/soc/netops/estate') { NREAD.estate++; return ESLOW ? setTimeout(() => j(200, E.createEstate(deps()).build()), ESLOW) : j(200, E.createEstate(deps()).build()); }
    if (u.startsWith('/api/')) return j(404, { error: 'not in this test' });
    fs.readFile(path.join(DASH, u.replace(/^\/dashboards\//, '/')), (e, d) => { if (e) { r.writeHead(404); return r.end(); } r.writeHead(200, { 'Content-Type': u.endsWith('.js') ? 'application/javascript' : u.endsWith('.css') ? 'text/css' : 'text/html' }); r.end(d); }); });
  await new Promise((res) => srv.listen(0, '127.0.0.1', res));
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/network-estate.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1400, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); await p.goto(url); await p.waitForSelector('#main:not([hidden]), #none:not([hidden])', { timeout: 15000 }); return p; };
  try {
    let p = await open();
    // performance: one refresh round at a time - Refresh pressed twice while the estate read is slow reads it once more, and the
    // side panels (use cases here) are kept for 5 minutes instead of being re-read every round
    { await p.waitForTimeout(800); const e0 = NREAD.estate, u0 = NREAD.uc; ESLOW = 1500;
      await p.evaluate(() => { document.getElementById('rf').click(); document.getElementById('rf').click(); });
      await p.waitForTimeout(2500); ESLOW = 0;
      ok(NREAD.estate - e0 === 1, 'no overlapping rounds: two quick Refresh presses read the estate once (' + (NREAD.estate - e0) + ')');
      ok(NREAD.uc - u0 === 0, 'the use cases are not re-read by the next round (' + (NREAD.uc - u0) + ')'); }
    const kp = (await p.$eval('#kp', (x) => x.innerText)).replace(/\s+/g, ' ');
    ok(/FortiGates 3 1 not connected/.test(kp) && /Out of sync 1/.test(kp) && /Switches 2 \/ 2/.test(kp) && /Expired 1/.test(kp) && /Tunnels 40 up 2 down/.test(kp) && /Changes waiting 1/.test(kp), 'tiles: ' + kp);
    const lab = await p.$$eval('canvas', (x) => x.map((c) => c.getAttribute('aria-label') || ''));
    ok(lab.length === 6 && lab.every(Boolean), 'six charts with summaries: ' + lab.map((l) => l.slice(0, 30)).join(' | '));
    const ins = (await p.$eval('#ins', (x) => x.innerText)).replace(/\s+/g, ' ');
    ok(/1 FortiGates are not connected/.test(ins) && /1 FortiCare \/ FortiGuard licences have expired/.test(ins) && /2 switch ports are logging errors/.test(ins) && /Highest risk: FW-SYN-RUH/.test(ins), 'noticed: ' + ins);
    ok(/Upgrade 1 FortiGate-60F to 7\.2\.8/.test(await p.textContent('#sug')) && /second administrator approves/.test(await p.textContent('#sug')), 'next steps are proposals');
    ok(/\+40 not connected to FortiManager/.test(await p.textContent('#risk')), 'risk with its reasons');
    const l1 = await p.$$eval('#lic tbody tr', (x) => x.length); await p.click('[data-lf="all"]'); const l2 = await p.$$eval('#lic tbody tr', (x) => x.length);
    ok(l1 === 3 && l2 === 5, 'licence chips: due ' + l1 + ', all ' + l2);
    ok(/No active FortiCare support: FW-SYN-RUH/.test(await p.textContent('#nosup')), 'devices without support named');
    { // the brand's page for each (zybPageFor: the Safari brand manages FortiGates on FortiGate Administration and switches on the H3C Switch Manager)
      const [fh, sh] = await p.evaluate(() => ['fortigate-fleet.html', 'network-engineer.html'].map((x) => (window.zybPageFor ? window.zybPageFor(x) : x)));
      ok(!!(await p.$('#fw a[href="' + fh + '"]')) && !!(await p.$('#sw a[href="' + sh + '"]')), 'Manage links into the four-eyes workflows (' + fh + ', ' + sh + ')'); }
    ok(!(await p.evaluate(() => window.PWN)) && /<img src=x/.test(await p.textContent('#fw')), 'a hostile name stays text');
    // in-page management: propose from a row, from a suggestion; switch task only on Cisco IOS; backup
    p.on('dialog', (d) => d.accept('not in the change window'));
    await p.click('[data-fwp="FW-SYN-JED"]'); await p.selectOption('#actf select[name=type]', 'firmware-upgrade'); await p.fill('#actf [name=version]', '7.2.8'); await p.fill('#actf [name=window]', '2026-12-05T02:00'); await p.fill('#actf [name=rollback]', 'previous image (synthetic)'); await p.fill('#actf [name=reason]', 'bring to the approved FortiOS (synthetic)'); await p.click('#actf button[type=submit]');
    await p.waitForFunction(() => /FGCH-000001/.test(document.getElementById('chg').textContent), null, { timeout: 8000 });
    const pr = POSTS.find((x) => x[1] === '/api/soc/fortimanager/changes'); ok(pr && pr[2].type === 'firmware-upgrade' && pr[2].devices.join() === 'FW-SYN-JED' && pr[2].version === '7.2.8' && pr[2].window === '2026-12-05T02:00' && pr[2].rollback === 'previous image (synthetic)' && /approved FortiOS/.test(pr[2].reason), 'propose from a FortiGate row: ' + JSON.stringify(pr && pr[2]));
    ok(!(await p.$('[data-dec]')), 'an operator sees no Approve');
    // network detection coverage (Use Case Library): only the network use cases, the tile, the sources with how to connect
    await p.waitForSelector('#ucc:not([hidden])'); const ut = await p.textContent('#ucc');
    ok(/1 of 2 network use cases have their data · 1 alert\(s\) in 30 days/.test(ut) && /DNS queries/.test(ut) && /not connected/.test(ut) && /domain controllers' DNS analytical log/.test(ut) && !/Brute force/.test(ut), 'network use cases only, with the source to connect');
    ok(/Network detection\s*50%\s*1 of 2 use cases have data/.test(await p.$eval('#kp', (e) => e.innerText)) && !(await p.evaluate(() => window.PWN)), 'the tile; a hostile rule name stays text');
    // the FortiGate poll: when, FortiManager / standalone, a failed poll as text; each row says how it is reached; CPU / memory from metrics
    const fp = await p.textContent('#fwpoll');
    ok(/Polled .* · 2 through FortiManager · 1 standalone \(read directly\)/.test(fp) && /last poll had errors/.test(fp) && /no answer from 10\.0\.100\.2:8443/.test(fp) && !(await p.evaluate(() => window.PWN)), 'the poll status: ' + fp.slice(0, 160));
    ok(/standalone/.test(await p.textContent('#fw tbody tr:nth-child(' + (1 + (await p.$$eval('#fw tbody tr', (L) => L.findIndex((r) => /FW-SYN-JED/.test(r.textContent))))) + ')')) && /44/.test(await p.textContent('#fw')), 'a row: standalone, CPU from metrics');
    ok(/The last FortiGate poll had errors/.test(await p.textContent('#ins')), 'the failed poll in what the AI noticed');
    // Microsoft Dynamics 365: slow on the network side - the tile, the figures against its normal, its two checks only, the name as text
    await p.waitForSelector('#dync:not([hidden])'); const dy = await p.textContent('#dync');
    ok(/Dynamics 365\s*slow\s*round trip 240 ms · wait 310 ms/.test(await p.$eval('#kp', (e) => e.innerText)), 'the Dynamics tile');
    ok(/Network round trip 240 ms \(normally 90 ms\) · service wait 310 ms \(normally 300 ms\)/.test(dy) && /The network path to Dynamics 365 is slower than usual/.test(dy) && !/Other app/.test(dy) && /<img src=x/.test(dy) && !(await p.evaluate(() => window.PWN)), 'the Dynamics card: figures, the finding, only its checks, names as text');
    // Dynamics 365 performance: where the slowdown sits (one form for everyone), the counts, the slow form (its hostile name as
    // text), findings with what to do; the tile; no person named
    await p.waitForSelector('#dpc:not([hidden])'); const dp = await p.textContent('#dpc');
    ok(/One form is slow for everyone who opens it/.test(dp) && /p95 form load 1,600 ms \(normally 1,500 ms\) · 90 form loads in 24 h · 1 slow form\(s\) · 2 slow quer\(ies\) · 1 person\(s\) slower than their usual · 1 heavy batch job\(s\) in business hours/.test(dp), 'the Dynamics performance card: where and the counts');
    ok(/Ask the Dynamics partner to trace this form/.test(dp) && /PayrollReport <img src=x onerror="window.__xss=1"> 9,000 ms \(normally 2,000 ms\)/.test(dp) && !(await p.evaluate(() => window.__xss)) && !/nora\.syn|omar\.syn|sara\.syn/.test(dp), 'findings with what to do, the slow form as text, no person named');
    ok(/Dynamics 365 p95\s*1,600 ms/.test(await p.$eval('#kp', (e) => e.innerText)), 'the Dynamics performance tile');
    // web filtering per FortiGate: the estate's FortiGates joined to their browsing counts (any case); one sends no web-filter log
    await p.waitForSelector('#webc:not([hidden])'); const wt = await p.textContent('#webc');
    ok(/FW-SYN-RUH/.test(wt) && /9,000/.test(wt) && /30 - a policy gap/.test(wt) && /FW-SYN-JED/.test(wt) && /no web-filter log from it in 24 h/.test(wt) && /not in the estate/.test(wt) && /Top applications: YouTube, Teams/.test(wt), 'web filtering per FortiGate');
    ok(/Web filtering\s*5% blocked\s*30 risky let through/.test(await p.$eval('#kp', (e) => e.innerText)) && !(await p.evaluate(() => window.PWN)), 'the tile; a hostile device name stays text');
    // single sign-on, operator: the AD group mapping (2 groups) and the proposal waiting; the on / off switch is for administrators
    await p.waitForSelector('#ssoc:not([hidden])'); let so = await p.textContent('#ssoc');
    ok(/2 AD group\(s\) mapped · SSG-000003 proposed/.test(so) && /1 admin/.test(so) && /1 operator/.test(so) && /AD group mapping SSG-000003 waiting for a second administrator/.test(so), 'SSO for an operator: ' + so.replace(/\s+/g, ' ').slice(0, 160));
    // firmware status: the tile, per vendor and model (with what FortiGuard offers), the plans of both - a hostile error stays text
    ok(/Firmware on target 4 \/ 6 2 behind/.test((await p.$eval('#kp', (x) => x.innerText)).replace(/\s+/g, ' ')), 'firmware tile: ' + (await p.$eval('#kp', (x) => x.innerText)).replace(/\s+/g, ' ').slice(-80));
    const fs1 = await p.textContent('#fwst');
    ok(/FortiGates: 2 of 3 on target/.test(fs1) && /H3C switches: 2 of 4 on target/.test(fs1) && /1 without a target/.test(fs1) && /branch 7\.2\.10 · newest 7\.4\.7/.test(fs1) && /no target set/.test(fs1), 'firmware per vendor and model');
    ok(/H3FW-000001/.test(fs1) && /failed/.test(fs1) && !(await p.evaluate(() => window.PWN)) && !!(await p.$('#fwp a[href="h3c-switches.html"]')), 'the plans, each opening its module; the error as text');
    ok(JSON.stringify(await p.evaluate(() => Chart.getChart(document.getElementById('cv-fwv')).data.labels)) === JSON.stringify(['FortiGate-60F', 'H3C S5130S-28S-EI']), 'the compliance chart covers both vendors');
    await p.click('[data-sugp="0"]'); ok(/1 FortiGates|FW-SYN-JED/.test(await p.textContent('#acth')) && (await p.$eval('#actf [name=version]', (x) => x.value)) === '7.2.8', 'Propose this pre-fills the suggestion'); await p.click('#actx');
    ok(!!(await p.$('[data-swp="SW-SYN-CISCO"]')) && !(await p.$('[data-swp="SW-SYN-01"]')), 'switch tasks only on Cisco IOS');
    await p.click('[data-swp="SW-SYN-CISCO"]'); await p.fill('#actf [name=interface]', 'GigabitEthernet1/0/5'); await p.fill('#actf [name=reason]', 'shut the unused port (synthetic)'); await p.click('#actf button[type=submit]');
    await p.waitForTimeout(500); const tp = POSTS.find((x) => x[1] === '/api/soc/netops/tasks'); ok(tp && tp[2].device === 's2' && tp[2].type === 'port-shutdown' && tp[2].params.interface === 'GigabitEthernet1/0/5', 'switch task proposed by id: ' + JSON.stringify(tp && tp[2]));
    await p.click('#bkall'); await p.waitForTimeout(400); ok(POSTS.some((x) => x[1] === '/api/soc/netops/ncm/backup'), 'back up all configurations');
    await p.close();
    // the proposer cannot approve; a second administrator approves; an operator runs
    WHO = { user: 'op.syn', role: 'admin' }; p = await open(); await p.waitForSelector('[data-dec]'); await p.click('[data-dec$="|approved"]'); await p.waitForTimeout(500);
    ok(FCH[0].status === 'proposed', 'the proposer cannot approve (server four-eyes)'); await p.close();
    WHO = { user: 'adm2.syn', role: 'admin' }; p = await open(); await p.waitForSelector('[data-dec]'); await p.click('[data-dec$="|approved"]'); await p.waitForSelector('[data-run]');
    ok(FCH[0].status === 'approved' && FCH[0].decided_by === 'adm2.syn', 'a second administrator approves');
    p.on('dialog', (d) => d.accept()); await p.click('[data-run]'); await p.waitForTimeout(500); ok(FCH[0].status === 'done', 'run after approval'); await p.close();
    // single sign-on, administrator: on, provider, MFA; a default role for unmapped people is flagged
    WHO = { user: 'adm3.syn', role: 'admin' }; p = await open(); await p.waitForSelector('#ssoc:not([hidden])'); let sa = await p.textContent('#ssoc');
    ok(/On · ADFS · 3 AD group\(s\) mapped/.test(sa) && /MFA required/.test(sa) && /in no mapped group gets the viewer role/.test(sa) && /Single sign-on\s*on\s*ADFS · MFA required/.test(await p.$eval('#kp', (e) => e.innerText)), 'SSO for an administrator: on, provider, MFA, the default-role risk');
    await p.close(); SSOCFG = {}; p = await open(); await p.waitForSelector('#ssoc:not([hidden])');
    ok(/Not set up: people sign in with platform accounts and 2FA/.test(await p.textContent('#ssoc')), 'SSO not set up: how, and accounts with 2FA stay'); await p.close();
    // no Dynamics check (or the synthetic engine not reachable): no card
    // Dynamics 365 performance not connected: what to connect, no tile
    DPX.cleanup(); DPX = dynPerf({ configured: false }); p = await open(); await p.waitForSelector('#dpc:not([hidden])');
    ok(/Not connected yet/.test(await p.textContent('#dpc')) && /Monitoring and telemetry parameters/.test(await p.textContent('#dpc')) && !/Dynamics 365 p95/.test(await p.$eval('#kp', (e) => e.innerText)), 'Dynamics performance not connected: what to connect'); await p.close();
    DPOFF = true; DPX.cleanup();
    // Wireless (H3C): no engine → no card; connected and read → the tile, the controller, APs up per AP group, busiest radio, overlaps,
    // weak share, rogue count, findings - client counts only; not connected → what to connect, no tile
    p = await open(); await p.waitForTimeout(600); ok(await p.$eval('#wlc', (x) => x.hidden) && !/Wi-Fi APs up/.test(await p.$eval('#kp', (e) => e.innerText)), 'no wireless engine: no card, no tile'); await p.close();
    WLX = await wlan(); p = await open(); await p.waitForSelector('#wlc:not([hidden])'); await p.waitForFunction(() => /AP group/.test(document.getElementById('wl').textContent));
    const wlt = await p.textContent('#wl');
    ok(/Wi-Fi APs up 5 \/ 6 16 client\(s\) now/.test((await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ')), 'the Wi-Fi tile');
    ok(/WX2880X-SYN/.test(wlt) && /5 of 6 AP\(s\) up · 16 client\(s\) \(10 staff, 6 guest\)/.test(wlt) && /2 co-channel overlap\(s\)/.test(wlt) && /25% of clients on a weak signal/.test(wlt) && /1 foreign \/ rogue radio\(s\)/.test(wlt) && /AP-05 5 GHz ch 149 · 82%/.test(wlt) && /AP-03 is not running/.test(wlt), 'the wireless card: ' + wlt.slice(0, 260));
    ok(/office\s*2 \/ 3/.test(wlt) && !/0a1b-2c3d|nora\.syn|user\d+\.syn/.test(wlt) && !(await p.evaluate(() => window.__xss)), 'APs up per AP group; no client identity, no markup'); await p.close();
    WLX.cleanup(); WLX = await wlan({ configured: false }); p = await open(); await p.waitForSelector('#wlc:not([hidden])');
    ok(/No H3C wireless controller yet/.test(await p.textContent('#wl')) && !/Wi-Fi APs up/.test(await p.$eval('#kp', (e) => e.innerText)), 'wireless not connected: what to connect, no tile'); await p.close(); WLX.cleanup(); WLX = null;
    // DLP: no engine → no card; read → the tile, the state, every channel (web uploads first-class here) with what to connect, the data
    // types, high-risk / approvals on the list - counts only; installed but not read → what to connect, no tile
    p = await open(); await p.waitForTimeout(600); ok(await p.$eval('#dlc', (x) => x.hidden) && !/DLP open findings/.test(await p.$eval('#kp', (e) => e.innerText)), 'no DLP engine: no card, no tile'); await p.close();
    DLPV = dlpView(); p = await open(); await p.waitForSelector('#dlc:not([hidden])'); await p.waitForFunction(() => /Channel/.test(document.getElementById('dl').textContent));
    const dlt = (await p.textContent('#dl')).replace(/\s+/g, ' ');
    ok(/DLP open findings 4 1 high risk/.test((await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ')) && await p.$eval('#kp [data-dl]', (t) => /bad/.test(t.className)), 'the DLP tile (red: a high-risk finding)');
    ok(/4 open finding\(s\) · 1 high risk · 2 medium · 4 of 6 channel\(s\) reading · 1 proposal\(s\) waiting for approval · web uploads: 2 finding\(s\)/.test(dlt), 'the DLP line: risk, channels reading, approvals, web uploads');
    ok(/Web uploads \(FortiGate\)/.test(dlt) && /Forward the synthetic print logs/.test(dlt) && /Payment card 3 in 1 finding/.test(dlt) && /1 high-risk DLP finding\(s\) - Web uploads \(FortiGate\) 1/.test(dlt), 'channels with what to connect, data types, high-risk findings');
    ok(!/omar\.syn|Customers\.xlsx/.test(dlt) && !(await p.evaluate(() => window.__xss)) && await p.$eval('#dl a[href="dlp-center.html"]', () => true).catch(() => false), 'counts only, no markup, links to DLP Detection & Response'); await p.close();
    DLPV = dlpView({ at: null, kpis: {}, channels: dlpView().channels.map((c) => Object.assign({}, c, { state: c.channel === 'camera' ? 'off' : 'not read', findings: 0, high: 0, connect: c.channel === 'camera' ? null : 'Forward the synthetic ' + c.channel + ' logs' })) });
    p = await open(); await p.waitForSelector('#dlc:not([hidden])');
    ok(/DLP is installed but has not read any source yet - first: Outbound email/.test(await p.textContent('#dl')) && !/DLP open findings/.test(await p.$eval('#kp', (e) => e.innerText)), 'DLP not read yet: what to connect, no tile'); await p.close(); DLPV = null;
    // Azure: no engine → no card; not connected → one line and no tile; read → the tile (red: a management port open to the internet),
    // the egress rows (TLS inspected named), the open-port rows with VM / NSG / rule as text, public IPs, VNets per region, the hybrid link
    // "not read", links to the Maintain tabs
    p = await open(); await p.waitForTimeout(600); ok(await p.$eval('#azc', (x) => x.hidden) && !/Azure VMs/.test(await p.$eval('#kp', (e) => e.innerText)), 'no Azure summary: no card, no tile'); await p.close();
    AZV = AZF.azNotConnected(); p = await open(); await p.waitForSelector('#azc:not([hidden])');
    ok(/Azure is not connected yet - Integration Hub → Microsoft Azure \(Connect Azure\)/.test(await p.textContent('#az')) && !/Azure VMs/.test(await p.$eval('#kp', (e) => e.innerText)), 'Azure not connected: one line, no tile'); await p.close();
    AZV = AZF.azView(); p = await open(); await p.waitForSelector('#azc:not([hidden])'); await p.waitForFunction(() => /Egress/.test(document.getElementById('az').textContent));
    const azt = (await p.textContent('#az')).replace(/\s+/g, ' ');
    ok(/Azure VMs 2 \/ 4 1 high risk/.test((await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ')) && await p.$eval('#kp [data-az]', (t) => /bad/.test(t.className)), 'the Azure tile (red: a management port open to the internet)');
    ok(await p.$eval('#az [data-azeg="login.microsoftonline.com"]', (r) => /ok/.test(r.textContent)) && await p.$eval('#az [data-azeg="management.azure.com"]', (r) => /TLS inspected/.test(r.textContent)), 'the egress rows: ok / TLS inspected');
    ok((await p.$$('#az [data-azport]')).length === 1 && azt.includes(AZF.HOST_VM) && azt.includes(AZF.HOST_NSG + ' · allow-rdp') && /RDP 3389/.test(azt) && /1 VM\(s\) reachable from the internet/.test(azt), 'the open-port rows: VM, NSG and rule as text');
    ok(/1 VM\(s\) with a public IP · 1 public IP\(s\) attached to nothing/.test(azt) && /VNets: 2 · uaenorth: 3 VM\(s\), 1 VNet\(s\)/.test(azt) && /Hybrid link \(VPN \/ ExpressRoute gateways\): not read/.test(azt) && /2 of 4 VM\(s\) running · 1 high risk · no backup 1 · critical patches 1 · approvals waiting 2/.test(azt), 'public IPs, VNets per region, hybrid not read, the counts: ' + azt.slice(0, 300));
    ok(!(await p.evaluate(() => window.__xss)) && !(await p.$('#az img')) && !(await p.$('#az b[onclick]')) && await p.$eval('#az a[href="azure-cloud.html#maintain=ports"]', () => true).catch(() => false) && await p.$eval('#az a[href="azure-cloud.html#maintain=connection"]', () => true).catch(() => false), 'hostile names stay text; links to Open ports and Connection'); await p.close();
    AZV = AZF.azClean(); p = await open(); await p.waitForSelector('#kp [data-az]'); ok(await p.$eval('#kp [data-az]', (t) => /\bok\b/.test(t.className)), 'all clear: a green Azure tile'); await p.close();
    // Azure performance in the same card (Azure Monitor, counts only): healthy; overloaded / an anomaly in the attention tone; not read →
    // what to do, never zeros; the summary failing → no card, the rest of the page renders. Each opens Azure Cloud Servers → Performance
    const PFV = (o) => Object.assign({ at: new Date(Date.now() - 1800000).toISOString(), read: 4, not_read: 0, not_collected: 0, throttled: false, errors: {}, running: 4, running_read: 4, running_not_read: 0, cpu_high: 0, mem_low: 0, overloaded: 0, downsize: 1, idle: 0, anomalies: 0 }, o || {});
    const COV = { servers_seen: 4, servers_expected: 4, known_missing: 0, subscriptions: { visible: 1, read: 1, no_reader: 0, not_in_list: 0, not_visible: 0 }, unread_subscriptions: 0, sections_not_read: [], truncated: [], unknown_power: 0, gaps: 0 };
    const azPf = async () => { await p.waitForSelector('#az [data-azperf]'); return [await p.$eval('#az [data-azperf]', (e) => e.getAttribute('data-azperf')), (await p.textContent('#az')).replace(/\s+/g, ' ')]; };
    AZV = Object.assign(AZF.azClean(), { performance: PFV(), coverage: COV, arc: null, rightsizing: { under: 1, over: 0, idle: 0, schedule: 0, anomalies: 0 } }); p = await open(); await p.waitForSelector('#azc:not([hidden])');
    { const [st, t] = await azPf(); ok(st === 'ok' && /Performance \(Azure Monitor, 7 days\): healthy 4 of 4 running VM\(s\) read · downsize 1 · idle 0 · read /.test(t) && await p.$eval('#az [data-azperf] a', (a) => a.getAttribute('href')) === 'azure-cloud.html#performance' && !(await p.$('#az [data-azperf] ~ ul .dot.warn')), 'performance healthy, opening Performance: ' + t.slice(0, 200));
      ok(/Azure VMs 4 \/ 4 running \/ total · all 4 seen/.test((await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ')), 'the tile: servers seen'); } await p.close();
    AZV = Object.assign(AZF.azClean(), { performance: PFV({ running_read: 3, running_not_read: 1, cpu_high: 1, mem_low: 1, overloaded: 2, anomalies: 1 }), coverage: Object.assign({}, COV, { servers_expected: 6, unread_subscriptions: 1 }) }); p = await open(); await p.waitForSelector('#azc:not([hidden])');
    { const [st, t] = await azPf(); ok(st === 'attention' && /needs attention 3 of 4 running VM\(s\) read, 1 not read/.test(t) && /2 VM\(s\) overloaded \(p95 CPU over 85 %: 1, under 10 % memory free: 1\)/.test(t) && /1 VM\(s\) with unusual use in the last 24 h/.test(t) && (await p.$$('#az [data-azperf] + ul .dot.warn')).length === 2 && await p.$eval('#az [data-azperf] .pill', (e) => /warn/.test(e.className)), 'overloaded and the anomaly: the attention tone: ' + t.slice(0, 300));
      ok(/4 of 6 seen/.test(await p.$eval('#kp', (e) => e.innerText)) && await p.$eval('#kp [data-az]', (t) => /warn/.test(t.className)), 'the tile: amber, 4 of 6 seen'); } await p.close();
    AZV = Object.assign(AZF.azClean(), { performance: null, coverage: COV }); p = await open(); await p.waitForSelector('#azc:not([hidden])');
    { const [st, t] = await azPf(); ok(st === 'none' && /Performance \(Azure Monitor\): not read Azure performance metrics not read yet - Read now on Azure Cloud Servers → Performance; the app needs the Reader role .*management\.azure\.com:443/.test(t) && !/overloaded|downsize 0/.test(t), 'not read: guidance, never zeros: ' + t.slice(0, 300)); } await p.close();
    AZV = Object.assign(AZF.azClean(), { performance: PFV({ running_read: 0, running_not_read: 4, read: 0, errors: { 403: 4 }, overloaded: null, cpu_high: null, mem_low: null, downsize: null, idle: null, anomalies: null }) }); p = await open(); await p.waitForSelector('#azc:not([hidden])');
    { const [st, t] = await azPf(); ok(st === 'none' && /Azure refused the metrics \(HTTP 403\): give the app the Reader role/.test(t), 'refused: the Reader role'); } await p.close();
    AZFAIL = true; p = await open(); await p.waitForTimeout(800);
    ok(await p.$eval('#azc', (x) => x.hidden) && !/Azure VMs/.test(await p.$eval('#kp', (e) => e.innerText)) && (await p.$$('#kp .t, #kp > *')).length > 2, 'the summary failing: no Azure card, the rest of the page renders'); await p.close();
    AZFAIL = false; AZV = null;
    // Email signatures - the Exchange Online dependency: no engine → no card; the tile (red: a ZYB-SIG- rule missing), the runner failing
    // with why (a timeout reaching Exchange Online), the rules, the push and its throughput, the logo not reachable, data quality, links;
    // the runner refusing the sign-in; not set up → the empty state, no tile; a hostile template name stays text; counts only
    p = await open(); await p.waitForTimeout(600); ok(await p.$eval('#sgc', (x) => x.hidden) && !/Email signatures/.test(await p.$eval('#kp', (e) => e.innerText)), 'no signature engine: no card, no tile'); await p.close();
    SIGV = sigView(); p = await open(); await p.waitForSelector('#sgc:not([hidden])'); await p.waitForFunction(() => /Exchange Online runner/.test(document.getElementById('sg').textContent));
    const sgt = (await p.$eval('#sg', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/Email signatures 80%/.test((await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ')) && await p.$eval('#kp [data-sg]', (t) => /bad/.test(t.className)), 'the signature tile (red: a rule missing)');
    ok(/Exchange Online runner PowerShell from the platform server failing Exchange Online did not answer in time - check that the platform server reaches outlook\.office365\.com/.test(sgt), 'the runner: failing, a timeout to Exchange Online: ' + sgt.slice(0, 300));
    ok(/Last read-back failed .* timeout/.test(sgt) && /ZYB-SIG- transport rules 1 in sync 1 missing/.test(sgt), 'the read-back and the rules in sync / missing');
    ok(/8 in sync · 2 out of date · 0 failed · 0 not deployed/.test(sgt) && /last batch: 50 mailbox\(es\) in 100 s \(30 a minute\)/.test(sgt), 'the mailbox push and its throughput');
    ok(/Hosted logo .*not reachable HTTP 404/.test(sgt) && /4 of 50 people miss something/.test(sgt) && /40 of 50 people have their signature \(80%\) · 1 approval\(s\) waiting/.test(sgt), 'the logo, data quality, coverage and approvals');
    ok(await p.$eval('#sg a[href="email-signatures.html#deploy"]', () => true).catch(() => false) && await p.$eval('#sg a[href="email-signatures.html#quality"]', () => true).catch(() => false) && await p.$eval('#sg a[href="email-signatures.html#settings"]', () => true).catch(() => false), 'links to the Email Signatures sections');
    ok(!(await p.evaluate(() => window.__xss)) && !(await p.$('#sg img')) && !/@/.test(sgt), 'no markup, counts only'); await p.close();
    SIGV = sigView({ transport: { rules: 2, in_sync: 2, drifted: 0, missing: 0, failed: 0 }, mailbox: { in_scope: 10, in_sync: 10, out_of_date: 0, failed: 0, not_deployed: 0 }, approvals_waiting: { versions: 0, deployments: 0, total: 0 }, exo: { ready: true, runner: { state: 'failed', at: '2026-12-07T06:00:00Z', why: 'auth' } }, logo: { set: true, reachable: true, checked_at: '2026-12-07T06:00:00Z' } });
    p = await open(); await p.waitForSelector('#sgc:not([hidden])'); await p.waitForFunction(() => /Exchange Online runner/.test(document.getElementById('sg').textContent));
    ok(/Exchange Online refused the sign-in/.test(await p.textContent('#sg')) && /reachable/.test(await p.textContent('#sg')) && await p.$eval('#kp [data-sg]', (t) => /\bok\b/.test(t.className)), 'a sign-in refused is told apart from a timeout; all in sync: a green tile'); await p.close();
    SIGV = sigView({ set_up: false, templates: { total: 0 } }); p = await open(); await p.waitForSelector('#sgc:not([hidden])');
    ok(/Email signatures not set up yet/.test(await p.textContent('#sg')) && !(await p.$('#kp [data-sg]')), 'not set up: the empty state, no tile'); await p.close(); SIGV = null;
    const keepDyn = DYNV; DYNV = null; p = await open(); await p.waitForTimeout(800); ok(await p.$eval('#dync', (x) => x.hidden) && !/Dynamics 365/.test(await p.$eval('#kp', (e) => e.innerText)), 'no Dynamics check: no card, no tile'); await p.close(); DYNV = keepDyn;
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open(); ok(!(await p.$('[data-fwp],[data-swp],[data-dec],[data-run]')) && await p.$eval('#bkall', (x) => x.hidden), 'a viewer has no actions'); await p.waitForTimeout(600); ok(await p.$eval('#ssoc', (x) => x.hidden), 'a viewer: no sign-in card (neither is readable)'); await p.close();
    CONNECTED = false; p = await open(); ok(/Nothing connected yet/.test(await p.textContent('#none')) && /connect FortiManager/.test(await p.textContent('#none')), 'nothing connected: where to connect'); await p.close();
    ok(fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8').includes('"h": "network-estate.html"') && / network-estate\.html /.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    // Microsoft 365 backup as a network dependency: the storage targets reachable (NAS path, S3, Azure), the egress to Graph and the
    // Microsoft sign-in (a network class vs a Graph answer), throughput, the learned window and an overlap with business hours; the
    // tile with the Operations Command colours; links into Microsoft 365 Backup's sections; not set up: a note, no tile; module off: nothing
    CONNECTED = true; WHO = { user: 'op.syn', role: 'operator' };
    p = await open(); await p.waitForTimeout(600); ok(await p.$eval('#mbc', (x) => x.hidden) && !/Microsoft 365 backup/.test(await p.$eval('#kp', (e) => e.innerText)), 'no backup summary (404): no card, no tile'); await p.close();
    MBV = m365View(); p = await open(); await p.waitForSelector('#mbc:not([hidden])'); await p.waitForFunction(() => /Storage target/.test(document.getElementById('mb').textContent));
    { const mbt = (await p.textContent('#mb')).replace(/\s+/g, ' ');
      ok(/Microsoft 365 backup 98% protected · RPO 11 h/.test((await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ')) && await p.$eval('#kp [data-mb]', (t) => /\bok\b/.test(t.className)), 'the backup tile, green');
      ok(/NAS-SYN <img src=x onerror=window\.__xss=1>\s*NAS \/ local path\s*reachable/.test(mbt) && /S3-SYN\s*S3 endpoint\s*reachable/.test(mbt), 'each storage target with its reachability: ' + mbt.slice(0, 300));
      ok(/Egress: graph\.microsoft\.com reachable · login\.microsoftonline\.com reachable/.test(mbt), 'the egress to Graph and the sign-in');
      ok(/Throughput: Mailboxes 42\.5 MB\/s · OneDrive 61 MB\/s/.test(mbt) && /window 20:00-6:00/.test(mbt) && /learned quieter window 21:00-3:00 UTC/.test(mbt) && !/overlaps business hours/.test(mbt), 'throughput, the window and the learned suggestion');
      ok(/Mailboxes 116\/120 · OneDrive 118\/118 · SharePoint 28\/30/.test(mbt) && /restore test: passed/.test(mbt) && /immutable on/.test(mbt), 'coverage, restore test, immutability');
      ok(await p.$eval('#mb a[href="m365-backup.html#storage"]', () => true).catch(() => false) && await p.$eval('#mb a[href="m365-backup.html#coverage"]', () => true).catch(() => false), 'links into the sections');
      ok(!(await p.evaluate(() => window.__xss)) && !(await p.$('#mb img')), 'a hostile target name stays text'); }
    await p.close();
    MBV = m365View({ network: Object.assign({}, m365View().network, { egress: { graph: 'timeout', login: 'dns', at: new Date().toISOString() }, targets: [{ id: 'nas1', label: 'NAS-SYN', kind: 'local', reach: 'path', at: new Date().toISOString() }, { id: 'az', label: 'AZ-SYN', kind: 'azure', reach: 'auth', at: null }], window: { start: 16, end: 22 }, window_overlaps_business: true }),
      storage: [{ id: 'nas1', label: 'NAS-SYN', kind: 'local', role: 'primary', reach: 'path', days_to_full: null, immutable: false }] });
    p = await open(); await p.waitForSelector('#mbc:not([hidden])'); await p.waitForFunction(() => /Storage target/.test(document.getElementById('mb').textContent));
    { const mbt = (await p.textContent('#mb')).replace(/\s+/g, ' ');
      ok(/NAS-SYN\s*NAS \/ local path\s*path/.test(mbt) && /AZ-SYN\s*Azure Blob\s*auth/.test(mbt), 'targets not reachable, with the reason');
      ok(/graph\.microsoft\.com timed out · login\.microsoftonline\.com name not resolved/.test(mbt) && /a network failure from the platform server/.test(mbt), 'the egress failure named as a network problem');
      ok(/overlaps business hours 7:00-18:00/.test(mbt), 'a window overlapping business hours is called out');
      ok(await p.$eval('#kp [data-mb]', (t) => /bad/.test(t.className)), 'a target not reachable: a red tile'); }
    await p.close();
    MBV = m365View({ configured: false, note: 'Microsoft 365 Backup is not set up yet - connect the backup app and a storage target' }); p = await open(); await p.waitForSelector('#mbc:not([hidden])');
    ok(/not set up yet - connect the backup app and a storage target/.test(await p.textContent('#mb')) && !/Microsoft 365 backup/.test(await p.$eval('#kp', (e) => e.innerText)), 'not set up: what to connect, no tile'); await p.close();
    MBV = m365View(); M365OFF = true; const q0 = mbQ.length; p = await open(); await p.waitForTimeout(900);
    ok(await p.$eval('#mbc', (x) => x.hidden) && !/Microsoft 365 backup/.test(await p.$eval('#kp', (e) => e.innerText)) && mbQ.length === q0, 'module off (brand): no card, no tile, no request'); await p.close(); M365OFF = false; MBV = null;
    // Post-quantum & TLS (zyb-pqc.js): no engine → no card; healthy → counts only, green (PQ not deployed is not red), the network counts
    // (IPsec classical-only DH, SSH host-key types), the roadmap phase; F grade → red, high-priority vulnerable listed; not read → guidance; failing → hidden
    p = await open(); await p.waitForTimeout(600); ok(await p.$eval('#pqcc', (x) => x.hidden), 'no post-quantum summary: no card'); await p.close();
    PQV = PQF.pqView(); p = await open(); await p.waitForSelector('#pqcc:not([hidden])');
    { const t = (await p.textContent('#pqcn')).replace(/\s+/g, ' ');
      ok(await p.$eval('#pqcn [data-pq]', (x) => x.getAttribute('data-pq')) === 'ok', 'healthy: green - post-quantum not deployed yet is not red');
      ok(/34 crypto asset\(s\) read, 5 not read · 70.5% quantum-vulnerable \/ 15.4% hybrid \/ 0% PQ · high priority 0/.test(t) && /grade F 0 · grade C 0 · still accepting TLS 1.0 \/ 1.1: 0/.test(t), 'healthy: counts: ' + t.slice(0, 300));
      ok(/4 tunnel\(s\) · classical-only DH 3 · hybrid ML-KEM 1/.test(t) && /6 service\(s\) · host keys 3 rsa, 2 ed25519 · hybrid key exchange 1/.test(t) && /phase 1 of 5 - Inventory \(66.7%\)/.test(t), 'network counts and roadmap phase');
      ok(await p.$eval('#pqcn a[href="pqc-readiness.html"]', () => true).catch(() => false), 'links to Post-Quantum Readiness'); }
    await p.close();
    PQV = PQF.pqBad(); p = await open(); await p.waitForSelector('#pqcc:not([hidden])');
    ok(await p.$eval('#pqcn [data-pq]', (x) => x.getAttribute('data-pq')) === 'bad' && /2 TLS endpoint\(s\) graded F/.test(await p.textContent('#pqcn')) && /4 high-priority asset\(s\)/.test(await p.textContent('#pqcn')), 'F grade: red, with the F and high-priority items'); await p.close();
    PQV = PQF.pqView({ high_priority_vulnerable: 2 }); p = await open(); await p.waitForSelector('#pqcc:not([hidden])');
    ok(await p.$eval('#pqcn [data-pq]', (x) => x.getAttribute('data-pq')) === 'warn', 'high-priority vulnerable: amber'); await p.close();
    PQV = PQF.pqNone(); p = await open(); await p.waitForSelector('#pqcc:not([hidden])');
    ok(/Nothing read yet - run a TLS scan/.test(await p.textContent('#pqcn')) && !/ 0 not read/.test(await p.textContent('#pqcn')), 'not read: guidance, no zeros'); await p.close();
    PQV = 'fail'; p = await open(); await p.waitForTimeout(800);
    ok(await p.$eval('#pqcc', (x) => x.hidden) && !(await p.$eval('#main', (x) => x.hidden)), 'the summary failing: the card is hidden, the page renders'); await p.close(); PQV = null;
    // ISP load (zyb-isp.js): no engine → no card; healthy → counts and ISP link names, a bullet per link that opens ISP Load filtered to it;
    // saturated + forecast → red, findings listed (also in the AI insights strip); hostile ISP name stays text; not connected → what to connect; failing → hidden
    p = await open(); await p.waitForTimeout(600); ok(await p.$eval('#ispc', (x) => x.hidden), 'no ISP load summary: no card'); await p.close();
    ISV = ISF.isView(); p = await open(); await p.waitForSelector('#ispc:not([hidden]) #ispb [role=button]');
    { const t = (await p.textContent('#ispn')).replace(/\s+/g, ' ');
      ok(await p.$eval('#ispn [data-isp]', (x) => x.getAttribute('data-isp')) === 'ok' && /2 of 2 ISP link\(s\) up · busiest ISP-SYN fibre 42 % · 0 out of SLA · 0 saturation forecast\(s\) · 0 FortiGate\(s\) imbalanced/.test(t), 'ISP healthy: green, counts and the busiest link: ' + t.slice(0, 200));
      ok((await p.$$('#ispb [role=button]')).length === 2 && await p.$eval('#ispn a[href="isp-load.html"]', () => true).catch(() => false), 'a bullet per ISP link, and a link to ISP Load');
      await Promise.all([p.waitForURL(/isp-load\.html\?link=FGT-SYN-01%2Fwan1$/, { timeout: 8000 }), p.click('#ispb [role=button] >> nth=0')]);
      ok(/isp-load\.html\?link=FGT-SYN-01%2Fwan1$/.test(p.url()), 'clicking a link bullet opens ISP Load filtered to that link: ' + p.url()); }
    await p.close();
    ISV = ISF.isBad('ISP-SYN <img src=x onerror=window.__xss=1>'); p = await open(); await p.waitForSelector('#ispc:not([hidden]) #ispb [role=button]');
    { const t = (await p.textContent('#ispn')).replace(/\s+/g, ' ');
      ok(await p.$eval('#ispn [data-isp]', (x) => x.getAttribute('data-isp')) === 'bad' && /at 96 % \(95th percentile\)/.test(t) && /reaches 90 % in about 12 days/.test(t), 'saturated + forecast: red, the findings listed');
      ok(/ISP-SYN <img src=x onerror=window.__xss=1>/.test(t) && !(await p.$('#ispn img')) && !(await p.evaluate(() => window.__xss)), 'a hostile ISP name stays text');
      await p.waitForFunction(() => /ISP: .*at 96 %/.test(document.getElementById('ne-ins').innerText), null, { timeout: 8000 }).catch(() => null);
      ok(/ISP: .*at 96 % \(95th percentile\)/.test(await p.$eval('#ne-ins', (e) => e.innerText)), 'the saturated ISP link goes into the AI insights strip'); }
    await p.close();
    ISV = ISF.isNone(); p = await open(); await p.waitForSelector('#ispc:not([hidden]) [data-isp="none"]');
    { const t = await p.textContent('#ispn'); ok(/Not measured yet - Send the FortiGate traffic logs with "Log Allowed Traffic: All Sessions"/.test(t) && !/0 of 0/.test(t) && !(await p.$('#ispb [role=button]')), 'ISP not connected: what to connect, no zeros, no chart'); }
    await p.close();
    ISV = 'fail'; p = await open(); await p.waitForTimeout(800);
    ok(await p.$eval('#ispc', (x) => x.hidden) && !(await p.$eval('#main', (x) => x.hidden)), 'the ISP summary failing: the card is hidden, the page renders'); await p.close(); ISV = null;
    // the fleet trend and the AI insights strip (vendor/zyb-viz.js, vendor/zyb-insights.js)
    { const KI = async (q) => q.evaluate(() => ({ ins: (document.getElementById('ne-ins').innerText || '').replace(/\s+/g, ' '), ts: document.getElementById('ne-ts').innerText.replace(/\s+/g, ' '),
        st: document.querySelector('#ne-ts figure') ? document.querySelector('#ne-ts figure').getAttribute('data-state') : null, band: !!document.querySelector('#ne-ts [data-zv-band]'), anom: !!document.querySelector('#ne-ts [data-zv-anomaly]'),
        sm: document.querySelectorAll('#ne-sm .zv-sm > [role=listitem]').length }));
      const go = async (re) => { const q = await open(); await q.waitForFunction((r) => new RegExp(r, 'i').test(document.getElementById('ne-ins').innerText), re, { timeout: 10000 }).catch(() => null); return q; };
      OWH = null; let q = await go('not on the server'), X = await KI(q);
      ok(/1 of 3 FortiGate\(s\) not connected/.test(X.ins) && /1 licence\(s\) expired/.test(X.ins) && /1 FortiGate\(s\) with no active FortiCare support/.test(X.ins) && /2 device\(s\) behind the firmware target/.test(X.ins), 'rule items from the estate read');
      ok(/history is not available \(the history is not on the server yet - run the update\)/.test(X.ins) && X.st === 'not-read' && /No history to chart/.test(X.ts), 'no history endpoint: the strip and the chart say so: ' + X.ins.slice(0, 200));
      ok(/Needs more data/i.test(X.ins), 'the need item keeps its place in the strip'); await q.close();
      OWH = OW.owHist({ empty: true }); q = await go('no sample'); X = await KI(q);
      ok(/no sample in the last 7 days yet/.test(X.ins) && X.st === 'not-read', 'history answered with no sample: said, not drawn as 0'); await q.close();
      OWH = OW.owHist({ spike: 'fw_attention' }); q = await go('unusually high'); X = await KI(q);
      ok(/FortiGates needing attention is 11 - unusually high/.test(X.ins), 'synthetic spike: an unusual-value insight: ' + X.ins.slice(0, 240));
      ok(X.band && X.anom && X.sm === 4, 'trend chart with its band, the anomaly point and 4 small multiples'); await q.close();
      OWH = OW.owHist({ hours: 5 }); q = await go('needs'); X = await KI(q);
      ok(/needs 4 more hours of history \(5 of 9\)/.test(X.ins), 'short history: needs more data: ' + X.ins.slice(0, 240)); await q.close();
      OWH = null; }
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' network-estate checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
