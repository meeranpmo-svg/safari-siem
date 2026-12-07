// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// FortiGate Administration (fortigate-admin.html) with the REAL engines' output (the generated POC data: FortiManager poll, audit and
// merge over SYNTHETIC FortiGates) behind a stub server: the fleet tiles filter the cards; a FortiGate opens with its health, next steps
// and the rule base with each rule's problems; a rule fix (disable / log all) and a package install are proposed with a reason; the
// FortiOS fix of a failed test; VPN / SD-WAN and licences; an approver approves another person's change, the proposer and the person
// who asked the AI do not get Approve; Run of an approved rule fix; the AI answer and a hostile rule name stay text; a viewer has no
// change controls and no rule base; FortiManager not set up says so; POC mode; menu and installer.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node fortigate-admin.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), SIEM = path.resolve(__dirname, '../../backend/siem');
// Dynamics 365 performance through the real engine over SYNTHETIC telemetry: DPALL makes every form slower at once
const DPF = require(path.join(SIEM, 'tests/dynamics-perf-fixtures')), { fakeApi, tmpDir, quietLog } = require(path.join(SIEM, 'tests/soc-fakes')), { createState } = require(path.join(SIEM, 'engine/soc/state'));
const dpDir = tmpDir(), dpAll = DPF.world();
dpAll["by key = 'all', day"] = DPF.days('all', [1500, 1520, 1480, 1510, 1500, 1495, 1505], 6000, 300);
dpAll['by key = f, day'] = [...DPF.days('CustTable', [800, 820, 790, 810, 805, 800, 815], 4000), ...DPF.days('PayrollReport', [2000, 2100, 1900, 2050, 2000, 1950, 2100], 9000), ...DPF.days('LedgerJournal', [1000, 1020, 990, 1010, 1000, 1005, 995], 5000)];
const mkDp = (W, conf) => { const a = fakeApi({ realRanks: true }), d = path.join(dpDir, String(Math.random()).slice(2)); fs.mkdirSync(d); require(path.join(SIEM, 'engine/netops/dynamics-perf')).register(a, { state: createState({ dir: d, log: quietLog }), log: quietLog, config: { _paths: { secrets: path.join(d, 'secrets.json') }, secrets: {} }, now: () => DPF.NOW, dynPerfFetch: DPF.fakeFetch(W, []) });
  if (conf) a.call('PUT', '/api/soc/netops/dynamics/perf/settings', { role: 'admin', user: 'ada.syn', body: DPF.SET }); return a; };
const DPAPI = { none: mkDp(DPF.world(), false), forms: mkDp(DPF.world(), true), all: mkDp(dpAll, true) }; let DPM = 'none';
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>';
const win = {}; new Function('window', fs.readFileSync(path.join(DASH, 'vendor/zyb-poc-fgtadmin.js'), 'utf8'))(win);
const LANX = require(path.resolve(__dirname, '../../backend/siem/engine/netops/fgt-admin')).createFgtAdmin({ fmg: () => null, fwAudit: () => null, config: {},
  netops: () => ({ inventory: { list: () => [{ id: 'fortigate601', name: 'primaryfirewall', vendor: 'fortigate', ip: '10.0.100.2', site: 'HQ <b>x</b>' }] },
    poller: { snapshot: () => ({ at: Date.now() - 60000, ok: true, sources: ['ping', 'api'], errors: [], system: { model: 'FortiGate 601E', version: 'v7.2.10', cpu_pct: 34, mem_pct: 41, sessions: 1200 }, tunnels: [{ name: 'to-jed', status: 'up' }], paths: [], interfaces: [{}] }) } }) });
// Policy & Objects through the REAL engine (engine/netops/fgt-manage.js) over a SYNTHETIC FortiOS for the LAN FortiGate
const SIEMD = path.resolve(__dirname, '../../backend/siem'), FOS = require(path.join(SIEMD, 'tests/fgt-manage-fixtures')).fortios();
const MDIR = require('fs').mkdtempSync(require('path').join(require('os').tmpdir(), 'fgtm-ui-')), MAPI = fakeApi({ realRanks: true });
const MDEPS = { state: require(path.join(SIEMD, 'engine/soc/state')).createState({ dir: MDIR }), config: { _paths: { secrets: require('path').join(MDIR, 'secrets.json') }, secrets: { netops: {} } }, log: { info() {}, warn() {}, error() {} },
  fgtHttp: { getRaw: FOS.getRaw }, netopsInstance: { inventory: { list: () => [{ id: 'fortigate601', name: 'primaryfirewall', vendor: 'fortigate', ip: '10.0.100.2' }], get: () => ({ id: 'fortigate601', ip: '10.0.100.2' }), credentials: () => ({ api: { token: 'ReadKeySynthetic0123456789', port: 8443 } }) }, poller: { snapshot: () => ({ at: Date.now(), ok: true, sources: ['api'], errors: [], system: {} }) } }, noTimers: true, now: () => Date.now() };
MDEPS.config.state_dir = MDIR;
require(path.join(SIEMD, 'engine/netops/fgt-manage')).register(MAPI, MDEPS); require(path.join(SIEMD, 'engine/netops/fgt-config')).register(MAPI, MDEPS);
const FLEET = win.ZYB_POC[0].data(), DEVV = (n0) => JSON.parse(JSON.stringify(win.ZYB_POC[1].data({ pathname: '/x/' + encodeURIComponent(n0) })));
let ACLS = [{ id: 'web', kind: 'url', adom: 'Sites', target: '3', label: 'Web <b>exceptions</b>', default_action: 'block' }, { id: 'netusers', kind: 'usergroup', adom: 'Sites', target: 'INTERNET-USERS', ldap_server: 'AD-SYN', label: 'Internet users' }, { id: 'other', kind: 'address', adom: 'root', target: 'X', label: 'Other ADOM list' }]; const putAcl = [], vpnReads = [];
let WHO = { user: 'nora.syn', role: 'operator' }, posted = [], MODE = 'ok', AION = true, duty = [], SIEMUP = true; const siemQ = [];
// H3C Wireless through the real engine over the simulated WX controller (tests/ui/wlan-stub.js); WLM null = not installed (404)
const { wlan } = require('./wlan-stub'); let WLM = null, WLS = null;
// the SSL / TLS certificate scans (SYNTHETIC, the certificate module's view shape): HQ's admin certificate expiring in 9 days,
// JED's valid; the others not scanned; CERTM null = the certificate module not installed (404)
let CERTM = null; const CERTP = [];
const CEP = (id, host, port, state, days, sc) => ({ id, label: host, host, port, state, days_left: days, retired: false, scan: Object.assign({ ok: true, subject: 'fgt.synthetic.test', issuer: 'Synthetic CA', not_after_iso: '2026-12-11', trusted: true, fingerprint256: 'AB:CD' }, sc || {}) });
function dev(name) { const d = DEVV(name); if (d.rules && d.rules[3]) d.rules[3].name = XSS; if (WHO.role === 'viewer') { delete d.rules; delete d.tests; d.rules_note = 'The rule base is shown to analysts and above.'; }
  d.changes = [{ id: 'FGCH-000001', type: 'policy-edit', title: 'Disable the rule 4 on ' + name, devices: [name], reason: 'unused (synthetic)', status: 'proposed', proposed_by: 'ai:security-admin', requested_by: 'nora.syn', executed_here: true, history: [] },
    { id: 'FGCH-000002', type: 'policy-edit', title: 'Log all traffic of the rule 3', devices: [name], reason: 'no logging (synthetic)', status: 'proposed', proposed_by: 'omar.syn', executed_here: true, history: [] },
    { id: 'FGCH-000003', type: 'policy-edit', title: 'Disable the rule 6', devices: [name], reason: 'shadowed (synthetic)', status: 'approved', proposed_by: 'omar.syn', decided_by: 'syed.syn', executed_here: true, history: [] },
    { id: 'FGCH-000004', type: 'firmware-upgrade', title: 'Upgrade FortiOS', devices: [name], version: '7.2.10', from: ['7.2.8'], window: '2026-12-05T02:00', reason: 'patch (synthetic) ' + XSS, rollback: 'previous image (synthetic)', path_note: null, offered: false, status: 'verifying', pending: [name], proposed_by: 'omar.syn', decided_by: 'syed.syn', executed_here: false, history: [] }];
  d.fw = { at: new Date().toISOString(), current: '7.2.8', latest: '7.4.7', latest_branch: '7.2.10', newer: ['7.4.7', '7.2.10'], offered: 2 }; d.adom = 'Sites'; d.sslvpn = { sessions: 3, users: 2, without_mfa: 1, local_users: 5, local_no_2fa: 1, tokens: { total: 10, assigned: 6, available: 3, locked: 1, expiring: 0 } }; return d; }
// Azure Cloud Servers' summary - SYNTHETIC (fixtures/azure-summary.js); AZV null = not installed (404)
const AZF = require('./fixtures/azure-summary'); let AZV = null;
(async () => {
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    // MODE 'lan': no FortiManager, one FortiGate added on the LAN by its management IP - through the REAL engine (fgt-admin.js) over a
    // synthetic inventory + poller snapshot (from the field: a LAN FortiGate did not appear here)
    if (MODE === 'lan' && /^\/api\/soc\/netops\/fortigate-admin\/(manage|config)\//.test(u.pathname)) { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', async () => { const r = await MAPI.call(req.method, u.pathname + u.search, { role: WHO.role, user: WHO.user, body: b ? JSON.parse(b) : undefined }); json(r.status, r.body); }); return; }
    if (MODE === 'lan' && u.pathname === '/api/soc/netops/fortigate-admin' && req.method === 'GET') return json(200, Object.assign(LANX.view(), { role: WHO.role }));
    if (MODE === 'lan' && /^\/api\/soc\/netops\/fortigate-admin\/devices\//.test(u.pathname)) { try { return json(200, LANX.device(decodeURIComponent(u.pathname.split('/').pop()), WHO.role)); } catch (e) { return json(e.code || 500, { error: e.message }); } }
    if (u.pathname === '/api/soc/netops/fortigate-admin' && req.method === 'GET') return MODE === 'off' ? json(503, { error: 'FortiManager is not set up in the SIEM - an administrator connects it in the Integration Hub' }) : json(200, Object.assign({}, FLEET, { role: WHO.role }, AION ? {} : { ai: { enabled: false, reason: 'AI switched off in config' } }));
    const m = /^\/api\/soc\/netops\/fortigate-admin\/devices\/(.+)$/.exec(u.pathname); if (m && req.method === 'GET') return json(200, dev(decodeURIComponent(m[1])));
    if (u.pathname === '/api/soc/fortimanager/sslvpn') { vpnReads.push(WHO.role); return WHO.role === 'viewer' ? json(403, { error: 'requires role operator' }) : json(200, { devices: [{ device: 'FGT-JED-01-POC', sessions: [{ user: 'sara.syn', mfa: 'fortitoken', remote_ip: '198.51.100.7', since: new Date(Date.now() - 3600e3).toISOString(), tunnel_ip: '10.212.134.10' }, { user: 'omar<b>x</b>', mfa: null, remote_ip: '203.0.113.9', since: null, tunnel_ip: '10.212.134.11' }], local_no_2fa: ['old.local'], tokens: [{ serial: 'FTKMOB0000000001', status: 'active', user: 'sara.syn' }, { serial: 'FTKMOB0000000003', status: 'locked', user: null }] }] }); }
    if (u.pathname === '/api/soc/fortimanager/access-lists' && req.method === 'GET') return json(200, { lists: ACLS, kinds: { url: 'Web filter URL list', address: 'Address group', usergroup: 'Firewall user group (LDAP)' }, url_actions: ['block', 'allow', 'exempt', 'monitor'] });
    if (u.pathname === '/api/soc/fortimanager/access-lists' && req.method === 'PUT') { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const j = JSON.parse(b); putAcl.push(j); ACLS = j.lists; json(200, { lists: ACLS }); }); return; }
    if (u.pathname === '/api/soc/netops/siem-presence' && req.method === 'POST') { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const q = JSON.parse(b); siemQ.push(q); if (!SIEMUP) return json(502, { error: 'down' });
      json(200, { servers: q.servers.map((x) => Object.assign({ name: x.name, ip: x.ip }, x.name === 'FGT-HQ-01-POC' ? { state: 'receiving', last_log: Date.now() - 60000, events_24h: 88000 } : x.name === 'FGT-JED-01-POC' ? { state: 'silent', last_log: Date.now() - 20 * 3600000, why: 'no log for 20 h <b>x</b>' } : { state: 'none', why: 'no log from this FortiGate in 30 days' })) }); }); return; }
    if (req.method === 'POST' && u.pathname.startsWith('/api/soc/')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const body = b ? JSON.parse(b) : {}; posted.push({ url: u.pathname, body });
      if (/\/ask$/.test(u.pathname)) return json(200, { answer: 'Disable rule 4: ' + XSS, proposed: ['FGCH-000009', 'NAC-00004', 'SUP-00002'] });
      if (/\/run$/.test(u.pathname)) return json(200, { id: 'FGCH-000003', status: 'done', history: [{ what: 'status enable → disable in package branch-POC - install the package to send it to the FortiGate' }] });
      return json(200, { id: 'FGCH-000010', title: 'synthetic', status: 'proposed' }); }); return; }
    if (u.pathname === '/api/soc/duty/items') { duty.push({ engineer: u.searchParams.get('engineer'), status: u.searchParams.get('status') });
      return json(200, { total: 2, items: [{ id: 'DI-1', engineer: 'fortigate', severity: 'high', title: 'FGT-JED-01-POC changed outside FortiManager ' + XSS, target: 'FGT-JED-01-POC', status: 'investigating' },
        { id: 'DI-2', engineer: 'fortigate', severity: 'medium', title: 'FortiOS behind on FGT-HQ-01-POC', target: 'FGT-HQ-01-POC', status: 'open' }] }); }
    if (u.pathname === '/api/itam/certs' && req.method === 'GET') return CERTM ? json(200, { endpoints: [CEP('CE-0001', '10.20.0.1', 8443, 'expiring', 9, { subject: 'hq-fw.synthetic.test <img src=x onerror="window.__xss=1">' }), CEP('CE-0002', '10.21.0.1', 443, 'valid', 200, { subject: 'jed-fw.synthetic.test', issuer: 'jed-fw.synthetic.test', self_signed: true })] }) : json(404, { error: 'not found' });
    if (u.pathname === '/api/itam/certs/endpoints' && req.method === 'POST') { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { CERTP.push(JSON.parse(b)); json(200, { id: 'CE-0003' }); }); return; }
    if (u.pathname === '/api/itam/certs/scan' && req.method === 'POST') { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { CERTP.push({ scan: JSON.parse(b || '{}') }); json(200, { ok: true }); }); return; }
    if (u.pathname === '/api/soc/netops/h3c-wlan') return WLM && WLS ? WLS[WLM].get(WHO.role).then((x) => json(x.status, x.body)) : json(404, { error: 'not found' });
    if (u.pathname === '/api/soc/netops/dynamics/perf') return DPAPI[DPM].call('GET', u.pathname, { role: WHO.role, user: WHO.user }).then((x) => json(x.status, x.body));
    if (u.pathname === '/api/itam/azure-cloud/summary') return AZV ? json(200, AZV) : json(404, { error: 'not found' });
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'down (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/fortigate-admin.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async (q, sel) => { const p = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => (d.type() === 'confirm' ? d.accept() : d.accept(/rejected/.test(d.message()) ? 'not now (synthetic)' : 'unused for 90 days, owner confirmed (synthetic)')));
    await p.goto(base + (q || '?standalone=1')); await p.waitForSelector(sel || '#fleet:not([hidden])', { timeout: 15000 }); await p.waitForTimeout(300); return p; };
  try {
    let p = await open();
    const kp = (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/FortiGates 5/.test(kp) && /Not connected 1/.test(kp) && /Any-to-any rules 1/.test(kp), 'tiles: ' + kp.slice(0, 160));
    ok((await p.$$('#cards .fg')).length === 5 && /not connected/.test(await p.textContent('#ins')), 'five FortiGates and the insights');
    await p.click('#kp [data-f="down"]'); ok((await p.$$('#cards .fg')).length === 1, 'a tile filters'); await p.click('#clr'); ok((await p.$$('#cards .fg')).length === 5, '✕ show all');
    // SIEM: does each FortiGate send its logs - each card, a tile
    await p.waitForFunction(() => /\d+ \/ \d+/.test((document.querySelector('#siemt .v') || {}).textContent || ''));
    ok(/SIEM ✓/.test(await p.textContent('.fg[data-dev="FGT-HQ-01-POC"]')) && /SIEM silent/.test(await p.textContent('.fg[data-dev="FGT-JED-01-POC"]')) && /not in SIEM/.test(await p.textContent('.fg[data-dev="FGT-NEOM-01-POC"]')), 'each FortiGate card: its logs in the SIEM or not');
    ok(/1 \/ 5/.test(await p.textContent('#siemt')) && /4 not sending logs/.test(await p.textContent('#siemt')), 'the tile');
    ok(siemQ.length >= 1 && siemQ[0].servers.length === 5, 'asked once for the fleet');
    ok(/no log for 20 h <b>x<\/b>/.test(await p.getAttribute('.fg[data-dev="FGT-JED-01-POC"] .siemp', 'title')), 'why on hover, escaped');
    await p.click('#kp [data-f="down"]'); ok(await p.waitForFunction(() => /1 \/ 5/.test((document.getElementById('siemt') || {}).textContent || ''), null, { timeout: 5000 }).then(() => true, () => false), 'a filter redraw keeps the tile'); await p.click('#clr');
    // the AI Security Administrator: status and its open work across the fleet
    await p.waitForFunction(() => /FortiOS behind/.test(document.getElementById('aiw').innerText));
    ok(/AI on/.test(await p.textContent('#aistat')) && /changed outside FortiManager/.test(await p.textContent('#aiw')) && /FGT-HQ-01-POC/.test(await p.textContent('#aiw')) && duty.some((d) => d.engineer === 'fortigate' && d.status === 'open'), 'AI: status and its open work, the whole fleet');
    ok(/ai-team\.html#engineer=AI%20Firewall%20Engineer%20\(FortiGate\)/.test(await p.$eval('#aiw a', (a) => a.getAttribute('href'))) && !(await p.evaluate(() => window.PWN)) && /<img/.test(await p.textContent('#aiw')), 'AI: link to all its work; its titles stay text');
    await p.click('[data-aiq="Why is the audit score low, and what fixes it fastest?"]'); ok((await p.inputValue('#q')) === 'Why is the audit score low, and what fixes it fastest?', 'AI: a suggested question'); await p.fill('#q', '');
    await p.click('.fg[data-dev="FGT-JED-01-POC"]'); await p.waitForSelector('#dev:not([hidden])');
    ok(/on FGT-JED-01-POC/.test(await p.textContent('#aiwf')) && /changed outside FortiManager/.test(await p.textContent('#aiw')) && !/FGT-HQ-01-POC/.test(await p.textContent('#aiw')), 'AI: on a FortiGate, only its work');
    ok(/FGT-JED-01-POC/.test(await p.textContent('#h1')) && /package Sites\/branch-POC/.test(await p.textContent('#sub')), 'the FortiGate with its package');
    ok(/SIEM silent/.test(await p.textContent('#h1')), 'the FortiGate: its SIEM state in the header');
    ok(/Changed outside FortiManager|changed outside/i.test(await p.textContent('#next')), 'next steps');
    const rows = await p.$$('#tab tbody tr'); ok(rows.length >= 5 && /unused/.test(await p.textContent('#tab')) && /no-log/.test(await p.textContent('#tab')), 'the rule base with each rule\'s problems');
    ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(await p.textContent('#tab')), 'a hostile rule name stays text');
    const rf = await p.getAttribute('#next [data-rf]', 'data-rf'); await p.click('#next [data-rf]');
    ok(rf && await p.$eval('#rf', (e) => e.value) === rf && (await p.$$eval('#tab tbody tr', (L, f) => L.every((r) => r.textContent.indexOf(f) >= 0), rf)), 'a next step opens the rules it means (' + rf + ')');
    await p.selectOption('#rf', 'unused'); const nUnused = (await p.$$('#tab tbody tr')).length; ok(nUnused >= 1 && /unused/.test(await p.textContent('#tab')), 'filtered to unused rules');
    await p.click('#tab [data-pe="disable"]'); await p.waitForTimeout(400);
    let pr = posted.find((x) => x.url === '/api/soc/fortimanager/changes'); ok(pr && pr.body.type === 'policy-edit' && pr.body.op === 'disable' && pr.body.devices[0] === 'FGT-JED-01-POC' && Number.isInteger(pr.body.policyid) && /owner confirmed/.test(pr.body.reason), 'a rule fix proposed with a reason');
    ok(await p.$eval('#tabs [data-tab="changes"]', (b) => b.classList.contains('on')), 'after proposing, the Changes tab');
    await p.click('#tabs [data-tab="rules"]'); await p.selectOption('#rf', 'unused'); await p.fill('#rq', 'old'); ok((await p.$$('#tab tbody tr')).length <= nUnused && await p.$eval('#rq', (e) => e.value) === 'old', 'rule search keeps its text');
    await p.click('#tabs [data-tab="audit"]'); ok(/config system|set /.test(await p.textContent('#tab')) || (await p.$$('#tab pre.fix')).length > 0, 'failed tests with the FortiOS fix');
    await p.click('#tabs [data-tab="vpn"]'); ok(/hc-internet/.test(await p.textContent('#tab')) && /missed/.test(await p.textContent('#tab')), 'SD-WAN with the SLA missed');
    await p.click('#tabs [data-tab="changes"]');
    ok(!(await p.$('#tab [data-dec][data-id="FGCH-000001"]')), 'the person who asked the AI does not get Approve');
    ok(!!(await p.$('#tab [data-dec="approved"][data-id="FGCH-000002"]')), 'another person\'s change can be approved');
    await p.click('#tab [data-dec="approved"][data-id="FGCH-000002"]'); await p.waitForTimeout(300); ok(posted.some((x) => /FGCH-000002\/decide$/.test(x.url) && x.body.decision === 'approved'), 'approve');
    await p.click('#tabs [data-tab="changes"]'); await p.click('#tab [data-run="FGCH-000003"]'); await p.waitForTimeout(400); ok(posted.some((x) => /FGCH-000003\/run$/.test(x.url)) && /install the package/.test(await p.textContent('#err')), 'run an approved rule fix');
    await p.click('#tabs [data-tab="propose"]'); await p.selectOption('#pt', 'install-package'); await p.fill('#pr', 'send the rule fixes to the FortiGate (synthetic)'); await p.click('#pgo'); await p.waitForTimeout(300);
    pr = posted.filter((x) => x.url === '/api/soc/fortimanager/changes').pop(); ok(pr.body.type === 'install-package' && pr.body.package === 'Sites/branch-POC', 'propose installing the package');
    // firmware: what FortiGuard offers this FortiGate; an upgrade with its window and how to go back; the plan waits for the poll
    await p.click('#tabs [data-tab="propose"]'); ok(/FortiGuard offers this FortiGate: 7\.2\.10 on its branch · newest 7\.4\.7/.test(await p.textContent('#fwoff')) && await p.getAttribute('#pv', 'placeholder') === '7.2.10', 'the offered versions beside the form');
    await p.selectOption('#pt', 'firmware-upgrade'); await p.fill('#pv', '7.2.10'); await p.fill('#pw', '2026-12-05T02:00'); await p.fill('#pb', 'previous image + backup (synthetic)'); await p.fill('#pr', 'patch release (synthetic text)'); await p.click('#pgo'); await p.waitForTimeout(300);
    pr = posted.filter((x) => x.url === '/api/soc/fortimanager/changes').pop(); ok(pr.body.type === 'firmware-upgrade' && pr.body.version === '7.2.10' && pr.body.window === '2026-12-05T02:00' && pr.body.rollback === 'previous image + backup (synthetic)', 'upgrade plan body: ' + JSON.stringify(pr.body));
    await p.click('#tabs [data-tab="changes"]'); const ct = await p.textContent('#tab');
    ok(/the poll checks FortiOS 7\.2\.10 - still behind/.test(ct) && /not offered/.test(ct) && /window 2026-12-05 02:00/.test(ct) && /Back: previous image/.test(ct) && !(await p.$('#tab [data-done="FGCH-000004"]')), 'verifying: what the poll waits for, not offered said, no second Mark done');
    // SSL VPN & MFA: counts on the tab, the people connected for operators - who has no FortiToken said, names escaped
    await p.click('#tabs [data-tab="vpn2"]'); await p.waitForFunction(() => /Connected now/.test(document.getElementById('tab').textContent) && /sara\.syn/.test(document.getElementById('tab').textContent), null, { timeout: 8000 });
    const vt = await p.textContent('#tab');
    ok(/Without FortiToken\s*1/.test(vt) && /FortiTokens\s*10\s*6 assigned · 3 free · 1 locked/.test(vt), 'the counts: without FortiToken, tokens');
    ok(/omar<b>x<\/b>/.test(vt) && /none - password only/.test(vt) && !(await p.$('#tab td b b')) && /fortitoken/.test(vt) && /old\.local/.test(vt) && /locked/.test(vt), 'who is connected, the one without FortiToken, the locked token; escaped');
    // allow / block: one entry of a list named for this ADOM; the website action only for a URL list; a proposal with the value
    await p.click('#tabs [data-tab="acl"]'); await p.waitForSelector('#al');
    ok((await p.$$eval('#al option', (L) => L.map((o) => o.value))).join() === 'web,netusers' && /Web <b>exceptions<\/b>/.test(await p.textContent('#al')), 'the lists of this ADOM only, escaped');
    ok(!(await p.$eval('#aal', (e) => e.hidden)), 'a URL list: the action is asked');
    await p.fill('#av', 'files.example.com'); await p.selectOption('#aact', 'block'); await p.fill('#ar', 'block the file-sharing site, request from IT security (synthetic)'); await p.click('#ago'); await p.waitForTimeout(300);
    pr = posted.filter((x) => x.url === '/api/soc/fortimanager/changes').pop();
    ok(pr.body.type === 'access-list' && pr.body.list === 'web' && pr.body.op === 'add' && pr.body.value === 'files.example.com' && pr.body.action === 'block' && pr.body.package === 'Sites/branch-POC', 'a website block proposed: ' + JSON.stringify(pr.body));
    await p.click('#tabs [data-tab="acl"]'); await p.waitForSelector('#al'); await p.selectOption('#al', 'netusers'); ok(await p.$eval('#aal', (e) => e.hidden), 'an LDAP group: no website action');
    await p.selectOption('#aop', 'remove'); await p.fill('#av', 'CN=Contractors,OU=Groups,DC=syn,DC=local'); await p.fill('#ar', 'contract ended - no internet (synthetic)'); await p.click('#ago'); await p.waitForTimeout(300);
    pr = posted.filter((x) => x.url === '/api/soc/fortimanager/changes').pop(); ok(pr.body.list === 'netusers' && pr.body.op === 'remove' && /^CN=Contractors/.test(pr.body.value) && pr.body.action === undefined, 'an LDAP group removed: proposed without an action');
    ok(!(await p.$('#nadd')), 'an operator does not name lists');
    await p.fill('#q', 'which rules can go?'); await p.click('#askb'); await p.waitForFunction(() => /Disable rule 4/.test(document.getElementById('ans').textContent));
    ok(posted.some((x) => /fortigate-admin\/ask$/.test(x.url) && /FGT-JED-01-POC/.test(x.body.question)) && !(await p.evaluate(() => window.PWN)) && /different person/.test(await p.textContent('#ans')), 'the AI asked about this FortiGate; its answer stays text');
    ok(/FGCH-000009 in the Changes tab/.test(await p.textContent('#ans')) && JSON.stringify(await p.$$eval('#ans a', (L) => L.map((x) => x.getAttribute('href')))) === JSON.stringify(['fortigate-nac.html', 'ndr.html']), 'each proposal says where it is approved (NAC, NDR linked)');
    await p.close();
    // an administrator names a list (an address group used by a deny rule) - kept with the others
    WHO = { user: 'syed.syn', role: 'admin' }; p = await open('?standalone=1#FGT-HQ-01-POC', '#dev:not([hidden])'); await p.click('#tabs [data-tab="acl"]'); await p.waitForSelector('#nadd');
    await p.fill('#nid', 'ip-block'); await p.fill('#nlb', 'Blocked IPs'); await p.selectOption('#nk', 'address'); await p.fill('#ntg', 'ZYB-BLOCKED'); await p.click('#nadd'); await p.waitForTimeout(300);
    ok(putAcl.length === 1 && putAcl[0].lists.length === 4 && putAcl[0].lists[3].id === 'ip-block' && putAcl[0].lists[3].kind === 'address' && putAcl[0].lists[3].adom === 'Sites' && putAcl[0].lists[3].target === 'ZYB-BLOCKED', 'an administrator names an address group: ' + JSON.stringify(putAcl[0] && putAcl[0].lists[3]));
    await p.close();
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open('?standalone=1#FGT-HQ-01-POC', '#dev:not([hidden])');
    ok(/analysts and above/.test(await p.textContent('#tab')) && await p.$eval('#pollb', (e) => e.hidden) && await p.$eval('#askc', (e) => e.hidden), 'a viewer: no rule base, no poll, no AI');
    await p.waitForFunction(() => /FortiOS behind on FGT-HQ-01-POC/.test(document.getElementById('aiw').innerText) && !/changed outside/.test(document.getElementById('aiw').innerText)); ok(!(await p.$eval('#aiview', (e) => e.hidden)), 'a viewer reads the AI\'s work, told asking needs an operator');
    await p.click('#tabs [data-tab="changes"]'); ok(!(await p.$('#tab [data-dec]')) && !(await p.$('#tab [data-run]')), 'a viewer has no change controls'); await p.close();
    WHO = { user: 'nora.syn', role: 'operator' }; AION = false; p = await open(); ok(/AI off - AI switched off in config/.test(await p.textContent('#aistat')) && await p.$eval('#askb', (b) => b.disabled), 'AI off: said, Ask disabled'); await p.close(); AION = true;
    MODE = 'off'; p = await browser.newPage(); p.on('pageerror', (x) => errs.push(x.message)); await p.goto(base + '?standalone=1'); await p.waitForTimeout(1200); ok(/not set up/.test(await p.textContent('#err')), 'FortiManager not set up: says so'); await p.close(); MODE = 'ok';
    WHO = { user: 'nora.syn', role: 'operator' }; p = await open('?poc=1&standalone=1'); ok((await p.$$('.zyb-poc-r.br')).length === 1 && (await p.$$('#cards .fg')).length === 5, 'POC: illustrative FortiGates, one ribbon'); await p.close();
    ok(fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8').includes('"h": "fortigate-admin.html"') && / fortigate-admin\.html( |$)/m.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    // Dynamics 365 through the FortiGates: not connected → what to connect; forms slow → the FortiGates are not implicated;
    // everything slower → the FortiGates under load / SD-WAN out of SLA, SSL inspection pointed at the fix page; no person
    MODE = 'on'; WHO = { user: 'nora.syn', role: 'operator' }; p = await open(); ok(await p.waitForFunction(() => /Monitoring and telemetry parameters/.test(document.getElementById('dp').textContent)).then(() => true, () => false), 'Dynamics not connected: what to connect'); await p.close();
    DPM = 'forms'; p = await open(); ok(await p.waitForFunction(() => /The FortiGates are not implicated/.test(document.getElementById('dp').textContent)).then(() => true, () => false) && /Particular forms are slow for everyone/.test(await p.textContent('#dp')), 'forms slow: not the FortiGates'); await p.close();
    DPM = 'all'; FLEET.devices.find((d) => d.name === 'FGT-HQ-01-POC').metrics.cpu = 93; FLEET.devices.find((d) => d.name === 'FGT-DMM-01-POC').links = [{ member: 'wan2 <b>x</b>', state: 'up', sla_ok: false }];
    p = await open(); ok(await p.waitForFunction(() => /Every Dynamics form is slower at once/.test(document.getElementById('dp').textContent)).then(() => true, () => false), 'everything slower');
    const dpt = await p.textContent('#dp');
    ok(/FGT-HQ-01-POC - CPU 93%/.test(dpt) && /FGT-JED-01-POC - memory 89%/.test(dpt) && /FGT-DMM-01-POC - SD-WAN wan2 <b>x<\/b> out of SLA/.test(dpt) && !/FGT-JUB-01-POC/.test(dpt) && /SSL deep inspection/.test(dpt) && /a second person approves/.test(dpt) && !/nora\.syn|omar\.syn|sara\.syn/.test(dpt), 'the FortiGate-side suspects (load, SD-WAN), SSL inspection to the fix page; no person, markup as text');
    await p.click('#dp [data-dpdev="FGT-HQ-01-POC"]'); ok(await p.waitForSelector('#dev:not([hidden])', { timeout: 10000 }).then(() => true, () => false), 'a suspect opens that FortiGate'); await p.close(); DPM = 'none';
    // a LAN FortiGate with no FortiManager: listed (via LAN), its detail opens with what the poller reads and what needs FortiManager
    MODE = 'lan'; WHO = { user: 'nora.syn', role: 'operator' }; p = await open();
    const lc = await p.textContent('#cards'); ok(/primaryfirewall/.test(lc) && /via LAN/.test(lc) && /HQ <b>x<\/b>/.test(lc) && /FortiOS v7\.2\.10/.test(lc), 'the LAN FortiGate is listed (via LAN), markup as text: ' + lc.slice(0, 160));
    ok(/FortiGates 1/.test((await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ')), 'counted in the tiles');
    await p.click('#cards .fg[data-dev="primaryfirewall"]'); await p.waitForSelector('#dev:not([hidden])');
    ok(/through FortiManager or as a standalone FortiGate/.test(await p.textContent('#tab')), 'its detail says what needs FortiManager / standalone');
    // Policy & Objects: read, the lint, where used (a hostile comment stays text), a plan proposed - the proposer cannot approve it
    await p.click('#tabs [data-tab="pobj"]'); await p.waitForSelector('#oread'); await p.click('#oread');
    ok(await p.waitForFunction(() => /Policies \(3\)/.test(document.getElementById('tab').textContent), null, { timeout: 10000 }).then(() => true, () => false), 'read: three policies');
    ok(/any-any\s*1/.test((await p.$eval('#tab', (e) => e.innerText)).replace(/\s+/g, ' ')) && /writing off \(read only\)/.test(await p.textContent('#tab')), 'the lint counts; writing off by default');
    await p.click('#tab [data-ofl="any-any"]'); ok((await p.$$('#tab table tbody tr')).length === 1, 'a lint tile filters the policies');
    await p.click('#osub [data-osub="addr"]'); const at = await p.textContent('#tab');
    ok(/OLD-HOST/.test(at) && /unused/.test(at) && /<img src=x onerror=alert\(1\)>/.test(at) && !(await p.evaluate(() => window.__xss)), 'addresses with where used; a hostile comment stays text');
    ok(await p.$eval('#tab [data-np="address-delete"][data-k="WEB-SRV"]', (b) => b.disabled && /in use/.test(b.title)), 'an address in use cannot be deleted (safe delete)');
    await p.click('#osub [data-osub="pol"]'); await p.click('#tab [data-np="policy-status"][data-k="1"]'); await p.waitForSelector('#ngo');
    ok(await p.$eval('#tab [data-nf="status"]', (s) => s.value) === 'disable', 'Disable opens the plan form, filled in');
    await p.fill('#nr', 'any-any rule found in the review'); await p.click('#ngo');
    ok(await p.waitForFunction(() => /FGPL-000001/.test(document.getElementById('tab').textContent) && /waiting for another person/.test(document.getElementById('tab').textContent), null, { timeout: 10000 }).then(() => true, () => false), 'proposed; the proposer cannot approve');
    ok(/PUT \/api\/v2\/cmdb\/firewall\/policy\/1 \{"status":"disable"\}/.test(await p.textContent('#tab')) && /\{"status":"enable"\}/.test(await p.textContent('#tab')), 'the exact call and its rollback are shown');
    await p.close();
    // another person (an administrator) approves; the run needs writing on and a write key; then it is done on the FortiGate
    WHO = { user: 'syed.syn', role: 'admin' }; p = await open('?standalone=1#primaryfirewall', '#dev:not([hidden])'); await p.click('#tabs [data-tab="pobj"]'); await p.waitForSelector('#osub');
    await p.click('#osub [data-osub="plans"]'); await p.click('#tab [data-pdec="approved"]');
    await p.waitForSelector('#tab [data-prun]', { timeout: 10000 }); await p.click('#tab [data-prun]');
    ok(await p.waitForFunction(() => /writing is switched off/.test(document.getElementById('err').textContent), null, { timeout: 10000 }).then(() => true, () => false), 'run refused while writing is off');
    await p.click('#owr'); await p.waitForFunction(() => /writing on - no write key/.test(document.getElementById('tab').textContent), null, { timeout: 10000 });
    await p.fill('#owk', 'WriteKeySynthetic0123456789'); await p.click('#owks'); await p.waitForFunction(() => /writing on(?! -)/.test(document.getElementById('tab').textContent), null, { timeout: 10000 });
    ok(!(await p.content()).includes('WriteKeySynthetic'), 'the write key is not on the page');
    await p.click('#osub [data-osub="plans"]'); await p.waitForSelector('#tab [data-prun]'); await p.click('#tab [data-prun]');
    ok(await p.waitForFunction(() => /FGPL-000001: done/.test(document.getElementById('err').textContent), null, { timeout: 10000 }).then(() => true, () => false) && FOS.db['firewall/policy'][0].status === 'disable', 'run by the approver: done on the FortiGate');
    // Configuration: a backup (the password removed), the FortiGate changed directly, a second backup marked outside the platform,
    // its difference; the download is offered to the administrator
    await p.click('#tabs [data-tab="cfg"]'); await p.waitForSelector('#cbk'); await p.click('#cbk');
    ok(await p.waitForFunction(() => /Revision 1 kept/.test(document.getElementById('err').textContent), null, { timeout: 10000 }).then(() => true, () => false), 'the first revision');
    FOS.db['firewall/address'].push({ name: 'ADDED-ON-THE-BOX', type: 'ipmask', subnet: '10.77.0.0 255.255.0.0' }); await p.click('#cbk');
    ok(await p.waitForFunction(() => /Revision 2 kept - changed outside the platform/.test(document.getElementById('err').textContent), null, { timeout: 10000 }).then(() => true, () => false), 'a change made on the FortiGate: outside the platform');
    await p.waitForSelector('#tab [data-cdiff]'); await p.click('#tab [data-cdiff]');
    ok(await p.waitForFunction(() => /\+    edit "ADDED-ON-THE-BOX"/.test(document.getElementById('tab').textContent), null, { timeout: 10000 }).then(() => true, () => false), 'the difference shows the added object');
    ok(!!(await p.$('#tab [data-cdl]')) && !(await p.content()).includes('SyntheticAdminSecret'), 'the download is offered to the administrator; the password is nowhere on the page');
    await p.close(); MODE = 'ok';
    // Wi-Fi behind the FortiGates: no module → no card; not connected → what to connect; read → APs, staff / guest, open SSIDs,
    // foreign radios, findings - counts only, a hostile SSID stays text
    WLS = { none: await wlan({ configured: false }), read: await wlan() };
    WHO = { user: 'nora.syn', role: 'operator' }; p = await open(); await p.waitForTimeout(800); ok(await p.$eval('#wlc', (e) => e.hidden), 'no wireless module: no card'); await p.close();
    WLM = 'none'; p = await open(); ok(await p.waitForFunction(() => /Integration Hub → H3C wireless controllers/.test(document.getElementById('wl').textContent), null, { timeout: 10000 }).then(() => true, () => false), 'wireless not connected: what to connect'); await p.close();
    WLM = 'read'; p = await open(); ok(await p.waitForFunction(() => /Access points up/.test(document.getElementById('wl').textContent), null, { timeout: 15000 }).then(() => true, () => false), 'the Wi-Fi card');
    const wt = await p.textContent('#wl'), wv = (await WLS.read.get('operator')).body;
    ok(/Access points up\s*5 \/ 6\s*1 down/.test(wt) && /Devices on Wi-Fi/.test(wt) && /staff \d+ · guest \d+/.test(wt) && /Foreign radios\s*[1-9]/.test(wt), 'APs up / down, staff and guest, foreign radios: ' + wt.replace(/\s+/g, ' ').slice(0, 260));
    ok(!(await p.evaluate(() => window.__xss)) && !/([0-9a-f]{2}[:-]){5}[0-9a-f]{2}/i.test(wt) && !!(await p.$('#wl a[href="h3c-wireless.html"]')), 'no client identity (no MAC), no markup, a link to H3C Wireless');
    ok(wv && wv.configured, 'the stub read the simulated controller'); await p.close(); WLM = null;
    Object.values(WLS).forEach((w) => w.cleanup());
    // certificate status: not installed → no card; the scans → expiring / valid / self-signed with days left, the rest not scanned
    // with "Monitor its certificate" (operator) sending host + the admin port asked; the device detail shows its own; markup as text
    WHO = { user: 'nora.syn', role: 'operator' }; p = await open(); await p.waitForTimeout(800); ok(await p.$eval('#certc', (e) => e.hidden), 'no certificate module: no card'); await p.close();
    CERTM = 'on'; p = await open(); ok(await p.waitForFunction(() => /expiring/.test(document.getElementById('cert').textContent), null, { timeout: 10000 }).then(() => true, () => false), 'the certificates card');
    const cct = (await p.textContent('#cert')).replace(/\s+/g, ' ');
    ok(/1 expiring within 30 days or expired/.test(cct) && /FGT-HQ-01-POC.*expiring 9 d left/.test(cct) && /FGT-JED-01-POC.*valid 200 d left.*self-signed/.test(cct) && /3 not in the certificate scans/.test(cct) && /10\.20\.0\.1:8443/.test(cct) && !(await p.evaluate(() => window.__xss)), 'expiring / valid / self-signed, days left, the endpoint; markup stays text: ' + cct.slice(0, 260));
    ok((await p.$$('#cert [data-certadd]')).length === 3, 'Monitor its certificate on the three not scanned');
    await p.click('#cert [data-certadd="FGT-NEOM-01-POC"]'); await p.waitForSelector('#cert [data-certport]');
    await p.fill('#cert [data-certport]', '70000'); await p.click('#cert [data-certgo]'); ok(await p.waitForFunction(() => /a number from 1 to 65535/.test(document.getElementById('err').textContent), null, { timeout: 5000 }).then(() => true, () => false) && !CERTP.length, 'a bad port: refused in the page, nothing sent');
    await p.fill('#cert [data-certport]', '8443'); await p.click('#cert [data-certgo]');
    ok(await p.waitForFunction(() => /Added to the certificate scans/.test(document.getElementById('err').textContent), null, { timeout: 8000 }).then(() => true, () => false), 'added to the scans');
    const add = CERTP.find((x) => x.host); ok(add && add.host === '10.23.0.1' && add.port === 8443 && add.deploy_target === 'fortigate' && /FGT-NEOM-01-POC/.test(add.label) && CERTP.some((x) => x.scan && x.scan.id === 'CE-0003'), 'host, the admin port asked, FortiGate target, then scanned: ' + JSON.stringify(CERTP));
    await p.close();
    p = await open('?standalone=1#FGT-HQ-01-POC', '#dev:not([hidden])'); ok(await p.waitForFunction(() => !document.getElementById('dcertc').hidden && /expiring/.test(document.getElementById('dcert').textContent), null, { timeout: 10000 }).then(() => true, () => false), 'the device detail shows its certificate'); await p.close();
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open(); await p.waitForFunction(() => /expiring/.test(document.getElementById('cert').textContent), null, { timeout: 10000 }); ok(!(await p.$('#cert [data-certadd]')), 'a viewer sees the status, no add button'); await p.close();
    WHO = { user: 'nora.syn', role: 'operator' }; CERTM = null;
    // Azure: no summary → no card; not connected → one quiet line; read → the egress per endpoint, TLS inspection seen with the SSL
    // exemption, the VPN "not matched", the exposure counts; an egress timeout → the Policy & Objects plan text; the fleet still drawn
    p = await open(); ok(await p.$eval('#azf', (x) => x.hidden), 'no Azure summary: no card'); await p.close();
    AZV = AZF.azNotConnected(); p = await open(); ok(await p.waitForFunction(() => !document.getElementById('azf').hidden && /Azure not connected yet - Connect Azure/.test(document.getElementById('azfb').textContent), null, { timeout: 10000 }).then(() => true, () => false), 'Azure not connected: one quiet line'); await p.close();
    AZV = AZF.azView(); p = await open(); await p.waitForFunction(() => /Exposure/.test(document.getElementById('azfb').textContent), null, { timeout: 10000 });
    { const t = (await p.textContent('#azfb')).replace(/\s+/g, ' ');
      ok(/login\.microsoftonline\.com ok · management\.azure\.com TLS inspected/.test(t) && /TLS inspection: seen - a re-signed certificate for management\.azure\.com\. Exempt login\.microsoftonline\.com and management\.azure\.com from SSL deep inspection/.test(t), 'egress and TLS inspection with the exemption: ' + t.slice(0, 300));
      ok(/VPN to Azure: not matched/.test(t) && /1 Azure VM\(s\) with a management port open to the internet · 1 with a public IP/.test(t) && !(await p.$('#azfb [data-azfix]')), 'the VPN not matched, the exposure; no policy plan when only TLS inspection');
      ok(!t.includes('vm-<img') && !(await p.evaluate(() => window.__xss)) && (await p.$$('#cards .fg')).length === 5, 'no markup; the fleet still drawn'); }
    await p.close();
    AZV = AZF.azView({ network: Object.assign({}, AZF.azView().network, { egress: { state: 'fail', at: new Date().toISOString(), hosts: [{ host: 'login.microsoftonline.com', state: 'fail', code: 'timeout' }, { host: 'management.azure.com', state: 'fail', code: 'timeout' }] } }) });
    p = await open(); await p.waitForFunction(() => /Exposure/.test(document.getElementById('azfb').textContent), null, { timeout: 10000 });
    ok(/Policy & Objects plan to propose on the FortiGate in front of .*login\.microsoftonline\.com \(FQDN\) and management\.azure\.com \(FQDN\); Add a policy - source .*service HTTPS, action accept/.test((await p.textContent('#azfb [data-azfix]')).replace(/\s+/g, ' ')) && /TLS inspection: not seen/.test(await p.textContent('#azfb')), 'an egress timeout: the Policy & Objects plan text');
    await p.close(); AZV = null;
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); fs.rmSync(dpDir, { recursive: true, force: true }); fs.rmSync(MDIR, { recursive: true, force: true }); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' fortigate-admin checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
