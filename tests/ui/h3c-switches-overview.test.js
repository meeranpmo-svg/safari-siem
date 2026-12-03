// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// H3C Switch Manager as the ONE place for the switches: the REAL engines (netops routes / inventory / CLI, h3c.js, net-onboard.js,
// the NCM backup) over SYNTHETIC switches behind a stub server - one read and healthy, one not reachable, one interrupted by a
// restart, one with no login yet (and a hostile site name). Checked: the fleet overview (worst first, site / role / state filters,
// where it syncs from the assistant), "+ Add switches" (the assistant for an H3C switch), Bulk add (a bad line refused, then added
// with each switch's assistant link; no login asked), Maintain (Back up now, Test, Sync now, Firmware plan form, Syslog / sFlow
// commands), a viewer's read-only view, hostile text stays text, no page error.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node h3c-switches-overview.test.js
const http = require('http'), fs = require('fs'), os = require('os'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), SIEM = path.resolve(__dirname, '../../backend/siem');
const { createState } = require(path.join(SIEM, 'engine/soc/state')), routes = require(path.join(SIEM, 'engine/netops/routes')), H3C = require(path.join(SIEM, 'engine/netops/h3c')), NO = require(path.join(SIEM, 'engine/netops/net-onboard'));
const { fakeApi } = require(path.join(SIEM, 'tests/soc-fakes'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const BRIEF = 'Brief information on interfaces in bridge mode:\nInterface            Link Speed   Duplex Type PVID Description\nGE1/0/1              UP   1G(a)   F(a)   A    10   PC-SYN\nGE1/0/2              DOWN auto    A      A    1\nXGE1/0/49            UP   10G     F      T    1    uplink-syn\n';
const OUT = { 'display version': 'H3C Comware Software, Version 7.1.070, Release 6343P03\nH3C S5130S-28S-EI uptime is 0 weeks, 3 days, 2 hours, 1 minute', 'display interface brief': BRIEF, 'display cpu-usage': '  12% in last 1 minute', 'display irf': 'MemberID    Role    Priority  CPU-Mac         Description\n *+1        Master  1         00e0-fc0f-8c02  ---',
  'display current-configuration': '#\n sysname SW-SYN\n#\nreturn' };
(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'h3cov-ui-')), secrets = path.join(dir, 'secrets.json'); fs.writeFileSync(secrets, '{}', { mode: 0o600 });
  const state = await createState({ dir: path.join(dir, 'state') }), config = { netops: { enabled: false, platform_ip: '10.0.0.50' }, state_dir: path.join(dir, 'state') };
  Object.defineProperty(config, 'secrets', { value: {}, enumerable: false, writable: true }); Object.defineProperty(config, '_paths', { value: { secrets }, enumerable: false });
  const runner = async (req) => { if (req.op === 'version') return { ok: true, netmiko: '4', paramiko: '3', python: '3' }; if (req.op === 'hostkey') return { ok: true, type: 'ssh-rsa', key: 'AAAA' + req.host, fingerprint: 'SHA256:syn-' + req.host };
    return { ok: true, prompt: '<SW-SYN>', results: req.commands.map((c) => ({ command: c, output: OUT[c] || '', ms: 30 })) }; };
  const snaps = { 'sw-down': { at: Date.now(), ok: false, errors: ['no answer (synthetic)'] }, 'sw-ok': { at: Date.now(), ok: true, errors: [] }, 'sw-intr': { at: Date.now(), ok: true, errors: [] } };
  const poller = { snapshot: (id) => snaps[id] || null, snapshots: () => snaps, stats: () => ({}), forget() {}, start() {}, pollDevice: async () => ({}) };
  const log = { info() {}, warn() {}, error() {}, every() {} };
  const N = routes.createNetops({ state, config, log, poller, cliRunner: runner }), api = fakeApi({ realRanks: true }), deps = { state, config, log, netops: N, noTimers: true, netProbe: async () => ({ ok: true, ms: 3 }) };
  routes.register(api, deps); H3C.register(api, deps); NO.register(api, deps);
  const add = async (id, o, login) => { N.inventory.put(Object.assign({ id, name: id.toUpperCase(), vendor: 'h3c-comware', role: 'access', site: 'Head Office' }, o), 'admin');
    if (login) { N.inventory.setCredentials(id, { ssh: { username: 'zyb-ro', password: 'Synthetic-ro-1' } }, 'admin'); const k = await N.cli.fetchHostKey(id); N.cli.trustHostKey(id, k.fingerprint, 'admin'); } };
  await add('sw-ok', { ip: '10.40.0.2', role: 'core', site: 'Data Centre' }, true); await add('sw-down', { ip: '10.40.0.3' }, true); await add('sw-intr', { ip: '10.40.0.4' }, true); await add('sw-new', { ip: '10.40.0.5', site: 'Lab <b>x</b><img src=x onerror=window.PWN=1>' }, false);
  await deps.h3cInstance.read('sw-ok', 'test');
  state.collection('h3c_read_errors').put({ id: 'sw-intr', at: Date.now(), interrupted: true, error: '' });   // the service restarted during its read
  let WHO = { user: 'admin.syn', role: 'admin' };
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname.startsWith('/api/soc/')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', async () => { const r = await api.call(req.method, u.pathname + u.search, { role: WHO.role, user: WHO.user, body: b ? JSON.parse(b) : undefined }); json(r.status, r.body); }); return; }
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/h3c-switches.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1600, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept());
    await p.goto(base); await p.waitForSelector('#ovc:not([hidden])', { timeout: 15000 }); await p.waitForTimeout(300); return p; };
  const ids = (p) => p.$$eval('#ov tbody tr', (L) => L.map((r) => r.querySelector('[data-sw]').getAttribute('data-sw')));
  const flash = (p, re) => p.waitForFunction((s) => new RegExp(s).test(document.getElementById('err').textContent), re.source, { timeout: 10000 }).then(() => true, () => false);
  try {
    let p = await open();
    const R = await ids(p);
    ok(R.length === 4 && R[0] === 'sw-down' && R[R.length - 1] === 'sw-ok', 'worst first, the healthy one last: ' + R.join(','));
    const t = (await p.textContent('#ov')).replace(/\s+/g, ' ');
    ok(/interrupted - read again shortly/.test(t) && /no login \/ host key/.test(t) && /not reachable/.test(t), 'read states said, interrupted calm: ' + t.slice(0, 300));
    ok(/R6343P03/.test(t) && /1 member\(s\)/.test(t) && /12%/.test(t), 'release, IRF, CPU from the read');
    await p.waitForFunction(() => /Switch Manager/.test(document.getElementById('ov').textContent), null, { timeout: 8000 }).catch(() => null);
    ok(/Switch Manager/.test(await p.textContent('#ov')), 'where it syncs (the onboarding assistant)');
    ok(!(await p.evaluate(() => window.PWN)) && !(await p.$('#ov img')), 'a hostile site name stays text');
    // filters
    await p.selectOption('#ovs', 'Data Centre'); ok((await ids(p)).join() === 'sw-ok', 'filter: site'); await p.selectOption('#ovs', '');
    await p.selectOption('#ovr', 'core'); ok((await ids(p)).join() === 'sw-ok', 'filter: role'); await p.selectOption('#ovr', '');
    await p.selectOption('#ovf', 'down'); ok((await ids(p)).join() === 'sw-down', 'filter: state'); await p.selectOption('#ovf', 'partly'); ok((await ids(p)).join() === 'sw-intr', 'filter: interrupted'); await p.selectOption('#ovf', '');
    // + Add switches → the assistant for an H3C switch
    ok(await p.isVisible('#addsw') && (await p.getAttribute('#addsw', 'href')) === 'connections.html?onboard=new&type=h3c-switch#netonboard', '+ Add switches');
    // Bulk add
    await p.click('#bulkb'); await p.fill('#bulk-t', 'SW-FL1-01, 10.40.1.2, Head Office, access\nSW-FL1-02, 10.40.1.2'); await p.click('#bulk-go');
    ok(await flash(p, /devices\[1\]\.ip/), 'bulk add: the bad line and field named');
    await p.fill('#bulk-t', 'SW-FL1-01, 10.40.1.2, Head Office, access\nSW-FL1-02 10.40.1.3'); await p.click('#bulk-go');
    ok(await flash(p, /2 switch\(s\) added/), 'bulk add: added');
    ok((await p.$$eval('#bulk-res a', (L) => L.map((a) => a.getAttribute('href')))).join() === 'connections.html?onboard=sw-fl1-01&step=reach#netonboard,connections.html?onboard=sw-fl1-02&step=reach#netonboard', 'each switch continues in the assistant');
    ok(!/password|login:/i.test(await p.textContent('#bulk')) || /no logins/.test(await p.textContent('#bulk')), 'no login asked in the paste');
    ok(api.audits.some((a) => a.action === 'netops.onboard.bulk' && a.target === 'h3c-switch'), 'audited');
    // Maintain
    await p.click('[data-mbk="sw-ok"]'); ok(await flash(p, /sw-ok: configuration read and kept/), 'back up now');
    await p.waitForSelector('[data-mtest="sw-ok"]'); await p.click('[data-mtest="sw-ok"]'); ok(await flash(p, /test passed - S5130S-28S-EI/), 'test: display version');
    await p.click('[data-msync="sw-ok"]'); ok(await flash(p, /sw-ok:/), 'sync now');
    await p.click('[data-mfw="sw-ok"]'); ok(await p.waitForSelector('#fwt', { timeout: 8000 }).then(() => true, () => false), 'firmware plan: the four-eyes plan form for this switch');
    await p.click('[data-mset="sw-ok"]'); ok(await p.waitForFunction(() => !document.getElementById('sw').hidden && /syslog|Syslog/.test(document.getElementById('tab').textContent), null, { timeout: 10000 }).then(() => true, () => false), 'syslog / sFlow: the commands for this switch');
    await p.close();
    // a viewer
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open();
    ok(!(await p.isVisible('#addsw')) && !(await p.isVisible('#bulkb')) && !(await p.$('[data-mbk]')) && (await ids(p)).length === 6, 'viewer: the overview, nothing to change');
    await p.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); fs.rmSync(dir, { recursive: true, force: true }); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' h3c-switches-overview checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
