// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// CrowdStrike Falcon EDR (crowdstrike.html) with the REAL analysis (backend/itam engine/falcon-manager.js analyse) over SYNTHETIC Falcon
// data behind a stub server: score, tiles that open the filtered tab, three clickable charts, findings that open the alert / host or
// the filtered list; the alert drawer (MITRE, blocked or not, command line, the Falcon console link) and proposing containment with a
// reason; a domain controller offers no containment; an administrator approves another person's action; the AI answer, a hostile host
// name and a hostile command line stay text; a viewer has no actions, no user names; the connection form is for administrators and
// never shows a secret; not connected says what to add; POC mode with one ribbon; menu and installer.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node crowdstrike.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), F = require(path.resolve(__dirname, '../../backend/itam/engine/falcon-manager'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const NOW = Date.now(), H = 36e5, t = (h) => new Date(NOW - h * H).toISOString(), XSS = '<img src=x onerror=window.PWN=1>', D = (k) => String(k).padStart(32, 'b');
const host = (k, o) => Object.assign({ device_id: D(k), hostname: 'PC-SYN-' + k, local_ip: '10.9.0.' + k, platform_name: 'Windows', os_version: 'Windows 11', product_type_desc: 'Workstation', agent_version: '7.18.1.0', last_seen: t(1), status: 'normal', reduced_functionality_mode: 'no', device_policies: { prevention: { policy_id: 'p1', applied: true }, sensor_update: { policy_id: 'u1', applied: true } } }, o || {});
const SNAP = { at: t(0.1), hosts: [host(1), host(2, { hostname: XSS }), host(3, { hostname: 'DC-SYN-01', product_type_desc: 'Domain Controller' }), host(4, { status: 'contained' }), host(5, { platform_name: 'Linux', agent_version: '7.10.1.0', last_seen: t(24 * 10) }), host(6, { agent_version: '7.16.1.0' }), host(7, { agent_version: '7.17.1.0' })],
  alerts: [{ composite_id: 'syn:ind:' + D(1) + ':a1', display_name: 'Credential dumping (synthetic)', severity: 95, severity_name: 'Critical', status: 'new', tactic: 'Credential Access', technique: 'OS Credential Dumping', device: { device_id: D(1), hostname: 'PC-SYN-1' }, user_name: 'user.syn', cmdline: 'procdump lsass ' + XSS, pattern_disposition_description: 'Detection, standard detection.', created_timestamp: t(30), falcon_host_link: 'https://falcon.eu-1.crowdstrike.com/x' },
    { composite_id: 'syn:ind:' + D(3) + ':a2', display_name: 'Suspicious task on the DC (synthetic)', severity: 70, severity_name: 'High', status: 'new', tactic: 'Persistence', device: { device_id: D(3), hostname: 'DC-SYN-01' }, pattern_disposition_description: 'Detection, standard detection.', created_timestamp: t(3) },
    { composite_id: 'syn:ind:' + D(6) + ':a3', display_name: 'Blocked malware (synthetic)', severity: 40, severity_name: 'Medium', status: 'closed', tactic: 'Execution', device: { device_id: D(6), hostname: 'PC-SYN-6' }, pattern_disposition_description: 'Prevention, quarantined.', created_timestamp: t(80) }],
  prevention: [{ id: 'p1', name: 'Standard (synthetic)', platform_name: 'Windows', enabled: true, prevention_settings: [{ settings: [{ id: 'QuarantineOnWrite', name: 'Quarantine on write', type: 'toggle', value: { enabled: false } }] }] }],
  sensorUpdate: [{ id: 'u1', name: 'N-1 (synthetic)', platform_name: 'Windows', enabled: true, settings: { uninstall_protection: 'ENABLED' } }],
  dataProtection: { policies: [{ id: 'dp1', name: 'Personal data <b>x</b>', platform_name: 'win', is_enabled: true, precedence: 1, properties: { classifications: ['c1'], enable_network_inspection: true } }, { id: 'dp2', name: 'Empty (synthetic)', platform_name: 'mac', is_enabled: true, properties: { classifications: [] } }],
    classifications: [{ id: 'c1', name: 'National ID (synthetic)', properties: { protection_mode: 'monitor', content_patterns: ['p'] } }] } };
let WHO = { user: 'nora.syn', role: 'operator' }, posted = [], CONN = true, LIC = null, TRUNC = false;
function view() { const v = F.analyse({ snap: CONN ? SNAP : null, assets: [{ id: 'g', name: 'NOSENSOR-SYN', type: 'laptop', status: 'in_use', owner: 'sara.user <b>x</b>' }, { id: 'h', name: 'PC-SYN-1', type: 'workstation', status: 'in_use', owner: 'omar.user' }], now: NOW, role: WHO.role, conn: CONN ? {} : null, licences: LIC });
  v.connection = CONN ? { cloud: 'eu-1', label: 'Falcon (synthetic)', by: 'syed.syn', at: t(5), action_login: false, error: null } : null; v.clouds = Object.keys(F.CLOUDS); v.action_names = F.ACTIONS; v.ai = { enabled: true };
  v.actions = [{ id: 'CSA-00001', action: 'contain', target: D(1), label: 'PC-SYN-1', reason: 'credential dumping (synthetic)', status: 'proposed', risk: 'high', proposed_by: 'omar.syn', at: t(1) }];
  if (TRUNC) { v.hosts_total = 5200; v.hosts_truncated = true; v.hosts = v.hosts.slice(0, 3); v.fleet = Object.assign({}, v.fleet, { rows: v.fleet.rows.slice(0, 3), rows_total: 5200, truncated: true }); } return v; }
(async () => {
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/itam/falcon' && req.method === 'GET') return json(200, view());
    if (u.pathname === '/api/itam/falcon/licences' && req.method === 'PUT') { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const j = JSON.parse(b); posted.push({ url: u.pathname, method: 'PUT', body: j }); LIC = { purchased: j.purchased, renewal: j.renewal || null }; json(200, LIC); }); return; }
    if (u.pathname.startsWith('/api/itam/falcon')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const body = b ? JSON.parse(b) : {}; posted.push({ url: u.pathname, method: req.method, body });
      if (/\/ask$/.test(u.pathname)) return json(200, { answer: 'Contain PC-SYN-1: ' + XSS, proposed: [] });
      if (/\/actions$/.test(u.pathname)) return json(200, { id: 'CSA-00009', action: body.action, label: 'PC-SYN-1', status: 'proposed' });
      if (/\/sync$/.test(u.pathname)) return json(200, { ok: true, hosts: 7, alerts: 3 });
      return json(200, { ok: true, id: 'CSA-00001', status: 'approved', note: 'No action API client is set' }); }); return; }
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'down (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/crowdstrike.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async (q) => { const p = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => (d.type() === 'confirm' ? d.accept() : d.accept('credential dumping was not blocked (synthetic)'))); await p.goto(base + (q || '?standalone=1')); await p.waitForSelector('#main:not([hidden])', { timeout: 15000 }); await p.waitForTimeout(300); return p; };
  try {
    let p = await open();
    const kp = (await p.$eval('#kp', (x) => x.innerText)).replace(/\s+/g, ' ');
    ok(/Hosts 7/.test(kp) && /Open alerts 2/.test(kp) && /Not blocked 2/.test(kp) && /Without a sensor 1/.test(kp), 'tiles: ' + kp.slice(0, 200));
    ok((await p.$$('canvas')).length === 4 && /protection/.test(await p.textContent('#gauge')), 'score, three charts and the sensor versions');
    ok(!(await p.evaluate(() => window.PWN)), 'a hostile host name stays text');
    ok((await p.$$('#tab tbody tr')).length === 2, 'open alerts by default');
    await p.click('#kp [data-go="hosts:contained"]'); ok((await p.$eval('#ovf', (x) => x.value)) === 'contained' && (await p.$$('#ov tbody tr')).length === 1, 'a tile opens the fleet overview filtered');
    await p.click('#kp [data-go="hosts:issues"]'); ok((await p.$$('#ov tbody tr')).length >= 2, 'sensor issues: stale and outdated');
    await p.click('#kp [data-go="gaps:"]'); ok((await p.$eval('#ovf', (x) => x.value)) === 'no sensor' && /NOSENSOR-SYN/.test(await p.textContent('#ov')), 'computers without a sensor: the fleet overview, state "no sensor"');
    await p.click('#kp [data-go="policies:"]'); ok(/Quarantine on write/.test(await p.textContent('#tab')), 'policies: what is switched off');
    await p.click('#find tr[data-fi="0"]'); await p.waitForSelector('#drawer:not([hidden])');
    const dr = await p.textContent('#drawer'); ok(/Credential dumping/.test(dr) && /detected only/.test(dr) && /Credential Access/.test(dr) && /user\.syn/.test(dr), 'the top finding opens the alert');
    ok(/<img/.test(await p.textContent('#drawer .cmd')) && !(await p.evaluate(() => window.PWN)), 'a hostile command line stays text');
    ok((await p.getAttribute('#drawer a[target]', 'href')) === 'https://falcon.eu-1.crowdstrike.com/x', 'the Falcon console link');
    await p.click('#drawer [data-prop="contain"]'); await p.waitForTimeout(400);
    const pr = posted.find((x) => /\/falcon\/actions$/.test(x.url)); ok(pr && pr.body.action === 'contain' && pr.body.target === D(1) && /not blocked/.test(pr.body.reason), 'containment proposed with a reason');
    ok(/second administrator/.test(await p.textContent('#err')), 'says who approves');
    await p.click('#tabs [data-tab="alerts"]'); await p.selectOption('#af', 'all'); await p.click('#tab tr[data-alert*="a2"]'); await p.waitForSelector('#drawer:not([hidden])');
    ok(!(await p.$('#drawer [data-prop="contain"]')) && /domain controller/.test(await p.textContent('#drawer')), 'a domain controller offers no containment'); await p.click('#dx');
    await p.fill('#q', 'what is critical?'); await p.click('#askb'); await p.waitForFunction(() => /Contain PC-SYN-1/.test(document.getElementById('ans').textContent));
    ok(!(await p.evaluate(() => window.PWN)), 'the AI answer stays text');
    await p.click('#tabs [data-tab="actions"]'); ok(!(await p.$('#tab [data-dec]')), 'an operator does not approve');
    ok(await p.$eval('#setc', (e) => e.hidden), 'the connection is for administrators'); await p.close();
    WHO = { user: 'syed.syn', role: 'admin' }; p = await open();
    await p.click('#tabs [data-tab="actions"]'); await p.click('#tab [data-dec="approved"]'); await p.waitForTimeout(400);
    ok(posted.some((x) => x.url === '/api/itam/falcon/actions/CSA-00001/decide' && x.body.decision === 'approved'), 'an administrator approves another person\'s action');
    ok(!(await p.$eval('#setc', (e) => e.hidden)) && (await p.$eval('#cs', (e) => e.value)) === '' && (await p.$eval('#cs', (e) => e.type)) === 'password', 'the connection form, no secret shown');
    await p.fill('#ci', '0123456789abcdef0123456789abcdef'); await p.fill('#cs', 'Synthetic-secret-0001-abc'); await p.click('#savec'); await p.waitForTimeout(400);
    ok(posted.some((x) => x.url === '/api/itam/falcon/connection' && x.method === 'PUT' && x.body.cloud === 'eu-1' && x.body.client_id.length === 32) && posted.some((x) => /\/sync$/.test(x.url)), 'save, then read'); await p.close();
    // coverage and licences: the coverage tile, people without EDR, sensors IT Asset Management does not know (an administrator adds
    // them), the licences bought set by an administrator and compared with the sensors in use
    { const q = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); q.on('pageerror', (x) => errs.push(x.message)); const ans = ['4', '2027-03-31']; q.on('dialog', (d) => d.accept(ans.shift() || ''));
      await q.goto(base); await q.waitForSelector('#kp .t');
      ok(/EDR coverage\s*50 %\s*1 of 2 computers/.test(await q.textContent('#kp')), 'the coverage tile: ' + (await q.textContent('#kp')).slice(0, 200));
      await q.click('#tabs [data-tab="cov"]'); await q.waitForSelector('#licset');
      const cv = await q.textContent('#tab');
      ok(/People without EDR\s*1/.test(cv) && /sara\.user <b>x<\/b>/.test(cv) && !(await q.$('#tab b b')) && /NOSENSOR-SYN/.test(cv), 'the person without EDR and their computer, escaped');
      ok(/Not in the inventory\s*6/.test(cv) && /DC-SYN-01/.test(cv) && /licences bought: not set/.test(cv), 'Falcon sensors not in the inventory; licences not set yet');
      await q.click('#licset'); await q.waitForFunction(() => /4 licences bought · renewal 2027-03-31/.test(document.getElementById('tab').textContent), null, { timeout: 8000 });
      ok(posted.some((x) => x.url === '/api/itam/falcon/licences' && x.body.purchased === 4 && x.body.renewal === '2027-03-31'), 'licences saved by an administrator');
      ok(/over the licence/.test(await q.textContent('#tab')), 'more sensors in use than licences bought: said');
      await q.check('[data-reg="' + 'b'.repeat(31) + '3"]'); await q.click('#regsel'); await q.waitForTimeout(400);
      ok(posted.some((x) => x.url === '/api/itam/falcon/register' && x.body.ids.length === 1 && x.body.ids[0] === 'b'.repeat(31) + '3'), 'the ticked sensor added to IT Asset Management');
      await q.close(); }
    // Falcon Data Protection: the policies and the classifications they enforce; a policy enforcing nothing and a monitor-only classification said
    { const q = await open(); await q.click('#tabs [data-tab="dp"]'); await q.waitForFunction(() => /Classifications/.test(document.getElementById('tab').textContent), null, { timeout: 8000 });
      const dp = await q.textContent('#tab');
      ok(/Policies\s*2\s*2 enabled/.test(dp) && /Personal data <b>x<\/b>/.test(dp) && !(await q.$('#tab td b b')) && /National ID \(synthetic\)/.test(dp), 'Data Protection: the policies and their classifications, escaped');
      ok(/none - inspects nothing/.test(dp) && /monitor/.test(dp) && /1 only monitor/.test(dp), 'a policy enforcing nothing and a monitor-only classification are said');
      await q.close(); }
    // a tenant over the host cap: the engine sends the first 5,000 hosts and says so; the page says the list is partial (the counts are not)
    { TRUNC = true; const q = await open(); await q.waitForSelector('#ov tbody tr');
      ok(/the first 3 of 5200/.test(await q.textContent('#ovcnt')) && (await q.$$('#ov tbody tr')).length === 3, 'a partial fleet list is said'); TRUNC = false; await q.close(); }
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open();
    ok(await p.$eval('#sync', (e) => e.hidden) && await p.$eval('#askc', (e) => e.hidden), 'a viewer cannot read now or ask');
    await p.click('#find tr[data-fi="0"]'); ok(!(await p.$('#drawer [data-prop]')) && !/user\.syn/.test(await p.textContent('#drawer')), 'a viewer has no actions and no user names'); await p.close();
    CONN = false; WHO = { user: 'vera.syn', role: 'viewer' }; p = await open(); ok(/not connected/.test(await p.textContent('#ins')) && /read-only Falcon API client/.test(await p.textContent('#ins')), 'not connected: what to add'); await p.close(); CONN = true;
    p = await open('?poc=1&standalone=1'); ok((await p.$$('.zyb-poc-r.br')).length === 1 && /POC/.test(await p.textContent('#tab')), 'POC: illustrative tenant, one ribbon'); await p.close();
    ok(fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8').includes('"h": "crowdstrike.html"') && / crowdstrike\.html( |$)/m.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' crowdstrike checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
