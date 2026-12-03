// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// CrowdStrike Falcon managed from one place (crowdstrike.html) against the REAL IT Asset Management engine (engine/falcon-manager.js
// behind its real routes, roles and validation) with a SYNTHETIC Falcon reading and a SYNTHETIC asset register:
//   overview   every sensor and every computer without one in one list, worst first; the filters (site, type, OS, state, sensor
//              version, prevention policy, search); the owner column for operators only; a hostile host name stays text
//   deploy     "+ Deploy sensors": install templates per platform with the CID placeholder - never a real CID; the routes (Endpoint
//              Central, GPO, push from an admin PC) and the asset agent said NOT to install; a wave recorded for the ticked machine
//   waves      the wave card (covered / total, responsible for operators)
//   maintain   Re-test and the read scopes, sensor versions with the N-2 list, a four-eyes MANUAL plan (proposed, approved by another
//              administrator, marked done), a stale record marked hidden
//   viewer     no owner names, no responsible, no wave form, no plan buttons
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node crowdstrike-fleet.test.js
const http = require('http'), fs = require('fs'), path = require('path'), os = require('os');
const DASH = path.resolve(__dirname, '../../ui'), ITAM = path.resolve(__dirname, '../../backend/itam');
const F = require(path.join(ITAM, 'engine/falcon-manager')), { startApp } = require(path.join(ITAM, 'tests/helpers'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const NOW = Date.now(), H = 36e5, t = (h) => new Date(NOW - h * H).toISOString(), XSS = '<img src=x onerror=window.PWN=1>', D = (k) => String(k).padStart(32, 'c');
const CIDP = '<CID from the Falcon console: Host setup and management → Sensor downloads>';
const host = (k, o) => Object.assign({ device_id: D(k), hostname: 'PC-SYN-' + k, local_ip: '10.7.0.' + k, platform_name: 'Windows', os_version: 'Windows 11', product_type_desc: 'Workstation', agent_version: '7.18.1.0', last_seen: t(1), status: 'normal', reduced_functionality_mode: 'no',
  device_policies: { prevention: { policy_id: 'p1', applied: true }, sensor_update: { policy_id: 'u-pin', applied: true } } }, o || {});
const SNAP = () => ({ at: new Date().toISOString(), hosts: [host(1), host(2, { hostname: 'XSS-SYN ' + XSS }), host(3, { hostname: 'DC-SYN-01', product_type_desc: 'Domain Controller' }), host(4, { status: 'contained' }),
    host(5, { last_seen: t(24 * 40), agent_version: '7.17.1.0' }), host(6, { agent_version: '7.16.1.0' }), host(7, { hostname: 'VM-SYN-07', product_type_desc: 'Server', system_product_name: 'Virtual Machine', system_manufacturer: 'Microsoft Corporation' })],
  alerts: [{ composite_id: 'syn:ind:' + D(1) + ':a1', display_name: 'Credential dumping (synthetic)', severity: 95, severity_name: 'Critical', status: 'new', device: { device_id: D(1), hostname: 'PC-SYN-1' }, created_timestamp: t(2) }],
  prevention: [{ id: 'p1', name: 'Standard (synthetic)', platform_name: 'Windows', enabled: true, prevention_settings: [] }],
  sensorUpdate: [{ id: 'u-pin', name: 'Pinned (synthetic)', platform_name: 'Windows', enabled: true, settings: { build: '17000|pinned', uninstall_protection: 'ENABLED' } }], dataProtection: { policies: [], classifications: [] } });
let WHO = { user: 'nora.syn', role: 'operator' };
(async () => {
  const e = await startApp({ noAi: true });
  const X = F.createFalconManager(e.app, { read: async () => SNAP(), request: async (url) => (/oauth2/.test(url) ? { status: 201, json: { access_token: 'tok' } } : /data-protection/.test(url) ? { status: 403, json: {} } : { status: 200, json: { resources: [] } }),
    sealer: require(path.join(ITAM, 'engine/discovery/vault')).createSealer({ keyFile: path.join(os.tmpdir(), 'cs-fleet-ui-' + process.pid), createKey: true, purpose: 'test' }) });
  F.registerFalcon(e.app.srv, e.app, X, { noTimer: true });
  for (const a of [{ id: 'g1', name: 'NOSENSOR-WIN-SYN', type: 'laptop', status: 'in_use', site: 'Project sites', os: 'Windows 11', owner: 'owner.one.syn' }, { id: 'g2', name: 'NOSENSOR-LNX-SYN', type: 'server', status: 'in_use', site: 'Data Centre', os: 'Ubuntu 22.04', owner: 'owner.two.syn' },
    { id: 'a1', name: 'PC-SYN-1', type: 'workstation', status: 'in_use', site: 'Head Office', owner: 'owner.three.syn' }]) e.app.store.collection('assets').put(a);
  X.setConnection({ cloud: 'eu-1', client_id: '0123456789abcdef0123456789abcdef', client_secret: 'Synthetic-READ-secret-0001' }, { user: 'syed.syn', role: 'admin' }); await X.sync(null);
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname.startsWith('/api/itam/falcon')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => {
      e.req(req.method, u.pathname + u.search, { body: b ? JSON.parse(b) : undefined, user: WHO.user, role: WHO.role }).then((r) => { res.writeHead(r.status, { 'Content-Type': 'application/json' }); res.end(r.text); }, () => json(502, { error: 'engine down' })); }); return; }
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'not in this test (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/crowdstrike.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  let answers = [];
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1500, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept(answers.length ? answers.shift() : 'synthetic note for the test'));
    await p.goto(base); await p.waitForSelector('#ov tbody tr', { timeout: 15000 }); await p.waitForTimeout(300); return p; };
  const rows = (p) => p.$$eval('#ov tbody tr', (L) => L.map((r) => r.children[1].innerText.split('\n')[0].trim()));
  const audits = () => e.app.store.auditTail(500);
  try {
    let p = await open();
    // the overview: worst first, the machines without a sensor as rows, the owner for operators
    let R = await rows(p);
    ok(R.length === 9 && R[0] === 'PC-SYN-1', 'every sensor and every computer without one, worst first (open critical alert): ' + R.join(' | '));
    ok(R.indexOf('PC-SYN-4') < R.indexOf('NOSENSOR-WIN-SYN') && R.indexOf('NOSENSOR-WIN-SYN') < R.indexOf('PC-SYN-6'), 'contained, then no sensor, then outdated');
    ok(/no sensor/.test(await p.textContent('#ov')) && (await p.$$('#ov [data-pick]')).length === 2, 'the computers without a sensor are rows with a tick box');
    ok(/Owner/.test(await p.textContent('#ov thead')) && /owner\.one\.syn/.test(await p.textContent('#ov')), 'operators see the owner');
    ok(!(await p.evaluate(() => window.PWN)) && /XSS-SYN <img/.test(await p.textContent('#ov')), 'a hostile host name stays text');
    ok(audits().some((a) => a.action === 'falcon.read.names' && a.by === 'nora.syn'), 'the read with names is audited');
    // the filters
    const only = async (sel, v) => { await p.selectOption(sel, v); const r = await rows(p); await p.selectOption(sel, ''); return r; };
    ok((await only('#ovf', 'no sensor')).sort().join() === 'NOSENSOR-LNX-SYN,NOSENSOR-WIN-SYN', 'state: no sensor');
    ok((await only('#ovf', 'stale')).join() === 'PC-SYN-5', 'state: stale');
    ok((await only('#ovs', 'Data Centre')).join() === 'NOSENSOR-LNX-SYN', 'site');
    ok((await only('#ovt', 'vm')).join() === 'VM-SYN-07' && (await only('#ovt', 'laptop')).join() === 'NOSENSOR-WIN-SYN', 'type: VM and laptop');
    ok((await only('#ovo', 'Linux')).join() === 'NOSENSOR-LNX-SYN', 'OS');
    ok((await only('#ovv', '7.16')).join() === 'PC-SYN-6', 'sensor version');
    ok((await only('#ovp', 'Standard (synthetic)')).length === 7, 'prevention policy');
    await p.fill('#ovq', 'dc-syn'); ok((await rows(p)).join() === 'DC-SYN-01', 'search'); await p.fill('#ovq', '');
    // the deploy guide: templates, never a real CID; the routes; a wave for the ticked machine
    await p.check('#ov [data-pick="g1"]'); await p.click('#depb'); await p.waitForSelector('#dep:not([hidden])');
    const dep = await p.textContent('#dep');
    ok(dep.includes('WindowsSensor.exe /install /quiet /norestart CID=' + CIDP), 'the Windows template with the CID placeholder');
    ok(!/\b[0-9a-f]{32}\b/i.test(dep) && !/CID=[0-9A-F]{6,}/i.test(dep), 'no real CID (nor any 32-hex value) in the guide');
    ok(/the 1 ticked/.test(dep) && /NOSENSOR-WIN-SYN/.test(dep) && !/NOSENSOR-LNX-SYN/.test(dep.split('1. The install')[0]), 'the ticked machine is the selection');
    ok(/Endpoint Central/.test(dep) && /no software-deployment flow/.test(dep) && /Group Policy start-up script/.test(dep) && /'NOSENSOR-WIN-SYN'/.test(await p.textContent('#t-gpo')), 'Endpoint Central said as it is; the GPO script for the listed machine');
    ok(/asset agent cannot install software/.test(dep), 'the asset agent is not claimed as a route');
    await p.check('#dep input[value="all"]'); ok(/falconctl/.test(await p.textContent('#dep')), 'all without a sensor: the Linux template too');
    await p.check('#dep input[value="picked"]');
    await p.fill('#wvn', 'Project sites laptop (synthetic)'); await p.selectOption('#wvroute', 'gpo'); await p.click('#wvgo'); await p.waitForSelector('#wavc:not([hidden])', { timeout: 8000 });
    const w = e.app.store.collection('falcon_waves').all()[0];
    ok(w && w.machines.length === 1 && w.machines[0].asset_id === 'g1' && w.responsible === 'nora.syn' && w.route === 'gpo', 'the wave recorded by the engine: ' + JSON.stringify(w && w.machines));
    ok(audits().some((a) => a.action === 'falcon.wave.create' && a.by === 'nora.syn'), 'the wave is audited');
    ok(/0 \/ 1/.test(await p.textContent('#waves')) && /nora\.syn/.test(await p.textContent('#waves')), 'the wave card: covered 0 of 1, the responsible person');
    ok(/CSW-0001/.test(await p.textContent('#ov')), 'the machine shows its wave in the overview');
    // Maintain: Re-test, versions, a manual plan, a stale record marked hidden
    await p.click('#mtest'); await p.waitForFunction(() => /Re-tested/.test(document.getElementById('mnt').textContent), null, { timeout: 8000 });
    const mt = await p.textContent('#mnt'); ok(/Hosts: Read\s*yes\s*present/.test(mt) && /Data Protection: Read/.test(mt) && /missing/.test(mt) && /Read scopes only/.test(mt), 'the read scopes present / missing and what to add');
    ok(/target N-1 per platform: Windows 7.17/.test(mt) && /PC-SYN-6/.test(mt) && /Pinned \(synthetic\)/.test(mt), 'sensor versions: the target, the N-2 host and its policy');
    answers = ['move the pinned hosts to N-1 (synthetic)']; await p.click('#mnt [data-plan="sensor-update-n1"]'); await p.waitForFunction(() => /CSP-00001/.test(document.getElementById('mnt').textContent), null, { timeout: 8000 });
    ok(e.app.store.collection('falcon_plans').get('CSP-00001').status === 'proposed' && !(await p.$('#mnt [data-pdec]')), 'a plan proposed; the operator does not approve it');
    await p.check('#mnt [data-rec="' + D(5) + '"]'); answers = ['hidden in Host management (synthetic)']; await p.click('#recgo'); await p.waitForFunction(() => /marked hidden/.test(document.getElementById('mnt').textContent), null, { timeout: 8000 });
    ok(e.app.store.collection('falcon_reclaim').get(D(5)) && audits().some((a) => a.action === 'falcon.reclaim.mark'), 'a stale record marked hidden, audited');
    await p.click('#drawer [id="dx"]').catch(() => null); await p.click('#ov [data-host="' + D(2) + '"]'); await p.waitForSelector('#drawer:not([hidden])');
    ok(!(await p.evaluate(() => window.PWN)) && /XSS-SYN <img/.test(await p.textContent('#drawer h2')), 'the drawer keeps the hostile name as text'); await p.close();
    // another administrator approves; the operator marks it done
    WHO = { user: 'syed.syn', role: 'admin' }; p = await open();
    await p.click('#mnt [data-pdec="approved"]'); await p.waitForTimeout(500); ok(e.app.store.collection('falcon_plans').get('CSP-00001').status === 'approved', 'a second administrator approves'); await p.close();
    WHO = { user: 'nora.syn', role: 'operator' }; p = await open(); answers = ['set the policy to n-1 in the console (synthetic)'];
    await p.click('#mnt [data-pdone]'); await p.waitForTimeout(500); ok(e.app.store.collection('falcon_plans').get('CSP-00001').status === 'done' && /not yet/.test(await p.textContent('#mnt')), 'marked done; verified only by the next read'); await p.close();
    // a viewer: no names, no forms
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open();
    const body = await p.textContent('body');
    ok(!/Owner/.test(await p.textContent('#ov thead')) && !/owner\.(one|two|three)\.syn/.test(body), 'a viewer sees no owner');
    ok(!/nora\.syn/.test(await p.textContent('#waves')) && !(await p.$('#mnt [data-plan]')) && !(await p.$('#mnt [data-rec]')) && !(await p.$('#mtest')), 'a viewer: no responsible, no plan, reclaim or re-test');
    await p.click('#depb'); ok(!(await p.$('#wvgo')) && /An operator records the wave/.test(await p.textContent('#dep')), 'a viewer reads the guide, records nothing');
    ok(!audits().some((a) => a.action === 'falcon.read.names' && a.by === 'vera.syn'), 'a viewer read is not a names read'); await p.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); await e.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' crowdstrike-fleet checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
