// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// FortiGate Administration → High availability (HA), the REAL engines (fmg.js direct poll, fgt-admin.js, fgt-ha.js) over SYNTHETIC
// FortiGates (backend/siem/tests/fgt-direct-fixtures.js plus LAN FortiGates with an HA read): two members of one FortiOS 7.0
// cluster added separately (merged into ONE card), a cluster whose member's host name is hostile, a FortiGate whose API profile
// may not read HA (403 → not read), the standalone ones (no HA). Checked: the HA cards, the diagram (members side by side, the
// primary marked, sync ticks, a heartbeat link drawn down, monitored interfaces), the 90-day timeline chart with the failover found
// from the history, findings with fixes and "Add the secondary", the not-read state with the profile scope, "no HA", the overview
// HA column, #ha opens the section, the manual four-eyes plan (operator proposes, the proposer cannot approve, another person
// approves, a person marks it applied), a viewer gets no plan buttons, a hostile host name stays text, no page error.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node fortigate-admin-ha.test.js   (ZYB_UI_DIR=<a page copy> optional)
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(process.env.ZYB_UI_DIR || path.join(__dirname, '../../ui')), SIEM = path.resolve(__dirname, '../../backend/siem');
const FX = require(path.join(SIEM, 'tests/fgt-direct-fixtures')), HA = require(path.join(SIEM, 'engine/netops/fgt-ha'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>';
const A = 'FGSYN6000000001A', B = 'FGSYN6000000002B', C1 = 'FGSYN4000000003C', C2 = 'FGSYN4000000004D';
(async () => {
  const now = Date.now(), MIN = 60000;
  const v70 = (prim) => ({ peer: { results: [{ serial_no: A, priority: 128, hostname: 'FGT-HA-SYN-A', primary: prim === A }, { serial_no: B, priority: 128, hostname: 'FGT-HA-SYN-B', primary: prim === B }] },
    checksums: { results: [{ serial_no: A, is_manage_primary: prim === A ? 1 : 0, checksum: { all: 'c1' } }, { serial_no: B, is_manage_primary: prim === B ? 1 : 0, checksum: { all: 'c2' } }] },
    config: { results: [{ group_name: 'HQ-HA-SYN', group_id: 5, mode: 'a-p', hbdev: '"ha1" 50', monitor: '"wan1" "port1"', session_pickup: 'disable', override: 'disable' }] } });
  const snapHa = (v, self, ifs) => ({ ok: true, sources: ['api'], errors: [], system: { serial: self.serial, name: self.hostname, model: 'FortiGate 100F', version: 'v' + self.firmware, cpu_pct: 20, mem_pct: 40, sessions: 900 }, tunnels: [], paths: [], interfaces: ifs,
    ha: HA.parseHa(Object.assign({ self, interfaces: ifs }, v), now - MIN) });
  const ifA = [{ name: 'ha1', oper: 'down' }, { name: 'wan1', oper: 'up' }, { name: 'port1', oper: 'up' }], ifB = [{ name: 'ha1', oper: 'up' }, { name: 'wan1', oper: 'up' }, { name: 'port1', oper: 'down' }];
  const xss = { peer: { results: [{ serial_no: C1, priority: 200, hostname: 'FGT-X' + XSS, primary: true }, { serial_no: C2, priority: 100, hostname: 'FGT-Y', primary: false }] }, checksums: { results: [] },
    config: { results: { 'group-name': 'BR' + XSS, 'group-id': 2, mode: 'a-p', hbdev: '"port5" 50 "port6" 50', monitor: '"wan1"', 'session-pickup': 'enable', override: 'disable' } } };
  const W = await FX.setup({ now: () => now, lan: [
    { id: 'fgt-ha-a', name: 'FGT-HA-SYN-A', ip: '10.0.210.1', site: 'HQ (synthetic)', snap: snapHa(v70(A), { serial: A, hostname: 'FGT-HA-SYN-A', firmware: '7.0.12' }, ifA) },
    { id: 'fgt-ha-b', name: 'FGT-HA-SYN-B', ip: '10.0.210.2', site: 'HQ (synthetic)', snap: snapHa(v70(A), { serial: B, hostname: 'FGT-HA-SYN-B', firmware: '7.0.14' }, ifB) },
    { id: 'fgt-ha-x', name: 'FGT-HA-XSS', ip: '10.0.211.1', site: 'Branch (synthetic)', snap: snapHa(xss, { serial: C1, hostname: 'FGT-X' + XSS, firmware: '7.2.8' }, []) },
    { id: 'fgt-ha-403', name: 'FGT-LOCKED-SYN', ip: '10.0.212.1', site: 'DR (synthetic)', snap: Object.assign(snapHa({ peer: { error: 'API refused the credentials (HTTP 403)' }, checksums: { error: 'API refused the credentials (HTTP 403)' }, config: { error: 'API refused the credentials (HTTP 403)' } }, { serial: 'FGSYNLOCKED01', hostname: 'FGT-LOCKED-SYN', firmware: '7.2.8' }, [])) }] });
  // the history the poller would have built: B was primary until 3 days ago, then A (a failover found with no log at all)
  const hist = W.deps.state.collection('fgt_ha_history'), before = HA.parseHa(Object.assign({ self: { serial: A, hostname: 'FGT-HA-SYN-A' } }, v70(B)));
  hist.put(HA.histRecord('lan:fgt-ha-a', before, now - 20 * 86400000, null)); hist.put(HA.histRecord('lan:fgt-ha-a', W.N.poller.snapshot('fgt-ha-a').ha, now - 3 * 86400000, new Date(now - 3 * 86400000 - 2 * MIN).toISOString()));
  W.deps.state.collection('fgt_ha_cursor').put({ id: 'lan:fgt-ha-a', sig: HA.sigOf(W.N.poller.snapshot('fgt-ha-a').ha), last_at: new Date(now - 3 * 86400000).toISOString() });

  let WHO = { user: 'omar.syn', role: 'operator' }; const writes = [];
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname.startsWith('/api/soc/')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', async () => { if (req.method !== 'GET') writes.push([req.method, u.pathname]);
      const r = await W.api.call(req.method, u.pathname + u.search, { role: WHO.role, user: WHO.user, body: b ? JSON.parse(b) : undefined }); json(r.status, r.body); }); return; }
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/fortigate-admin.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async (hash) => { const p = await browser.newPage({ viewport: { width: 1600, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message));
    await p.goto(base + (hash || '')); await p.waitForSelector('#hac:not([hidden]) .hacl', { timeout: 15000 }); await p.waitForTimeout(200); return p; };
  const flash = (p, re) => p.waitForFunction((s) => new RegExp(s).test(document.getElementById('err').textContent), re.source, { timeout: 10000 }).then(() => true, () => false);
  try {
    let p = await open('#ha');
    ok(await p.$eval('#dev', (e) => e.hidden), '#ha opens the HA section, not a FortiGate');
    ok(await p.evaluate(() => { const r = document.getElementById('hac').getBoundingClientRect(); return r.top < 200; }), '#ha scrolled to the section');
    const cards = await p.$$eval('#ha .hacl[data-hacl]', (L) => L.map((c) => c.querySelector('h3 span').textContent));
    ok(cards.length === 2 && cards.includes('HQ-HA-SYN'), 'two clusters: the two separately added members are ONE card: ' + cards.join(','));
    const hq = '#ha .hacl[data-hacl^="ha-5-"]';
    ok(/Read from FGT-HA-SYN-A \(LAN\), FGT-HA-SYN-B \(LAN\)|Read from FGT-HA-SYN-B \(LAN\), FGT-HA-SYN-A \(LAN\)/.test(await p.textContent(hq)), 'read from both members');
    // the diagram: members side by side, the primary marked, sync ticks, the heartbeat link drawn down, monitored interfaces
    const dg = await p.$eval(hq + ' svg[data-hadg]', (s) => ({ mem: s.querySelectorAll('g.mem').length, prim: [...s.querySelectorAll('g.mem.primary')].map((g) => g.getAttribute('data-member')), txt: s.textContent,
      hb: [...s.querySelectorAll('line.hb')].map((l) => l.getAttribute('class')), mon: [...s.querySelectorAll('g.mon')].map((g) => g.getAttribute('data-mon')), sync: [...s.querySelectorAll('text.sync')].map((t) => t.textContent) }));
    ok(dg.mem === 2 && dg.prim.join() === A && /★ PRIMARY/.test(dg.txt), 'members side by side, the primary marked: ' + JSON.stringify(dg.prim));
    ok(dg.sync.join('|') === '✓ in sync|✗ out of sync', 'sync ticks: ' + dg.sync.join('|'));
    ok(dg.hb.length === 1 && /down/.test(dg.hb[0]), 'the heartbeat link drawn down (ha1 down on one member): ' + dg.hb.join());
    ok(dg.mon.filter((x) => x === 'wan1').length === 2 && /FortiOS 7\.0\.12/.test(dg.txt) && /FortiOS 7\.0\.14/.test(dg.txt), 'monitored interfaces and FortiOS per member');
    // settings at a glance
    const set = (await p.$eval(hq + ' table.haset', (t) => t.innerText)).replace(/\s+/g, ' ');
    ok(/Mode a-p/.test(set) && /Session pickup off/.test(set) && /Override off/.test(set) && /HQ-HA-SYN · id 5/.test(set) && /FGT-HA-SYN-A 128 · FGT-HA-SYN-B 128/.test(set) && /Heartbeat ha1 50/.test(set), 'settings: ' + set);
    // the timeline chart: the failover from the history
    const tl = await p.$eval(hq + ' svg[data-hatl]', (s) => ({ fo: s.querySelectorAll('circle.ev.failover').length, lab: s.getAttribute('aria-label') }));
    ok(tl.fo === 1 && /1 failover/.test(tl.lab), 'timeline chart drawn with the failover: ' + JSON.stringify(tl));
    ok(/FGT-HA-SYN-B → FGT-HA-SYN-A/.test(await p.textContent(hq)), 'the last failover: from → to');
    // findings with fixes
    const codes = await p.$$eval(hq + ' .hafd', (L) => L.map((x) => x.getAttribute('data-hacode')));
    for (const c of ['ha-out-of-sync', 'ha-heartbeat-single', 'ha-session-pickup-off', 'ha-firmware-mismatch', 'ha-failover', 'ha-link-down', 'ha-priority-tie']) ok(codes.includes(c), 'finding ' + c + ' (' + codes.join(',') + ')');
    ok(/Fix: System → HA → Session pickup/.test(await p.textContent(hq)), 'each finding with its GUI fix');
    // the hostile cluster: its name and member host name stay text; read from one member: "Add the secondary"
    ok(!(await p.evaluate(() => window.PWN)) && !(await p.$('#ha img')) && /BR<img src=x/.test(await p.textContent('#ha')), 'a hostile host / group name stays text');
    ok((await p.getAttribute('#ha .hacl:not([data-hacl^="ha-5-"])[data-hacl] [data-hacode="ha-single-read"] a', 'href')) === 'connections.html?onboard=new&type=fortigate#netonboard', 'Add the secondary → the onboarding assistant');
    // not read (403) and no HA
    const nr = await p.textContent('#hanr'); ok(/FGT-LOCKED-SYN/.test(nr) && /HTTP 403/.test(nr) && /read access to System/.test(nr), 'not read: what to give the API profile');
    ok(/FGT-HQ-SYN/.test(await p.textContent('#hastd')) && /No HA/.test(await p.textContent('#hastd')), 'standalone FortiGates: no HA (informational)');
    // the overview's HA column
    const ovha = await p.$eval('#ov tbody', (b) => [...b.querySelectorAll('tr')].find((r) => /FGT-HA-SYN-A/.test(r.textContent)).textContent);
    ok(/a-p 2\/2/.test(ovha) && /out of sync/.test(ovha) && /failover/.test(ovha), 'overview HA column: ' + ovha.replace(/\s+/g, ' ').slice(0, 200));
    // a manual four-eyes plan: the operator proposes "Turn on session pickup"
    await p.click(hq + ' [data-hacode="ha-session-pickup-off"] [data-haplan]'); await p.waitForSelector(hq + ' .haform');
    ok(/Session pickup: Enable/.test(await p.textContent(hq + ' .haform')), 'the plan form lists the GUI steps');
    await p.fill(hq + ' .haform .hareason', 'sessions drop on every failover (synthetic)'); await p.click(hq + ' .haform [data-hapgo]');
    ok(await flash(p, /HAP-000001 recorded/), 'plan proposed');
    await p.waitForSelector(hq + ' [data-haplan-id="HAP-000001"]'); ok(/waiting for another person/.test(await p.textContent(hq + ' [data-haplan-id="HAP-000001"]')), 'the proposer cannot approve');
    ok(W.api.audits.some((a) => a.action === 'netops.fortigate_ha.plan.propose'), 'proposal audited');
    await p.close();
    // another person (an administrator) approves; then a person marks it applied
    WHO = { user: 'adam.syn', role: 'admin' }; p = await open();
    await p.click(hq + ' [data-hadec="approved"][data-haid="HAP-000001"]'); ok(await flash(p, /HAP-000001 approved/), 'approved by a different person');
    await p.waitForSelector(hq + ' [data-haapplied="HAP-000001"]'); await p.fill(hq + ' [data-hanote="HAP-000001"]', 'enabled in System → HA'); await p.click(hq + ' [data-haapplied="HAP-000001"]');
    ok(await flash(p, /marked applied/), 'marked applied'); await p.waitForFunction(() => /verifying/.test(document.querySelector('[data-haplan-id="HAP-000001"]').textContent), null, { timeout: 8000 }).catch(() => null);
    ok(/verifying/.test(await p.textContent(hq + ' [data-haplan-id="HAP-000001"]')), 'waiting for the next read to verify it');
    ok(writes.every(([m, u]) => /\/netops\/fortigate-ha\/plans/.test(u) || /siem-presence/.test(u)), 'the page wrote nothing but plan records: ' + JSON.stringify(writes));
    await p.close();
    // a viewer: the HA picture, no plan buttons
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open();
    ok(!(await p.$('#ha [data-haplan]')) && !(await p.$('#ha [data-hadec]')) && !!(await p.$('#ha svg[data-hadg]')), 'viewer: read only');
    await p.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); W.done(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' fortigate-admin-ha checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
