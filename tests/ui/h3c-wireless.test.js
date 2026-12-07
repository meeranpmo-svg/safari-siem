// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Browser test for h3c-wireless.html (H3C Wireless) through the REAL engine (backend/siem/engine/netops/h3c-wlan.js, netops routes,
// tasks.js) over the SIMULATED WX controller of the engine tests (SYNTHETIC outputs; a hostile SSID): read the controller, KPIs,
// findings, recommended changes proposed and approved by a different person (the proposer refused), changes off until an
// administrator switches them on, Run → verified; a floor plan uploaded, its scale set, APs placed and the heat map painted
// with its layers; the AP detail; the AI Wireless Engineer (scripted model); a viewer sees no actions; no controller → what to
// connect; the engine missing → says so. Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node h3c-wireless.test.js
const http = require('http'), fs = require('fs'), os = require('os'), path = require('path'), zlib = require('zlib');
const DASH = path.resolve(__dirname, '../../ui'), SIEM = path.resolve(__dirname, '../../backend/siem');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const { createState } = require(path.join(SIEM, 'engine/soc/state'));
const routes = require(path.join(SIEM, 'engine/netops/routes')), WL = require(path.join(SIEM, 'engine/netops/h3c-wlan'));
const { fakeWx } = require(path.join(SIEM, 'tests/h3c-wlan-fixtures')), { fakeApi } = require(path.join(SIEM, 'tests/soc-fakes'));
// a real (decodable) 800 x 600 PNG: a light floor with a darker frame
function png(w, h) {
  const crcT = []; for (let i = 0; i < 256; i++) { let c = i; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; crcT[i] = c >>> 0; }
  const crc = (b) => { let c = 0xffffffff; for (const x of b) c = crcT[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
  const chunk = (t, d) => { const l = Buffer.alloc(4); l.writeUInt32BE(d.length); const td = Buffer.concat([Buffer.from(t), d]); const c = Buffer.alloc(4); c.writeUInt32BE(crc(td)); return Buffer.concat([l, td, c]); };
  const ih = Buffer.alloc(13); ih.writeUInt32BE(w, 0); ih.writeUInt32BE(h, 4); ih[8] = 8; ih[9] = 2;
  const raw = Buffer.alloc((w * 3 + 1) * h); for (let y = 0; y < h; y++) { raw[y * (w * 3 + 1)] = 0; for (let x = 0; x < w; x++) { const o = y * (w * 3 + 1) + 1 + x * 3, edge = x < 6 || y < 6 || x > w - 7 || y > h - 7; raw[o] = raw[o + 1] = raw[o + 2] = edge ? 60 : 225; } }
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ih), chunk('IDAT', zlib.deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}
// Azure Cloud Servers' summary - SYNTHETIC (fixtures/azure-summary.js); AZV null = not installed (404)
const AZF = require('./fixtures/azure-summary'); let AZV = null;
(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wlan-ui-')), secrets = path.join(dir, 'secrets.json'); fs.writeFileSync(secrets, '{}');
  const state = await createState({ dir: path.join(dir, 'state') }), wx = fakeWx({ xss: true });
  const config = { netops: { enabled: false }, state_dir: path.join(dir, 'state'), ai_limits: { per_user_hour: 100, per_user_day: 1000, daily_tokens: 1e9, max_prompt_chars: 1e6 } };
  Object.defineProperty(config, 'secrets', { value: { netops: { anthropic_api_key: 'sk-ant-synthetic-for-tests' } }, enumerable: false }); Object.defineProperty(config, '_paths', { value: { secrets }, enumerable: false });
  let script = [];
  class Fake { constructor() { this.messages = { create: async () => { const r = script.shift(); if (!r) throw new Error('script ended'); return r; } }; } }
  const log = { info() {}, warn() {}, error() {}, every() {} }, poller = { snapshot: () => null, snapshots: () => ({}), stats: () => ({}), forget() {}, start() {}, pollDevice: async () => ({}) };
  const N = routes.createNetops({ state, config, log, poller, cliRunner: wx.fn }), api = fakeApi({ realRanks: true }), deps = { state, config, log, netops: N, noTimers: true, sdk: Fake };
  routes.register(api, deps); WL.register(api, deps);
  let WHO = { user: 'ada.syn', role: 'admin' }, MODE = 'ok';
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname.startsWith('/api/soc/')) {
      if (MODE === 'missing') return json(404, { error: 'not found' });
      const m = /^\/api\/soc\/netops\/h3c-wlan\/floors\/([^/]+)\/image$/.exec(u.pathname);
      if (m) { try { const im = deps.h3cWlan.image(m[1]); res.writeHead(200, { 'Content-Type': im.type }); return res.end(im.buf); } catch (e) { return json(404, { error: e.message }); } }
      const chunks = []; req.on('data', (c) => chunks.push(c)); req.on('end', async () => { const buf = Buffer.concat(chunks), isJson = /json/.test(req.headers['content-type'] || '') || !buf.length;
        const r = await api.call(req.method, u.pathname + u.search, { role: WHO.role, user: WHO.user, body: isJson ? (buf.length ? JSON.parse(buf) : undefined) : buf }); json(r.status, r.body); }); return;
    }
    if (u.pathname === '/api/itam/azure-cloud/summary') return AZV ? json(200, AZV) : json(404, { error: 'not found' });
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    const f = path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (e, d) => { if (e) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': f.endsWith('.js') ? 'application/javascript' : f.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/h3c-wireless.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  const wait = (p, fn, arg) => p.waitForFunction(fn, arg, { timeout: 15000 }).then(() => true, () => false);
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1500, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept()); await p.goto(url); return p; };
  try {
    // no controller yet: what to connect
    let p = await open(); ok(await wait(p, () => !document.getElementById('empty').hidden && /Integration Hub/.test(document.getElementById('empty').textContent)), 'no controller: what to connect'); await p.close();
    N.inventory.put({ id: 'wx-syn', name: 'WX2880X-SYN', vendor: 'h3c-comware', ip: '10.20.30.2', site: 'HQ (synthetic)', role: 'wlc' }, 'admin');
    N.inventory.setCredentials('wx-syn', { ssh: { username: 'zyb-ro', password: 'Read-only-1' } }, 'admin'); await N.cli.fetchHostKey('wx-syn'); N.cli.trustHostKey('wx-syn', 'SHA256:wx2880x', 'admin');
    // operator: read the controller → KPIs, findings, advice
    WHO = { user: 'omar.syn', role: 'operator' }; p = await open();
    ok(await wait(p, () => !document.getElementById('main').hidden && /not read yet/.test(document.getElementById('up').textContent)), 'configured, not read yet');
    await p.click('#readb'); ok(await wait(p, () => /5 \/ 6/.test(document.getElementById('kp').textContent)), 'read: 5 of 6 APs up');
    const kp = (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/Clients 16/.test(kp) && /82%/.test(kp) && /AP-05/.test(kp) && /Co-channel overlaps 2/.test(kp) && /Weak-signal clients 25%/.test(kp) && /Foreign radios 1/.test(kp), 'KPIs: ' + kp.slice(0, 260));
    // Wireless status at a glance: the same verdict as the other pages' wireless card (an AP down → red), how fresh the data is, the
    // Wi-Fi in one line, whether it can be managed from here (read-only until a change account is set and changes are switched on)
    const wst = (await p.textContent('#wsb')).replace(/\s+/g, ' ');
    ok(!(await p.$eval('#wst', (e) => e.hidden)) && await p.$eval('#wst', (e) => e.classList.contains('bad')) && /Wi-Fi: 1 AP\(s\) down/.test(wst), 'status: an AP down is red: ' + wst.slice(0, 200));
    ok(/83% of APs up \(5 \/ 6, 1 down: AP-03\)/.test(wst) && /16 client\(s\) now - 10 staff, 6 guest/.test(wst) && /read just now/.test(wst), 'status: availability, the AP down, clients by kind, data fresh: ' + wst.slice(0, 400));
    ok(/read-only/.test(wst) && /✗ no change account/.test(wst) && /✗ wireless changes are off/.test(wst) && /✓ read-only login and host key/.test(wst), 'status: why it is read-only, and what to do');
    ok(/Do first/.test(wst) && /AP-03 is not running/.test(wst), 'status: the first thing to do');
    const fnd = await p.textContent('#fnd'); ok(/AP-03 is not running/.test(fnd) && /shares channel 6/.test(fnd) && /only 1, 6 and 11/.test(fnd) && /weak signal/.test(fnd), 'findings with what to do');
    ok(/channel 6 → 1/.test(await p.textContent('#adv')) && /power 20 → 17 dBm/.test(await p.textContent('#adv')), 'recommended changes with their reasons');
    ok(/Safari-Staff img src=x/.test(await p.textContent('#ssids')) && !(await p.$('#ssids img')) && !(await p.evaluate(() => window.__xss)), 'a hostile SSID stays text (markup characters removed at read)');
    ok(!/0a1b-2c3d|user\d+\.syn/.test(await p.content()), 'no client identity on the page');
    ok(/Wireless changes are switched off/.test(await p.textContent('#chgOff')), 'changes are off by default, said');
    // propose the channel plan change for AP-02; the proposer may not approve
    const ix = await p.$$eval('#adv [data-prop]', (B) => B.map((b) => b.closest('.adv').textContent).findIndex((t) => /AP-02 2.4 GHz: channel 6 → 1/.test(t)));
    await (await p.$$('#adv [data-prop]'))[ix].click(); ok(await wait(p, () => /proposed/.test(document.getElementById('chg').textContent) && /AP-02 radio 2: channel 1/.test(document.getElementById('chg').textContent)), 'proposed from the advice');
    await p.close();
    WHO = { user: 'omar.syn', role: 'admin' }; p = await open(); await wait(p, () => /AP-02 radio 2/.test(document.getElementById('chg').textContent));
    ok(/another person approves/.test(await p.textContent('#chg')) && !(await p.$('#chg [data-dec]')), 'the proposer sees no Approve'); await p.close();
    // another administrator approves; switches changes on and sets the change account; Run → verified
    WHO = { user: 'syed.syn', role: 'admin' }; p = await open(); await wait(p, () => !!document.querySelector('#chg [data-dec="approved"]'));
    await p.click('#chg [data-dec="approved"]'); ok(await wait(p, () => /approved/.test(document.getElementById('chg').textContent) && !!document.querySelector('#chg [data-run]')), 'approved by a different person');
    ok(await p.$eval('#chg [data-run]', (b) => b.disabled), 'Run is disabled while changes are off');
    await p.fill('#wUser', 'zyb-rw'); await p.fill('#wPass', 'Write-1-synthetic'); await p.click('#wSave'); await wait(p, () => /change account set/.test(document.getElementById('ctl').textContent));
    ok(await wait(p, () => /✓ change account set/.test(document.getElementById('wsb').textContent)) && /read-only/.test(await p.textContent('#wsb')) && /✗ wireless changes are off/.test(await p.textContent('#wsb')), 'status: the change account counted; still read-only while changes are off');
    // each command of the controller read is listed with its time (from the field: a read past 300 s said nothing about which view was slow)
    ok(/Command times: ap all /.test(await p.textContent('#ctl')) && /client verbose/.test(await p.textContent('#ctl')), 'the controller line lists each command of the read with its time');
    // a read interrupted by a restart of the SIEM service (the engine kept interrupted_at, not an error): a calm note, the last read stays shown
    { const sn = state.collection('h3cwlan_snap'), r0 = sn.get('wx-syn'); sn.put(Object.assign({}, r0, { interrupted_at: Date.now() + 1000 }));
      await p.reload(); await p.waitForSelector('#ctl .ctl-int'); ok(/interrupted by a restart of the SIEM service/.test(await p.textContent('#ctl .ctl-int')) && /AP-0/.test(await p.textContent('body')), 'interrupted: a calm note, the last read still shown');
      sn.put(r0); await p.reload(); await p.waitForSelector('#ctl'); }
    await p.check('#sChg'); await p.click('#sSave'); ok(await wait(p, () => !document.querySelector('#chg [data-run]').disabled), 'changes switched on by an administrator');
    ok(await wait(p, () => /ready to manage/.test(document.getElementById('wsb').textContent)) && /✓ wireless changes switched on/.test(await p.textContent('#wsb')), 'status: ready to manage once the change account is set and changes are on');
    ok(!(await p.content()).includes('Write-1-synthetic'), 'the change account password is not on the page');
    await p.click('#chg [data-run]'); ok(await wait(p, () => /validated/.test(document.getElementById('chg').textContent)), 'run → verified');
    ok(JSON.stringify(wx.S.configs[0]) === JSON.stringify(['wlan ap AP-02', ' radio 2', '  channel 1', ' quit', 'quit']), 'the exact lines pushed: ' + JSON.stringify(wx.S.configs[0]));
    // floor plan: upload, scale, place two APs, the heat map paints; layers
    const pf = path.join(dir, 'ground.png'); fs.writeFileSync(pf, png(800, 600));
    await p.fill('#uplName', 'Ground floor'); await p.setInputFiles('#upl', pf);
    ok(await wait(p, () => /Ground floor/.test(document.getElementById('floor').textContent) && !!document.getElementById('cvs')), 'floor plan uploaded');
    await p.waitForFunction(() => { const i = document.getElementById('fimg'); return i && i.complete && i.naturalWidth > 0; });
    const box = async () => p.$eval('#cvs', (c) => { const b = c.getBoundingClientRect(); return { x: b.left, y: b.top, w: b.width, h: b.height }; });
    let b = await box(); await p.click('#scaleb'); await p.mouse.click(b.x + b.w * 0.1, b.y + b.h * 0.5); await p.mouse.click(b.x + b.w * 0.6, b.y + b.h * 0.5);
    await p.fill('#scaleM', '40'); await p.click('#scaleSave'); ok(await wait(p, () => !/Set the scale \(two points/.test(document.getElementById('unplaced').textContent)), 'scale set');
    await p.waitForFunction(() => { const i = document.getElementById('fimg'); return i && i.complete && i.naturalWidth > 0; }); b = await box();
    await p.click('[data-pick="AP-01"]'); await p.mouse.click(b.x + b.w * 0.3, b.y + b.h * 0.4); await wait(p, () => !document.querySelector('[data-pick="AP-01"]'));
    await p.waitForFunction(() => { const i = document.getElementById('fimg'); return i && i.complete && i.naturalWidth > 0; }); b = await box();
    await p.click('[data-pick="AP-02"]'); await p.mouse.click(b.x + b.w * 0.55, b.y + b.h * 0.4); ok(await wait(p, () => !document.querySelector('[data-pick="AP-02"]')), 'two APs placed');
    await p.waitForFunction(() => { const i = document.getElementById('fimg'); return i && i.complete && i.naturalWidth > 0; });
    await p.selectOption('#band', '2.4 GHz');
    const painted = await p.$eval('#cvs', (c) => { const d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data; let k = 0; for (let i = 3; i < d.length; i += 4000) if (d[i] > 0) k++; return k; });
    ok(painted > 20, 'the heat map is painted (' + painted + ')');
    ok(/≥ -60 dBm/.test(await p.textContent('#legend')) && /not a site survey/.test(await p.textContent('.est')), 'signal legend; labelled an estimate');
    await p.selectOption('#layer', 'channel'); ok(/co-channel overlap/.test(await p.textContent('#legend')), 'channels and overlap layer');
    ok(/n = /.test(await p.textContent('#model')), 'the path-loss model shown');
    // the AP detail
    await p.click('#aps tr[data-ap="AP-02"]'); ok(await wait(p, () => /Access point AP-02/.test(document.getElementById('apTitle').textContent) && /2.4 GHz · radio 2/.test(document.getElementById('apBox').textContent)), 'AP detail with its radios');
    // the AI Wireless Engineer (scripted model)
    script = [{ content: [{ type: 'tool_use', id: 'a1', name: 'findings_and_advice', input: {} }], stop_reason: 'tool_use', usage: { input_tokens: 9, output_tokens: 3 } }, { content: [{ type: 'text', text: 'AP-03 is down and the lobby APs overlapped on channel 6 <b>fixed</b>.' }], stop_reason: 'end_turn', usage: { input_tokens: 9, output_tokens: 3 } }];
    await p.click('[data-aiq="0"]'); ok(await wait(p, () => /AP-03 is down/.test(document.getElementById('ai').textContent) && /read: findings_and_advice/.test(document.getElementById('ai').textContent)), 'the AI answers from its tools');
    ok(!(await p.$('#ai b')), 'model text stays text'); await p.close();
    // the compact Azure card: no summary → no card; not connected → one quiet line; read → the verdict with two reasons, the egress, the VMs
    // running, the FortiGate note with Browsing Traffic; a hostile VM name never reaches it; the status card, controllers and APs still drawn
    p = await open(); await wait(p, () => /5 \/ 6/.test(document.getElementById('kp').textContent)); ok(await p.$eval('#azw', (x) => x.hidden), 'no Azure summary: no card'); await p.close();
    AZV = AZF.azNotConnected(); p = await open(); ok(await wait(p, () => !document.getElementById('azw').hidden && /Azure not connected yet - Connect Azure/.test(document.getElementById('azwb').textContent)), 'Azure not connected: one quiet line'); await p.close();
    AZV = AZF.azView(); p = await open(); ok(await wait(p, () => /VM\(s\) running/.test(document.getElementById('azwb').textContent)), 'the Azure card');
    { const t = (await p.textContent('#azwb')).replace(/\s+/g, ' ');
      ok(/at risk 1 server reachable from the internet on remote-access ports \(remote desktop \/ SSH\); 1 server with a failed backup · 2 of 4 VM\(s\) running/.test(t) && /login\.microsoftonline\.com ok · management\.azure\.com TLS inspected/.test(t) && /goes through the FortiGate - Browsing Traffic/.test(t), 'verdict, egress, VMs, the FortiGate note: ' + t.slice(0, 300));
      ok(!t.includes('vm-<img') && !(await p.evaluate(() => window.__xss)) && await p.$eval('#azwb a[href="azure-cloud.html"]', () => true).catch(() => false) && await p.$eval('#azwb a[href="browsing-monitor.html"]', () => true).catch(() => false), 'no markup; links to Azure Cloud Servers and Browsing Traffic');
      ok(await wait(p, () => /5 \/ 6/.test(document.getElementById('kp').textContent)) && (await p.$$('#cto table, #cto .t, #cto tr')).length > 0, 'the status card and controllers still drawn'); }
    await p.close(); AZV = null;
    // a viewer: no actions
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open(); await wait(p, () => /5 \/ 6/.test(document.getElementById('kp').textContent));
    ok(await p.$eval('#readb', (x) => x.hidden) && !(await p.$('#adv [data-prop]')) && await p.$eval('#setc', (x) => x.hidden) && await p.$eval('#aic', (x) => x.hidden) && !(await p.$('[data-pick]')), 'viewer: no read, propose, settings, AI or placement'); await p.close();
    // the engine missing
    MODE = 'missing'; p = await open(); ok(await wait(p, () => /not installed on the SIEM yet/.test(document.getElementById('err').textContent)), 'engine missing: says so'); await p.close(); MODE = 'ok';
    const nav = fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8'); ok(nav.includes('"h": "h3c-wireless.html"') && / h3c-wireless\.html /.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')) && /h3c-wireless\.html/.test(fs.readFileSync(path.join(DASH, 'wireless.html'), 'utf8')), 'menu entry, installer, linked from Wireless Networks');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); fs.rmSync(dir, { recursive: true, force: true }); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' h3c wireless checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
