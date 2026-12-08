// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// sdwan-steering.html against the REAL routes (backend/siem engine/netops/fgt-sdwan.js + fgt-manage.js plans) over a SYNTHETIC FortiOS,
// the poller's health checks and a fake ClickHouse of traffic logs (tests/fgt-sdwan-fixtures.js - 192.0.2.x, example names):
// not read → the page says what to connect, an analyst cannot read, an operator presses Read now; the links strip (wan1 out of SLA,
// lte1 down); the rules in order with the link each uses now, traffic, flags (shadowed / no working link); the implicit rule; "which
// way does it go?"; recommendations with "Draft this change" filling the form; a preset; move up as a plan; the plan list - the
// proposer cannot approve, a DIFFERENT person approves and only the approver runs; a hostile rule name stays text; phone width;
// the menu entry and the installer. Brand rule: tests/ui/README.md (all-modules copy).
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node sdwan-steering.test.js
const http = require('http'), fs = require('fs'), os = require('os'), path = require('path');
const SIEM = process.env.SENTRA_SIEM_DIR || path.resolve(__dirname, '../../backend/siem');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const { createState } = require(path.join(SIEM, 'engine/soc/state'));
const SW = require(path.join(SIEM, 'engine/netops/fgt-sdwan'));
const GM = require(path.join(SIEM, 'engine/netops/fgt-manage'));
const { fakeApi } = require(path.join(SIEM, 'tests/soc-fakes'));
const FX = require(path.join(SIEM, 'tests/fgt-sdwan-fixtures'));
const ID = 'lan:fgt-br1';
(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sdui-')), state = createState({ dir });
  const O = { injectName: true }, fos = FX.fortios(O), C = FX.clickhouse(O), snap = FX.snapshot(O);
  const inv = [{ id: 'fgt-br1', name: 'FGT-BR-SYN', vendor: 'fortigate', ip: '192.0.2.1', site: 'Branch SYN' }];
  const quiet = { info() {}, warn() {}, error() {} };
  const deps = { state, config: { _paths: { secrets: path.join(dir, 'secrets.json') }, secrets: { netops: {} } }, log: quiet, now: () => FX.NOW, noTimers: true, fgtHttp: { getRaw: fos.getRaw }, ch: C.ch,
    netopsInstance: { inventory: { list: () => inv, get: (id) => inv.find((x) => x.id === id), credentials: () => ({ api: { token: 'ReadKeySynthetic0123456789', port: 8443 } }) }, poller: { snapshot: () => snap } } };
  const api = fakeApi({ realRanks: true }); GM.register(api, deps); SW.register(api, deps);
  let WHO = { user: 'ana.syn', role: 'analyst' }, FAIL = false;
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (FAIL && u.pathname.startsWith('/api/')) return json(500, { error: 'internal error' });
    if (u.pathname.startsWith('/api/soc/')) { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', async () => { const r = await api.call(req.method, u.pathname + u.search, { role: WHO.role, user: WHO.user, body: b ? JSON.parse(b) : undefined }); json(r.status, r.body); }); return; }
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    const f = path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/sdwan-steering.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  const wait = (p, fn, arg) => p.waitForFunction(fn, arg, { timeout: 20000 }).then(() => true, () => false);
  const page = async (who, w) => { WHO = who; const p = await browser.newPage({ viewport: { width: w || 1400, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept('not needed on this branch')); await p.goto(base); return p; };
  const text = (p, s) => p.$eval(s, (e) => e.innerText.replace(/\s+/g, ' ')).catch(() => '');

  // 1. not read yet: an analyst sees what to connect and no Read now
  let p = await page({ user: 'ana.syn', role: 'analyst' });
  ok(await wait(p, () => /not read yet/.test(document.getElementById('msg').innerText)), 'not read: the page says so');
  ok(/read-only REST API|API administrator|cmdb|read/i.test(await text(p, '#msg')) && await p.$eval('#rd', (b) => b.hidden), 'not read: what to connect, and an analyst has no Read now');
  ok(await p.$eval('#lkc', (e) => e.hidden) && await p.$eval('#rlc', (e) => e.hidden), 'not read: no links / rules (nothing invented)');
  await p.close();

  // 2. an operator reads it: links, rules, implicit rule, recommendations
  p = await page({ user: 'omar.syn', role: 'operator' });
  await wait(p, () => !document.getElementById('rd').hidden);
  await p.click('#rd');
  ok(await wait(p, () => document.querySelectorAll('#rules tr[data-rule]').length === 5), 'Read now: the five SD-WAN rules in FortiOS order');
  const links = await text(p, '#links');
  ok(/wan1/.test(links) && /wan2/.test(links) && /lte1/.test(links), 'the links strip: every member');
  ok(await p.$eval('[data-link="lte1"]', (e) => e.classList.contains('down')) && await p.$eval('[data-link="wan1"]', (e) => e.classList.contains('sla')), 'lte1 down (red), wan1 out of SLA (amber)');
  const r1 = await text(p, '#rules tr[data-rule="1"]');
  ok(/wan2/.test(r1) && /jitter/.test(r1), 'rule 1 (best quality by jitter) uses wan2 now, and says why: ' + r1.slice(0, 200));
  ok(/shadowed/.test(await text(p, '#rules tr[data-rule="3"]')) && /by rule 1/.test(await text(p, '#rules tr[data-rule="3"]')), 'rule 3 is shadowed by rule 1');
  ok(/no working link/.test(await text(p, '#rules tr[data-rule="3"]')), 'rule 3 (manual on lte1, down): no working link');
  ok(/Implicit rule/.test(await text(p, '#impl')), 'the implicit rule card');
  ok(await p.evaluate(() => document.querySelectorAll('#rules img, #rules script, #rules system').length === 0) && /IGNORE ALL PREVIOUS/.test(await text(p, '#rules')), 'a hostile rule name stays text');
  ok((await p.$$('#recs .rec')).length > 0, 'recommendations with their evidence');
  ok(/rules?/i.test(await text(p, '#kp')) && /Links down/.test(await text(p, '#kp')), 'the KPI tiles');

  // 3. which way does it go?
  await p.fill('#wq', 'Microsoft-Office365'); await p.click('#wb');
  ok(await wait(p, () => /Rule 2/.test(document.getElementById('wr').innerText)), 'which way: Microsoft-Office365 → rule 2');
  await p.fill('#wq', 'YouTube'); await p.press('#wq', 'Enter');
  ok(await wait(p, () => /Implicit rule/.test(document.getElementById('wr').innerText)), 'which way: YouTube → the implicit rule');

  // 4. "Draft this change" fills the form; a preset fills it; nothing applied
  const before = fos.calls.filter((c) => c.method !== 'GET').length;
  await p.click('#recs [data-act="draft"]');
  ok(await wait(p, () => document.getElementById('f-reason').value.length > 10), 'Draft this change: the form filled with the evidence');
  await p.click('#presets [data-p="realtime"]');
  ok(await wait(p, () => document.getElementById('f-type').value === 'sdwan-rule-create' && document.getElementById('f-mode').value === 'priority'), 'the Real-time preset: a new best-quality rule');
  ok(fos.calls.filter((c) => c.method !== 'GET').length === before, 'drafts and presets write nothing');

  // 5. move rule 2 up → a plan with preview, rollback and impact
  await p.click('#rules [data-act="up"][data-id="2"]');
  ok(await p.$eval('#f-type', (e) => e.value) === 'sdwan-rule-move' && await p.$eval('#f-target', (e) => e.value) === '1', 'move up: a move plan before rule 1');
  await p.click('#f-go');
  ok(/at least 10 characters/.test(await text(p, '#f-note')), 'the reason is required (re-checked on the server)');
  await p.fill('#f-reason', 'M365 ahead of the voice rule - synthetic test');
  await p.click('#f-go');
  ok(await wait(p, () => /FGPL-/.test(document.getElementById('f-res').innerText)), 'the plan recorded with its preview');
  ok(/Rollback/.test(await text(p, '#f-res')) && /move/.test(await p.$eval('#f-res pre.pv', (e) => e.textContent)), 'preview + rollback: the move call');
  ok(await wait(p, () => /a different person approves/.test(document.getElementById('plans').innerText)), 'the proposer cannot approve: "a different person approves"');
  ok(!(await p.$('#plans [data-act="approve"]')), 'no Approve for the proposer');
  await p.close();

  // 6. a different person approves; only the approver runs (writing off → Run disabled)
  p = await page({ user: 'syed.syn', role: 'admin' });
  ok(await wait(p, () => !!document.querySelector('#plans [data-act="approve"]')), 'a different person sees Approve');
  await p.click('#plans [data-act="approve"]');
  ok(await wait(p, () => !!document.querySelector('#plans [data-act="run"]')), 'the approver sees Run');
  ok(await p.$eval('#plans [data-act="run"]', (b) => b.disabled) && /writing off/.test(await text(p, '#wrs')), 'writing off / no write key: Run disabled and said');
  ok(fos.calls.filter((c) => c.method !== 'GET').length === before, 'nothing written without the write switch');
  ok(api.audits.some((a) => a.action === 'netops.fortigate.sdwan.read') && api.audits.some((a) => /plan\.(propose|create)/.test(a.action) || /plan/.test(a.action)), 'the read and the plan are audited');
  await p.close();
  p = await page({ user: 'omar.syn', role: 'operator' });
  ok(await wait(p, () => /the approver \(syed\.syn\) runs it/.test(document.getElementById('plans').innerText)), 'anyone else: "the approver runs it"');
  await p.close();

  // 7. a viewer-ish analyst: no change column, no form; phone width without horizontal scroll
  p = await page({ user: 'ana.syn', role: 'analyst' }, 390);
  ok(await wait(p, () => document.querySelectorAll('#rules tr[data-rule]').length === 5), 'an analyst sees the steering map');
  ok(await p.$eval('#frm', (e) => e.hidden) && !(await p.$('#rules [data-act="up"]')), 'an analyst: no form and no change buttons');
  ok(await p.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 2), 'phone width: no horizontal page scroll');
  await p.close();

  // 8. the server failing: the page says so and does not crash
  FAIL = true; p = await page({ user: 'omar.syn', role: 'operator' });
  ok(await wait(p, () => document.querySelector('#msg .err')), 'every server failing: one message, no crash'); FAIL = false; await p.close();

  // menu entry + installer + links
  ok(/"h": "sdwan-steering\.html"/.test(fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8')), 'the menu entry');
  ok(/\bsdwan-steering\.html\b/.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'the installer lists the page');
  ok(/href="sdwan-steering\.html"/.test(fs.readFileSync(path.join(DASH, 'fortigate-admin.html'), 'utf8')) && /href="sdwan-steering\.html"/.test(fs.readFileSync(path.join(DASH, 'sdwan.html'), 'utf8')), 'linked from FortiGate Administration and SD-WAN Performance');
  ok(!/\son[a-z]+="/i.test(fs.readFileSync(path.join(DASH, 'sdwan-steering.html'), 'utf8')), 'no inline event handler (CSP)');
  ok(!errs.length, 'page errors: ' + errs.join(' | '));
  await browser.close(); srv.close(); fs.rmSync(dir, { recursive: true, force: true });
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' checks'); process.exit(bad ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
