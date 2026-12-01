// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// H3C Switch Manager → Firmware (plan and verify) behind a stub server, SYNTHETIC switches: the release per model against the
// target, switches behind; an administrator sets the targets; an operator ticks switches, plans an upgrade (target, window,
// image, why) - the body sent is checked; the proposer sees "waiting for a second person", an administrator approves another
// person's plan; "Upgraded - check the switches" posts done with a note; "Check now" re-reads; the Comware steps and a hostile
// reason stay text; a viewer has no buttons; an engine without firmware plans says to update.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node h3c-firmware.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), H = require(path.resolve(__dirname, '../../backend/siem/engine/netops/h3c'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>';
const win = {}; new Function('window', fs.readFileSync(path.join(DASH, 'vendor/zyb-poc-h3c.js'), 'utf8'))(win);
const FLEET = win.ZYB_POC[0].data();
let WHO = { user: 'nora.syn', role: 'operator' }, posted = [], NOFW = false;
const sw = (id, name, model, rel, target, behind) => ({ id, name, ip: '10.9.0.' + id.length, site: 'Riyadh HQ (synthetic)', model, version: '7.1.070, Release ' + rel.slice(1), release: rel, comware: 7, target, behind, read_at: Date.now(), can_read: true, backup: 'ok' });
function fw() {
  const plan = (id, status, by, extra) => Object.assign({ id, switches: ['syn-a'], names: ['SYN-ACC-A'], model: 'S5130S-28S-EI', target: 'R6728', from: ['R6616P01'], window: '2026-12-05T01:00', image: 'S5130S_EI-CMW710-R6728.ipe',
    rollback: 'previous image as main, reboot (synthetic)', reason: 'security fixes (synthetic) ' + XSS, warnings: [], steps: H.fwSteps({ comware: 7, image: 'S5130S_EI-CMW710-R6728.ipe' }), status, proposed_by: by, history: [] }, extra || {});
  return { targets: { 'S5130S-28S-EI': 'R6728' }, kpis: { switches: 3, behind: 2, no_target: 1, open_plans: 3 },
    models: [{ model: 'S5130S-28S-EI', switches: 2, releases: { R6616P01: 2 }, target: 'R6728', behind: 2 }, { model: 'S6520X-30QC-EI', switches: 1, releases: { R6635: 1 }, target: null, behind: 0 }],
    switches: [sw('syn-a', 'SYN-ACC-A', 'S5130S-28S-EI', 'R6616P01', 'R6728', true), sw('syn-b', 'SYN-ACC-B ' + XSS, 'S5130S-28S-EI', 'R6616P01', 'R6728', true), sw('syn-core', 'SYN-CORE', 'S6520X-30QC-EI', 'R6635', null, false)],
    plans: [plan('H3FW-000003', 'verifying', 'nora.syn', { pending: ['SYN-ACC-A'], decided_by: 'syed.syn' }), plan('H3FW-000002', 'approved', 'omar.syn', { decided_by: 'syed.syn' }), plan('H3FW-000001', 'proposed', 'nora.syn', { warnings: ['SYN-ACC-A: no recent configuration backup (stale)'] })],
    note: 'Plan and verify: the platform never upgrades or reboots a switch.' };
}
(async () => {
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/soc/netops/h3c' && req.method === 'GET') return json(200, FLEET);
    if (u.pathname === '/api/soc/netops/h3c/firmware' && req.method === 'GET') return NOFW ? json(404, { error: 'not found' }) : json(200, fw());
    if (u.pathname === '/api/soc/netops/siem-presence') return json(200, { servers: [] });
    if (req.method !== 'GET' && u.pathname.startsWith('/api/soc/netops/h3c/firmware')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const body = b ? JSON.parse(b) : {}; posted.push({ m: req.method, url: u.pathname, body });
      if (/\/plans$/.test(u.pathname)) return json(200, { id: 'H3FW-000004', status: 'proposed' });
      if (/\/decide$/.test(u.pathname)) return json(200, { id: 'H3FW-000001', status: body.decision });
      if (/\/done$/.test(u.pathname)) return json(200, { id: 'H3FW-000002', status: 'verifying', read_errors: [] });
      if (/\/verify$/.test(u.pathname)) return json(200, { id: 'H3FW-000003', status: 'done', read_errors: [] });
      return json(200, { targets: {} }); }); return; }
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'down (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/h3c-switches.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  let answer = '';
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept(answer));
    await p.goto(base); await p.waitForSelector('#fleet:not([hidden])', { timeout: 15000 }); await p.waitForSelector('#fw table', { timeout: 15000 }); return p; };
  try {
    let p = await open();
    const t = (await p.$eval('#fwc', (x) => x.innerText)).replace(/\s+/g, ' ');
    ok(/Behind the target 2/.test(t) && /No target set 1/.test(t) && /Open plans 3/.test(t), 'tiles: ' + t.slice(0, 200));
    ok(/S5130S-28S-EI/.test(t) && /R6616P01 ×2/.test(t) && /R6728/.test(t) && /no target set/.test(t), 'release per model against the target');
    ok((await p.$$('#fw [data-fsel]')).length === 3 && await p.$eval('#fwplan', (b) => b.disabled), 'an operator can tick switches; nothing ticked: no plan');
    ok(!(await p.$('#fwtg')), 'only an administrator sets the targets');
    ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(await p.textContent('#fw')), 'a hostile switch name and reason stay text');
    // plan an upgrade
    await p.check('#fw [data-fsel="syn-a"]'); await p.check('#fw [data-fsel="syn-b"]'); ok(!(await p.$eval('#fwplan', (b) => b.disabled)) && /2 selected/.test(await p.textContent('#fwselc')), 'ticked: 2 selected');
    await p.click('#fwplan'); ok(await p.inputValue('#fwt') === 'R6728', 'the form starts from the model target');
    await p.fill('#fww', '2026-12-05T01:00'); await p.fill('#fwi', 'S5130S_EI-CMW710-R6728.ipe'); await p.fill('#fwr', 'security fixes in R6728 (synthetic)'); await p.click('#fwgo'); await p.waitForTimeout(300);
    const pp = posted.find((x) => /\/plans$/.test(x.url));
    ok(pp && pp.body.switches.join() === 'syn-a,syn-b' && pp.body.target === 'R6728' && pp.body.window === '2026-12-05T01:00' && pp.body.image === 'S5130S_EI-CMW710-R6728.ipe' && /synthetic/.test(pp.body.reason), 'the plan sent: ' + JSON.stringify(pp && pp.body));
    ok(/H3FW-000004 proposed - waiting for a second person/.test(await p.textContent('#err')), 'says who acts next');
    // the plans: steps as text; the proposer cannot approve; approved → upgraded; verifying → check now
    ok(/boot-loader file flash:\/S5130S_EI-CMW710-R6728\.ipe all main/.test(await p.textContent('#fwp-H3FW-000001')) && /no recent configuration backup/.test(await p.textContent('#fwp-H3FW-000001')), 'Comware steps and the prechecks');
    ok(!(await p.$('#fwp-H3FW-000001 [data-fwdec]')) && /waiting for a second person/.test(await p.textContent('#fwp-H3FW-000001')), 'an operator does not approve');
    answer = 'upgraded 01:10, back 01:18 (synthetic)'; await p.click('#fwp-H3FW-000002 [data-fwdone]'); await p.waitForTimeout(300);
    ok(posted.some((x) => /H3FW-000002\/done$/.test(x.url) && x.body.note === answer), 'upgraded: done with the note');
    await p.click('#fwp-H3FW-000003 [data-fwchk]'); await p.waitForTimeout(300); ok(posted.some((x) => /H3FW-000003\/verify$/.test(x.url)) && /H3FW-000003: done/.test(await p.textContent('#err')), 'check now: re-read and verified');
    ok(/still behind: SYN-ACC-A/.test(await p.textContent('#fwp-H3FW-000003')), 'what is still behind'); await p.close();
    // administrator: targets and the approval of another person's plan
    WHO = { user: 'syed.syn', role: 'admin' }; p = await open();
    answer = 'S5130S-28S-EI=R6728, S6520X-30QC-EI=R6635P02'; await p.click('#fwtg'); await p.waitForTimeout(300);
    const tg = posted.find((x) => /\/targets$/.test(x.url)); ok(tg && tg.m === 'PUT' && tg.body.targets.length === 2 && tg.body.targets[1] === 'S6520X-30QC-EI=R6635P02', 'targets saved as a list');
    answer = ''; await p.click('#fwp-H3FW-000001 [data-fwdec="approved"]'); await p.waitForTimeout(300);
    ok(posted.some((x) => /H3FW-000001\/decide$/.test(x.url) && x.body.decision === 'approved'), 'an administrator approves another person\'s plan'); await p.close();
    // viewer: reads, no buttons
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open();
    ok(!(await p.$('#fw [data-fsel]')) && !(await p.$('#fw [data-fwdec]')) && !(await p.$('#fw [data-fwdone]')) && !(await p.$('#fw [data-fwchk]')) && !(await p.$('#fwtg')), 'a viewer has no firmware buttons'); await p.close();
    NOFW = true; p = await browser.newPage(); p.on('pageerror', (x) => errs.push(x.message)); await p.goto(base); await p.waitForFunction(() => /run the platform update/.test(document.getElementById('fw').textContent));
    ok(true, 'an engine without firmware plans says to update'); await p.close(); NOFW = false;
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' h3c firmware checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
