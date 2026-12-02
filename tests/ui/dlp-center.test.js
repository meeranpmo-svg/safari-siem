// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// DLP Detection & Response (dlp-center.html) against a stub API with SYNTHETIC data: the KPIs and the tiles that filter the findings;
// each channel with its state and, where nothing arrives, what to connect; the risk trend; findings by channel and data type (filters
// reach the API), a hostile file name stays text; a finding's reasons and proposing the removal of an "anyone" link with a reason;
// people to review for operators only; an approver approves another person's proposal, the person who asked the AI gets no Approve;
// the AI DLP Analyst's answer stays text; photos as deterrence - the trace code and a watermark proposal; a viewer sees counts only;
// an administrator saves the settings; menu entry and installer; no page error.
// Run: node tools/brand/apply-brand.js --all-modules && (cd tests/ui && PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node dlp-center.test.js); node tools/brand/apply-brand.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>';
let WHO = { user: 'nora.syn', role: 'operator' }; const posted = [], gets = [];
const CH = [['email', 'Outbound email', 'ok', 2, 1], ['sharing', 'OneDrive / SharePoint sharing', 'ok', 1, 1], ['web', 'Web uploads (FortiGate)', 'ok', 1, 0], ['usb', 'USB / removable media', 'no data', 0, 0], ['print', 'Printing', 'not connected', 0, 0], ['at_rest', 'Files at rest', 'ok', 1, 0], ['camera', 'Photos (deterrence)', 'deterrence', 0, 0]];
const FIND = [
  { id: 'DLP-00000000a1', channel: 'sharing', source: 'm365-audit', user: 'omar.syn@safari.syn', destination: 'anyone with the link', dest_kind: 'anyone_link', exposure: ['anyone_link'], file: XSS + '.xlsx', refs: { drive: 'b!x', item: '01X' },
    types: { saudi_id: { name: 'Saudi National ID', count: 40, masked: ['10xxxxxx03'], validated: true } }, volume: { items: 1 }, risk: { score: 82, level: 'high', reasons: [{ points: 30, reason: '40 Saudi National ID (checksum-validated)' }, { points: 25, reason: 'shared with an "anyone with the link" link' }] }, evidence: [{ k: 'anonymous link used', v: 4 }], last: '2026-12-02T08:00:00Z' },
  { id: 'DLP-00000000a2', channel: 'web', source: 'fortigate', user: 'nora.syn', destination: 'chatgpt.com', dest_kind: 'ai_site', exposure: ['ai_site'], types: {}, volume: { bytes: 838860800, items: 12 }, offhours: true, risk: { score: 61, level: 'medium', reasons: [{ points: 20, reason: 'uploaded to an AI chat site' }, { points: 10, reason: 'volume 800 MB today against a usual 2 MB a day (robust z 40, 30 days)' }] }, evidence: [], last: '2026-12-02T07:00:00Z' },
];
function view() {
  const op = WHO.role === 'operator' || WHO.role === 'admin';
  return { at: '2026-12-02T08:30:00.000Z', window_h: 24, role: WHO.role, named: op, connected: { clickhouse: true, m365: true, action_app: false, actions_enabled: false },
    kpis: { open: 5, high: 2, medium: 2, people: 3, outbound_mail: 412, exposed_files: 2, files_with_data: 37, proposals_waiting: 1 },
    channels: CH.map(([c, name, state, f, h]) => ({ channel: c, name, state, findings: f, high: h, error: null, connect: ['ok', 'deterrence'].includes(state) ? null : 'Connect the synthetic ' + c + ' source' })),
    types: [{ type: 'saudi_id', name: 'Saudi National ID', findings: 2, items: 52 }, { type: 'card', name: 'Payment card', findings: 1, items: 3 }],
    trend: [{ at: '2026-12-01T08:00:00Z', findings: 3, high: 1, max_risk: 70 }, { at: '2026-12-02T08:00:00Z', findings: 5, high: 2, max_risk: 82 }], errors: {},
    top_users: op ? [{ user: 'omar.syn@safari.syn', dept: 'Sales', max_risk: 82, findings: 2, channels: ['sharing', 'email'], types: ['saudi_id'], reasons: ['40 Saudi National ID (checksum-validated)'] }] : { hidden: true },
    proposals: op ? [{ id: 'DLPA-00001', action: 'revoke-anyone-link', label: 'Customers.xlsx', reason: 'shared with anyone (synthetic)', proposed_by: 'ai:dlp-analyst', on_behalf_of: 'nora.syn', status: 'proposed' },
      { id: 'DLPA-00002', action: 'manual', label: 'nora.syn - block chatgpt upload', reason: 'large upload to an AI site (synthetic)', proposed_by: 'omar.ops', status: 'proposed' }] : 1,
    camera: { phones: { managed_phones: 2, ios: 1, android: 1, noncompliant: 1 }, policies: null, secure_area_groups: [], findings: [{ severity: 'info', title: 'Camera policies not read', why: 'dlp.intune_camera is off.', fix: 'Grant the permission (synthetic).' }], note: 'Deterrence and traceability, not detection: no software can see a camera.' },
    watermark: { code: 'K7QP-3XMD', month: '2026-12', template: { visible_text: 'Safari · CONFIDENTIAL · {trace code} · {date}', purview_dynamic: 'Safari · CONFIDENTIAL · ${Consumer.PrincipalName}', note: 'A visible watermark deters.' } },
    actions: { 'revoke-anyone-link': 'Remove the "anyone" link from the file', 'block-signin': 'Block sign-in', manual: 'Manual', watermark: 'Watermark' }, ai: { enabled: true }, note: 'Indicators, not proof (synthetic).' };
}
(async () => {
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/soc/dlp' && req.method === 'GET') return json(200, view());
    if (u.pathname === '/api/soc/dlp/findings') { gets.push(u.search); if (WHO.role === 'viewer') return json(403, { error: 'requires role analyst' }); const ch = u.searchParams.get('channel'), mn = +(u.searchParams.get('min_risk') || 0);
      const L = FIND.filter((f) => (!ch || f.channel === ch) && f.risk.score >= mn).map((f) => (WHO.role === 'analyst' ? Object.assign({}, f, { user: 'P-1a2b3c', file: '(file name hidden)' }) : f)); return json(200, { total: L.length, items: L, named: WHO.role !== 'analyst' }); }
    if (u.pathname === '/api/soc/dlp/settings' && req.method === 'GET') return json(200, { values: { window_h: 24, poll_min: 60, upload_mb: 5, large_mail_mb: 10, print_pages: 200, retention_days: 90, personal_domains: ['gmail.com', 'outlook.com'], secure_area_groups: [], purview_alerts: true, sent_mail_scan: false, intune_camera: false, actions_enabled: false, channels: { email: true, sharing: true, web: true, usb: true, print: true, at_rest: true, camera: true } }, channels: CH.map((x) => x[0]), updated_by: null });
    if (u.pathname.startsWith('/api/soc/dlp')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const body = b ? JSON.parse(b) : {}; posted.push({ url: u.pathname, method: req.method, body });
      if (/\/ask$/.test(u.pathname)) return json(200, { answer: 'The highest risk is an anyone link: ' + XSS, proposed: ['DLPA-00009'] });
      if (/\/proposals$/.test(u.pathname)) return json(200, { id: 'DLPA-00009', action: body.action, label: 'synthetic', status: 'proposed' });
      if (/\/trace$/.test(u.pathname)) return json(200, { found: true, user: 'omar.syn@safari.syn', month: '2026-12', note: 'An indicator, not proof (synthetic).' });
      if (/\/read$/.test(u.pathname)) return json(200, { ok: true, findings: 5, high: 2 });
      if (/\/settings$/.test(u.pathname)) return json(200, { values: body, changed: Object.keys(body) });
      return json(200, { id: 'DLPA-00002', status: 'approved', note: 'Automatic changes are off (synthetic)' }); }); return; }
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'down (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/dlp-center.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message));
    p.on('dialog', (d) => d.accept(/rejected/.test(d.message()) ? 'not now (synthetic)' : 'customer IDs shared with anyone - confirmed with the owner (synthetic)'));
    await p.goto(base); await p.waitForSelector('#main:not([hidden])', { timeout: 15000 }); await p.waitForTimeout(400); return p; };
  try {
    let p = await open();
    const kp = (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/Open findings 5/.test(kp) && /High risk 2/.test(kp) && /Exposed files 2/.test(kp) && /Waiting (for )?approval 1/.test(kp), 'tiles: ' + kp.slice(0, 200));
    const ch = await p.textContent('#chans');
    ok(/Connect the synthetic usb source/.test(ch) && /Connect the synthetic print source/.test(ch) && !/Connect the synthetic email source/.test(ch) && /deterrence/.test(ch), 'each channel: state, and what to connect where nothing arrives');
    ok((await p.$$('#trend .bars i')).length === 2, 'the risk trend');
    ok((await p.$$('#find tbody tr')).length === 2 && /Saudi National ID × 40/.test(await p.textContent('#find')), 'findings with their data types');
    ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(await p.textContent('#find')), 'a hostile file name stays text');
    await p.click('#kp [data-go="min:70"]'); await p.waitForTimeout(300); ok(/min_risk=70/.test(gets[gets.length - 1]) && (await p.$$('#find tbody tr')).length === 1, 'the high-risk tile filters');
    await p.selectOption('#fmin', '0'); await p.selectOption('#fch', 'web'); await p.waitForTimeout(300); ok(/channel=web/.test(gets[gets.length - 1]) && /chatgpt\.com/.test(await p.textContent('#find')), 'the channel filter reaches the API');
    await p.selectOption('#fch', ''); await p.waitForTimeout(300);
    await p.click('#find button[data-fi="0"]'); await p.waitForTimeout(200);
    ok(/checksum-validated/.test(await p.textContent('#det')) && /not proof/.test(await p.textContent('#det')), 'a finding: why this score, indicators not proof');
    await p.click('#det [data-pa="revoke-anyone-link"]'); await p.waitForTimeout(300);
    const pr = posted.find((x) => /\/proposals$/.test(x.url)); ok(pr && pr.body.action === 'revoke-anyone-link' && pr.body.finding_id === 'DLP-00000000a1' && /anyone/.test(pr.body.reason), 'the link removal proposed with a reason');
    ok(!(await p.$eval('#usersc', (e) => e.hidden)) && /omar\.syn/.test(await p.textContent('#users')), 'people to review for operators');
    ok(!(await p.$('#props [data-dec][data-id="DLPA-00001"]')) && !!(await p.$('#props [data-dec="approved"][data-id="DLPA-00002"]')), 'who asked the AI gets no Approve; another person\'s proposal can be approved');
    await p.click('#props [data-dec="approved"][data-id="DLPA-00002"]'); await p.waitForTimeout(300); ok(posted.some((x) => /DLPA-00002\/decide$/.test(x.url) && x.body.decision === 'approved'), 'approve');
    await p.fill('#q', 'what left today?'); await p.click('#askb'); await p.waitForFunction(() => /anyone link/.test(document.getElementById('ans').textContent));
    ok(!(await p.evaluate(() => window.PWN)) && /different person/.test(await p.textContent('#ans')), 'the AI answer stays text');
    const cam = await p.textContent('#cam'); ok(/not detection/.test(cam) && /K7QP-3XMD/.test(cam), 'photos: deterrence, the trace code');
    await p.fill('#tc', 'K7QP-3XMD'); await p.click('#tcb'); await p.waitForTimeout(300); ok(/omar\.syn/.test(await p.textContent('#tcr')), 'trace a code');
    await p.fill('#wl', 'Highly Confidential'); await p.click('#wlb'); await p.waitForTimeout(300); ok(posted.some((x) => /\/proposals$/.test(x.url) && x.body.action === 'watermark' && x.body.label === 'Highly Confidential'), 'a watermark proposal');
    ok(await p.$eval('#setc', (e) => e.hidden), 'settings are for administrators');
    await p.click('#readb'); await p.waitForTimeout(300); ok(posted.some((x) => /\/read$/.test(x.url)), 'read now'); await p.close();
    WHO = { user: 'syed.syn', role: 'admin' }; p = await open(); await p.waitForSelector('#s-save');
    await p.check('#s-ic'); await p.fill('#s-w', '12'); await p.click('#s-save'); await p.waitForTimeout(300);
    const st = posted.filter((x) => /\/settings$/.test(x.url) && x.method === 'PUT').pop(); ok(st && st.body.window_h === 12 && st.body.intune_camera === true && st.body.channels.usb === true && Array.isArray(st.body.personal_domains), 'an administrator saves the settings'); await p.close();
    WHO = { user: 'ana.syn', role: 'analyst' }; p = await open(); ok(/P-1a2b3c/.test(await p.textContent('#find')) && !/omar/.test(await p.textContent('#find')) && await p.$eval('#usersc', (e) => e.hidden) && !(await p.$eval('#askc', (e) => e.hidden)), 'an analyst: pseudonyms, the AI, no people list'); await p.close();
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open();
    ok(/analysts and above/.test(await p.textContent('#find')) && await p.$eval('#readb', (e) => e.hidden) && await p.$eval('#askc', (e) => e.hidden) && await p.$eval('#usersc', (e) => e.hidden) && /waiting for an approver/.test(await p.textContent('#props')), 'a viewer: counts only'); await p.close();
    ok(fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8').includes('"h": "dlp-center.html"') && / dlp-center\.html( |$)/m.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' dlp-center checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
