// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Pirated & Unauthorised Software (software-piracy.html) against a stub API with SYNTHETIC data: the KPIs (cost for operators only);
// devices ranked by score, a device's reasons and its evidence per source; a hostile software name stays text; false positive with a
// reason and "licensed" with a licence from the register; a proposal raised with a reason; another person's proposal approved, the
// proposer gets no Approve, an approved one marked done; the evidence sources with what to enable; unlicensed / over-deployed kept
// apart; the AI answer stays text and its suggestion only opens the proposal form; an administrator edits a list and the KMS host;
// a viewer sees counts, no names, no cost and no actions; menu entry, installer and module; no page error.
// Run: node tools/brand/apply-brand.js --all-modules && (cd tests/ui && PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node software-piracy.test.js); node tools/brand/apply-brand.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>';
let WHO = { user: 'nora.syn', role: 'operator' }; const posted = [];
const F = [
  { id: 'PI-aaaaaaaaaaaa01', device_key: 'ws01', device: 'WS-SYN-01', kind: 'edr', family: 'edr', label: 'EDR / antivirus detection', title: 'HackTool:Win32/AutoKMS', why: 'Microsoft Defender detected "HackTool:Win32/AutoKMS" (Quarantine)', sources: ['edr'], users: ['omar.syn'], last: '2026-12-01T10:00:00Z', status: 'open', mark: null },
  { id: 'PI-aaaaaaaaaaaa02', device_key: 'ws01', device: 'WS-SYN-01', kind: 'activator_installed', family: 'inventory', label: 'activation tool installed', title: 'KMSpico ' + XSS, why: '"KMSpico ' + XSS + '" is installed - named like the activation tool "kmspico"', sources: ['inventory'], users: [], last: '2026-12-02T07:00:00Z', status: 'open', mark: null },
  { id: 'PI-aaaaaaaaaaaa03', device_key: 'ws02', device: 'WS-SYN-02', kind: 'impersonation', family: 'inventory', label: 'commercial product, wrong publisher', title: 'Adobe Photoshop CS6', why: '"Adobe Photoshop CS6" is installed from the publisher "Team Synthetic" - Adobe Photoshop is published by adobe', sources: ['inventory'], users: [], last: '2026-12-02T07:00:00Z', status: 'open', mark: null },
];
function view() {
  const op = WHO.role === 'operator' || WHO.role === 'admin';
  const f = F.map((x) => (op ? x : Object.assign({}, x, { users: undefined, users_count: (x.users || []).length })));
  return { at: '2026-12-02T08:30:00.000Z', role: WHO.role, named: op, costs_visible: op,
    kpis: { devices: 2, high: 1, medium: 1, activators: 1, non_genuine: 1, network: 0, unlicensed_installs: 7, unlicensed_products: 2, over_licences: 1, cost_exposure: op ? 4200 : undefined, proposals_waiting: 1, assets_reporting: 20, assets: 24 },
    devices: [{ key: 'ws01', name: 'WS-SYN-01', type: 'workstation', site: 'Riyadh HQ', in_register: true, score: 100, level: 'high', sources: ['EDR / antivirus', 'installed software'], open: 2, last: '2026-12-02T07:00:00Z', kinds: ['edr', 'activator_installed'],
      reasons: [{ points: 40, why: 'Microsoft Defender detected "HackTool:Win32/AutoKMS" (seen in the last 7 days)', source: 'EDR / antivirus' }, { points: 25, why: 'KMSpico installed (seen in the last 7 days)', source: 'installed software' }, { points: 16, why: 'corroborated by 2 independent sources x1.25', source: 'corroboration' }] },
    { key: 'ws02', name: 'WS-SYN-02', type: 'workstation', site: 'Riyadh HQ', in_register: true, score: 45, level: 'medium', sources: ['installed software', 'Windows / Office activation'], open: 2, last: '2026-12-02T07:00:00Z', kinds: ['impersonation'], reasons: [{ points: 15, why: 'Photoshop from Team Synthetic', source: 'installed software' }] }],
    findings: f, products: [{ title: 'HackTool:Win32/AutoKMS', family: 'EDR / antivirus', kinds: ['EDR / antivirus detection'], devices: 1, device_names: ['WS-SYN-01'], open: 1, closed: 0, last: '2026-12-01T10:00:00Z' }],
    licensing: { unlicensed: [{ product: 'Microsoft Visio Professional', publisher: 'Microsoft', installs: 5, why: 'commercial software with no licence record covering it (synthetic)' }], over: [{ id: 'lic_o', product: 'Office 2019 (synthetic)', seats: 10, used: 12, over_by: 2, true_up: op ? 4200 : undefined }], note: 'Unlicensed or over-deployed - not a piracy indicator.' },
    unattributed: op ? [{ title: "'Keygen' hacktool was detected", user: 'zed.syn@corp.example', created: '2026-12-01T10:00:00Z' }] : { hidden: true, count: 1 }, unverified_kms: [],
    coverage: [{ key: 'inventory', label: 'Installed software (agents / imports)', state: 'connected', detail: '20 of 24 active assets report software', enable: 'Enrol the agent.' },
      { key: 'process_4688', label: 'Process creation (Windows 4688)', state: 'partial', detail: '900 events - no command lines', enable: 'Include command line in process creation events (synthetic)' },
      { key: 'spp', label: 'Windows / Office activation (Software Protection events)', state: 'no data', detail: null, enable: 'Add the Microsoft-Windows-Security-SPP events 12288, 12289 (synthetic)' },
      { key: 'org_kms', label: 'The organisation\'s own KMS host', state: 'not set', detail: null, enable: 'An administrator sets the KMS host (synthetic)' }],
    siem: { ok: true }, settings: { org_kms_hosts: [], window_days: 7 },
    proposals: [{ id: 'PP-0000000001', device_key: 'ws01', device: 'WS-SYN-01', action: 'remove', action_label: 'Remove the software', subjects: [{ title: 'KMSpico' }], reason: 'KMSpico on a finance PC (synthetic)', status: 'proposed', proposed_by: 'omar.ops', mine: false, can_decide: op && WHO.user !== 'omar.ops' },
      { id: 'PP-0000000002', device_key: 'ws02', device: 'WS-SYN-02', action: 'reimage', action_label: 'Reimage the device', subjects: [{ title: 'Adobe Photoshop CS6' }], reason: 'mine (synthetic)', status: 'proposed', proposed_by: 'nora.syn', mine: WHO.user === 'nora.syn', can_decide: op && WHO.user !== 'nora.syn' },
      { id: 'PP-0000000003', device_key: 'ws02', device: 'WS-SYN-02', action: 'block_policy', action_label: 'Add a block entry to the software policy', subjects: [{ title: 'Adobe Photoshop CS6' }], reason: 'block (synthetic)', status: 'approved', proposed_by: 'omar.ops', decided_by: 'syed.syn', can_decide: false }],
    weights: { edr: { points: 40, source: 'EDR / antivirus', label: 'EDR / antivirus detection' } }, actions: { remove: 'Remove the software', reimage: 'Reimage the device', block_policy: 'Add a block entry to the software policy' },
    ai: { enabled: true }, note: 'Indicators for a person to review, not proof (synthetic).' };
}
(async () => {
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json' || u.pathname === '/auth/whoami') return json(200, WHO);
    if (u.pathname === '/api/itam/software-piracy' && req.method === 'GET') return json(200, view());
    if (u.pathname.startsWith('/api/itam/software-piracy/devices/')) { const op = WHO.role !== 'viewer', v = view(), d = v.devices.find((x) => x.key === decodeURIComponent(u.pathname.split('/').pop()));
      const fs2 = v.findings.filter((x) => x.device_key === d.key), by = {}; fs2.forEach((x) => x.sources.forEach((s) => { (by[s] = by[s] || []).push(x); }));
      return json(200, { device: Object.assign({}, d, { custodian: op ? 'omar.syn@corp.example' : undefined }), by_source: by, findings: fs2, named: op, note: 'Indicators for a person to review, not proof.' }); }
    if (u.pathname === '/api/itam/licences') return json(200, { licences: [{ id: 'lic_ps', product: 'Adobe Photoshop (synthetic)', seats: 5 }] });
    if (u.pathname === '/api/itam/software-piracy/lists' && req.method === 'GET') return json(200, { lists: { crack_markers: ['crack', 'keygen'], kms_domains: ['kms.synthetic.example'] }, meta: { crack_markers: { kind: 'term', label: 'Crack / keygen markers' }, kms_domains: { kind: 'host', label: 'Public KMS servers' } }, changes: [] });
    if (u.pathname.startsWith('/api/itam/software-piracy')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const body = b ? JSON.parse(b) : {}; posted.push({ url: u.pathname, method: req.method, body });
      if (/\/ask$/.test(u.pathname)) return json(200, { label: 'AI draft - verify; it cannot approve or change anything', answer: 'Start with WS-SYN-01: ' + XSS, suggestions: [{ device_key: 'ws01', device: 'WS-SYN-01', action: 'remove', action_label: 'Remove the software', reason: 'KMSpico and an EDR hit (synthetic)', finding_ids: ['PI-aaaaaaaaaaaa01'] }], ignored: ['dc-01 | wipe'] });
      if (/\/scan$/.test(u.pathname)) return json(200, view());
      if (/\/lists$/.test(u.pathname)) return json(200, { lists: {}, meta: {}, changes: [] });
      if (/\/settings$/.test(u.pathname)) return json(200, body);
      return json(200, { id: 'PP-0000000009', status: 'proposed' }); }); return; }
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'down (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/software-piracy.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); await p.goto(base); await p.waitForSelector('#devs table', { timeout: 15000 }); await p.waitForTimeout(300); return p; };
  const dlgSave = async (p, fields) => { await p.waitForSelector('#dlg[open]'); for (const [id, v, sel] of fields) { if (sel) await p.selectOption('#dlg-' + id, v); else await p.fill('#dlg-' + id, v); } await p.click('#dlg-ok'); await p.waitForTimeout(300); };
  try {
    let p = await open();
    const kp = (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/Devices with indicators 2/.test(kp) && /Activators found 1/.test(kp) && /Non-genuine activation 1/.test(kp) && /Unlicensed installs 7/.test(kp) && /Cost exposure 4,200/.test(kp), 'KPIs: ' + kp.slice(0, 240));
    ok(/not proof/.test(await p.textContent('#note')), 'indicators, not proof');
    ok((await p.$$('#devs tbody tr')).length === 2 && /high 100/.test(await p.textContent('#devs')), 'devices ranked with their score');
    await p.click('#devs tr[data-dev="ws01"]'); await p.waitForSelector('#det h3');
    const det = await p.textContent('#det');
    ok(/\+40/.test(det) && /AutoKMS/.test(det) && /corroborated/.test(det), 'why this score: every point with its reason');
    ok(/inventory/.test(det) && /edr/.test(det) && /omar\.syn/.test(det), 'evidence per source, names for an operator');
    ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(det), 'a hostile software name stays text');
    await p.click('#det [data-fp="PI-aaaaaaaaaaaa01"]'); await dlgSave(p, [['why', 'a lab test machine (synthetic)']]);
    ok(posted.some((x) => /PI-aaaaaaaaaaaa01\/mark$/.test(x.url) && x.body.status === 'false_positive' && /lab test/.test(x.body.reason)), 'false positive with a reason');
    await p.click('#det [data-ap="PI-aaaaaaaaaaaa02"]'); await dlgSave(p, [['lic', 'lic_ps', true], ['why', 'bought through the reseller (synthetic)']]);
    ok(posted.some((x) => /PI-aaaaaaaaaaaa02\/mark$/.test(x.url) && x.body.status === 'approved' && x.body.licence_id === 'lic_ps'), 'licensed, with the licence from the register');
    await p.click('#det [data-prop="ws01"]'); await dlgSave(p, [['act', 'reimage', true], ['why', 'activator and EDR hit (synthetic)']]);
    const pr = posted.find((x) => /\/proposals$/.test(x.url)); ok(pr && pr.body.device_key === 'ws01' && pr.body.action === 'reimage' && pr.body.finding_ids.length === 2 && /activator/.test(pr.body.reason), 'a proposal with a reason and the device\'s findings');
    await p.click('[data-tab="pr"]');
    ok(!(await p.$('#props [data-dec][data-id="PP-0000000002"]')) && !!(await p.$('#props [data-dec="approved"][data-id="PP-0000000001"]')) && /different person/.test(await p.textContent('#props')), 'the proposer gets no Approve; another person\'s proposal can be approved');
    await p.click('#props [data-dec="approved"][data-id="PP-0000000001"]'); await p.waitForTimeout(300); ok(posted.some((x) => /PP-0000000001\/decide$/.test(x.url) && x.body.decision === 'approved'), 'approve');
    await p.click('#props [data-done="PP-0000000003"]'); await dlgSave(p, [['why', 'blocked through Endpoint Central (synthetic)']]); ok(posted.some((x) => /PP-0000000003\/done$/.test(x.url) && /Endpoint Central/.test(x.body.note)), 'an approved proposal marked done by a person');
    await p.click('[data-tab="co"]'); const co = await p.textContent('#cov');
    ok(/Include command line/.test(co) && /12288/.test(co) && /partial/.test(co) && !/Enrol the agent/.test(co), 'each source: its state, and what to enable where it is missing');
    ok(/zed\.syn/.test(await p.textContent('#unatt')), 'Defender alerts with no device, named for an operator');
    await p.click('[data-tab="li"]'); const li = await p.textContent('#li'); ok(/Visio/.test(li) && /not a piracy indicator/.test(li) && /4,200/.test(li), 'unlicensed / over-deployed kept apart, true-up for operators');
    await p.click('[data-tab="dv"]'); await p.fill('#q', 'which first?'); await p.click('#askb'); await p.waitForFunction(() => /WS-SYN-01/.test(document.getElementById('ans').textContent));
    ok(!(await p.evaluate(() => window.PWN)) && /cannot approve/.test(await p.textContent('#ans')) && /dropped/.test(await p.textContent('#ans')), 'the AI answer stays text; dropped suggestions said');
    const before = posted.length; await p.click('#ans [data-sug="0"]'); await p.waitForSelector('#dlg[open]');
    ok(posted.length === before && (await p.$eval('#dlg-act', (e) => e.value)) === 'remove', 'a suggestion only opens the proposal form - nothing is sent'); await p.click('#dlg-c');
    ok(await p.$eval('#lsedit', (e) => e.hidden) && await p.$eval('#setedit', (e) => e.hidden), 'lists and settings are edited by administrators'); await p.close();
    WHO = { user: 'syed.syn', role: 'admin' }; p = await open(); await p.click('[data-tab="ls"]'); await p.waitForFunction(() => document.querySelectorAll('#l-list option').length > 0);
    await p.selectOption('#l-list', 'crack_markers'); await p.fill('#l-add', 'synunlockpro\nsyncrackx'); await p.fill('#l-why', 'seen at the customer (synthetic)'); await p.click('#l-save'); await p.waitForTimeout(300);
    const ls = posted.find((x) => /\/lists$/.test(x.url) && x.method === 'PUT'); ok(ls && ls.body.list === 'crack_markers' && ls.body.add.length === 2 && /customer/.test(ls.body.reason), 'an administrator extends a list with a reason');
    await p.fill('#s-kms', 'kms01.corp.example, kms02.corp.example'); await p.fill('#s-days', '14'); await p.click('#s-save'); await p.waitForTimeout(300);
    const st = posted.find((x) => /\/settings$/.test(x.url)); ok(st && st.body.org_kms_hosts.length === 2 && st.body.window_days === 14, 'an administrator sets the organisation\'s KMS host'); await p.close();
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open();
    const all = await p.evaluate(() => document.body.innerText);
    ok(!/Cost exposure/.test(all) && await p.$eval('#askc', (e) => e.hidden) && await p.$eval('#scan', (e) => e.hidden), 'a viewer: no cost, no AI, no scan');
    await p.click('#devs tr[data-dev="ws01"]'); await p.waitForSelector('#det h3');
    ok(!/omar\.syn/.test(await p.textContent('#det')) && /names for operators/.test(await p.textContent('#det')) && !(await p.$('#det [data-fp]')) && !(await p.$('#det [data-prop]')), 'a viewer: counts, no names, no actions');
    await p.click('[data-tab="co"]'); ok(/names for operators/.test(await p.textContent('#unatt')), 'unattributed alerts counted for a viewer'); await p.close();
    ok(fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8').includes('"h": "software-piracy.html"') && / software-piracy\.html( |$)/m.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8'))
      && /"software-piracy": "itam"/.test(fs.readFileSync(path.join(DASH, 'vendor/zyb-modules.js'), 'utf8')), 'menu entry, installer and module');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' software-piracy checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
