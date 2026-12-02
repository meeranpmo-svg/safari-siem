// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Microsoft 365 & AD Audit (m365-ad-audit.html) against the REAL engine (backend/siem/engine/soc/m365-audit.js, its routes and roles)
// over SYNTHETIC unified audit records (through the real parser) and SYNTHETIC Graph CSV reports; the licence audit of IT Asset
// Management is a stub with synthetic figures. Checked: KPI tiles that open the filtered tab; the four tabs; the "indicators, not
// proof" note; a hostile inbox-rule name and AI answer stay text; CSV export for an operator (a file is downloaded, the engine
// records the export); the period / window switches; a viewer sees counts only and no export or AI; concealed names explained;
// settings for an administrator; not installed; menu, module map and installer. The mailbox usage audit tab over SYNTHETIC message
// trace records (real parser) answered by a fake ClickHouse that aggregates them the way the engine's SQL asks: only-internal senders
// (a hostile sender address stays text), licensed but sending nothing with its source, idle / never-used mailboxes with the licensed ones
// highlighted and linked, the trace coverage note, the window switch, CSV export audited, viewer counts only, the not-collected state.
// "Shared mailboxes, forwarding & delegation" over a SYNTHETIC Exchange Online inventory received by the real engine: the flags, the
// tenant policy, the links to the four-eyes paths, the delegation filters, a hostile mailbox name as text, export audited, viewer
// counts only, and the empty state that says what to set up.
// Run: node tools/brand/apply-brand.js --all-modules && (cd tests/ui && PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node m365-ad-audit.test.js); node tools/brand/apply-brand.js
const http = require('http'), fs = require('fs'), os = require('os'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), ENG = path.resolve(__dirname, '../../backend/siem');
const M = require(path.join(ENG, 'engine/soc/m365-audit')), parser = require(path.join(ENG, 'engine/parse/m365')), { createState } = require(path.join(ENG, 'engine/soc/state')), { fakeApi } = require(path.join(ENG, 'tests/soc-fakes'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>', D = 'corp.example', H = 3600e3, DAY = 24 * H, NOW = Date.now(), GB = 1073741824;
const t = (ms) => new Date(ms).toISOString().slice(0, 19);
let seq = 0; const ev = (r) => { const e = parser.parse(JSON.stringify(r), { obj: Object.assign({ Id: 'syn-' + (++seq) }, r) }); e.tags = e.tags || []; return e; };
const P = (o) => Object.entries(o).map(([Name, Value]) => ({ Name, Value }));
function events() {
  const L = [];
  for (let d = 1; d <= 30; d++) L.push(ev({ CreationTime: t(NOW - d * DAY), RecordType: 50, Workload: 'Exchange', Operation: 'MailItemsAccessed', UserId: 'syn.assistant@' + D, MailboxOwnerUPN: 'syn.ceo@' + D, LogonType: 2, OperationCount: 2 }));
  L.push(ev({ CreationTime: t(NOW - 2 * H), RecordType: 50, Workload: 'Exchange', Operation: 'MailItemsAccessed', UserId: 'syn.it@' + D, MailboxOwnerUPN: 'syn.cfo@' + D, LogonType: 1, OperationCount: 250 }));
  L.push(ev({ CreationTime: t(NOW - 3 * H), RecordType: 1, Workload: 'Exchange', Operation: 'Set-Mailbox', UserId: 'syn.temp@' + D, ResultStatus: 'True', Parameters: P({ Identity: 'syn.hr@' + D, ForwardingSmtpAddress: 'smtp:drop@freemail.example' }) }));
  L.push(ev({ CreationTime: t(NOW - 4 * H), RecordType: 1, Workload: 'Exchange', Operation: 'New-InboxRule', UserId: 'syn.cfo@' + D, ResultStatus: 'True', Parameters: P({ Mailbox: 'syn.cfo@' + D, Name: XSS, ForwardTo: 'pay@freemail.example' }) }));
  L.push(ev({ CreationTime: t(NOW - 5 * H), RecordType: 1, Workload: 'Exchange', Operation: 'Set-OrganizationConfig', UserId: 'syn.admin@' + D, ResultStatus: 'True', Parameters: P({ AuditDisabled: 'True' }) }));
  return L;
}
const USAGE = (hash) => 'Report Refresh Date,User Principal Name,Display Name,Is Deleted,Deleted Date,Created Date,Last Activity Date,Item Count,Storage Used (Byte),Issue Warning Quota (Byte),Prohibit Send Quota (Byte),Prohibit Send/Receive Quota (Byte),Deleted Item Count,Deleted Item Size (Byte),Deleted Item Quota (Byte),Has Archive,Recipient Type,Report Period\n'
  + [['syn.ceo', 'Syn CEO', 99.5, 'True', 'User'], ['syn.cfo', 'Syn CFO', 40, 'False', 'User'], ['syn.idle', 'Syn Idle', 2, 'False', 'User'], ['syn.shared', 'Syn Shared', 3, 'False', 'Shared']]
    .map((r, i) => ['2026-11-30', hash ? ('A1B2C3D4E5F60718293A4B5C6D7E8F9' + i) : r[0] + '@' + D, r[1], 'False', '', '2024-01-01', r[0] === 'syn.idle' ? '2026-01-10' : '2026-11-29', 500, r[2] * GB, 98 * GB, 99 * GB, 100 * GB, 0, 0, 0, r[3], r[4], 7].join(',')).join('\n') + '\n';
const ACT = 'Report Refresh Date,User Principal Name,Display Name,Is Deleted,Deleted Date,Last Activity Date,Send Count,Receive Count,Read Count,Meeting Created Count,Meeting Interacted Count,Assigned Products,Report Period\n'
  + `2026-11-30,syn.ceo@${D},x,False,,2026-11-29,400,900,800,0,0,SPE_E5,30\n2026-11-30,syn.cfo@${D},x,False,,2026-11-29,120,2000,1500,0,0,SPE_E3,30\n`;
const USERS = [{ name: 'Syn CEO', upn: 'syn.ceo@' + D, dept: 'Executive Management', lic: 1, skus: ['SPE_E5'], enabled: true, last: new Date(NOW - DAY).toISOString() },
  { name: 'Syn CFO', upn: 'syn.cfo@' + D, dept: 'Finance', lic: 2, skus: ['SPE_E3', 'EXCHANGESTANDARD'], enabled: true, last: new Date(NOW - DAY).toISOString() },
  { name: 'Syn Idle', upn: 'syn.idle@' + D, dept: 'Finance', lic: 1, skus: ['SPE_E3'], enabled: true, last: '2026-01-10T08:00:00Z' },
  { name: 'Syn Shared', upn: 'syn.shared@' + D, dept: '', lic: 1, skus: ['EXCHANGESTANDARD'], enabled: true, last: null },
  { name: 'Syn Gone', upn: 'syn.gone@' + D, dept: 'Projects', lic: 1, skus: ['SPE_E3'], enabled: false, last: '2026-01-01T08:00:00Z' }];
const ITAM = { connected: true, read: { at: new Date(NOW).toISOString(), errors: [], reports: {} }, totals: { bought: 120, assigned: 110, free: 10, util: 91.7 }, waste: { by_reason: { disabled: 3, inactive: 4, 'never-used': 1, overlap: 2, 'right-size': 0 }, items: [], monthly: null, currency: 'SAR' }, licences: [], security: [], noticed: [] };
const identity = { size: () => 3, lookup: (u) => (u === 'syn.cfo@' + D ? { sam: 'syn.cfo', disabled: false } : null),
  summary: () => ({ synced: new Date(NOW).toISOString(), dormant_days: 90, counts: { users: 140, enabled: 120, disabled: 20, privileged: 6, privileged_enabled: 5, dormant: 9, dormant_privileged: 1, never_logon: 4, pwd_never_expires: 7, privileged_pwd_never_expires: 1, pwd_not_required: 0, no_preauth: 1, delegation: 0, old_pwd: 12, admin_count_orphans: 2 }, privileged_groups: [{ name: 'Domain Admins', members: 4, nested_members: 1 }] }) };

const XSA = '<img src=x onerror=window.PWN=2>@' + D, XSN = '<img src=x onerror=window.PWN=3>';
const mbx = (address, o) => Object.assign({ upn: address, address, name: address.split('@')[0], type: 'UserMailbox', fwd_smtp: '', fwd: null, keep_copy: false, send_on_behalf: [], hidden: false, audit: true, created: '2024-01-01T00:00:00Z', archive: 'None', disabled: null }, o || {});
const INVENTORY = () => ({ state: 'ok', at: new Date(NOW - H).toISOString(), by: 'syn.op', scope: 'shared+forwarding', partial: false, perm_read: 2, perm_total: 2, capped: false,
  mailboxes: [mbx('syn.shared@' + D, { type: 'SharedMailbox', name: XSN }), mbx('syn.ceo@' + D, { name: 'Syn CEO' }), mbx('syn.cfo@' + D, { name: 'Syn CFO', fwd_smtp: 'cfo.home@freemail.example' })],
  permissions: [{ mailbox: 'syn.shared@' + D, user: 'syn.gone@' + D, right: 'FullAccess' }, { mailbox: 'syn.shared@' + D, user: 'syn.cfo@' + D, right: 'SendAs' }, { mailbox: 'syn.ceo@' + D, user: 'syn.cfo@' + D, right: 'SendAs' }],
  tenant: { remote_domains: [{ domain: '*', auto_forward: false }], outbound_policies: [{ name: 'Default', mode: 'Off', default: true }] }, errors: {} });
let mi = 0; const mt = (from, to, ts) => parser.parse('', { obj: { id: 'mt' + (++mi), senderAddress: from, recipientAddress: to, receivedDateTime: new Date(ts).toISOString(), status: 'Delivered', size: 9000, messageId: '<u' + mi + '@syn>' } });
function trace() {   // collected for the last 20 days only: a 90-day window is only partly covered
  const L = [];
  for (let i = 0; i < 6; i++) L.push(mt('syn.cfo@' + D, 'syn.ceo@' + D, NOW - (i + 1) * DAY));
  for (let i = 0; i < 6; i++) L.push(mt('syn.ceo@' + D, i ? 'syn.cfo@' + D : 'board@partner.example', NOW - (i + 1) * DAY));
  for (let i = 0; i < 5; i++) L.push(mt(XSA, 'syn.cfo@' + D, NOW - (i + 2) * DAY));
  L.push(mt('syn.cfo@' + D, 'syn.ceo@' + D, NOW - 19.5 * DAY));
  return L;
}
function fakeCh(events) {
  return { query: async (sql, params) => {
    const Dm = params.d.value, dom = (a) => String(a).slice(String(a).indexOf('@') + 1), IN = (a) => Dm.some((x) => dom(a) === x || dom(a).endsWith('.' + x));
    const W = events.filter((e) => e.ts >= params.t_from.value && e.ts < params.t_to.value && e.host === 'exchange-mailflow' && e.action !== 'mail-expanded');
    if (/m365aud_trace_cov/.test(sql)) return [{ n: String(W.length), first: String(W.length ? Math.min(...W.map((e) => e.ts)) : 0) }];
    const G = new Map(); for (const e of W) { if (!IN(e.user)) continue; const g = G.get(e.user) || G.set(e.user, { ids: new Set(), ext: 0, intD: new Set(), last: 0 }).get(e.user); g.ids.add(e.fields.message_id); if (IN(e.target_user)) g.intD.add(dom(e.target_user)); else g.ext++; g.last = Math.max(g.last, e.ts); }
    return [...G.entries()].map(([sender, g]) => ({ sender, msgs: String(g.ids.size), ext_rows: String(g.ext), ext_domains: '0', int_domains: [...g.intD], last: String(g.last) }));
  } };
}
let WHO = { user: 'nora.syn', role: 'operator' }, MODE = 'ok'; const seen = [];
async function engine(concealed, noTrace) {
  const state = await createState({ dir: fs.mkdtempSync(path.join(os.tmpdir(), 'zyb-m365aud-ui-')) });
  const graph = { status: () => ({ ready: true, missing: [] }), data: () => ({ configured: true, updated: new Date(NOW).toISOString(), users: { list: USERS }, blocks: { users: { ok: true } } }), graphContent: async (u) => Buffer.from(/getMailboxUsageDetail/.test(u) ? USAGE(concealed) : ACT) };
  const X = M.createM365Audit({ state, graph, identity, search: { fetchEvents: async () => events() }, config: { m365: { internal_domains: [D], protected_accounts: ['syn.ceo@' + D] } }, collector: () => ({ enabled: true, types: { 'Audit.Exchange': { subscribed: true }, 'Audit.General': { subscribed: true } } }),
    ch: fakeCh(noTrace ? [] : trace()), mailTrace: () => (noTrace ? { enabled: true, ready: false, missing: ['client secret missing'] } : { enabled: true, ready: true, missing: [] }) });
  await X.read('syn.setup');
  if (!noTrace) X.receiveInventory(INVENTORY());
  const api = fakeApi({ realRanks: true }); M.register(api, { state, config: {}, m365AuditEngine: X, log: { warn() {}, error() {}, info() {}, every() {} } });
  return api;
}
(async () => {
  const E = { ok: await engine(false), concealed: await engine(true), notrace: await engine(false, true) };
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname.startsWith('/api/') && MODE === 'missing') return json(404, { error: 'no route' });
    if (u.pathname === '/api/itam/m365-licences') return json(200, ITAM);
    if (u.pathname.startsWith('/api/soc/m365-audit')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', async () => { const body = b ? JSON.parse(b) : undefined; seen.push({ m: req.method, url: u.pathname + u.search, body, role: WHO.role });
      if (/\/ask$/.test(u.pathname) && WHO.role !== 'viewer') return json(200, { answer: 'Mailbox read by ' + XSS, tools: ['mailbox_findings'], injection_signals: [] });
      const api = MODE === 'concealed' ? E.concealed : MODE === 'notrace' ? E.notrace : E.ok, r = await api.call(req.method, u.pathname + u.search, { role: WHO.role, user: WHO.user, body }); json(r.status, r.body); }); return; }
    if (u.pathname.startsWith('/api/')) return json(503, { error: 'down (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/m365-ad-audit.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1440, height: 1000 }, acceptDownloads: true }); p.on('pageerror', (x) => errs.push(x.message)); await p.goto(base); await p.waitForSelector('#main:not([hidden])', { timeout: 15000 }); await p.waitForTimeout(400); return p; };
  try {
    let p = await open();
    ok(/Microsoft 365 & AD Audit/.test(await p.title()) && /Microsoft 365 & AD Audit/.test(await p.textContent('h1')), 'title');
    const kp = (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/Auditing turned off 1/.test(kp) && /Forwarding & rules 2/.test(kp) && /Licensed but disabled 1/.test(kp) && /Inactive, licensed 1/.test(kp), 'KPI tiles from the real engine: ' + kp.slice(0, 300));
    // licence tab (default): the ITAM summary, the cross-checks with chips
    let pane = await p.textContent('#pane'); ok(/Paid seats bought/.test(pane) && /120/.test(pane) && /m365-licences\.html|full licence audit/i.test(await p.innerHTML('#pane')), 'licence audit summary with the link');
    await p.click('[data-check="overlap"]'); pane = await p.textContent('#pane'); ok(/EXCHANGESTANDARD is already included in SPE_E3/.test(pane) && /syn\.cfo@/.test(pane), 'overlapping plans: the person');
    await p.click('[data-check="shared_licensed"]'); ok(/Syn Shared/.test(await p.textContent('#pane')), 'a shared mailbox holding a licence');
    ok(await p.$('#c-lic') && await p.$('#c-waste'), 'licence charts');
    // tiles open the filtered tab
    await p.click('#kp [data-go="mbx:kind:forwarding"]'); await p.waitForTimeout(200);
    pane = await p.textContent('#pane');
    ok(await p.$eval('#tabs [data-tab="mbx"]', (b) => b.classList.contains('on')) && await p.$eval('#f-kind', (e) => e.value) === 'forwarding', 'a tile opens the mailbox audit filtered');
    ok(/drop@freemail\.example/.test(pane) && /outside the organisation/.test(pane) && (await p.$$('#pane tbody tr')).length >= 2, 'forwarding + inbox rule rows with reasons');
    ok(/not proof/.test(pane), 'the indicators-not-proof note');
    ok(!(await p.evaluate(() => window.PWN)) && pane.includes('<img src=x'), 'a hostile inbox-rule name stays text');
    await p.click('#kp [data-go="mbx:sev:critical"]'); await p.waitForTimeout(200); ok((await p.$$eval('#pane tbody .pill', (l) => l.map((x) => x.textContent))).filter((x) => /critical/.test(x)).length >= 2, 'critical findings');
    ok(/unusual/.test(await p.textContent('#pane')) && /robust z/i.test(await p.textContent('#pane')), 'the explainable baseline');
    // CSV export: a file, recorded by the engine
    const [dl] = await Promise.all([p.waitForEvent('download'), p.click('[data-exp="mailbox-findings"]')]);
    ok(/^mailbox-audit-7d\.csv$/.test(dl.suggestedFilename()), 'export downloads a CSV: ' + dl.suggestedFilename());
    ok(E.ok.audits.some((a) => a.action === 'm365audit.export' && a.user === 'nora.syn'), 'the export is audited by the engine');
    await p.selectOption('#f-days', '30'); await p.waitForTimeout(500); ok(seen.some((x) => /mailbox\?days=30/.test(x.url)), 'the 30-day window');
    // email use
    await p.click('#tabs [data-tab="use"]'); await p.waitForTimeout(200); pane = await p.textContent('#pane');
    ok(/Syn CEO/.test(pane) && /cannot send/.test(pane) && /licensed - reclaim\?/.test(pane), 'mailboxes with quota state and the inactive-licensed link: ' + pane.slice(0, 200));
    ok(await p.$('#c-trend') && await p.$('#c-quota') && await p.$('#c-dept') && await p.$('#c-top'), 'email-use charts');
    await p.selectOption('#f-use', 'inactive'); ok((await p.$$('#pane tbody tr')).length === 1 && /Syn Idle/.test(await p.textContent('#pane tbody')), 'the inactive filter');
    await p.selectOption('#f-period', '90'); await p.waitForTimeout(500); ok(seen.some((x) => /email-use\?period=90/.test(x.url)), 'the 90-day period');
    // AD
    await p.click('#tabs [data-tab="ad"]'); pane = await p.textContent('#pane'); ok(/Kerberos pre-auth off/.test(pane) && /Domain Admins/.test(pane) && /140/.test(pane), 'the AD audit summary');
    // mailbox usage audit: the top tile opens the tab
    ok(/Mails only internally 2/.test((await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ')), 'the usage tile on the top row');
    await p.click('#kp [data-go="usage:idle:"]'); await p.waitForTimeout(200);
    ok(await p.$eval('#tabs [data-tab="usage"]', (b) => b.classList.contains('on')), 'the tile opens the mailbox usage audit');
    pane = await p.textContent('#pane'); const uk = (await p.$eval('#pane .k', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/Mails only internally 2/.test(uk) && /Licensed, sent nothing 1/.test(uk) && /Idle 90\+ days/.test(uk) && /Never used/.test(uk) && /Idle and licensed 1/.test(uk), 'usage KPI tiles: ' + uk);
    ok(/not proof/.test(pane), 'indicators, not proof');
    ok(/reaches back only to .* of the 90 days/.test(await p.textContent('#cov')), 'the trace coverage is shorter than the window: said so');
    const io = await p.textContent('#u-io'); ok(/Syn CFO/.test(io) && /messages in \d+ days \(trace since/.test(io) && !/Syn CEO/.test(io), 'only-internal sender with the reason; a sender with one external recipient is not listed: ' + io.slice(0, 200));
    ok(io.includes('<img src=x') && !(await p.evaluate(() => window.PWN)), 'a hostile sender address stays text');
    ok(/transport rule/.test(pane) && /lighter licence/.test(pane) && /What to consider/.test(pane), 'what to consider, as options');
    const ls = await p.textContent('#u-ls'); ok(/Syn Idle/.test(ls) && /trace only/.test(ls) && (await p.$$('#u-ls tr.lic a[href="m365-licences.html"]')).length === 1, 'licensed but sent nothing: the source and the licence link');
    ok((await p.$$('#u-idle tbody tr')).length >= 1 && (await p.$$('#u-idle tr.lic a[href="m365-licences.html"]')).length >= 1 && /Syn Idle/.test(await p.textContent('#u-idle')), 'idle mailboxes, the licensed one highlighted and linked');
    await p.click('[data-idle="never"]'); ok(/No mailbox matches/.test(await p.textContent('#u-idle')), 'the never-used filter');
    await p.click('[data-idle="lic"]'); ok((await p.$$('#u-idle tbody tr.lic')).length === (await p.$$('#u-idle tbody tr')).length, 'licensed only');
    const [dl2] = await Promise.all([p.waitForEvent('download'), p.click('[data-exp="internal-only"]')]);
    ok(/^internal-only-senders-90d\.csv$/.test(dl2.suggestedFilename()) && E.ok.audits.some((a) => a.action === 'm365audit.export' && a.target === 'internal-only'), 'the only-internal list exports, audited');
    ok(E.ok.audits.some((a) => a.action === 'm365audit.mail-usage.view' && a.user === 'nora.syn'), 'the named view is audited by the engine');
    await p.selectOption('#f-win', '30'); await p.waitForTimeout(500); ok(seen.some((x) => /mail-usage\?window=30/.test(x.url)) && await p.$eval('#f-win', (e) => e.value) === '30', 'the 30-day window');
    // shared mailboxes, forwarding & delegation
    await p.click('#tabs [data-tab="share"]'); await p.waitForTimeout(200); pane = await p.textContent('#pane');
    const sk = (await p.$eval('#pane .k', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/Shared, can sign in 1/.test(sk) && /Forwarding 1/.test(sk) && /1 external/.test(sk) && /Delegates disabled \/ gone 1/.test(sk) && /SendAs on a VIP 1/.test(sk), 'sharing KPI tiles: ' + sk);
    ok(/not proof/.test(pane) && (await p.$$('#pane a[href="hr-offboarding.html"]')).length >= 1 && (await p.$$('#pane a[href="m365-mail-admin.html"]')).length >= 1, 'indicators, and the four-eyes paths linked');
    ok(/OFF in the outbound spam filter policy/.test(pane), 'the tenant forwarding policy');
    const shs = await p.textContent('#sh-shared'); ok(/can sign in/.test(shs) && /delegate disabled \/ gone/.test(shs) && /syn\.gone@/.test(shs) && shs.includes('<img src=x') && !(await p.evaluate(() => window.PWN)), 'shared mailbox flags; a hostile name stays text');
    ok(/EXTERNAL/.test(await p.textContent('#sh-fwd')) && /cfo\.home@freemail\.example/.test(await p.textContent('#sh-fwd')) && /New-InboxRule|to home|pay@freemail/.test(await p.textContent('#sh-fwd')), 'forwarding: external, and the inbox rule seen in the audit log');
    await p.click('[data-dlg="protected-sendas"]'); ok((await p.$$('#sh-dlg tbody tr')).length === 1 && /syn\.ceo@/.test(await p.textContent('#sh-dlg')), 'the VIP SendAs filter');
    await p.click('[data-dlg=""]'); ok((await p.$$('#sh-dlg tbody tr')).length === 3, 'every grant');
    const [dl3] = await Promise.all([p.waitForEvent('download'), p.click('[data-exp="delegation"]')]);
    ok(dl3.suggestedFilename() === 'mailbox-delegation.csv' && E.ok.audits.some((a) => a.action === 'm365audit.export' && a.target === 'delegation') && E.ok.audits.some((a) => a.action === 'm365audit.sharing.view' && a.user === 'nora.syn'), 'delegation export and the named view audited');
    // the AI answer is text
    ok(!(await p.$eval('#askc', (e) => e.hidden)), 'the question box for an operator');
    ok(/AI not available/.test(await p.textContent('#aist')), 'AI status says why it is off');
    await p.evaluate(() => { document.getElementById('askb').disabled = false; }); await p.fill('#q', 'who read the CFO mailbox?'); await p.click('#askb'); await p.waitForFunction(() => /Mailbox read by/.test(document.getElementById('ans').textContent));
    ok(!(await p.evaluate(() => window.PWN)) && /not proof/.test(await p.textContent('#ans')), 'the AI answer stays text');
    await p.click('#readb'); await p.waitForTimeout(400); ok(seen.some((x) => x.m === 'POST' && /email-use\/read$/.test(x.url)), 'read now');
    ok(await p.$eval('#setc', (e) => e.hidden), 'settings are for administrators'); await p.close();
    // viewer: counts only
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open();
    const vt = await p.textContent('body');
    ok(!/syn\.ceo@|syn\.cfo@|Syn CEO/.test(vt.replace(/\s+/g, ' ')), 'a viewer sees no names');
    ok(!(await p.$('[data-exp]')) && await p.$eval('#askc', (e) => e.hidden) && await p.$eval('#readb', (e) => e.hidden), 'a viewer: no export, no AI, no read');
    ok(/operators and above see them/.test(await p.textContent('#pane')), 'the names note');
    await p.click('#tabs [data-tab="usage"]'); pane = await p.textContent('#pane');
    ok(/Mails only internally/.test(pane) && /operators and above see them/.test(pane) && !/syn\.|Syn CFO|<img/.test(pane) && !(await p.$('[data-exp]')), 'usage audit for a viewer: counts, no names, no export');
    await p.click('#tabs [data-tab="share"]'); pane = await p.textContent('#pane');
    ok(/Shared, can sign in/.test(pane) && /operators and above see them/.test(pane) && !/syn\.|<img/.test(pane) && !(await p.$('[data-exp]')), 'sharing for a viewer: counts, no names, no export');
    await p.click('#tabs [data-tab="mbx"]'); ok(/Forwarding/.test(await p.textContent('#pane')) && /operators and above/.test(await p.textContent('#pane')), 'mailbox audit counts for a viewer');
    await p.close();
    // concealed names
    WHO = { user: 'syed.syn', role: 'admin' }; MODE = 'concealed'; p = await open(); await p.click('#tabs [data-tab="use"]');
    pane = await p.textContent('#pane'); ok(/Conceal user, group, and site names in all reports/.test(pane) && !/A1B2C3D4E5F6/.test(pane), 'concealed names: explained, hashes never shown as people');
    await p.click('#tabs [data-tab="usage"]'); pane = await p.textContent('#pane');
    ok(/Conceal user, group, and site names/.test(pane) && /Syn CFO/.test(await p.textContent('#u-io')) && /hidden while Microsoft conceals/.test(await p.textContent('#u-idle')), 'concealed: the trace list still names, the Graph lists do not');
    ok(!(await p.$eval('#setc', (e) => e.hidden)), 'settings for an administrator');
    await p.fill('#sf [name="idle_tiers"]', '60, 120'); await p.fill('#sf [name="internal_only_min_sent"]', '3');
    await p.fill('#sf [name="z_threshold"]', '4'); await p.click('#sf button[type="submit"]'); await p.waitForTimeout(400);
    ok(await p.$('#sf [name="delegate_many"]'), 'the many-mailboxes threshold is a setting');
    ok(seen.some((x) => x.m === 'PUT' && /settings$/.test(x.url) && x.body.z_threshold === 4 && x.body.internal_only_min_sent === 3 && JSON.stringify(x.body.idle_tiers) === '[60,120]'), 'settings saved, the usage thresholds included'); await p.close(); MODE = 'ok';
    // no message trace: the empty state says what to connect
    MODE = 'notrace'; WHO = { user: 'nora.syn', role: 'operator' }; p = await open(); await p.click('#tabs [data-tab="usage"]');
    ok(/Exchange Online message trace is not collected - connect Microsoft 365 in the Integration Hub \(message trace\)/.test(await p.textContent('#u-io')) && /client secret missing/.test(await p.textContent('#u-io')), 'trace not collected: what to connect');
    await p.click('#tabs [data-tab="share"]'); const se = await p.textContent('#sh-empty');
    ok(/Exchange\.ManageAsApp/.test(se) && /View-Only Recipients/.test(se) && /HR Offboarding, Exchange Online settings/.test(se), 'no Exchange Online inventory: what to set up');
    await p.close();
    // a link to a tab (Email & AD Command links m365-ad-audit.html#share etc.) opens that tab; an unknown one opens the first; a tab clicked
    // is kept in the address so a refresh or a shared link stays on it
    { const q = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); q.on('pageerror', (x) => errs.push(x.message));
      await q.goto(base + '#share'); await q.waitForSelector('#main:not([hidden])', { timeout: 15000 }); await q.waitForTimeout(400);
      ok(await q.$eval('#tabs button[data-tab="share"]', (b) => b.classList.contains('on')), 'a #share link opens the Shared mailboxes tab');
      await q.click('#tabs button[data-tab="usage"]'); ok(/#usage$/.test(q.url()), 'a clicked tab is kept in the address');
      await q.goto('about:blank'); await q.goto(base + '#nope'); await q.waitForSelector('#main:not([hidden])', { timeout: 15000 });   // a fresh load (a hash-only change does not reload)
      ok(await q.$eval('#tabs button[data-tab="lic"]', (b) => b.classList.contains('on')), 'an unknown tab opens the first'); await q.close(); }
    // not installed
    MODE = 'missing'; p = await open(); ok(/run the platform update/.test(await p.textContent('#err')), 'not installed: what to do'); await p.close(); MODE = 'ok';
    const nav = fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8');
    ok(nav.includes('"h": "m365-ad-audit.html"') && / m365-ad-audit\.html( |$)/m.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')) && /"m365-ad-audit": "m365"/.test(fs.readFileSync(path.join(DASH, 'vendor/zyb-modules.js'), 'utf8')), 'menu, installer and module map');
    const brand = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../brand/brand.json'), 'utf8')); ok(!(brand.pages_off || []).includes('m365-ad-audit') && !(brand.modules_off || []).includes('m365'), 'not switched off for the organisation');
    const html = fs.readFileSync(path.join(DASH, 'm365-ad-audit.html'), 'utf8'); ok(!/\son[a-z]+\s*=\s*["']/i.test(html.replace(/x\.on(load|error|timeout)\s*=/g, '')), 'no inline handlers');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' m365-ad-audit checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
