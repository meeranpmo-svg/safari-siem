// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Email & AD Command page (ui/email-ad-command.html). The overview is made by the REAL engine (backend/siem/engine/soc/email-ad.js)
// over SYNTHETIC sources and served by a stub; IT Asset Management's licence / renewal answers are stubs. Checks: every section draws
// its charts (a Chart instance per canvas), a module that is not there shows its empty state ("being added" for the M365 audit's
// newer parts), tiles / panels / health reasons open the right pages, a hostile name stays text, a viewer sees no names, the AI brief
// takes its links from the page's fixed list, phone width has no sideways scroll, no page errors. Every account is SYNTHETIC.
// Run: node tools/brand/apply-brand.js --all-modules && (cd tests/ui && PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node email-ad-command.test.js); node tools/brand/apply-brand.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
const E = require('../../backend/siem/engine/soc/email-ad'), MT = require('../../backend/siem/engine/collect/m365-mailtrace');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const DAY = 86400000, NOW = Date.now(), D = 'corp.syn', HOSTILE = 'Syn CEO <img src=x onerror=window.__xss=1>';
const day = (t) => new Date(t + 3 * 3600000).toISOString().slice(0, 10);
const series = (len, f) => Array.from({ length: len }, (_, i) => ({ day: day(NOW - (len - 1 - i) * DAY), ...f(i) }));
function trace() {
  const L = [];
  for (let d = 40; d >= 0; d--) { const t = NOW - d * DAY - 3600000;
    for (let i = 0; i < 20 + (d === 0 ? 300 : 0); i++) L.push({ ts: t + i * 100, host: 'exchange-mailflow', user: 'syn.u' + (i % 5) + '@' + D, target_user: 'syn.p' + i + '@' + D, fields: { status: 'delivered', size: 900 } });
    for (let i = 0; i < 8; i++) L.push({ ts: t + 50000 + i, host: 'exchange-mailflow', user: 'syn.u' + i + '@' + D, target_user: 'x' + i + '@' + (i % 2 ? 'vendor.syn' : 'gmail.com'), fields: { status: i === 0 ? 'failed' : 'delivered', size: 1500 } });
    for (let i = 0; i < 4; i++) L.push({ ts: t + 90000 + i, host: 'exchange-mailflow', user: 'n' + d + i + '@outside.syn', target_user: 'syn.u1@' + D, fields: { status: i ? 'delivered' : 'filteredasspam', size: 400 } }); }
  return L;
}
const auditFull = (extra) => Object.assign({
  emailUse: () => ({ state: 'ok', at: new Date(NOW).toISOString(), concealed: false,
    kpis: { mailboxes: 5, user: 3, shared: 1, storage_gb: 140, near_quota: 2, warning: 1, prohibit_send: 1, inactive: 2, inactive_licensed: 1, archive: 2, large_no_archive: 1 },
    quota_buckets: [{ label: 'under 50 %', n: 2 }, { label: '50-80 %', n: 1 }, { label: '80-90 %', n: 0 }, { label: '90-100 %', n: 1 }, { label: 'full', n: 1 }], trend: series(25, (i) => ({ total_gb: 115 + i })),
    mailboxes: [{ upn: 'syn.ceo@' + D, name: HOSTILE, type: 'User', size_mb: 45000, quota_mb: 50000, used_pct: 90, quota_state: 'warning', growth30_mb: 3000 }, { upn: 'syn.cfo@' + D, name: 'Syn CFO', type: 'User', size_mb: 50000, quota_mb: 50000, used_pct: 100, quota_state: 'prohibit-send', growth30_mb: 50 },
      { upn: 'syn.a@' + D, name: 'Syn A', type: 'User', size_mb: 100, quota_mb: 50000, used_pct: 0.2, quota_state: 'ok', growth30_mb: 0 }, { upn: 'shared.syn@' + D, name: 'Shared', type: 'Shared', size_mb: 1000, quota_mb: 50000, used_pct: 2, quota_state: 'ok', growth30_mb: 1 }, { upn: 'room.syn@' + D, name: 'Room', type: 'Room', size_mb: 10, quota_mb: 50000, used_pct: 0, quota_state: 'ok', growth30_mb: 0 }] }),
  mailbox: async () => ({ findings: [{ kind: 'non-owner-access', severity: 'critical', actor: 'attacker@evil.syn', mailbox: 'syn.ceo@' + D, count: 1, first: NOW - DAY, last: NOW - DAY, reasons: [HOSTILE] },
    { kind: 'inbox-rule', severity: 'high', actor: 'syn.cfo@' + D, mailbox: 'syn.cfo@' + D, count: 2, first: NOW - 3 * DAY, last: NOW - 2 * DAY, reasons: ['forwards outside'] }, { kind: 'permission', severity: 'medium', actor: 'syn.adm@' + D, mailbox: 'syn.cfo@' + D, count: 1, first: NOW - 5 * DAY, last: NOW - 5 * DAY, reasons: ['FullAccess'] }],
    by_kind: { 'non-owner-access': 1, 'access-volume': 0, permission: 1, forwarding: 0, 'inbox-rule': 1, 'audit-off': 0, purge: 0, ediscovery: 0 }, by_severity: { critical: 1, high: 1, medium: 1, low: 0 } }),
}, extra || {});
const usageAndSharing = { mailUsage: async (r, w) => ({ window: w, kpis: { internal_only: 3, licensed_silent: 2, idle: { 90: 4, 180: 2, 365: 1 }, never: 1, idle_licensed: 2 }, internal_only: { state: 'ok', rows: [{ upn: 'syn.in@' + D, name: 'Syn In' }] }, licensed_silent: { state: 'ok', rows: [] }, idle: { state: 'ok', rows: [{ upn: 'syn.idle@' + D, days_idle: 210 }] } }),
  sharing: async () => ({ state: 'ok', at: new Date(NOW).toISOString(), mailboxes: 5, kpis: { shared: 1 }, shared: [], forwarding: [{ mailbox: 'syn.cfo@' + D, target: 'drop@free.syn', external: true, how: 'ForwardingSmtpAddress' }], delegation: [{ mailbox: 'syn.ceo@' + D, user: 'syn.temp@' + D, right: 'FullAccess', severity: 'high', flags: ['new'] }] }) };
function sources(o = {}) {
  return Object.assign({ search: { fetchEvents: async () => trace() }, mailTrace: MT,
    dlp: { overview: () => ({ at: new Date(NOW).toISOString(), kpis: { proposals_waiting: 1 }, channels: [{ channel: 'email', state: 'ok', findings: 4, high: 1 }, { channel: 'sharing', state: 'ok', findings: 2, high: 0 }] }) },
    mailAdmin: { view: async () => ({ at: new Date(NOW).toISOString(), score: 72, kpis: { forwarding: 1, risky_rules: 1, rules_scanned: 5 }, rules: [{ upn: 'syn.cfo@' + D, name: 'Syn CFO', rule: HOSTILE, enabled: true, flags: ['external-forward'], external: ['drop@free.syn'] }] }) },
    audit: auditFull(usageAndSharing),
    identity: { size: () => 3, summary: () => ({ synced: new Date(NOW - 3600000).toISOString(), dormant_days: 90, counts: { users: 120, enabled: 100, disabled: 20, dormant: 9, never_logon: 6, pwd_never_expires: 7, pwd_not_required: 1, privileged: 8, privileged_enabled: 7, dormant_privileged: 1, privileged_pwd_never_expires: 2, service_accounts: 4 },
      privileged_groups: [{ name: 'Domain Admins', members: 5, nested_members: 1 }, { name: 'Enterprise Admins', members: 2, nested_members: 0 }, { name: 'Account Operators', members: 1, nested_members: 0 }] }),
      list: () => ({ items: [{ sam: 'syn.adm1', name: HOSTILE, privileged: true, disabled: false, pwd_never_expires: true }, { sam: 'syn.adm2', name: 'Syn Admin Two', privileged: true, disabled: false, dormant: true }] }) },
    security: { compute: () => ({ configured: true, updated: new Date(NOW).toISOString(), coverage: [], mfa: { users: 100, registered: 88, pct: 88, not_registered: 12, admins: [{ upn: 'syn.adm1@' + D, name: HOSTILE }] },
      risky: { total: 4, high: 1, medium: 2, low: 1 }, people: [{ upn: 'syn.risk@' + D, name: 'Syn Risk', level: 'high', score: 75 }], access: { total: 4, enabled: 2, report_only: 1, disabled: 1, baseline: [{ label: 'MFA for administrators', found: 'CA01' }, { label: 'Block legacy authentication', found: null }] },
      score: { current: 58, max: 100, pct: 58, trend: { per_week: 0.5 } }, history: series(25, (i) => ({ score_pct: 52 + i * 0.25 })) }) },
    insights: { compute: () => ({ configured: true, updated: new Date(NOW).toISOString(), kpis: { failed_signins_pct: 3 }, licences: [{ sku: 'SPE_E3', total: 100, consumed: 92, free: 8, reclaimable: 6, days: 25, forecast: { days_to_full: 40 } }, { sku: 'EXCHANGESTANDARD', total: 20, consumed: 20, free: 0, reclaimable: 2, days: 140, forecast: {} }],
      trend: series(25, (i) => ({ seats_used: 100 + i * 0.5, failed_pct: 3 + (i % 3) * 0.1 })) }) },
    scorePlan: { compute: () => ({ kpis: { points_safe: 9.5, safe: 3, points_pilot: 4 }, projection: { after_safe: { score: 67.5, pct: 67.5 } } }) },
  }, o);
}
const mk = (src) => E.createEmailAd({ src, config: { m365: { internal_domains: [D] } }, log: { info() {}, warn() {}, error() {}, every() {} } });
let X = mk(sources()), WHOROLE = 'operator', AI = true; const briefs = [];
const LIC = { connected: true, waste: { by_reason: { disabled: 3, inactive: 2, 'never-used': 1 }, monthly: 1234, currency: 'SAR' } };
const REN = { kpis: { renew_30: 1, renew_90: 2 }, timeline: Array.from({ length: 12 }, (_, i) => ({ month: new Date(Date.UTC(new Date().getUTCFullYear(), new Date().getUTCMonth() + i, 1)).toISOString().slice(0, 7), items: i === 0 ? [{ id: 'a', name: 'Microsoft 365 E3', date: new Date(NOW + 20 * DAY).toISOString().slice(0, 10), days: 20, seats: 100, status: 'Enabled', trial: false }] : i === 2 ? [{ id: 'b', name: 'Exchange Online (Plan 1)', date: new Date(NOW + 70 * DAY).toISOString().slice(0, 10), days: 70, seats: 20, status: 'Enabled', trial: false }] : [] })) };
(async () => {
  const srv = http.createServer(async (req, res) => {
    const u = req.url.split('?')[0]; const json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u === '/dashboards/whoami.json') return json(200, { user: 'nora.syn', role: WHOROLE });
    if (u === '/api/soc/email-ad/overview') { const v = await X.view(WHOROLE); v.ai = AI ? { enabled: true, model: 'synthetic' } : { enabled: false, reason: 'off' }; return json(200, v); }
    if (u === '/api/soc/email-ad/brief' && req.method === 'POST') { briefs.push(1); return json(200, { summary: 'Brief <img src=x onerror=window.__xss=2> fix MFA first', actions: [{ id: 'mfa-admins', label: 'Register MFA <b>now</b>', page: 'https://evil.example/', why: 'synthetic' }, { id: 'evil-action', label: 'Click me', page: 'https://evil.example/' }, { id: 'renewals', label: 'Renewals', page: 'javascript:alert(1)' }], injection_signals: [1] }); }
    if (u === '/api/itam/m365-licences') return json(200, LIC);
    if (u === '/api/itam/m365-renewals') return json(200, REN);
    if (u.startsWith('/api/')) return json(404, { error: 'not in this test' });
    fs.readFile(path.join(DASH, u.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.endsWith('.js') ? 'application/javascript' : u.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(); const errs = [];
  const p = await browser.newPage({ viewport: { width: 1400, height: 1000 } }); p.on('pageerror', (x) => { if (/email-ad-command\.html/.test(p.url())) errs.push(x.message); });   // the pages it opens have their own tests
  const base = 'http://127.0.0.1:' + srv.address().port + '/email-ad-command.html?standalone=1';
  const open = async () => { await p.goto(base); await p.waitForFunction(() => document.querySelector('#kp .t') && window.Chart && window.Chart.getChart(document.getElementById('c-flow')), null, { timeout: 20000 }).catch(() => null); await p.waitForTimeout(500); };
  await open();
  if (process.env.SHOT) await p.screenshot({ path: process.env.SHOT, fullPage: true });   // a look at the page (optional)
  // ---- every section draws: a Chart instance per canvas
  const CANVAS = ['c-flow', 'c-dom', 'c-dlp', 'c-types', 'c-storage', 'c-quota', 'c-usage', 'c-sev', 'c-ad', 'c-mfa', 'c-priv', 'c-seats', 'c-renew', 'c-score', 'c-ca'];
  const drawn = await p.evaluate((ids) => ids.filter((id) => window.Chart.getChart(document.getElementById(id))), CANVAS);
  ok(drawn.length === CANVAS.length, 'a chart on every canvas: missing ' + CANVAS.filter((c) => !drawn.includes(c)).join(','));
  const sparks = await p.$$eval('.ea-ac canvas', (L) => L.filter((c) => window.Chart.getChart(c)).length);
  ok(sparks >= 3, 'anomaly cards draw a sparkline with the normal band: ' + sparks);
  ok(await p.$eval('#anom-b', (e) => /Daily mail volume/.test(e.textContent) && /usual/.test(e.textContent)) && await p.$$eval('.ea-ac.bad', (L) => L.length) >= 1, 'the mail spike today is an anomaly card in red');
  ok(await p.$eval('#anom-b', (e) => /New privileged AD members/.test(e.textContent) && /needs 14 days/.test(e.textContent)), 'a metric below its minimum history says so');
  const storage = await p.evaluate(() => window.Chart.getChart(document.getElementById('c-storage')).data.datasets.map((d) => d.label));
  ok(storage.includes('Forecast') && storage.includes('Band high'), 'storage growth with its forecast band: ' + storage);
  ok(await p.evaluate(() => window.Chart.getChart(document.getElementById('c-flow')).data.datasets.length === 3), 'mail flow: inbound / outbound / internal stacked');
  ok(await p.$$eval('#heat i', (L) => L.length === 8 * 30 && L.some((i) => +i.getAttribute('data-v') > 0)), 'the heat strip: 8 kinds x 30 days with the findings');
  // ---- the shared visual kit and the AI insights strip (vendor/zyb-viz.js, vendor/zyb-insights.js) over the SYNTHETIC history: the mail
  // spike today is unusual (marked, no forecast while it is), Secure Score has 25 days (usual range and a forecast cone), area bullets,
  // the findings calendar, the watched measures as multiples; insights name their window and method; rule items from the latest reading
  await p.waitForFunction(() => !!document.querySelector('#ea-ins [data-zi]'), null, { timeout: 10000 }).catch(() => null);
  const K = await p.evaluate(() => ({ ins: (document.getElementById('ea-ins').innerText || '').replace(/\s+/g, ' '), n: document.querySelectorAll('#ea-ins li').length,
    band: !!document.querySelector('#eak-mail figure[data-zv="timeseries"] [data-zv-band]'), an: document.querySelectorAll('#eak-mail [data-zv-anomaly]').length, held: !!document.querySelector('#eak-mail [data-zv-held]'), mcone: !!document.querySelector('#eak-mail [data-zv-cone]'),
    cone: !!document.querySelector('#eak-score [data-zv-cone]'), bullets: document.querySelectorAll('#eak-areas figure[data-zv="bullet"] table tr').length, cal: !!document.querySelector('#eak-cal figure[data-zv="heatmap"]'),
    mult: document.querySelectorAll('#eak-mult figure[data-zv="multiples"] a, #eak-mult figure[data-zv="multiples"] [data-href], #eak-mult figure[data-zv="multiples"] li').length }));
  ok(/Daily mail volume is 332 - unusually high against its own history/.test(K.ins) && /Window: \d+ day\(s\), daily/.test(K.ins) && /Method: robust z-score/.test(K.ins) && K.n >= 3 && K.n <= 5, 'insights: the mail spike with its window and method: ' + K.ins.slice(0, 300));
  ok(/1 administrator account\(s\) without MFA/.test(K.ins) && /Method: rule: any administrator without MFA is high/.test(K.ins), 'insights: the rule-based MFA item from the latest reading');
  ok(K.band && K.an >= 1 && K.held && !K.mcone, 'all mail per day: usual range, today marked unusual, no forecast while it is');
  ok(K.cone, 'Secure Score: 25 days - the forecast cone is drawn');
  ok(K.bullets >= 6 && K.cal && K.mult >= 1, 'area bullets against 80, the findings calendar and the watched multiples: ' + JSON.stringify([K.bullets, K.cal, K.mult]));
  ok(!(await p.$eval('#ea-ins', (e) => /syn\.|@corp|Syn CFO|attacker/.test(e.textContent))), 'the strip holds counts, never an account');
  // ---- hero, tiles, health
  ok(await p.$eval('#ov', (e) => /^\d+$/.test(e.textContent)), 'the overall health number');
  ok(await p.$$eval('.ea-area', (L) => L.length === 6 && L.every((b) => b.querySelector('b').textContent !== '–')), 'six area rings');
  const tiles = await p.$$eval('#kp .t', (L) => L.map((t) => t.getAttribute('data-go') + '|' + t.className));
  for (const page of ['m365-mail.html', 'm365-mail-admin.html', 'dlp-center.html', 'm365-ad-audit.html#use', 'm365-ad-audit.html#usage', 'm365-ad-audit.html#mbx', 'm365-security.html#mfa', 'm365-security.html#people', 'ad-audit.html', 'm365-licences.html', 'm365-licences.html#renewals', 'm365-security.html#plan'])
    ok(tiles.some((t) => t.startsWith(page + '|')), 'a tile opens ' + page);
  ok(tiles.some((t) => /m365-mail-admin\.html\|t bad/.test(t)), 'forwarding outside is red');
  ok(await p.$eval('#health-b', (e) => /administrator\(s\) without MFA/.test(e.textContent) && /fix →/.test(e.textContent)), 'every health point explained with its fix');
  ok(await p.$$eval('#health-b a', (L) => L.every((a) => /^(m365-security|m365-mail-admin|dlp-center|m365-mail|m365-ad-audit|ad-audit|m365-licences)\.html(#\w+)?$/.test(a.getAttribute('href')))), 'reason links are the fixed pages');
  ok(/SAR a month/.test(await p.textContent('#f-seats')), 'an operator sees the waste cost from IT Asset Management');
  ok(/From IT Asset Management/.test(await p.textContent('#s-renew')), 'the renewal timeline from IT Asset Management');
  // ---- names for an operator, as text
  ok(!(await p.$eval('#names', (e) => e.hidden)), 'the names card for an operator');
  ok(await p.$eval('#names-b', (e, h) => e.textContent.includes(h), HOSTILE), 'a hostile name is shown as text');
  ok(!(await p.$('img[src="x"]')) && !(await p.evaluate(() => window.__xss)), 'a hostile name stays text');
  // ---- the AI brief: the summary is text, the links come from the page's fixed list
  await p.click('#brief-go'); await p.waitForSelector('#brief-out .ea-ans', { timeout: 8000 });
  const bl = await p.$$eval('#brief-out a', (L) => L.map((a) => a.getAttribute('href')));
  ok(JSON.stringify(bl) === JSON.stringify(['m365-security.html#mfa', 'm365-licences.html#renewals']), 'the brief\'s links are the page\'s own (an unknown id is dropped): ' + bl);
  ok(/<img src=x/.test(await p.textContent('#brief-out .ea-ans')) && !(await p.evaluate(() => window.__xss)) && !(await p.$('#brief-out b b')), 'the brief text stays text');
  // ---- everything opens its page: a tile, a panel, a ring
  const lands = async (sel, re, m) => { await Promise.all([p.waitForURL(re, { timeout: 8000 }).catch(() => null), p.click(sel)]); ok(re.test(p.url()), m + ': ' + p.url()); await open(); };
  await lands('#kp .t[data-go="m365-security.html#mfa"]', /m365-security\.html#mfa$/, 'the MFA tile opens Microsoft 365 Security on MFA');
  await lands('#p-heat h2', /m365-ad-audit\.html#mbx$/, 'the heat-strip panel opens the mailbox audit');
  await lands('.ea-area[data-area="licences"]', /m365-licences\.html$/, 'the licences ring opens the licences page');
  await lands('#p-renew h2', /m365-licences\.html#renewals$/, 'the renewals panel opens the renewals');
  await lands('#p-ad h2', /ad-audit\.html$/, 'the AD panel opens the AD audit');
  // ---- phone width: no sideways scroll
  await p.setViewportSize({ width: 375, height: 800 }); await open();
  const sx = await p.evaluate(() => ({ sw: document.documentElement.scrollWidth, w: window.innerWidth }));
  ok(sx.sw <= sx.w, 'no horizontal scroll at phone width: ' + JSON.stringify(sx));
  await p.setViewportSize({ width: 1400, height: 1000 });
  // ---- a viewer: counts, no names
  WHOROLE = 'viewer'; await open();
  const vt = await p.content();
  ok(await p.$eval('#names', (e) => e.hidden), 'no names card for a viewer');
  ok(!/syn\.ceo@|syn\.cfo@|attacker@|syn\.adm1|syn\.risk@|drop@free|Syn CFO/.test(vt), 'no account or mailbox anywhere on a viewer\'s page');
  ok(/operators and above/.test(await p.textContent('#note')), 'the viewer is told who sees names');
  ok(await p.$eval('#brief', (e) => e.hidden) && !(await p.$eval('#ask', (e) => e.hidden)), 'no brief for a viewer; the ask box is there');
  ok(!/SAR a month/.test(await p.textContent('#f-seats')), 'no cost for a viewer');
  // ---- a module missing, the newer parts not yet there: empty states that say what to connect
  WHOROLE = 'operator'; X = mk(sources({ audit: auditFull(), identity: null, dlp: null })); await open();
  ok(/Being added/.test(await p.textContent('#p-usage')) && !!(await p.$('#p-usage .ea-pend')), 'the usage audit is "being added"');
  ok(/delegation: being added/.test(await p.textContent('#s-heat')), 'delegation is "being added"');
  ok(/Active Directory snapshot/.test(await p.textContent('#p-ad')) && !(await p.evaluate(() => window.Chart.getChart(document.getElementById('c-ad')))), 'AD not synced: what to connect, no chart');
  ok(/DLP Detection & Response is not running/.test(await p.textContent('#p-dlp')), 'DLP missing says so');
  X = mk({}); await open();
  ok(await p.$eval('#ov', (e) => e.textContent === '–') && /connect the sources/.test(await p.textContent('#ov-how')), 'nothing connected: no score, what to do');
  ok(/message trace/.test(await p.textContent('#p-flow')) && /Microsoft 365 is not connected/.test(await p.textContent('#p-seats')), 'every panel says what to connect');
  ok(!(await p.$eval('#kp', (e) => /\b0 high risk|NaN|undefined/.test(e.textContent))), 'no invented figure');
  const NR = await p.evaluate(() => ({ mail: !!document.querySelector('#eak-mail figure[data-state="not-read"]'), areas: !!document.querySelector('#eak-areas figure[data-state="not-read"]'), score: !!document.querySelector('#eak-score figure[data-state="not-read"]'),
    cal: !!document.querySelector('#eak-cal figure[data-state="not-read"]'), ins: (document.getElementById('ea-ins').innerText || '').replace(/\s+/g, ' ') }));
  ok(NR.mail && NR.areas && NR.score && NR.cal, 'nothing connected: every kit visual says "not read" with what to connect: ' + JSON.stringify(NR));
  ok(/Needs more data/i.test(NR.ins) && /needs 9 more days of history \(0 of 9\)/.test(NR.ins) && !/unusually|is rising|is falling/.test(NR.ins), 'no history: the strip says it needs more data and judges nothing: ' + NR.ins.slice(0, 200));
  ok(!errs.length, 'page errors: ' + errs.join(' | '));
  await browser.close(); srv.close();
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' checks'); process.exit(bad ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
