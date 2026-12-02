// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Secure Score improvement planner (engine/collect/m365-scoreplan.js) over SYNTHETIC tenants: the control profiles read by the Graph
// collector (block, permission, stale copy; HTML stripped; an actionUrl off Microsoft's admin hosts dropped) and joined to controlScores;
// the tenant-measured impact (MFA, legacy sign-ins by clientAppUsed, risky users, admin count, "not measurable here"); the safety class with
// its reasons; ranking and the cumulative projected score; regressions and tracked changes (sign-in failure rate before / after, robust z);
// Microsoft's and the platform's third-party / risk-accepted states; the routes - roles and the refused cases, 400s that name the field,
// four-eyes (proposer, service identity), done -> verified by the score, audit records; the daily history seed (one fixed Graph read);
// the M365 Security page data: weakest controls with real titles, "what to do first" pointing into the plan, the trend with < 3 samples.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { createState } = require('../engine/soc/state');
const SP = require('../engine/collect/m365-scoreplan');
const SEC = require('../engine/collect/m365-security');
const { createGraph } = require('../engine/collect/m365-graph');
const { fakeApi } = require('./soc-fakes');

const T = Date.parse('2026-12-01T09:00:00Z'), DAY = 864e5, iso = (ms) => new Date(T - ms).toISOString();
const dayOf = (t) => new Date(t + 3 * 3600e3).toISOString().slice(0, 10);
const okb = (data) => ({ ok: true, data });
// Microsoft-shaped control profiles (synthetic values; ids as Microsoft names them)
const RAW = [
  { id: 'AdminMFAV2', title: 'Ensure multifactor authentication is enabled for all users in administrative roles', controlCategory: 'Identity', maxScore: 10, userImpact: 'Low', implementationCost: 'Low', tier: 'Core', rank: 1, threats: ['Account breach'], remediation: '<p>Create a <b>Conditional Access</b> policy.</p><ul><li>Users: admin roles</li></ul>', remediationImpact: 'Admins are prompted for MFA &amp; must register.', actionUrl: 'https://entra.microsoft.com/#view/Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/Policies' },
  { id: 'MFARegistrationV2', title: 'Ensure multifactor authentication is enabled for all users', controlCategory: 'Identity', maxScore: 9, userImpact: 'Moderate', implementationCost: 'Moderate', remediation: 'Require MFA registration.' },
  { id: 'BlockLegacyAuthentication', title: 'Enable Conditional Access policies to block legacy authentication', controlCategory: 'Identity', maxScore: 8, userImpact: 'Moderate', implementationCost: 'Low', remediation: 'Block legacy clients.' },
  { id: 'meeting_restrictanonymousjoin_v1', title: 'Restrict anonymous users from joining meetings', controlCategory: 'Apps', maxScore: 4, userImpact: 'Low', implementationCost: 'Low', remediation: 'Teams admin centre > Meetings.', actionUrl: 'https://evil.example/phish?u=admin' },
  { id: 'dlp_datalossprevention', title: 'Turn on DLP policies', controlCategory: 'Data', maxScore: 10, userImpact: 'Low', implementationCost: 'Low', remediation: '<script>alert(1)</script>Create a DLP policy in test mode.', actionUrl: 'https://compliance.microsoft.com/datalossprevention' },
  { id: 'scid_2508', title: 'Turn on tamper protection', controlCategory: 'Device', maxScore: 6, userImpact: 'Low', implementationCost: 'Low', actionUrl: 'https://security.microsoft.com.evil.example/x' },
  { id: 'scid_93', title: 'Block execution of potentially obfuscated scripts', controlCategory: 'Device', maxScore: 9, userImpact: 'High', implementationCost: 'Moderate' },
  { id: 'OneAdmin', title: 'Designate more than one global admin', controlCategory: 'Identity', maxScore: 1, userImpact: 'Low', implementationCost: 'Low' },
  { id: 'mdo_old', title: 'Old control', controlCategory: 'Apps', maxScore: 3, userImpact: 'Low', implementationCost: 'Low', deprecated: true },
  { id: 'SelfServicePasswordReset', title: 'Enable self-service password reset', controlCategory: 'Identity', maxScore: 1, userImpact: 'Moderate', implementationCost: 'Low', controlStateUpdates: [{ state: 'Default', updatedDateTime: '2026-01-01T00:00:00Z' }, { state: 'ThirdParty', updatedBy: 'someone@corp.syn', updatedDateTime: '2026-06-01T00:00:00Z' }] },
  { id: 'exo_done', title: 'A finished control', controlCategory: 'Apps', maxScore: 5, userImpact: 'Low', implementationCost: 'Low' },
];
const SCORES = { AdminMFAV2: 5, MFARegistrationV2: 0, BlockLegacyAuthentication: 2, meeting_restrictanonymousjoin_v1: 0, dlp_datalossprevention: 0, scid_2508: 0, scid_93: 0, OneAdmin: 0, mdo_old: 0, SelfServicePasswordReset: 0, exo_done: 5 };
const notReg = Array.from({ length: 369 }, (_, i) => ({ name: 'User ' + i + ' (synthetic)', upn: 'u' + i + '.syn@safari.syn', admin: i < 3 }));
function snap(over) {
  const signins = Array.from({ length: 40 }, (_, i) => ({ time: iso(i * 3600e3), upn: 'p' + (i % 10) + '.syn@safari.syn', status: i % 10 === 0 ? 'Failed' : 'Success', client: 'Browser' }));
  signins[3].client = 'IMAP4'; signins[3].upn = 'imap.syn@safari.syn'; signins[7].client = 'Authenticated SMTP'; signins[7].upn = 'scanner.syn@safari.syn';
  const d = { configured: true, updated: iso(0), signinsOk: true, signins,
    blocks: { secureScore: { ok: true }, secureScoreProfiles: { ok: true }, mfa: { ok: true }, riskyUsers: { ok: false, perm: 'IdentityRiskyUser.Read.All', error: 'permission not granted' }, riskDetections: { ok: true }, conditionalAccess: { ok: true }, defenderAlerts: { ok: true }, signins: { ok: true } },
    security: { secureScore: okb({ current: 40, max: 100, controls: Object.entries(SCORES).map(([name, score]) => ({ name, cat: 'x', score })), lowest: [] }),
      secureScoreProfiles: okb(RAW.map(SP.profileOf)), mfa: okb({ users: 400, registered: 31, admins: 5, notRegistered: notReg }), riskyUsers: { ok: false, perm: 'IdentityRiskyUser.Read.All', error: 'permission not granted' },
      riskDetections: okb([]), conditionalAccess: okb([]), defenderAlerts: okb([]) } };
  return Object.assign(d, over || {});
}
// 20 days of history: tamper protection raised then dropped (regression); admin MFA raised with sign-in failures steady (verified);
// legacy auth raised the day failures jumped (flagged)
function hist() {
  return Array.from({ length: 20 }, (_, i) => ({ id: dayOf(T - (20 - i) * DAY), day: dayOf(T - (20 - i) * DAY), total: 30 + i * 0.5, max: 100,
    controls: { AdminMFAV2: i >= 10 ? 5 : 0, BlockLegacyAuthentication: i >= 16 ? 2 : 0, scid_2508: i >= 5 && i < 12 ? 6 : 0 }, fail_rate: i >= 16 ? 0.2 : 0.05 + (i % 3) * 0.002 }));
}
const all = (a) => [].concat(a.columns.safe, a.columns.pilot, a.columns.plan);

test('profiles: HTML stripped to text, actionUrl only on an allow-listed Microsoft admin host, Microsoft state kept without who set it', () => {
  const P = RAW.map(SP.profileOf), by = Object.fromEntries(P.map((p) => [p.id, p]));
  assert.equal(by.AdminMFAV2.remediation, 'Create a Conditional Access policy.\n- Users: admin roles'); assert.equal(by.AdminMFAV2.remediation_impact, 'Admins are prompted for MFA & must register.');
  assert.ok(!/<|alert\(1\)/.test(by.dlp_datalossprevention.remediation), 'script and tags removed');
  assert.equal(by.AdminMFAV2.action_url, RAW[0].actionUrl); assert.equal(by.dlp_datalossprevention.action_url, 'https://compliance.microsoft.com/datalossprevention');
  assert.equal(by.meeting_restrictanonymousjoin_v1.action_url, null, 'a non-Microsoft URL is dropped'); assert.equal(by.scid_2508.action_url, null, 'a look-alike host is dropped');
  for (const u of ['http://security.microsoft.com/x', 'https://user:pw@security.microsoft.com/', 'https://security.microsoft.com:8443/', 'javascript:alert(1)', 'https://contoso-admin.sharepoint.com/']) assert.equal(SP.safeActionUrl(u), null, u);
  assert.equal(by.MFARegistrationV2.user_impact, 'Moderate'); assert.equal(by.scid_93.cost, 'Moderate'); assert.deepEqual(by.AdminMFAV2.threats, ['Account breach']);
  assert.equal(by.SelfServicePasswordReset.ms_state, 'ThirdParty'); assert.ok(!JSON.stringify(P).includes('someone@corp.syn'), 'who changed it is not kept');
});

test('join: each control with its score, max and the points still available', () => {
  const J = SP.joinControls({ controls: [{ name: 'AdminMFAV2', score: 5 }, { name: 'unknown_ctl', cat: 'Apps', score: 1 }] }, RAW.map(SP.profileOf));
  assert.deepEqual([J[0].title, J[0].score, J[0].max, J[0].available, J[0].user_impact, J[0].profiled], ['Ensure multifactor authentication is enabled for all users in administrative roles', 5, 10, 5, 'Low', true]);
  assert.deepEqual([J[1].title, J[1].max, J[1].available, J[1].profiled], [null, null, null, false], 'no profile: no invented maximum');
});

test('safety class with tenant-measured impact; ranking; projected curve; handled and finished controls apart', () => {
  const a = SP.analyse({ d: snap(), hist: [], states: [], items: [], now: T }), by = Object.fromEntries(all(a).concat(a.handled).map((c) => [c.id, c]));
  assert.deepEqual(a.columns.safe.map((c) => c.id), ['dlp_datalossprevention', 'scid_2508', 'meeting_restrictanonymousjoin_v1'], 'Low impact and nobody measured, best value first');
  assert.deepEqual(a.columns.pilot.map((c) => c.id), ['AdminMFAV2', 'BlockLegacyAuthentication', 'OneAdmin']);
  assert.deepEqual(a.columns.plan.map((c) => c.id).sort(), ['MFARegistrationV2', 'scid_93']);
  const m = by.meeting_restrictanonymousjoin_v1;
  assert.equal(m.affected.measured, false); assert.match(m.affected.basis, /not measurable here/); assert.equal(m.affected.count, null, 'never a number when nothing is measured');
  assert.ok(m.reasons.some((r) => /Low/.test(r)) && m.reasons.some((r) => /not measurable here/.test(r)));
  assert.equal(m.link, SP.SCORE_LINK, 'a dropped actionUrl falls back to the fixed Secure Score page'); assert.equal(m.link_kind, 'secure-score');
  assert.equal(by.dlp_datalossprevention.link, 'https://compliance.microsoft.com/datalossprevention');
  assert.equal(by.AdminMFAV2.affected.count, 3); assert.deepEqual(by.AdminMFAV2.affected.names, ['u0.syn@safari.syn', 'u1.syn@safari.syn', 'u2.syn@safari.syn']); assert.match(by.AdminMFAV2.reasons[0], /3 account\(s\) measured as affected/);
  assert.match(by.AdminMFAV2.steps[0], /report-only/); assert.match(by.AdminMFAV2.steps[1], /7 days/); assert.match(by.AdminMFAV2.steps[4], /Roll back: switch the policy to report-only or off/);
  assert.match(by.AdminMFAV2.remediation, /Conditional Access policy/, 'Microsoft\'s how-to');
  const lg = by.BlockLegacyAuthentication.affected; assert.equal(lg.count, 2); assert.equal(lg.partial, true); assert.match(lg.basis, /not the full 30 days/); assert.ok(lg.names.some((n) => /imap\.syn@safari\.syn \(IMAP4\)/.test(n)));
  assert.equal(by.MFARegistrationV2.affected.count, 369); assert.ok(by.MFARegistrationV2.reasons.some((r) => /369 accounts measured as affected - many/.test(r)));
  assert.ok(by.scid_93.reasons.some((r) => /High/.test(r))); assert.equal(by.OneAdmin.affected.count, 5); assert.equal(by.OneAdmin.affected.kind, 'admins');
  assert.equal(by.SelfServicePasswordReset.handled.state, 'third-party'); assert.equal(by.SelfServicePasswordReset.handled.source, 'microsoft');
  assert.ok(!by.mdo_old && !by.exo_done, 'deprecated and finished controls are not in the plan'); assert.equal(a.complete, 1);
  const p = a.projection; assert.equal(p.current, 40); assert.deepEqual([p.after_safe.score, p.after_pilot.score, p.after_plan.score], [60, 72, 90]);
  assert.deepEqual(p.curve.map((x) => x.score), [40, 50, 56, 60, 65, 71, 72, 81, 90], 'cumulative'); assert.equal(p.curve[0].cls, 'now'); assert.equal(p.curve[1].cls, 'safe');
  assert.deepEqual([a.kpis.safe, a.kpis.pilot, a.kpis.plan, a.kpis.points_safe], [3, 3, 2, 20]);
  // a risky-user count is measured once the permission is there
  const d2 = snap(); d2.security.riskyUsers = okb([{ upn: 'r.syn@safari.syn' }]); assert.equal(SP.measure({ id: 'SigninRiskPolicy', title: 'Turn on sign-in risk policy' }, { risky: d2.security.riskyUsers.data }).count, 1);
  assert.match(SP.measure({ id: 'SigninRiskPolicy' }, {}).basis, /IdentityRiskyUser\.Read\.All/);
});

test('a small synthetic tenant where nobody is affected: Low impact is safe now, Moderate is pilot first', () => {
  const d = snap(); d.security.mfa = okb({ users: 10, registered: 10, admins: 2, notRegistered: [] }); d.signins = d.signins.map((s) => Object.assign({}, s, { client: 'Browser', time: iso(0) }));
  for (let i = 0; i < 40; i++) d.signins[i].time = iso(i * DAY * 0.9);   // 35 days of sign-ins read: the legacy count is complete
  const a = SP.analyse({ d, hist: [], states: [], items: [], now: T }), by = Object.fromEntries(all(a).map((c) => [c.id, c]));
  assert.equal(by.AdminMFAV2.cls, 'safe'); assert.match(by.AdminMFAV2.reasons[1], /nobody measured as affected \(administrators without MFA/);
  assert.equal(by.BlockLegacyAuthentication.cls, 'pilot'); assert.deepEqual(by.BlockLegacyAuthentication.reasons, ['Microsoft rates user impact Moderate']); assert.equal(by.BlockLegacyAuthentication.affected.partial, false);
});

test('history: a control raised then dropped back is a regression; a change is verified or flagged by the sign-in failure rate', () => {
  const a = SP.analyse({ d: snap(), hist: hist(), states: [], items: [], now: T });
  assert.deepEqual(a.regressions.map((r) => [r.id, r.peak, r.now, r.lost]), [['scid_2508', 6, 0, 6]]); assert.equal(a.regressions[0].title, 'Turn on tamper protection');
  assert.ok(all(a).find((c) => c.id === 'scid_2508').regression, 'shown on the control');
  const ch = Object.fromEntries(a.changes.map((c) => [c.id, c]));
  assert.equal(ch.AdminMFAV2.verified, true); assert.equal(ch.AdminMFAV2.impact, false); assert.equal(ch.AdminMFAV2.verdict, 'no rise in sign-in failures'); assert.deepEqual([ch.AdminMFAV2.points_before, ch.AdminMFAV2.points_after], [0, 5]);
  assert.equal(ch.BlockLegacyAuthentication.impact, true); assert.equal(ch.BlockLegacyAuthentication.verdict, 'sign-in failures rose after the change'); assert.equal(ch.BlockLegacyAuthentication.fail_rate_after, 20); assert.ok(ch.BlockLegacyAuthentication.z >= 3);
  assert.match(ch.scid_2508.verdict, /not enough sign-in history/, 'fewer than 7 samples before: no verdict');
  assert.equal(a.kpis.impact_flags, 1);
});

test('trend with fewer than 3 samples shows the value, not bars; weakest controls with titles; "what to do first" points into the plan', () => {
  const one = [{ day: dayOf(T - DAY), score_pct: 40 }];
  const s = SEC.analyse(snap(), one, T);
  assert.equal(s.score.trend.enough, false); assert.equal(s.score.trend.latest, 40); assert.equal(s.score.trend.why, 'trend after 3 days (1 daily sample so far)');
  assert.equal(SEC.analyse(snap(), [one[0], { day: dayOf(T - 2 * DAY), score_pct: 39 }, { day: dayOf(T - 3 * DAY), score_pct: 38 }], T).score.trend.enough, true);
  assert.deepEqual(s.score.weakest.slice(0, 2).map((w) => [w.control, w.title, w.available, w.user_impact]), [['dlp_datalossprevention', 'Turn on DLP policies', 10, 'Low'], ['MFARegistrationV2', 'Ensure multifactor authentication is enabled for all users', 9, 'Moderate']]);
  assert.ok(!s.score.weakest.some((w) => w.control === 'exo_done' || w.control === 'mdo_old')); assert.equal(s.score.profiles.ok, true);
  assert.equal(s.actions.find((x) => /administrator account/.test(x.title)).plan, 'AdminMFAV2'); assert.equal(s.actions.find((x) => /user\(s\) without MFA/.test(x.title)).plan, 'MFARegistrationV2');
  const sc = s.actions.find((x) => /^Secure Score/.test(x.title)); assert.equal(sc.plan, 'plan'); assert.match(sc.title, /51 points available in 9 controls/);
  // profiles not read: the raw names, and exactly which permission brings the titles
  const d = snap(); d.blocks.secureScoreProfiles = { ok: false, perm: 'SecurityEvents.Read.All', error: 'permission not granted' }; d.security.secureScoreProfiles = { ok: false, perm: 'SecurityEvents.Read.All', error: 'permission not granted' }; d.security.secureScore.data.lowest = [{ name: 'scid_93', cat: 'Device', score: 0 }];
  const n = SEC.analyse(d, [], T); assert.equal(n.score.weakest[0].title, null); assert.equal(n.score.profiles.perm, 'SecurityEvents.Read.All'); assert.match(n.score.profiles.what, /grant SecurityEvents\.Read\.All/);
  assert.ok(n.coverage.some((c) => c.key === 'secureScoreProfiles' && !c.ok && c.perm === 'SecurityEvents.Read.All'));
  const p = SP.analyse({ d, hist: [], states: [], items: [], now: T }); assert.equal(p.profiles.ok, false); assert.match(p.profiles.what, /Grant SecurityEvents\.Read\.All as an Application permission/); assert.equal(all(p).length, 0, 'no plan without the profiles - nothing invented');
});

test('Graph collector: the profiles are a block with its permission, mapped and filtered; a failed read keeps the last good copy marked stale', async () => {
  const TEN = '11111111-2222-4333-8444-555555555555', CID = '66666666-7777-4888-9999-000000000000', R = (status, j) => ({ status, ok: status < 300, json: async () => j });
  const c = { m365: {} }; Object.defineProperty(c, 'secrets', { value: { m365: { tenant: TEN, client_id: CID, client_secret: 's-synthetic' } } });
  let mode = 'ok'; const urls = [];
  const fetchImpl = async (url) => { urls.push(url); if (url.includes('/oauth2/')) return R(200, { access_token: 't-syn', expires_in: 3600 });
    const u = url.replace('https://graph.microsoft.com/v1.0', '');
    if (u.startsWith('/security/secureScoreControlProfiles')) return mode === 'ok' ? R(200, { value: RAW }) : mode === 'denied' ? R(403, { error: { code: 'Forbidden', message: 'no' } }) : R(503, { error: { code: 'ServiceUnavailable', message: 'later' } });
    if (u.startsWith('/security/secureScores')) return R(200, { value: [{ currentScore: 40, maxScore: 100, controlScores: [{ controlName: 'AdminMFAV2', controlCategory: 'Identity', score: 5 }] }] });
    if (u.startsWith('/auditLogs/signIns')) return R(200, { value: [{ createdDateTime: iso(0), userPrincipalName: 'a.syn@safari.syn', clientAppUsed: 'IMAP4', status: { errorCode: 0 } }] });
    if (u.startsWith('/reports/authenticationMethods')) return R(200, { value: [{ userPrincipalName: 'a.syn@safari.syn', isMfaRegistered: true, isAdmin: true }, { userPrincipalName: 'b.syn@safari.syn', isMfaRegistered: false }] });
    return R(403, { error: { code: 'Forbidden', message: 'no' } }); };
  const g = createGraph({ config: c, stateDir: fs.mkdtempSync(path.join(os.tmpdir(), 'ssp-g-')), fetchImpl });
  let d = await g.syncNow();
  assert.ok(urls.some((u) => u === 'https://graph.microsoft.com/v1.0/security/secureScoreControlProfiles'));
  assert.equal(d.blocks.secureScoreProfiles.ok, true); const p = d.security.secureScoreProfiles.data.find((x) => x.id === 'meeting_restrictanonymousjoin_v1'); assert.equal(p.action_url, null); assert.equal(p.title, 'Restrict anonymous users from joining meetings');
  assert.deepEqual(d.security.secureScore.data.controls, [{ name: 'AdminMFAV2', cat: 'Identity', score: 5 }]); assert.equal(d.signins[0].client, 'IMAP4'); assert.equal(d.security.mfa.data.admins, 1);
  mode = 'down'; d = await g.syncNow(); assert.equal(d.blocks.secureScoreProfiles.ok, true); assert.ok(d.blocks.secureScoreProfiles.stale_since, 'kept, marked stale'); assert.equal(d.security.secureScoreProfiles.data.length, RAW.length);
  mode = 'denied'; d = await g.syncNow(); assert.equal(d.blocks.secureScoreProfiles.ok, false); assert.equal(d.blocks.secureScoreProfiles.perm, 'SecurityEvents.Read.All'); assert.equal(d.blocks.secureScoreProfiles.error, 'permission not granted');
});

const ADM = { role: 'admin', user: 'syed.syn' }, OP = { role: 'operator', user: 'nora.ops' }, OP2 = { role: 'operator', user: 'omar.ops' }, AN = { role: 'analyst', user: 'ana.syn' }, VW = { role: 'viewer', user: 'vera.syn' };
async function setup(o = {}) {
  const state = await createState({ dir: fs.mkdtempSync(path.join(os.tmpdir(), 'ssp-')) }), api = fakeApi({ realRanks: true });
  let d = snap(); const graphCalls = [];
  const m365Graph = { data: () => d, enabled: () => true, graphGet: async (u) => { graphCalls.push(u); return o.history || []; } };
  const deps = { state, config: {}, log: { info() {}, warn() {}, error() {}, every() {} }, m365Graph, noTimers: true, now: () => T };
  SP.register(api, deps);
  return { api, state, deps, X: deps.m365ScorePlanInstance, set: (x) => { d = x; }, get: () => d, graphCalls };
}
const call = (api, m, p, who, body) => api.call(m, '/api/soc/m365/scoreplan' + p, Object.assign({ body }, who));

test('route: viewers get counts, analysts get names and the read is audited', async () => {
  const { api } = await setup();
  const v = await call(api, 'GET', '', VW); assert.equal(v.status, 200); assert.equal(v.body.named, false);
  assert.ok(!JSON.stringify(v.body).includes('u0.syn@safari.syn') && !JSON.stringify(v.body).includes('imap.syn'), 'no account name for a viewer');
  assert.equal(v.body.columns.pilot.find((c) => c.id === 'AdminMFAV2').affected.names_hidden, 3); assert.equal(api.audits.length, 0);
  const a = await call(api, 'GET', '', AN); assert.ok(a.body.columns.pilot.find((c) => c.id === 'AdminMFAV2').affected.names.includes('u0.syn@safari.syn'));
  const au = api.audits.find((x) => x.action === 'm365.scoreplan.read'); assert.ok(au && au.user === 'ana.syn' && au.detail.controls_with_names >= 2);
  assert.equal(a.body.can_propose, false); assert.equal((await call(api, 'GET', '', OP)).body.can_propose, true);
});

test('route: third party / risk accepted - operator only, 400 names the field, audited, shown apart; clearing it puts the control back', async () => {
  const { api } = await setup();
  assert.equal((await call(api, 'POST', '/controls/scid_93/state', AN, { state: 'risk-accepted', reason: 'covered by app control' })).status, 403, 'an analyst is refused');
  assert.equal((await call(api, 'POST', '/controls/scid_93/state', VW, { state: 'risk-accepted', reason: 'covered by app control' })).status, 403);
  for (const [b, re] of [[{ state: 'ignored', reason: 'x'.repeat(12) }, /^state must be one of/], [{ state: 'risk-accepted', reason: 'short' }, /^reason:/], [{ state: 'third-party', reason: 'EDR blocks obfuscated scripts' }, /^vendor:/], [{ reason: 'x'.repeat(12) }, /^state is required/]]) {
    const r = await call(api, 'POST', '/controls/scid_93/state', OP, b); assert.equal(r.status, 400, JSON.stringify(b)); assert.match(r.body.error, re);
  }
  assert.equal((await call(api, 'POST', '/controls/not_a_control/state', OP, { state: 'risk-accepted', reason: 'x'.repeat(12) })).status, 400);
  assert.equal((await call(api, 'POST', '/controls/bad%20id!/state', OP, { state: 'risk-accepted', reason: 'x'.repeat(12) })).status, 400);
  const r = await call(api, 'POST', '/controls/scid_93/state', OP, { state: 'third-party', vendor: 'CrowdStrike (synthetic)', reason: 'Falcon prevents obfuscated script execution on every device', extra: 'dropped' });
  assert.equal(r.status, 200); assert.equal(r.body.state, 'third-party'); assert.equal(r.body.extra, undefined);
  const au = api.audits.find((x) => x.action === 'm365.scoreplan.state'); assert.equal(au.target, 'scid_93'); assert.equal(au.detail.vendor, 'CrowdStrike (synthetic)'); assert.equal(au.user, 'nora.ops');
  const v = (await call(api, 'GET', '', VW)).body; assert.ok(v.handled.some((c) => c.id === 'scid_93' && c.handled.label === 'Handled by a third party' && c.handled.by === 'nora.ops')); assert.ok(!v.columns.plan.some((c) => c.id === 'scid_93'));
  assert.equal((await call(api, 'POST', '/controls/scid_93/state', OP2, { state: 'none' })).status, 200); assert.ok((await call(api, 'GET', '', VW)).body.columns.plan.some((c) => c.id === 'scid_93'));
  assert.equal((await call(api, 'POST', '/controls/scid_93/state', OP2, { state: 'none' })).status, 409, 'nothing to clear');
});

test('route: propose -> four-eyes approval by a person -> done by a person -> verified when the points rise; every step audited', async () => {
  const S = await setup(), { api } = S;
  assert.equal((await call(api, 'POST', '/items', AN, { control: 'dlp_datalossprevention', reason: 'safe now: Low impact' })).status, 403, 'an analyst does not propose');
  for (const [b, re] of [[{ reason: 'safe now: Low impact' }, /^control is required/], [{ control: 'bad id!', reason: 'safe now: Low impact' }, /^control is not a valid id/], [{ control: 'dlp_datalossprevention' }, /^reason is required/], [{ control: 'exo_done', reason: 'already at full points' }, /^control:/]]) {
    const r = await call(api, 'POST', '/items', OP, b); assert.equal(r.status, 400, JSON.stringify(b)); assert.match(r.body.error, re);
  }
  const p = await call(api, 'POST', '/items', OP, { control: 'dlp_datalossprevention', reason: 'safe now: Low impact, nobody measured' });
  assert.equal(p.status, 200); assert.equal(p.body.id, 'SSP-00001'); assert.equal(p.body.status, 'proposed'); assert.equal(p.body.points, 10); assert.equal(p.body.link, 'https://compliance.microsoft.com/datalossprevention');
  assert.equal((await call(api, 'POST', '/items', OP2, { control: 'dlp_datalossprevention', reason: 'the same again please' })).status, 409);
  assert.equal((await call(api, 'POST', '/items/SSP-00001/decide', OP, { decision: 'approved' })).status, 403, 'an operator who is not an approver');
  assert.match((await call(api, 'POST', '/items/SSP-00001/decide', { role: 'admin', user: 'nora.ops' }, { decision: 'approved' })).body.error, /four-eyes/, 'the proposer never approves, even as admin');
  assert.match((await call(api, 'POST', '/items/SSP-00001/decide', { role: 'admin', user: 'svc:sync' }, { decision: 'approved' })).body.error, /only a person approves/);
  assert.match((await call(api, 'POST', '/items/SSP-00001/decide', ADM, { decision: 'maybe' })).body.error, /^decision must be one of/);
  assert.match((await call(api, 'POST', '/items/SSP-00001/decide', ADM, { decision: 'rejected' })).body.error, /^comment:/);
  assert.equal((await call(api, 'POST', '/items/SSP-00001/done', OP2, { note: 'policy created' })).status, 409, 'not approved yet');
  const ap = await call(api, 'POST', '/items/SSP-00001/decide', ADM, { decision: 'approved', comment: 'go' }); assert.equal(ap.status, 200); assert.equal(ap.body.status, 'approved'); assert.match(ap.body.note, /admin centre - nothing is changed from here/);
  assert.equal((await call(api, 'POST', '/items/SSP-00001/done', AN, { note: 'policy created' })).status, 403);
  assert.match((await call(api, 'POST', '/items/SSP-00001/done', OP2, {})).body.error, /^note is required/);
  const dn = await call(api, 'POST', '/items/SSP-00001/done', OP2, { note: 'DLP policy created in test mode, then on' }); assert.equal(dn.status, 200); assert.equal(dn.body.status, 'done'); assert.deepEqual([dn.body.before.control_score, dn.body.before.total], [0, 40]);
  let v = (await call(api, 'GET', '', VW)).body; assert.equal(v.items[0].status, 'done', 'not verified while the points have not risen');
  const d2 = snap(); d2.security.secureScore.data.controls.find((c) => c.name === 'dlp_datalossprevention').score = 10; d2.security.secureScore.data.current = 50; S.set(d2);
  v = (await call(api, 'GET', '', VW)).body; const it = v.items[0]; assert.equal(it.status, 'verified'); assert.deepEqual([it.after.control_score, it.after.total], [10, 50]);
  assert.ok(!v.columns.safe.some((c) => c.id === 'dlp_datalossprevention'), 'a finished control leaves the plan');
  assert.deepEqual(api.audits.filter((x) => /^m365\.scoreplan\.(propose|approve|done)$/.test(x.action)).map((x) => [x.action, x.user]), [['m365.scoreplan.propose', 'nora.ops'], ['m365.scoreplan.approve', 'syed.syn'], ['m365.scoreplan.done', 'omar.ops']]);
  assert.equal((await call(api, 'POST', '/ask', VW, { question: 'what can we raise safely this week?' })).status, 403, 'the advisor is not for viewers');
  assert.match((await call(api, 'POST', '/ask', AN, { question: 'x' })).body.error, /^question must be at least 3/);
  assert.equal((await call(api, 'POST', '/ask', AN, { question: 'what can we raise safely this week?' })).status, 503, 'no AI configured: says so');
});

test('the daily history seed: one fixed Graph read, once a day, Microsoft\'s records kept per day with the platform\'s failure rate', async () => {
  const history = [0, 1, 2].map((i) => ({ createdDateTime: new Date(T - i * DAY).toISOString(), currentScore: 40 - i, maxScore: 100, controlScores: [{ controlName: 'scid_2508', score: i === 1 ? 6 : 0, description: '<p>long</p>' }] }));
  const S = await setup({ history });
  S.X.compute();   // today's platform sample first (with the failure rate)
  const r = await S.X.seedHistory(); assert.equal(r.seeded, 3); assert.deepEqual(S.graphCalls, [SP.HISTORY_READ]);
  assert.equal((await S.X.seedHistory()).skipped, 'read today'); assert.equal(S.graphCalls.length, 1);
  const H = S.state.collection('m365_scoreplan_hist').all().sort((a, b) => a.day.localeCompare(b.day));
  assert.equal(H.length, 3); assert.equal(H[1].controls.scid_2508, 6); assert.equal(H[2].source, 'microsoft'); assert.equal(H[2].fail_rate, 0.1, 'the platform\'s failure rate for today is kept');
  assert.ok(!JSON.stringify(H).includes('long'), 'only the points are kept');
});
