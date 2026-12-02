// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Email & AD Command (engine/soc/email-ad.js). Every source is a SYNTHETIC stand-in with the shape of the real module's view
// (the mail flow goes through the REAL collect/m365-mailtrace.js analyse()). Covered: composition with modules missing, failing or
// too slow (an unavailable part, never a 500), the newer M365 audit parts "being added" before they exist; the health score and
// every reason's points; robust-z anomalies, least-squares forecasts and the minimum-history rule on synthetic series; movements
// since yesterday / last week; roles (a viewer gets counts and no names, an operator names and an audit record, refused cases);
// validation of the query; the 60 s cache; the daily snapshot keeps keyed hashes of privileged members, never a name.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const E = require('../engine/soc/email-ad');
const MT = require('../engine/collect/m365-mailtrace');
const { createState } = require('../engine/soc/state');
const { fakeApi } = require('./soc-fakes');

const DAY = 86400000, NOW = Date.parse('2026-11-30T09:00:00Z'), D = 'corp.syn';
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'emailad-'));
const day = (t) => new Date(t + 3 * 3600000).toISOString().slice(0, 10);

// ---- synthetic sources
function traceEvents(now) {
  const L = []; let k = 0;
  for (let d = 40; d >= 0; d--) {
    const t = now - d * DAY - 3600000;
    for (let i = 0; i < 20; i++) L.push({ ts: t + i * 1000, host: 'exchange-mailflow', user: 'syn.user' + (i % 5) + '@' + D, target_user: 'syn.peer' + i + '@' + D, fields: { status: 'delivered', size: 1000 } });
    for (let i = 0; i < 10; i++) L.push({ ts: t + 50000 + i, host: 'exchange-mailflow', user: 'syn.user' + (i % 5) + '@' + D, target_user: 'partner' + i + '@vendor.syn', fields: { status: i === 0 ? 'failed' : 'delivered', size: 2000 } });
    for (let i = 0; i < 5; i++) L.push({ ts: t + 90000 + i, host: 'exchange-mailflow', user: 'news' + (k++) + '@outside.syn', target_user: 'syn.user1@' + D, fields: { status: i === 0 ? 'filteredasspam' : 'delivered', size: 500 } });
  }
  return L;
}
const audit0 = (o = {}) => Object.assign({
  emailUse: () => ({ state: 'ok', at: new Date(NOW).toISOString(), concealed: false,
    kpis: { mailboxes: 4, user: 3, shared: 1, storage_gb: 120.5, near_quota: 2, warning: 1, prohibit_send: 1, inactive: 1, inactive_licensed: 1, archive: 1, large_no_archive: 0 },
    quota_buckets: [{ label: 'under 50 %', n: 1 }, { label: '50-80 %', n: 1 }, { label: '80-90 %', n: 0 }, { label: '90-100 %', n: 1 }, { label: 'full', n: 1 }],
    trend: Array.from({ length: 20 }, (_, i) => ({ day: day(NOW - (19 - i) * DAY), total_gb: 100 + i, mailboxes: 4 })),
    mailboxes: [{ upn: 'syn.ceo@' + D, name: 'Syn CEO <img src=x onerror=alert(1)>', type: 'User', size_mb: 45000, quota_mb: 50000, used_pct: 90, quota_state: 'warning', growth30_mb: 3000 },
      { upn: 'syn.cfo@' + D, name: 'Syn CFO', type: 'User', size_mb: 50000, quota_mb: 50000, used_pct: 100, quota_state: 'prohibit-send', growth30_mb: 100 },
      { upn: 'syn.a@' + D, name: 'Syn A', type: 'User', size_mb: 1000, quota_mb: 50000, used_pct: 2, quota_state: 'ok', growth30_mb: 0 },
      { upn: 'shared.syn@' + D, name: 'Shared', type: 'Shared', size_mb: 30000, quota_mb: 50000, used_pct: 60, quota_state: 'ok', growth30_mb: null }] }),
  mailbox: async () => ({ findings: [
    { kind: 'non-owner-access', severity: 'critical', actor: 'attacker@evil.syn', mailbox: 'syn.ceo@' + D, count: 1, first: NOW - DAY, last: NOW - DAY, reasons: ['the actor is outside the organisation\'s domains'] },
    { kind: 'inbox-rule', severity: 'high', actor: 'syn.cfo@' + D, mailbox: 'syn.cfo@' + D, count: 1, first: NOW - 2 * DAY, last: NOW - 2 * DAY, reasons: ['forwards outside'] },
    { kind: 'audit-off', severity: 'high', actor: 'syn.admin@' + D, mailbox: null, count: 1, first: NOW - 3 * DAY, last: NOW - 3 * DAY, reasons: ['auditing off'] }],
    by_kind: { 'non-owner-access': 1, 'access-volume': 0, permission: 0, forwarding: 0, 'inbox-rule': 1, 'audit-off': 1, purge: 0, ediscovery: 0 }, by_severity: { critical: 1, high: 2, medium: 0, low: 0 } }),
}, o);
const sources = (o = {}) => Object.assign({
  search: { fetchEvents: async () => traceEvents(NOW) }, mailTrace: MT,
  dlp: { overview: () => ({ at: new Date(NOW).toISOString(), kpis: { proposals_waiting: 1 }, channels: [{ channel: 'email', state: 'ok', findings: 3, high: 1 }, { channel: 'sharing', state: 'ok', findings: 2, high: 1 }, { channel: 'usb', state: 'no data', findings: 0, high: 0 }] }) },
  mailAdmin: { view: async () => ({ at: new Date(NOW).toISOString(), score: 70, kpis: { forwarding: 1, risky_rules: 2, rules_scanned: 4 }, health: { status: 'serviceOperational' },
    rules: [{ upn: 'syn.cfo@' + D, name: 'Syn CFO', rule: 'pay <b>', enabled: true, flags: ['external-forward'], external: ['drop@free.syn'] }, { upn: 'syn.a@' + D, rule: 'tidy', enabled: true, flags: ['deletes-mail'], external: [] }] }) },
  audit: audit0(),
  identity: { size: () => 3, summary: () => ({ synced: new Date(NOW).toISOString(), dormant_days: 90, counts: { users: 100, enabled: 80, disabled: 20, dormant: 8, never_logon: 5, pwd_never_expires: 6, pwd_not_required: 1, privileged: 6, privileged_enabled: 5, dormant_privileged: 1, privileged_pwd_never_expires: 2, service_accounts: 3 },
    privileged_groups: [{ name: 'Domain Admins', members: 4, nested_members: 1 }, { name: 'Enterprise Admins', members: 2, nested_members: 0 }] }),
  list: () => ({ items: [{ sam: 'syn.adm1', name: 'Syn Admin One', privileged: true, disabled: false, pwd_never_expires: true }, { sam: 'syn.adm2', name: 'Syn Admin Two', privileged: true, disabled: false, dormant: true }, { sam: 'syn.adm3', name: 'Syn Three', privileged: true, disabled: false }] }) },
  security: { compute: () => ({ configured: true, updated: new Date(NOW).toISOString(), coverage: [],
    mfa: { users: 100, registered: 90, pct: 90, not_registered: 10, admins: [{ upn: 'syn.adm1@' + D, name: 'Syn Admin One' }, { upn: 'syn.adm2@' + D, name: 'Syn Admin Two' }] },
    risky: { total: 3, high: 1, medium: 1, low: 1 }, people: [{ upn: 'syn.risk@' + D, name: 'Syn Risk', level: 'high', score: 70 }],
    access: { total: 3, enabled: 0, report_only: 2, disabled: 1, baseline: [{ label: 'MFA for administrators', found: null }, { label: 'Block legacy authentication', found: 'x' }] },
    score: { current: 55, max: 100, pct: 55, trend: { per_week: -2 } }, history: Array.from({ length: 20 }, (_, i) => ({ day: day(NOW - (19 - i) * DAY), score_pct: 60 - i * 0.25 })) }) },
  insights: { compute: () => ({ configured: true, updated: new Date(NOW).toISOString(), kpis: { failed_signins_pct: 4 },
    licences: [{ sku: 'SPE_E3', total: 100, consumed: 95, free: 5, reclaimable: 10, days: 20, renews: '2026-12-20', forecast: { days_to_full: 12 } }, { sku: 'EXCHANGESTANDARD', total: 10, consumed: 10, free: 0, reclaimable: 0, days: 200, forecast: {} }],
    trend: Array.from({ length: 20 }, (_, i) => ({ day: day(NOW - (19 - i) * DAY), seats_used: 86 + i * 0.5, failed_pct: 3 + (i % 2) * 0.2 })) }) },
  scorePlan: { compute: () => ({ kpis: { points_safe: 12.5, safe: 3, points_pilot: 6 }, projection: { after_safe: { score: 67.5, pct: 67.5 } } }) },
}, o);
const engine = (o = {}) => E.createEmailAd(Object.assign({ src: sources(), config: { m365: { internal_domains: [D] } }, now: () => NOW, log: { info() {}, warn() {}, error() {}, every() {} } }, o));
const walk = (x, fn, k) => { fn(k, x); if (x && typeof x === 'object') for (const [kk, v] of Object.entries(x)) walk(v, fn, kk); };

test('composition: every section from its module, health per area and overall, actions from the fixed list', async () => {
  const r = await engine().compute();
  for (const s of ['email', 'mailboxes', 'mailbox_security', 'identity', 'licences', 'secure_score']) assert.equal(r[s].state, 'ok', s);
  assert.equal(r.email.flow.source, 'exchange-online');
  assert.equal(r.email.flow.kpis.failed > 0, true); assert.ok(r.email.flow.series.length >= 28, 'a daily series');
  assert.ok(r.email.flow.top_domains.some((d) => d.domain === 'vendor.syn'));
  assert.deepEqual([r.email.dlp.email.high, r.email.dlp.sharing.high], [1, 1]);
  assert.equal(r.email.forwarding.inbox_rules, 1); assert.equal(r.email.forwarding.names.rules[0].to[0], 'drop@free.syn');
  assert.deepEqual(r.mailboxes.use.by_type, [{ type: 'User', n: 3 }, { type: 'Shared', n: 1 }]);
  assert.equal(r.mailboxes.use.fill.state, 'ok'); assert.equal(r.mailboxes.use.fill.mailboxes_measured, 3, 'mailboxes with a 30-day growth');
  assert.equal(r.mailbox_security.audit.heat.kinds.length, 8); assert.equal(r.mailbox_security.audit.heat.days.length, 30);
  assert.equal(r.mailbox_security.audit.heat.cells.flat().reduce((a, b) => a + b, 0), 3, 'every finding on the heat strip');
  assert.equal(r.identity.ad.counts.stale, 8); assert.equal(r.identity.entra.mfa.admins_no_mfa, 2); assert.equal(r.identity.entra.ca.enabled, 0);
  assert.deepEqual(r.licences.seats.totals, { bought: 110, assigned: 105, free: 5, reclaimable: 10 }); assert.equal(r.licences.seats.renew_30, 1); assert.equal(r.licences.seats.full_skus, 1);
  assert.equal(r.secure_score.score.pct, 55); assert.equal(r.secure_score.score.plan.points_safe, 12.5);
  assert.equal(typeof r.health.overall.score, 'number'); assert.deepEqual(r.health.overall.missing, []);
  for (const a of r.actions) assert.equal(a.page, E.ACTIONS[a.id].page, 'every action link is the fixed one');
  assert.ok(r.actions.length <= 8 && new Set(r.actions.map((a) => a.id)).size === r.actions.length);
});

test('per-mailbox quota forecast: days = (quota - size) / own 30-day growth', async () => {
  const r = await engine().compute(), f = r.mailboxes.use.names.fill_soon;
  // CFO: already full (0 days); CEO: 5000 MB left at 100 MB a day = 50 days
  assert.deepEqual(f.map((x) => [x.upn.split('@')[0], x.days_to_full]), [['syn.cfo', 0], ['syn.ceo', 50]]);
  assert.equal(r.mailboxes.use.fill.fill_30, 1); assert.equal(r.mailboxes.use.fill.fill_90, 2); assert.equal(r.mailboxes.use.fill.soonest_days, 0);
});

test('modules missing: every part says what to connect - never a throw', async () => {
  const X = E.createEmailAd({ src: {}, config: {}, now: () => NOW });
  const r = await X.compute();
  for (const s of ['email', 'mailboxes', 'mailbox_security', 'identity', 'licences', 'secure_score']) { assert.equal(r[s].state, 'unavailable', s); assert.ok(r[s].why, s + ' says why'); }
  assert.match(r.email.flow.why, /message trace/); assert.match(r.identity.ad.why, /Active Directory/); assert.match(r.licences.seats.why, /Microsoft 365 is not connected/);
  assert.equal(r.health.overall.score, null); assert.equal(r.health.overall.missing.length, 6);
  assert.deepEqual(r.actions, []);
});

test('a failing or slow module: that part is unavailable, the rest still answer', async () => {
  const src = sources({ audit: audit0({ mailbox: async () => { throw new Error('the event store is down (synthetic)'); } }), dlp: { overview: () => { throw Object.assign(new Error('boom'), { code: 503 }); } } });
  const r = await E.createEmailAd({ src, config: { m365: { internal_domains: [D] } }, now: () => NOW }).compute();
  assert.equal(r.mailbox_security.audit.state, 'unavailable'); assert.match(r.mailbox_security.audit.why, /event store is down/);
  assert.equal(r.email.dlp.state, 'unavailable'); assert.equal(r.email.state, 'ok', 'the flow still answers');
  assert.equal(r.health.areas.mailbox_security.available, false); assert.ok(r.health.overall.score != null);
  // a time limit per part
  const slow = await E.part('slow', 30, () => new Promise((res) => setTimeout(() => res({ x: 1 }), 500)), { every() {} });
  assert.equal(slow.state, 'unavailable'); assert.match(slow.why, /did not answer within/);
  const fast = await E.part('fast', 500, () => ({ x: 2 }), { every() {} }); assert.deepEqual(fast, { state: 'ok', x: 2 });
});

test('the M365 audit\'s newer parts: "being added" before they exist, read when they do', async () => {
  let r = await engine().compute();
  assert.equal(r.mailboxes.usage.state, 'unavailable'); assert.equal(r.mailboxes.usage.pending, true); assert.match(r.mailboxes.usage.why, /Being added/);
  assert.equal(r.mailboxes.sharing.pending, true); assert.equal(r.mailbox_security.delegation.pending, true);
  const A = audit0({ mailUsage: async (role, w) => ({ window: w, kpis: { internal_only: 2, licensed_silent: 1, idle: { 90: 3, 180: 1 }, idle_licensed: 2 }, internal_only: { state: 'ok', rows: [{ upn: 'syn.in@' + D, name: 'In', reason: 'all internal' }] }, licensed_silent: { state: 'ok', rows: [] }, idle: { state: 'ok', rows: [{ upn: 'syn.idle@' + D, days_idle: 200 }] } }),
    sharing: async () => ({ state: 'ok', at: new Date(NOW).toISOString(), mailboxes: 9, kpis: { shared: 2, delegates: 7 }, shared: [{ mailbox: 's@' + D, flags: ['licensed'], severity: 'medium' }], forwarding: [{ mailbox: 'syn.cfo@' + D, target: 'x@out.syn', external: true, how: 'ForwardingSmtpAddress' }],
      delegation: [{ mailbox: 'syn.ceo@' + D, user: 'syn.temp@' + D, right: 'FullAccess', severity: 'high', flags: ['new'] }] }) });
  r = await E.createEmailAd({ src: sources({ audit: A }), config: { m365: { internal_domains: [D] } }, now: () => NOW }).compute();
  assert.equal(r.mailboxes.usage.state, 'ok'); assert.deepEqual(r.mailboxes.usage.kpis.idle, { 90: 3, 180: 1 }); assert.equal(r.mailboxes.usage.names.idle[0].days_idle, 200);
  assert.deepEqual(r.mailboxes.sharing.counts, { shared_flagged: 1, forwarding: 1, forwarding_external: 1, delegation_flagged: 1 });
  assert.equal(r.mailbox_security.delegation.state, 'ok'); assert.equal(r.mailbox_security.delegation.names, undefined, 'the delegation copy carries counts only');
  const fw = r.health.areas.email.reasons.find((x) => x.id === 'forward-outside'); assert.equal(fw.value, 2, 'inbox rules + current forwarding'); assert.equal(fw.points, -20);
});

test('health: fixed rules, per unit and capped, every point a reason; overall weighted over the measured areas', () => {
  const h = E.healthOf({
    email: { available: true, messages: 1000, failed: 30, forward_outside: 4, dlp_high: 1, spikes: 0, personal_senders: null },
    mailboxes: { available: true, prohibit_send: 1, warning: 2, fill_30: 0, inactive_licensed: 3, large_no_archive: 0 },
    mailbox_security: { available: false, why: 'not collected (synthetic)' },
    identity: { available: true, admins_no_mfa: 2, mfa_pct: 90, risky_high: 0, ca_enabled: 0, ca_baseline_missing: 1, priv_pwd_never_expires: 0, dormant_privileged: 0, pwd_not_required: 0, dormant: 8, enabled: 80 },
    licences: { available: true, assigned: 100, reclaimable: 5, renew_30: 1, full_skus: 0, run_out_days: Infinity },
    secure_score: { available: true, pct: 60, per_week: -2 },
  });
  const pts = (a) => Object.fromEntries(h.areas[a].reasons.map((r) => [r.id, r.points]));
  assert.deepEqual(pts('email'), { 'forward-outside': -30, 'dlp-high': -5, 'delivery-failures': -9 }, '4 rules x 10 capped at 30; 3 % failures x 3');
  assert.equal(h.areas.email.score, 56); assert.ok(h.areas.email.unknown.includes('personal-webmail'), 'not known = not measured, never fine');
  assert.deepEqual(pts('mailboxes'), { 'prohibit-send': -5, 'quota-warning': -4, 'idle-licensed': -3 }); assert.equal(h.areas.mailboxes.score, 88);
  assert.deepEqual(pts('identity'), { 'admins-no-mfa': -20, 'no-ca': -20, 'mfa-gap': -5, 'stale-share': -5, 'ca-baseline': -3 }); assert.equal(h.areas.identity.score, 47);
  assert.deepEqual(pts('licences'), { 'reclaimable': -5, 'renew-30': -5 }); assert.equal(h.areas.licences.score, 90);
  assert.deepEqual(pts('secure_score'), { 'score-gap': -40, falling: -10 }); assert.equal(h.areas.secure_score.score, 50);
  assert.equal(h.areas.mailbox_security.available, false); assert.equal(h.areas.mailbox_security.score, null);
  // overall: (15*56 + 15*88 + 25*47 + 10*90 + 15*50) / 80
  assert.equal(h.overall.score, Math.round((15 * 56 + 15 * 88 + 25 * 47 + 10 * 90 + 15 * 50) / 80)); assert.deepEqual(h.overall.missing, ['mailbox_security']);
  assert.equal(Object.values(E.AREA_W).reduce((a, b) => a + b, 0), 100, 'the weights add up to 100');
  for (const r of h.areas.identity.reasons) assert.ok(E.ACTIONS[r.action], 'every reason maps to a fixed action');
});

test('ML: robust z anomalies with the usual range, and the minimum history', () => {
  const series = Array.from({ length: 30 }, (_, i) => ({ day: day(NOW - (30 - i) * DAY), v: 100 + (i % 3) }));
  const a = E.anomalyOf('mail_volume', 'Daily mail volume', 'messages', series.concat([{ day: day(NOW), v: 400 }]), 1);
  assert.equal(a.state, 'ok'); assert.equal(a.anomalous, true); assert.equal(a.median, 101); assert.equal(a.mad, 1);
  assert.equal(a.z, Math.round(0.6745 * (400 - 101) / 1 * 10) / 10); assert.deepEqual(a.usual, [Math.round((101 - 3.5 * 1.4826) * 10) / 10, Math.round((101 + 3.5 * 1.4826) * 10) / 10]);
  assert.equal(a.days, 30); assert.match(a.why, /robust z/);
  const n = E.anomalyOf('mail_volume', 'x', 'm', series.concat([{ day: day(NOW), v: 102 }]), 1); assert.equal(n.anomalous, false);
  const few = E.anomalyOf('x', 'x', 'm', series.slice(0, 10), 1); assert.equal(few.state, 'insufficient'); assert.equal(few.days, 9); assert.match(few.why, /needs 14 days/);
  // a flat history: the MAD floor still lets a jump through
  const flat = Array.from({ length: 20 }, (_, i) => ({ day: day(NOW - (20 - i) * DAY), v: 0 }));
  assert.equal(E.anomalyOf('new_privileged', 'x', 'accounts', flat.concat([{ day: day(NOW), v: 3 }]), 0.5).anomalous, true);
  const z = E.robustZ([1, 2, 3, 4, 100], 3, 0); assert.equal(z.median, 3); assert.equal(z.z, 0);
  assert.deepEqual(E.dailyGrowth([{ day: '2026-11-01', v: 10 }, { day: '2026-11-02', v: 12 }, { day: '2026-11-05', v: 18 }]), [{ day: '2026-11-02', v: 2 }, { day: '2026-11-05', v: 2 }]);
});

test('ML: least-squares forecast with a band, days until a target, nothing below 14 days', () => {
  const s = Array.from({ length: 20 }, (_, i) => ({ day: day(NOW - (19 - i) * DAY), v: 10 + 2 * i }));
  const f = E.forecastOf(s, { target: 80 });
  assert.equal(f.state, 'ok'); assert.equal(f.slope_per_day, 2); assert.equal(f.days_used, 20); assert.equal(f.forecast.length, 30);
  assert.equal(f.forecast[0].v, 50); assert.equal(f.forecast[0].lo, 50, 'a perfect line: no band'); assert.equal(f.days_until, 16, 'the last point is 48: (80 - 48) / 2 = 16 days');
});

test('ML: forecast days-until and band on noisy data', () => {
  const s = Array.from({ length: 20 }, (_, i) => ({ day: day(NOW - (19 - i) * DAY), v: 10 + 2 * i + (i % 2 ? 1 : -1) }));
  const f = E.forecastOf(s, { target: 80 });
  assert.ok(f.forecast[29].hi > f.forecast[29].v && f.forecast[29].lo < f.forecast[29].v, 'a band around the line');
  assert.ok(f.forecast[29].hi - f.forecast[29].lo > f.forecast[0].hi - f.forecast[0].lo, 'wider further out');
  assert.equal(f.days_until, 16);
  const short = E.forecastOf(s.slice(0, 13)); assert.equal(short.state, 'insufficient'); assert.match(short.why, /needs 14 days of history \(13 so far\)/); assert.equal(short.forecast, undefined);
  const flatDay = E.forecastOf(Array.from({ length: 14 }, () => ({ day: '2026-11-01', v: 1 }))); assert.equal(flatDay.state, 'insufficient');
  assert.deepEqual(E.mergeSeries([[{ day: '2026-11-02', v: 5 }], [{ day: '2026-11-02', v: 9 }, { day: '2026-11-01', v: 1 }, { day: 'bad', v: 3 }]]), [{ day: '2026-11-01', v: 1 }, { day: '2026-11-02', v: 5 }]);
});

test('composition ML: anomalies only at |z| >= 3.5; forecasts state their history', async () => {
  const r = await engine().compute();
  assert.equal(r.ml.z_threshold, 3.5); assert.ok(r.ml.anomalies.every((a) => Math.abs(a.z) >= 3.5));
  const w = Object.fromEntries(r.ml.watched.map((x) => [x.metric, x]));
  assert.equal(w.mail_volume.state, 'ok'); assert.ok(w.mail_volume.days >= 14);
  assert.equal(w.new_privileged.state, 'insufficient', 'no history of privileged members yet');
  assert.equal(r.ml.forecasts.storage.state, 'ok'); assert.equal(r.ml.forecasts.storage.days_used, 20);
  assert.equal(r.ml.forecasts.licences.state, 'ok'); assert.equal(r.ml.forecasts.licences.target, 110);
  assert.equal(r.ml.forecasts.secure_score.state, 'ok'); assert.ok(r.ml.forecasts.secure_score.forecast.every((p) => p.hi <= 100));
});

test('snapshot + movements: privileged members as keyed hashes, what changed since yesterday', async () => {
  const state = await createState({ dir: tmp() }); let t = NOW - DAY;
  const src = sources();
  let X = E.createEmailAd({ src, state, config: { m365: { internal_domains: [D] } }, now: () => t });
  await X.compute();
  const snap = state.collection('emailad_daily').all();
  assert.equal(snap.length, 1); const txt = JSON.stringify(snap);
  assert.ok(!/syn\.adm|Syn Admin/.test(txt), 'no name in the snapshot'); assert.equal(snap[0].priv.length, 3); assert.ok(snap[0].priv.every((k) => /^[0-9a-f]{16}$/.test(k)));
  // a day later: one new privileged member, the CFO's mailbox freed
  t = NOW;
  src.identity = Object.assign({}, src.identity, { list: () => ({ items: sources().identity.list().items.concat([{ sam: 'syn.new', name: 'New', privileged: true, disabled: false }]) }) });
  src.audit = audit0({ emailUse: () => Object.assign(sources().audit.emailUse(), { kpis: Object.assign({}, sources().audit.emailUse().kpis, { prohibit_send: 0 }) }) });
  X = E.createEmailAd({ src, state, config: { m365: { internal_domains: [D] } }, now: () => t });
  const r = await X.compute();
  assert.equal(state.collection('emailad_daily').get(day(NOW)).priv_new, 1);
  const y = r.movements.find((m) => m.since === 'yesterday'); assert.equal(y.state, 'ok'); assert.equal(y.base_day, day(NOW - DAY));
  const mb = y.areas.find((a) => a.area === 'mailboxes'); assert.ok(mb && mb.delta > 0, 'mailboxes improved');
  assert.ok(mb.changed.some((c) => c.id === 'prohibit-send' && c.delta === 5 && /resolved/.test(c.text)));
  assert.equal(r.movements.find((m) => m.since === 'last week').state, 'insufficient');
});

test('the 60 s cache: one composition per minute, shared by callers arriving together', async () => {
  let calls = 0, t = NOW; const src = sources({ audit: audit0({ mailbox: async () => { calls++; return audit0().mailbox(); } }) });
  const X = E.createEmailAd({ src, config: { m365: { internal_domains: [D] } }, now: () => t });
  await Promise.all([X.compute(), X.compute(), X.view('viewer')]); assert.equal(calls, 1);
  t += 30000; await X.compute(); assert.equal(calls, 1, 'within 60 s: the shared answer');
  t += 31000; await X.compute(); assert.equal(calls, 2, 'after 60 s: composed again');
  await X.compute(true); assert.equal(calls, 3, 'refresh skips the cache');
});

test('routes: a viewer gets counts and no names; an operator names and an audit record; validation and refusals', async () => {
  const api = fakeApi({ realRanks: true }), deps = { config: { m365: { internal_domains: [D] } }, log: { info() {}, warn() {}, error() {}, every() {} }, noTimers: true,
    emailAdEngine: engine() };
  E.register(api, deps);
  assert.ok(deps.emailAdInstance);
  const v = await api.call('GET', '/api/soc/email-ad/overview', { role: 'viewer', user: 'vera.syn' });
  assert.equal(v.status, 200); assert.equal(v.body.named, false); assert.equal(v.body.names_shown, 0);
  let names = 0; walk(v.body, (k) => { if (k === 'names' || k === 'priv_keys') names++; }); assert.equal(names, 0, 'no names block anywhere for a viewer');
  const txt = JSON.stringify(v.body); assert.ok(!/syn\.ceo|syn\.cfo|attacker@|Syn Admin|syn\.risk|drop@free/.test(txt), 'no account or mailbox in a viewer\'s answer');
  assert.equal(v.body.mailbox_security.audit.total, 3, 'the counts are there'); assert.equal(api.audits.length, 0, 'a counts-only read is not a personal-data read');
  const a = await api.call('GET', '/api/soc/email-ad/overview', { role: 'analyst', user: 'ana.syn' }); assert.equal(a.body.named, false, 'names start at operator');
  const o = await api.call('GET', '/api/soc/email-ad/overview', { role: 'operator', user: 'omar.syn' });
  assert.equal(o.body.named, true); assert.ok(o.body.names_shown > 0); assert.equal(o.body.mailbox_security.audit.names.findings[0].actor, 'attacker@evil.syn');
  assert.ok(!JSON.stringify(o.body).includes('priv_keys'), 'the privileged keys never leave the engine');
  assert.deepEqual(api.audits.map((x) => [x.action, x.user]), [['emailad.overview.view', 'omar.syn']]); assert.equal(api.audits[0].detail.names, o.body.names_shown);
  // validation and refusals
  const bad = await api.call('GET', '/api/soc/email-ad/overview?refresh=yes', { role: 'operator' }); assert.equal(bad.status, 400); assert.match(bad.body.error, /refresh/);
  const vr = await api.call('GET', '/api/soc/email-ad/overview?refresh=1', { role: 'viewer' }); assert.equal(vr.status, 403);
  const or = await api.call('GET', '/api/soc/email-ad/overview?refresh=1', { role: 'operator' }); assert.equal(or.status, 200);
  const br = await api.call('POST', '/api/soc/email-ad/brief', { role: 'viewer', body: {} }); assert.equal(br.status, 403, 'the brief is for operators');
  const aq = await api.call('POST', '/api/soc/email-ad/ask', { role: 'viewer', body: { question: 'x' } }); assert.equal(aq.status, 400); assert.match(aq.body.error, /question/);
  const noai = await api.call('POST', '/api/soc/email-ad/ask', { role: 'viewer', body: { question: 'how is email?' } }); assert.equal(noai.status, 503, 'no key: AI says it is not set up');
});

test('routes: modules not installed are an answer, not a 500', async () => {
  const api = fakeApi({ realRanks: true }), deps = { config: {}, noTimers: true, log: { info() {}, warn() {}, error() {}, every() {} } };
  E.register(api, deps);
  const r = await api.call('GET', '/api/soc/email-ad/overview', { role: 'operator' });
  assert.equal(r.status, 200); assert.equal(r.body.email.state, 'unavailable'); assert.equal(r.body.health.overall.score, null);
  assert.ok(api.has('POST', '/api/soc/email-ad/brief') && api.has('POST', '/api/soc/email-ad/ask'));
});
