// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Email & AD Command ({P} = /api/soc; page ui/email-ad-command.html) - ONE overview of email and the directory, composed server-side
 * from the modules that already read them. Nothing is read from Microsoft or the directory here and nothing is changed anywhere:
 *
 *   part                 comes from                                                           what it gives
 *   email.flow           collect/m365-mailtrace.js analyse() over the trace the SIEM stores    mail in / out / internal per day, blocked,
 *                        (fallback: soc/mailstats.js stats() - Exchange on-premises / gateway) failed, external domains, outbound spikes
 *   email.dlp            deps.dlpInstance.overview() (dlp/dlp.js)                              email and sharing channel findings
 *   email.forwarding     deps.m365MailAdminInstance.view() (collect/m365-mailadmin.js)         inbox rules forwarding outside
 *   mailboxes.use        deps.m365AuditInstance.emailUse() (soc/m365-audit.js)                 types, storage + growth, quota buckets
 *   mailboxes.usage      deps.m365AuditInstance.mailUsage()   - when that module has it        internal-only senders, licensed but silent,
 *                                                                                              idle mailboxes ("being added" before)
 *   mailboxes.sharing    deps.m365AuditInstance.sharing()     - when that module has it        shared mailboxes, forwarding, delegation flags
 *   mailbox_security     deps.m365AuditInstance.mailbox(30)                                    audit findings by kind / severity / day
 *   identity.ad          deps.identity (ad/identity.js) summary() + list({privileged})         enabled / disabled / stale / never logged
 *                                                                                              on, password never expires, privileged groups
 *   identity.entra       collect/m365-security.js over deps.m365Graph                          MFA coverage, admins without MFA, risky
 *                                                                                              users, Conditional Access
 *   licences.seats       collect/m365-insights.js over deps.m365Graph                          seats bought / assigned / free, reclaimable,
 *                                                                                              renewals in 30 / 90 days, failed sign-ins %
 *   secure_score         collect/m365-security.js + deps.m365ScorePlanInstance                 value, trend, the safe-now points
 * Licence waste COST and the renewal timeline live in IT Asset Management (/api/itam/m365-licences, /api/itam/m365-renewals): the SIEM
 * has no client for it, so the page reads them itself.
 *
 * Each part runs in parallel with its OWN time limit; a part that fails, times out or is not installed becomes
 * {state:'unavailable', why} (pending:true when the feature is being added) and never fails the answer. The composed answer is
 * shared for 60 s (qmemo); the mail-flow read (up to 100 000 trace events) for 5 minutes, like the mail trace page.
 *
 * HEALTH (0-100 per area, and overall): each area starts at 100 and loses the points of fixed rules (RULES below - per unit, capped),
 * every lost point listed as a reason with its weight. Overall = the weighted mean of the areas that could be measured:
 *   identity 25 · mailbox security 20 · email 15 · Secure Score 15 · mailboxes 15 · licences 10       (AREA_W)
 * A rule whose input is not known is skipped and listed as "not measured", never counted as fine or as bad.
 *
 * ML (explainable; history from the modules, plus this module's own daily KPI snapshot emailad_daily, kept 400 days):
 *   anomalies   robust z = 0.6745 (x - median) / MAD over the days before the latest (at most 90, at least 14), MAD floored per
 *               metric; listed at |z| >= 3.5 with the value, the usual range (median +- 3.5 x 1.4826 x MAD) and z. Metrics: daily mail
 *               volume, outbound external mail, failed sign-ins %, new privileged AD members (keyed hashes of the members - no name is
 *               kept), daily growth of the total mailbox storage.
 *   forecasts   least squares on the daily values (at least 14 days, at most 120) with a 95 % prediction band, 30 days ahead: total
 *               mailbox storage, licence seats assigned (days until they reach the seats bought), Secure Score %. Per mailbox: size +
 *               its own 30-day growth -> days until its quota fills (from the M365 audit's daily sizes).
 *   movements   the health reasons now against the snapshot of yesterday and of 7 days before: what changed and by how many points.
 * Below its minimum history a forecast or anomaly says how many days it has and needs - nothing is drawn.
 *
 * AI (util/ai-guard.js: budget admit / record, redactSecrets, untrusted(), UNTRUSTED_RULE):
 *   brief   operators: a few lines over the COUNTS (no names sent) and the top 3 actions, chosen by id from candidates the code ranked
 *           from the health reasons; the link of each action comes from ACTIONS here, never from the model.
 *   ask     read-only tools over the sections, filtered by role and re-checked per call (names only through the operator tool).
 *   The AI cannot change or propose anything.
 *
 * PDPL: counts for every signed-in role; names (accounts, mailboxes) for operators and above, and every read that shows them is
 * audited. Indicators for a person to review, not proof.
 *   GET  {P}/email-ad/overview     any role   ?refresh=1 (operators: skip the 60 s cache)      names for operators (audited)
 *   POST {P}/email-ad/brief        operator   {}                                                 audited
 *   POST {P}/email-ad/ask          any role   {question}                                         audited
 * Background: guard('emailad.snapshot') takes the daily snapshot 5 minutes after a start, then every 6 hours; reschedules in finally.
 */
const path = require('node:path');
const crypto = require('node:crypto');
const { HttpError, wrap, audit, prefixOf } = require('./routeutil');
const { body } = require('../util/check');
const { guard } = require('../util/errors');
const G = require('../util/ai-guard');
const SCH = require('../util/ai-schema');
const ZYB_ORG = require('../util/brand');
const { createMemo } = require('./qmemo');

const H = 3600000, DAY = 24 * H, RIYADH = 3 * H;
const RANK = { viewer: 0, analyst: 1, operator: 2, admin: 3 };
const AREAS = ['email', 'mailboxes', 'mailbox_security', 'identity', 'licences', 'secure_score'];
const AREA_LABEL = { email: 'Email health', mailboxes: 'Mailboxes', mailbox_security: 'Mailbox security', identity: 'Identity & AD', licences: 'Licences', secure_score: 'Secure Score' };
const AREA_W = { identity: 25, mailbox_security: 20, email: 15, secure_score: 15, mailboxes: 15, licences: 10 };
const ML = { z: 3.5, anomaly_min_days: 14, anomaly_max_days: 90, forecast_min_days: 14, forecast_max_days: 120, horizon: 30, keep_days: 400 };
const LIMIT_MS = { flow: 45000, dlp: 10000, forwarding: 20000, use: 10000, usage: 60000, sharing: 30000, mailbox: 45000, ad: 10000, entra: 15000, seats: 15000, score: 15000 };
const FETCH_MAX = 100000;
const KINDS = ['non-owner-access', 'access-volume', 'permission', 'forwarding', 'inbox-rule', 'audit-off', 'purge', 'ediscovery'];

// the ONLY links the brief / the page's actions offer (the model picks an id; the code gives the page)
const ACTIONS = {
  'mfa-admins': { label: 'Register MFA for the administrators without it', page: 'm365-security.html#mfa' },
  'mfa-users': { label: 'Register MFA for the users without it', page: 'm365-security.html#mfa' },
  'risky-users': { label: 'Confirm or dismiss the users at high risk', page: 'm365-security.html#people' },
  'conditional-access': { label: 'Enforce the baseline Conditional Access policies', page: 'm365-security.html#access' },
  'secure-score': { label: 'Raise the Secure Score with the safe-now controls', page: 'm365-security.html#plan' },
  forwarding: { label: 'Check the inbox rules that forward mail outside', page: 'm365-mail-admin.html' },
  dlp: { label: 'Review the high-risk DLP findings', page: 'dlp-center.html' },
  'mail-failures': { label: 'Look at the failing deliveries', page: 'm365-mail.html' },
  'mail-spikes': { label: 'Look at the unusual outbound senders', page: 'm365-mail.html' },
  'mailbox-findings': { label: 'Review the mailbox audit findings', page: 'm365-ad-audit.html#mbx' },
  'audit-off': { label: 'Find out who turned mailbox auditing off', page: 'm365-ad-audit.html#mbx' },
  quota: { label: 'Free the mailboxes at or near their quota', page: 'm365-ad-audit.html#use' },
  'idle-licensed': { label: 'Reclaim the licences of idle mailboxes', page: 'm365-ad-audit.html#usage' },
  archive: { label: 'Enable the archive on large mailboxes', page: 'm365-mail-admin.html' },
  'ad-privileged': { label: 'Review the privileged AD accounts flagged', page: 'ad-audit.html' },
  'ad-hygiene': { label: 'Clean up stale and weak AD accounts', page: 'ad-audit.html' },
  'licence-waste': { label: 'Reclaim licences on disabled or idle accounts', page: 'm365-licences.html' },
  renewals: { label: 'Prepare the renewals due in 30 days', page: 'm365-licences.html#renewals' },
  seats: { label: 'Buy or free seats before they run out', page: 'm365-licences.html' },
};
const ACTION_IDS = Object.keys(ACTIONS);

// fixed health rules: [area, id, action, per unit, max, value(facts) -> number | null, text(v), unit]
const r1 = (x) => Math.round(x * 10) / 10;
const RULES = [
  ['email', 'forward-outside', 'forwarding', 10, 30, (f) => f.forward_outside, (v) => v + ' inbox rule(s) forward mail outside the organisation', 'rule'],
  ['email', 'dlp-high', 'dlp', 5, 20, (f) => f.dlp_high, (v) => v + ' high-risk DLP finding(s) on email or sharing', 'finding'],
  ['email', 'delivery-failures', 'mail-failures', 3, 15, (f) => (f.messages >= 100 && f.failed != null ? r1(100 * f.failed / f.messages) : null), (v) => v + ' % of messages failed to deliver', '% of messages'],
  ['email', 'outbound-spikes', 'mail-spikes', 5, 15, (f) => f.spikes, (v) => v + ' sender(s) sent far more external mail than their own usual', 'sender'],
  ['email', 'personal-webmail', 'mail-spikes', 2, 10, (f) => f.personal_senders, (v) => v + ' sender(s) mailed personal webmail', 'sender'],
  ['mailboxes', 'prohibit-send', 'quota', 5, 20, (f) => f.prohibit_send, (v) => v + ' mailbox(es) full - they can no longer send', 'mailbox'],
  ['mailboxes', 'quota-warning', 'quota', 2, 16, (f) => f.warning, (v) => v + ' mailbox(es) past the quota warning', 'mailbox'],
  ['mailboxes', 'fill-30', 'quota', 3, 15, (f) => f.fill_30, (v) => v + ' mailbox(es) forecast to fill within 30 days', 'mailbox'],
  ['mailboxes', 'idle-licensed', 'idle-licensed', 1, 15, (f) => f.inactive_licensed, (v) => v + ' licensed mailbox(es) with no activity', 'mailbox'],
  ['mailboxes', 'large-no-archive', 'archive', 2, 10, (f) => f.large_no_archive, (v) => v + ' large mailbox(es) without an archive', 'mailbox'],
  ['mailbox_security', 'critical', 'mailbox-findings', 15, 45, (f) => f.critical, (v) => v + ' critical mailbox audit finding(s)', 'finding'],
  ['mailbox_security', 'high', 'mailbox-findings', 5, 25, (f) => f.high, (v) => v + ' high mailbox audit finding(s)', 'finding'],
  ['mailbox_security', 'medium', 'mailbox-findings', 1, 10, (f) => f.medium, (v) => v + ' medium mailbox audit finding(s)', 'finding'],
  ['mailbox_security', 'audit-off', 'audit-off', 20, 20, (f) => f.audit_off, (v) => 'mailbox auditing was turned off (' + v + ' time(s))', 'event'],
  ['mailbox_security', 'delegation', 'mailbox-findings', 2, 10, (f) => f.delegation_flags, (v) => v + ' delegation / shared-mailbox flag(s)', 'flag'],
  ['identity', 'admins-no-mfa', 'mfa-admins', 10, 30, (f) => f.admins_no_mfa, (v) => v + ' administrator(s) without MFA', 'administrator'],
  ['identity', 'mfa-gap', 'mfa-users', 0.5, 25, (f) => (f.mfa_pct == null ? null : r1(100 - f.mfa_pct)), (v) => v + ' % of users without MFA', '% of users'],
  ['identity', 'risky-high', 'risky-users', 8, 24, (f) => f.risky_high, (v) => v + ' user(s) at high Entra ID risk', 'user'],
  ['identity', 'no-ca', 'conditional-access', 20, 20, (f) => (f.ca_enabled == null ? null : f.ca_enabled > 0 ? 0 : 1), () => 'no Conditional Access policy is enforced', 'tenant'],
  ['identity', 'ca-baseline', 'conditional-access', 3, 15, (f) => f.ca_baseline_missing, (v) => v + ' baseline Conditional Access protection(s) not found by name', 'policy'],
  ['identity', 'priv-pwd-never-expires', 'ad-privileged', 3, 15, (f) => f.priv_pwd_never_expires, (v) => v + ' privileged AD account(s) whose password never expires', 'account'],
  ['identity', 'dormant-privileged', 'ad-privileged', 4, 16, (f) => f.dormant_privileged, (v) => v + ' privileged AD account(s) not used for the dormant period', 'account'],
  ['identity', 'pwd-not-required', 'ad-hygiene', 2, 10, (f) => f.pwd_not_required, (v) => v + ' enabled AD account(s) that need no password', 'account'],
  ['identity', 'stale-share', 'ad-hygiene', 0.5, 10, (f) => (f.enabled ? r1(100 * (f.dormant || 0) / f.enabled) : null), (v) => v + ' % of enabled AD accounts are stale', '% of accounts'],
  ['licences', 'reclaimable', 'licence-waste', 1, 20, (f) => (f.assigned ? r1(100 * (f.reclaimable || 0) / f.assigned) : null), (v) => v + ' % of assigned seats are on disabled or 90-day-idle accounts', '% of seats'],
  ['licences', 'renew-30', 'renewals', 5, 15, (f) => f.renew_30, (v) => v + ' subscription(s) renew within 30 days', 'subscription'],
  ['licences', 'full-skus', 'seats', 5, 15, (f) => f.full_skus, (v) => v + ' paid subscription(s) with no free seat', 'subscription'],
  ['licences', 'run-out-30', 'seats', 10, 10, (f) => (f.run_out_days == null ? null : f.run_out_days <= 30 ? 1 : 0), () => 'assigned seats are forecast to reach the seats bought within 30 days', 'forecast'],
  ['secure_score', 'score-gap', 'secure-score', 1, 100, (f) => (f.pct == null ? null : r1(100 - f.pct)), (v) => 'Secure Score is ' + v + ' points below its maximum (in %)', '% point'],
  ['secure_score', 'falling', 'secure-score', 5, 10, (f) => (f.pct == null || f.per_week == null ? null : f.per_week < 0 ? r1(-f.per_week) : 0), (v) => 'Secure Score is falling ' + v + ' % a week', '% a week'],
];
const RULE_DOC = RULES.map(([area, id, action, per, max, , , unit]) => ({ area, id, action, per, max, unit }));

const s = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n || 200);
const lc = (v) => String(v == null ? '' : v).trim().toLowerCase();
const num = (v) => (v == null || v === '' || !Number.isFinite(Number(v)) ? null : Number(v));
const dayOf = (t) => new Date(t + RIYADH).toISOString().slice(0, 10);
const dayMs = (d) => Date.parse(d + 'T00:00:00Z');
const median = (a) => { if (!a.length) return null; const x = a.slice().sort((p, q) => p - q), m = x.length >> 1; return x.length % 2 ? x[m] : (x[m - 1] + x[m]) / 2; };
const clone = (o) => JSON.parse(JSON.stringify(o));
const errMsg = (e) => s(e && e.message ? e.message : e, 200);

/* ---------------------------------------------------------------- ML (pure) */
// [{day, v}] from several sources, the first source wins on a day; sorted; the last `max` days
function mergeSeries(sources, max) {
  const m = new Map();
  for (const src of sources) for (const p of src || []) { if (!p || !/^\d{4}-\d{2}-\d{2}$/.test(String(p.day)) || num(p.v) == null || m.has(p.day)) continue; m.set(p.day, { day: p.day, v: Number(p.v) }); }
  const out = [...m.values()].sort((a, b) => a.day.localeCompare(b.day));
  return max ? out.slice(-max) : out;
}
// robust z of x against the series: 0.6745 (x - median) / MAD, MAD floored (a flat history still flags a jump)
function robustZ(series, x, floor) {
  const med = median(series); if (med == null || x == null) return null;
  const mad = Math.max(median(series.map((v) => Math.abs(v - med))), floor || 0, 1e-9);
  return { z: r1(0.6745 * (x - med) / mad), median: r1(med), mad: Math.round(mad * 1000) / 1000, lo: Math.max(0, r1(med - ML.z * 1.4826 * mad)), hi: r1(med + ML.z * 1.4826 * mad) };
}
// the latest point against the days before it
function anomalyOf(metric, label, unit, series, floor) {
  const pts = (series || []).slice(-(ML.anomaly_max_days + 1));
  const base = pts.slice(0, -1), last = pts[pts.length - 1];
  const out = { metric, label, unit, days: base.length, min_days: ML.anomaly_min_days, spark: pts.slice(-30) };
  if (!last || base.length < ML.anomaly_min_days) return Object.assign(out, { state: 'insufficient', why: 'needs ' + ML.anomaly_min_days + ' days of history before the latest (' + base.length + ' so far)' });
  const z = robustZ(base.map((p) => p.v), last.v, floor);
  return Object.assign(out, { state: 'ok', day: last.day, value: r1(last.v), median: z.median, mad: z.mad, usual: [z.lo, z.hi], z: z.z, anomalous: Math.abs(z.z) >= ML.z,
    why: label + ' was ' + r1(last.v) + ' ' + unit + ' on ' + last.day + '; usually ' + z.lo + '-' + z.hi + ' (median ' + z.median + ', robust z ' + z.z + ' over ' + base.length + ' days)' });
}
// ordinary least squares on (day, value) with a 95 % prediction band, `horizon` days past the last point
function forecastOf(series, o = {}) {
  const pts = (series || []).slice(-ML.forecast_max_days), n = pts.length, min = o.min || ML.forecast_min_days;
  const out = { method: 'least squares with a 95 % prediction band', days_used: n, min_days: min, horizon: ML.horizon };
  if (n < min) return Object.assign(out, { state: 'insufficient', why: 'needs ' + min + ' days of history (' + n + ' so far)', points: pts });
  const X = pts.map((p) => dayMs(p.day) / DAY), Y = pts.map((p) => p.v), mx = X.reduce((a, b) => a + b, 0) / n, my = Y.reduce((a, b) => a + b, 0) / n;
  let sxx = 0, sxy = 0; for (let i = 0; i < n; i++) { sxx += (X[i] - mx) ** 2; sxy += (X[i] - mx) * (Y[i] - my); }
  if (!sxx) return Object.assign(out, { state: 'insufficient', why: 'every value is from the same day', points: pts });
  const b = sxy / sxx, a = my - b * mx; let sse = 0; for (let i = 0; i < n; i++) sse += (Y[i] - (a + b * X[i])) ** 2;
  const se = Math.sqrt(sse / Math.max(1, n - 2)), x0 = X[n - 1], fc = [];
  const at = (x) => { const y = a + b * x, half = 1.96 * se * Math.sqrt(1 + 1 / n + (x - mx) ** 2 / sxx); return { v: r1(y), lo: r1(o.floor0 === false ? y - half : Math.max(0, y - half)), hi: r1(Math.min(o.cap == null ? Infinity : o.cap, y + half)) }; };
  for (let k = 1; k <= ML.horizon; k++) fc.push(Object.assign({ day: dayOf((x0 + k) * DAY - RIYADH) }, at(x0 + k)));
  let until = null;
  if (o.target != null && b > 0) { const xt = (o.target - a) / b; until = Math.max(0, Math.ceil(xt - x0)); }
  if (o.target != null && Y[n - 1] >= o.target) until = 0;
  return Object.assign(out, { state: 'ok', slope_per_day: Math.round(b * 1000) / 1000, last: { day: pts[n - 1].day, v: r1(Y[n - 1]) }, fit_now: r1(a + b * x0), points: pts.slice(-90), forecast: fc,
    target: o.target == null ? undefined : o.target, days_until: o.target == null ? undefined : until });
}
// daily differences of a cumulative series (a gap of several days is spread over them)
function dailyGrowth(series) {
  const out = []; for (let i = 1; i < series.length; i++) { const gap = Math.round((dayMs(series[i].day) - dayMs(series[i - 1].day)) / DAY); if (gap >= 1 && gap <= 7) out.push({ day: series[i].day, v: r1((series[i].v - series[i - 1].v) / gap) }); }
  return out;
}

/* ---------------------------------------------------------------- health (pure) */
function healthOf(facts) {
  const areas = {};
  for (const a of AREAS) {
    const f = facts[a];
    if (!f || !f.available) { areas[a] = { label: AREA_LABEL[a], available: false, score: null, reasons: [], unknown: [], why: (f && f.why) || 'no data for this area' }; continue; }
    const reasons = [], unknown = [];
    for (const [area, id, action, per, max, val, text] of RULES) {
      if (area !== a) continue;
      const v = val(f);
      if (v == null || !Number.isFinite(v)) { unknown.push(id); continue; }
      const pts = -Math.min(max, r1(v * per));
      if (pts < 0) reasons.push({ id, action, points: pts, value: v, text: text(v) });
    }
    reasons.sort((x, y) => x.points - y.points);
    areas[a] = { label: AREA_LABEL[a], available: true, score: Math.max(0, Math.round(100 + reasons.reduce((t, r) => t + r.points, 0))), reasons, unknown };
  }
  const live = AREAS.filter((a) => areas[a].available), wsum = live.reduce((t, a) => t + AREA_W[a], 0);
  const overall = { score: wsum ? Math.round(live.reduce((t, a) => t + AREA_W[a] * areas[a].score, 0) / wsum) : null, areas_used: live, missing: AREAS.filter((a) => !areas[a].available), weights: AREA_W,
    how: 'Each area starts at 100 and loses the points of fixed rules (per unit, capped); the overall score is the weighted mean of the areas that could be measured.' };
  return { overall, areas, rules: RULE_DOC };
}
// what changed since an earlier snapshot of the health: per area the score and the reasons whose points moved
function movementsOf(health, hist, now) {
  const out = [];
  for (const [since, back] of [['yesterday', 1], ['last week', 7]]) {
    const want = dayOf(now - back * DAY); let ref = null;
    for (const h of hist) if (h.day <= want && h.health) ref = h;
    if (!ref) { out.push({ since, state: 'insufficient', why: 'no snapshot from ' + want + ' or before yet' }); continue; }
    const areas = [];
    for (const a of AREAS) {
      const cur = health.areas[a], was = ref.health[a];
      if (!cur.available || !was || was.score == null) continue;
      const prev = was.reasons || {}, now0 = Object.fromEntries(cur.reasons.map((r) => [r.id, r])), changed = [];
      for (const id of new Set(Object.keys(prev).concat(Object.keys(now0)))) {
        const p = prev[id] ? prev[id].points : 0, c = now0[id] ? now0[id].points : 0;
        if (Math.abs(c - p) >= 0.5) changed.push({ id, from: p, to: c, delta: r1(c - p), text: now0[id] ? now0[id].text : 'resolved: ' + ((prev[id] && prev[id].text) || id) });
      }
      changed.sort((x, y) => Math.abs(y.delta) - Math.abs(x.delta));
      if (cur.score !== was.score || changed.length) areas.push({ area: a, label: AREA_LABEL[a], from: was.score, to: cur.score, delta: cur.score - was.score, changed });
    }
    out.push({ since, state: 'ok', base_day: ref.day, overall_from: ref.overall, overall_to: health.overall.score, overall_delta: ref.overall == null || health.overall.score == null ? null : health.overall.score - ref.overall, areas });
  }
  return out;
}

/* ---------------------------------------------------------------- composition */
// one part with its own time limit: a failure, a timeout or a missing module becomes {state:'unavailable', why}
function part(name, ms, fn, L) {
  let timer = null;
  const limit = new Promise((resolve) => { timer = setTimeout(() => resolve({ state: 'unavailable', why: 'did not answer within ' + Math.round(ms / 1000) + ' s - try again in a minute', timeout: true }), ms); if (timer.unref) timer.unref(); });
  const run = Promise.resolve().then(fn).then((v) => (v && v.state ? v : Object.assign({ state: 'ok' }, v || {})), (e) => {
    if (!(e && (e.code === 404 || e.status === 404 || e.code === 409 || e.status === 409 || e.code === 503 || e.status === 503))) L.every('emailad-part-' + name, 600000, 'warn', 'email & AD command: a part failed', { part: name, err: errMsg(e) });
    return { state: 'unavailable', why: errMsg(e) || 'failed' };
  });
  return Promise.race([run, limit]).finally(() => clearTimeout(timer));
}
const NA = (why, pending) => ({ state: 'unavailable', why, pending: !!pending });
const HOW = {
  audit: 'Microsoft 365 & AD Audit is not running on this SIEM (it needs the SIEM state store) - run the platform update.',
  graph: 'Microsoft 365 is not connected to the SIEM: connect it in the Integration Hub (Microsoft 365) with the read-only app registration.',
  dlp: 'DLP Detection & Response is not running on this SIEM - it needs the SIEM state store; run the platform update.',
  mailadmin: 'Microsoft 365 mail administration is not running on this SIEM - connect Microsoft 365 (Integration Hub) and read Exchange Online on Microsoft 365 Email Administration.',
  ad: 'No Active Directory snapshot yet: an administrator sets the domain controller and the read-only account in Identity & Sign-in (AD settings).',
  trace: 'No mail flow in the SIEM: connect Exchange Online message trace (Integration Hub, Microsoft 365: ExchangeMessageTrace.Read.All) or send Exchange message tracking / the email gateway logs to the SIEM.',
  usage: 'Being added: the mailbox usage audit (internal-only senders, licensed but not sending, idle mailboxes) comes with the next Microsoft 365 & AD Audit update.',
  sharing: 'Being added: shared mailboxes, forwarding and delegation (the Exchange Online inventory from IT Asset Management) come with the next Microsoft 365 & AD Audit update.',
  scoreplan: 'The Secure Score improvement planner is not running on this SIEM - connect Microsoft 365 (Integration Hub).',
};

function createEmailAd({ src, state, config, log, now: nowFn, sdk } = {}) {
  const L = log || { info() {}, warn() {}, error() {}, every() {} }; if (!L.every) L.every = () => {};
  const now = nowFn || Date.now, cfg = config || {}, S = src || {};
  const daily = state ? state.collection('emailad_daily') : null;
  const memo = createMemo({ ttl: 60000, max: 4, now }), flowMemo = createMemo({ ttl: 300000, max: 4, now });
  const internal = () => ((cfg.m365 || {}).internal_domains || []).concat(ZYB_ORG.domain ? [ZYB_ORG.domain] : []).map(lc).filter((d) => /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(d));
  const key = (t) => crypto.createHmac('sha256', String(((cfg.secrets || {}).proxy_secret) || 'emailad')).update(lc(t)).digest('hex').slice(0, 16);   // privileged members: a keyed hash, never a name
  const get = (k) => { try { return typeof S[k] === 'function' ? S[k]() : S[k]; } catch (e) { L.every('emailad-src-' + k, 600000, 'warn', 'email & AD command: a source is not readable', { src: k, err: errMsg(e) }); return null; } };

  // ---- email
  async function flowPart() {
    const search = get('search'), MT = get('mailTrace'), dom = internal();
    let tr = null;
    if (search && typeof search.fetchEvents === 'function' && MT && typeof MT.analyse === 'function') {
      tr = await flowMemo.get('trace', async () => {
        const t = now(), evs = await search.fetchEvents({ q: 'src_type:m365 AND host:exchange-mailflow', from: t - 44 * DAY, to: t, limit: FETCH_MAX, order: 'desc' });
        if (!evs.length) return null;
        const r = MT.analyse(evs, t, { days: 30, internal: dom.length ? dom : undefined }); r.truncated = evs.length >= FETCH_MAX; return r;
      });
    }
    if (tr) {
      const series = tr.series.map((d) => ({ day: d.day, inbound: d.inbound, outbound: d.outbound, internal: d.internal, blocked: d.blocked, failed: d.failed }));
      while (series.length && !(series[0].inbound + series[0].outbound + series[0].internal)) series.shift();   // days before the trace started are not zeros
      return { source: 'exchange-online', source_label: 'Exchange Online message trace', series, truncated: !!tr.truncated,
        kpis: { messages: tr.kpis.messages, inbound: tr.kpis.inbound, outbound: tr.kpis.outbound, internal: tr.kpis.internal, blocked: tr.kpis.blocked, failed: tr.kpis.failed, external_domains: tr.kpis.external_domains, spikes: tr.kpis.spikes, personal_senders: tr.kpis.personal_senders },
        top_domains: (tr.external_domains || []).slice(0, 10).map((x) => ({ domain: s(x.domain, 120), messages: x.messages, senders: x.senders, personal: !!x.personal })),
        blocked_domains: (tr.blocked_domains || []).slice(0, 8).map((x) => ({ domain: s(x.domain, 120), messages: x.messages })),
        names: { spikes: (tr.spikes || []).slice(0, 20).map((x) => ({ user: s(x.user, 200), day: x.day, messages: x.messages, why: s(x.why, 300) })), personal: (tr.personal || []).slice(0, 20).map((x) => ({ user: s(x.user, 200), messages: x.messages })) } };
    }
    const ch = get('ch'), MS = get('mailStats');
    if (ch && MS && typeof MS.stats === 'function' && dom.length) {
      const r = await flowMemo.get('stats', () => MS.stats(ch, (cfg.clickhouse || {}).database || 'siem', MS.options({ range: 30, domains: dom.slice(0, 20).join(',') }, now())));
      if (r && r.source !== 'none') {
        const spam = ['spam', 'phishing', 'malware'].reduce((t, k) => t + ((r[k] && r[k].total) || 0), 0);
        return { source: r.source === 'exchange' ? 'exchange-onprem' : 'gateway', source_label: r.source === 'exchange' ? 'Exchange message tracking' : 'the email gateway (internal mail not seen)',
          series: (r.series || []).map((d) => ({ day: dayOf(d.t), inbound: d.received, outbound: d.sent, internal: d.internal, blocked: null, failed: null })),
          kpis: { messages: [r.totals.received_external, r.totals.sent_external, r.totals.internal].reduce((t, v) => t + (v || 0), 0), inbound: r.totals.received_external, outbound: r.totals.sent_external, internal: r.totals.internal, blocked: spam, failed: null, external_domains: (r.top_sent_domains || []).length, spikes: null, personal_senders: null },
          top_domains: (r.top_sent_domains || []).slice(0, 10).map((x) => ({ domain: s(x.domain, 120), messages: x.n })), blocked_domains: [], names: {} };
      }
    }
    return NA(HOW.trace);
  }
  async function dlpPart() {
    const D = get('dlp'); if (!D || typeof D.overview !== 'function') return NA(HOW.dlp);
    const v = D.overview('viewer', null), ch = (c) => { const x = (v.channels || []).find((y) => y.channel === c) || {}; return { state: s(x.state, 40) || 'not read', findings: x.findings || 0, high: x.high || 0, connect: x.connect ? s(x.connect, 400) : null }; };
    if (!v.at) return NA('DLP has not read any channel yet - connect Outbound email and OneDrive / SharePoint sharing on DLP Detection & Response.');
    return { at: v.at, email: ch('email'), sharing: ch('sharing'), proposals_waiting: (v.kpis || {}).proposals_waiting || 0 };
  }
  async function forwardingPart() {
    const MA = get('mailAdmin'); if (!MA || typeof MA.view !== 'function') return NA(HOW.mailadmin);
    const v = await MA.view('analyst');
    if (!v.at) return NA(v.connected === false ? HOW.graph : 'Exchange Online has not been read yet on Microsoft 365 Email Administration (Read now).');
    const rules = (v.rules || []).filter((r) => r.enabled && (r.flags || []).includes('external-forward'));
    return { at: v.at, inbox_rules: (v.kpis || {}).forwarding || 0, risky_rules: (v.kpis || {}).risky_rules || 0, rules_scanned: (v.kpis || {}).rules_scanned || 0, mail_score: v.score == null ? null : v.score, service: v.health ? s(v.health.status, 60) : null,
      names: { rules: rules.slice(0, 30).map((r) => ({ mailbox: s(r.upn, 200), name: s(r.name, 200), rule: s(r.rule, 160), to: (r.external || []).map((x) => s(x, 200)).slice(0, 5) })) } };
  }
  // ---- mailboxes
  async function usePart() {
    const A = get('audit'); if (!A || typeof A.emailUse !== 'function') return NA(HOW.audit);
    const v = A.emailUse('admin', 30);
    if (v.state !== 'ok') return NA(s(v.note, 600) || 'the mailbox usage report has not been read yet');
    const rows = v.mailboxes || [], types = new Map(); for (const m of rows) { const t = s(m.type, 40) || 'unknown'; types.set(t, (types.get(t) || 0) + 1); }
    if (!rows.length && v.kpis) { if (v.kpis.user) types.set('User', v.kpis.user); if (v.kpis.shared) types.set('Shared', v.kpis.shared); }
    // per mailbox: days until its quota fills from its own 30-day growth (needs 30 days of daily sizes in the M365 audit)
    const grow = rows.filter((m) => m.growth30_mb != null), fills = [];
    for (const m of grow) { if (!(m.growth30_mb > 0) || !m.quota_mb || m.size_mb == null) continue; const d = Math.max(0, Math.round((m.quota_mb - m.size_mb) / (m.growth30_mb / 30))); fills.push({ upn: s(m.upn, 200), name: s(m.name, 200), used_pct: m.used_pct, days_to_full: d }); }
    fills.sort((a, b) => a.days_to_full - b.days_to_full);
    const fill = grow.length ? { state: 'ok', method: 'each mailbox: (quota - size) / its own growth over the last 30 days', mailboxes_measured: grow.length, fill_30: fills.filter((x) => x.days_to_full <= 30).length, fill_90: fills.filter((x) => x.days_to_full <= 90).length, soonest_days: fills.length ? fills[0].days_to_full : null }
      : { state: 'insufficient', min_days: 30, why: 'needs 30 days of daily mailbox sizes (Microsoft 365 & AD Audit keeps them from its first read)' };
    return { at: v.at, concealed: !!v.concealed, kpis: { mailboxes: v.kpis.mailboxes, user: v.kpis.user, shared: v.kpis.shared, storage_gb: v.kpis.storage_gb, near_quota: v.kpis.near_quota, warning: v.kpis.warning, prohibit_send: v.kpis.prohibit_send, inactive: v.kpis.inactive, inactive_licensed: v.kpis.inactive_licensed, archive: v.kpis.archive, large_no_archive: v.kpis.large_no_archive },
      by_type: [...types.entries()].map(([type, n]) => ({ type, n })).sort((a, b) => b.n - a.n), quota_buckets: v.quota_buckets || [], storage_trend: (v.trend || []).map((x) => ({ day: x.day, v: x.total_gb })), fill,
      names: v.concealed ? {} : { fill_soon: fills.filter((x) => x.days_to_full <= 90).slice(0, 25), near_quota: rows.filter((m) => ['warning', 'prohibit-send'].includes(m.quota_state)).slice(0, 25).map((m) => ({ upn: s(m.upn, 200), name: s(m.name, 200), used_pct: m.used_pct, state: m.quota_state })) } };
  }
  const numericKpis = (k) => Object.fromEntries(Object.entries(k || {}).filter(([, v]) => typeof v === 'number' || (v && typeof v === 'object' && !Array.isArray(v) && Object.values(v).every((x) => typeof x === 'number'))).slice(0, 30));
  async function usagePart() {
    const A = get('audit'); if (!A) return NA(HOW.audit); if (typeof A.mailUsage !== 'function') return NA(HOW.usage, true);
    const v = await A.mailUsage('admin', 90), rows = (x) => (x && Array.isArray(x.rows) ? x.rows : []);
    const pick = (L) => L.slice(0, 25).map((x) => ({ upn: s(x.upn, 200), name: s(x.name, 200), why: s(x.reason || x.why, 300), days_idle: x.days_idle == null ? undefined : x.days_idle, sent: x.sent == null ? undefined : x.sent }));
    return { window: v.window || 90, kpis: numericKpis(v.kpis), states: { internal_only: s((v.internal_only || {}).state, 40), licensed_silent: s((v.licensed_silent || {}).state, 40), idle: s((v.idle || {}).state, 40) },
      notes: [v.internal_only, v.licensed_silent, v.idle].map((x) => (x && x.note ? s(x.note, 400) : null)).filter(Boolean).slice(0, 3),
      names: { internal_only: pick(rows(v.internal_only)), licensed_silent: pick(rows(v.licensed_silent)), idle: pick(rows(v.idle)) } };
  }
  async function sharingPart() {
    const A = get('audit'); if (!A) return NA(HOW.audit); if (typeof A.sharing !== 'function') return NA(HOW.sharing, true);
    const v = await A.sharing('admin');
    if (v.state !== 'ok') return NA(s(v.how || v.note, 600) || 'the Exchange Online inventory has not arrived yet', false);
    const L = (k) => (Array.isArray(v[k]) ? v[k] : []), flagged = (x) => (x.flags && x.flags.length) || ['critical', 'high'].includes(x.severity);
    return { at: v.at || null, kpis: numericKpis(v.kpis), mailboxes: num(v.mailboxes),
      counts: { shared_flagged: L('shared').filter(flagged).length, forwarding: L('forwarding').length, forwarding_external: L('forwarding').filter((x) => x.external).length, delegation_flagged: L('delegation').filter(flagged).length },
      names: { forwarding: L('forwarding').filter((x) => x.external).slice(0, 25).map((x) => ({ mailbox: s(x.mailbox, 200), to: s(x.target, 200), how: s(x.how, 60) })), delegation: L('delegation').filter(flagged).slice(0, 25).map((x) => ({ mailbox: s(x.mailbox, 200), user: s(x.user, 200), right: s(x.right, 40), severity: s(x.severity, 12) })) } };
  }
  // ---- mailbox security: findings by kind / severity, and a heat strip kind x day (the day of each finding's latest event)
  async function mailboxPart() {
    const A = get('audit'); if (!A || typeof A.mailbox !== 'function') return NA(HOW.audit);
    const r = await A.mailbox(30);
    if (r.empty && !(r.findings || []).length) return NA(s(r.empty, 600));
    const t = now(), days = []; for (let i = 29; i >= 0; i--) days.push(dayOf(t - i * DAY));
    const cells = KINDS.map(() => days.map(() => 0));
    for (const f of r.findings || []) { const k = KINDS.indexOf(f.kind), d = days.indexOf(dayOf(f.last)); if (k >= 0 && d >= 0) cells[k][d]++; }
    const sevOrder = { critical: 4, high: 3, medium: 2, low: 1 };
    return { days: 30, by_kind: r.by_kind || {}, by_severity: r.by_severity || {}, total: (r.findings || []).length, truncated: !!r.truncated, heat: { kinds: KINDS, days, cells },
      names: { findings: (r.findings || []).slice().sort((a, b) => (sevOrder[b.severity] || 0) - (sevOrder[a.severity] || 0) || b.last - a.last).slice(0, 20)
        .map((f) => ({ kind: f.kind, severity: f.severity, actor: s(f.actor, 200), mailbox: s(f.mailbox, 200), count: f.count, last: new Date(f.last).toISOString(), why: s((f.reasons || [])[0], 300) })) } };
  }
  // ---- identity
  async function adPart() {
    const I = get('identity'); if (!I || typeof I.size !== 'function' || !I.size()) return NA(HOW.ad);
    const x = I.summary(), c = x.counts || {};
    const priv = typeof I.list === 'function' ? I.list({ privileged: 'true', limit: 1000 }).items : [];
    const flagged = priv.filter((u) => !u.disabled && (u.pwd_never_expires || u.dormant || u.pwd_not_required));
    return { synced: x.synced, dormant_days: x.dormant_days,
      counts: { users: c.users, enabled: c.enabled, disabled: c.disabled, stale: c.dormant, never_logon: c.never_logon, pwd_never_expires: c.pwd_never_expires, pwd_not_required: c.pwd_not_required, privileged: c.privileged, privileged_enabled: c.privileged_enabled, dormant_privileged: c.dormant_privileged, privileged_pwd_never_expires: c.privileged_pwd_never_expires, service_accounts: c.service_accounts },
      privileged_groups: (x.privileged_groups || []).map((g) => ({ name: s(g.name, 120), members: g.members, nested: g.nested_members })).sort((a, b) => b.members - a.members).slice(0, 15),
      priv_keys: priv.filter((u) => !u.disabled).map((u) => key(u.sam || u.upn)),
      names: { privileged_flagged: flagged.slice(0, 30).map((u) => ({ account: s(u.sam, 120), name: s(u.name, 200), flags: ['pwd_never_expires', 'dormant', 'pwd_not_required'].filter((k) => u[k]) })) } };
  }
  let secRun = null;   // one Microsoft 365 security analysis per composition (identity and Secure Score share it)
  const secOnce = () => secRun || (secRun = Promise.resolve().then(() => { const M = get('security'); if (!M || typeof M.compute !== 'function') return null; return M.compute(); }));
  async function entraPart() {
    const a = await secOnce(); if (!a) return NA(HOW.graph); if (!a.configured) return NA(s(a.note, 400) || HOW.graph);
    if (!a.mfa && !a.risky && !a.access) return NA('Graph gave no MFA, risk or Conditional Access data - grant ' + (a.coverage || []).filter((c) => !c.ok && /mfa|risky|conditional/i.test(c.key)).map((c) => c.perm).join(' · '));
    return { updated: a.updated,
      mfa: a.mfa ? { users: a.mfa.users, registered: a.mfa.registered, pct: a.mfa.pct, not_registered: a.mfa.not_registered, admins_no_mfa: a.mfa.admins.length } : null,
      risky: a.risky ? { total: a.risky.total, high: a.risky.high, medium: a.risky.medium, low: a.risky.low } : null,
      ca: a.access ? { total: a.access.total, enabled: a.access.enabled, report_only: a.access.report_only, disabled: a.access.disabled, baseline_missing: a.access.baseline.filter((b) => !b.found).length, baseline: a.access.baseline.map((b) => ({ label: b.label, found: !!b.found, report_only: !!b.report_only })) } : null,
      names: { admins_no_mfa: a.mfa ? a.mfa.admins.slice(0, 30).map((u) => ({ upn: s(u.upn, 200), name: s(u.name, 200) })) : [], risky: (a.people || []).filter((p) => p.level === 'high').slice(0, 30).map((p) => ({ upn: s(p.upn, 200), name: s(p.name, 200), score: p.score })) } };
  }
  // ---- licences (seats from Graph through the insights analysis; cost and the renewal timeline are read by the page from ITAM)
  async function seatsPart() {
    const M = get('insights'); if (!M || typeof M.compute !== 'function') return NA(HOW.graph);
    const a = M.compute(); if (!a.configured) return NA(HOW.graph);
    if (!(a.licences || []).length) return NA('Graph gave no subscriptions - grant Organization.Read.All (or LicenseManagement.Read.All) to the SIEM app.');
    const L = a.licences, sum = (k) => L.reduce((t, l) => t + (l[k] || 0), 0), inn = (d) => L.filter((l) => l.days != null && l.days >= 0 && l.days <= d).length;
    return { updated: a.updated, totals: { bought: sum('total'), assigned: sum('consumed'), free: sum('free'), reclaimable: sum('reclaimable') }, renew_30: inn(30), renew_90: inn(90), full_skus: L.filter((l) => l.total > 0 && l.free <= 0).length,
      skus: L.slice().sort((x, y) => y.total - x.total).slice(0, 12).map((l) => ({ sku: s(l.sku, 80), total: l.total, consumed: l.consumed, free: l.free, reclaimable: l.reclaimable, renews: l.renews || null, days: l.days, days_to_full: l.forecast && l.forecast.days_to_full != null ? l.forecast.days_to_full : null })),
      seat_trend: (a.trend || []).map((h) => ({ day: h.day, v: h.seats_used })), failed_trend: (a.trend || []).map((h) => ({ day: h.day, v: h.failed_pct })), failed_pct: a.kpis ? a.kpis.failed_signins_pct : null };
  }
  async function scorePart() {
    const a = await secOnce(); if (!a) return NA(HOW.graph); if (!a.configured || !a.score) return NA(a.configured ? 'Secure Score was not read: grant SecurityEvents.Read.All (Application) to the SIEM app.' : HOW.graph);
    let plan = { state: 'unavailable', why: HOW.scoreplan };
    const P = get('scorePlan');
    if (P && typeof P.compute === 'function') { try { const p = P.compute(); if (p && p.kpis && p.projection) plan = { state: 'ok', points_safe: p.kpis.points_safe, safe_controls: p.kpis.safe, points_pilot: p.kpis.points_pilot, after_safe: p.projection.after_safe || null }; else plan = { state: 'unavailable', why: s(p && p.note, 300) || 'the plan needs the Secure Score improvement actions (SecurityEvents.Read.All)' }; }
      catch (e) { L.every('emailad-plan', 600000, 'warn', 'email & AD command: the Secure Score plan is not readable', { err: errMsg(e) }); plan = { state: 'unavailable', why: errMsg(e) }; } }
    return { current: a.score.current, max: a.score.max, pct: a.score.pct, per_week: a.score.trend ? a.score.trend.per_week : null, history: (a.history || []).map((h) => ({ day: h.day, v: h.score_pct })), plan };
  }

  // ---- the daily snapshot of this module's own KPIs (400 days)
  function history() { return daily ? daily.all().sort((a, b) => a.day.localeCompare(b.day)) : []; }
  function snapshot(o, health) {
    if (!daily) return;
    const t = now(), id = dayOf(t), cur = daily.get(id);
    if (cur && cur.at > t - H) return;
    const hist = history().filter((h) => h.day < id), prev = hist.length ? hist[hist.length - 1] : null;
    const rec = { id, day: id, at: t, overall: health.overall.score, health: Object.fromEntries(AREAS.filter((a) => health.areas[a].available).map((a) => [a, { score: health.areas[a].score, reasons: Object.fromEntries(health.areas[a].reasons.map((r) => [r.id, { points: r.points, text: r.text }])) }])) };
    const fl = o.email.flow; if (fl.state === 'ok' && fl.series.length) { const d = fl.series[fl.series.length - 1]; rec.mail = { total: d.inbound + d.outbound + (d.internal || 0), outbound: d.outbound }; }
    const ad = o.identity.ad; if (ad.state === 'ok') { rec.priv = ad.priv_keys; if (prev && Array.isArray(prev.priv)) { const was = new Set(prev.priv); rec.priv_new = ad.priv_keys.filter((k) => !was.has(k)).length; } }
    const use = o.mailboxes.use; if (use.state === 'ok' && use.kpis.storage_gb != null) rec.storage_gb = use.kpis.storage_gb;
    const st = o.licences.seats; if (st.state === 'ok') { rec.seats_used = st.totals.assigned; rec.seats_total = st.totals.bought; if (st.failed_pct != null) rec.failed_pct = st.failed_pct; }
    const sc = o.secure_score.score; if (sc.state === 'ok' && sc.pct != null) rec.score_pct = sc.pct;
    try { daily.put(rec); const keep = dayOf(t - ML.keep_days * DAY); for (const h of daily.all()) if (h.day < keep) daily.remove(h.id); }
    catch (e) { L.every('emailad-snap', 3600000, 'warn', 'email & AD command: the daily snapshot was not saved', { err: errMsg(e) }); }
  }
  function mlOf(o, hist) {
    const own = (k) => hist.filter((h) => num(h[k]) != null).map((h) => ({ day: h.day, v: h[k] }));
    const ownMail = (k) => hist.filter((h) => h.mail && num(h.mail[k]) != null).map((h) => ({ day: h.day, v: h.mail[k] }));
    const fl = o.email.flow, series = fl.state === 'ok' ? fl.series : [];
    const mail = mergeSeries([series.map((d) => ({ day: d.day, v: d.inbound + d.outbound + (d.internal || 0) })), ownMail('total')]);
    const out = mergeSeries([series.map((d) => ({ day: d.day, v: d.outbound })), ownMail('outbound')]);
    const failed = mergeSeries([own('failed_pct'), o.licences.seats.state === 'ok' ? o.licences.seats.failed_trend : []]);
    const privNew = own('priv_new');
    const storage = mergeSeries([o.mailboxes.use.state === 'ok' ? o.mailboxes.use.storage_trend : [], own('storage_gb')]);
    const anomalies = [
      anomalyOf('mail_volume', 'Daily mail volume', 'messages', mail, 1),
      anomalyOf('outbound_external', 'Outbound external mail', 'messages', out, 1),
      anomalyOf('failed_signins', 'Failed sign-ins', '%', failed, 0.5),
      anomalyOf('new_privileged', 'New privileged AD members', 'accounts', privNew, 0.5),
      anomalyOf('storage_growth', 'Mailbox storage growth', 'GB a day', dailyGrowth(storage), 0.1),
    ];
    const seats = o.licences.seats, seatSeries = mergeSeries([seats.state === 'ok' ? seats.seat_trend : [], own('seats_used')]);
    const score = mergeSeries([o.secure_score.score.state === 'ok' ? o.secure_score.score.history : [], own('score_pct')]);
    const forecasts = {
      storage: Object.assign({ label: 'Total mailbox storage (GB)' }, forecastOf(storage)),
      licences: Object.assign({ label: 'Licence seats assigned' }, forecastOf(seatSeries, seats.state === 'ok' ? { target: seats.totals.bought } : {})),
      secure_score: Object.assign({ label: 'Secure Score %' }, forecastOf(score, { cap: 100 })),
      mailbox_fill: o.mailboxes.use.state === 'ok' ? o.mailboxes.use.fill : { state: 'unavailable', why: o.mailboxes.use.why },
    };
    return { z_threshold: ML.z, min_days: { anomaly: ML.anomaly_min_days, forecast: ML.forecast_min_days }, own_history_days: hist.length,
      anomalies: anomalies.filter((a) => a.state === 'ok' && a.anomalous), watched: anomalies.map((a) => ({ metric: a.metric, label: a.label, state: a.state, days: a.days, z: a.z == null ? null : a.z, value: a.value == null ? null : a.value, usual: a.usual || null, why: a.why, spark: a.spark })), forecasts };
  }
  function factsOf(o, ml) {
    const fl = o.email.flow, dl = o.email.dlp, fw = o.email.forwarding, sh = o.mailboxes.sharing, use = o.mailboxes.use, mb = o.mailbox_security.audit, ad = o.identity.ad, en = o.identity.entra, st = o.licences.seats, sc = o.secure_score.score;
    const ok = (p) => p && p.state === 'ok', why = (...P) => P.filter((p) => p && p.state !== 'ok').map((p) => p.why).filter(Boolean).join(' ');
    const fwd = ok(fw) || (ok(sh) && sh.counts) ? (ok(fw) ? fw.inbox_rules : 0) + (ok(sh) ? sh.counts.forwarding_external : 0) : null;
    const lf = ml.forecasts.licences;
    return {
      email: { available: ok(fl) || ok(dl) || ok(fw), why: why(fl, dl, fw), messages: ok(fl) ? fl.kpis.messages : null, failed: ok(fl) ? fl.kpis.failed : null, spikes: ok(fl) ? fl.kpis.spikes : null, personal_senders: ok(fl) ? fl.kpis.personal_senders : null,
        dlp_high: ok(dl) ? dl.email.high + dl.sharing.high : null, forward_outside: fwd },
      mailboxes: { available: ok(use), why: why(use), prohibit_send: ok(use) ? use.kpis.prohibit_send : null, warning: ok(use) ? use.kpis.warning : null, inactive_licensed: ok(use) ? use.kpis.inactive_licensed : null,
        large_no_archive: ok(use) ? use.kpis.large_no_archive : null, fill_30: ok(use) && use.fill.state === 'ok' ? use.fill.fill_30 : null },
      mailbox_security: { available: ok(mb), why: why(mb), critical: ok(mb) ? mb.by_severity.critical || 0 : null, high: ok(mb) ? mb.by_severity.high || 0 : null, medium: ok(mb) ? mb.by_severity.medium || 0 : null,
        audit_off: ok(mb) ? mb.by_kind['audit-off'] || 0 : null, delegation_flags: ok(sh) ? sh.counts.delegation_flagged + sh.counts.shared_flagged : null },
      identity: { available: ok(ad) || ok(en), why: why(ad, en), admins_no_mfa: ok(en) && en.mfa ? en.mfa.admins_no_mfa : null, mfa_pct: ok(en) && en.mfa ? en.mfa.pct : null, risky_high: ok(en) && en.risky ? en.risky.high : null,
        ca_enabled: ok(en) && en.ca ? en.ca.enabled : null, ca_baseline_missing: ok(en) && en.ca ? en.ca.baseline_missing : null,
        priv_pwd_never_expires: ok(ad) ? ad.counts.privileged_pwd_never_expires : null, dormant_privileged: ok(ad) ? ad.counts.dormant_privileged : null, pwd_not_required: ok(ad) ? ad.counts.pwd_not_required : null,
        dormant: ok(ad) ? ad.counts.stale : null, enabled: ok(ad) ? ad.counts.enabled : null },
      licences: { available: ok(st), why: why(st), assigned: ok(st) ? st.totals.assigned : null, reclaimable: ok(st) ? st.totals.reclaimable : null, renew_30: ok(st) ? st.renew_30 : null, full_skus: ok(st) ? st.full_skus : null,
        run_out_days: lf.state === 'ok' && lf.days_until != null ? lf.days_until : lf.state === 'ok' ? Infinity : null },
      secure_score: { available: ok(sc), why: why(sc), pct: ok(sc) ? sc.pct : null, per_week: ok(sc) ? sc.per_week : null },
    };
  }
  function group(parts) { const any = Object.values(parts).some((p) => p.state === 'ok'); return Object.assign({ state: any ? 'ok' : 'unavailable', why: any ? null : Object.values(parts).map((p) => p.why).filter(Boolean)[0] || 'not available' }, parts); }

  async function build() {
    secRun = null;
    const t0 = now(), P = (n, fn) => part(n, LIMIT_MS[n], fn, L);
    const [flow, dlp, forwarding, use, usage, sharing, mailbox, ad, entra, seats, score] = await Promise.all([
      P('flow', flowPart), P('dlp', dlpPart), P('forwarding', forwardingPart), P('use', usePart), P('usage', usagePart), P('sharing', sharingPart), P('mailbox', mailboxPart), P('ad', adPart), P('entra', entraPart), P('seats', seatsPart), P('score', scorePart)]);
    const o = {
      email: group({ flow, dlp, forwarding }), mailboxes: group({ use, usage, sharing }), mailbox_security: group({ audit: mailbox, delegation: sharing.state === 'ok' ? { state: 'ok', counts: sharing.counts, kpis: sharing.kpis } : sharing }),
      identity: group({ ad, entra }), licences: group({ seats }), secure_score: group({ score }),
    };
    const hist = history(), ml = mlOf(o, hist), health = healthOf(factsOf(o, ml));
    snapshot(o, health);
    const actions = []; const seen = new Set();
    for (const a of AREAS) for (const r of health.areas[a].reasons) actions.push(Object.assign({ area: a }, r));
    actions.sort((x, y) => x.points - y.points);
    const ranked = actions.filter((r) => !seen.has(r.action) && seen.add(r.action)).slice(0, 8).map((r) => ({ id: r.action, label: ACTIONS[r.action].label, page: ACTIONS[r.action].page, area: r.area, points: r.points, why: r.text }));
    return Object.assign({ generated_at: new Date(now()).toISOString(), took_ms: now() - t0, cache_s: 60 }, o, { health, ml, movements: movementsOf(health, history(), now()), actions: ranked,
      itam: { licences: '/api/itam/m365-licences', renewals: '/api/itam/m365-renewals', note: 'Licence waste cost and the renewal timeline are read by the page from IT Asset Management.' },
      note: 'Indicators for a person to review, not proof. Read-only: every action opens the page that does it. Counts for every role; names for operators and above (PDPL), every view of them recorded.' });
  }
  async function compute(refresh) { if (refresh) memo.clear(); return memo.get('all', build); }

  // a viewer's copy: every `names` block (and the privileged keys) removed
  function strip(x) {
    if (Array.isArray(x)) return x.map(strip);
    if (!x || typeof x !== 'object') return x;
    const o = {}; for (const [k, v] of Object.entries(x)) { if (k === 'names' || k === 'priv_keys') continue; o[k] = strip(v); }
    return o;
  }
  function countNames(x) { let n = 0; (function walk(v, inNames) { if (Array.isArray(v)) { if (inNames) n += v.length; else v.forEach((y) => walk(y, false)); } else if (v && typeof v === 'object') for (const [k, y] of Object.entries(v)) walk(y, k === 'names' || inNames); })(x, false); return n; }
  async function view(role, o = {}) {
    const r = clone(await compute(o.refresh)), named = (RANK[lc(role)] || 0) >= RANK.operator;
    const out = named ? (function dropKeys(x) { if (Array.isArray(x)) return x.map(dropKeys); if (!x || typeof x !== 'object') return x; const y = {}; for (const [k, v] of Object.entries(x)) if (k !== 'priv_keys') y[k] = dropKeys(v); return y; })(r) : strip(r);
    out.named = named; out.role = lc(role) || 'viewer'; out.names_shown = named ? countNames(out) : 0; out.ai = aiStatus();
    if (!named) out.names_note = 'Names (accounts and mailboxes) are shown to operators and above (PDPL).';
    return out;
  }

  // ---- AI: brief + ask (read-only), every call through util/ai-guard.js
  const aicfg = (cfg.netops && cfg.netops.ai) || {}; let Ctor = null, loadError = '';
  function loadSdk() { if (sdk) return sdk; if (Ctor) return Ctor; for (const p of ['@anthropic-ai/sdk', aicfg.sdk_path || '/opt/sentra-siem/vendor/node_modules/@anthropic-ai/sdk', path.join(__dirname, '..', '..', 'vendor', 'node_modules', '@anthropic-ai', 'sdk'), path.join(__dirname, '..', 'util', 'ai-sdk-shim.js')]) { try { const m = require(p); Ctor = require('../util/ai-backend').wrap(m.Anthropic || m.default || m); return Ctor; } catch (e) { loadError = e.code === 'MODULE_NOT_FOUND' ? 'Anthropic SDK not installed' : errMsg(e); } } return null; }
  const apiKey = () => ((cfg.secrets || {}).netops && cfg.secrets.netops.anthropic_api_key) || process.env.ANTHROPIC_API_KEY || '';
  function aiStatus() {
    if (aicfg.enabled === false || (cfg.email_ad || {}).ai === false) return { enabled: false, reason: 'AI switched off in config' };
    if (!loadSdk()) return { enabled: false, reason: loadError || 'Anthropic SDK not installed' };
    if (!apiKey()) return { enabled: false, reason: 'no Anthropic API key (secrets.json netops.anthropic_api_key)' };
    return { enabled: true, model: aicfg.model || 'claude-opus-5-5' };
  }
  const SO = (p, req) => ({ type: 'object', properties: p, required: req || [], additionalProperties: false });
  const SECTIONS = ['email', 'mailboxes', 'mailbox_security', 'identity', 'licences', 'secure_score'];
  const NAMED = ['forwarding_rules', 'outbound_spikes', 'personal_webmail', 'mailboxes_near_quota', 'mailboxes_filling', 'idle_mailboxes', 'internal_only_senders', 'licensed_silent', 'mailbox_findings', 'admins_without_mfa', 'risky_users', 'privileged_flagged'];
  const TOOLS = [
    { name: 'health', min: 'viewer', description: 'The overall and per-area health scores (0-100) with every reason and its points, and what moved since yesterday / last week.', input_schema: SO({}) },
    { name: 'section', min: 'viewer', description: 'The counts of one section: email (mail flow, DLP, forwarding), mailboxes, mailbox_security, identity (AD + Entra ID), licences, secure_score. No names.', input_schema: SO({ name: { type: 'string', enum: SECTIONS } }, ['name']) },
    { name: 'ml', min: 'viewer', description: 'Anomalies (robust z, |z| >= 3.5) and forecasts (least squares with a band) with the days of history each uses.', input_schema: SO({}) },
    { name: 'names', min: 'operator', description: 'One list of accounts / mailboxes behind the counts (operators only): ' + NAMED.join(', ') + '.', input_schema: SO({ list: { type: 'string', enum: NAMED } }, ['list']) },
  ];
  SCH.assertSchemas(TOOLS, 'email & AD ai');
  const toolsFor = (role) => TOOLS.filter((x) => (RANK[lc(role)] || 0) >= RANK[x.min]).map(({ min, ...t }) => t);
  function namedList(r, list) {
    const n = (sec, p, k) => ((((r[sec] || {})[p] || {}).names || {})[k]) || [];
    return { forwarding_rules: n('email', 'forwarding', 'rules').concat(n('mailboxes', 'sharing', 'forwarding')), outbound_spikes: n('email', 'flow', 'spikes'), personal_webmail: n('email', 'flow', 'personal'),
      mailboxes_near_quota: n('mailboxes', 'use', 'near_quota'), mailboxes_filling: n('mailboxes', 'use', 'fill_soon'), idle_mailboxes: n('mailboxes', 'usage', 'idle'), internal_only_senders: n('mailboxes', 'usage', 'internal_only'),
      licensed_silent: n('mailboxes', 'usage', 'licensed_silent'), mailbox_findings: n('mailbox_security', 'audit', 'findings'), admins_without_mfa: n('identity', 'entra', 'admins_no_mfa'), risky_users: n('identity', 'entra', 'risky'),
      privileged_flagged: n('identity', 'ad', 'privileged_flagged') }[list] || [];
  }
  const SYSTEM = 'You answer questions about ' + ZYB_ORG.short + "'s email and Active Directory / Entra ID from the Email & AD Command overview: mail flow, DLP on email and sharing, forwarding, mailboxes, the mailbox audit, AD accounts, MFA, risky users, Conditional Access, licences and Secure Score, with health scores, anomalies and forecasts. "
    + 'Base every statement on tool results; never invent people, mailboxes, licences or figures. Findings are indicators for a person to review, not proof. '
    + 'You are read-only: you cannot change, approve or propose anything, and you never give a password or a way around auditing or two-factor sign-in. Name the platform page to use in words; do not write links. Reply in the language of the question (Arabic or English).';
  function client() { const Anthropic = loadSdk(); return new Anthropic({ apiKey: apiKey(), timeout: 180000, maxRetries: 2 }); }
  const budgetOf = () => G.sharedBudget({ log: L, limits: () => cfg.ai_limits || {} });

  async function brief(who) {
    const role = lc(who.role); if ((RANK[role] || 0) < RANK.operator) throw new HttpError(403, 'the AI brief is for operators and above');
    const st = aiStatus(); if (!st.enabled) throw new HttpError(503, st.reason);
    const r = strip(clone(await compute()));   // counts only reach the model: no name is needed for a brief (PDPL)
    const cands = (r.actions || []).filter((a) => ACTIONS[a.id]);
    const facts = { health: { overall: r.health.overall.score, areas: Object.fromEntries(AREAS.map((a) => [a, { score: r.health.areas[a].score, reasons: r.health.areas[a].reasons.map((x) => x.text + ' (' + x.points + ')'), unavailable: r.health.areas[a].available ? undefined : r.health.areas[a].why }])) },
      anomalies: r.ml.anomalies.map((a) => a.why), movements: r.movements, candidates: cands.map((a) => ({ id: a.id, why: a.why, points: a.points })) };
    const text = G.redactSecrets(JSON.stringify(facts)).slice(0, 60000), flags = G.injectionSignals(text), budget = budgetOf();
    budget.admit(who.user || 'system', 'email-ad.brief', text.length);
    const ids = cands.map((a) => a.id), tool = { name: 'submit_brief', description: 'Submit the brief: a few plain sentences and up to 3 actions chosen by id from the candidates.', input_schema: SO({ summary: { type: 'string', maxLength: 1200 }, actions: { type: 'array', maxItems: 3, items: { type: 'string', enum: ids.length ? ids : ['none'] } } }, ['summary']) };
    SCH.assertSchemas([tool], 'email & AD brief');
    const usage = { input_tokens: 0, output_tokens: 0 }; let resp = null;
    try {
      resp = await client().messages.create({ model: st.model, max_tokens: 1500, system: 'You write a short brief (3-5 sentences) for the IT operations team about email and identity health, then choose the 3 most important actions from the candidate list by id. Call submit_brief once. Do not write links or addresses.\n\n' + G.UNTRUSTED_RULE,
        tools: [tool], tool_choice: { type: 'tool', name: 'submit_brief' }, messages: [{ role: 'user', content: 'The overview (counts only):\n' + G.untrusted('email-ad-overview', text) }] });
      for (const k of Object.keys(usage)) usage[k] += (resp.usage && resp.usage[k]) || 0;
    } finally { budget.record(who.user || 'system', 'email-ad.brief', usage, [...new Set(flags)]); }
    const u = (resp && resp.content || []).find((x) => x.type === 'tool_use' && x.name === 'submit_brief'), inp = u && u.input && typeof u.input === 'object' ? u.input : null;
    const bad = inp ? SCH.checkInput(tool.input_schema, inp) : 'no brief returned';
    const summary = !bad ? s(inp.summary, 1200) : s(((resp && resp.content) || []).filter((x) => x.type === 'text').map((x) => x.text).join(' '), 1200);
    // the actions: ids the code ranked, in the model's order; filled from the code's own ranking; links from ACTIONS only
    const picked = !bad ? [...new Set((inp.actions || []).filter((id) => ids.includes(id)))] : [];
    const chosen = picked.concat(ids.filter((id) => !picked.includes(id))).slice(0, 3).map((id) => { const c = cands.find((a) => a.id === id); return { id, label: ACTIONS[id].label, page: ACTIONS[id].page, why: c.why, by: picked.includes(id) ? 'ai' : 'ranking' }; });
    if (u) flags.push(...G.injectionSignals(JSON.stringify(u.input || {})));
    return { summary: summary || 'The AI gave no summary; the actions below are ranked by the health score.', actions: chosen, model: st.model, generated_at: new Date(now()).toISOString(), invalid: bad || null, injection_signals: [...new Set(flags)] };
  }

  async function ask(b0, who) {
    const b = body(b0).str('question', { required: true, min: 3, max: 2000 }).done(), role = lc(who.role);
    const st = aiStatus(); if (!st.enabled) throw new HttpError(503, st.reason);
    const budget = budgetOf(), flags = G.injectionSignals(b.question);
    budget.admit(who.user || 'system', 'email-ad.ask', b.question.length);
    const tools = toolsFor(role), usage = { input_tokens: 0, output_tokens: 0 }, used = [], cl = client();
    const messages = [{ role: 'user', content: G.redactSecrets(b.question) }]; let final = null;
    const run = async (u) => {
      const def = TOOLS.find((x) => x.name === u.name), inp = u.input || {};
      if (!def || (RANK[role] || 0) < RANK[def.min]) return { type: 'tool_result', tool_use_id: u.id, content: 'refused: not allowed for your role or unknown tool', is_error: true };
      const bad = SCH.checkInput(def.input_schema, inp); if (bad) return { type: 'tool_result', tool_use_id: u.id, content: 'invalid input: ' + G.redactSecrets(bad), is_error: true };
      let out;
      try {
        const full = await compute(), r = (RANK[role] || 0) >= RANK.operator && u.name === 'names' ? full : strip(clone(full));
        if (u.name === 'health') out = { health: r.health, movements: r.movements };
        else if (u.name === 'section') out = r[inp.name];
        else if (u.name === 'ml') out = { anomalies: r.ml.anomalies, watched: r.ml.watched.map((w) => Object.assign({}, w, { spark: undefined })), forecasts: Object.fromEntries(Object.entries(r.ml.forecasts).map(([k, f]) => [k, Object.assign({}, f, { points: undefined, forecast: f.forecast ? [f.forecast[6], f.forecast[29]].filter(Boolean) : undefined })])) };
        else out = { list: inp.list, rows: namedList(r, inp.list).slice(0, 60) };
      } catch (e) { return { type: 'tool_result', tool_use_id: u.id, content: 'failed: ' + errMsg(e), is_error: true }; }
      used.push(u.name);
      const text = G.redactSecrets(JSON.stringify(out == null ? null : out)).slice(0, 60000); flags.push(...G.injectionSignals(text));
      return { type: 'tool_result', tool_use_id: u.id, content: G.untrusted('tool:' + u.name, text) };
    };
    try {
      for (let k = 0; k < 6; k++) {
        const resp = await cl.messages.create({ model: st.model, max_tokens: 3000, system: SYSTEM + '\n\n' + G.UNTRUSTED_RULE, tools, messages });
        for (const x of Object.keys(usage)) usage[x] += (resp.usage && resp.usage[x]) || 0;
        messages.push({ role: 'assistant', content: resp.content });
        const uses = (resp.content || []).filter((x) => x.type === 'tool_use');
        if (resp.stop_reason !== 'tool_use' || !uses.length) { final = (resp.content || []).filter((x) => x.type === 'text').map((x) => x.text).join('\n').trim(); break; }
        const results = []; for (const x of uses) results.push(await run(x));
        messages.push({ role: 'user', content: results });
      }
    } finally { budget.record(who.user || 'system', 'email-ad.ask', usage, [...new Set(flags)]); }
    return { answer: s(final, 8000).replace(/ {2,}/g, ' ') || 'Stopped after 6 steps; ask a narrower question.', tools: used, injection_signals: [...new Set(flags)] };
  }

  return { compute, view, brief, ask, aiStatus, toolsFor, history, tick: () => compute(true) };
}

/* ---------------------------------------------------------------- routes */
function register(api, deps) {
  const P = prefixOf(deps), cfg = deps.config || {}, log = deps.log || { info() {}, warn() {}, error() {}, every() {} };
  let sec = null, ins = null;   // the Microsoft 365 security / insights analyses over the shared Graph collector (made once, on first use)
  const src = {
    search: () => deps.search, ch: () => deps.ch, mailTrace: () => require('../collect/m365-mailtrace'), mailStats: () => require('./mailstats'),
    dlp: () => deps.dlpInstance, mailAdmin: () => deps.m365MailAdminInstance, audit: () => deps.m365AuditInstance, identity: () => deps.identity, scorePlan: () => deps.m365ScorePlanInstance,
    security: () => { if (!deps.m365Graph) return null; if (!sec) sec = require('../collect/m365-security').createM365Security({ graph: deps.m365Graph, state: deps.state }); return sec; },
    insights: () => { if (!deps.m365Graph) return null; if (!ins) ins = require('../collect/m365-insights').createInsights({ graph: deps.m365Graph, state: deps.state, config: cfg, log, sdk: deps.anthropicSdk }); return ins; },
  };
  const X = deps.emailAdEngine || createEmailAd({ src, state: deps.state, config: cfg, log, now: deps.now, sdk: deps.anthropicSdk });
  deps.emailAdInstance = X;
  const who = (ctx) => ({ user: ctx.user, role: String(ctx.role || '').toLowerCase() });

  api.route('GET', `${P}/email-ad/overview`, wrap(deps, null, async (ctx) => {
    const q = body(ctx.query || {}).oneOf('refresh', ['0', '1'], { def: '0' }).done(), w = who(ctx);
    if (q.refresh === '1' && (RANK[w.role] || 0) < RANK.operator) throw new HttpError(403, 'refresh=1 (skip the 60 s cache) is for operators and above');
    const r = await X.view(w.role, { refresh: q.refresh === '1' });
    if (r.named && r.names_shown) audit(ctx, 'emailad.overview.view', 'email-ad', { names: r.names_shown, refresh: q.refresh === '1' });
    return r;
  }));
  api.route('POST', `${P}/email-ad/brief`, wrap(deps, 'operator', async (ctx) => {
    body(ctx.body || {}).done();
    const r = await X.brief(who(ctx));
    audit(ctx, 'emailad.brief', 'ai-email-ad', { actions: r.actions.map((a) => a.id), injection_signals: r.injection_signals.length, invalid: !!r.invalid });
    return r;
  }));
  api.route('POST', `${P}/email-ad/ask`, wrap(deps, null, async (ctx) => {
    const r = await X.ask(ctx.body, who(ctx));
    audit(ctx, 'emailad.ask', 'ai-email-ad', { tools: r.tools, injection_signals: r.injection_signals.length });
    return r;
  }), { anyRole: 'a read-only question: every role gets counts, the names tool is offered to operators only and re-checked per call' });

  if (deps.noTimers || deps.emailAdEngine || (cfg.email_ad || {}).enabled === false) return;
  const job = guard('emailad.snapshot', () => X.tick());
  const loop = (ms) => { const t = setTimeout(async () => { try { await job(); } finally { loop(6 * H); } }, ms); if (t.unref) t.unref(); };
  loop(5 * 60000);
}

module.exports = { register, createEmailAd, healthOf, movementsOf, robustZ, anomalyOf, forecastOf, mergeSeries, dailyGrowth, part, ACTIONS, RULES, RULE_DOC, AREA_W, AREAS, ML };
