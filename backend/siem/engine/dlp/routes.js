// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * DLP detection and response routes ({P} = /api/soc; engine in dlp/dlp.js, page ui/dlp-center.html). The DLP product incidents
 * (Somansa / CEF) keep their own routes under {P}/dlp/summary, /dlp/events ... (reports/dlp-routes.js).
 *   GET  {P}/dlp                          viewer    overview: KPIs, channels (with what to connect), data types, risk trend, camera
 *                                                   posture, your own watermark code; top users and proposals for operators (audited)
 *   GET  {P}/dlp/findings                 analyst   ?channel&type&min_risk&status&limit - pseudonymised for analysts; named for
 *                                                   operators (audited)
 *   GET  {P}/dlp/findings/:id             operator  one finding in full                                               audited
 *   POST {P}/dlp/findings/:id/dismiss     operator  {reason}                                                          audited
 *   POST {P}/dlp/read                     operator  read every channel now                                            audited
 *   GET  {P}/dlp/proposals                operator  containment proposals
 *   POST {P}/dlp/proposals                operator  {finding_id, action, reason, detail?, label?}                     audited
 *   POST {P}/dlp/proposals/:id/decide     approve:eng:soc  {decision, comment} - four-eyes, a person              audited
 *   POST {P}/dlp/proposals/:id/done       operator  {note} - done by a person                                         audited
 *   POST {P}/dlp/ask                      analyst   {question} → the AI DLP Analyst (tools by role)                  audited
 *   POST {P}/dlp/watermark/trace          operator  {code} → whose trace code it is                                  audited
 *   GET  {P}/dlp/settings                 admin
 *   PUT  {P}/dlp/settings                 admin     channels, thresholds, opt-in reads, actions_enabled             audited
 * Background: one read soon after the engine starts (90 s, or when the interval since the last read is up), then every
 * dlp.poll_min minutes, through guard('dlp.read'); the loop reschedules itself in finally.
 */
const { body, param } = require('../util/check');
const { guard } = require('../util/errors');
const { wrap, audit, prefixOf } = require('../soc/routeutil');
const { createDlp } = require('./dlp');

const RANK = { viewer: 0, analyst: 1, operator: 2, admin: 3 };
const FIRST_MIN_MS = 90000;
function firstDelay(lastAt, now, everyMs) {
  if (!Number.isFinite(lastAt) || now - lastAt >= everyMs || lastAt > now) return FIRST_MIN_MS;
  return Math.max(FIRST_MIN_MS, everyMs - (now - lastAt));
}

function register(api, deps) {
  if (!deps.state) return;
  const P = prefixOf(deps), cfg = deps.config || {}, log = deps.log || { info() {}, warn() {}, error() {} };
  const X = deps.dlpEngine || createDlp({ config: cfg, state: deps.state, ch: deps.ch, log, now: deps.now, fetchImpl: deps.m365Fetch, sdk: deps.anthropicSdk, m365Files: deps.m365Files, piiShares: deps.piiShares, m365Graph: deps.m365Graph, identity: deps.identity });
  deps.dlpInstance = X;
  const role = (ctx) => String(ctx.role || '').toLowerCase();
  const who = (ctx) => ({ user: ctx.user, role: role(ctx) });
  const named = (ctx) => (RANK[role(ctx)] || 0) >= RANK.operator;
  const id = (ctx) => param(String(ctx.params.id || ''), 'id');
  const query = (ctx) => body(ctx.query || {}).oneOf('channel', ['email', 'sharing', 'web', 'usb', 'print', 'at_rest', 'camera']).str('type', { max: 60, re: /^[a-z_:]{2,60}$/, msg: 'type: a data type id (saudi_id, iban, card ...)' })
    .int('min_risk', { min: 0, max: 100 }).oneOf('status', ['open', 'dismissed', 'all']).int('limit', { min: 1, max: 1000 }).done();

  api.route('GET', `${P}/dlp`, wrap(deps, null, (ctx) => {
    const v = X.overview(role(ctx), ctx.user);
    if (v.named) audit(ctx, 'dlp.overview.view', 'dlp', { top_users: Array.isArray(v.top_users) ? v.top_users.length : 0 });
    return v;
  }));
  api.route('GET', `${P}/dlp/findings`, wrap(deps, 'analyst', (ctx) => {
    const q = query(ctx), r = X.findings(role(ctx), q);
    if (r.named) audit(ctx, 'dlp.findings.view', q.channel || 'all', { rows: r.items.length, channel: q.channel || null, type: q.type || null });
    return r;
  }));
  api.route('GET', `${P}/dlp/findings/:id`, wrap(deps, 'operator', (ctx) => {
    const f = X.finding(id(ctx)); if (!f) throw Object.assign(new Error('finding not found'), { status: 404 });
    audit(ctx, 'dlp.finding.view', f.id, { channel: f.channel, risk: f.risk.score });
    return Object.assign({}, f, { proposals: X.proposals().filter((a) => a.finding_id === f.id) });
  }));
  api.route('POST', `${P}/dlp/findings/:id/dismiss`, wrap(deps, 'operator', (ctx) => { const f = X.dismiss(id(ctx), ctx.body, who(ctx)); audit(ctx, 'dlp.finding.dismiss', f.id, { channel: f.channel, reason: f.dismiss_reason }); return f; }));
  api.route('POST', `${P}/dlp/read`, wrap(deps, 'operator', async (ctx) => { body(ctx.body || {}).done(); const r = await X.read(ctx.user); await X.readCamera(); audit(ctx, 'dlp.read', 'dlp', { ok: r.ok, findings: r.findings, high: r.high }); return r; }));
  api.route('GET', `${P}/dlp/proposals`, wrap(deps, 'operator', (ctx) => { const L = X.proposals().slice(0, 300); audit(ctx, 'dlp.proposals.view', 'dlp', { rows: L.length }); return { items: L }; }));
  api.route('POST', `${P}/dlp/proposals`, wrap(deps, 'operator', (ctx) => { const a = X.propose(ctx.body, who(ctx)); audit(ctx, 'dlp.proposal.create', a.id, { action: a.action, finding: a.finding_id, target: a.label }); return a; }));
  api.route('POST', `${P}/dlp/proposals/:id/decide`, wrap(deps, 'approve:eng:soc', async (ctx) => {
    const a = await X.decide(id(ctx), ctx.body, who(ctx));
    audit(ctx, 'dlp.proposal.' + (a.status === 'rejected' ? 'reject' : 'approve'), a.id, { action: a.action, target: a.label, status: a.status, result: a.result || a.note || '' });
    return a;
  }));
  api.route('POST', `${P}/dlp/proposals/:id/done`, wrap(deps, 'operator', (ctx) => { const a = X.done(id(ctx), ctx.body, who(ctx)); audit(ctx, 'dlp.proposal.done', a.id, { action: a.action }); return a; }));
  api.route('POST', `${P}/dlp/ask`, wrap(deps, 'analyst', async (ctx) => { const r = await X.ask(ctx.body, who(ctx)); audit(ctx, 'dlp.ask', 'ai-dlp-analyst', { proposed: r.proposed, steps: r.steps.length, injection_signals: r.injection_signals.length }); return r; }));
  api.route('POST', `${P}/dlp/watermark/trace`, wrap(deps, 'operator', (ctx) => { const r = X.traceCode(ctx.body); audit(ctx, 'dlp.watermark.trace', 'watermark', { found: r.found, month: r.month || null }); return r; }));
  api.route('GET', `${P}/dlp/settings`, wrap(deps, 'admin', () => X.getSettings()));
  api.route('PUT', `${P}/dlp/settings`, wrap(deps, 'admin', (ctx) => { const r = X.putSettings(ctx.body, who(ctx)); audit(ctx, 'dlp.settings.update', 'dlp_settings', { changed: r.changed, actions_enabled: r.values.actions_enabled }); return r; }));

  if (cfg.dlp && cfg.dlp.enabled === false) return;
  if (!deps.noTimers && !deps.dlpEngine) {
    const job = guard('dlp.read', () => X.tick());
    const every = () => Math.max(15, Number(X.settings().poll_min) || 60) * 60000;
    const loop = (ms) => { const t = setTimeout(async () => { try { await job(); } finally { loop(every()); } }, ms); if (t.unref) t.unref(); };
    let first = FIRST_MIN_MS;
    try { first = firstDelay(X.lastAt(), Date.now(), every()); } catch (e) { (log.warn || (() => {}))('dlp: last read time not readable - reading in 90 s', { err: e.message }); }
    loop(first);
  }
}

module.exports = { register, firstDelay };
