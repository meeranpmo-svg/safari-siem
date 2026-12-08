// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
const { body, param } = require('../../util/check');
const { guard } = require('../../util/errors');
/*
 * AI Security Swarm API (engine/soc/swarm/swarm.js), under the SOC prefix ({P} = config.api_prefix || '/api/soc'). Single-customer
 * module: every route answers 404 "not part of this installation" unless the brand lists 'ai-swarm' in modules_on.
 *   GET  {P}/soc/swarm/summary             any role   counts only: runs today, drafts waiting for a person, proposals waiting for approval
 *   GET  {P}/soc/swarm                     any role   status, settings, the specialists and their tools, per-specialist precision, the
 *                                                     budget used today, the ML thresholds, the playbook list
 *   GET  {P}/soc/swarm/runs                any role   ?state=running|done|failed|waiting &limit=1-100   names for operators (audited)
 *   GET  {P}/soc/swarm/runs/:id            any role   one run as the live view polls it                   names for operators (audited)
 *   POST {P}/soc/swarm/runs                analyst    {kind: alert|incident|case|question, alert_id | incident_id | case_id | question}  audited
 *   POST {P}/soc/swarm/runs/:id/decide     operator, a person   {decision: accept|reject, note, actions?: [P1…], open_case?, merge?: [alert ids],
 *                                                     leads?: [index]}   audited; the actions become approval requests a DIFFERENT person decides
 *                                                     on POST {P}/approvals/:id/decide (approve:eng:soc, four-eyes)
 *   PUT  {P}/soc/swarm/settings            admin      {specialists[], max_agents 1-8, max_steps 2-12, max_tokens 20000-2000000, wall_clock_s 30-900,
 *                                                     auto {enabled, min_severity 2-4, daily_runs 1-100}, hunt {enabled, hour_utc 0-23, max_leads 1-20}}  audited
 * Below the operator role users and mailboxes are pseudonymised (PDPL). Background (both OFF until an administrator switches them on):
 * guard('swarm.auto') every 2 minutes and guard('swarm.hunt') every 10 minutes, each rescheduling itself in finally.
 */
const { createSwarm } = require('./swarm');
const SP = require('./specialists');
const { HttpError, wrap, audit, prefixOf } = require('../routeutil');

let TIMERS = {};
const ID = /^SWR-\d{6}$/;
const ALERT = /^[A-Za-z0-9_.:-]{1,40}$/;
const NEED = { alert: 'alert_id', incident: 'incident_id', case: 'case_id', question: 'question' };   // the field each kind of trigger needs

function register(api, deps) {
  if (!deps.state || !deps.alerts || !deps.cases) return;
  const P = prefixOf(deps);
  const X = deps.swarmEngine || createSwarm(deps);
  deps.swarm = X;
  const who = (ctx) => ({ user: ctx.user, role: String(ctx.role || '').toLowerCase() });
  const runId = (ctx) => { const id = param(String(ctx.params.id || ''), 'id'); if (!ID.test(id)) throw new HttpError(400, 'id is not a swarm run id (SWR-000001)'); return id; };
  // an operator's read that shows names is audited - once per person per 10 minutes (the live view polls), the repeats counted
  const seen = new Map();
  function auditNames(ctx, target, n) {
    if (!n) return;
    const k = String(ctx.user || '').toLowerCase() + '|' + target, m = seen.get(k), t = Date.now();
    if (m && t - m.at < 600000) { m.n++; return; }
    seen.set(k, { at: t, n: 0 }); audit(ctx, 'soc.swarm.read.names', target, { names: n, repeats_before: m ? m.n : 0 });
  }

  api.route('GET', `${P}/soc/swarm/summary`, wrap(deps, null, (ctx) => ctx.ok(X.summary())));
  api.route('GET', `${P}/soc/swarm`, wrap(deps, null, (ctx) => ctx.ok(X.overview())));
  api.route('GET', `${P}/soc/swarm/runs`, wrap(deps, null, (ctx) => {
    const q = body(ctx.query || {}).oneOf('state', ['running', 'done', 'failed', 'waiting']).int('limit', { min: 1, max: 100 }).done();
    const r = X.list(who(ctx), q);
    if (r.named) auditNames(ctx, 'runs', r.items.length);
    return ctx.ok(r);
  }));
  api.route('GET', `${P}/soc/swarm/runs/:id`, wrap(deps, null, (ctx) => {
    const r = X.get(runId(ctx), who(ctx));
    if (r.named) auditNames(ctx, r.id, r.names_shown);
    return ctx.ok(r);
  }));
  api.route('POST', `${P}/soc/swarm/runs`, wrap(deps, 'analyst', async (ctx) => {
    const b = body(ctx.body).oneOf('kind', ['alert', 'incident', 'case', 'question'], { required: true })
      .str('alert_id', { max: 40, re: ALERT, msg: 'alert_id is not a valid alert id' }).str('incident_id', { max: 60, re: /^[A-Za-z0-9_.:-]{1,60}$/, msg: 'incident_id is not a valid incident id' })
      .str('case_id', { max: 40, re: /^CASE-\d{1,10}$/, msg: 'case_id is not a case id (CASE-000001)' }).str('question', { max: 2000 })
      .rule((o) => (!o[NEED[o.kind]] ? NEED[o.kind] + ' is required for kind ' + o.kind : null))
      .rule((o) => (o.kind === 'question' && o.question && o.question.length < 8 ? 'question: ask in at least 8 characters' : null)).done();
    const r = await X.start(b, who(ctx));
    audit(ctx, 'soc.swarm.start', r.id, { kind: b.kind, trigger: b.alert_id || b.incident_id || b.case_id || 'question', specialists: r.plan.specialists.map((s) => s.id), ml: !!(r.plan.ml && r.plan.ml.used) });
    return ctx.ok(X.get(r.id, who(ctx)));
  }));
  api.route('POST', `${P}/soc/swarm/runs/:id/decide`, wrap(deps, 'operator', (ctx) => {
    const id = runId(ctx);
    const b = body(ctx.body).oneOf('decision', ['accept', 'reject'], { required: true }).str('note', { max: 1000 })
      .list('actions', { max: 6, item: 'id' }).bool('open_case', { def: false }).list('merge', { max: 20, item: 'id' }).list('leads', { max: 20 })
      .rule((o) => ((o.leads || []).some((k) => !Number.isInteger(k) || k < 0 || k > 19) ? 'leads holds lead numbers 0-19' : null))
      .rule((o) => (o.decision === 'reject' && !o.note ? 'note is required: say why the draft is wrong (it is how the swarm is measured)' : null))
      .rule((o) => (o.decision === 'reject' && ((o.actions || []).length || o.open_case || (o.merge || []).length || (o.leads || []).length) ? 'actions / open_case / merge / leads go with accept' : null))
      .rule((o) => ((o.actions || []).some((x) => !/^P\d{1,2}$/.test(x)) ? 'actions holds proposal ids (P1, P2 …)' : null)).done();
    const r = X.decide(id, b, who(ctx));
    audit(ctx, 'soc.swarm.decide', id, { decision: b.decision, case_id: r.decision.case_id, approvals: r.decision.approvals, merged: r.decision.merged, lead_cases: r.decision.lead_cases });
    return ctx.ok(r);
  }));
  api.route('PUT', `${P}/soc/swarm/settings`, wrap(deps, 'admin', (ctx) => {
    const src = ctx.body || {};
    const b = body(src).list('specialists', { max: SP.IDS.length, item: SP.IDS, unique: true }).int('max_agents', { min: 1, max: 8 }).int('max_steps', { min: 2, max: 12 })
      .int('max_tokens', { min: 20000, max: 2000000 }).int('wall_clock_s', { min: 30, max: 900 }).done();
    for (const k of ['auto', 'hunt']) if (src[k] !== undefined && (!src[k] || typeof src[k] !== 'object' || Array.isArray(src[k]))) throw new HttpError(400, k + ' must be an object');
    if (src.auto) { b.auto = body(src.auto).bool('enabled').int('min_severity', { min: 2, max: 4 }).int('daily_runs', { min: 1, max: 100 }).done(); if (!Object.keys(b.auto).length) delete b.auto; }
    if (src.hunt) { b.hunt = body(src.hunt).bool('enabled').int('hour_utc', { min: 0, max: 23 }).int('max_leads', { min: 1, max: 20 }).done(); if (!Object.keys(b.hunt).length) delete b.hunt; }
    if (!Object.keys(b).length) throw new HttpError(400, 'nothing to change: send specialists, max_agents, max_steps, max_tokens, wall_clock_s, auto or hunt');
    if (b.specialists && !b.specialists.length) throw new HttpError(400, 'specialists: keep at least one specialist enabled');
    if (!X.on()) throw new HttpError(404, 'The AI Security Swarm is not part of this installation');
    const r = X.putSettings(b, ctx.user);
    audit(ctx, 'soc.swarm.settings', 'settings', { changed: r.changed, settings: r.settings });
    return ctx.ok(r);
  }));

  // the automatic runs and the daily hunt - OFF unless an administrator switches them on; each loop reschedules itself in finally
  for (const t of Object.values(TIMERS)) clearTimeout(t); TIMERS = {};
  if (deps.noTimers || !X.on()) return;
  const loop = (name, fn, ms) => { const tick = guard(name, async () => { try { await fn(); } finally { TIMERS[name] = setTimeout(tick, ms); if (TIMERS[name].unref) TIMERS[name].unref(); } }); TIMERS[name] = setTimeout(tick, ms); if (TIMERS[name].unref) TIMERS[name].unref(); };
  loop('swarm.auto', () => X.autoTick(), 120000);
  loop('swarm.hunt', () => X.huntTick(), 600000);
}

module.exports = { register };
