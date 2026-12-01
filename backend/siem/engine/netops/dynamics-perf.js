// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Microsoft Dynamics 365 (finance and operations / AX) performance - per user, per form, slow queries, batch jobs - read
 * from the Azure Application Insights resource Dynamics sends its telemetry to ({P} = /api/soc).
 *   GET  {P}/netops/dynamics/perf              any signed-in user  ?refresh=1   counts, forms, queries, batch, findings;
 *                                                                  per-user rows (names) only for operators and above (PDPL)
 *                                                                  every view is audited (named or not)
 *   GET  {P}/netops/dynamics/perf/settings     admin    the settings; the client secret is never returned (secret_set only)
 *   PUT  {P}/netops/dynamics/perf/settings     admin    {app_id, tenant_id, client_id, client_secret?, slow_form_ms,
 *                                                       slow_query_ms, names{...}}                                 audited
 *   POST {P}/netops/dynamics/perf/test         admin    signs in and runs one small query                          audited
 * Read only, end to end: Entra ID client credentials (an app registration with only the Reader / Monitoring Reader role on
 * the Application Insights resource), then POST api.applicationinsights.io/v1/apps/<app_id>/query with server-side KQL
 * templates. Nothing a page user types reaches the KQL: user / form filters are applied here, after the read. The only
 * names placed in the templates are the telemetry event / field names an ADMINISTRATOR sets in the settings, each checked
 * against a strict identifier pattern (letters, digits, underscore) or a fixed list - no quote, bracket or operator can pass.
 * The names differ between Dynamics versions, so they are editable; the view says which streams were actually seen.
 *
 * The analysis (pure functions, tested without the network): each form and each user against its OWN 7-day normal
 * (median and MAD of the daily p95 - a robust z-score; "slower than its own normal" at z >= 3 with enough days and loads),
 * then where a slowdown sits: one user slow on forms others are not (that user's PC / connection), one form slow for
 * everyone (the form or its query - for the Dynamics partner), everything slow at once (the service or the network path -
 * Dynamics 365 Slowness - Fix), slow queries ranked by total time (count x average), batch jobs running in business hours.
 * Each finding carries what to do, from a fixed advisor - the AI explains, it never decides. Indicators, not proof.
 */
const SF = require('../secretfile');
const { writeJsonAtomic } = require('../onboard/store');
const { HttpError, wrap, audit, prefixOf } = require('../soc/routeutil');
const { body } = require('../util/check');
const { redactSecrets } = require('../util/ai-guard');

const RANK = { viewer: 1, analyst: 2, operator: 3, admin: 4 };
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const IDENT = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;
const CACHE_MS = 5 * 60000, DAY = 86400000;
// top-level Application Insights columns; any other name is read from customDimensions / customMeasurements
const COLUMNS = new Set(['name', 'duration', 'user_Id', 'user_AuthenticatedId', 'operation_Name', 'operation_Id', 'data', 'target', 'type', 'success', 'resultCode', 'cloud_RoleInstance', 'cloud_RoleName', 'session_Id', 'url', 'problemId', 'outerMessage']);
// the defaults follow how Application Insights files page views, dependencies and custom events; Dynamics' own event and
// dimension names vary by version - an administrator matches them to what "streams seen" shows
const DEFAULT_NAMES = {
  form_source: 'pageViews', form_event: 'FormLoad', form_name: 'name', form_duration: 'duration', user: 'user_AuthenticatedId',
  query_source: 'dependencies', query_event: 'LongRunningQuery', query_text: 'data', query_duration: 'duration', query_context: 'operation_Name',
  batch_event: 'BatchJobEnd', batch_name: 'jobName', batch_duration: 'durationInMilliSeconds', batch_status: 'status',
};
const SOURCES = { form_source: ['pageViews', 'customEvents'], query_source: ['dependencies', 'customEvents'] };

// ---------------------------------------------------------------- statistics and the analysis (pure)
const codeOf = (e) => (e && (Number.isInteger(e.code) ? e.code : e.status)) || 0;
const num = (v) => { const n = Number(v); return Number.isFinite(n) ? n : 0; };
function median(a) { const s = a.slice().sort((x, y) => x - y), n = s.length; return n ? (n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2) : null; }
// robust z of the current value against its own history: (cur - median) / (1.4826 MAD), with a floor so a very steady
// history (MAD ~ 0) does not turn a few milliseconds into an alarm
function robustZ(history, cur) {
  const h = (history || []).filter((x) => Number.isFinite(x)); if (h.length < 3 || !Number.isFinite(cur)) return null;
  const m = median(h), mad = median(h.map((x) => Math.abs(x - m))) * 1.4826, scale = Math.max(mad, m * 0.1, 50);
  return { z: Math.round((cur - m) / scale * 10) / 10, normal: Math.round(m), now: Math.round(cur), days: h.length };
}
// rows {key, day(0 = the last 24 h, 1..7 the days before), n, p95} → per key: now, normal, z, slower
function baselines(rows, { minNow = 5, minDay = 3 } = {}) {
  const by = new Map();
  for (const r of rows || []) { const k = String(r.key); if (!by.has(k)) by.set(k, { now: null, hist: [] }); const e = by.get(k); const d = num(r.day), n = num(r.n), p = num(r.p95);
    if (d === 0) e.now = n >= minNow ? { n, p95: p } : { n, p95: p, few: true }; else if (d >= 1 && d <= 7 && n >= minDay) e.hist.push(p); }
  const out = [];
  for (const [key, e] of by) { const z = e.now && !e.now.few ? robustZ(e.hist, e.now.p95) : null;
    out.push({ key, loads: e.now ? e.now.n : 0, p95_now: e.now ? Math.round(e.now.p95) : null, p95_normal: z ? z.normal : null, z: z ? z.z : null, days: e.hist.length, slower: !!(z && z.z >= 3 && e.now.p95 > z.normal) }); }
  return out;
}
// where a slowdown sits, from the per-form and per-user baselines and the last 24 h per user x form
function classify({ forms, users, userForm, overall }) {
  const F = (forms || []).filter((f) => f.z !== null), slowF = F.filter((f) => f.slower), slowU = (users || []).filter((u) => u.slower), out = [];
  const everything = overall && overall.slower && F.length >= 2 && slowF.length / F.length >= 0.5;
  if (everything) out.push({ kind: 'everything', forms: slowF.length, of: F.length, p95_now: overall.p95_now, p95_normal: overall.p95_normal });
  // a form slow for most of the people who opened it → the form / its query
  const uf = userForm || [];
  for (const f of everything ? [] : slowF) {
    const rows = uf.filter((r) => r.form === f.key), slowFor = rows.filter((r) => r.p95 > f.p95_normal * 1.5).length;
    if (!rows.length || rows.length === 1 || slowFor / rows.length >= 0.5) out.push({ kind: 'form', form: f.key, p95_now: f.p95_now, p95_normal: f.p95_normal, z: f.z, users: rows.length || null });
  }
  // a user slow against their own normal on forms that others open at their usual speed → that user's device / connection
  for (const u of everything ? [] : slowU) {
    const mine = uf.filter((r) => r.user === u.key); let worse = 0, compared = 0;
    for (const r of mine) { const others = uf.filter((o) => o.form === r.form && o.user !== u.key); if (!others.length) continue; compared++; if (r.p95 >= 2 * median(others.map((o) => o.p95))) worse++; }
    if (compared && worse / compared >= 0.5) out.push({ kind: 'user', who: u.key, p95_now: u.p95_now, p95_normal: u.p95_normal, z: u.z, forms_compared: compared, forms_slower_than_others: worse });
  }
  return out;
}
// the advisor: each finding in plain language with what to do (fixed text - never the model's)
function advise({ where, queries, batch, exceptions, slowFormMs }) {
  const out = [];
  for (const w of where || []) {
    if (w.kind === 'everything') out.push({ id: 'everything', severity: 'high', title: 'Everything is slower than its own normal at once', evidence: [w.forms + ' of ' + w.of + ' forms slower; p95 ' + w.p95_now + ' ms (normally ' + w.p95_normal + ' ms)'],
      todo: ['This points at the service or the network path, not one form: open Dynamics 365 Slowness - Fix (round trip vs service wait, SSL inspection, SD-WAN)', 'If the path is normal, raise it with Microsoft (Lifecycle Services support) with these figures'], link: 'dynamics-diagnosis.html' });
    else if (w.kind === 'form') out.push({ id: 'form:' + w.form, severity: w.p95_now >= 3 * slowFormMs ? 'high' : 'medium', form: w.form, title: 'A form is slower than its own normal for the people who open it', evidence: ['p95 ' + w.p95_now + ' ms now, normally ' + w.p95_normal + ' ms (z ' + w.z + ')' + (w.users ? ', ' + w.users + ' user(s)' : '')],
      todo: ['Ask the Dynamics partner to trace this form (Trace parser) and check its query and indexes', 'Narrow what it opens with: a default filter, fewer rows, fewer fact boxes', 'If it is a report, run it as a batch job instead of interactively'] });
    else if (w.kind === 'user') out.push({ id: 'user:' + w.who, severity: 'medium', who: w.who, title: 'One person\'s forms are slower than their own normal while others open the same forms at usual speed', evidence: ['p95 ' + w.p95_now + ' ms now, normally ' + w.p95_normal + ' ms; slower than colleagues on ' + w.forms_slower_than_others + ' of ' + w.forms_compared + ' form(s)'],
      todo: ['Check that person\'s PC and connection first: Wi-Fi / VPN, browser extensions, CPU and memory, the browser version', 'Compare on another PC or network; it is an indicator to look at, not a judgement of the person'] });
  }
  const totalAll = (queries || []).reduce((n, q) => n + q.total_ms, 0);
  for (const q of (queries || []).slice(0, 5)) {
    out.push({ id: 'query:' + q.id, severity: q.avg_ms >= 10000 ? 'high' : 'medium', query: q.id, title: 'A slow query - ' + (totalAll ? Math.round(q.total_ms / totalAll * 100) : 0) + '% of the slow-query time', evidence: [q.count + ' run(s), average ' + q.avg_ms + ' ms, longest ' + q.max_ms + ' ms' + (q.context ? ', from ' + q.context : '')],
      todo: ['Give the statement and where it runs from to the Dynamics partner: a missing index or a too-wide range is the usual cause', 'Lifecycle Services → Environment monitoring → SQL insights shows its plan and suggested indexes'] });
  }
  for (const b of (batch || []).filter((x) => x.business_hours_runs > 0 && x.avg_ms >= 60000).slice(0, 5)) out.push({ id: 'batch:' + b.name, severity: 'medium', batch: b.name, title: 'A heavy batch job runs during business hours', evidence: [b.business_hours_runs + ' of ' + b.runs + ' run(s) between 08:00 and 17:00 (Sunday-Thursday); average ' + Math.round(b.avg_ms / 1000) + ' s'],
    todo: ['Reschedule it out of hours (System administration → Batch jobs → Recurrence)', 'Or move it to its own batch group so it does not compete with users'] });
  for (const b of (batch || []).filter((x) => x.failures > 0).slice(0, 3)) out.push({ id: 'batchfail:' + b.name, severity: 'low', batch: b.name, title: 'A batch job failed', evidence: [b.failures + ' failure(s) of ' + b.runs + ' run(s)'], todo: ['System administration → Batch jobs → the job → Log'] });
  const ex = (exceptions || []).reduce((n, e) => n + e.count, 0);
  if (ex >= 50) out.push({ id: 'errors', severity: 'low', title: 'Errors in Dynamics', evidence: [ex + ' error(s) in 24 h; most: ' + (exceptions[0] ? exceptions[0].type : '')], todo: ['Send the top error with its time to the Dynamics partner'] });
  const ord = { high: 0, medium: 1, low: 2 }; out.sort((a, b) => ord[a.severity] - ord[b.severity]);
  return out;
}
function queryId(text) { return require('node:crypto').createHash('sha256').update(String(text)).digest('hex').slice(0, 12); }
const bizHour = (h, dow) => h >= 8 && h < 17 && dow !== 5 && dow !== 6; // Asia/Riyadh, Sunday-Thursday

// ---------------------------------------------------------------- KQL templates (fixed; only validated names placed)
function field(n, kind) { if (!IDENT.test(String(n))) throw new HttpError(400, 'a telemetry name is not a plain identifier: ' + String(n).slice(0, 40));
  return COLUMNS.has(n) ? (kind === 'num' ? `todouble(${n})` : `tostring(${n})`) : kind === 'num' ? `todouble(coalesce(customMeasurements['${n}'], customDimensions['${n}']))` : `tostring(customDimensions['${n}'])`; }
function kql(N, s) {
  const src = (which, ev) => (N[which] === 'customEvents' ? `customEvents | where name == '${ev}'` : N[which]);
  if (!SOURCES.form_source.includes(N.form_source) || !SOURCES.query_source.includes(N.query_source)) throw new HttpError(400, 'names: unknown source table');
  for (const k of ['form_event', 'query_event', 'batch_event']) if (!IDENT.test(N[k])) throw new HttpError(400, 'names.' + k + ' must be a plain identifier');
  const forms = `${src('form_source', N.form_event)} | where timestamp > ago(8d) | extend f = ${field(N.form_name)}, d = ${field(N.form_duration, 'num')}, u = ${field(N.user)}, day = toint((now() - timestamp) / 1d) | where isnotempty(f) and isnotnull(d)`;
  const slowQ = N.query_source === 'dependencies' ? `dependencies | where type == 'SQL'` : src('query_source', N.query_event);
  return {
    streams: `union withsource=t pageViews, customEvents, dependencies, exceptions, requests | where timestamp > ago(8d) | summarize n = count() by t, name | top 40 by n desc`,
    form_days: `${forms} | summarize n = count(), p95 = percentile(d, 95) by key = f, day | where day <= 7`,
    user_days: `${forms} | where isnotempty(u) | summarize n = count(), p95 = percentile(d, 95) by key = u, day | where day <= 7`,
    all_days: `${forms} | summarize n = count(), p95 = percentile(d, 95) by key = 'all', day | where day <= 7`,
    form_now: `${forms} | where day == 0 | summarize n = count(), avg = avg(d), p50 = percentile(d, 50), p95 = percentile(d, 95), slow = countif(d >= ${num(s.slow_form_ms)}), users = dcount(u) by f | top 200 by n desc`,
    user_now: `${forms} | where day == 0 and isnotempty(u) | summarize n = count(), avg = avg(d), p95 = percentile(d, 95), slow = countif(d >= ${num(s.slow_form_ms)}), forms = dcount(f) by u | top 500 by n desc`,
    user_form: `${forms} | where day == 0 and isnotempty(u) | summarize n = count(), p95 = percentile(d, 95) by u, f | where n >= 3 | top 5000 by n desc`,
    hourly: `${forms} | where timestamp > ago(24h) | summarize n = count(), p95 = percentile(d, 95) by h = bin(timestamp, 1h) | order by h asc`,
    queries: `${slowQ} | where timestamp > ago(24h) | extend q = ${field(N.query_text)}, d = ${field(N.query_duration, 'num')}, c = ${field(N.query_context)} | where d >= ${num(s.slow_query_ms)} | summarize n = count(), avg = avg(d), mx = max(d), c = take_any(c) by q | extend total = n * avg | top 50 by total desc`,
    batch: `customEvents | where name == '${N.batch_event}' and timestamp > ago(24h) | extend b = ${field(N.batch_name)}, d = ${field(N.batch_duration, 'num')}, st = ${field(N.batch_status)}, lt = timestamp + 3h | summarize runs = count(), avg = avg(d), mx = max(d), fails = countif(st has_any ('error', 'fail')), biz = countif(hourofday(lt) between (8 .. 16) and toint(dayofweek(lt) / 1d) !in (5, 6)) by b | top 50 by avg desc`,
    exceptions: `exceptions | where timestamp > ago(24h) | summarize n = count() by t = tostring(coalesce(type, problemId)) | top 10 by n desc`,
  };
}

// ---------------------------------------------------------------- the reader
function createDynPerf(deps) {
  const C = deps.state.collection('dyn_perf'), now = deps.now || Date.now, L = deps.log || { info() {}, warn() {} };
  const doFetch = deps.dynPerfFetch || ((u, o) => fetch(u, o));
  const secPath = (deps.config && deps.config._paths && deps.config._paths.secrets) || null;
  let cache = null, token = null;
  const settings = () => { const s = C.get('settings') || {}; return { app_id: s.app_id || '', tenant_id: s.tenant_id || '', client_id: s.client_id || '', slow_form_ms: s.slow_form_ms || 3000, slow_query_ms: s.slow_query_ms || 2000, names: Object.assign({}, DEFAULT_NAMES, s.names || {}), updated: s.updated || null, updated_by: s.updated_by || '' }; };
  const secret = () => { const c = deps.config && deps.config.secrets && deps.config.secrets.dynamics_perf; if (c && c.client_secret) return c.client_secret; if (!secPath) return ''; try { const f = SF.read(secPath) || {}; return (f.dynamics_perf && f.dynamics_perf.client_secret) || ''; } catch (e) { L.warn('dynamics perf: secrets not read', { err: String(e.code || e.message).slice(0, 60) }); return ''; } };
  const configured = () => { const s = settings(); return !!(GUID.test(s.app_id) && GUID.test(s.tenant_id) && GUID.test(s.client_id) && secret()); };
  function publicSettings() { return Object.assign(settings(), { secret_set: !!secret(), defaults: DEFAULT_NAMES, sources: SOURCES }); }

  function setSettings(b, by) {
    const cur = settings(), n = Object.assign({}, cur.names);
    if (b.names) for (const k of Object.keys(DEFAULT_NAMES)) if (b.names[k] !== undefined) {
      const v = String(b.names[k]).trim(); if (SOURCES[k]) { if (!SOURCES[k].includes(v)) throw new HttpError(400, 'names.' + k + ' must be one of ' + SOURCES[k].join(', ')); } else if (!IDENT.test(v)) throw new HttpError(400, 'names.' + k + ' must be a plain identifier (letters, digits, underscore)');
      n[k] = v; }
    const next = { id: 'settings', app_id: b.app_id !== undefined ? b.app_id : cur.app_id, tenant_id: b.tenant_id !== undefined ? b.tenant_id : cur.tenant_id, client_id: b.client_id !== undefined ? b.client_id : cur.client_id,
      slow_form_ms: b.slow_form_ms || cur.slow_form_ms, slow_query_ms: b.slow_query_ms || cur.slow_query_ms, names: n, updated: new Date(now()).toISOString(), updated_by: by || '' };
    C.put(next);
    if (b.client_secret) {
      if (!secPath) throw new HttpError(500, 'the secrets file is not configured on this SIEM');
      let sec = {}; try { sec = SF.read(secPath) || {}; } catch (e) { if (e.code !== 'ENOENT') throw e; }
      sec.dynamics_perf = { client_secret: String(b.client_secret) }; writeJsonAtomic(secPath, sec);
      if (deps.config) { deps.config.secrets = deps.config.secrets || {}; deps.config.secrets.dynamics_perf = sec.dynamics_perf; }
      token = null;
    }
    cache = null;
    L.info('dynamics perf settings changed', { by, secret_changed: !!b.client_secret });
    return publicSettings();
  }

  async function getToken() {
    if (token && token.exp > now() + 60000) return token.v;
    const s = settings(), form = new URLSearchParams({ grant_type: 'client_credentials', client_id: s.client_id, client_secret: secret(), scope: 'https://api.applicationinsights.io/.default' });
    const r = await doFetch(`https://login.microsoftonline.com/${encodeURIComponent(s.tenant_id)}/oauth2/v2.0/token`, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: form.toString(), signal: AbortSignal.timeout(30000) });
    let j = {}; try { j = await r.json(); } catch (e) { j = {}; /* no JSON: the status says it */ }
    if (!r.ok || !j.access_token) throw new HttpError(502, 'Microsoft sign-in refused the app registration (' + (j.error || ('HTTP ' + r.status)) + ') - check the tenant ID, client ID and secret');
    token = { v: j.access_token, exp: now() + num(j.expires_in || 3000) * 1000 }; return token.v;
  }
  async function query(q) {
    const s = settings(), t = await getToken();
    const r = await doFetch(`https://api.applicationinsights.io/v1/apps/${encodeURIComponent(s.app_id)}/query`, { method: 'POST', headers: { Authorization: 'Bearer ' + t, 'Content-Type': 'application/json' }, body: JSON.stringify({ query: q, timespan: 'P8D' }), signal: AbortSignal.timeout(60000) });
    let j = {}; try { j = await r.json(); } catch (e) { j = {}; /* no JSON: the status says it */ }
    if (r.status === 401 || r.status === 403) throw new HttpError(502, 'Application Insights refused the read (HTTP ' + r.status + ') - give the app registration the Reader role on the Application Insights resource');
    if (!r.ok) throw new HttpError(502, 'Application Insights query failed (HTTP ' + r.status + (j.error && j.error.message ? ': ' + String(j.error.message).slice(0, 200) : '') + ')');
    const T = (j.tables || [])[0] || { columns: [], rows: [] };
    return (T.rows || []).map((row) => Object.fromEntries((T.columns || []).map((c, i) => [c.name, row[i]])));
  }

  async function read() {
    const s = settings(), K = kql(s.names, s), keys = Object.keys(K), res = {};
    await Promise.all(keys.map(async (k) => { try { res[k] = await query(K[k]); } catch (e) { if (codeOf(e) === 502 && /refused/.test(e.message)) throw e; res[k] = null; res['err_' + k] = String(e.message).slice(0, 200); } }));
    const forms = baselines(res.form_days), users = baselines(res.user_days), overall = baselines(res.all_days)[0] || null;
    const userForm = (res.user_form || []).map((r) => ({ user: String(r.u), form: String(r.f), n: num(r.n), p95: num(r.p95) }));
    const fb = new Map(forms.map((f) => [f.key, f])), ub = new Map(users.map((u) => [u.key, u]));
    const formRows = (res.form_now || []).map((r) => { const b = fb.get(String(r.f)) || {}; return { form: String(r.f), loads: num(r.n), avg_ms: Math.round(num(r.avg)), p50_ms: Math.round(num(r.p50)), p95_ms: Math.round(num(r.p95)), slow: num(r.slow), users: num(r.users), p95_normal: b.p95_normal || null, z: b.z === undefined ? null : b.z, slower: !!b.slower }; });
    const userRows = (res.user_now || []).map((r) => { const b = ub.get(String(r.u)) || {}; return { who: String(r.u), loads: num(r.n), avg_ms: Math.round(num(r.avg)), p95_ms: Math.round(num(r.p95)), slow: num(r.slow), forms: num(r.forms), p95_normal: b.p95_normal || null, z: b.z === undefined ? null : b.z, slower: !!b.slower }; });
    const queries = (res.queries || []).map((r) => { const text = redactSecrets(String(r.q || '')).slice(0, 600); return { id: queryId(r.q), text, context: String(r.c || '').slice(0, 120), count: num(r.n), avg_ms: Math.round(num(r.avg)), max_ms: Math.round(num(r.mx)), total_ms: Math.round(num(r.n) * num(r.avg)) }; }).sort((a, b) => b.total_ms - a.total_ms);
    const batch = (res.batch || []).map((r) => ({ name: String(r.b || '(no name)'), runs: num(r.runs), avg_ms: Math.round(num(r.avg)), max_ms: Math.round(num(r.mx)), failures: num(r.fails), business_hours_runs: num(r.biz) }));
    const exceptions = (res.exceptions || []).map((r) => ({ type: String(r.t || '(none)').slice(0, 160), count: num(r.n) }));
    const where = classify({ forms, users, userForm, overall });
    const findings = advise({ where, queries, batch, exceptions, slowFormMs: s.slow_form_ms });
    const loads = formRows.reduce((n, f) => n + f.loads, 0);
    const streams = (res.streams || []).map((r) => ({ table: String(r.t), name: String(r.name || '').slice(0, 120), count: num(r.n) }));
    const seen = { forms: !!(res.form_days && res.form_days.length), queries: !!(res.queries && res.queries.length), batch: !!(res.batch && res.batch.length), exceptions: !!(res.exceptions && res.exceptions.length) };
    return { configured: true, at: new Date(now()).toISOString(), settings: { slow_form_ms: s.slow_form_ms, slow_query_ms: s.slow_query_ms },
      kpis: { form_loads: loads, p95_ms: overall ? overall.p95_now : null, p95_normal: overall ? overall.p95_normal : null, slow_forms: formRows.filter((f) => f.slower).length, slow_queries: queries.length,
        batch_in_business_hours: batch.filter((b) => b.business_hours_runs > 0 && b.avg_ms >= 60000).length, users: userRows.length, users_slower: userRows.filter((u) => u.slower).length, errors: exceptions.reduce((n, e) => n + e.count, 0) },
      hourly: (res.hourly || []).map((r) => ({ t: r.h, loads: num(r.n), p95_ms: Math.round(num(r.p95)) })), forms: formRows, users: userRows, queries, batch, exceptions, findings, streams, seen,
      errors: keys.filter((k) => res['err_' + k]).map((k) => k + ': ' + res['err_' + k]),
      note: 'From Dynamics 365 telemetry in Application Insights - the last 24 hours against each form\'s and each person\'s own 7 days. Indicators to look at, not proof; a person decides what to change.' };
  }
  async function view({ refresh } = {}) {
    if (!configured()) return { configured: false, note: 'Not connected yet. 1) Dynamics 365: System administration → Setup → Monitoring and telemetry parameters - switch telemetry on and add the Application Insights connection (the environment\'s Application Insights resource). 2) Microsoft Entra ID: an app registration with a client secret, given only the Reader (or Monitoring Reader) role on that Application Insights resource. 3) Here (administrator): the Application ID of the Application Insights resource (API Access), the tenant ID, the client ID and the secret.' };
    if (!refresh && cache && now() - cache.at < CACHE_MS) return cache.v;
    try { const v = await read(); cache = { at: now(), v }; return v; } catch (e) {
      if (L.every) L.every('dynperf.read', 600000, 'warn', 'dynamics perf: read failed', { err: String(e.message).slice(0, 200) }); else L.warn('dynamics perf: read failed', { err: String(e.message).slice(0, 200) });
      if (codeOf(e) >= 400 && codeOf(e) < 600) throw e; throw new HttpError(502, 'Application Insights could not be read: ' + String(e.message).slice(0, 160));
    }
  }
  async function test() { const r = await query('union pageViews, customEvents, dependencies | where timestamp > ago(1d) | summarize n = count()'); return { ok: true, events_24h: num(r[0] && r[0].n) }; }
  // for the copilot: no person - findings about one person become a count
  async function forAI() { const v = await view(); if (!v.configured) return v; const { users, ...rest } = v; void users;
    return Object.assign(rest, { findings: v.findings.map((f) => (f.who ? { id: 'user', severity: f.severity, title: f.title, todo: f.todo } : f)) }); }
  return { view, test, setSettings, publicSettings, configured, forAI };
}

function register(api, deps) {
  if (!deps.state) return;
  const P = prefixOf(deps), X = createDynPerf(deps); deps.dynPerf = X;
  const named = (ctx) => (RANK[String(ctx.role || '').toLowerCase()] || 0) >= RANK.operator;
  // counts, forms, queries and batch for any signed-in user; user names for operators and above (PDPL), every view audited
  api.route('GET', `${P}/netops/dynamics/perf`, wrap(deps, null, async (ctx) => {
    const v = await X.view({ refresh: String((ctx.query || {}).refresh || '') === '1' }), canName = named(ctx);
    const out = !v.configured ? v : Object.assign({}, v, { named: canName, users: canName ? v.users : { hidden: true, count: v.users.length },
      findings: v.findings.map((f) => (f.who && !canName ? Object.assign({}, f, { who: undefined, id: 'user' }) : f)) });
    audit(ctx, 'netops.dynamics.perf.view', 'dynamics', { named: canName, configured: !!v.configured });
    return out;
  }));
  api.route('GET', `${P}/netops/dynamics/perf/settings`, wrap(deps, 'admin', () => X.publicSettings()));
  api.route('PUT', `${P}/netops/dynamics/perf/settings`, wrap(deps, 'admin', (ctx) => {
    const src = ctx.body || {};
    const b = body(src).str('app_id', { max: 36, re: GUID, msg: 'app_id must be the Application ID (a GUID) from the Application Insights resource → API Access' })
      .str('tenant_id', { max: 36, re: GUID, msg: 'tenant_id must be the Entra tenant ID (a GUID)' }).str('client_id', { max: 36, re: GUID, msg: 'client_id must be the app registration\'s Application (client) ID (a GUID)' })
      .str('client_secret', { max: 512 }).int('slow_form_ms', { min: 500, max: 120000 }).int('slow_query_ms', { min: 100, max: 600000 }).done();
    if (src.names !== undefined) { if (!src.names || typeof src.names !== 'object' || Array.isArray(src.names)) throw new HttpError(400, 'names must be an object');
      const nb = body(src.names); for (const k of Object.keys(DEFAULT_NAMES)) nb.str(k, { max: 64 }); b.names = nb.done(); }
    const s = X.setSettings(b, ctx.user);
    audit(ctx, 'netops.dynamics.perf.settings', 'dynamics', { app_id: s.app_id, tenant_id: s.tenant_id, client_id: s.client_id, secret_changed: !!b.client_secret, slow_form_ms: s.slow_form_ms, slow_query_ms: s.slow_query_ms, names: b.names || null });
    return s;
  }));
  api.route('POST', `${P}/netops/dynamics/perf/test`, wrap(deps, 'admin', async (ctx) => {
    if (!X.configured()) throw new HttpError(409, 'set the Application ID, tenant ID, client ID and secret first');
    let r; try { r = await X.test(); } catch (e) { audit(ctx, 'netops.dynamics.perf.test', 'dynamics', { ok: false, error: String(e.message).slice(0, 200) }); throw e; }
    audit(ctx, 'netops.dynamics.perf.test', 'dynamics', r); return r;
  }));
}

module.exports = { register, createDynPerf, robustZ, baselines, classify, advise, kql, median, bizHour, DEFAULT_NAMES };
