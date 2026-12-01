// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Dynamics 365 performance (engine/netops/dynamics-perf.js): the robust baselines (each form / user against its own 7 days),
// where a slowdown sits (one form for everyone, one person against colleagues, everything at once), the advisor; the
// Application Insights read through a fake fetch (Entra client credentials, fixed KQL - a page filter never reaches it,
// admin names checked as identifiers); roles (names for operators only, PDPL), validation 400s naming the field, the
// secret never returned or logged, audit records, the unconfigured state. SYNTHETIC data only.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const D = require('../engine/netops/dynamics-perf');
const { fakeApi, tmpDir, quietLog } = require('./soc-fakes');
const { createState } = require('../engine/soc/state');

const { NOW, days, world, fakeFetch, SET } = require('./dynamics-perf-fixtures');
function setup(o = {}) {
  const dir = tmpDir(), state = createState({ dir, log: quietLog }), calls = [], logs = [];
  const log = { info: (m, x) => logs.push(JSON.stringify([m, x])), warn: (m, x) => logs.push(JSON.stringify([m, x])), error: (m, x) => logs.push(JSON.stringify([m, x])) };
  const config = { _paths: { secrets: path.join(dir, 'secrets.json') }, secrets: {} };
  const deps = { state, log, config, now: () => NOW, dynPerfFetch: fakeFetch(o.world || world(), calls, o) };
  const api = fakeApi({ realRanks: true }); D.register(api, deps);
  return { api, deps, calls, logs, dir, done: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

test('robust z and baselines: each key against its own 7 days; too few loads or days is not judged', () => {
  assert.equal(D.median([3, 1, 2]), 2); assert.equal(D.robustZ([1, 2], 9), null, 'fewer than 3 days');
  const z = D.robustZ([2000, 2100, 1900, 2050, 2000, 1950, 2100], 9000); assert.ok(z.z >= 3 && z.normal === 2000);
  assert.ok(D.robustZ([800, 800, 800, 800], 830).z < 3, 'a steady history does not turn 30 ms into an alarm (floor)');
  const b = D.baselines([...days('A', [100, 110, 90], 1000), { key: 'B', day: 0, n: 2, p95: 9000 }, { key: 'B', day: 1, n: 40, p95: 100 }, { key: 'B', day: 2, n: 40, p95: 100 }, { key: 'B', day: 3, n: 40, p95: 100 }]);
  assert.equal(b.find((x) => x.key === 'A').slower, true); assert.equal(b.find((x) => x.key === 'B').slower, false, '2 loads now: not judged');
  assert.equal(D.bizHour(9, 0), true); assert.equal(D.bizHour(9, 5), false, 'Friday'); assert.equal(D.bizHour(18, 1), false);
});

test('classify and advise: one form for everyone, one person against colleagues, everything at once; queries by total time; batch in business hours', () => {
  const W = world(), forms = D.baselines(W['by key = f, day']), users = D.baselines(W['by key = u, day']), overall = D.baselines(W["by key = 'all', day"])[0];
  const userForm = W['by u, f'].map((r) => ({ user: r.u, form: r.f, n: r.n, p95: r.p95 }));
  const where = D.classify({ forms, users, userForm, overall });
  assert.deepEqual(where.map((w) => w.kind + ':' + (w.form || w.who)).sort(), ['form:PayrollReport', 'user:nora.syn']);
  const all = D.classify({ forms: forms.map((f) => Object.assign({}, f, { slower: true })), users, userForm, overall: Object.assign({}, overall, { slower: true }) });
  assert.deepEqual(all.map((w) => w.kind), ['everything'], 'everything slow at once: the service or the path, not one form or person');
  const queries = [{ id: 'a', count: 40, avg_ms: 6500, max_ms: 21000, total_ms: 260000, context: 'PayrollReport' }, { id: 'b', count: 4, avg_ms: 2500, max_ms: 3000, total_ms: 10000 }];
  const F = D.advise({ where, queries, batch: [{ name: 'Payroll calculation', runs: 5, avg_ms: 300000, failures: 1, business_hours_runs: 3 }], exceptions: [], slowFormMs: 3000 });
  assert.ok(F.find((f) => f.id === 'form:PayrollReport').todo.some((t) => /Trace parser/.test(t)));
  assert.ok(F.find((f) => f.id === 'user:nora.syn').todo.some((t) => /PC and connection/.test(t)) && /not a judgement/.test(F.find((f) => f.who).todo.join(' ')));
  assert.match(F.find((f) => f.id === 'query:a').title, /96% of the slow-query time/);
  assert.ok(F.some((f) => f.id === 'batch:Payroll calculation' && /Reschedule/.test(f.todo[0])) && F.some((f) => f.id === 'batchfail:Payroll calculation'));
  assert.ok(D.advise({ where: all, queries: [], batch: [], exceptions: [], slowFormMs: 3000 })[0].link === 'dynamics-diagnosis.html');
});

test('KQL: fixed templates; an admin name must be a plain identifier; a source outside the list is refused', () => {
  const K = D.kql(D.DEFAULT_NAMES, { slow_form_ms: 3000, slow_query_ms: 2000 });
  assert.match(K.form_days, /^pageViews \| where timestamp > ago\(8d\)/); assert.match(K.queries, /dependencies \| where type == 'SQL'/); assert.match(K.batch, /customDimensions\['jobName'\]/);
  assert.throws(() => D.kql(Object.assign({}, D.DEFAULT_NAMES, { form_name: "x'] | take 1 //" }), {}), /plain identifier/);
  assert.throws(() => D.kql(Object.assign({}, D.DEFAULT_NAMES, { form_source: 'traces | take 1' }), {}), /unknown source/);
  assert.throws(() => D.kql(Object.assign({}, D.DEFAULT_NAMES, { batch_event: "a' or 1==1" }), {}), /plain identifier/);
});

test('not connected: says what to switch on; nothing is read', async () => {
  const h = setup(); try {
    const r = await h.api.call('GET', '/api/soc/netops/dynamics/perf', { role: 'viewer', user: 'vera.syn' });
    assert.equal(r.status, 200); assert.equal(r.body.configured, false); assert.match(r.body.note, /Monitoring and telemetry parameters/); assert.match(r.body.note, /Reader/);
    assert.equal(h.calls.length, 0);
  } finally { h.done(); }
});

test('settings: admin only, validated (400 naming the field), audited; the secret is stored sealed-path, never returned or logged', async () => {
  const h = setup(); try {
    assert.equal((await h.api.call('PUT', '/api/soc/netops/dynamics/perf/settings', { role: 'operator', user: 'nora.syn', body: SET })).status, 403);
    assert.equal((await h.api.call('GET', '/api/soc/netops/dynamics/perf/settings', { role: 'operator', user: 'nora.syn' })).status, 403);
    let r = await h.api.call('PUT', '/api/soc/netops/dynamics/perf/settings', { role: 'admin', user: 'syed.syn', body: Object.assign({}, SET, { app_id: 'not-a-guid' }) }); assert.equal(r.status, 400); assert.match(r.body.error, /app_id/);
    r = await h.api.call('PUT', '/api/soc/netops/dynamics/perf/settings', { role: 'admin', user: 'syed.syn', body: { slow_form_ms: 5 } }); assert.equal(r.status, 400); assert.match(r.body.error, /slow_form_ms/);
    r = await h.api.call('PUT', '/api/soc/netops/dynamics/perf/settings', { role: 'admin', user: 'syed.syn', body: { names: { form_name: 'name; drop' } } }); assert.equal(r.status, 400); assert.match(r.body.error, /names\.form_name/);
    r = await h.api.call('PUT', '/api/soc/netops/dynamics/perf/settings', { role: 'admin', user: 'syed.syn', body: { names: { query_source: 'traces' } } }); assert.equal(r.status, 400); assert.match(r.body.error, /names\.query_source/);
    r = await h.api.call('PUT', '/api/soc/netops/dynamics/perf/settings', { role: 'admin', user: 'syed.syn', body: Object.assign({}, SET, { evil: 1, names: { batch_name: 'JobName' } }) });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.secret_set, true); assert.equal(r.body.names.batch_name, 'JobName'); assert.equal(r.body.evil, undefined);
    assert.ok(!JSON.stringify(r.body).includes(SET.client_secret), 'the secret is never returned');
    assert.ok(JSON.parse(fs.readFileSync(path.join(h.dir, 'secrets.json'), 'utf8')).dynamics_perf.client_secret === SET.client_secret, 'kept in secrets.json');
    const a = h.api.audits.find((x) => x.action === 'netops.dynamics.perf.settings'); assert.ok(a && a.detail.secret_changed === true && !JSON.stringify(a).includes(SET.client_secret));
    assert.ok(!h.logs.join(' ').includes(SET.client_secret), 'never logged');
    r = await h.api.call('GET', '/api/soc/netops/dynamics/perf/settings', { role: 'admin', user: 'syed.syn' }); assert.ok(!JSON.stringify(r.body).includes(SET.client_secret));
    r = await h.api.call('POST', '/api/soc/netops/dynamics/perf/test', { role: 'admin', user: 'syed.syn' }); assert.equal(r.status, 200); assert.equal(r.body.events_24h, 1234);
    assert.ok(h.api.audits.some((x) => x.action === 'netops.dynamics.perf.test' && x.detail.ok));
    assert.equal((await h.api.call('POST', '/api/soc/netops/dynamics/perf/test', { role: 'operator', user: 'nora.syn' })).status, 403);
    const tok = h.calls.find((c) => /login\.microsoftonline\.com\/00000000-0000-4000-8000-000000000002\/oauth2\/v2\.0\/token/.test(c.url));
    assert.ok(tok && /scope=https%3A%2F%2Fapi\.applicationinsights\.io%2F\.default/.test(tok.body) && /grant_type=client_credentials/.test(tok.body), 'Entra client credentials, App Insights scope');
  } finally { h.done(); }
});

test('the view: forms, queries (redacted, by total time), batch, findings; names only for operators (PDPL); audited; a page filter never reaches the KQL', async () => {
  const h = setup(); try {
    await h.api.call('PUT', '/api/soc/netops/dynamics/perf/settings', { role: 'admin', user: 'syed.syn', body: SET });
    const v = (await h.api.call('GET', '/api/soc/netops/dynamics/perf?form=x%27%20%7C%20take', { role: 'viewer', user: 'vera.syn' })).body;
    assert.equal(v.configured, true); assert.equal(v.kpis.slow_forms, 1); assert.equal(v.kpis.users_slower, 1); assert.equal(v.kpis.batch_in_business_hours, 1);
    assert.equal(v.forms.find((f) => f.form === 'PayrollReport').slower, true); assert.equal(v.queries[0].context, 'PayrollReport');
    assert.ok(!/Sup3rS3cret/.test(JSON.stringify(v)), 'a password inside a SQL statement is redacted');
    assert.equal(v.users.hidden, true); assert.ok(!/nora\.syn/.test(JSON.stringify(v)), 'a viewer sees no name');
    assert.ok(v.findings.some((f) => f.id === 'user' && !f.who), 'the per-person finding is there, unnamed');
    assert.ok(h.calls.filter((c) => /applicationinsights/.test(c.url)).every((c) => !/x'/.test(JSON.parse(c.body).query) && JSON.parse(c.body).timespan === 'P8D'), 'nothing from the request reaches the KQL');
    const o = (await h.api.call('GET', '/api/soc/netops/dynamics/perf?refresh=1', { role: 'operator', user: 'nora.syn' })).body;
    assert.equal(o.users.find((u) => u.who === 'nora.syn').slower, true); assert.ok(o.findings.some((f) => f.who === 'nora.syn'));
    assert.ok(h.api.audits.some((a) => a.action === 'netops.dynamics.perf.view' && a.detail.named === true) && h.api.audits.some((a) => a.action === 'netops.dynamics.perf.view' && a.detail.named === false));
    assert.ok(o.seen.forms && o.seen.queries && o.streams.length === 2);
  } finally { h.done(); }
});

test('Microsoft refusals become a clear 502 the administrator can act on', async () => {
  let h = setup({ signin: false }); try {
    await h.api.call('PUT', '/api/soc/netops/dynamics/perf/settings', { role: 'admin', user: 'syed.syn', body: SET });
    const r = await h.api.call('GET', '/api/soc/netops/dynamics/perf', { role: 'operator', user: 'nora.syn' }); assert.equal(r.status, 502); assert.match(r.body.error, /tenant ID, client ID and secret/);
  } finally { h.done(); }
  h = setup({ read403: true }); try {
    await h.api.call('PUT', '/api/soc/netops/dynamics/perf/settings', { role: 'admin', user: 'syed.syn', body: SET });
    const r = await h.api.call('POST', '/api/soc/netops/dynamics/perf/test', { role: 'admin', user: 'syed.syn' }); assert.equal(r.status, 502); assert.match(r.body.error, /Reader role/);
    assert.ok(h.api.audits.some((a) => a.action === 'netops.dynamics.perf.test' && a.detail.ok === false));
  } finally { h.done(); }
});

