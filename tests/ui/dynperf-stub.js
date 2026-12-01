// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Dynamics 365 performance for the page tests, through the REAL engine (backend/siem/engine/netops/dynamics-perf.js) over the
// SYNTHETIC Application Insights world of its own tests: PayrollReport slow for everyone (its name carries hostile markup here),
// nora.syn slower than colleagues, a slow query, a heavy batch job in business hours.
//   const DP = dynPerf({ everything?: true, userOnly?: true, configured?: false })
//   await DP.get(role) → { status, body }   GET /api/soc/netops/dynamics/perf as that role
//   DP.engine                               the engine (forAI for the copilot's dynamics_performance tool)
const path = require('path'), fs = require('fs'), os = require('os');
const SIEM = path.resolve(__dirname, '../../backend/siem');
const XSS = '<img src=x onerror="window.__xss=1">';
function dynPerf(o = {}) {
  const D = require(path.join(SIEM, 'engine/netops/dynamics-perf')), FX = require(path.join(SIEM, 'tests/dynamics-perf-fixtures'));
  const { fakeApi, quietLog } = require(path.join(SIEM, 'tests/soc-fakes')), { createState } = require(path.join(SIEM, 'engine/soc/state'));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dynperf-ui-')), state = createState({ dir, log: quietLog });
  // the hostile form name; optionally every form slower at once (the service / path)
  let W = JSON.parse(JSON.stringify(FX.world()).split('PayrollReport').join('PayrollReport ' + XSS.replace(/"/g, '\\"')));
  if (o.everything) { const k = 'by key = f, day'; W[k] = W[k].map((r) => (r.day === 0 ? Object.assign({}, r, { p95: r.p95 * 5 }) : r)); const a = "by key = 'all', day"; W[a] = W[a].map((r) => (r.day === 0 ? Object.assign({}, r, { p95: 8000 }) : r)); }
  if (o.userOnly) { const k = 'by key = f, day'; W[k] = W[k].map((r) => (r.day === 0 && /^PayrollReport/.test(r.key) ? Object.assign({}, r, { p95: 2050 }) : r)); }
  const config = { secrets: o.configured === false ? {} : { dynamics_perf: { client_secret: FX.SET.client_secret } } };
  const deps = { state, log: quietLog, config, now: () => FX.NOW, dynPerfFetch: FX.fakeFetch(W, []) };
  if (o.configured !== false) state.collection('dyn_perf').put({ id: 'settings', app_id: FX.SET.app_id, tenant_id: FX.SET.tenant_id, client_id: FX.SET.client_id });
  const api = fakeApi({ realRanks: true }); D.register(api, deps);
  return { engine: deps.dynPerf, get: (role) => api.call('GET', '/api/soc/netops/dynamics/perf', { role: role || 'operator', user: (role || 'operator') + '.syn' }), cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}
module.exports = { dynPerf, XSS };
