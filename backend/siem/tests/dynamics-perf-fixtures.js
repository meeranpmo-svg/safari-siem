// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// SYNTHETIC Application Insights telemetry for the Dynamics 365 performance tests (engine/netops/dynamics-perf.js), shared
// with the copilot and AI-security tests: a fake fetch that answers each fixed KQL template by a fragment of it.
const NOW = Date.parse('2026-12-01T09:00:00Z');
const G = (n) => '00000000-0000-4000-8000-00000000000' + n;
const days = (key, hist, now, n = 40) => [{ key, day: 0, n, p95: now }].concat(hist.map((p, i) => ({ key, day: i + 1, n, p95: p })));

// a synthetic telemetry world: PayrollReport slow for everyone, nora.syn slow against colleagues, a slow query with a password
function world() {
  const F = [...days('CustTable', [800, 820, 790, 810, 805, 800, 815], 820), ...days('PayrollReport', [2000, 2100, 1900, 2050, 2000, 1950, 2100], 9000), ...days('LedgerJournal', [1000, 1020, 990, 1010, 1000, 1005, 995], 1050)];
  const U = [...days('nora.syn', [900, 920, 880, 910, 905, 900, 915], 4000), ...days('omar.syn', [1000, 1010, 990, 1005, 1000, 995, 1010], 1020), ...days('sara.syn', [1000, 1010, 990, 1005, 1000, 995, 1010], 1010)];
  const UF = [['nora.syn', 'CustTable', 4000], ['nora.syn', 'LedgerJournal', 3800], ['nora.syn', 'PayrollReport', 9100], ['omar.syn', 'CustTable', 820], ['omar.syn', 'LedgerJournal', 1050], ['omar.syn', 'PayrollReport', 9000],
    ['sara.syn', 'CustTable', 800], ['sara.syn', 'LedgerJournal', 1000], ['sara.syn', 'PayrollReport', 8800]].map(([u, f, p]) => ({ u, f, n: 10, p95: p }));
  return {
    'withsource=t': [{ t: 'pageViews', name: 'CustTable', n: 900 }, { t: 'dependencies', name: 'SQL', n: 40 }],
    'by key = f, day': F, 'by key = u, day': U, "by key = 'all', day": days('all', [1500, 1520, 1480, 1510, 1500, 1495, 1505], 1600, 300),
    'forms = dcount(f) by u': [{ u: 'nora.syn', n: 30, avg: 2500, p95: 4000, slow: 12, forms: 3 }, { u: 'omar.syn', n: 30, avg: 900, p95: 1020, slow: 2, forms: 3 }, { u: 'sara.syn', n: 30, avg: 880, p95: 1010, slow: 2, forms: 3 }],
    'users = dcount(u) by f': [{ f: 'PayrollReport', n: 30, avg: 6000, p50: 5500, p95: 9000, slow: 25, users: 3 }, { f: 'CustTable', n: 60, avg: 700, p50: 650, p95: 820, slow: 4, users: 3 }],
    'by u, f': UF, 'bin(timestamp, 1h)': [{ h: '2026-12-01T07:00:00Z', n: 50, p95: 1500 }, { h: '2026-12-01T08:00:00Z', n: 60, p95: 1700 }],
    'total = n * avg': [{ q: 'SELECT T1.WORKER FROM PAYROLLWORKER T1 WHERE T1.PERIOD >= ? password=Sup3rS3cret!', n: 40, avg: 6500, mx: 21000, c: 'PayrollReport' }, { q: 'SELECT * FROM CUSTTABLE', n: 4, avg: 2500, mx: 3000, c: 'CustTable' }],
    'runs = count()': [{ b: 'Payroll calculation', runs: 5, avg: 300000, mx: 420000, fails: 1, biz: 3 }],
    'exceptions | where': [{ t: 'XppException', n: 12 }],
    'ago(1d)': [{ n: 1234 }],
  };
}
function fakeFetch(W, calls, o = {}) {
  return async (url, opts) => {
    calls.push({ url, body: String(opts.body || '') });
    if (/login\.microsoftonline\.com/.test(url)) return o.signin === false ? { ok: false, status: 401, json: async () => ({ error: 'invalid_client' }) } : { ok: true, status: 200, json: async () => ({ access_token: 'tok-synthetic', expires_in: 3600 }) };
    if (o.read403) return { ok: false, status: 403, json: async () => ({ error: { message: 'forbidden' } }) };
    const q = JSON.parse(opts.body).query, key = Object.keys(W).find((k) => q.includes(k)), rows = key ? W[key] : [];
    const cols = rows.length ? Object.keys(rows[0]).map((name) => ({ name })) : [];
    return { ok: true, status: 200, json: async () => ({ tables: [{ name: 'PrimaryResult', columns: cols, rows: rows.map((r) => cols.map((c) => r[c.name])) }] }) };
  };
}

const SET = { app_id: G(1), tenant_id: G(2), client_id: G(3), client_secret: 'synthetic-secret-value-123' };
module.exports = { NOW, G, days, world, fakeFetch, SET };
