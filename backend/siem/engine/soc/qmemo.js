// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Shared answers for the heavy read routes (flows, mail, browsing, host map ...) - from the field: pages that ran a dozen
 * ClickHouse aggregations per load, again for every visitor and again for callers arriving at the same moment, and one failed
 * panel turned the whole page into an error.
 *   createMemo({ ttl, max, now }).get(key, fn)   callers with the same key at the same moment share ONE fn() run; a success
 *                                               is kept for ttl ms; a failure is never kept (the next caller runs fn again)
 *   panels(tasks)                                run [[tag, promise | value | null], ...] side by side; each failure is caught on its
 *                                               own → { values: {tag: rows | null}, unavailable: [tags] }; when EVERY panel failed
 *                                               the first error is thrown (the store is down: the route says so, as before). A
 *                                               plain value (not a promise) is passed through and does not count as a query.
 */
function createMemo({ ttl = 60000, max = 100, now } = {}) {
  const clock = now || Date.now, m = new Map();
  function get(key, fn) {
    const t = clock(), c = m.get(key);
    if (c && (c.p || t - c.at < ttl)) return c.p || Promise.resolve(c.v);
    const e = { at: t };
    e.p = Promise.resolve().then(fn).then((v) => { e.v = v; e.at = clock(); e.p = null; return v; },
      (err) => { if (m.get(key) === e) m.delete(key); throw err; });
    m.delete(key); m.set(key, e);
    while (m.size > max) m.delete(m.keys().next().value);
    return e.p;
  }
  return { get, clear: () => m.clear(), size: () => m.size };
}

async function panels(tasks) {
  const isP = (p) => p && typeof p.then === 'function';
  const live = tasks.filter(([, p]) => isP(p));
  const res = await Promise.all(live.map(([tag, p]) => Promise.resolve(p).then((v) => ({ tag, ok: true, v }), (e) => ({ tag, ok: false, e }))));
  const bad = res.filter((r) => !r.ok);
  if (live.length && bad.length === live.length) throw bad[0].e;
  const values = {}; for (const [tag, p] of tasks) values[tag] = isP(p) ? null : p === null || p === undefined ? undefined : p;
  for (const r of res) values[r.tag] = r.ok ? r.v : null;
  return { values, unavailable: bad.map((r) => r.tag), errors: bad.map((r) => r.tag + ': ' + String((r.e && r.e.message) || r.e).slice(0, 160)) };
}

module.exports = { createMemo, panels };
