// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
const { guard: guardJob } = require('../util/errors');
/*
 * Network node history (GET {P}/netops/npm/history) - the estate-wide counts of the NPM summary (GET {P}/netops/npm) kept as
 * 10-minute samples for 8 days, so the NOC Overview, NOC Summary and Network Dashboard can show a trend and the deterministic
 * insights (ui/vendor/zyb-insights.js) next to today's figures. COUNTS ONLY: no node name, address or site is stored.
 *   sample()     one sample of the counts from the NPM view; nothing is polled here (the poller's last results are read).
 *                Before the poller has read any device, the state counts are null ("not sampled"), never 0.
 *   history(q)   { days 1..8, step day | hour, metric? } -> one bucket per Riyadh day or per hour, each metric the mean of its
 *                samples in the bucket, null when none was taken; the number of samples per bucket.
 *   start()      a self-rescheduling loop through util/errors guard (rescheduled in finally).
 */
const MIN = 60000, H = 3600000, DAY = 86400000, RIYADH = 3 * H, KEEP = 8 * DAY, SLOT = 10 * MIN;
// metric id, label, which way is bad
const METRICS = [
  ['up', 'Nodes up', 'down'], ['warning', 'Nodes in warning', 'up'], ['critical', 'Nodes down or critical', 'up'],
  ['unknown', 'Nodes not polled yet', 'up'], ['hot_interfaces', 'Interfaces at 70 % or more', 'up'], ['total', 'Nodes managed', 'none'],
];
const IDS = METRICS.map((m) => m[0]), LABEL = Object.fromEntries(METRICS.map((m) => [m[0], m[1]]));
const fin = (v) => typeof v === 'number' && Number.isFinite(v);

// the counts of one NPM view: state counts only once the poller has read something (null before: not sampled)
function countsOf(v) {
  const c = (v && v.counts) || {}, polled = !!(v && v.polled), n = (x) => (polled && fin(x) ? x : polled ? 0 : null);
  return { up: n(c.up), warning: n(c.warning), critical: n(c.critical), unknown: polled ? (c.unknown || 0) + (c.unpolled || 0) : null,
    hot_interfaces: polled && fin(v.high_interfaces) ? v.high_interfaces : null, total: v && fin(v.total) ? v.total : null };
}

function createNpmHistory({ state, view, now } = {}) {
  if (!state || typeof view !== 'function') throw new Error('npm history needs state and view');
  const NOW = now || Date.now, col = state.collection('npm_samples');
  function sample() {
    const t = NOW(), m = countsOf(view()), id = 's' + Math.floor(t / SLOT);
    col.put({ id, t, m });
    for (const x of col.all()) if (t - x.t > KEEP) col.remove(x.id);
    return { id, at: new Date(t).toISOString(), measured: Object.values(m).filter((v) => v != null).length };
  }
  function history(q = {}) {
    const t = NOW(), days = q.days || 7, step = q.step === 'hour' ? H : DAY, ids = q.metric ? [q.metric] : IDS;
    const startOf = (x) => (step === DAY ? Math.floor((x + RIYADH) / DAY) * DAY - RIYADH : Math.floor(x / H) * H);
    const from = startOf(t - (days - 1) * DAY), hist = col.all().filter((x) => x.t >= from && x.t <= t && x.m), keys = [];
    for (let b = from; b <= t; b += step) keys.push(b);
    const acc = keys.map(() => ({ n: 0, s: {} }));
    for (const x of hist) {
      const i = Math.floor((startOf(x.t) - from) / step); if (i < 0 || i >= keys.length) continue; acc[i].n++;
      for (const id of ids) { const v = x.m[id]; if (fin(v)) { const a = acc[i].s[id] = acc[i].s[id] || [0, 0]; a[0] += v; a[1]++; } }
    }
    const series = {}; for (const id of ids) series[id] = acc.map((a) => (a.s[id] ? Math.round(100 * a.s[id][0] / a.s[id][1]) / 100 : null));
    return { at: new Date(t).toISOString(), days, step: step === DAY ? 'day' : 'hour', buckets: keys.map((b) => new Date(b).toISOString()), samples: acc.map((a) => a.n),
      series, labels: Object.fromEntries(ids.map((id) => [id, LABEL[id]])), bad_when: Object.fromEntries(METRICS.filter((m) => ids.includes(m[0])).map((m) => [m[0], m[2]])),
      total_samples: hist.length, note: 'Counts of the network nodes the AI Network Engineer polls, one sample every 10 minutes, kept 8 days. Null = not sampled.' };
  }
  let timer = null;
  function start({ firstMs = 5 * MIN, everyMs = SLOT } = {}) {
    stop();
    const run = guardJob('netops.npm-history.sample', sample);
    const loop = async () => { try { await run(); } finally { timer = setTimeout(loop, everyMs); if (timer.unref) timer.unref(); } };
    timer = setTimeout(loop, firstMs); if (timer.unref) timer.unref();
  }
  function stop() { if (timer) clearTimeout(timer); timer = null; }
  return { sample, history, start, stop };
}

module.exports = { createNpmHistory, countsOf, METRICS, IDS };
