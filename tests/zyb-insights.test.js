// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// The deterministic insights of the dashboards (ui/vendor/zyb-insights.js) with exact expected outputs on SYNTHETIC series: an anomaly
// found and not found, a significant and a non-significant trend, a forecast only when the history is long enough, a change point,
// "needs N more days" when the data is short, and no NaN / Infinity on an empty or a constant series.
// Run: node --test tests/zyb-insights.test.js
const { test } = require('node:test');
const assert = require('node:assert/strict');
const I = require('../ui/vendor/zyb-insights.js');

const QUIET = [10, 11, 9, 10, 12, 10, 11, 9, 10, 10, 11];
// every number anywhere in a result is finite (no NaN, no Infinity)
function finite(x, where) {
  if (typeof x === 'number') assert.ok(Number.isFinite(x), 'not finite at ' + where);
  else if (x && typeof x === 'object') for (const k of Object.keys(x)) finite(x[k], where + '.' + k);
}

test('anomaly: the latest point found, and not found', () => {
  const a = I.latest(QUIET.concat([40]));
  assert.deepEqual([a.ok, a.n, a.value, a.median, a.scale, a.z, a.unusual, a.direction], [true, 11, 40, 10, 1.483, 20.23, true, 'up']);
  assert.deepEqual(a.usual, [4.81, 15.19]);
  const b = I.latest(QUIET.concat([12]));
  assert.deepEqual([b.z, b.unusual], [1.35, false]);
  const all = I.anomalies(QUIET.concat([40]));
  assert.deepEqual(all.anomalies.map((p) => [p.i, p.v, p.z]), [[11, 40, 20.23]]);
  assert.deepEqual([all.median, all.lo, all.hi], [10, 4.811, 15.189]);
  assert.equal(I.anomalies(QUIET.concat([12])).anomalies.length, 0);
  // nulls (not read) are skipped, never counted as 0
  assert.equal(I.anomalies([null, 10, 11, 9, 10, 12, 10, 11, 9, null, 10]).n, 9);
});

test('trend: Theil-Sen + Mann-Kendall significance', () => {
  const up = I.trend([1, 2, 3, 4, 5, 6, 7, 8]);
  assert.deepEqual([up.slope, up.S, up.z, up.p, up.significant, up.direction, up.change], [1, 28, 3.34, 0.0008, true, 'rising', 7]);
  const flat = I.trend([5, 7, 5, 7, 6, 5, 7, 6, 5, 7, 6, 5]);
  assert.deepEqual([flat.slope, flat.S, flat.p, flat.significant, flat.direction], [0, -3, 0.8827, false, 'flat']);
  // one outlier does not move the Theil-Sen slope
  assert.equal(I.trend([1, 2, 3, 4, 50, 6, 7, 8]).slope, 1);
});

test('forecast: only with 14 points or more, with an interval', () => {
  const lin = Array.from({ length: 14 }, (_, i) => 2 * i);
  const short = I.forecast(lin.slice(0, 13));
  assert.deepEqual([short.ok, short.need, short.text], [false, 1, 'needs 1 more day of history (13 of 14)']);
  const f = I.forecast(lin, { h: 3 });
  assert.deepEqual([f.ok, f.alpha, f.beta, f.phi, f.interval, f.sigma], [true, 0.8, 0.2, 0.9, 80, 0.806]);
  assert.deepEqual(f.points, [{ step: 1, v: 27.11, lo: 26.08, hi: 28.15 }, { step: 2, v: 28.28, lo: 26.86, hi: 29.7 }, { step: 3, v: 29.32, lo: 27.52, hi: 31.12 }]);
  assert.ok(f.points.every((p, i) => i === 0 || p.hi - p.lo > f.points[i - 1].hi - f.points[i - 1].lo), 'the cone widens');
  // counts never forecast below zero
  assert.ok(I.forecast([9, 8, 7, 6, 5, 4, 3, 2, 1, 1, 0, 0, 0, 0], { h: 7 }).points.every((p) => p.lo >= 0 && p.v >= 0));
});

test('change point: one mean shift, kept only when it stands out', () => {
  const c = I.changePoint([5, 6, 5, 4, 5, 6, 5, 15, 16, 15, 14, 15, 16, 15]);
  assert.deepEqual([c.found, c.index, c.before, c.after, c.shift, c.t], [true, 7, 5.143, 15.143, 10, 27.11]);
  const none = I.changePoint([4, 6, 5, 5, 4, 6, 5, 5, 4, 6, 5, 5]);
  assert.deepEqual([none.found, none.t], [false, 0.78]);
  assert.equal(I.changePoint([1, 2, 3]).ok, false);
});

test('insufficient data: "needs N more days", nothing invented', () => {
  const L = I.insightsFor({ name: 'Posture', values: [70, 71, 72] });
  assert.equal(L.length, 1);
  assert.deepEqual([L[0].kind, L[0].sev, L[0].needMore, L[0].need], ['need', 'info', true, 6]);
  assert.equal(L[0].statement, 'Posture: needs 6 more days of history (3 of 9) before anything is judged.');
  const mid = I.insightsFor({ name: 'Alerts', values: QUIET.concat([10]) });
  assert.ok(mid.some((x) => x.kind === 'forecast-need' && /needs 2 more days of history \(12 of 14\)/.test(x.statement)));
  assert.ok(!mid.some((x) => x.kind === 'forecast'), 'no forecast drawn on 12 points');
  assert.ok(mid.every((x) => x.computed && x.method && x.window), 'every insight names its method and window');
});

test('insights of a series: severity follows the bad direction, ranked', () => {
  const bad = I.insightsFor({ name: 'Open alerts', values: QUIET.concat([40]), goodWhen: 'down', page: 'soc-overview.html' });
  const an = bad.find((x) => x.kind === 'anomaly');
  assert.equal(an.sev, 'high'); assert.equal(an.statement, 'Open alerts is 40 - unusually high against its own history (usually 4.8 to 15.2).');
  assert.deepEqual(an.evidence, [['latest', '40'], ['median', '10'], ['robust z', '20.23'], ['baseline', '11 points']]);
  const good = I.insightsFor({ name: 'Coverage', values: QUIET.concat([40]), goodWhen: 'up' });
  assert.equal(good.find((x) => x.kind === 'anomaly').sev, 'info', 'unusual in the good direction is a note');
  const top = I.rank(bad.concat(I.insightsFor({ name: 'X', values: [1] })), 5);
  assert.equal(top[0].kind, 'anomaly'); assert.equal(top[top.length - 1].needMore, true, 'needs-more items last');
});

test('correlation, risk fusion and what changed', () => {
  const s = I.spearman([1, 2, 3, 4, 5, 6, 7, 8], [2, 4, 6, 8, 10, 12, 14, 13]);
  assert.deepEqual([s.rho, s.strength, s.direction], [0.976, 'strong', 'together']); assert.match(s.caveat, /not causation/);
  assert.equal(I.spearman([1, 2, 3], [3, 2, 1]).ok, false);
  const f = I.fuse([{ name: 'a', weight: 2, value: 1 }, { name: 'b', weight: 1, value: 0.5 }, { name: 'c', weight: 1, value: null }]);
  assert.deepEqual([f.score, f.band, f.factors.map((x) => [x.name, x.points]), f.not_read], [83, 'high', [['a', 66.7], ['b', 16.7]], ['c']]);
  assert.equal(I.fuse([{ name: 'a', value: null }]).score, null, 'nothing read: no score, never 0');
  const c = I.compare({ x: 10, y: 5, z: 3 }, { x: 5, y: 5, z: 6 }, { goodWhen: { x: 'down', z: 'down' } });
  assert.deepEqual(c.changes.map((r) => [r.key, r.delta, r.pct, r.worse, r.share]), [['x', 5, 100, true, 66.7], ['z', -3, -50, false, 33.3]]);
});

test('no NaN or Infinity on empty or constant series', () => {
  const C = Array(16).fill(5), E = [], Z = Array(16).fill(0);
  for (const s of [C, E, Z, [null, null], [5]]) {
    for (const fn of ['anomalies', 'latest', 'trend', 'forecast', 'changePoint']) finite(I[fn](s), fn);
    finite(I.insightsFor({ name: 'S', values: s }), 'insightsFor'); finite(I.spearman(s, C), 'spearman');
  }
  assert.equal(I.anomalies(C).anomalies.length, 0); assert.equal(I.trend(C).significant, false); assert.equal(I.changePoint(C).found, false);
  assert.deepEqual(I.forecast(C, { h: 2 }).points, [{ step: 1, v: 5, lo: 5, hi: 5 }, { step: 2, v: 5, lo: 5, hi: 5 }]);
  const st = I.insightsFor({ name: 'Flat', values: C });
  assert.ok(st.some((x) => x.kind === 'steady' && /within its usual range/.test(x.statement)));
  assert.equal(I.fmt(NaN), 'not read'); assert.equal(I.fmt(Infinity), 'not read');
});
