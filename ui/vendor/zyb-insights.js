// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
/* zyb-insights.js - deterministic, explainable machine learning in the browser over the data a page already has. NO model call,
 * nothing leaves the page. Every result names its numbers, its window and its method, and is labelled "computed from your data";
 * a series too short for a method says so ("needs N more days") and invents nothing. Pure functions (loadable in node for the
 * tests: module.exports), plus strip() that draws the "AI insights" strip in a page (textContent only, never innerHTML from data).
 *
 *   anomalies(series, {k, min, floor})   robust z-score per point: z = (x - median) / (1.4826 * MAD); |z| >= k (3.5) is unusual
 *   latest(series, {k, min, floor})      the LAST point against the points before it (same robust z)
 *   trend(series, {alpha, min})          Theil-Sen slope (median of pairwise slopes) + Mann-Kendall test (two-sided p, ties corrected)
 *   forecast(series, {h, min, phi, z})   Holt linear trend, damped (phi 0.9), alpha / beta picked on a fixed grid by one-step error;
 *                                        80 % interval from the one-step error; only with >= 14 points
 *   changePoint(series, {min, minSeg, t}) one mean shift (the first step of binary segmentation): the split with the largest
 *                                        between-segment sum of squares, kept when the shift is t >= 4 pooled standard errors
 *   compare(now, prev, {labels, goodWhen}) what changed between two readings, ranked by each metric's share of the total change
 *   spearman(a, b, {min})                rank correlation with tied ranks averaged; always carries "not causation"
 *   fuse(factors)                        a weighted risk score from named factors (value 0..1, weight), each one's points shown
 *   insightsFor(series, opts)            the insights above for one named series, ready for the strip
 *   rank(list, max) / strip(el, list, o) the top insights, drawn as the "AI insights" strip
 * A series is an array of numbers (null = not read, skipped) or of {t, v} points (t: ms, ISO date or label). */
(function (root, factory) {
  var api = factory(root);
  if (typeof module === 'object' && module.exports) module.exports = api; else root.zybInsights = api;
})(typeof window !== 'undefined' ? window : this, function (root) {
  'use strict';
  var MIN = { anomaly: 8, trend: 8, forecast: 14, change: 10, corr: 8 };
  var K = 3.5, ALPHA = 0.05, Z80 = 1.2816;
  var SEVW = { high: 3, medium: 2, low: 1, info: 0 };

  // ---- numbers ----
  function fin(v) { return typeof v === 'number' && isFinite(v); }
  function rnd(v, d) { if (!fin(v)) return null; var p = Math.pow(10, d == null ? 2 : d), r = Math.round(v * p) / p; return r === 0 ? 0 : r; }
  function median(a) { if (!a.length) return null; var s = a.slice().sort(function (x, y) { return x - y; }), m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; }
  function mean(a) { if (!a.length) return null; var t = 0; for (var i = 0; i < a.length; i++) t += a[i]; return t / a.length; }
  function tms(t) { if (fin(t)) return t; if (typeof t === 'string' && /^\d{4}-\d{2}-\d{2}/.test(t)) { var x = Date.parse(t.length === 10 ? t + 'T00:00:00Z' : t); return isNaN(x) ? null : x; } return null; }
  // {x, y, t}: the finite points in order; x = position (index in the series, so gaps keep their place), t = time when given
  function pairs(series) {
    var x = [], y = [], t = [];
    (Array.isArray(series) ? series : []).forEach(function (p, i) {
      var v = p != null && typeof p === 'object' ? (p.v != null ? p.v : p.value) : p; v = typeof v === 'string' && v.trim() !== '' ? Number(v) : v;
      if (!fin(v)) return; x.push(i); y.push(v); t.push(p != null && typeof p === 'object' ? tms(p.t) : null);
    });
    return { x: x, y: y, t: t, n: y.length };
  }
  function fmt(v, unit) {
    if (!fin(v)) return 'not read';
    var a = Math.abs(v), s = a >= 1e9 ? rnd(v / 1e9, 1) + 'B' : a >= 1e6 ? rnd(v / 1e6, 1) + 'M' : a >= 1e4 ? rnd(v / 1e3, 1) + 'K' : String(rnd(v, a >= 100 ? 0 : 1));
    return unit === '%' ? s + '%' : unit ? s + ' ' + unit : s;
  }
  function plural(n, w) { return n + ' ' + w + (n === 1 ? '' : 's'); }
  function need(n, min, step) { var m = Math.max(0, min - n); return { ok: false, n: n, need: m, text: 'needs ' + m + ' more ' + (m === 1 ? (step || 'day') : (step || 'day') + 's') + ' of history (' + n + ' of ' + min + ')' }; }

  // ---- robust anomaly (median / MAD) ----
  function scaleOf(y, med, floor) {
    var mad = median(y.map(function (v) { return Math.abs(v - med); })), s = 1.4826 * mad;
    if (!(s > 0)) s = 1.2533 * mean(y.map(function (v) { return Math.abs(v - med); }));   // more than half the points equal: the mean absolute deviation
    if (fin(floor) && floor > s) s = floor;
    return { mad: mad, scale: fin(s) ? s : 0 };
  }
  function anomalies(series, o) {
    o = o || {}; var p = pairs(series), k = o.k || K, min = o.min || MIN.anomaly;
    if (p.n < min) return Object.assign(need(p.n, min, o.step), { method: 'robust z-score (median / MAD)' });
    var med = median(p.y), sc = scaleOf(p.y, med, o.floor), s = sc.scale;
    var pts = p.y.map(function (v, i) { return { i: p.x[i], t: p.t[i], v: v, z: s > 0 ? rnd((v - med) / s, 2) : 0 }; });
    return { ok: true, n: p.n, k: k, median: rnd(med, 3), mad: rnd(sc.mad, 3), scale: rnd(s, 3), lo: rnd(med - k * s, 3), hi: rnd(med + k * s, 3),
      points: pts, anomalies: pts.filter(function (q) { return Math.abs(q.z) >= k; }), method: 'robust z-score (median / MAD), |z| >= ' + k };
  }
  function latest(series, o) {
    o = o || {}; var p = pairs(series), k = o.k || K, min = o.min || MIN.anomaly;
    if (p.n < min + 1) return Object.assign(need(p.n, min + 1, o.step), { method: 'robust z-score (median / MAD)' });
    var base = p.y.slice(0, -1), v = p.y[p.n - 1], med = median(base), s = scaleOf(base, med, o.floor).scale, z = s > 0 ? (v - med) / s : 0;
    return { ok: true, n: base.length, value: v, median: rnd(med, 3), scale: rnd(s, 3), z: rnd(z, 2), unusual: Math.abs(z) >= k, direction: z > 0 ? 'up' : z < 0 ? 'down' : 'none',
      usual: [rnd(med - k * s, 2), rnd(med + k * s, 2)], method: 'robust z-score of the latest point against the ' + base.length + ' before it (median / MAD), |z| >= ' + k };
  }

  // ---- trend: Theil-Sen + Mann-Kendall ----
  function erf(x) {   // Abramowitz & Stegun 7.1.26 (|error| < 1.5e-7)
    var s = x < 0 ? -1 : 1; x = Math.abs(x); var t = 1 / (1 + 0.3275911 * x);
    return s * (1 - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t * Math.exp(-x * x));
  }
  function phi(z) { return 0.5 * (1 + erf(z / Math.SQRT2)); }
  function trend(series, o) {
    o = o || {}; var p = pairs(series), min = o.min || MIN.trend, alpha = o.alpha || ALPHA;
    if (p.n < min) return Object.assign(need(p.n, min, o.step), { method: 'Theil-Sen slope + Mann-Kendall test' });
    var sl = [], S = 0, i, j;
    for (i = 0; i < p.n; i++) for (j = i + 1; j < p.n; j++) { sl.push((p.y[j] - p.y[i]) / (p.x[j] - p.x[i])); S += p.y[j] > p.y[i] ? 1 : p.y[j] < p.y[i] ? -1 : 0; }
    var slope = median(sl), icpt = median(p.y.map(function (v, q) { return v - slope * p.x[q]; }));
    var ties = {}; p.y.forEach(function (v) { ties[v] = (ties[v] || 0) + 1; });
    var tt = Object.keys(ties).reduce(function (a, key) { var c = ties[key]; return a + c * (c - 1) * (2 * c + 5); }, 0), n = p.n;
    var vr = (n * (n - 1) * (2 * n + 5) - tt) / 18, z = vr > 0 ? (S > 0 ? (S - 1) / Math.sqrt(vr) : S < 0 ? (S + 1) / Math.sqrt(vr) : 0) : 0, pv = vr > 0 ? 2 * (1 - phi(Math.abs(z))) : 1;
    var span = p.x[n - 1] - p.x[0], start = icpt + slope * p.x[0], change = slope * span;
    var sig = pv < alpha && slope !== 0;
    return { ok: true, n: n, slope: rnd(slope, 4), intercept: rnd(icpt, 3), S: S, z: rnd(z, 3), p: rnd(Math.max(0, Math.min(1, pv)), 4), significant: sig, alpha: alpha,
      direction: !sig ? 'flat' : slope > 0 ? 'rising' : 'falling', change: rnd(change, 3), pct: start !== 0 && fin(start) ? rnd(100 * change / Math.abs(start), 1) : null,
      method: 'Theil-Sen slope (median of ' + sl.length + ' pairwise slopes), Mann-Kendall test, p < ' + alpha };
  }

  // ---- forecast: Holt linear, damped ----
  function holt(y, a, b, ph) {
    var l = y[0], tr = y.length >= 4 ? (y[3] - y[0]) / 3 : y[1] - y[0], sse = 0;
    for (var i = 1; i < y.length; i++) { var f = l + ph * tr, e = y[i] - f; sse += e * e; var l2 = a * y[i] + (1 - a) * (l + ph * tr); tr = b * (l2 - l) + (1 - b) * ph * tr; l = l2; }
    return { l: l, b: tr, sse: sse };
  }
  function forecast(series, o) {
    o = o || {}; var p = pairs(series), min = o.min || MIN.forecast, h = Math.max(1, Math.min(o.h || 7, 60)), ph = fin(o.phi) ? o.phi : 0.9, z = o.z || Z80;
    if (p.n < min) return Object.assign(need(p.n, min, o.step), { method: 'Holt linear trend (damped)' });
    var best = null;
    [0.2, 0.4, 0.6, 0.8].forEach(function (a) { [0.05, 0.1, 0.2].forEach(function (b) { var r = holt(p.y, a, b, ph); if (!best || r.sse < best.sse - 1e-12) best = Object.assign({ a: a, b2: b }, r); }); });
    var sig = Math.sqrt(best.sse / Math.max(1, p.n - 3)), nonNeg = o.nonNegative != null ? o.nonNegative : p.y.every(function (v) { return v >= 0; });
    var out = [], cum = 0, phk = 1, acc = 0;
    for (var k = 1; k <= h; k++) {
      phk *= ph; cum += phk;
      var cj = 0, vs = 1; for (var jj = 1; jj < k; jj++) { cj += Math.pow(ph, jj); vs += Math.pow(best.a * (1 + best.b2 * cj), 2); }
      var m = best.l + cum * best.b, w = z * sig * Math.sqrt(vs), lo = m - w, hi = m + w;
      if (nonNeg) { m = Math.max(0, m); lo = Math.max(0, lo); hi = Math.max(0, hi); }
      out.push({ step: k, v: rnd(m, 2), lo: rnd(lo, 2), hi: rnd(hi, 2) }); acc = k;
    }
    return { ok: true, n: p.n, h: acc, alpha: best.a, beta: best.b2, phi: ph, sigma: rnd(sig, 3), level: rnd(best.l, 3), trend: rnd(best.b, 4), interval: Math.round(200 * phi(z) - 100),
      points: out, method: 'Holt linear trend, damped (phi ' + ph + ', alpha ' + best.a + ', beta ' + best.b2 + ' picked by one-step error), ' + Math.round(200 * phi(z) - 100) + ' % interval' };
  }

  // ---- change point: one mean shift ----
  function changePoint(series, o) {
    o = o || {}; var p = pairs(series), min = o.min || MIN.change, ms = o.minSeg || 4, tmin = o.t || 4;
    if (p.n < Math.max(min, 2 * ms)) return Object.assign(need(p.n, Math.max(min, 2 * ms), o.step), { method: 'mean shift (binary segmentation, one split)' });
    var y = p.y, n = y.length, all = mean(y), best = null, csum = [0];
    for (var i = 0; i < n; i++) csum.push(csum[i] + y[i]);
    for (var k = ms; k <= n - ms; k++) { var m1 = csum[k] / k, m2 = (csum[n] - csum[k]) / (n - k), g = k * (m1 - all) * (m1 - all) + (n - k) * (m2 - all) * (m2 - all); if (!best || g > best.g + 1e-12) best = { k: k, m1: m1, m2: m2, g: g }; }
    var ss = 0; for (i = 0; i < n; i++) { var mm = i < best.k ? best.m1 : best.m2; ss += (y[i] - mm) * (y[i] - mm); }
    var sd = Math.sqrt(ss / Math.max(1, n - 2)), se = sd * Math.sqrt(1 / best.k + 1 / (n - best.k)), shift = best.m2 - best.m1;
    // the medians of the two segments must move the same way too, so one spike at the end of the window is not reported as a shift
    var md1 = median(y.slice(0, best.k)), md2 = median(y.slice(best.k)), robust = shift > 0 ? md2 > md1 : md2 < md1;
    var t = se > 0 ? Math.abs(shift) / se : null, sig = shift !== 0 && robust && (t == null || t >= tmin) && Math.abs(shift) >= (o.minShift || 0);
    return { ok: true, n: n, found: sig, index: p.x[best.k], at: p.t[best.k], before: rnd(best.m1, 3), after: rnd(best.m2, 3), shift: rnd(shift, 3), t: rnd(t, 2), sd: rnd(sd, 3),
      pct: best.m1 !== 0 ? rnd(100 * shift / Math.abs(best.m1), 1) : null, method: 'mean shift (binary segmentation, one split; kept at t >= ' + tmin + ' when the segment medians move the same way)' };
  }

  // ---- what changed between two readings ----
  function compare(now, prev, o) {
    o = o || {}; var lab = o.labels || {}, gw = o.goodWhen || {}, rows = [];
    Object.keys(now || {}).forEach(function (key) {
      var a = prev && prev[key], b = now[key]; if (!fin(a) || !fin(b) || a === b) return;
      var d = b - a, dir = gw[key] || 'none';
      rows.push({ key: key, label: lab[key] || key, from: a, to: b, delta: rnd(d, 3), pct: a !== 0 ? rnd(100 * d / Math.abs(a), 1) : null, worse: dir === 'up' ? d < 0 : dir === 'down' ? d > 0 : null });
    });
    var tot = rows.reduce(function (s, r) { return s + Math.abs(r.pct != null ? r.pct : r.delta); }, 0);
    rows.forEach(function (r) { r.share = tot > 0 ? rnd(100 * Math.abs(r.pct != null ? r.pct : r.delta) / tot, 1) : 0; });
    rows.sort(function (x, y) { return (y.worse === true) - (x.worse === true) || y.share - x.share || (x.key < y.key ? -1 : 1); });
    return { ok: true, window: o.window || 'since the previous reading', changes: rows, method: 'difference per metric, ranked by its share of the total relative change' };
  }

  // ---- Spearman rank correlation ----
  function ranks(a) {
    var ix = a.map(function (v, i) { return [v, i]; }).sort(function (x, y) { return x[0] - y[0]; }), r = new Array(a.length);
    for (var i = 0; i < ix.length;) { var j = i; while (j + 1 < ix.length && ix[j + 1][0] === ix[i][0]) j++; for (var q = i; q <= j; q++) r[ix[q][1]] = (i + j) / 2 + 1; i = j + 1; }
    return r;
  }
  function spearman(a, b, o) {
    o = o || {}; var min = o.min || MIN.corr, x = [], y = [];
    for (var i = 0; i < Math.min((a || []).length, (b || []).length); i++) { var u = a[i] != null && typeof a[i] === 'object' ? a[i].v : a[i], w = b[i] != null && typeof b[i] === 'object' ? b[i].v : b[i]; if (fin(u) && fin(w)) { x.push(u); y.push(w); } }
    var caveat = 'Correlation is not causation: two series can move together because of a third cause.';
    if (x.length < min) return Object.assign(need(x.length, min, o.step), { rho: null, caveat: caveat, method: 'Spearman rank correlation' });
    var rx = ranks(x), ry = ranks(y), mx = mean(rx), my = mean(ry), sxy = 0, sx = 0, sy = 0;
    for (i = 0; i < rx.length; i++) { sxy += (rx[i] - mx) * (ry[i] - my); sx += (rx[i] - mx) * (rx[i] - mx); sy += (ry[i] - my) * (ry[i] - my); }
    if (!(sx > 0 && sy > 0)) return { ok: false, n: x.length, rho: null, text: 'one of the series does not vary, so no correlation can be measured', caveat: caveat, method: 'Spearman rank correlation' };
    var rho = sxy / Math.sqrt(sx * sy), ab = Math.abs(rho);
    return { ok: true, n: x.length, rho: rnd(rho, 3), strength: ab >= 0.7 ? 'strong' : ab >= 0.4 ? 'moderate' : 'weak', direction: rho > 0 ? 'together' : rho < 0 ? 'opposite' : 'none', caveat: caveat, method: 'Spearman rank correlation (ties averaged)' };
  }

  // ---- risk fusion: named, weighted points ----
  function fuse(factors, o) {
    o = o || {}; var F = (factors || []).map(function (f) { return { name: String(f.name || ''), weight: fin(f.weight) && f.weight > 0 ? f.weight : 1, value: fin(f.value) ? Math.max(0, Math.min(1, f.value)) : null, why: f.why || '' }; });
    var read = F.filter(function (f) { return f.value != null; }), W = read.reduce(function (s, f) { return s + f.weight; }, 0);
    read.forEach(function (f) { f.points = W > 0 ? rnd(100 * f.weight * f.value / W, 1) : 0; });
    var score = W > 0 ? Math.round(read.reduce(function (s, f) { return s + 100 * f.weight * f.value; }, 0) / W) : null;
    var bands = o.bands || [[70, 'high'], [40, 'medium'], [15, 'low']], band = score == null ? null : (bands.filter(function (b) { return score >= b[0]; })[0] || [0, 'info'])[1];
    return { score: score, band: band, factors: read.sort(function (x, y) { return y.points - x.points || (x.name < y.name ? -1 : 1); }), not_read: F.filter(function (f) { return f.value == null; }).map(function (f) { return f.name; }),
      method: 'weighted sum of named factors (each 0-1 times its weight), out of 100; a factor not read is left out and listed, never counted as 0' };
  }

  // ---- the insights of one named series ----
  // s: { id, name, values | points, unit, goodWhen: 'down' | 'up' | 'none', page, window: '30 days', step: 'day', floor }
  function insightsFor(s, o) {
    o = o || {}; s = s || {}; var data = s.points || s.values || [], p = pairs(data), name = s.name || 'this series', unit = s.unit || '', step = s.step || 'day';
    var gw = s.goodWhen || 'none', win = s.window || (p.n + ' ' + step + 's'), page = s.page || '', out = [], id = s.id || name;
    var floor = s.floor != null ? s.floor : (p.y.length && p.y.every(function (v) { return Math.round(v) === v; }) ? 1 : 0);
    var bad = function (dir) { return gw === 'up' ? dir === 'down' || dir === 'falling' : gw === 'down' ? dir === 'up' || dir === 'rising' : false; };
    var mk = function (kind, sev, text, ev, method, extra) { return Object.assign({ id: id + ':' + kind, kind: kind, series: name, sev: sev, statement: text, evidence: ev, method: method, window: win, page: page, computed: true }, extra || {}); };
    if (p.n < MIN.anomaly + 1) { var nd = need(p.n, MIN.anomaly + 1, step); return [mk('need', 'info', name + ': ' + nd.text + ' before anything is judged.', [['points', String(p.n)]], 'no method run - too little history', { needMore: true, need: nd.need })]; }
    var L = latest(data, { floor: floor });
    if (L.ok && L.unusual) {
      var hi = L.direction === 'up', b = bad(L.direction);
      out.push(mk('anomaly', b ? (Math.abs(L.z) >= 6 ? 'high' : 'medium') : 'info', name + ' is ' + fmt(L.value, unit) + ' - unusually ' + (hi ? 'high' : 'low') + ' against its own history (usually ' + fmt(Math.max(gw === 'none' ? -Infinity : 0, L.usual[0]), unit) + ' to ' + fmt(L.usual[1], unit) + ').',
        [['latest', fmt(L.value, unit)], ['median', fmt(L.median, unit)], ['robust z', String(L.z)], ['baseline', L.n + ' points']], L.method, { score: Math.abs(L.z) }));
    }
    else {   // the latest is usual: earlier unusual points in the window (in the bad direction when there is one)
      var AN = anomalies(data, { floor: floor }), sp = AN.ok ? AN.anomalies.filter(function (q) { return q.i !== p.x[p.n - 1] && (gw === 'none' || bad(q.z > 0 ? 'up' : 'down')); }) : [];
      if (sp.length) { var big = sp.slice().sort(function (a, b) { return Math.abs(b.z) - Math.abs(a.z); })[0], wh = big.t ? new Date(big.t).toISOString().slice(0, 10) : 'point ' + (big.i + 1);
        out.push(mk('spikes', 'low', name + ': ' + plural(sp.length, 'unusual ' + step) + ' in the window, the largest ' + fmt(big.v, unit) + ' on ' + wh + ' (usually ' + fmt(Math.max(gw === 'none' ? -Infinity : 0, AN.lo), unit) + ' to ' + fmt(AN.hi, unit) + '); the latest is back in range.',
          [['largest', fmt(big.v, unit)], ['robust z', String(big.z)], ['median', fmt(AN.median, unit)]], AN.method, { score: Math.abs(big.z) / 2 })); }
    }
    var T = trend(data);
    if (T.ok && T.significant) {
      var tb = bad(T.direction);
      out.push(mk('trend', tb ? 'medium' : 'info', name + ' is ' + T.direction + ': ' + (T.change > 0 ? '+' : '') + fmt(T.change, unit) + ' over ' + win + (T.pct != null ? ' (' + (T.pct > 0 ? '+' : '') + T.pct + '%)' : '') + (tb ? ' - the wrong way.' : '.'),
        [['slope', (T.slope > 0 ? '+' : '') + rnd(T.slope, 2) + (unit && unit !== '%' ? ' ' + unit : unit) + ' per ' + step], ['Mann-Kendall p', T.p < 0.001 ? '< 0.001' : String(T.p)], ['points', String(T.n)]], T.method, { score: Math.abs(T.z) }));
    }
    var C = changePoint(data);
    // a steady significant trend in the same direction already explains a mean shift: only the trend is reported
    if (C.ok && C.found && !(T.ok && T.significant && (C.shift > 0) === (T.direction === 'rising'))) {
      var cdir = C.shift > 0 ? 'up' : 'down', cb = bad(cdir), when = C.at ? new Date(C.at).toISOString().slice(0, 10) : 'point ' + (C.index + 1);
      out.push(mk('change', cb ? 'medium' : 'low', name + ' shifted ' + (C.shift > 0 ? 'up' : 'down') + ' from about ' + fmt(C.before, unit) + ' to ' + fmt(C.after, unit) + ' from ' + when + '.',
        [['before', fmt(C.before, unit)], ['after', fmt(C.after, unit)], ['t', String(C.t == null ? 'no noise' : C.t)]], C.method, { score: C.t == null ? 10 : C.t }));
    }
    var Fc = forecast(data, { h: s.horizon || 7, step: step });
    // an unusual latest reading would steer the forecast (Holt follows the last level): withheld until the series settles
    if (Fc.ok && L.ok && L.unusual) out.push(mk('forecast-held', 'info', name + ': no forecast while the latest reading is unusual - it would steer the forecast; it returns once the series settles.', [['points', String(p.n)]], Fc.method, { score: 0 }));
    else if (Fc.ok) {
      var last = Fc.points[Fc.points.length - 1];
      out.push(mk('forecast', 'info', name + ': about ' + fmt(last.v, unit) + ' expected in ' + plural(Fc.h, step) + ' (' + Fc.interval + '% range ' + fmt(last.lo, unit) + ' to ' + fmt(last.hi, unit) + ').',
        [['expected', fmt(last.v, unit)], ['range', fmt(last.lo, unit) + ' - ' + fmt(last.hi, unit)], ['history', Fc.n + ' points']], Fc.method, { score: 0 }));
    } else out.push(mk('forecast-need', 'info', name + ': the forecast ' + Fc.text + '.', [['points', String(p.n)]], Fc.method, { needMore: true, need: Fc.need }));
    if (!out.some(function (x) { return !x.needMore && x.kind !== 'forecast'; }) && o.quiet !== false)
      out.unshift(mk('steady', 'info', name + ' is within its usual range (' + fmt(L.usual ? Math.max(gw === 'none' ? -Infinity : 0, L.usual[0]) : null, unit) + ' to ' + fmt(L.usual ? L.usual[1] : null, unit) + ') with no significant trend.',
        [['latest', fmt(L.value, unit)], ['median', fmt(L.median, unit)]], L.method + '; ' + T.method, { score: 0 }));
    return out;
  }
  function rank(list, max) {
    return (list || []).slice().sort(function (a, b) { return (!!a.needMore) - (!!b.needMore) || (SEVW[b.sev] || 0) - (SEVW[a.sev] || 0) || (b.score || 0) - (a.score || 0) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0); }).slice(0, max || 5);
  }

  // ---- the strip (browser only) ----
  var SEVL = { high: ['High', '▲'], medium: ['Medium', '◆'], low: ['Low', '●'], info: ['Note', 'ⓘ'] };
  var PAGE = /^[a-z0-9-]+\.html([?#][A-Za-z0-9=%._~()!*:&'-]*)?$/i;
  function css(d) {
    if (d.getElementById('zin-css')) return;
    var st = d.createElement('style'); st.id = 'zin-css';
    st.textContent = '.zin{--zi-ink:#e7eaf0;--zi-ink2:#9aa3b2;--zi-line:rgba(255,255,255,.10);--zi-wash:rgba(127,140,160,.06);--zi-high:#dc3c3d;--zi-med:#fbb315;--zi-low:#4f9bd8;--zi-info:#9aa3b2;'
      + 'border:1px solid var(--zi-line);border-inline-start:3px solid var(--org-primary,#4f9bd8);border-radius:12px;padding:12px 14px;margin:0 0 12px;background:var(--zi-wash);color:var(--zi-ink);font:13px/1.45 Inter,"Segoe UI",system-ui,sans-serif}'
      + 'html[data-zyb-theme="light"] .zin,html.org-light .zin{--zi-ink:#191919;--zi-ink2:#5c6370;--zi-line:rgba(11,11,11,.12);--zi-wash:rgba(1,87,155,.04);--zi-low:#01579B;--zi-info:#666}'
      + '.zin h2{margin:0 0 2px;font-size:14px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;color:inherit}.zin .zin-sub{color:var(--zi-ink2);font-size:11.5px;font-weight:400}'
      + '.zin ol{list-style:none;margin:8px 0 0;padding:0;display:grid;gap:8px;grid-template-columns:repeat(auto-fit,minmax(260px,1fr))}'
      + '.zin li{border:1px solid var(--zi-line);border-radius:10px;padding:8px 10px;min-width:0}.zin li.zin-need{opacity:.85;border-style:dashed}'
      + '.zin .zin-sev{display:inline-flex;gap:4px;align-items:center;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;color:var(--zi-ink2)}.zin .zin-sev i{font-style:normal;font-size:12px}'
      + '.zin .zin-high .zin-sev i{color:var(--zi-high)}.zin .zin-medium .zin-sev i{color:var(--zi-med)}.zin .zin-low .zin-sev i{color:var(--zi-low)}.zin .zin-info .zin-sev i{color:var(--zi-info)}'
      + '.zin .zin-st{display:block;margin:3px 0;font-weight:600;overflow-wrap:anywhere}.zin .zin-ev{display:flex;gap:6px;flex-wrap:wrap;margin:4px 0}.zin .zin-ev span{font-size:11.5px;border-radius:6px;padding:1px 6px;background:var(--zi-wash);border:1px solid var(--zi-line);font-variant-numeric:tabular-nums}'
      + '.zin .zin-ev b{font-weight:700;margin-inline-start:4px}.zin .zin-m{color:var(--zi-ink2);font-size:11.5px}.zin a{color:inherit;text-decoration:underline;text-underline-offset:2px}.zin a:focus-visible{outline:2px solid var(--org-accent,#36678F);outline-offset:2px}'
      + '.zin details{margin-top:8px;color:var(--zi-ink2);font-size:12px}.zin details p{margin:4px 0}.zin .zin-empty{color:var(--zi-ink2);margin:6px 0 0}@media print{.zin{break-inside:avoid;background:none}.zin details{display:none}}';
    (d.head || d.documentElement).appendChild(st);
  }
  function E(d, tag, cls, text, parent) { var e = d.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = String(text); if (parent) parent.appendChild(e); return e; }
  // strip(el, insights, { title, max, empty, note }) - el's content is replaced; returns the items shown
  function strip(el, list, o) {
    o = o || {}; if (!el || !root || !root.document) return [];
    var d = root.document; css(d); el.textContent = '';
    var box = E(d, 'section', 'zin', null, el); box.setAttribute('aria-label', o.title || 'AI insights'); box.setAttribute('data-zi', '');
    var h = E(d, 'h2', null, '✦ ' + (o.title || 'AI insights'), box); E(d, 'span', 'zin-sub', 'computed from your data · deterministic methods, no AI model · ' + (o.note || 'the window and method are under each one'), h);
    var top = rank(list, o.max || 5);
    if (!top.length) { E(d, 'p', 'zin-empty', o.empty || 'Nothing unusual in the data on this page.', box); return top; }
    var ol = E(d, 'ol', null, null, box);
    top.forEach(function (x) {
      var li = E(d, 'li', 'zin-' + (SEVL[x.sev] ? x.sev : 'info') + (x.needMore ? ' zin-need' : ''), null, ol); li.setAttribute('data-kind', x.kind || '');
      var sv = SEVL[x.sev] || SEVL.info, sp = E(d, 'span', 'zin-sev', null, li); E(d, 'i', null, sv[1], sp).setAttribute('aria-hidden', 'true'); E(d, 'span', null, x.needMore ? 'Needs more data' : sv[0], sp);
      E(d, 'span', 'zin-st', x.statement, li);
      if (x.evidence && x.evidence.length) { var ev = E(d, 'div', 'zin-ev', null, li); x.evidence.forEach(function (e) { var s = E(d, 'span', null, e[0], ev); E(d, 'b', null, e[1], s); }); }
      var m = E(d, 'div', 'zin-m', (x.window ? 'Window: ' + x.window + ' · ' : '') + 'Method: ' + x.method + ' · computed from your data', li);
      if (x.page && PAGE.test(x.page)) { m.appendChild(d.createTextNode(' · ')); var a = E(d, 'a', null, 'Open the source', m); a.href = x.page; }
    });
    var det = E(d, 'details', null, null, box); E(d, 'summary', null, 'How these insights are worked out', det);
    ['Unusual: the latest value against the median of its own history, in robust standard deviations (1.4826 × the median absolute deviation); 3.5 or more is unusual. Needs ' + (MIN.anomaly + 1) + ' points.',
      'Trend: the Theil-Sen slope (the median of every pairwise slope, not moved by one outlier) with the Mann-Kendall test; reported only when p < 0.05. Needs ' + MIN.trend + ' points.',
      'Shift: the one split that best separates the series into two levels, kept only when the gap is at least 4 standard errors. Needs ' + MIN.change + ' points.',
      'Forecast: Holt\'s linear method with a damped trend and an 80 % range from its own one-step errors. Needs ' + MIN.forecast + ' points; shorter histories are not forecast.',
      'Correlation (where shown) is Spearman\'s rank correlation - it is not causation. Nothing here calls an AI model, and nothing leaves this page.'].forEach(function (t) { E(d, 'p', null, t, det); });
    return top;
  }

  return { MIN: MIN, median: median, pairs: pairs, fmt: fmt, anomalies: anomalies, latest: latest, trend: trend, forecast: forecast, changePoint: changePoint, compare: compare,
    spearman: spearman, fuse: fuse, insightsFor: insightsFor, rank: rank, strip: strip, need: need };
});
