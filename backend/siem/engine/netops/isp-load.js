// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * ISP Load & SD-WAN Usage (ui/isp-load.html) - one place for the internet links (the SD-WAN members of each FortiGate): the load on
 * each link, which applications use it and which users use it. MONITORING ONLY: nothing here writes to a FortiGate; steering changes
 * are the four-eyes plans of SD-WAN steering (fgt-sdwan.js, ui/sdwan-steering.html), linked from the findings.
 * Registered after netops/fgt-sdwan.js ({P} = /api/soc). Built from what the platform already keeps - nothing is invented:
 *   - the FortiGate traffic logs in ClickHouse (<db>.events, src_type fortigate, fields type=traffic: sentbyte = upload, rcvdbyte =
 *     download, dstintf = the link, vwlid / vwlname = SD-WAN steered, app / appcat / apprisk, user) - bytes, share, sessions, user
 *     COUNTS, applications; throughput per bucket (bytes x 8 / bucket seconds; a session is logged when it ends, so this is an
 *     approximation of the load and is labelled so);
 *   - the network poller's interface counters (<db>.net_metrics in_bps / out_bps / util_pct per interface, LAN-polled FortiGates)
 *     - the measured load; util_pct there is against the PORT speed, so against the ISP contract only when an administrator typed it;
 *   - the SD-WAN health checks (fgt-traffic slaRows: LAN poll + standalone FortiGates) against the SLA targets of the SD-WAN
 *     configuration fgt-sdwan.js read; their history in net_metrics (path_latency_ms / path_jitter_ms / path_loss_pct from the
 *     poller; this module's sampler adds path_up for every FortiGate and the path_* readings of standalone FortiGates, device
 *     "fgt:<name>", which the poller does not keep);
 *   - the FortiGate SD-WAN event logs (type=event, subtype=sdwan / virtual-wan-link) for "down / failover seen".
 * Routes:
 *   GET  {P}/netops/isp-load/summary                         viewer    fleet counts + per-link utilisation (ISP / interface names, never a person)
 *   GET  {P}/netops/isp-load/links?hours=1|24|168            viewer    per FortiGate, per ISP link: state, utilisation current / avg / peak / p95
 *                                                                     in and out, contract, SLA, share, sessions, user COUNT, top apps, flags,
 *                                                                     the explainable findings (forecast, unusual hours, app-mix shift)
 *   GET  {P}/netops/isp-load/apps?hours=&link=               viewer    applications per link: bytes, sessions, category, risk, user count, trend
 *   GET  {P}/netops/isp-load/users?hours=&link=&user=        viewer    counts and distributions; operators and above: names (audited, PDPL);
 *                                                                     ?user= one user's detail - operators only, audited
 *   GET  {P}/netops/isp-load/history?days=1..8&step=hour|day&metric=&link=  viewer  the npm-history contract {buckets, series, labels,
 *                                                                     bad_when, samples, total_samples}; null = not sampled
 *   GET  {P}/netops/isp-load/settings                        analyst   ISP names, contracted Mbps, thresholds
 *   PUT  {P}/netops/isp-load/settings                        admin     {links:[{fortigate, interface, isp_name, down_mbps, up_mbps}], busy_pct,
 *                                                                     forecast_pct, forecast_days, imbalance_share_pct, idle_share_pct,
 *                                                                     min_imbalance_mb}                                               audited
 * ML (computed here, explainable, advisory): saturation forecast per link (Theil-Sen slope of the daily peak-hour utilisation with a
 * Mann-Kendall test; at least MIN_FC_DAYS days, otherwise "needs N more days"), unusual-hour load (robust z of an hour against the
 * same hour on the link's earlier days, scale from the link's own hours), application-mix shift (an app's share of the link in the
 * last 24 h against its own 7-day baseline). Each finding names its numbers and window and links to SD-WAN steering where relevant.
 * Queries: time-bounded, parameterised, tagged, LIMITed, aggregated in ClickHouse and shared (soc/qmemo.js).
 */
const { body } = require('../util/check');
const { HttpError, wrap, audit, prefixOf } = require('../soc/routeutil');
const { createMemo, panels } = require('../soc/qmemo');
const { guard } = require('../util/errors');
const FT = require('./fgt-traffic');

const MIN = 60000, HOUR = 3600000, DAY = 86400000, MB = 1048576, RIYADH = 3 * HOUR;
const LOGB = { 1: 5 * MIN, 24: 15 * MIN, 168: 2 * HOUR };     // traffic-log bucket per window
const POLLB = { 1: 5 * MIN, 24: 15 * MIN, 168: 2 * HOUR };    // poller bucket per window (polled every 2 min)
const RANK = { viewer: 0, analyst: 1, operator: 2, admin: 3 };
const DEF = { busy_pct: 80, forecast_pct: 90, forecast_days: 30, imbalance_share_pct: 85, idle_share_pct: 5, min_imbalance_mb: 500 };
const MIN_FC_DAYS = 10, FC_DAYS = 28, FC_HORIZON = 180, Z_HOUR = 3.5, MIN_HOURS = 48, MIN_SAME_HOUR = 3, HOUR_FLOOR = 100 * MB;
const MIX_PTS = 15, MIX_MIN = 200 * MB, SAMPLE_MS = 5 * MIN;
const BYTES = "(toUInt64OrZero(fields['sentbyte']) + toUInt64OrZero(fields['rcvdbyte']))", UP = "toUInt64OrZero(fields['sentbyte'])", DOWN = "toUInt64OrZero(fields['rcvdbyte'])";
const SDW = "(fields['vwlid'] != '' OR fields['vwlname'] != '')";
const TR = "src_type = 'fortigate' AND fields['type'] = 'traffic'";
const LINK_RE = /^([A-Za-z0-9][A-Za-z0-9 ._()-]{0,63})\/([A-Za-z0-9][A-Za-z0-9._-]{0,34})$/;
const FGT_RE = /^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,63}$/, INTF_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,34}$/, ISP_RE = /^[^<>"'`\\]{1,60}$/;
const USER_RE = /^[A-Za-z0-9._@\\-]{1,120}$/;
const STEER = 'sdwan-steering.html';
const CONNECT = {
  logs: FT.CONNECT,
  poll: 'Poll the FortiGate (Integration Hub → Fortinet FortiGate on the LAN by its management IP, with a read-only API key, or SNMP): the interface counters give the measured load of each ISP link, and the health checks their latency / jitter / loss.',
  sdwan: 'Read the SD-WAN configuration with the FortiGate\'s read key (SD-WAN steering → pick the FortiGate → Read now): it names the ISP members and the SLA targets of the health checks.',
  contract: 'Type each ISP\'s contracted download / upload Mbps (ISP Load → Settings, administrator): utilisation is judged against the contract - the port speed (often 1 Gbps) is not what the ISP sells.',
};
const HMETRICS = [['util_pct', 'Utilisation % (higher of download / upload)', 'up'], ['util_in_pct', 'Download utilisation %', 'up'], ['util_out_pct', 'Upload utilisation %', 'up'],
  ['in_mbps', 'Download Mbps', 'none'], ['out_mbps', 'Upload Mbps', 'none'], ['bytes', 'Bytes carried (traffic logs)', 'none'],
  ['latency_ms', 'Latency ms (health checks)', 'up'], ['jitter_ms', 'Jitter ms (health checks)', 'up'], ['loss_pct', 'Packet loss % (health checks)', 'up']];
const HIDS = HMETRICS.map((m) => m[0]);

const num = (v) => { const n = Number(v); return Number.isFinite(n) ? n : 0; };
const nn = (v) => (v === null || v === undefined || v === '' || !Number.isFinite(Number(v)) ? null : Number(v));
const fin = (v) => typeof v === 'number' && Number.isFinite(v);
const r1 = (v) => (fin(v) ? Math.round(v * 10) / 10 : null), r2 = (v) => (fin(v) ? Math.round(v * 100) / 100 : null);
const clip = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, n);
const arr = (v) => (Array.isArray(v) ? v : []);
const lc = (v) => String(v || '').toLowerCase();
const linkId = (fgt, iface) => clip(fgt, 64) + '/' + clip(iface, 35);
const mbps = (bytes, ms) => (fin(bytes) && ms > 0 ? bytes * 8 / (ms / 1000) / 1e6 : null);

/* ------------------------------------------------------------------ pure: statistics */
function quantile(values, q) {
  const s = values.filter(fin).sort((a, b) => a - b); if (!s.length) return null;
  const p = (s.length - 1) * q, lo = Math.floor(p), hi = Math.ceil(p); return s[lo] + (s[hi] - s[lo]) * (p - lo);
}
// current (last reading), average, peak, 95th percentile of a series; null when nothing was read
function stats(values) {
  const v = values.filter(fin); if (!v.length) return { current: null, avg: null, peak: null, p95: null, n: 0 };
  let last = null; for (let i = values.length - 1; i >= 0; i--) if (fin(values[i])) { last = values[i]; break; }
  return { current: r1(last), avg: r1(v.reduce((a, x) => a + x, 0) / v.length), peak: r1(Math.max(...v)), p95: r1(quantile(v, 0.95)), n: v.length };
}
const pctOf = (m, cap) => (fin(m) && fin(cap) && cap > 0 ? m / cap * 100 : null);
function median(a) { const s = a.filter(fin).sort((x, y) => x - y); if (!s.length) return null; const m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; }
function erf(x) { const t = 1 / (1 + 0.3275911 * Math.abs(x)), y = 1 - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t * Math.exp(-x * x); return x >= 0 ? y : -y; }
// Theil-Sen slope (median of pairwise slopes) with the Mann-Kendall test (tie-corrected variance, two-sided p)
function theilSen(points) {
  const P = points.filter((p) => fin(p.x) && fin(p.y)), n = P.length; if (n < 3) return { n, slope: null, intercept: null, p: null, significant: false };
  const sl = []; let S = 0;
  for (let i = 0; i < n; i++) for (let j = i + 1; j < n; j++) { const dx = P[j].x - P[i].x, dy = P[j].y - P[i].y; if (dx) sl.push(dy / dx); S += Math.sign(dy); }
  const slope = median(sl), intercept = median(P.map((p) => p.y - slope * p.x));
  const ties = {}; for (const p of P) ties[p.y] = (ties[p.y] || 0) + 1;
  const tc = Object.values(ties).reduce((a, t) => a + t * (t - 1) * (2 * t + 5), 0), V = (n * (n - 1) * (2 * n + 5) - tc) / 18;
  const z = V > 0 ? (S > 0 ? (S - 1) / Math.sqrt(V) : S < 0 ? (S + 1) / Math.sqrt(V) : 0) : 0, p = 2 * (1 - 0.5 * (1 + erf(Math.abs(z) / Math.SQRT2)));
  return { n, slope, intercept, S, z: r2(z), p: Math.round(p * 10000) / 10000, significant: p < 0.05 };
}
/* the day a link's daily peak-hour utilisation crosses the threshold: daily [{d: ms (day start), v: %}], at least minDays days */
function forecastCross(daily, threshold, o = {}) {
  const minDays = o.minDays || MIN_FC_DAYS, now = o.now || Date.now(), D = daily.filter((x) => fin(x.v));
  const method = 'Theil-Sen slope of the daily peak-hour utilisation with a Mann-Kendall test (p < 0.05); at least ' + minDays + ' days';
  if (D.length < minDays) return { ok: false, days: D.length, need: minDays - D.length, text: 'needs ' + (minDays - D.length) + ' more day' + (minDays - D.length === 1 ? '' : 's') + ' of history (' + D.length + ' of ' + minDays + ')', method };
  const x0 = D[0].d, T = theilSen(D.map((p) => ({ x: (p.d - x0) / DAY, y: p.v }))), xn = (now - x0) / DAY, fit = T.intercept + T.slope * xn;
  const base = { ok: true, days: D.length, slope_pct_per_day: r2(T.slope), p: T.p, significant: T.significant, fitted_now_pct: r1(fit), threshold_pct: threshold, latest_pct: r1(D[D.length - 1].v), method };
  if (!T.significant || !(T.slope > 0)) return Object.assign(base, { cross_in_days: null, text: 'no rising trend (' + (T.slope > 0 ? 'slope +' : 'slope ') + r2(T.slope) + ' %/day, p = ' + T.p + ')' });
  if (fit >= threshold) return Object.assign(base, { cross_in_days: 0, at: new Date(now).toISOString().slice(0, 10), text: 'already at the threshold: the trend line is at ' + r1(fit) + ' % against ' + threshold + ' %' });
  const days = Math.ceil((threshold - fit) / T.slope);
  if (days > FC_HORIZON) return Object.assign(base, { cross_in_days: null, text: 'rising +' + r2(T.slope) + ' %/day, but more than ' + FC_HORIZON + ' days from ' + threshold + ' %' });
  return Object.assign(base, { cross_in_days: days, at: new Date(now + days * DAY).toISOString().slice(0, 10), text: 'reaches ' + threshold + ' % in about ' + days + ' days (+' + r2(T.slope) + ' %/day over ' + D.length + ' days, p = ' + T.p + ')' });
}
/* unusual hours of a link's load: hourly [{h: ms, v: bytes}] over the last 8 days; an hour of the last 24 h against the same hour of
   the day on the earlier days (median), scaled by the link's own hours (1.4826 x MAD, floored) */
function hourAnomalies(hourly, o = {}) {
  const now = o.now || Date.now(), k = o.k || Z_HOUR, floor = o.floor != null ? o.floor : HOUR_FLOOR, H = hourly.filter((x) => fin(x.v));
  if (H.length < (o.minHours || MIN_HOURS)) return { ok: false, hours: H.length, need: (o.minHours || MIN_HOURS) - H.length, rows: [] };
  const vals = H.map((x) => x.v), med = median(vals), mad = median(vals.map((v) => Math.abs(v - med))), scale = 1.4826 * Math.max(mad, med * 0.1, MB);
  const hod = (t) => new Date(t + RIYADH).getUTCHours(), cut = now - DAY, rows = [];
  for (const x of H) {
    if (x.h < cut) continue;
    const same = H.filter((y) => y.h < cut && hod(y.h) === hod(x.h)).map((y) => y.v); if (same.length < MIN_SAME_HOUR) continue;
    const usual = median(same), z = (x.v - usual) / scale;
    if (Math.abs(z) >= k && Math.max(x.v, usual) >= floor) rows.push({ hour: new Date(x.h).toISOString(), hour_riyadh: String(hod(x.h)).padStart(2, '0') + ':00', value: x.v, usual: Math.round(usual), z: r1(z), direction: z > 0 ? 'high' : 'low', same_hour_days: same.length });
  }
  return { ok: true, hours: H.length, rows: rows.sort((a, b) => Math.abs(b.z) - Math.abs(a.z)).slice(0, 5), method: 'robust z: (hour - median of the same hour on earlier days) / (1.4826 x MAD of the link\'s hours); |z| >= ' + k + '; at least ' + (o.minHours || MIN_HOURS) + ' hours and ' + MIN_SAME_HOUR + ' earlier days of the same hour' };
}
/* application-mix shift on a link: rows [{app, cur (bytes, last 24 h), base (bytes, the 7 days before)}] */
function mixShift(rows, o = {}) {
  const pts = o.pts || MIX_PTS, minB = o.minBytes != null ? o.minBytes : MIX_MIN, C = rows.reduce((a, r) => a + num(r.cur), 0), B = rows.reduce((a, r) => a + num(r.base), 0);
  if (!C || !B) return { ok: false, rows: [], text: !B ? 'no 7-day baseline yet' : 'no traffic in the last 24 h' };
  const out = [];
  for (const r of rows) {
    const cs = num(r.cur) / C * 100, bs = num(r.base) / B * 100;
    if (num(r.cur) >= minB && cs - bs >= pts && (bs === 0 || cs >= 2 * bs)) out.push({ app: clip(r.app, 80), share_pct: r1(cs), baseline_pct: r1(bs), up_pts: r1(cs - bs), bytes_24h: num(r.cur), is_new: bs === 0 });
  }
  return { ok: true, rows: out.sort((a, b) => b.up_pts - a.up_pts).slice(0, 3), method: 'share of the link\'s bytes in the last 24 h against the same application\'s share in the 7 days before; flagged at +' + pts + ' points, at least double, and ' + Math.round(minB / MB) + ' MB' };
}
/* imbalance on one FortiGate: one link carrying most of the bytes while another link that is up idles */
function imbalance(links, s) {
  const up = links.filter((l) => l.state !== 'down' && l.state !== 'disabled' && (l.state === 'up' || l.bytes != null)), tot = up.reduce((a, l) => a + num(l.bytes), 0);
  if (up.length < 2 || tot < s.min_imbalance_mb * MB) return null;
  const top = up.slice().sort((a, b) => num(b.bytes) - num(a.bytes))[0], ts = num(top.bytes) / tot * 100;
  const idle = up.filter((l) => l !== top && num(l.bytes) / tot * 100 <= s.idle_share_pct);
  if (ts < s.imbalance_share_pct || !idle.length) return null;
  return { busy: top.id, busy_share_pct: r1(ts), idle: idle.map((l) => ({ id: l.id, share_pct: r1(num(l.bytes) / tot * 100) })), total_bytes: tot };
}
// the SLA of one link: each health check's latest reading against its SLA targets (the SD-WAN configuration), the worst result
function slaOf(rows, hcs, members) {
  const seq = members ? members.seq : null, out = [];
  for (const r of rows) {
    const hc = arr(hcs).find((h) => h.name === r.health_check), T = hc ? hc.sla : [], lat = nn(r.latency_ms), jit = nn(r.jitter_ms), loss = nn(r.loss_pct);
    const judged = T.map((t) => { const F = t.factors && t.factors.length ? t.factors : ['latency', 'jitter', 'packet-loss'], bad = [];
      if (F.includes('latency') && t.latency != null && lat != null && lat > t.latency) bad.push('latency ' + lat + ' ms > ' + t.latency);
      if (F.includes('jitter') && t.jitter != null && jit != null && jit > t.jitter) bad.push('jitter ' + jit + ' ms > ' + t.jitter);
      if (F.includes('packet-loss') && t.loss != null && loss != null && loss > t.loss) bad.push('loss ' + loss + ' % > ' + t.loss);
      return { id: t.id, latency: t.latency, jitter: t.jitter, loss: t.loss, met: r.state === 'down' ? false : bad.length ? false : (lat == null && jit == null && loss == null) ? null : true, why: bad }; });
    const met = r.state === 'down' ? false : r.sla_ok === false ? false : judged.some((j) => j.met === false) ? false : judged.some((j) => j.met === true) || r.sla_ok === true ? true : null;
    out.push({ health_check: clip(r.health_check, 60), state: r.state, latency_ms: lat, jitter_ms: jit, loss_pct: loss, targets: judged, met, at: r.at || null, in_config: !!hc && (seq == null || !hc.members.length || hc.members.includes(seq)) });
  }
  const up = out.filter((h) => h.state === 'up'), pick = (f) => { const v = up.map((h) => h[f]).filter(fin); return v.length ? Math.max(...v) : null; };
  return { health_checks: out, latency_ms: pick('latency_ms'), jitter_ms: pick('jitter_ms'), loss_pct: pick('loss_pct'), out_of_sla: out.some((h) => h.met === false), read: out.length > 0 };
}

/* ------------------------------------------------------------------ pure: compose the links
 * input: { estate: [{name, hosts:[...], devs:[...], members:[{interface, zone, cost, status, seq}], health_checks}], sla: slaRows,
 *          logs: {links:[{host, link, up, down, n, u}], series:[{k, host, link, up, down}], apps:[{host, link, app, bytes}],
 *                 events:[{host, member, downs, n}]},
 *          poll: {series:[{device, key, metric, k, a}], state:[{device, key, metric, mn, mx, a}]} }
 * o: {from, to, hours, logB, pollB}; s: settings (thresholds + links {id: {isp_name, down_mbps, up_mbps}}) */
function compose(input, s, o) {
  const E = arr(input.estate), L = input.logs || {}, P = input.poll || {}, links = [], byKey = new Map();
  const owner = (host) => E.find((e) => e.hosts.includes(lc(host)) || lc(e.name) === lc(host));
  const ensure = (e, iface) => { const k = lc(e.name) + '|' + lc(iface); let x = byKey.get(k);
    if (!x) { x = { id: linkId(e.name, iface), fortigate: e.name, interface: clip(iface, 35), _e: e, member: false, zone: null, cost: null, status: 'enable' }; byKey.set(k, x); links.push(x); } return x; };
  for (const e of E) for (const m of arr(e.members)) Object.assign(ensure(e, m.interface), { member: true, zone: m.zone || null, cost: m.cost == null ? null : m.cost, status: m.status || 'enable', _m: m });
  const slaBy = new Map();
  for (const r of arr(input.sla)) { const e = owner(r.fortigate) || owner(r.fortigate_host); if (!e || !r.member) continue; const x = ensure(e, r.member); (slaBy.get(x) || slaBy.set(x, []).get(x)).push(r); }
  const extra = [];   // FortiGates seen only in the logs: listed under their host name
  const ownerOrNew = (host) => { let e = owner(host); if (!e) { e = { name: clip(host, 64), hosts: [lc(host)], devs: [], members: [], health_checks: [], logs_only: true }; E.push(e); extra.push(e); } return e; };
  const agg = new Map(); for (const r of arr(L.links)) { if (!r.link) continue; const x = ensure(ownerOrNew(r.host), r.link), a = agg.get(x) || { up: 0, down: 0, n: 0, u: 0 }; a.up += num(r.up); a.down += num(r.down); a.n += num(r.n); a.u = Math.max(a.u, num(r.u)); agg.set(x, a); }
  const nb = Math.ceil((o.to - o.from) / o.logB), pb = Math.ceil((o.to - o.from) / o.pollB);
  const ser = new Map(); for (const r of arr(L.series)) { const e = owner(r.host); if (!e || !r.link) continue; const x = ensure(e, r.link), k = num(r.k); if (k < 0 || k >= nb) continue;
    const S = ser.get(x) || ser.set(x, { up: new Array(nb).fill(0), down: new Array(nb).fill(0) }).get(x); S.up[k] += num(r.up); S.down[k] += num(r.down); }
  const apps = new Map(); for (const r of arr(L.apps)) { const e = owner(r.host); if (!e || !r.link) continue; const x = ensure(e, r.link), A = apps.get(x) || apps.set(x, []).get(x); if (A.length < 5) A.push({ app: clip(r.app, 80), bytes: num(r.bytes) }); }
  const evs = new Map(); for (const r of arr(L.events)) { const e = owner(r.host); if (!e || !r.member) continue; const x = byKey.get(lc(e.name) + '|' + lc(r.member)); if (x) evs.set(x, { downs: num(r.downs), n: num(r.n) }); }
  // the poll: per device + interface key; path keys are "<health check>/<member>"
  const pser = new Map(), pst = new Map();
  for (const r of arr(P.series)) { const e = E.find((y) => arr(y.devs).includes(r.device)); if (!e) continue; const x = byKey.get(lc(e.name) + '|' + lc(r.key)); if (!x) continue; const k = num(r.k); if (k < 0 || k >= pb) continue;
    const S = pser.get(x) || pser.set(x, { in_bps: new Array(pb).fill(null), out_bps: new Array(pb).fill(null), util_pct: new Array(pb).fill(null) }).get(x); if (S[r.metric]) S[r.metric][k] = nn(r.a); }
  for (const r of arr(P.state)) { const e = E.find((y) => arr(y.devs).includes(r.device)); if (!e) continue; const iface = String(r.key || '').split('/').pop(), x = byKey.get(lc(e.name) + '|' + lc(iface)); if (!x) continue;
    const S = pst.get(x) || pst.set(x, {}).get(x); S[r.metric] = { mn: nn(r.mn), mx: nn(r.mx), a: nn(r.a) }; }
  for (const x of links) {
    const e = x._e, c = (s.links || {})[x.id] || {}, contract = fin(c.down_mbps) || fin(c.up_mbps) ? { down_mbps: c.down_mbps || null, up_mbps: c.up_mbps || null } : null;
    const a = agg.get(x) || null, S = ser.get(x) || null, PS = pser.get(x) || null, ST = pst.get(x) || {};
    const sla = slaOf(slaBy.get(x) || [], e.health_checks, x._m), polled = !!(PS && (PS.in_bps.some(fin) || PS.out_bps.some(fin)));
    // the load: the interface counters when polled (measured), else the traffic logs (bytes of the sessions that ended in each bucket)
    let inM, outM, basis, bucket, utilOf = null, uin, uout;
    if (polled) { inM = PS.in_bps.map((v) => (fin(v) ? v / 1e6 : null)); outM = PS.out_bps.map((v) => (fin(v) ? v / 1e6 : null)); basis = 'poll'; bucket = o.pollB; }
    else if (S) { inM = S.down.map((b) => mbps(b, o.logB)); outM = S.up.map((b) => mbps(b, o.logB)); basis = 'logs'; bucket = o.logB; }
    else { inM = []; outM = []; basis = null; bucket = null; }
    if (contract && basis) { uin = inM.map((v) => pctOf(v, contract.down_mbps)); uout = outM.map((v) => pctOf(v, contract.up_mbps)); utilOf = 'contract'; }
    else if (polled && PS.util_pct.some(fin)) { uin = PS.util_pct.slice(); uout = PS.util_pct.slice(); utilOf = 'port'; }
    else { uin = []; uout = []; }
    const state = x.status === 'disable' ? 'disabled' : sla.health_checks.some((h) => h.state === 'down') ? 'down' : sla.health_checks.some((h) => h.state === 'up') ? 'up' : (ST.oper_up && ST.oper_up.a != null ? (ST.oper_up.a > 0 ? 'up' : 'down') : 'unknown');
    const ev = evs.get(x), downSeen = (ev && ev.downs > 0) || (ST.oper_up && ST.oper_up.mn === 0) || (ST.path_up && ST.path_up.mn === 0) || (ST.path_loss_pct && ST.path_loss_pct.mx >= 100);
    const bytes = a ? a.up + a.down : null;
    Object.assign(x, { isp_name: c.isp_name || null, contract, state, basis,
      basis_text: basis === 'poll' ? 'measured: the interface counters of the network poller' : basis === 'logs' ? 'approximate: bytes of the logged sessions per bucket (a session is logged when it ends)' : null,
      util_of: utilOf, util: { in: stats(uin), out: stats(uout) }, mbps: { in: stats(inM), out: stats(outM) },
      series: { from: o.from, bucket_ms: bucket, in_mbps: inM.map(r2), out_mbps: outM.map(r2), util_in: uin.map(r1), util_out: uout.map(r1) },
      sla, bytes, bytes_in: a ? a.down : null, bytes_out: a ? a.up : null, sessions: a ? a.n : null, users: a ? a.u : null,
      top_apps: (apps.get(x) || []).map((p) => Object.assign(p, { share_pct: bytes ? r1(p.bytes / bytes * 100) : null })),
      down_events: ev ? ev.downs : null, down_seen: !!downSeen });
  }
  // share of each FortiGate's SD-WAN bytes, imbalance, flags
  const byFgt = new Map(); for (const x of links) (byFgt.get(x.fortigate) || byFgt.set(x.fortigate, []).get(x.fortigate)).push(x);
  const imb = {};
  for (const [f, L2] of byFgt) { const tot = L2.reduce((n, x) => n + num(x.bytes), 0); for (const x of L2) x.share_pct = tot && x.bytes != null ? r1(x.bytes / tot * 100) : null; const I = imbalance(L2, s); if (I) imb[f] = I; }
  for (const x of links) {
    const F = [], p95 = Math.max(num(x.util.in.p95), num(x.util.out.p95));
    if (x.util_of && p95 >= s.busy_pct) F.push('saturated');
    if (x.sla.out_of_sla) F.push('out-of-sla');
    if (x.state === 'down') F.push('down'); else if (x.down_seen) F.push('failover-seen');
    const I = imb[x.fortigate]; if (I && (I.busy === x.id || I.idle.some((y) => y.id === x.id))) F.push('imbalance');
    if (!x.basis && !x.sla.read && x.bytes == null) F.push('no-data');
    x.flags = F; delete x._e; delete x._m;
  }
  return { links: links.sort((a, b) => (a.fortigate < b.fortigate ? -1 : a.fortigate > b.fortigate ? 1 : num(b.bytes) - num(a.bytes))), imbalance: imb, logs_only: extra.map((e) => e.name) };
}

/* ------------------------------------------------------------------ the module */
function createIspLoad(deps) {
  const state = deps.state, L = deps.log || { info() {}, warn() {}, error() {} }, NOW = deps.now || Date.now, config = deps.config || {};
  const db = (config.clickhouse && config.clickhouse.database) || 'siem';
  const CH = () => deps.ch || null, Nn = () => deps.netopsInstance || null, F = () => deps.fmgApi || null, M = () => deps.fgtManage || null, SD = () => deps.fgtSdwan || null;
  const setc = state.collection('isp_load_settings'), memo = createMemo({ ttl: 30000, max: 100, now: NOW }), mlMemo = createMemo({ ttl: 10 * MIN, max: 4, now: NOW });
  const every = (key, msg, ctx) => (typeof L.every === 'function' ? L.every('isp-load:' + key, 10 * MIN, 'warn', msg, ctx) : L.warn(msg, ctx));
  function settings() { const d = setc.get('settings') || {}; return Object.assign({}, DEF, d.values || {}, { links: Object.assign({}, d.links || {}) }); }
  function setSettings(b, by) {
    const d = setc.get('settings') || {}, values = Object.assign({}, d.values || {}), links = Object.assign({}, d.links || {});
    for (const k of Object.keys(DEF)) if (b[k] !== undefined) values[k] = b[k];
    for (const l of b.links || []) { const id = linkId(l.fortigate, l.interface);
      if (!l.isp_name && l.down_mbps == null && l.up_mbps == null) delete links[id]; else links[id] = { isp_name: l.isp_name || null, down_mbps: l.down_mbps == null ? null : l.down_mbps, up_mbps: l.up_mbps == null ? null : l.up_mbps }; }
    setc.put({ id: 'settings', values, links, by, at: new Date(NOW()).toISOString() }); memo.clear(); mlMemo.clear(); return settings();
  }
  // every FortiGate the platform knows, once: its names (the traffic logs use the host name), its net_metrics devices, its SD-WAN read
  function estate() {
    const E = [];
    const add = (o) => { const names = [o.name].concat(o.hosts || []).filter(Boolean).map(lc); let e = E.find((x) => names.some((n) => x.hosts.includes(n)));
      if (!e) { e = { name: clip(o.name, 64), hosts: [], devs: [], members: [], health_checks: [], sdwan_id: null, via: o.via || null }; E.push(e); }
      for (const n of names) if (!e.hosts.includes(n)) e.hosts.push(n); for (const d of [].concat(o.dev || [])) if (d && !e.devs.includes(d)) e.devs.push(d);
      if (o.sdwan_id && !e.sdwan_id) e.sdwan_id = o.sdwan_id; return e; };
    const n = Nn(), f = F(), m = M();
    if (n && n.inventory && n.poller) { let inv = []; try { inv = n.inventory.list() || []; } catch (e) { inv = []; every('inv', 'isp load: inventory not listed', { err: clip(e.message, 160) }); }
      for (const d of inv.filter((x) => x && x.vendor === 'fortigate')) { const s = n.poller.snapshot(d.id) || {}; add({ name: d.name || d.id, hosts: [(s.system || {}).name], dev: d.id, via: 'lan' }); } }
    if (f) { let fl = []; try { fl = f.fleet().devices || []; } catch (e) { fl = []; every('fleet', 'isp load: FortiGate fleet not read', { err: clip(e.message, 160) }); }
      for (const d of fl) add({ name: d.name, hosts: [d.hostname], dev: 'fgt:' + d.name, via: d.via === 'direct' ? 'direct' : 'fmg' }); }
    if (m) { let ds = []; try { ds = m.devices() || []; } catch (e) { ds = []; every('devices', 'isp load: FortiGate devices not listed', { err: clip(e.message, 160) }); }
      for (const d of ds) add({ name: d.name, dev: d.inv_id || null, sdwan_id: d.id, via: d.via }); }
    const sd = SD();
    for (const e of E) { const doc = sd && e.sdwan_id && typeof sd.doc === 'function' ? sd.doc(e.sdwan_id) : null;
      if (doc && doc.config) { e.members = arr(doc.config.members); e.health_checks = arr(doc.config.health_checks); e.sdwan_read = doc.at || true; } }
    return E;
  }
  function slaRows() { try { return FT.slaRows(Nn(), F()); } catch (e) { every('sla', 'isp load: health checks not read', { err: clip(e.message, 160) }); return []; } }
  const q = (c, p) => (tag, sql) => c.query(`/*q:${tag}*/ ` + sql, p, { readonly: true, timeout_ms: 30000 });
  const hostsOf = (E, fgt) => { const e = E.find((x) => lc(x.name) === lc(fgt) || x.hosts.includes(lc(fgt))); return e ? e.hosts : [lc(fgt)]; };
  function parseLink(v) { if (v == null || v === '') return null; const m = LINK_RE.exec(String(v)); if (!m) throw new HttpError(400, 'link must be <FortiGate>/<interface>, for example FGT-HQ/wan1'); return { fortigate: m[1], interface: m[2], id: m[1] + '/' + m[2] }; }
  function hoursOf(v) { if (v == null || v === '') return 24; const h = Number(v); if (!LOGB[h]) throw new HttpError(400, 'hours must be 1, 24 or 168'); return h; }

  async function compute(hours) {
    const t = NOW(), from = t - hours * HOUR, E = estate(), sla = slaRows(), s = settings(), c = CH(), o = { from, to: t, hours, logB: LOGB[hours], pollB: POLLB[hours] };
    const devs = [].concat(...E.map((e) => e.devs)), keys = [];
    for (const e of E) for (const m of e.members) keys.push(m.interface);
    for (const r of sla) if (r.member) keys.push(r.member);
    let logs = {}, poll = {}, unavailable = [], src = null, tot = {};
    if (c && typeof c.query === 'function') {
      const p = { f: { type: 'Int64', value: from }, t: { type: 'Int64', value: t }, b: { type: 'Int64', value: o.logB }, pb: { type: 'Int64', value: o.pollB }, s7: { type: 'Int64', value: t - 7 * DAY },
        o15: { type: 'Int64', value: t - 15 * MIN }, devs: { type: 'Array(String)', value: devs }, keys: { type: 'Array(String)', value: [...new Set(keys)] } };
      const Q = q(c, p), TW = `ts >= fromUnixTimestamp64Milli({f:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64}) AND ${TR}`, K = `intDiv(toUnixTimestamp64Milli(ts) - {f:Int64}, {b:Int64})`;
      const NW = `ts >= fromUnixTimestamp64Milli({f:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64}) AND has({devs:Array(String)}, device)`;
      const PN = await panels([
        ['src', Q('il_src', `SELECT count() AS n, max(ts) AS last FROM ${db}.events WHERE ts >= fromUnixTimestamp64Milli({s7:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64}) AND ${TR} LIMIT 1`)],
        ['tot', Q('il_tot', `SELECT sum(${BYTES}) AS bytes, countIf(${SDW}) AS sdw_n, uniqExactIf(user, user != '' AND ${SDW}) AS users, uniqExactIf(user, user != '' AND ${SDW} AND ts >= fromUnixTimestamp64Milli({o15:Int64})) AS online FROM ${db}.events WHERE ${TW} LIMIT 1`)],
        ['links', Q('il_links', `SELECT host, fields['dstintf'] AS link, sum(${UP}) AS up, sum(${DOWN}) AS down, count() AS n, uniqExactIf(user, user != '') AS u FROM ${db}.events WHERE ${TW} AND ${SDW} GROUP BY host, link ORDER BY up + down DESC LIMIT 500`)],
        ['series', Q('il_series', `SELECT ${K} AS k, host, fields['dstintf'] AS link, sum(${UP}) AS up, sum(${DOWN}) AS down FROM ${db}.events WHERE ${TW} AND ${SDW} GROUP BY k, host, link ORDER BY k LIMIT 50000`)],
        ['apps', Q('il_apps', `SELECT host, fields['dstintf'] AS link, fields['app'] AS app, sum(${BYTES}) AS bytes FROM ${db}.events WHERE ${TW} AND ${SDW} AND fields['app'] != '' GROUP BY host, link, app ORDER BY bytes DESC LIMIT 5 BY host, link LIMIT 2500`)],
        ['events', Q('il_events', `SELECT host, if(fields['interface'] != '', fields['interface'], fields['member']) AS member, countIf(lower(fields['status']) IN ('down', 'dead') OR positionCaseInsensitive(message, 'dead') > 0) AS downs, count() AS n FROM ${db}.events WHERE ts >= fromUnixTimestamp64Milli({f:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64}) AND src_type = 'fortigate' AND fields['type'] = 'event' AND fields['subtype'] IN ('sdwan', 'virtual-wan-link') GROUP BY host, member LIMIT 500`)],
        ['pseries', devs.length ? Q('il_pseries', `SELECT device, key, metric, intDiv(toUnixTimestamp(ts) * 1000 - {f:Int64}, {pb:Int64}) AS k, avg(value) AS a FROM ${db}.net_metrics WHERE ${NW} AND has({keys:Array(String)}, key) AND metric IN ('in_bps', 'out_bps', 'util_pct') GROUP BY device, key, metric, k LIMIT 100000`) : null],
        ['pstate', devs.length ? Q('il_pstate', `SELECT device, key, metric, min(value) AS mn, max(value) AS mx, avg(value) AS a FROM ${db}.net_metrics WHERE ${NW} AND metric IN ('oper_up', 'path_up', 'path_loss_pct', 'path_latency_ms', 'path_jitter_ms') GROUP BY device, key, metric LIMIT 5000`) : null],
      ]);
      const V = (k) => arr(PN.values[k]); unavailable = PN.unavailable; src = V('src')[0] || null; tot = V('tot')[0] || {};
      logs = { links: V('links'), series: V('series'), apps: V('apps'), events: V('events') }; poll = { series: V('pseries'), state: V('pstate') };
    }
    const C = compose({ estate: E, sla, logs, poll }, s, o);
    const logsIn = !!(src && num(src.n)), sdwLogged = num(tot.sdw_n) > 0;
    let ml = null; try { ml = await mlView(E, C.links, s); } catch (e) { ml = { error: 'not computed: ' + clip(e.message, 160) }; every('ml', 'isp load: findings not computed', { err: clip(e.message, 160) }); }
    if (ml && ml.forecasts) for (const x of C.links) { const fc = ml.forecasts[x.id]; x.forecast = fc || null; }
    const findings = findingsOf(C, ml, s);
    const sources = {
      log_store: !!(c && typeof c.query === 'function'), traffic_logs: logsIn, sdwan_fields: sdwLogged, last_log: src ? src.last || null : null,
      polled: C.links.some((x) => x.basis === 'poll'), health_checks: sla.length > 0, sdwan_read: E.some((e) => e.sdwan_read), contracts: Object.keys(s.links).filter((k) => fin(s.links[k].down_mbps) || fin(s.links[k].up_mbps)).length,
    };
    const connect = [];
    if (!sources.log_store) connect.push({ what: 'log store', text: 'The SIEM log store (ClickHouse) is not connected - bytes, applications and users per link come from the FortiGate traffic logs in it.' });
    else if (!logsIn) connect.push({ what: 'traffic logs', text: 'No FortiGate traffic log in 7 days. ' + CONNECT.logs });
    else if (!sdwLogged) connect.push({ what: 'sd-wan fields', text: 'The traffic logs of this window carry no SD-WAN fields (vwlid / vwlname): the FortiGates log them on sessions an SD-WAN rule steers - check that the internet rules use the SD-WAN zone and "Log Allowed Traffic: All Sessions".' });
    if (!sources.sdwan_read) connect.push({ what: 'sd-wan read', text: CONNECT.sdwan });
    if (!sources.polled) connect.push({ what: 'polling', text: CONNECT.poll });
    if (!sources.contracts && C.links.length) connect.push({ what: 'contract', text: CONNECT.contract });
    const kp = kpis(C.links, findings, tot);
    return { configured: C.links.length > 0, at: new Date(t).toISOString(), hours, from, to: t, log_bucket_ms: o.logB, poll_bucket_ms: o.pollB, settings: Object.assign({}, s, { links: undefined }),
      sources, connect, unavailable, kpis: kp, links: C.links, imbalance: C.imbalance, logs_only: C.logs_only, findings, ml: ml ? { anomalies: ml.anomalies || [], mix: ml.mix || [], error: ml.error || null, method: ml.method || null } : null,
      steering: STEER, note: 'Monitoring only - nothing here changes a FortiGate. Steering changes are four-eyes plans in SD-WAN steering. User COUNTS only on this view; names are on the Users view for operators (PDPL).' };
  }
  function kpis(links, findings, tot) {
    const up = links.filter((x) => x.state === 'up').length, down = links.filter((x) => x.state === 'down').length;
    const judged = links.filter((x) => x.util_of), busiest = judged.slice().sort((a, b) => Math.max(num(b.util.in.current), num(b.util.out.current)) - Math.max(num(a.util.in.current), num(a.util.out.current)))[0] || null;
    return { fortigates: new Set(links.map((x) => x.fortigate)).size, links: links.length, up, down, unknown: links.length - up - down,
      out_of_sla: links.filter((x) => x.flags.includes('out-of-sla')).length, saturated: links.filter((x) => x.flags.includes('saturated')).length,
      imbalanced: new Set(links.filter((x) => x.flags.includes('imbalance')).map((x) => x.fortigate)).size, failover_seen: links.filter((x) => x.flags.includes('failover-seen')).length,
      forecasts: findings.filter((f) => f.kind === 'forecast').length, judged: judged.length,
      busiest: busiest ? { id: busiest.id, name: busiest.isp_name || busiest.interface, fortigate: busiest.fortigate, pct: r1(Math.max(num(busiest.util.in.current), num(busiest.util.out.current))), of: busiest.util_of } : null,
      users: tot.users == null ? null : num(tot.users), users_online: tot.online == null ? null : num(tot.online) };
  }
  function findingsOf(C, ml, s) {
    const out = [], nm = (x) => (x.isp_name ? x.isp_name + ' (' + x.id + ')' : x.id);
    for (const x of C.links) {
      if (x.flags.includes('down')) out.push({ kind: 'down', severity: 'high', link: x.id, title: nm(x) + ' is down (health check)', evidence: { health_checks: x.sla.health_checks.filter((h) => h.state === 'down').map((h) => h.health_check) }, page: STEER });
      else if (x.flags.includes('failover-seen')) out.push({ kind: 'failover', severity: 'medium', link: x.id, title: nm(x) + ' went down in this window (failover seen)', evidence: { down_events: x.down_events, window_h: C.hours }, page: STEER });
      if (x.flags.includes('saturated')) { const p = Math.max(num(x.util.in.p95), num(x.util.out.p95)); out.push({ kind: 'saturated', severity: p >= 95 ? 'high' : 'medium', link: x.id, title: nm(x) + ' at ' + r1(p) + ' % (95th percentile) of its ' + (x.util_of === 'contract' ? 'contracted bandwidth' : 'port speed'), evidence: { p95_in_pct: x.util.in.p95, p95_out_pct: x.util.out.p95, peak_in_pct: x.util.in.peak, peak_out_pct: x.util.out.peak, busy_pct: s.busy_pct, basis: x.basis, of: x.util_of }, page: STEER }); }
      if (x.flags.includes('out-of-sla')) { const bad = x.sla.health_checks.filter((h) => h.met === false); out.push({ kind: 'sla', severity: 'medium', link: x.id, title: nm(x) + ' out of SLA: ' + bad.map((h) => h.health_check + (h.targets.length ? ' (' + h.targets.filter((t) => t.met === false).map((t) => t.why.join(', ')).filter(Boolean).join('; ') + ')' : '')).join(', '), evidence: { latency_ms: x.sla.latency_ms, jitter_ms: x.sla.jitter_ms, loss_pct: x.sla.loss_pct }, page: STEER }); }
      if (x.forecast && x.forecast.ok && x.forecast.cross_in_days != null && x.forecast.cross_in_days <= s.forecast_days) out.push({ kind: 'forecast', severity: x.forecast.cross_in_days <= 7 ? 'high' : 'medium', link: x.id, title: nm(x) + ' ' + x.forecast.text, evidence: x.forecast, method: x.forecast.method, page: STEER });
    }
    for (const [f, I] of Object.entries(C.imbalance)) out.push({ kind: 'imbalance', severity: 'low', link: I.busy, fortigate: f, title: f + ': ' + I.busy.split('/').pop() + ' carries ' + I.busy_share_pct + ' % of the SD-WAN bytes while ' + I.idle.map((y) => y.id.split('/').pop() + ' carries ' + y.share_pct + ' %').join(', ') + ' - review the steering if this is not by design (a backup link)', evidence: I, page: STEER });
    if (ml) {
      for (const a of ml.anomalies || []) out.push({ kind: 'unusual-hour', severity: 'low', link: a.link, title: a.link + ': ' + Math.round(a.value / MB) + ' MB at ' + a.hour_riyadh + ' (Riyadh) against a usual ' + Math.round(a.usual / MB) + ' MB for that hour (z ' + a.z + ')', evidence: a, method: ml.method && ml.method.hours, window: 'last 24 h against the 7 days before' });
      for (const m of ml.mix || []) out.push({ kind: 'app-mix', severity: 'low', link: m.link, title: m.link + ': ' + m.app + ' is ' + m.share_pct + ' % of the link in the last 24 h against ' + m.baseline_pct + ' % over its 7-day baseline', evidence: m, method: ml.method && ml.method.mix, window: 'last 24 h against the 7 days before', page: STEER });
    }
    const SEV = { high: 3, medium: 2, low: 1 }; return out.sort((a, b) => SEV[b.severity] - SEV[a.severity]).map((f) => Object.assign(f, { advisory: true }));
  }
  // forecasts (28 days of daily peaks), unusual hours and application mix (8 days) - every 10 minutes at most
  async function mlView(E, links, s) {
    const c = CH(); if (!c || typeof c.query !== 'function') return { forecasts: {}, anomalies: [], mix: [], error: 'the log store is not connected' };
    const t = NOW(), key = Object.keys(s.links).sort().join(',') + '|' + s.forecast_pct;
    return mlMemo.get(key, async () => {
      const devs = [].concat(...E.map((e) => e.devs)), p = { f: { type: 'Int64', value: t - FC_DAYS * DAY }, s8: { type: 'Int64', value: t - 8 * DAY }, c24: { type: 'Int64', value: t - DAY }, t: { type: 'Int64', value: t }, devs: { type: 'Array(String)', value: devs } };
      const Q = q(c, p), W = (a) => `ts >= fromUnixTimestamp64Milli({${a}:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64}) AND ${TR} AND ${SDW}`;
      const PN = await panels([
        ['daily', Q('il_daily', `SELECT host, link, d, max(bi) AS bi, max(bo) AS bo FROM (SELECT host, fields['dstintf'] AS link, toStartOfHour(ts) AS h, toDate(h, 'Asia/Riyadh') AS d, sum(${DOWN}) AS bi, sum(${UP}) AS bo FROM ${db}.events WHERE ${W('f')} GROUP BY host, link, h, d) GROUP BY host, link, d ORDER BY d LIMIT 20000`)],
        ['pdaily', devs.length ? Q('il_pdaily', `SELECT device, key, metric, toDate(ts, 'Asia/Riyadh') AS d, quantile(0.95)(value) AS v FROM ${db}.net_metrics WHERE ts >= fromUnixTimestamp64Milli({f:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64}) AND has({devs:Array(String)}, device) AND metric IN ('in_bps', 'out_bps', 'util_pct') GROUP BY device, key, metric, d ORDER BY d LIMIT 50000`) : null],
        ['hourly', Q('il_hourly', `SELECT host, fields['dstintf'] AS link, toUnixTimestamp(toStartOfHour(ts)) AS h, sum(${BYTES}) AS bytes FROM ${db}.events WHERE ${W('s8')} GROUP BY host, link, h ORDER BY h LIMIT 100000`)],
        ['mix', Q('il_mix', `SELECT host, fields['dstintf'] AS link, fields['app'] AS app, sumIf(${BYTES}, ts >= fromUnixTimestamp64Milli({c24:Int64})) AS cur, sumIf(${BYTES}, ts < fromUnixTimestamp64Milli({c24:Int64})) AS base FROM ${db}.events WHERE ${W('s8')} AND fields['app'] != '' GROUP BY host, link, app ORDER BY cur DESC LIMIT 5000`)],
      ]);
      const V = (k) => arr(PN.values[k]), own = (host) => E.find((e) => e.hosts.includes(lc(host)) || lc(e.name) === lc(host)), idOf = (host, l) => { const e = own(host); return linkId(e ? e.name : host, l); };
      const dayMs = (d) => Date.parse(String(d).slice(0, 10) + 'T00:00:00Z') - RIYADH;
      const forecasts = {}, anomalies = [], mix = [];
      for (const x of links) {
        const c2 = (s.links || {})[x.id] || {}, cin = c2.down_mbps, cout = c2.up_mbps, daily = new Map();
        const e = E.find((y) => y.name === x.fortigate), dv = e ? e.devs : [];
        if (x.basis === 'poll') for (const r of V('pdaily').filter((r) => dv.includes(r.device) && lc(r.key) === lc(x.interface))) {
          const d = dayMs(r.d), cur = daily.get(d) || {}, v = nn(r.v);
          if (r.metric === 'in_bps' && fin(cin)) cur.i = pctOf(v / 1e6, cin); else if (r.metric === 'out_bps' && fin(cout)) cur.o = pctOf(v / 1e6, cout); else if (r.metric === 'util_pct' && !fin(cin) && !fin(cout)) cur.u = v;
          daily.set(d, cur); }
        else if (fin(cin) || fin(cout)) for (const r of V('daily').filter((r) => idOf(r.host, r.link) === x.id)) {
          daily.set(dayMs(r.d), { i: fin(cin) ? pctOf(mbps(num(r.bi), HOUR), cin) : null, o: fin(cout) ? pctOf(mbps(num(r.bo), HOUR), cout) : null }); }
        const D = [...daily.entries()].map(([d, v]) => ({ d, v: Math.max(...[v.i, v.o, v.u].filter(fin)) })).filter((p) => fin(p.v)).sort((a, b) => a.d - b.d);
        forecasts[x.id] = !x.util_of && !D.length ? { ok: false, text: 'set the contracted bandwidth (Settings) to forecast saturation', need_contract: true } : forecastCross(D, s.forecast_pct, { now: t });
      }
      const hb = new Map(); for (const r of V('hourly')) { const id = idOf(r.host, r.link); (hb.get(id) || hb.set(id, []).get(id)).push({ h: num(r.h) * 1000, v: num(r.bytes) }); }
      for (const [id, H] of hb) { const A = hourAnomalies(H, { now: t }); for (const a of A.rows || []) anomalies.push(Object.assign({ link: id }, a)); }
      const mb = new Map(); for (const r of V('mix')) { const id = idOf(r.host, r.link); (mb.get(id) || mb.set(id, []).get(id)).push(r); }
      for (const [id, R] of mb) { const S = mixShift(R); for (const m of S.rows || []) mix.push(Object.assign({ link: id }, m)); }
      return { forecasts, anomalies: anomalies.sort((a, b) => Math.abs(b.z) - Math.abs(a.z)).slice(0, 10), mix: mix.slice(0, 10), unavailable: PN.unavailable,
        method: { forecast: forecastCross([], 0).method, hours: hourAnomalies([], {}).method || 'robust z of the hour against the same hour on earlier days (|z| >= ' + Z_HOUR + ')', mix: mixShift([], {}).method || 'share in the last 24 h against the 7-day baseline (+' + MIX_PTS + ' points)' } };
    });
  }
  const view = (hours) => memo.get('links|' + hours, () => compute(hours));
  async function summary() {
    const v = await view(24);
    return { configured: v.configured, at: v.at, kpis: Object.assign({}, v.kpis), sources: v.sources, connect: v.connect, page: 'isp-load.html', steering: STEER,
      findings: v.findings.filter((f) => f.kind !== 'unusual-hour' && f.kind !== 'app-mix').map((f) => ({ kind: f.kind, severity: f.severity, link: f.link, title: f.title })).slice(0, 20),
      links: v.links.map((x) => ({ id: x.id, fortigate: x.fortigate, interface: x.interface, isp_name: x.isp_name, state: x.state, util_pct: x.util_of ? r1(Math.max(num(x.util.in.current), num(x.util.out.current))) : null, util_of: x.util_of, flags: x.flags })),
      busy_pct: v.settings.busy_pct, forecast_days: v.settings.forecast_days, note: 'Counts and ISP links only - no user name.' };
  }
  // applications per link
  async function apps(hours, link) {
    const c = CH(); if (!c || typeof c.query !== 'function') return { configured: false, connect: [{ what: 'log store', text: 'The SIEM log store is not connected. ' + CONNECT.logs }] };
    const t = NOW(), from = t - hours * HOUR, E = estate(), b = LOGB[hours];
    return memo.get('apps|' + hours + '|' + (link ? link.id : ''), async () => {
      const p = { f: { type: 'Int64', value: from }, t: { type: 'Int64', value: t }, pf: { type: 'Int64', value: from - hours * HOUR }, b: { type: 'Int64', value: b },
        lh: { type: 'Array(String)', value: link ? hostsOf(E, link.fortigate) : [] }, li: { type: 'String', value: link ? link.interface : '' } };
      const Q = q(c, p), LF = link ? ` AND has({lh:Array(String)}, lower(host)) AND fields['dstintf'] = {li:String}` : '', TW = `ts >= fromUnixTimestamp64Milli({f:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64}) AND ${TR} AND ${SDW}${LF}`;
      const PN = await panels([
        ['rows', Q('ia_apps', `SELECT host, fields['dstintf'] AS link, fields['app'] AS app, any(fields['appcat']) AS cat, any(fields['apprisk']) AS risk, sum(${BYTES}) AS bytes, count() AS n, uniqExactIf(user, user != '') AS u FROM ${db}.events WHERE ${TW} AND fields['app'] != '' GROUP BY host, link, app ORDER BY bytes DESC LIMIT 3000`)],
        ['tot', Q('ia_tot', `SELECT fields['app'] AS app, uniqExactIf(user, user != '') AS u FROM ${db}.events WHERE ${TW} AND fields['app'] != '' GROUP BY app ORDER BY u DESC LIMIT 500`)],
        ['trend', Q('ia_trend', `SELECT intDiv(toUnixTimestamp64Milli(ts) - {f:Int64}, {b:Int64}) AS k, fields['app'] AS app, sum(${BYTES}) AS bytes FROM ${db}.events WHERE ${TW} AND fields['app'] != '' GROUP BY k, app ORDER BY bytes DESC LIMIT 20000`)],
        ['prev', Q('ia_prev', `SELECT fields['app'] AS app, sum(${BYTES}) AS bytes FROM ${db}.events WHERE ts >= fromUnixTimestamp64Milli({pf:Int64}) AND ts < fromUnixTimestamp64Milli({f:Int64}) AND ${TR} AND ${SDW}${LF} AND fields['app'] != '' GROUP BY app ORDER BY bytes DESC LIMIT 500`)],
      ]);
      const V = (k) => arr(PN.values[k]), own = (host) => E.find((e) => e.hosts.includes(lc(host)) || lc(e.name) === lc(host)), s = settings();
      const per = V('rows').map((r) => { const e = own(r.host), id = linkId(e ? e.name : r.host, r.link); return { link: id, isp_name: (s.links[id] || {}).isp_name || null, app: clip(r.app, 80), category: clip(r.cat, 60) || null, risk: clip(r.risk, 20) || null, bytes: num(r.bytes), sessions: num(r.n), users: num(r.u) }; });
      const by = new Map(); for (const r of per) { const a = by.get(r.app) || by.set(r.app, { app: r.app, category: r.category, risk: r.risk, bytes: 0, sessions: 0, links: [] }).get(r.app); a.bytes += r.bytes; a.sessions += r.sessions; a.links.push({ link: r.link, bytes: r.bytes }); }
      const uc = new Map(V('tot').map((r) => [r.app, num(r.u)])), prev = new Map(V('prev').map((r) => [r.app, num(r.bytes)])), nb = Math.ceil(hours * HOUR / b);
      const tr = new Map(); for (const r of V('trend')) { const k = num(r.k); if (k < 0 || k >= nb) continue; const S = tr.get(r.app) || tr.set(r.app, new Array(nb).fill(0)).get(r.app); S[k] += num(r.bytes); }
      const list = [...by.values()].sort((a, b2) => b2.bytes - a.bytes).slice(0, 50).map((a) => { const pv = prev.get(a.app);
        return Object.assign(a, { users: uc.has(a.app) ? uc.get(a.app) : null, trend: { series: tr.get(a.app) || new Array(nb).fill(0), bucket_ms: b, previous_bytes: pv == null ? 0 : pv, change_pct: pv ? r1((a.bytes - pv) / pv * 100) : null } }); });
      const linksSeen = [...new Set(per.map((r) => r.link))];
      return { configured: true, hours, from, to: t, link: link ? link.id : null, apps: list, per_link: per.slice(0, 1000), links: linksSeen, unavailable: PN.unavailable,
        note: per.length ? 'From the FortiGate traffic logs (Application Control) on SD-WAN-steered sessions. User COUNTS per application.' : 'No application in the SD-WAN traffic of this window. ' + CONNECT.logs };
    });
  }
  // users per link: counts for everyone, names for operators and above (the route audits), one user's detail for operators
  async function users(hours, link, user, canName) {
    const c = CH(); if (!c || typeof c.query !== 'function') return { configured: false, named: canName, connect: [{ what: 'log store', text: 'The SIEM log store is not connected. ' + CONNECT.logs }] };
    const t = NOW(), from = t - hours * HOUR, E = estate(), b = LOGB[hours];
    return memo.get(['users', hours, link ? link.id : '', user || '', canName ? 1 : 0].join('|'), async () => {
      const p = { f: { type: 'Int64', value: from }, t: { type: 'Int64', value: t }, s7: { type: 'Int64', value: t - 7 * DAY }, b: { type: 'Int64', value: b }, user: { type: 'String', value: user || '' },
        lh: { type: 'Array(String)', value: link ? hostsOf(E, link.fortigate) : [] }, li: { type: 'String', value: link ? link.interface : '' },
        b1: { type: 'UInt64', value: 100 * MB }, b2: { type: 'UInt64', value: 1024 * MB }, b3: { type: 'UInt64', value: 10240 * MB } };
      const Q = q(c, p), LF = link ? ` AND has({lh:Array(String)}, lower(host)) AND fields['dstintf'] = {li:String}` : '', TW = `ts >= fromUnixTimestamp64Milli({f:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64}) AND ${TR} AND ${SDW}${LF}`;
      const one = !!(user && canName);
      const PN = await panels([
        ['counts', Q('iu_counts', `SELECT host, link, count() AS u, countIf(b < {b1:UInt64}) AS lt100, countIf(b >= {b1:UInt64} AND b < {b2:UInt64}) AS lt1g, countIf(b >= {b2:UInt64} AND b < {b3:UInt64}) AS lt10g, countIf(b >= {b3:UInt64}) AS ge10g FROM (SELECT host, fields['dstintf'] AS link, user, sum(${BYTES}) AS b FROM ${db}.events WHERE ${TW} AND user != '' GROUP BY host, link, user) GROUP BY host, link ORDER BY u DESC LIMIT 500`)],
        ['noid', Q('iu_noid', `SELECT host, fields['dstintf'] AS link, sumIf(${BYTES}, user = '') AS nb, sum(${BYTES}) AS tb, uniqExactIf(src_ip, user = '') AS ips FROM ${db}.events WHERE ${TW} GROUP BY host, link LIMIT 500`)],
        ['top', canName ? Q('iu_top', `SELECT host, fields['dstintf'] AS link, user AS who, sum(${UP}) AS up, sum(${DOWN}) AS down, count() AS n FROM ${db}.events WHERE ${TW} AND user != '' GROUP BY host, link, who ORDER BY up + down DESC LIMIT 20 BY host, link LIMIT 2000`) : null],
        ['uapps', canName ? Q('iu_apps', `SELECT host, fields['dstintf'] AS link, user AS who, fields['app'] AS app, sum(${BYTES}) AS bytes FROM ${db}.events WHERE ${TW} AND user != '' AND fields['app'] != '' GROUP BY host, link, who, app ORDER BY bytes DESC LIMIT 3 BY host, link, who LIMIT 20000`) : null],
        ['spikes', canName ? Q('iu_spikes', `SELECT user AS who, toUnixTimestamp(toStartOfHour(ts)) AS h, sum(${BYTES}) AS bytes FROM ${db}.events WHERE ts >= fromUnixTimestamp64Milli({s7:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64}) AND ${TR} AND ${SDW}${LF} AND user != '' GROUP BY who, h LIMIT 200000`) : null],
        ['one', one ? Q('iu_one', `SELECT host, fields['dstintf'] AS link, sum(${UP}) AS up, sum(${DOWN}) AS down, count() AS n FROM ${db}.events WHERE ${TW} AND user = {user:String} GROUP BY host, link ORDER BY up + down DESC LIMIT 50`) : null],
        ['oneApps', one ? Q('iu_one_apps', `SELECT host, fields['dstintf'] AS link, fields['app'] AS app, any(fields['appcat']) AS cat, sum(${BYTES}) AS bytes, count() AS n FROM ${db}.events WHERE ${TW} AND user = {user:String} AND fields['app'] != '' GROUP BY host, link, app ORDER BY bytes DESC LIMIT 50`) : null],
        ['oneSeries', one ? Q('iu_one_series', `SELECT intDiv(toUnixTimestamp64Milli(ts) - {f:Int64}, {b:Int64}) AS k, sum(${BYTES}) AS bytes FROM ${db}.events WHERE ${TW} AND user = {user:String} GROUP BY k ORDER BY k LIMIT 2000`) : null],
      ]);
      const V = (k) => arr(PN.values[k]), own = (host) => E.find((e) => e.hosts.includes(lc(host)) || lc(e.name) === lc(host)), idOf = (r) => { const e = own(r.host); return linkId(e ? e.name : r.host, r.link); }, s = settings();
      const noid = new Map(V('noid').map((r) => [idOf(r), r]));
      const per = V('counts').map((r) => { const id = idOf(r), ni = noid.get(id) || {}; return { link: id, isp_name: (s.links[id] || {}).isp_name || null, users: num(r.u), distribution: { under_100mb: num(r.lt100), mb100_to_1gb: num(r.lt1g), gb1_to_10gb: num(r.lt10g), over_10gb: num(r.ge10g) },
        no_identity: { bytes: num(ni.nb), share_pct: num(ni.tb) ? r1(num(ni.nb) / num(ni.tb) * 100) : null, ips: num(ni.ips) } }; });
      for (const [id, ni] of noid) if (!per.some((x) => x.link === id)) per.push({ link: id, isp_name: (s.links[id] || {}).isp_name || null, users: 0, distribution: { under_100mb: 0, mb100_to_1gb: 0, gb1_to_10gb: 0, over_10gb: 0 }, no_identity: { bytes: num(ni.nb), share_pct: num(ni.tb) ? r1(num(ni.nb) / num(ni.tb) * 100) : null, ips: num(ni.ips) } });
      const out = { configured: true, hours, from, to: t, link: link ? link.id : null, named: canName, links: per, unavailable: PN.unavailable,
        note: 'Behavioural indicators, not proof: a large volume is a reason to look (a backup, an update, a video call), never a finding by itself. Names are shown to operators and administrators only and every view with names is audited (PDPL).' };
      if (!canName) { out.top = { hidden: true, why: 'Who uses each link is personal data (PDPL): operators and administrators see names, and each such view is audited. Your role sees the counts and how the usage is spread.' }; return out; }
      const un = FT.unusualUsers(V('spikes'), t), flagged = new Map(un.rows.map((r) => [r.who, r]));
      const ua = new Map(); for (const r of V('uapps')) { const k = idOf(r) + '|' + r.who; (ua.get(k) || ua.set(k, []).get(k)).push({ app: clip(r.app, 80), bytes: num(r.bytes) }); }
      const top = {}; for (const r of V('top')) { const id = idOf(r), who = clip(r.who, 120); (top[id] = top[id] || []).push({ who, bytes: num(r.up) + num(r.down), upload: num(r.up), download: num(r.down), sessions: num(r.n), top_apps: ua.get(id + '|' + r.who) || [], unusual: flagged.has(r.who) ? { z: flagged.get(r.who).z, why: flagged.get(r.who).why } : null }); }
      out.top = top; out.unusual = { rows: un.rows, not_enough_history: un.not_enough_history, method: un.method, note: un.note };
      if (one) { const nb = Math.ceil(hours * HOUR / b), S = new Array(nb).fill(0); for (const r of V('oneSeries')) { const k = num(r.k); if (k >= 0 && k < nb) S[k] += num(r.bytes); }
        out.user = { who: user, links: V('one').map((r) => ({ link: idOf(r), upload: num(r.up), download: num(r.down), bytes: num(r.up) + num(r.down), sessions: num(r.n) })),
          apps: V('oneApps').map((r) => ({ link: idOf(r), app: clip(r.app, 80), category: clip(r.cat, 60) || null, bytes: num(r.bytes), sessions: num(r.n) })), series: S, bucket_ms: b,
          unusual: flagged.has(user) ? flagged.get(user) : null }; }
      return out;
    });
  }
  // history per link (the npm-history contract): hourly from net_metrics and the traffic logs, grouped per hour or per Riyadh day
  async function history(qq) {
    const t = NOW(), days = qq.days, step = qq.step === 'hour' ? HOUR : DAY, E = estate(), s = settings(), c = CH();
    const startOf = (x) => (step === DAY ? Math.floor((x + RIYADH) / DAY) * DAY - RIYADH : Math.floor(x / HOUR) * HOUR);
    const from = step === DAY ? startOf(t - (days - 1) * DAY) : startOf(t - days * DAY) + HOUR, keys = []; for (let b = from; b <= t; b += step) keys.push(b);
    const base = { at: new Date(t).toISOString(), days, step: step === DAY ? 'day' : 'hour', buckets: keys.map((b) => new Date(b).toISOString()), link: qq.link ? qq.link.id : null };
    if (!c || typeof c.query !== 'function') return Object.assign(base, { samples: keys.map(() => 0), series: {}, labels: {}, bad_when: {}, total_samples: 0, note: 'The SIEM log store is not connected - no history. ' + CONNECT.logs });
    const devs = [].concat(...E.map((e) => e.devs)), p = { f: { type: 'Int64', value: from }, t: { type: 'Int64', value: t }, devs: { type: 'Array(String)', value: devs } };
    const Q = q(c, p);
    const PN = await panels([
      ['nm', devs.length ? Q('ih_nm', `SELECT device, key, metric, toUnixTimestamp(toStartOfHour(ts)) AS h, sum(value) AS s, count() AS n FROM ${db}.net_metrics WHERE ts >= fromUnixTimestamp64Milli({f:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64}) AND has({devs:Array(String)}, device) AND metric IN ('in_bps', 'out_bps', 'util_pct', 'path_latency_ms', 'path_jitter_ms', 'path_loss_pct') GROUP BY device, key, metric, h LIMIT 200000`) : null],
      ['logs', Q('ih_logs', `SELECT host, fields['dstintf'] AS link, toUnixTimestamp(toStartOfHour(ts)) AS h, sum(${UP}) AS up, sum(${DOWN}) AS down FROM ${db}.events WHERE ts >= fromUnixTimestamp64Milli({f:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64}) AND ${TR} AND ${SDW} GROUP BY host, link, h LIMIT 100000`)],
      ['hosts', Q('ih_hosts', `SELECT host, toUnixTimestamp(toStartOfHour(ts)) AS h, count() AS n FROM ${db}.events WHERE ts >= fromUnixTimestamp64Milli({f:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64}) AND ${TR} GROUP BY host, h LIMIT 50000`)],
    ]);
    const V = (k) => arr(PN.values[k]), own = (host) => E.find((e) => e.hosts.includes(lc(host)) || lc(e.name) === lc(host)) || null, ownDev = (d) => E.find((e) => e.devs.includes(d)) || null;
    // hourly per link: {h: {in_bps:[s,n], ..., up, down}}
    const H = new Map(), at = (id, h) => { const m = H.get(id) || H.set(id, new Map()).get(id); return m.get(h) || m.set(h, {}).get(h); };
    for (const r of V('nm')) { const e = ownDev(r.device); if (!e) continue; const iface = String(r.key || '').split('/').pop(), id = linkId(e.name, iface), x = at(id, num(r.h) * 1000), mk = r.metric;
      const a = x[mk] || (x[mk] = [0, 0]); a[0] += num(r.s); a[1] += num(r.n); }
    const hostHours = new Map(); for (const r of V('hosts')) { const e = own(r.host), nm = e ? e.name : clip(r.host, 64); (hostHours.get(nm) || hostHours.set(nm, new Set()).get(nm)).add(num(r.h) * 1000); }
    for (const r of V('logs')) { if (!r.link) continue; const e = own(r.host), id = linkId(e ? e.name : r.host, r.link), x = at(id, num(r.h) * 1000); x.up = (x.up || 0) + num(r.up); x.down = (x.down || 0) + num(r.down); }
    const known = new Set(H.keys()); for (const e of E) for (const m of e.members) known.add(linkId(e.name, m.interface));
    const hourVals = (id) => { const m = H.get(id) || new Map(), c2 = s.links[id] || {}, fgt = id.split('/')[0], hh = hostHours.get(fgt) || new Set(), out = new Map(), hours = new Set([...m.keys(), ...hh]);
      for (const h of hours) { const x = m.get(h) || {}, av = (k) => (x[k] && x[k][1] ? x[k][0] / x[k][1] : null), logged = hh.has(h);
        const inP = av('in_bps'), outP = av('out_bps'), inM = inP != null ? inP / 1e6 : logged ? mbps(x.down || 0, HOUR) : null, outM = outP != null ? outP / 1e6 : logged ? mbps(x.up || 0, HOUR) : null;
        const ui = fin(c2.down_mbps) ? pctOf(inM, c2.down_mbps) : !fin(c2.up_mbps) ? av('util_pct') : null, uo = fin(c2.up_mbps) ? pctOf(outM, c2.up_mbps) : !fin(c2.down_mbps) ? av('util_pct') : null;
        out.set(h, { in_mbps: inM, out_mbps: outM, util_in_pct: ui, util_out_pct: uo, util_pct: fin(ui) || fin(uo) ? Math.max(...[ui, uo].filter(fin)) : null, bytes: logged ? (x.up || 0) + (x.down || 0) : null,
          latency_ms: av('path_latency_ms'), jitter_ms: av('path_jitter_ms'), loss_pct: av('path_loss_pct') }); }
      return out; };
    const bucketize = (hv, metric) => { const acc = keys.map(() => [0, 0]); let n = 0;
      for (const [h, v] of hv) { const i = Math.floor((startOf(h) - from) / step); if (i < 0 || i >= keys.length || !fin(v[metric])) continue; acc[i][0] += v[metric]; acc[i][1]++; n++; }
      return { values: acc.map((a) => (a[1] ? (metric === 'bytes' ? Math.round(a[0]) : r2(a[0] / a[1])) : null)), n, counts: acc.map((a) => a[1]) }; };
    const series = {}, labels = {}, bad = {}; let total = 0, samples = keys.map(() => 0);
    if (qq.link) {
      if (!known.has(qq.link.id)) throw new HttpError(404, 'link: ' + qq.link.id + ' is not an ISP link the platform has seen');
      const hv = hourVals(qq.link.id);
      for (const m of HMETRICS.filter((m) => !qq.metric || m[0] === qq.metric)) { const B = bucketize(hv, m[0]); series[m[0]] = B.values; labels[m[0]] = m[1]; bad[m[0]] = m[2]; total += B.n; B.counts.forEach((c3, i) => { samples[i] = Math.max(samples[i], c3); }); }
    } else {
      const metric = qq.metric || 'util_pct', M2 = HMETRICS.find((m) => m[0] === metric);
      for (const id of [...known].sort()) { const B = bucketize(hourVals(id), metric); if (!B.n) continue; series[id] = B.values; labels[id] = ((s.links[id] || {}).isp_name ? s.links[id].isp_name + ' · ' : '') + id + ' - ' + M2[1]; bad[id] = M2[2]; total += B.n; B.counts.forEach((c3, i) => { samples[i] = Math.max(samples[i], c3); }); }
    }
    return Object.assign(base, { samples, series, labels, bad_when: bad, total_samples: total, metric: qq.metric || (qq.link ? null : 'util_pct'), unavailable: PN.unavailable,
      note: 'Hourly readings per ISP link: the poller\'s interface counters and health checks (net_metrics) where the FortiGate is polled, the traffic logs\' bytes otherwise; utilisation against the contracted bandwidth when an administrator typed it (else the port speed). Null = not sampled. Per ' + (step === DAY ? 'Riyadh day: the mean of its hours (bytes: the sum).' : 'hour.') });
  }
  // the sampler: health-check state (path_up) of every FortiGate and the readings of standalone FortiGates (the poller keeps those of LAN FortiGates)
  const lastSeen = new Map();
  async function sample() {
    const c = CH(); if (!c || typeof c.insertRows !== 'function') return { rows: 0, note: 'no log store' };
    const ts = Math.floor(NOW() / 1000), rows = [], add = (device, key, metric, value) => { if (value != null && Number.isFinite(Number(value))) rows.push({ ts, device, site: '', key, metric, value: Number(value) }); };
    const up = (st) => (st === 'alive' || st === 'up' ? 1 : st === 'dead' || st === 'down' ? 0 : null);
    const n = Nn(); if (n && n.inventory && n.poller) { let inv = []; try { inv = n.inventory.list() || []; } catch (e) { inv = []; every('sample-inv', 'isp load sampler: inventory not listed', { err: clip(e.message, 160) }); }
      for (const d of inv.filter((x) => x && x.vendor === 'fortigate')) { const s = n.poller.snapshot(d.id); if (!s || lastSeen.get(d.id) === s.at) continue; lastSeen.set(d.id, s.at);
        for (const p of arr(s.paths).slice(0, 60)) add(d.id, p.name + '/' + p.member, 'path_up', up(p.status)); } }
    const f = F(); if (f) { let fl = []; try { fl = f.fleet().devices || []; } catch (e) { fl = []; every('sample-fleet', 'isp load sampler: fleet not read', { err: clip(e.message, 160) }); }
      for (const d of fl) { const k = 'fgt:' + d.name, seen = d.last_seen || null; if (!arr(d.links).length || (seen && lastSeen.get(k) === seen)) continue; lastSeen.set(k, seen);
        for (const l of arr(d.links).slice(0, 60)) { const key = (l.check || l.sla || l.name || 'hc') + '/' + l.member; add(k, key, 'path_up', up(l.state));
          add(k, key, 'path_latency_ms', l.latency != null ? l.latency : l.latency_ms); add(k, key, 'path_jitter_ms', l.jitter != null ? l.jitter : l.jitter_ms); add(k, key, 'path_loss_pct', l.loss != null ? l.loss : l.loss_pct); } } }
    if (rows.length) await c.insertRows(db + '.net_metrics', rows.slice(0, 5000));
    return { rows: rows.length };
  }
  let timer = null;
  function start({ firstMs = 3 * MIN, everyMs = SAMPLE_MS } = {}) {
    if (deps.noTimers || timer) return;
    const run = guard('netops.isp_load.sample', sample);
    const loop = async () => { try { await run(); } finally { timer = setTimeout(loop, everyMs); if (timer.unref) timer.unref(); } };
    timer = setTimeout(loop, firstMs); if (timer.unref) timer.unref();
  }
  function stop() { if (timer) clearTimeout(timer); timer = null; }
  return { view, summary, apps, users, history, settings, setSettings, sample, start, stop, estate, parseLink, hoursOf };
}

function register(api, deps) {
  if (!deps.state) return;
  const P = prefixOf(deps), B = `${P}/netops/isp-load`, X = deps.ispLoad || (deps.ispLoad = createIspLoad(deps));
  const rank = (ctx) => RANK[String(ctx.role || '').toLowerCase()];
  // a role the platform does not know is refused (the server refuses it first; this keeps the module safe on its own)
  const known = (ctx) => { if (rank(ctx) === undefined) throw new HttpError(403, 'requires role viewer'); };
  const named = (ctx) => (rank(ctx) || 0) >= RANK.operator;
  api.route('GET', `${B}/summary`, wrap(deps, 'viewer', async (ctx) => { known(ctx); return X.summary(); }));
  api.route('GET', `${B}/links`, wrap(deps, 'viewer', async (ctx) => { known(ctx); const q = ctx.query || {}; return Object.assign({}, await X.view(X.hoursOf(q.hours)), { role: ctx.role || 'viewer' }); }));
  api.route('GET', `${B}/apps`, wrap(deps, 'viewer', async (ctx) => { known(ctx); const q = ctx.query || {}; return X.apps(X.hoursOf(q.hours), X.parseLink(q.link)); }));
  api.route('GET', `${B}/users`, wrap(deps, 'viewer', async (ctx) => {
    known(ctx); const q = ctx.query || {}, hours = X.hoursOf(q.hours), link = X.parseLink(q.link), canName = named(ctx);
    const user = q.user == null || q.user === '' ? '' : String(q.user).trim().toLowerCase();
    if (user && !USER_RE.test(user)) throw new HttpError(400, 'user must be a user name');
    if (user && !canName) throw new HttpError(403, 'one user\'s traffic is for operators and administrators (PDPL)');
    const r = await X.users(hours, link, user, canName);
    if (canName && r.configured) {
      if (user) audit(ctx, 'netops.isp_load.user_view', user, { hours, link: link ? link.id : null });
      else audit(ctx, 'netops.isp_load.users_named', link ? link.id : 'all', { hours, named: true });
    }
    return Object.assign({}, r, { role: ctx.role || 'viewer' });
  }));
  api.route('GET', `${B}/history`, wrap(deps, 'viewer', async (ctx) => {
    known(ctx); const q = ctx.query || {}, days = q.days == null || q.days === '' ? 7 : Number(q.days);
    if (!Number.isInteger(days) || days < 1 || days > 8) throw new HttpError(400, 'days must be a whole number from 1 to 8');
    if (q.step != null && q.step !== '' && !['hour', 'day'].includes(q.step)) throw new HttpError(400, 'step must be hour or day');
    if (q.metric != null && q.metric !== '' && !HIDS.includes(q.metric)) throw new HttpError(400, 'metric must be one of: ' + HIDS.join(', '));
    return X.history({ days, step: q.step === 'hour' ? 'hour' : 'day', metric: q.metric || null, link: X.parseLink(q.link) });
  }));
  api.route('GET', `${B}/settings`, wrap(deps, 'analyst', () => ({ settings: X.settings(), defaults: DEF, connect: CONNECT })));
  api.route('PUT', `${B}/settings`, wrap(deps, 'admin', (ctx) => {
    const b = body(ctx.body).num('busy_pct', { min: 30, max: 100 }).num('forecast_pct', { min: 30, max: 100 }).int('forecast_days', { min: 1, max: 365 })
      .num('imbalance_share_pct', { min: 50, max: 100 }).num('idle_share_pct', { min: 0, max: 40 }).num('min_imbalance_mb', { min: 1, max: 10000000 }).list('links', { max: 500 })
      .rule((o) => (o.idle_share_pct != null && o.imbalance_share_pct != null && o.idle_share_pct >= o.imbalance_share_pct ? 'idle_share_pct: lower than imbalance_share_pct' : null)).done();
    if (b.links) b.links = b.links.map((l, i) => {
      if (!l || typeof l !== 'object' || Array.isArray(l)) throw new HttpError(400, `links[${i}] must be an object`);
      try {
        return body(l).str('fortigate', { required: true, max: 64, re: FGT_RE, msg: 'fortigate must be a FortiGate name' }).str('interface', { required: true, max: 35, re: INTF_RE, msg: 'interface must be an interface name' })
          .str('isp_name', { max: 60, re: ISP_RE, msg: 'isp_name: up to 60 characters, no quotes or angle brackets' }).num('down_mbps', { min: 0.1, max: 400000 }).num('up_mbps', { min: 0.1, max: 400000 }).done();
      } catch (e) { throw new HttpError(400, `links[${i}].` + e.message); }
    });
    const s = X.setSettings(b, ctx.user);
    audit(ctx, 'netops.isp_load.settings', 'settings', { thresholds: Object.fromEntries(Object.keys(DEF).filter((k) => b[k] !== undefined).map((k) => [k, b[k]])), links: (b.links || []).map((l) => ({ link: linkId(l.fortigate, l.interface), isp_name: l.isp_name || null, down_mbps: l.down_mbps == null ? null : l.down_mbps, up_mbps: l.up_mbps == null ? null : l.up_mbps })) });
    return { settings: s };
  }));
  X.start();
}

module.exports = { register, createIspLoad, compose, stats, quantile, theilSen, forecastCross, hourAnomalies, mixShift, imbalance, slaOf, DEF, HMETRICS, CONNECT, LINK_RE };
