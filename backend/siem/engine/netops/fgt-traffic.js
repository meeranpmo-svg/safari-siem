// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * FortiGate Users & Traffic (FortiGate Administration → Users & Traffic), from the FortiGate traffic logs the SIEM already keeps
 * (parse/fortigate.js files type=traffic with user / src_ip and keeps app, appcat, apprisk, sentbyte, rcvdbyte, duration, dstintf,
 * vwlid, vwlname in fields) plus the SD-WAN health checks the platform already reads (the network poller, the standalone poll).
 *   GET  {P}/netops/fortigate-traffic?hours=1|24|168&user=&app=   any role: counts; operators and above: names (audited, PDPL)
 *     users      ranked by bandwidth (sent + received): applications, blocked vs allowed, time active, IPs, FortiGates, SD-WAN links;
 *                ?user= one user's applications, top sites (web-filter logs), risky sites let through, the trend
 *     unusual    a user's bytes in the last hour against their OWN hourly bytes over the 7 days before (robust z: median / MAD),
 *                only with at least 24 hours of traffic in those 7 days - behavioural indicators, not proof
 *     noid       traffic without a user name (IP only): counted and explained - FSSO / identity-based policies give the names
 *     apps       applications ranked by bandwidth and sessions, category, risk, users (operators) or user counts, blocked, trend
 *     sdwan      volume per member link and per SD-WAN rule (where logged), the top applications per link, the trend per link,
 *                and the SLA results of the health checks next to the traffic (which link was out of SLA while carrying what)
 *   GET  {P}/netops/fortigate-traffic/user-groups?user=          operator  the user's AD record (from the AD identity sync) and
 *                                                                          their AD groups; the named FortiGate LDAP group lists  audited
 *   POST {P}/netops/fortigate-traffic/group-change               operator  {user, list, op, group_dn, devices[], reason} - ONE AD
 *        group (a DN taken from the user's own AD memberships, never typed) added to / removed from a FortiGate LDAP user-group list
 *        an administrator named: the EXISTING four-eyes list change (netops/fmg.js access-list, kind usergroup) - a different named
 *        person approves (POST /fortimanager/changes/:id/decide), never an AI or service identity                               audited
 * USER CONTROLS ARE AD GROUP MEMBERSHIP ONLY. The FortiGate user group matches LDAP GROUPS (match: server-name + group-name = the
 * group's DN; the FortiGate checks the user's memberOf), so a person's DN is never written into it: putting ONE person under
 * "Internet-Blocked" means adding them to the AD group that list matches - AD Management's four-eyes request (ad-manage.html).
 * No FortiGate local user is created, enabled, disabled or given a password; no FortiGate write beyond the existing list change.
 * Queries: time-bounded, parameterised, tagged, LIMITed, aggregated in ClickHouse and shared for 15 s (soc/qmemo.js).
 */
const { body } = require('../util/check');
const { HttpError, wrap, audit, prefixOf } = require('../soc/routeutil');
const { createMemo, panels } = require('../soc/qmemo');
const SC = require('../approvers/scopes');

const WINDOWS = { 1: 300000, 24: 3600000, 168: 21600000 };
const RANK = { viewer: 0, analyst: 1, operator: 2, admin: 3 };
const HOUR = 3600000, DAY = 86400000, MB = 1048576;
const MIN_HIST_H = 24, Z_FLAG = 3.5, MIN_LAST = 100 * MB;
const num = (v) => { const n = Number(v); return Number.isFinite(n) ? n : 0; };
const clip = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, n);
const arr = (v) => (Array.isArray(v) ? v : []).map((x) => clip(x, 64)).filter(Boolean);
const BYTES = "(toUInt64OrZero(fields['sentbyte']) + toUInt64OrZero(fields['rcvdbyte']))";
const BLK = "(action = 'blocked')";
const SDW = "(fields['vwlid'] != '' OR fields['vwlname'] != '')";
const RULE = "if(fields['vwlname'] != '', fields['vwlname'], concat('id ', fields['vwlid']))";
const HOSTX = "lower(splitByChar('/', replaceRegexpOne(url, '^[A-Za-z]+://', ''))[1])";
const CAT = "if(fields['catdesc'] != '', fields['catdesc'], fields['category'])";
const RISKY_RE = require('../soc/browsing').RISKY_RE;
const USER_RE = /^[A-Za-z0-9._@\\-]{1,120}$/, APP_RE = /^[A-Za-z0-9 ._+&/()-]{1,80}$/;
const CONNECT = 'Send the FortiGate traffic logs to the SIEM (Log & Report → Log Settings: remote syslog; on the internet / SD-WAN rules "Log Allowed Traffic: All Sessions" - "Security Events" logs only sessions with a security event, so most bytes are missing), with Application Control on those rules (the application, its category and risk) and FSSO / identity-based policies (the user names).';

function options(q, now, canName) {
  const hours = WINDOWS[Number(q.hours)] ? Number(q.hours) : 24, user = String(q.user || '').trim().toLowerCase(), app = String(q.app || '').trim();
  if (user && !USER_RE.test(user)) throw new HttpError(400, 'user must be a user name');
  if (app && !APP_RE.test(app)) throw new HttpError(400, 'app must be an application name');
  if (user && !canName) throw new HttpError(403, 'one user\'s traffic is for operators and administrators (PDPL)');
  return { hours, user, app, to: now, from: now - hours * HOUR, bucket: WINDOWS[hours] };
}
// robust z of the last hour against the user's own active hours: (x - median) / (1.4826 * MAD), MAD floored (no division by ~0)
function robust(hist, last) {
  const s = hist.slice().sort((a, b) => a - b), med = (a) => (a.length % 2 ? a[(a.length - 1) / 2] : (a[a.length / 2 - 1] + a[a.length / 2]) / 2);
  const m = med(s), mad = med(s.map((x) => Math.abs(x - m)).sort((a, b) => a - b)), scale = 1.4826 * Math.max(mad, m * 0.1, MB);
  return { median: m, z: Math.round(((last - m) / scale) * 10) / 10 };
}
function unusualUsers(spikes, to) {
  const cur = Math.floor((to - HOUR) / HOUR) * 3600, per = new Map(), out = [];
  for (const r of spikes) { const m = per.get(r.who) || per.set(r.who, new Map()).get(r.who); m.set(num(r.h), num(r.bytes)); }
  let short = 0;
  for (const [who, m] of per) {
    const last = m.get(cur) || 0, hist = []; for (let h = cur - 168 * 3600; h < cur; h += 3600) if (m.get(h)) hist.push(m.get(h));
    if (hist.length < MIN_HIST_H) { short++; continue; }
    if (last < MIN_LAST) continue;
    const r = robust(hist, last);
    if (r.z >= Z_FLAG) out.push({ who, last_hour_bytes: last, usual_bytes: Math.round(r.median), z: r.z, history_hours: hist.length, why: Math.round(last / MB) + ' MB in the last hour against ' + Math.round(r.median / MB) + ' MB in a usual hour of traffic (' + hist.length + ' hours with traffic in the 7 days before)' });
  }
  return { rows: out.sort((a, b) => b.z - a.z).slice(0, 20), not_enough_history: short, method: 'robust z (median / MAD) of the last hour\'s bytes against the user\'s own hours with traffic in the 7 days before; flagged at z ≥ ' + Z_FLAG + ' and ≥ ' + MIN_LAST / MB + ' MB; needs at least ' + MIN_HIST_H + ' hours with traffic', note: 'Behavioural indicators, not proof: a large hour is a reason to look (a backup, an update, a video call), never a finding by itself.' };
}

async function model(ch, db, o, canName, sla) {
  const T = `${db}.events`;
  const p = { f: { type: 'Int64', value: o.from }, t: { type: 'Int64', value: o.to }, b: { type: 'Int64', value: o.bucket }, s7: { type: 'Int64', value: o.to - 7 * DAY },
    user: { type: 'String', value: o.user || '' }, app: { type: 'String', value: o.app || '' }, rx: { type: 'String', value: RISKY_RE } };
  const TR = `src_type = 'fortigate' AND fields['type'] = 'traffic'`;
  const TW = `ts >= fromUnixTimestamp64Milli({f:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64}) AND ${TR}`;
  const K = `intDiv(toUnixTimestamp64Milli(ts) - {f:Int64}, {b:Int64})`;
  const q = (tag, sql) => ch.query(`/*q:${tag}*/ ` + sql, p, { readonly: true, timeout_ms: 30000 });
  const src = await q('ft_src', `SELECT count() AS n, max(ts) AS last FROM ${T} WHERE ts >= fromUnixTimestamp64Milli({s7:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64}) AND ${TR} LIMIT 1`);
  if (!src.length || !num(src[0].n)) return { configured: false, note: 'No FortiGate traffic log has reached the SIEM in 7 days. ' + CONNECT, sla: sla || [] };
  const one = o.user && canName, UW = `${TW} AND user = {user:String}`;
  const PN = await panels([
    ['tot', q('ft_tot', `SELECT sum(${BYTES}) AS bytes, count() AS n, countIf(${BLK}) AS blk, uniqExactIf(user, user != '') AS users, uniqExactIf(src_ip, user = '') AS noid_ips, countIf(user = '') AS noid_n, sumIf(${BYTES}, user = '') AS noid_bytes, uniqExactIf(fields['app'], fields['app'] != '') AS apps, countIf(${SDW}) AS sdw_n FROM ${T} WHERE ${TW}`)],
    ['series', q('ft_series', `SELECT ${K} AS k, sum(${BYTES}) AS bytes, count() AS n FROM ${T} WHERE ${TW} GROUP BY k ORDER BY k LIMIT 2000`)],
    ['users', canName ? q('ft_users', `SELECT user AS who, sum(toUInt64OrZero(fields['sentbyte'])) AS sent, sum(toUInt64OrZero(fields['rcvdbyte'])) AS rcvd, count() AS n, countIf(${BLK}) AS blk, uniqExactIf(fields['app'], fields['app'] != '') AS apps, groupUniqArray(5)(src_ip) AS ips, groupUniqArray(3)(host) AS fws, groupUniqArrayIf(3)(fields['dstintf'], ${SDW}) AS links, uniqExact(toStartOfFiveMinutes(ts)) AS slots FROM ${T} WHERE ${TW} AND user != '' GROUP BY who ORDER BY sent + rcvd DESC LIMIT 50`) : null],
    ['noid', canName ? q('ft_noid', `SELECT src_ip AS ip, sum(${BYTES}) AS bytes, count() AS n, any(host) AS fw FROM ${T} WHERE ${TW} AND user = '' GROUP BY ip ORDER BY bytes DESC LIMIT 20`) : null],
    ['spikes', canName ? q('ft_spikes', `SELECT user AS who, toUnixTimestamp(toStartOfHour(ts)) AS h, sum(${BYTES}) AS bytes FROM ${T} WHERE ts >= fromUnixTimestamp64Milli({s7:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64}) AND ${TR} AND user != '' GROUP BY who, h LIMIT 200000`) : null],
    ['apps', q('ft_apps', `SELECT fields['app'] AS app, any(fields['appcat']) AS cat, any(fields['apprisk']) AS risk, sum(${BYTES}) AS bytes, count() AS n, countIf(${BLK}) AS blk, uniqExactIf(user, user != '') AS u FROM ${T} WHERE ${TW} AND fields['app'] != '' GROUP BY app ORDER BY bytes DESC LIMIT 30`)],
    ['appTrend', q('ft_apptrend', `SELECT ${K} AS k, fields['app'] AS app, sum(${BYTES}) AS bytes FROM ${T} WHERE ${TW} AND fields['app'] != '' GROUP BY k, app ORDER BY bytes DESC LIMIT 5000`)],
    ['appUsers', canName && o.app ? q('ft_appusers', `SELECT user AS who, sum(${BYTES}) AS bytes, count() AS n, countIf(${BLK}) AS blk FROM ${T} WHERE ${TW} AND fields['app'] = {app:String} AND user != '' GROUP BY who ORDER BY bytes DESC LIMIT 25`) : null],
    ['links', q('ft_links', `SELECT host AS fw, fields['dstintf'] AS link, sum(${BYTES}) AS bytes, count() AS n, uniqExactIf(user, user != '') AS u FROM ${T} WHERE ${TW} AND ${SDW} GROUP BY fw, link ORDER BY bytes DESC LIMIT 50`)],
    ['rules', q('ft_rules', `SELECT host AS fw, ${RULE} AS sdwan_rule, any(fields['dstintf']) AS link, sum(${BYTES}) AS bytes, count() AS n FROM ${T} WHERE ${TW} AND ${SDW} GROUP BY fw, sdwan_rule ORDER BY bytes DESC LIMIT 50`)],
    ['linkApps', q('ft_linkapps', `SELECT host AS fw, fields['dstintf'] AS link, fields['app'] AS app, sum(${BYTES}) AS bytes FROM ${T} WHERE ${TW} AND ${SDW} AND fields['app'] != '' GROUP BY fw, link, app ORDER BY bytes DESC LIMIT 500`)],
    ['linkTrend', q('ft_linktrend', `SELECT ${K} AS k, host AS fw, fields['dstintf'] AS link, sum(${BYTES}) AS bytes FROM ${T} WHERE ${TW} AND ${SDW} GROUP BY k, fw, link ORDER BY k LIMIT 5000`)],
    ['uWho', one ? q('ft_u_who', `SELECT sum(${BYTES}) AS bytes, count() AS n, countIf(${BLK}) AS blk, groupUniqArray(10)(src_ip) AS ips, groupUniqArray(5)(host) AS fws, groupUniqArrayIf(5)(fields['dstintf'], ${SDW}) AS links, uniqExact(toStartOfFiveMinutes(ts)) AS slots FROM ${T} WHERE ${UW}`) : null],
    ['uApps', one ? q('ft_u_apps', `SELECT fields['app'] AS app, any(fields['appcat']) AS cat, sum(${BYTES}) AS bytes, count() AS n, countIf(${BLK}) AS blk FROM ${T} WHERE ${UW} AND fields['app'] != '' GROUP BY app ORDER BY bytes DESC LIMIT 25`) : null],
    ['uSeries', one ? q('ft_u_series', `SELECT ${K} AS k, sum(${BYTES}) AS bytes FROM ${T} WHERE ${UW} GROUP BY k ORDER BY k LIMIT 2000`) : null],
    ['uSites', one ? q('ft_u_sites', `SELECT ${HOSTX} AS site, count() AS n, countIf(${BLK}) AS blk, any(${CAT}) AS cat, countIf(match(lower(${CAT}), {rx:String}) AND NOT ${BLK}) AS risky_ok FROM ${T} WHERE ts >= fromUnixTimestamp64Milli({f:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64}) AND category = 'web' AND user = {user:String} GROUP BY site ORDER BY n DESC LIMIT 25`) : null],
  ]);
  const V = (k) => PN.values[k] || [];
  const t = V('tot')[0] || {}, buckets = Math.ceil((o.to - o.from) / o.bucket);
  const fill = (rows, f) => { const by = new Map(rows.map((x) => [num(x.k), x])), S = []; for (let i = 0; i < buckets; i++) S.push(Object.assign({ t: o.from + i * o.bucket }, f(by.get(i) || {}))); return S; };
  // applications: the top 5 by bytes each with its trend
  const apps = V('apps').map((x) => ({ app: clip(x.app, 80), category: clip(x.cat, 60) || null, risk: clip(x.risk, 20) || null, bytes: num(x.bytes), sessions: num(x.n), blocked: num(x.blk), users: num(x.u) }));
  const top5 = apps.slice(0, 5).map((a) => a.app), at = new Map(); for (const r of V('appTrend')) if (top5.includes(r.app)) { const m = at.get(r.app) || at.set(r.app, new Map()).get(r.app); m.set(num(r.k), num(r.bytes)); }
  const appTrend = top5.map((a) => ({ app: a, series: Array.from({ length: buckets }, (_, i) => ((at.get(a) || new Map()).get(i) || 0)) }));
  // SD-WAN: per link, its top applications, its trend; the SLA results joined by FortiGate + member
  const key = (fw, l) => String(fw || '').toLowerCase() + '|' + String(l || '').toLowerCase();
  const la = new Map(); for (const r of V('linkApps')) { const k = key(r.fw, r.link), L = la.get(k) || la.set(k, []).get(k); if (L.length < 5) L.push({ app: clip(r.app, 80), bytes: num(r.bytes) }); }
  const lt = new Map(); for (const r of V('linkTrend')) { const k = key(r.fw, r.link), m = lt.get(k) || lt.set(k, new Map()).get(k); m.set(num(r.k), num(r.bytes)); }
  const links = V('links').map((x) => { const k = key(x.fw, x.link); return { fortigate: clip(x.fw, 64), link: clip(x.link, 40), bytes: num(x.bytes), sessions: num(x.n), users: num(x.u), top_apps: la.get(k) || [],
    series: Array.from({ length: buckets }, (_, i) => ((lt.get(k) || new Map()).get(i) || 0)), sla: (sla || []).filter((s) => key(s.fortigate_host || s.fortigate, s.member) === k || key(s.fortigate, s.member) === k) }; });
  const slaRows = (sla || []).map((s) => { const l = links.find((x) => key(x.fortigate, x.link) === key(s.fortigate_host || s.fortigate, s.member) || key(x.fortigate, x.link) === key(s.fortigate, s.member));
    return Object.assign({}, s, { carrying: l ? { bytes: l.bytes, sessions: l.sessions, top_apps: l.top_apps.slice(0, 3) } : null }); });
  const u = V('uWho')[0] || null;
  const users = canName ? V('users').map((x) => ({ who: clip(x.who, 120), sent: num(x.sent), received: num(x.rcvd), bytes: num(x.sent) + num(x.rcvd), sessions: num(x.n), blocked: num(x.blk), apps: num(x.apps), ips: arr(x.ips), fortigates: arr(x.fws), links: arr(x.links), active_min: num(x.slots) * 5 })) : { hidden: true, count: num(t.users) };
  return {
    configured: true, hours: o.hours, from: o.from, to: o.to, bucket_ms: o.bucket, named: canName, filter: { user: canName ? o.user || null : null, app: o.app || null }, unavailable: PN.unavailable,
    sources: { events_7d: num(src[0].n), last: src[0].last || null },
    totals: { bytes: num(t.bytes), sessions: num(t.n), blocked: num(t.blk), users: num(t.users), apps: num(t.apps), sdwan_sessions: num(t.sdw_n) },
    series: fill(V('series'), (x) => ({ bytes: num(x.bytes), sessions: num(x.n) })),
    users,
    noid: { ips: num(t.noid_ips), sessions: num(t.noid_n), bytes: num(t.noid_bytes), share_pct: num(t.bytes) ? Math.round(num(t.noid_bytes) / num(t.bytes) * 1000) / 10 : null,
      top: canName ? V('noid').map((x) => ({ ip: clip(x.ip, 45), bytes: num(x.bytes), sessions: num(x.n), fortigate: clip(x.fw, 64) })) : { hidden: true },
      why: 'Traffic without a user name: the FortiGate logs the user only when the session matched an identity - FSSO (the FortiGate learns who is signed in from the domain controllers) or an identity-based policy (a user group on the rule). Turn on FSSO / user groups on the internet rules to put names to these addresses.' },
    unusual: canName ? unusualUsers(V('spikes'), o.to) : { hidden: true },
    apps, app_trend: appTrend, app_users: canName && o.app ? V('appUsers').map((x) => ({ who: clip(x.who, 120), bytes: num(x.bytes), sessions: num(x.n), blocked: num(x.blk) })) : canName ? [] : { hidden: true },
    sdwan: { logged: num(t.sdw_n) > 0, links, rules: V('rules').map((x) => ({ fortigate: clip(x.fw, 64), rule: clip(x.sdwan_rule, 80), link: clip(x.link, 40), bytes: num(x.bytes), sessions: num(x.n) })), sla: slaRows,
      note: num(t.sdw_n) ? 'Volume per member link (the outgoing interface of SD-WAN-steered sessions) and per SD-WAN rule (vwlname / vwlid in the traffic logs). The SLA is the health checks\' latest read, the traffic is the window.' : 'No SD-WAN fields (vwlid / vwlname) in the traffic logs of this window - the FortiGates log them on sessions an SD-WAN rule steers.' },
    user: one ? { who: o.user, bytes: u ? num(u.bytes) : 0, sessions: u ? num(u.n) : 0, blocked: u ? num(u.blk) : 0, ips: u ? arr(u.ips) : [], fortigates: u ? arr(u.fws) : [], links: u ? arr(u.links) : [], active_min: u ? num(u.slots) * 5 : 0,
      apps: V('uApps').map((x) => ({ app: clip(x.app, 80), category: clip(x.cat, 60) || null, bytes: num(x.bytes), sessions: num(x.n), blocked: num(x.blk) })),
      sites: V('uSites').map((x) => ({ site: clip(x.site, 253) || '(no host)', requests: num(x.n), blocked: num(x.blk), category: clip(x.cat, 60) || null, risky_allowed: num(x.risky_ok) })),
      series: fill(V('uSeries'), (x) => ({ bytes: num(x.bytes) })) } : null,
    note: 'Behavioural indicators, not proof: volumes, applications and sites are reasons to look - with the person\'s manager and the HR process - never findings by themselves. Names are shown to operators and administrators only, and every view with names is audited (PDPL).',
  };
}

// the SD-WAN health checks the platform already reads: the LAN FortiGates (poller snapshots: paths) and the standalone ones (links)
function slaRows(netops, fmg) {
  const out = [];
  const n = netops; if (n && n.inventory && n.poller) for (const d of (n.inventory.list() || []).filter((x) => x && x.vendor === 'fortigate')) {
    const s = n.poller.snapshot(d.id); if (!s) continue;
    for (const pth of (s.paths || []).slice(0, 40)) out.push({ fortigate: clip(d.name, 64), fortigate_host: clip((s.system || {}).name || '', 64), health_check: clip(pth.name, 60), member: clip(pth.member, 40), state: pth.status === 'alive' || pth.status === 'up' ? 'up' : pth.status === 'dead' || pth.status === 'down' ? 'down' : clip(pth.status || 'unknown', 20),
      latency_ms: pth.latency_ms == null ? null : pth.latency_ms, jitter_ms: pth.jitter_ms == null ? null : pth.jitter_ms, loss_pct: pth.loss_pct == null ? null : pth.loss_pct, sla_ok: null, at: s.at ? new Date(s.at).toISOString() : null });
  }
  if (fmg) { let devs = []; try { devs = fmg.fleet().devices || []; } catch (e) { devs = []; /* the FortiGate fleet is not readable: the LAN rows stay */ }
    for (const d of devs) for (const l of (d.links || []).slice(0, 40)) out.push({ fortigate: clip(d.name, 64), fortigate_host: clip(d.hostname || '', 64), health_check: clip(l.check || l.sla || l.name || '', 60), member: clip(l.member, 40), state: clip(l.state || 'unknown', 20),
      latency_ms: l.latency != null ? l.latency : l.latency_ms == null ? null : l.latency_ms, jitter_ms: l.jitter != null ? l.jitter : l.jitter_ms == null ? null : l.jitter_ms, loss_pct: l.loss != null ? l.loss : l.loss_pct == null ? null : l.loss_pct, sla_ok: l.sla_ok == null ? null : !!l.sla_ok, at: d.last_seen || null }); }
  return out.map((r) => Object.assign(r, { out_of_sla: r.state === 'down' || r.sla_ok === false }));
}

function createFgtTraffic({ ch, identity, netops, fmg, config, log, now } = {}) {
  const L = log || { info() {}, warn() {} }, NOW = now || Date.now, get = (x) => (typeof x === 'function' ? x() : x);
  const db = (config && config.clickhouse && config.clickhouse.database) || 'siem';
  const memo = createMemo({ ttl: 15000, max: 200, now: NOW });
  async function view(q, canName) {
    const o = options(q || {}, NOW(), canName), c = get(ch);
    if (!c || typeof c.query !== 'function') return { configured: false, note: 'The SIEM log store is not connected - the traffic picture needs the FortiGate traffic logs in it. ' + CONNECT, sla: [] };
    const k = [o.hours, o.user, o.app, canName ? 1 : 0].join('|');
    return memo.get(k, () => { let sla = []; try { sla = slaRows(get(netops), get(fmg)); } catch (e) { L.warn('fortigate traffic: SLA rows not read', { err: clip(e.message, 160) }); sla = []; } return model(c, db, o, canName, sla); });
  }
  const lists = () => (((config && config.fortimanager) || {}).access_lists || []).filter((x) => x && x.kind === 'usergroup').map((x) => ({ id: x.id, label: x.label || x.target, target: x.target, adom: x.adom, ldap_server: x.ldap_server || '' }));
  // the user's AD record from the AD identity sync - the ONLY source of a DN here
  function adUser(name) {
    const I = get(identity); if (!I || typeof I.lookup !== 'function') throw new HttpError(409, 'The AD identity sync is not set up on this SIEM (Integration Hub → Active Directory) - a group change needs the user\'s AD record');
    const r = I.lookup(name); if (!r || !r.dn) throw new HttpError(404, 'user: ' + clip(name, 60) + ' was not found in Active Directory (the last AD identity sync)');
    const groups = (r.member_of || []).map((dn) => ({ dn: clip(dn, 400), name: clip((/^CN=([^,]+)/i.exec(dn) || [])[1] || dn, 80) }));
    return { sam: r.sam, name: r.name || '', dn: r.dn, department: r.dept || '', disabled: !!r.disabled, groups };
  }
  function userGroups(name) {
    const u = adUser(name);
    return { user: u, lists: lists(), model: 'group match',
      explain: 'The FortiGate user groups match Active Directory GROUPS (each list entry is a group\'s DN; the FortiGate checks the user\'s group membership). To put ONE person under a list (for example Internet-Blocked), add them to the AD group that list matches - in AD Management, a request a second administrator approves. Here you can add or remove one of this person\'s own AD groups to / from a list - the whole group is affected.',
      ad_manage: 'ad-manage.html' };
  }
  // ONE AD group (from the user's own memberships) to / from a named list: the existing four-eyes list change (fmg.js)
  function proposeGroup(b, by) {
    if (!SC.isHuman(by)) throw new HttpError(403, 'a group change is proposed by a person - ' + clip(by, 60) + ' is a service / AI identity');
    const F = get(fmg); if (!F || typeof F.propose !== 'function') throw new HttpError(503, 'The FortiGate connection (Integration Hub → Fortinet FortiGate) is not on this SIEM');
    const Ls = lists().find((x) => x.id === b.list); if (!Ls) throw new HttpError(400, 'list: one of the FortiGate LDAP user-group lists an administrator named (' + (lists().map((x) => x.id).join(', ') || 'none yet - an administrator names them in FortiGate Administration → a FortiGate → Allow / block') + ')');
    const u = adUser(b.user), g = u.groups.find((x) => x.dn.toLowerCase() === String(b.group_dn).toLowerCase());
    if (!g) throw new HttpError(400, 'group_dn: one of ' + u.sam + '\'s own AD groups (from the AD identity sync) - a DN is never typed; to add the person to a group, use AD Management');
    const c = F.propose({ type: 'access-list', list: Ls.id, op: b.op, value: g.dn, devices: b.devices, reason: b.reason + ' (for ' + u.sam + ', AD group ' + g.name + ')' }, by);
    return { change: c, user: u.sam, group: g, list: Ls };
  }
  return { view, userGroups, proposeGroup, lists, adUser, slaRows: () => slaRows(get(netops), get(fmg)) };
}

function register(api, deps) {
  const P = prefixOf(deps), log = deps.log || { info() {}, warn() {}, error() {} };
  const X = deps.fgtTraffic || (deps.fgtTraffic = createFgtTraffic({ ch: () => deps.ch || null, identity: () => deps.identity || null, netops: () => deps.netopsInstance || null, fmg: () => deps.fmgApi || null, config: deps.config, log, now: deps.now }));
  const named = (ctx) => (RANK[String(ctx.role || '').toLowerCase()] || 0) >= RANK.operator;
  // counts for any signed-in role; names for operators and above, every view with names audited (PDPL)
  api.route('GET', `${P}/netops/fortigate-traffic`, wrap(deps, null, async (ctx) => {
    const canName = named(ctx), q = ctx.query || {};
    const r = Object.assign({}, await X.view(q, canName), { role: ctx.role || 'viewer', lists: canName ? X.lists() : [] });
    if (canName) audit(ctx, 'netops.fortigate_traffic.view', r.filter && r.filter.user ? r.filter.user : 'all', { hours: r.hours || null, named: true, user_filter: !!(r.filter && r.filter.user), app: (r.filter && r.filter.app) || null });
    return r;
  }));
  api.route('GET', `${P}/netops/fortigate-traffic/user-groups`, wrap(deps, 'operator', async (ctx) => {
    const name = String((ctx.query || {}).user || '').trim().toLowerCase(); if (!USER_RE.test(name)) throw new HttpError(400, 'user must be a user name');
    const r = X.userGroups(name); audit(ctx, 'netops.fortigate_traffic.user_groups', name, { groups: r.user.groups.length });
    return r;
  }));
  api.route('POST', `${P}/netops/fortigate-traffic/group-change`, wrap(deps, 'operator', async (ctx) => {
    const b = body(ctx.body).str('user', { required: true, max: 120, re: USER_RE, msg: 'user must be a user name' }).str('list', { required: true, max: 40, id: true }).oneOf('op', ['add', 'remove'], { required: true })
      .str('group_dn', { required: true, max: 400 }).list('devices', { required: true, max: 20, item: 'str', itemMax: 63 }).str('reason', { required: true, min: 10, max: 500 }).done();
    b.user = b.user.toLowerCase();
    const r = X.proposeGroup(b, ctx.user);   // fmg.js refuses what its own checks refuse (FmgError 4xx: the message reaches the caller)
    audit(ctx, 'netops.fortigate_traffic.group_change.propose', r.change.id, { user: r.user, group: r.group.name, list: r.list.id, op: b.op, devices: b.devices });
    log.info('fortigate traffic: AD group list change proposed', { id: r.change.id, list: r.list.id, op: b.op });
    return { change: r.change, note: 'Recorded for approval by a different person with the firewall approval scope (Changes) - nothing changes on the FortiGate until it is approved and run. It affects every member of ' + r.group.name + '.' };
  }));
}

module.exports = { register, createFgtTraffic, model, options, unusualUsers, robust, slaRows, CONNECT };
