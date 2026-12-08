// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * FortiGate Administration - SD-WAN steering: which application / service / destination goes over which SD-WAN link, and easy,
 * safe changes to it ({P} = /api/soc; registered after netops/fgt-manage.js, whose plans it extends).
 *
 * READ (each FortiGate with its READ key, the way FortiGate Administration reaches it - FortiManager proxy, standalone, LAN):
 * cmdb/system/sdwan (FortiOS <= 6.2: system/virtual-wan-link) - zones, members, health checks with their SLA targets, service
 * rules in order; application names (cmdb/application/name), application groups, internet-service (ISDB) names, address
 * objects / groups and user-group names - the name lists cached 24 h. FortiOS 6.2 / 6.4 / 7.0 / 7.2 / 7.4 field differences
 * (health-check a string or a list, ISDB by id or by name, zones or none) are read defensively; nothing missing is guessed.
 *
 * THE STEERING MAP: per FortiGate, each rule in FortiOS order → what it matches (applications, ISDB services, destinations,
 * sources, user groups, ports) → its links and strategy (manual / best quality / lowest cost (SLA) / maximize bandwidth) → the
 * live state of those links (the health checks the platform already reads: up / down, latency / jitter / loss against the
 * rule's own SLA) → the link FortiOS uses now and why → the traffic it actually carried (the FortiGate traffic logs in the
 * SIEM: vwlid / vwlname, dstintf, app). Then the implicit rule (everything no rule matched) and its link distribution.
 * WHICH WAY DOES X GO: an application, an ISDB service, a host name or an IP → the first rule that matches, in FortiOS's
 * first-match order, and the link it uses now - with the rules it passed and why. Flags: shadowed rules (an earlier rule
 * matches everything this one does), rules whose links are all down / out of SLA, rules with no traffic in 7 days (only when
 * the logs carry SD-WAN fields), applications seen in the logs that fall to the implicit rule.
 * RECOMMENDATIONS (explainable, advisory, computed in code - never applied): real-time applications on a link with high jitter /
 * loss while another member meets the target; a busy link carrying bulk traffic that an idle / cheaper member could take;
 * shadowed / dead rules; rules with every link down; applications on the implicit rule that match a preset category. Each
 * names its evidence (numbers and window) and carries a DRAFT a person reviews in the form and proposes - nothing more.
 *
 * CHANGES are Policy & Objects plans (fgt-manage.js) of the SD-WAN types below - the same fixed list, field validation,
 * preview of the exact calls, rollback from the object as it was, four-eyes approval by a different named person (never the
 * proposer, the person who asked the AI, or a service / AI identity), only the approver runs it, re-read before the write
 * (refused when changed), read-back after it with the rollback applied on a mismatch, the per-FortiGate WRITE key and the
 * administrator's write switch. Each SD-WAN plan carries an IMPACT estimate (sessions, bytes, user COUNT in the last 24 h of
 * the traffic it would move, from the traffic logs) - counts only (PDPL).
 *   GET  {P}/netops/fortigate-admin/sdwan/summary              viewer    fleet counts (Operations Command) - no names
 *   GET  {P}/netops/fortigate-admin/sdwan/devices              analyst   the FortiGates and whether their SD-WAN is read
 *   GET  {P}/netops/fortigate-admin/sdwan/devices/:id          analyst   the steering map, links, flags, recommendations,
 *                                                                        presets, plans; local user names in a rule: operators
 *                                                                        (audited), analysts get the count (PDPL)
 *   POST {P}/netops/fortigate-admin/sdwan/devices/:id/read     operator  read the SD-WAN configuration now              audited
 *   GET  {P}/netops/fortigate-admin/sdwan/devices/:id/lookup   analyst   ?q= which way does X go
 *   GET  {P}/netops/fortigate-admin/sdwan/settings             analyst   recommendation thresholds, background refresh
 *   PUT  {P}/netops/fortigate-admin/sdwan/settings             admin     {rt_jitter_ms, rt_loss_pct, busy_util_pct, ...} audited
 *   plans: POST {P}/netops/fortigate-admin/manage/plans {type: sdwan-*} (operator) → decide (approve:eng:security) → run
 */
const { body, param } = require('../util/check');
const { HttpError, wrap, audit, prefixOf } = require('../soc/routeutil');
const { guard } = require('../util/errors');
const { createMemo } = require('../soc/qmemo');
const FT = require('./fgt-traffic');

const NAME35 = /^[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,34}$/;     // an SD-WAN rule / health-check name: no quote, slash, control character
const NAME = /^[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,62}$/;
const INTF = /^[A-Za-z0-9][A-Za-z0-9._-]{0,34}$/;
const ISDB = /^[A-Za-z0-9][A-Za-z0-9 ._()+&-]{0,79}$/;
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const HOSTN = /^(?=.{1,253}$)(\*\.)?[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
const TYPES = {
  'sdwan-rule-create': 'Add an SD-WAN rule (steer traffic to links)', 'sdwan-rule-edit': 'Change an SD-WAN rule (links, order, strategy, SLA)',
  'sdwan-rule-status': 'Enable / disable an SD-WAN rule', 'sdwan-rule-move': 'Move an SD-WAN rule', 'sdwan-rule-delete': 'Delete an SD-WAN rule',
  'sdwan-sla-edit': 'Change a health-check SLA target', 'sdwan-member-edit': 'Change an SD-WAN member\'s cost / priority',
};
const MODES = { manual: 'Manual - a fixed link', priority: 'Best quality', sla: 'Lowest cost (SLA)', 'load-balance': 'Maximize bandwidth (SLA)', auto: 'Auto' };
const LCF = ['latency', 'jitter', 'packet-loss'];
const PROTO = { any: 0, tcp: 6, udp: 17 };
const RANK = { viewer: 0, analyst: 1, operator: 2, admin: 3 };
const HOUR = 3600000, DAY = 86400000, MB = 1048576;
const DEF = { rt_jitter_ms: 30, rt_loss_pct: 1, rt_latency_ms: 150, busy_util_pct: 80, idle_util_pct: 40, bulk_share_pct: 20, min_app_mb: 50, refresh: true };
const NAMES_TTL = DAY, REFRESH_MS = 15 * 60000, REREAD_MS = 6 * HOUR;
// the field allow-list: the ONLY FortiOS fields an SD-WAN plan writes (per table)
const WRITABLE = {
  service: ['id', 'name', 'mode', 'status', 'src', 'dst', 'internet-service', 'internet-service-app-ctrl', 'internet-service-app-ctrl-group', 'internet-service-name', 'internet-service-id',
    'protocol', 'start-port', 'end-port', 'groups', 'priority-members', 'health-check', 'sla', 'link-cost-factor', 'hold-down-time'],
  'health-check': ['sla'], members: ['cost', 'priority'],
};
// presets fill the form only - from what THIS FortiGate has (its application / ISDB names), a person reviews and proposes
const PRESETS = {
  realtime: { label: 'Business-critical real-time (Teams / Zoom / voice) → best quality by jitter', mode: 'priority', lcf: 'jitter', order: 'best',
    app: /^(Microsoft\.Teams|MS\.Teams|Zoom|Webex|Cisco\.Webex|SIP|RTP|Skype|Google\.Meet|GoToMeeting)/i, cat: /^(VoIP|Collaboration)$/i, isdb: /(Zoom|Microsoft-Teams|Microsoft-Skype_Teams|Webex|RingCentral)/i },
  saas: { label: 'Business SaaS (Microsoft 365, Dynamics 365) → SLA, primary link', mode: 'sla', order: 'primary',
    app: /^(Microsoft\.(Office\.365|Office|Outlook|SharePoint|OneDrive|Portal|Dynamics|Authentication)|Salesforce)/i, cat: /^$/, isdb: /^Microsoft-(Office365|Dynamics|Outlook|Intune|Azure\.AD|Azure-AD)/i },
  bulk: { label: 'Bulk / updates / streaming → lowest cost / backup link', mode: 'sla', order: 'backup',
    app: /(Update|YouTube|Netflix|Steam|Dropbox|BitTorrent|Download|iCloud)/i, cat: /^(Video\/Audio|Update|Storage\.Backup|P2P)$/i, isdb: /(Windows-Update|YouTube|Netflix|Apple-Update|Amazon-Prime)/i },
  guest: { label: 'Guest → secondary link', mode: 'sla', order: 'backup', src: /guest|visitor/i, app: /^$/, cat: /^$/, isdb: /^$/ },
};
const bad = (m) => new HttpError(400, m);
const arr = (x) => (Array.isArray(x) ? x : []);
const clip = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, n);
const num = (v) => (v == null || v === '' ? null : Number.isFinite(Number(v)) ? Number(v) : null);
const names = (x) => (typeof x === 'string' ? (x.trim() ? [clip(x.trim().replace(/^"|"$/g, ''), 80)] : []) : arr(x).map((y) => clip(y && typeof y === 'object' ? y.name : y, 80)).filter(Boolean));
const ids = (x, k) => arr(x).map((y) => Number(y && typeof y === 'object' ? y[k || 'id'] : y)).filter(Number.isFinite);
const uniq = (L) => [...new Set(L)];
const isAll = (L) => !L.length || L.includes('all');
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const verOf = (v) => { const m = /(\d+)\.(\d+)/.exec(String(v || '')); return m ? Number(m[1]) * 100 + Number(m[2]) : null; };

/* ------------------------------------------------------------------ pure: the SD-WAN configuration as read */
const rootOf = (r) => { const x = r && r.results !== undefined ? r.results : r; return Array.isArray(x) ? (x[0] || {}) : (x && typeof x === 'object' ? x : {}); };
const listOf = (r) => { const x = r && r.results !== undefined ? r.results : r; return arr(x); };
function normRule(s, i) {
  const hc = s['health-check'];
  return { id: Number(s.id), seq: i, name: clip(s.name, 35), status: s.status === 'disable' ? 'disable' : 'enable', mode: MODES[s.mode] ? String(s.mode) : 'manual',
    src: names(s.src), dst: names(s.dst), dst_negate: s['dst-negate'] === 'enable', users: names(s.users), groups: names(s.groups),
    apps: ids(s['internet-service-app-ctrl']), app_groups: names(s['internet-service-app-ctrl-group']), app_categories: ids(s['internet-service-app-ctrl-category']),
    isdb: names(s['internet-service-name']), isdb_ids: ids(s['internet-service-id']), isdb_custom: names(s['internet-service-custom']), isdb_groups: names(s['internet-service-group']),
    protocol: num(s.protocol) || 0, start_port: num(s['start-port']) || 1, end_port: num(s['end-port']) || 65535,
    members: ids(s['priority-members'], 'seq-num'), zones: names(s['priority-zone']), health_check: typeof hc === 'string' ? names(hc) : names(hc),
    sla: arr(s.sla).map((x) => ({ hc: clip(x['health-check'], 35), id: Number(x.id) })).filter((x) => x.hc && Number.isFinite(x.id)),
    link_cost_factor: LCF.includes(s['link-cost-factor']) ? s['link-cost-factor'] : clip(s['link-cost-factor'] || 'latency', 20), hold_down: num(s['hold-down-time']) || 0, comment: clip(s.comment, 255) };
}
function normMember(m) {
  return { seq: Number(m['seq-num']), interface: clip(typeof m.interface === 'string' ? m.interface : names(m.interface)[0] || '', 35), zone: clip(typeof m.zone === 'string' ? m.zone : names(m.zone)[0] || 'virtual-wan-link', 35),
    gateway: clip(m.gateway || '', 45), cost: num(m.cost) || 0, priority: num(m.priority), weight: num(m.weight), status: m.status === 'disable' ? 'disable' : 'enable', comment: clip(m.comment, 255) };
}
function normHc(h) {
  return { name: clip(h.name, 35), server: (typeof h.server === 'string' ? h.server.replace(/"/g, '').split(/\s+/) : names(h.server)).filter(Boolean).slice(0, 10).map((x) => clip(x, 80)), protocol: clip(h.protocol || 'ping', 20),
    members: ids(h.members, 'seq-num'), sla: arr(h.sla).map((s) => ({ id: Number(s.id), latency: num(s['latency-threshold']), jitter: num(s['jitter-threshold']), loss: num(s['packetloss-threshold']),
      factors: String(s['link-cost-factor'] || 'latency jitter packet-loss').split(/\s+/).filter((f) => LCF.includes(f)) })).filter((s) => Number.isFinite(s.id)) };
}
/* parseConfig(raw, {version, base}) - raw: {sdwan, apps, appgroups, isdb, addresses, addrgrps, usergroups} as FortiOS answers */
function parseConfig(raw, o = {}) {
  const R = rootOf(raw.sdwan), svc = arr(R.service), v = verOf(o.version);
  const members = arr(R.members).map(normMember).filter((m) => Number.isFinite(m.seq) && m.interface);
  const zones = arr(R.zone).map((z) => clip(z.name, 35)).filter(Boolean);
  const flags = {   // how THIS FortiOS spells the service fields: from what it returned, else from its version
    hc_list: svc.some((s) => Array.isArray(s['health-check'])) || (!svc.some((s) => typeof s['health-check'] === 'string' && s['health-check']) && v != null && v >= 700),
    isdb_by_name: svc.some((s) => Array.isArray(s['internet-service-name']) && s['internet-service-name'].length) || (!svc.some((s) => arr(s['internet-service-id']).length) && (v == null || v >= 604)),
    zones: zones.length > 0 || (v != null && v >= 604) };
  return { status: R.status === 'disable' ? 'disable' : 'enable', load_balance_mode: clip(R['load-balance-mode'] || 'source-ip-based', 30), base: o.base === 'virtual-wan-link' ? 'virtual-wan-link' : 'sdwan', version: o.version || null, flags,
    zones: zones.length ? zones : uniq(members.map((m) => m.zone)), members, health_checks: arr(R['health-check']).map(normHc).filter((h) => h.name), rules: svc.map(normRule).filter((r) => Number.isFinite(r.id)) };
}
function parseNames(raw) {
  const apps = {}, isdb = {}, isdbId = {};
  for (const a of listOf(raw.apps)) { const id = Number(a.id); if (Number.isFinite(id) && a.name) apps[id] = { name: clip(a.name, 80), cat: num(a.category) }; }
  for (const s of listOf(raw.isdb)) { const n = clip(s.name, 80); if (!n) continue; const id = num(s.id != null ? s.id : s['internet-service-id']); isdb[n.toLowerCase()] = { name: n, id }; if (id != null) isdbId[id] = n; }
  return { apps, isdb, isdb_by_id: isdbId };
}
function parseObjects(raw) {
  return { app_groups: listOf(raw.appgroups).map((g) => ({ name: clip(g.name, 63), apps: ids(g.application), categories: ids(g.category) })).filter((g) => g.name),
    addresses: listOf(raw.addresses).map((a) => ({ name: clip(a.name, 79), type: clip(a.type || 'ipmask', 20), subnet: clip(a.subnet, 40), start: clip(a['start-ip'], 15), end: clip(a['end-ip'], 15), fqdn: clip(a.fqdn, 253).toLowerCase() })).filter((a) => a.name),
    addrgrps: listOf(raw.addrgrps).map((g) => ({ name: clip(g.name, 79), member: names(g.member) })).filter((g) => g.name),
    user_groups: listOf(raw.usergroups).map((g) => clip(g.name, 63)).filter(Boolean) };
}

/* ------------------------------------------------------------------ pure: matching (FortiOS first-match order) */
const ip2n = (ip) => ip.split('.').reduce((a, x) => a * 256 + Number(x), 0);
function addrHas(a, ip) {
  const x = ip2n(ip);
  if (a.type === 'iprange' && IPV4.test(a.start) && IPV4.test(a.end)) return x >= ip2n(a.start) && x <= ip2n(a.end);
  const m = /^(\S+)\s+(\S+)$/.exec(a.subnet || '') || /^(\S+)\/(\d+)$/.exec(a.subnet || ''); if (!m || !IPV4.test(m[1])) return false;
  const bits = IPV4.test(m[2]) ? 32 - Math.log2(2 ** 32 - ip2n(m[2])) : Number(m[2]); if (!Number.isFinite(bits)) return false;
  const size = 2 ** (32 - bits); return Math.floor(x / size) === Math.floor(ip2n(m[1]) / size);
}
// an address / group name → its addresses (groups expanded, depth 5)
function expand(O, n, depth) {
  if ((depth || 0) > 5) return [];
  const g = O.addrgrps.find((x) => x.name === n); if (g) return g.member.flatMap((m) => expand(O, m, (depth || 0) + 1));
  const a = O.addresses.find((x) => x.name === n); return a ? [a] : [];
}
const fqdnHit = (pat, host) => pat === host || (pat.startsWith('*.') && host.endsWith(pat.slice(1)));
const appsOfGroups = (O, gs) => { const out = new Set(), cats = new Set(); for (const n of gs) { const g = O.app_groups.find((x) => x.name === n); if (g) { g.apps.forEach((a) => out.add(a)); g.categories.forEach((c) => cats.add(c)); } } return { apps: out, cats }; };
const hasDest = (r) => r.apps.length || r.app_groups.length || r.app_categories.length || r.isdb.length || r.isdb_ids.length || r.isdb_custom.length || r.isdb_groups.length || !isAll(r.dst);
const portsOf = (r) => (r.protocol === 0 && r.start_port <= 1 && r.end_port >= 65535 ? null : (r.protocol === 6 ? 'TCP ' : r.protocol === 17 ? 'UDP ' : r.protocol ? 'protocol ' + r.protocol + ' ' : '') + (r.start_port === r.end_port ? r.start_port : r.start_port + '-' + r.end_port));
// conditions beyond the destination that decide per session (source, users / groups, ports)
function conditionsOf(r) {
  const c = []; if (!isAll(r.src)) c.push('source ' + r.src.join(', ')); if (r.groups.length) c.push('user group ' + r.groups.join(', ')); if (r.users.length) c.push(r.users.length + ' named user(s)');
  const p = portsOf(r); if (p) c.push('port ' + p); if (r.dst_negate) c.push('destination negated'); return c;
}
function isdbNamesOf(r, N) { return uniq(r.isdb.concat(r.isdb_ids.map((i) => (N && N.isdb_by_id[i]) || ('ISDB ' + i)))); }
/* matchOne(rule, target, O, N) → { hit: 'yes' | 'maybe' | 'no', why } for a target {kind, ip?, host?, apps:Set, cats:Set, isdb:Set(lower)} */
function matchOne(r, t, O, N) {
  if (!hasDest(r)) return { hit: 'yes', why: 'it matches every destination' };
  const G = appsOfGroups(O, r.app_groups), I = isdbNamesOf(r, N).map((x) => x.toLowerCase());
  for (const a of t.apps) if (r.apps.includes(a) || G.apps.has(a)) return { hit: 'yes', why: 'application ' + ((N && N.apps[a] && N.apps[a].name) || a) + (r.apps.includes(a) ? '' : ' (in its application group)') };
  for (const c of t.cats) if (r.app_categories.includes(c) || G.cats.has(c)) return { hit: 'yes', why: 'the application\'s category' };
  for (const s of t.isdb) if (I.includes(s)) return { hit: 'yes', why: 'internet service ' + s };
  if (!isAll(r.dst)) { const A = r.dst.flatMap((n) => expand(O, n));
    if (t.ip && A.some((a) => addrHas(a, t.ip))) return { hit: 'yes', why: 'destination ' + r.dst.join(', ') + ' contains ' + t.ip };
    if (t.host && A.some((a) => a.fqdn && fqdnHit(a.fqdn, t.host))) return { hit: 'yes', why: 'destination ' + r.dst.join(', ') + ' (FQDN)' }; }
  if (r.dst.includes('all') && !(r.apps.length || r.app_groups.length || I.length)) return { hit: 'yes', why: 'destination all' };
  // an address / host against an application or ISDB rule: decided by the FortiGate per session (the application, the ISDB IP list)
  if ((t.ip || t.host) && (r.apps.length || r.app_groups.length || r.app_categories.length) && !t.apps.size) return { hit: 'maybe', why: 'depends on which application the session is - the FortiGate decides per session' };
  if (t.host && I.length && !t.isdb.size) return { hit: 'maybe', why: 'depends on whether the address the name resolves to is in ' + I.slice(0, 3).join(', ') + ' (ISDB) - look up the IP' };
  return { hit: 'no', why: '' };
}
// does the earlier rule A match every session the later rule B matches? (then B never sees traffic)
function covers(A, B, O, N) {
  if (A.status !== 'enable' || A.dst_negate || B.dst_negate) return false;
  const eqOrAny = (a, b, any) => any(a) || same([...a].sort(), [...b].sort());
  if (!eqOrAny(A.src, B.src, isAll) || !eqOrAny(A.groups, B.groups, (x) => !x.length) || !eqOrAny(A.users, B.users, (x) => !x.length)) return false;
  if (portsOf(A) && portsOf(A) !== portsOf(B)) return false;
  if (!hasDest(A)) return true; if (!hasDest(B)) return false;
  const GA = appsOfGroups(O, A.app_groups), IA = new Set(isdbNamesOf(A, N).map((x) => x.toLowerCase()));
  const destA = A.dst.flatMap((n) => [n].concat(expand(O, n).map((a) => a.name)));
  if (!B.apps.every((a) => A.apps.includes(a) || GA.apps.has(a))) return false;
  if (!B.app_groups.every((g) => A.app_groups.includes(g))) return false;
  if (!B.app_categories.every((c) => A.app_categories.includes(c) || GA.cats.has(c))) return false;
  if (!isdbNamesOf(B, N).every((s) => IA.has(s.toLowerCase()))) return false;
  if (B.isdb_custom.length || B.isdb_groups.length) return false;
  if (!isAll(B.dst) && !(A.dst.includes('all') || B.dst.every((n) => destA.includes(n)))) return false;
  if (isAll(B.dst) && B.dst.includes('all') && !A.dst.includes('all') && !(A.apps.length || IA.size)) return false;
  return true;
}
function shadows(cfg, O, N) {
  const out = {}; const R = cfg.rules;
  for (let j = 0; j < R.length; j++) { if (R[j].status !== 'enable') continue;
    for (let i = 0; i < j; i++) if (covers(R[i], R[j], O, N)) { out[R[j].id] = { by: R[i].id, by_name: R[i].name }; break; } }
  return out;
}

/* ------------------------------------------------------------------ pure: link state and the link a rule uses now */
// live: [{health_check, member (interface), state, latency_ms, jitter_ms, loss_pct}] (fgt-traffic slaRows of this FortiGate)
function linkState(cfg, live, util) {
  const by = {};
  for (const m of cfg.members) by[m.interface] = { seq: m.seq, interface: m.interface, zone: m.zone, cost: m.cost, priority: m.priority, status: m.status, gateway: m.gateway, hcs: {}, state: m.status === 'disable' ? 'disabled' : 'unknown', util_pct: null };
  for (const l of arr(live)) { const x = by[l.member]; if (!x) continue;
    x.hcs[l.health_check] = { state: l.state, latency: num(l.latency_ms), jitter: num(l.jitter_ms), loss: num(l.loss_pct), at: l.at || null }; }
  for (const x of Object.values(by)) { if (x.state === 'disabled') continue; const S = Object.values(x.hcs).map((h) => h.state);
    x.state = S.includes('down') ? 'down' : S.includes('up') ? 'up' : 'unknown';
    const u = util && util[x.interface]; x.util_pct = u == null ? null : u;
    const h0 = Object.values(x.hcs).find((h) => h.state === 'up') || Object.values(x.hcs)[0] || {}; x.latency = h0.latency == null ? null : h0.latency; x.jitter = h0.jitter == null ? null : h0.jitter; x.loss = h0.loss == null ? null : h0.loss; }
  return by;
}
function slaMet(cfg, L, iface, sla) {
  const hc = cfg.health_checks.find((h) => h.name === sla.hc), t = hc && hc.sla.find((s) => s.id === sla.id), m = L[iface] && L[iface].hcs[sla.hc];
  if (!t || !m || m.state !== 'up') return m && m.state === 'down' ? false : null;
  const F = t.factors.length ? t.factors : LCF, ok = (f, v, lim) => !F.includes(f) || lim == null || v == null || v <= lim;
  if ([['latency', m.latency], ['jitter', m.jitter], ['packet-loss', m.loss]].every(([f, v]) => !F.includes(f) || v == null)) return null;
  return ok('latency', m.latency, t.latency) && ok('jitter', m.jitter, t.jitter) && ok('packet-loss', m.loss, t.loss);
}
function membersOf(cfg, r) {
  let M = r.members.map((s) => cfg.members.find((m) => m.seq === s)).filter(Boolean);
  if (!M.length && r.zones.length) M = cfg.members.filter((m) => r.zones.includes(m.zone));
  return M;
}
function usesNow(cfg, r, L) {
  const M = membersOf(cfg, r), hcN = r.health_check[0] || (r.sla[0] && r.sla[0].hc) || null;
  const st = M.map((m) => { const x = L[m.interface] || {}, h = hcN && x.hcs ? x.hcs[hcN] : null, alive = m.status === 'disable' ? false : h ? (h.state === 'up' ? true : h.state === 'down' ? false : null) : (x.state === 'up' ? true : x.state === 'down' ? false : null);
    const sl = r.sla.map((s) => slaMet(cfg, L, m.interface, s)), met = !r.sla.length ? null : sl.every((v) => v === true) ? true : sl.some((v) => v === false) ? false : null;
    return { seq: m.seq, interface: m.interface, alive, sla_met: met, latency: h ? h.latency : x.latency, jitter: h ? h.jitter : x.jitter, loss: h ? h.loss : x.loss, util_pct: x.util_pct == null ? null : x.util_pct, cost: m.cost }; });
  const up = st.filter((s) => s.alive !== false), known = st.some((s) => s.alive != null);
  let pick = null, why;
  if (!M.length) why = 'no member or zone is set on this rule';
  else if (!known) why = 'link state not read yet (the health checks of this FortiGate are not in the poll)';
  else if (!up.length) why = 'none of its links is alive - FortiOS skips this rule and the traffic goes on to the next rule';
  else if (r.mode === 'manual') { pick = up[0]; why = 'manual: the first of its links that is alive'; }
  else if (r.mode === 'priority') { const f = r.link_cost_factor === 'jitter' ? 'jitter' : r.link_cost_factor === 'packet-loss' ? 'loss' : 'latency', q = up.filter((s) => s[f] != null);
    pick = q.length ? q.slice().sort((a, b) => a[f] - b[f])[0] : up[0]; why = 'best quality: the alive link with the lowest ' + r.link_cost_factor + (q.length ? ' (' + pick[f] + (f === 'loss' ? ' %' : ' ms') + ')' : ' (not measured - the first alive)'); }
  else if (r.mode === 'sla' || r.mode === 'load-balance') { const ok = up.filter((s) => s.sla_met !== false);
    if (r.mode === 'load-balance') { const use = ok.length ? ok : up; pick = use[0]; why = 'maximize bandwidth: spread over ' + use.map((s) => s.interface).join(', ') + (ok.length ? ' (meeting the SLA)' : ' - none meets the SLA, so every alive link'); }
    else if (ok.length) { pick = ok[0]; why = 'lowest cost (SLA): the first link in its order that meets the SLA' + (ok[0] !== up[0] ? ' (' + up[0].interface + ' is out of SLA)' : ''); }
    else { pick = up[0]; why = 'lowest cost (SLA): no link meets the SLA - FortiOS uses the first alive link in its order'; } }
  else { pick = up[0]; why = MODES[r.mode] || r.mode; }
  const allBad = M.length > 0 && known && (!up.length || (r.sla.length > 0 && up.every((s) => s.sla_met === false)));
  return { members: st, interface: pick ? pick.interface : null, why, all_bad: allBad };
}

/* ------------------------------------------------------------------ pure: which way does X go */
function target(q, N) {
  const s = String(q || '').trim(); if (!s || s.length > 253 || /[\u0000-\u001f<>"'`\\]/.test(s)) throw bad('q: an application, an internet service, a host name or an IPv4 address (no quotes or brackets)');
  const lo = s.toLowerCase(), A = Object.entries((N && N.apps) || {}), I = Object.values((N && N.isdb) || {});
  // an exact application / internet-service name wins (Microsoft.Teams looks like a host name); then an IP, a host name, a partial name
  const ea = A.filter(([, a]) => a.name.toLowerCase() === lo), ei = I.filter((x) => x.name.toLowerCase() === lo);
  const t = { query: s, kind: ea.length || ei.length ? 'name' : IPV4.test(s) ? 'ip' : HOSTN.test(s) ? 'host' : 'name', apps: new Set(), cats: new Set(), isdb: new Set(), app_names: [], isdb_names: [] };
  if (t.kind === 'ip') t.ip = s; if (t.kind === 'host') t.host = lo;
  if (t.kind === 'name') {
    const ha = ea.length || ei.length ? ea : A.filter(([, a]) => a.name.toLowerCase().includes(lo)).slice(0, 20);
    for (const [id, a] of ha) { t.apps.add(Number(id)); if (a.cat != null) t.cats.add(a.cat); t.app_names.push({ id: Number(id), name: a.name }); }
    const hi = ea.length || ei.length ? ei : I.filter((x) => x.name.toLowerCase().includes(lo)).slice(0, 20);
    for (const x of hi) { t.isdb.add(x.name.toLowerCase()); t.isdb_names.push(x.name); }
  }
  return t;
}
/* lookup(cfg, O, N, L, q, extra) - extra.isdb_for_ip: ISDB names the FortiGate matched for an IP (monitor/firewall/internet-service-match) */
function lookup(cfg, O, N, L, q, extra) {
  const t = target(q, N); for (const n of arr(extra && extra.isdb_for_ip)) { t.isdb.add(String(n).toLowerCase()); t.isdb_names.push(String(n)); }
  if (t.kind === 'name' && !t.apps.size && !t.isdb.size) return { query: t.query, kind: t.kind, resolved: { apps: [], isdb: [] }, steps: [], rule: null, link_now: null, found: false,
    why: 'No application or internet service on this FortiGate is called "' + t.query + '" - try its exact name (as in the traffic logs), a host name or an IP.' };
  const steps = []; let hitRule = null, linkNow = null, why = '';
  for (const r of cfg.rules) {
    if (r.status !== 'enable') { steps.push({ id: r.id, name: r.name, result: 'skipped', why: 'disabled' }); continue; }
    const m = matchOne(r, t, O, N); if (m.hit === 'no') { steps.push({ id: r.id, name: r.name, result: 'no', why: 'does not match' }); continue; }
    const cond = conditionsOf(r);
    if (m.hit === 'maybe' || cond.length) { steps.push({ id: r.id, name: r.name, result: 'conditional', why: m.why + (cond.length ? ' - only for ' + cond.join(', ') : '') }); continue; }
    const u = usesNow(cfg, r, L);
    if (!u.interface && u.why.startsWith('none of its links')) { steps.push({ id: r.id, name: r.name, result: 'skipped', why: 'matches (' + m.why + ') but ' + u.why }); continue; }
    steps.push({ id: r.id, name: r.name, result: 'match', why: m.why }); hitRule = r; linkNow = u.interface; why = 'Rule ' + r.id + ' "' + r.name + '" is the first that matches (' + m.why + '); ' + u.why + '.'; break;
  }
  if (!hitRule) why = 'No rule matches every session of it - it goes by the implicit rule (' + cfg.load_balance_mode + ' over every alive member)' + (steps.some((s) => s.result === 'conditional') ? '; the conditional rules above catch it for their sources / users / ports' : '') + '.';
  return { query: t.query, kind: t.kind, resolved: { apps: t.app_names.slice(0, 20), isdb: uniq(t.isdb_names).slice(0, 20) }, steps, rule: hitRule ? { id: hitRule.id, name: hitRule.name, mode: hitRule.mode } : null, link_now: linkNow, found: true, why };
}

/* ------------------------------------------------------------------ pure: the steering map */
// traffic rows: [{vid, vname, link, app, cat, bytes, n, u}] (24 h) and rules7: [{vid, vname, n}] (7 d) of this FortiGate
function ruleKey(cfg, vid, vname) {
  const id = num(vid); if (id && cfg.rules.some((r) => r.id === id)) return id;
  const r = vname ? cfg.rules.find((x) => x.name === vname) : null; return r ? r.id : (id || vname ? 'unknown:' + (vname || vid) : 'implicit');
}
function steering(cfg, O, N, L, T, opt) {
  const o = opt || {}, sh = shadows(cfg, O, N), mem = new Set(cfg.members.map((m) => m.interface));
  const agg = {}, A = (k) => agg[k] || (agg[k] = { bytes: 0, sessions: 0, users: 0, links: {}, apps: {} });
  const rows = arr(T && T.rows).filter((x) => mem.has(x.link));
  for (const x of rows) { const a = A(ruleKey(cfg, x.vid, x.vname)); a.bytes += x.bytes; a.sessions += x.n; a.links[x.link] = (a.links[x.link] || 0) + x.bytes; if (x.app) { const p = a.apps[x.app] || (a.apps[x.app] = { bytes: 0, sessions: 0, cat: x.cat || null }); p.bytes += x.bytes; p.sessions += x.n; } }
  for (const x of arr(T && T.users)) { const k = ruleKey(cfg, x.vid, x.vname); if (agg[k]) agg[k].users = x.u; }
  const seen7 = new Set(arr(T && T.rules7).filter((x) => x.n > 0).map((x) => ruleKey(cfg, x.vid, x.vname)));
  const logged = !!(T && T.sdwan_fields), out = (k) => { const a = agg[k]; if (!a) return null;
    return { bytes: a.bytes, sessions: a.sessions, users: a.users, by_link: Object.entries(a.links).map(([link, b]) => ({ link, bytes: b })).sort((x, y) => y.bytes - x.bytes),
      apps: Object.entries(a.apps).map(([app, v]) => Object.assign({ app }, v)).sort((x, y) => y.bytes - x.bytes).slice(0, 8) }; };
  const appName = (id) => (N && N.apps[id] && N.apps[id].name) || null;
  const rules = cfg.rules.map((r) => { const u = usesNow(cfg, r, L), t = out(r.id), f = [];
    if (r.status === 'disable') f.push('disabled');
    if (sh[r.id]) f.push('shadowed');
    if (r.status === 'enable' && u.all_bad) f.push('links-down');
    if (r.status === 'enable' && logged && !seen7.has(r.id)) f.push('no-traffic-7d');
    const users = o.canName ? r.users : r.users.length;
    return { id: r.id, seq: r.seq, name: r.name, status: r.status, mode: r.mode, mode_label: MODES[r.mode] || r.mode,
      match: { apps: r.apps.map((id) => ({ id, name: appName(id) })), app_groups: r.app_groups, app_categories: r.app_categories, isdb: isdbNamesOf(r, N), isdb_custom: r.isdb_custom, isdb_groups: r.isdb_groups,
        dst: r.dst, src: r.src, groups: r.groups, users, ports: portsOf(r), negate: r.dst_negate },
      match_text: matchText(r, N), conditions: conditionsOf(r), health_check: r.health_check, sla: r.sla, link_cost_factor: r.link_cost_factor, hold_down: r.hold_down,
      links: u.members, uses_now: u.interface, why: u.why, all_bad: u.all_bad, traffic: t, flags: f, shadowed_by: sh[r.id] || null };
  });
  const imp = out('implicit'), other = Object.keys(agg).filter((k) => String(k).startsWith('unknown:'));
  const implicitApps = imp ? imp.apps : [];
  return { rules, implicit: { mode: cfg.load_balance_mode, traffic: imp, apps: implicitApps, note: 'Everything no rule matched: FortiOS spreads it over every alive member (' + cfg.load_balance_mode + ').' },
    unmatched_rules: other.map((k) => ({ rule: String(k).slice(8), traffic: out(k) })), logged, shadowed: sh };
}
function matchText(r, N) {
  const p = [];
  if (r.apps.length) p.push(r.apps.length + ' application(s)' + (N ? ': ' + r.apps.slice(0, 4).map((id) => (N.apps[id] && N.apps[id].name) || id).join(', ') + (r.apps.length > 4 ? ' …' : '') : ''));
  if (r.app_groups.length) p.push('app group ' + r.app_groups.join(', '));
  const I = isdbNamesOf(r, N); if (I.length) p.push('ISDB ' + I.slice(0, 4).join(', ') + (I.length > 4 ? ' …' : ''));
  if (!isAll(r.dst) || (r.dst.includes('all') && !p.length)) p.push((r.dst_negate ? 'not ' : '') + 'destination ' + (r.dst.join(', ') || 'all'));
  if (!p.length) p.push('every destination');
  return p.join(' · ');
}

/* ------------------------------------------------------------------ pure: recommendations (explainable, advisory) */
const catOf = (app, cat) => { for (const [k, P] of Object.entries(PRESETS)) if (k !== 'guest' && (P.app.test(app || '') || (cat && P.cat.test(cat)))) return k; return null; };
// link quality over the window: 24 h history when the poll keeps it (LAN FortiGates), else the latest reading - said which
function quality(L, H, iface) {
  const h = H && H[iface], x = L[iface] || {};
  if (h && h.n) return { latency: h.latency, jitter: h.jitter, loss: h.loss, util_pct: h.util_pct == null ? x.util_pct : h.util_pct, basis: '24 h average of the poll (' + h.n + ' readings)' };
  return { latency: x.latency, jitter: x.jitter, loss: x.loss, util_pct: x.util_pct, basis: 'the latest health-check reading' };
}
function recommendations(cfg, O, N, L, S, H, set, now) {
  const s = Object.assign({}, DEF, set || {}), R = [], mb = (b) => Math.round(b / MB);
  const good = (q) => q.jitter != null && q.loss != null && q.jitter < s.rt_jitter_ms / 2 && q.loss < s.rt_loss_pct / 2 && (q.latency == null || q.latency < s.rt_latency_ms);
  const alive = cfg.members.filter((m) => (L[m.interface] || {}).state === 'up');
  const appIds = (L2) => uniq(L2.map((a) => Object.entries((N && N.apps) || {}).find(([, x]) => x.name === a)).filter(Boolean).map(([id]) => Number(id)));
  const add = (x) => R.push(Object.assign({ id: x.kind + ':' + x.key }, x));
  // 1. real-time applications on a link with high jitter / loss while another alive member is good
  const flows = [{ rule: null, t: S.implicit.traffic }].concat(S.rules.filter((r) => r.status === 'enable').map((r) => ({ rule: r, t: r.traffic })));
  for (const f of flows) { if (!f.t) continue;
    const rt = f.t.apps.filter((a) => catOf(a.app, a.cat) === 'realtime' && a.sessions >= 20); if (!rt.length) continue;
    const main = f.t.by_link[0]; if (!main) continue; const q = quality(L, H, main.link);
    if (!((q.jitter != null && q.jitter > s.rt_jitter_ms) || (q.loss != null && q.loss > s.rt_loss_pct))) continue;
    const alt = alive.filter((m) => m.interface !== main.link).map((m) => ({ m, q: quality(L, H, m.interface) })).filter((x) => good(x.q)).sort((a, b) => a.q.jitter - b.q.jitter)[0]; if (!alt) continue;
    const ids2 = appIds(rt.map((a) => a.app)), hc = cfg.health_checks.find((h) => h.members.includes(alt.m.seq) || !h.members.length) || cfg.health_checks[0];
    add({ kind: 'realtime-quality', key: (f.rule ? f.rule.id : 'implicit') + ':' + main.link, severity: 'high', title: 'Real-time traffic (' + rt.slice(0, 3).map((a) => a.app).join(', ') + ') rides ' + main.link + ' with ' + (q.jitter != null ? q.jitter + ' ms jitter' : '') + (q.loss != null ? ', ' + q.loss + ' % loss' : '') + ' - ' + alt.m.interface + ' is clean',
      evidence: { window: '24 h', link: main.link, jitter_ms: q.jitter, loss_pct: q.loss, latency_ms: q.latency, basis: q.basis, alternative: alt.m.interface, alt_jitter_ms: alt.q.jitter, alt_loss_pct: alt.q.loss, alt_basis: alt.q.basis,
        sessions: rt.reduce((n, a) => n + a.sessions, 0), bytes: rt.reduce((n, a) => n + a.bytes, 0), thresholds: { jitter_ms: s.rt_jitter_ms, loss_pct: s.rt_loss_pct } },
      why: 'Voice and video suffer above ' + s.rt_jitter_ms + ' ms jitter or ' + s.rt_loss_pct + ' % loss; ' + alt.m.interface + ' is alive and well under both. A best-quality rule by jitter moves these applications to the cleanest link and moves them back when it degrades.',
      draft: f.rule ? { type: 'sdwan-rule-edit', rule_id: f.rule.id, mode: 'priority', lcf: 'jitter', links: [alt.m.interface].concat(f.rule.links.map((x) => x.interface).filter((i) => i !== alt.m.interface)), health_check: hc ? hc.name : undefined }
        : ids2.length ? { type: 'sdwan-rule-create', name: 'RT-best-quality', mode: 'priority', lcf: 'jitter', apps: ids2, links: [alt.m.interface].concat(alive.map((m) => m.interface).filter((i) => i !== alt.m.interface)), health_check: hc ? hc.name : undefined, before: (cfg.rules[0] || {}).id } : null });
  }
  // 2. a busy link carrying bulk traffic that an idle / cheaper member could take
  for (const m of alive) { const q = quality(L, H, m.interface); if (q.util_pct == null || q.util_pct < s.busy_util_pct) continue;
    let tot = 0; const bulk = {}; for (const f of flows) { if (!f.t) continue; for (const l of f.t.by_link) if (l.link === m.interface) tot += l.bytes; if ((f.t.by_link[0] || {}).link === m.interface) for (const a of f.t.apps) if (catOf(a.app, a.cat) === 'bulk') bulk[a.app] = (bulk[a.app] || 0) + a.bytes; }
    const bb = Object.values(bulk).reduce((n, b) => n + b, 0); if (!tot || bb / tot * 100 < s.bulk_share_pct) continue;
    const idle = alive.filter((x) => x.interface !== m.interface).map((x) => ({ x, q: quality(L, H, x.interface) })).filter((y) => y.q.util_pct != null && y.q.util_pct < s.idle_util_pct).sort((a, b) => a.x.cost - b.x.cost || a.q.util_pct - b.q.util_pct)[0]; if (!idle) continue;
    const top = Object.entries(bulk).sort((a, b) => b[1] - a[1]).map(([a]) => a), ids2 = appIds(top);
    add({ kind: 'busy-bulk', key: m.interface, severity: 'medium', title: m.interface + ' is at ' + q.util_pct + ' % with ' + Math.round(bb / tot * 100) + ' % bulk traffic (' + top.slice(0, 3).join(', ') + ') - ' + idle.x.interface + ' is at ' + idle.q.util_pct + ' %',
      evidence: { window: '24 h', link: m.interface, util_pct: q.util_pct, basis: q.basis, bulk_bytes: bb, link_bytes: tot, bulk_share_pct: Math.round(bb / tot * 100), alternative: idle.x.interface, alt_util_pct: idle.q.util_pct, alt_cost: idle.x.cost, cost: m.cost, thresholds: { busy_util_pct: s.busy_util_pct, idle_util_pct: s.idle_util_pct, bulk_share_pct: s.bulk_share_pct } },
      why: 'Updates, streaming and downloads tolerate a slower path; moving them to the idle link frees ' + mb(bb) + ' MB a day on ' + m.interface + ' for business traffic.',
      draft: ids2.length ? { type: 'sdwan-rule-create', name: 'Bulk-to-' + idle.x.interface.slice(0, 20), mode: 'sla', apps: ids2, links: [idle.x.interface, m.interface], health_check: (cfg.health_checks[0] || {}).name, sla_id: ((cfg.health_checks[0] || {}).sla || [])[0] ? cfg.health_checks[0].sla[0].id : undefined } : null });
  }
  // 3. shadowed and dead rules; 4. rules with every link down / out of SLA
  for (const r of S.rules) {
    if (r.flags.includes('shadowed')) add({ kind: 'shadowed', key: String(r.id), severity: 'medium', title: 'Rule ' + r.id + ' "' + r.name + '" never matches - rule ' + r.shadowed_by.by + ' "' + r.shadowed_by.by_name + '" above it matches everything it does',
      evidence: { rule: r.id, shadowed_by: r.shadowed_by.by, sessions_24h: r.traffic ? r.traffic.sessions : 0 }, why: 'FortiOS uses the first rule that matches. Either the rule is no longer needed, or it belongs above rule ' + r.shadowed_by.by + ' - confirm with the rule\'s owner which.',
      draft: { type: 'sdwan-rule-move', rule_id: r.id, where: 'before', target: r.shadowed_by.by } });
    else if (r.flags.includes('no-traffic-7d') && !r.flags.includes('links-down')) add({ kind: 'dead', key: String(r.id), severity: 'low', title: 'Rule ' + r.id + ' "' + r.name + '" carried no traffic in 7 days',
      evidence: { rule: r.id, window: '7 d', sessions: 0 }, why: 'An unused rule makes the steering harder to read; disable it first (reversible), delete it later.', draft: { type: 'sdwan-rule-status', rule_id: r.id, status: 'disable' } });
    if (r.flags.includes('links-down')) { const alt = alive.find((m) => !r.links.some((x) => x.interface === m.interface));
      add({ kind: 'links-down', key: String(r.id), severity: 'high', title: 'Rule ' + r.id + ' "' + r.name + '": ' + (r.links.every((x) => x.alive === false) ? 'every link is down' : 'no link meets its SLA') + ' (' + r.links.map((x) => x.interface).join(', ') + ')',
        evidence: { rule: r.id, links: r.links.map((x) => ({ link: x.interface, alive: x.alive, sla_met: x.sla_met, latency_ms: x.latency, jitter_ms: x.jitter, loss_pct: x.loss })), basis: 'the latest health-check reading' },
        why: 'Its traffic falls to the next rule or the implicit rule' + (alt ? '; ' + alt.interface + ' is alive and could be added as a fallback' : '') + '. Check the circuit with the carrier first.',
        draft: alt ? { type: 'sdwan-rule-edit', rule_id: r.id, links: r.links.map((x) => x.interface).concat([alt.interface]) } : null }); }
  }
  // 5. applications on the implicit rule that match a preset category
  const imp = (S.implicit.traffic && S.implicit.traffic.apps) || [], byCat = {};
  for (const a of imp) { const c = catOf(a.app, a.cat); if (c && a.bytes >= s.min_app_mb * MB) (byCat[c] = byCat[c] || []).push(a); }
  for (const [c, L2] of Object.entries(byCat)) { const P = presetFields(cfg, N, c), ids2 = appIds(L2.map((a) => a.app));
    add({ kind: 'implicit-' + c, key: c, severity: c === 'realtime' ? 'medium' : 'low', title: L2.length + ' ' + (c === 'realtime' ? 'real-time' : c === 'saas' ? 'business SaaS' : 'bulk') + ' application(s) go by the implicit rule: ' + L2.slice(0, 4).map((a) => a.app).join(', '),
      evidence: { window: '24 h', apps: L2.slice(0, 10).map((a) => ({ app: a.app, bytes: a.bytes, sessions: a.sessions })), bytes: L2.reduce((n, a) => n + a.bytes, 0), min_mb: s.min_app_mb },
      why: 'No rule steers them, so they are spread over every link regardless of quality or cost. The preset "' + PRESETS[c].label + '" fits.',
      draft: ids2.length ? Object.assign({}, P.fields, { type: 'sdwan-rule-create', apps: ids2 }) : null });
  }
  const sev = { high: 3, medium: 2, low: 1 };
  return R.sort((a, b) => sev[b.severity] - sev[a.severity]).map((x) => Object.assign(x, { at: now || null }));
}
/* a preset's form fields from THIS FortiGate (its members, health checks, application / ISDB names) - never applied by itself */
function presetFields(cfg, N, k) {
  const P = PRESETS[k]; if (!P) throw bad('preset: one of ' + Object.keys(PRESETS).join(', '));
  const byCost = cfg.members.filter((m) => m.status !== 'disable').slice().sort((a, b) => a.cost - b.cost || a.seq - b.seq).map((m) => m.interface);
  const links = P.order === 'backup' ? byCost.slice(1).concat(byCost.slice(0, 1)) : byCost;
  const hc = cfg.health_checks.slice().sort((a, b) => (a.sla.length ? 0 : 1) - (b.sla.length ? 0 : 1))[0] || null;
  const sla = hc && hc.sla.length ? (k === 'realtime' ? hc.sla.slice().sort((a, b) => (a.jitter == null ? 1e9 : a.jitter) - (b.jitter == null ? 1e9 : b.jitter))[0] : hc.sla[0]) : null;
  const apps = Object.entries((N && N.apps) || {}).filter(([, a]) => P.app.test(a.name)).slice(0, 40).map(([id, a]) => ({ id: Number(id), name: a.name }));
  const isdb = Object.values((N && N.isdb) || {}).filter((x) => P.isdb.test(x.name)).slice(0, 20).map((x) => x.name);
  return { preset: k, label: P.label, fields: { name: { realtime: 'RT-best-quality', saas: 'SaaS-primary', bulk: 'Bulk-backup', guest: 'Guest-secondary' }[k], mode: P.mode, lcf: P.lcf || undefined, links,
    apps: apps.map((a) => a.id), isdb, health_check: hc ? hc.name : undefined, sla_id: P.mode === 'sla' && sla ? sla.id : undefined, src: P.src ? (O0(cfg).addresses.concat(O0(cfg).addrgrps).filter((a) => P.src.test(a.name)).slice(0, 5).map((a) => a.name)) : undefined },
  apps_found: apps, note: 'Filled from this FortiGate\'s own application / internet-service names and members - review every field before you propose it.' };
}
const O0 = (cfg) => cfg._objects || { addresses: [], addrgrps: [] };

/* ------------------------------------------------------------------ pure: plans (validated against what the FortiGate has) */
const nm = (v, f, re, max) => { const s = String(v == null ? '' : v).trim(); if (!(re || NAME35).test(s)) throw bad(f + ': letters, digits, space . _ ( ) + - (no quotes or slashes), up to ' + (max || 35) + ' characters'); return s; };
const intIn = (v, f, lo, hi) => { const n = Number(v); if (!Number.isInteger(n) || n < lo || n > hi) throw bad(f + ': a whole number ' + lo + ' - ' + hi); return n; };
function ruleFields(cfg, O, N, p, partial, cur) {
  const has = (k) => p[k] !== undefined && p[k] !== null && p[k] !== '' && !(Array.isArray(p[k]) && !p[k].length && partial), out = {};
  if (!partial || has('name')) { out.name = nm(p.name, 'name'); if (cfg.rules.some((r) => r.name === out.name && (!cur || r.id !== cur.id))) throw bad('name: a rule named ' + out.name + ' already exists'); }
  if (!partial || has('mode')) { if (!['manual', 'priority', 'sla', 'load-balance'].includes(p.mode)) throw bad('mode: one of manual, priority (best quality), sla (lowest cost), load-balance (maximize bandwidth)'); out.mode = p.mode; }
  if (!partial || has('links')) { if (!Array.isArray(p.links) || !p.links.length || p.links.length > 16) throw bad('links: 1 - 16 SD-WAN member interfaces, in the order to use them');
    out.members = uniq(p.links.map((x, i) => { const n = nm(x, 'links[' + i + ']', INTF); const m = cfg.members.find((y) => y.interface === n); if (!m) throw bad('links: ' + n + ' is not an SD-WAN member of this FortiGate (' + cfg.members.map((y) => y.interface).join(', ') + ')'); return m.seq; })); }
  if (has('apps')) { if (!Array.isArray(p.apps) || p.apps.length > 200) throw bad('apps: a list of up to 200 application ids'); out.apps = uniq(p.apps.map((x, i) => { const id = intIn(x, 'apps[' + i + ']', 1, 99999999); if (!(N && N.apps[id])) throw bad('apps: ' + id + ' is not an application id this FortiGate knows (read its SD-WAN again if it was just updated)'); return id; })); }
  if (has('app_groups')) { out.app_groups = uniq(arr(p.app_groups).map((x, i) => { const n = nm(x, 'app_groups[' + i + ']', NAME, 63); if (!O.app_groups.some((g) => g.name === n)) throw bad('app_groups: ' + n + ' is not an application group on this FortiGate'); return n; })); }
  if (has('isdb')) { if (!Array.isArray(p.isdb) || p.isdb.length > 100) throw bad('isdb: a list of up to 100 internet-service names'); out.isdb = uniq(p.isdb.map((x, i) => { const n = nm(x, 'isdb[' + i + ']', ISDB, 80); const k = N && N.isdb[n.toLowerCase()]; if (!k) throw bad('isdb: ' + n + ' is not an internet service this FortiGate knows'); return k.name; })); }
  for (const f of ['dst', 'src']) if (has(f)) { if (!Array.isArray(p[f]) || p[f].length > 50) throw bad(f + ': a list of up to 50 address names'); out[f] = uniq(p[f].map((x, i) => { const n = nm(x, f + '[' + i + ']', NAME, 63); if (n !== 'all' && !O.addresses.some((a) => a.name === n) && !O.addrgrps.some((g) => g.name === n)) throw bad(f + ': ' + n + ' is not an address or group on this FortiGate (add it in Policy & Objects first)'); return n; })); }
  if (has('groups')) out.groups = uniq(arr(p.groups).map((x, i) => { const n = nm(x, 'groups[' + i + ']', NAME, 63); if (!O.user_groups.includes(n)) throw bad('groups: ' + n + ' is not a user group on this FortiGate'); return n; }));
  if (has('dst_port') || has('protocol')) { const pr = p.protocol || 'any'; if (PROTO[pr] === undefined) throw bad('protocol: one of tcp, udp, any'); let a = 1, b = 65535;
    if (has('dst_port')) { const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(String(p.dst_port).trim()); if (!m) throw bad('dst_port: a port such as 443 or a range such as 5060-5061'); a = +m[1]; b = m[2] ? +m[2] : a; if (!(a >= 1 && b <= 65535 && a <= b)) throw bad('dst_port: ports 1 - 65535, low to high'); if (pr === 'any') throw bad('protocol: tcp or udp with a port'); }
    out.protocol = PROTO[pr]; out.start_port = a; out.end_port = b; }
  if (has('health_check')) { const n = nm(p.health_check, 'health_check'); if (!cfg.health_checks.some((h) => h.name === n)) throw bad('health_check: ' + n + ' is not a health check on this FortiGate'); out.health_check = [n]; }
  if (has('sla_id')) { const hc = (out.health_check || (cur && cur.health_check) || [])[0], h = cfg.health_checks.find((x) => x.name === hc), id = intIn(p.sla_id, 'sla_id', 1, 255);
    if (!h) throw bad('health_check: name the health check whose SLA target to use'); if (!h.sla.some((s) => s.id === id)) throw bad('sla_id: health check ' + hc + ' has SLA target(s) ' + (h.sla.map((s) => s.id).join(', ') || 'none') + ', not ' + id); out.sla = [{ hc, id }]; }
  if (has('lcf')) { if (!LCF.includes(p.lcf)) throw bad('lcf: one of ' + LCF.join(', ')); out.link_cost_factor = p.lcf; }
  if (has('hold_down')) out.hold_down = intIn(p.hold_down, 'hold_down', 0, 10000000);
  if (has('status')) { if (!['enable', 'disable'].includes(p.status)) throw bad('status: enable or disable'); out.status = p.status; }
  const m = Object.assign({}, cur || {}, out);
  if (!partial || out.apps || out.isdb || out.app_groups || out.dst) {
    const svc = (m.apps || []).length || (m.isdb || []).length || (m.isdb_ids || []).length || (m.app_groups || []).length;
    if (!svc && isAll(m.dst || []) && !partial) throw bad('match: name at least one application, application group, internet service or destination - a rule for every destination steers everything');
    if (svc && !isAll(m.dst || [])) throw bad('dst: a rule matches either destination addresses or applications / internet services, not both (FortiOS)'); }
  if (m.mode === 'priority' && !(m.health_check || []).length) throw bad('health_check: best quality compares the links by a health check - name one');
  if ((m.mode === 'sla' || m.mode === 'load-balance') && !(m.sla || []).length) throw bad('sla_id: lowest cost / maximize bandwidth needs an SLA target (health_check + sla_id)');
  if (m.mode === 'manual' && out.sla) throw bad('sla_id: a manual rule does not use an SLA');
  if (partial && !Object.keys(out).length) throw bad('fields: name at least one thing to change (name, mode, links, apps, app_groups, isdb, dst, src, groups, dst_port, health_check, sla_id, lcf, hold_down)');
  return out;
}
// FortiOS cmdb body of a rule (normalised fields → the fields THIS FortiOS spells), allow-listed
function ruleCmdb(r, flags, keys) {
  const M = (L) => L.map((n) => ({ name: n })), b = {}, K = keys || Object.keys(r);
  const want = (k) => K.includes(k);
  if (r.id != null && want('id')) b.id = r.id;
  if (want('name')) b.name = r.name; if (want('mode')) b.mode = r.mode; if (want('status')) b.status = r.status;
  if (want('src')) b.src = M(r.src && r.src.length ? r.src : ['all']); if (want('dst') && r.dst && r.dst.length) b.dst = M(r.dst);
  if (want('apps') || want('isdb') || want('app_groups')) { const svc = (r.apps || []).length || (r.isdb || []).length || (r.app_groups || []).length;
    b['internet-service'] = svc ? 'enable' : 'disable'; b['internet-service-app-ctrl'] = (r.apps || []).map((id) => ({ id })); b['internet-service-app-ctrl-group'] = M(r.app_groups || []);
    if (flags.isdb_by_name) b['internet-service-name'] = M(r.isdb || []); else b['internet-service-id'] = (r.isdb_id_list || []).map((id) => ({ id })); }
  if (want('protocol')) { b.protocol = r.protocol; b['start-port'] = r.start_port; b['end-port'] = r.end_port; }
  if (want('groups')) b.groups = M(r.groups || []);
  if (want('members')) b['priority-members'] = r.members.map((s) => ({ 'seq-num': s }));
  if (want('health_check')) b['health-check'] = flags.hc_list ? M(r.health_check || []) : (r.health_check || [])[0] || '';
  if (want('sla')) b.sla = (r.sla || []).map((x) => ({ 'health-check': x.hc, id: x.id }));
  if (want('link_cost_factor')) b['link-cost-factor'] = r.link_cost_factor; if (want('hold_down')) b['hold-down-time'] = r.hold_down;
  for (const k of Object.keys(b)) if (!WRITABLE.service.includes(k)) delete b[k];
  return b;
}
const RULE_KEYS = ['name', 'mode', 'status', 'src', 'dst', 'apps', 'app_groups', 'isdb', 'protocol', 'groups', 'members', 'health_check', 'sla', 'link_cost_factor', 'hold_down'];
const sdCalls = (op, table, key, data, ctx) => {
  const E = encodeURIComponent, base = '/api/v2/cmdb/system/' + (ctx.base || 'sdwan') + '/' + table, v = ctx.vdom ? '?vdom=' + E(ctx.vdom) : '';
  const fb = '/pm/config/device/' + ctx.device + '/vdom/' + (ctx.vdom || 'root') + '/system/' + (ctx.base || 'sdwan') + '/' + table;
  if (op === 'create') return { fortios: [{ method: 'POST', path: base + v, body: data }], fmg: [{ method: 'add', url: fb, data }] };
  if (op === 'update') return { fortios: [{ method: 'PUT', path: base + '/' + E(key) + v, body: data }], fmg: [{ method: 'update', url: fb + '/' + E(key), data }] };
  if (op === 'delete') return { fortios: [{ method: 'DELETE', path: base + '/' + E(key) + v }], fmg: [{ method: 'delete', url: fb + '/' + E(key) }] };
  if (op === 'move') return { fortios: [{ method: 'PUT', path: base + '/' + E(key) + '?action=move&' + data.where + '=' + Number(data.target) + (ctx.vdom ? '&vdom=' + E(ctx.vdom) : '') }], fmg: [{ method: 'move', url: fb + '/' + E(key), option: data.where, target: String(Number(data.target)) }] };
  throw bad('operation not supported');
};
const join = (a, b) => ({ fortios: a.fortios.concat(b.fortios), fmg: a.fmg.concat(b.fmg) });
/* plan(doc, p, ctx) - doc: the cached SD-WAN read {config, objects, names}; ctx: {via, device, vdom}. Nothing here touches a device. */
function plan(doc, p, ctx) {
  if (!TYPES[p.type]) throw bad('type: one of ' + Object.keys(TYPES).join(', '));
  const cfg = doc.config, O = doc.objects, N = doc.names, flags = cfg.flags, cx = Object.assign({ base: cfg.base }, ctx);
  if (ctx.via === 'fmg' && !/^[A-Za-z0-9_.-]{1,64}$/.test(String(ctx.device || ''))) throw bad('device: this FortiGate\'s FortiManager name is not usable in a device path');
  const out = { type: p.type, title: TYPES[p.type], cmdb: 'system/' + cfg.base, warnings: [] };
  if (ctx.via === 'fmg') out.warnings.push('Written into the FortiGate\'s device database in FortiManager - then installed with the package install. If this FortiGate takes its SD-WAN from a FortiManager SD-WAN template, change the template instead (an install would put the template back).');
  const ruleOf = (id) => { const n = Number(id); if (!Number.isInteger(n) || n < 1) throw bad('rule_id: the SD-WAN rule id (a whole number)'); const r = cfg.rules.find((x) => x.id === n); if (!r) throw bad('rule_id: rule ' + n + ' is not on this FortiGate (read its SD-WAN again if it was just added)'); return r; };
  const v = p.type.slice(6);
  if (v === 'rule-create') {
    const f = ruleFields(cfg, O, N, p, false, null), id = Math.max(0, ...cfg.rules.map((r) => r.id)) + 1;
    const r = Object.assign({ id, status: 'enable', src: ['all'], dst: [], apps: [], app_groups: [], app_categories: [], isdb: [], isdb_ids: [], isdb_custom: [], isdb_groups: [], groups: [], users: [], zones: [], dst_negate: false, protocol: 0, start_port: 1, end_port: 65535, health_check: [], sla: [], link_cost_factor: 'latency', hold_down: 0 }, f);
    if (!f.dst) r.dst = []; if (!flags.isdb_by_name && r.isdb.length) r.isdb_id_list = r.isdb.map((n) => N.isdb[n.toLowerCase()].id).filter((x) => x != null);
    const keys = ['id'].concat(RULE_KEYS.filter((k) => k !== 'dst' || r.dst.length)), data = ruleCmdb(r, flags, keys);
    let calls = sdCalls('create', 'service', null, data, cx), where = null;
    if (p.before != null) { const t = ruleOf(p.before); where = { where: 'before', target: t.id }; calls = join(calls, sdCalls('move', 'service', id, where, cx)); }
    Object.assign(out, { kind: 'sdwan-service', table: 'service', op: 'create', key: id, data, move: where, before: null, want: pickRule(r, ['name', 'mode', 'members', 'apps', flags.isdb_by_name ? 'isdb' : null, 'app_groups', 'dst', 'sla', 'health_check'].filter(Boolean)), scope_isdb: r.isdb,
      title: 'Add SD-WAN rule ' + id + ' "' + r.name + '" (' + matchText(r, N) + ' → ' + r.members.map((s) => (cfg.members.find((m) => m.seq === s) || {}).interface).join(', ') + ', ' + (MODES[r.mode] || r.mode) + ')' + (where ? ' before rule ' + where.target : ''),
      calls, rollback: sdCalls('delete', 'service', id, null, cx) });
    return out;
  }
  if (v === 'sla-edit') {
    const hcN = nm(p.health_check, 'health_check'), h = cfg.health_checks.find((x) => x.name === hcN); if (!h) throw bad('health_check: ' + hcN + ' is not a health check on this FortiGate');
    const id = intIn(p.sla_id, 'sla_id', 1, 255), cur = h.sla.find((s) => s.id === id); if (!cur) throw bad('sla_id: health check ' + hcN + ' has SLA target(s) ' + h.sla.map((s) => s.id).join(', '));
    const nw = Object.assign({}, cur); let ch = 0;
    if (p.latency != null && p.latency !== '') { nw.latency = intIn(p.latency, 'latency', 1, 10000); ch++; } if (p.jitter != null && p.jitter !== '') { nw.jitter = intIn(p.jitter, 'jitter', 1, 10000); ch++; }
    if (p.loss != null && p.loss !== '') { nw.loss = intIn(p.loss, 'loss', 0, 100); ch++; }
    if (!ch) throw bad('latency / jitter / loss: at least one new threshold'); if (same(nw, cur)) throw bad('nothing to change: SLA ' + id + ' of ' + hcN + ' already has these thresholds');
    const body2 = (L) => ({ sla: L.map((s) => Object.assign({ id: s.id }, s.latency != null ? { 'latency-threshold': s.latency } : {}, s.jitter != null ? { 'jitter-threshold': s.jitter } : {}, s.loss != null ? { 'packetloss-threshold': s.loss } : {})) });
    const after = h.sla.map((s) => (s.id === id ? nw : s));
    Object.assign(out, { kind: 'sdwan-hc', table: 'health-check', op: 'update', key: hcN, before: h, data: body2(after), want: { sla: after.map(({ id: i, latency, jitter, loss }) => ({ id: i, latency, jitter, loss })) },
      title: 'Change SLA ' + id + ' of health check ' + hcN + ': ' + ['latency', 'jitter', 'loss'].filter((k) => nw[k] !== cur[k]).map((k) => k + ' ' + cur[k] + ' → ' + nw[k]).join(', '),
      calls: sdCalls('update', 'health-check', hcN, body2(after), cx), rollback: sdCalls('update', 'health-check', hcN, body2(h.sla), cx) });
    return out;
  }
  if (v === 'member-edit') {
    const n = nm(p.interface, 'interface', INTF), m = cfg.members.find((x) => x.interface === n); if (!m) throw bad('interface: ' + n + ' is not an SD-WAN member of this FortiGate');
    const d = {}; if (p.cost != null && p.cost !== '') d.cost = intIn(p.cost, 'cost', 0, 1000000); if (p.priority != null && p.priority !== '') d.priority = intIn(p.priority, 'priority', 0, 65535);
    if (!Object.keys(d).length) throw bad('cost / priority: at least one new value'); if (Object.keys(d).every((k) => d[k] === m[k])) throw bad('nothing to change: ' + n + ' already has these values');
    const undo = {}; for (const k of Object.keys(d)) undo[k] = m[k] == null ? 0 : m[k];
    Object.assign(out, { kind: 'sdwan-member', table: 'members', op: 'update', key: m.seq, before: m, data: d, want: d, title: 'Change SD-WAN member ' + n + ': ' + Object.keys(d).map((k) => k + ' ' + (m[k] == null ? '-' : m[k]) + ' → ' + d[k]).join(', '),
      calls: sdCalls('update', 'members', m.seq, d, cx), rollback: sdCalls('update', 'members', m.seq, undo, cx) });
    return out;
  }
  const cur = ruleOf(p.rule_id); Object.assign(out, { kind: 'sdwan-service', table: 'service', key: cur.id, before: cur });
  if (v === 'rule-edit') {
    const f = ruleFields(cfg, O, N, p, true, cur), keys = Object.keys(f).map((k) => (k === 'start_port' || k === 'end_port' ? 'protocol' : k)).filter((k, i, a) => a.indexOf(k) === i);
    if (keys.every((k) => (k === 'protocol' ? cur.protocol === f.protocol && cur.start_port === f.start_port && cur.end_port === f.end_port : same(f[k], cur[k])))) throw bad('nothing to change: rule ' + cur.id + ' already has these values');
    const nr = Object.assign({}, cur, f); if (!flags.isdb_by_name) { nr.isdb_id_list = (nr.isdb || []).map((n) => (N.isdb[n.toLowerCase()] || {}).id).filter((x) => x != null).concat(f.isdb ? [] : cur.isdb_ids); }
    const pr = Object.assign({}, cur, { isdb_id_list: cur.isdb_ids });
    Object.assign(out, { op: 'update', data: ruleCmdb(nr, flags, keys), want: pickRule(nr, keys.filter((k) => k !== 'protocol' && (k !== 'isdb' || flags.isdb_by_name))), title: 'Change SD-WAN rule ' + cur.id + ' "' + cur.name + '": ' + keys.map((k) => ({ members: 'links / order', link_cost_factor: 'quality measure', hold_down: 'hold-down' }[k] || k)).join(', ') });
    out.calls = sdCalls('update', 'service', cur.id, out.data, cx); out.rollback = sdCalls('update', 'service', cur.id, ruleCmdb(pr, flags, keys), cx); return out;
  }
  if (v === 'rule-status') { if (!['enable', 'disable'].includes(p.status)) throw bad('status: enable or disable'); if (cur.status === p.status) throw bad('nothing to change: rule ' + cur.id + ' is already ' + p.status + 'd');
    Object.assign(out, { op: 'update', data: { status: p.status }, want: { status: p.status }, title: (p.status === 'disable' ? 'Disable' : 'Enable') + ' SD-WAN rule ' + cur.id + ' "' + cur.name + '"',
      calls: sdCalls('update', 'service', cur.id, { status: p.status }, cx), rollback: sdCalls('update', 'service', cur.id, { status: cur.status }, cx) }); return out; }
  if (v === 'rule-move') { if (!['before', 'after'].includes(p.where)) throw bad('where: before or after'); const t = ruleOf(p.target); if (t.id === cur.id) throw bad('target: another rule id on this FortiGate');
    const seq = cfg.rules.map((r) => r.id), i = seq.indexOf(cur.id), nx = seq[i + 1], pv = seq[i - 1], ti = seq.indexOf(t.id);
    if ((p.where === 'before' && ti === i + 1) || (p.where === 'after' && ti === i - 1)) throw bad('nothing to change: rule ' + cur.id + ' is already there');
    const undo = nx != null ? { where: 'before', target: nx } : { where: 'after', target: pv };
    Object.assign(out, { op: 'move', data: { where: p.where, target: t.id }, title: 'Move SD-WAN rule ' + cur.id + ' "' + cur.name + '" ' + p.where + ' rule ' + t.id + ' "' + t.name + '"',
      calls: sdCalls('move', 'service', cur.id, { where: p.where, target: t.id }, cx), rollback: sdCalls('move', 'service', cur.id, undo, cx) }); return out; }
  if (v === 'rule-delete') { const pr = Object.assign({}, cur, { isdb_id_list: cur.isdb_ids }), keys = ['id'].concat(RULE_KEYS.filter((k) => k !== 'dst' || cur.dst.length));
    const seq = cfg.rules.map((r) => r.id), i = seq.indexOf(cur.id), nx = seq[i + 1];
    let rb = sdCalls('create', 'service', null, ruleCmdb(pr, flags, keys), cx); if (nx != null) rb = join(rb, sdCalls('move', 'service', cur.id, { where: 'before', target: nx }, cx));
    Object.assign(out, { op: 'delete', data: null, title: 'Delete SD-WAN rule ' + cur.id + ' "' + cur.name + '"', calls: sdCalls('delete', 'service', cur.id, null, cx), rollback: rb }); return out; }
  throw bad('type not supported');
}
function pickRule(r, keys) { const o = {}; for (const k of keys) if (r[k] !== undefined) o[k] = r[k]; return o; }
/* the object as it is now (for the re-read before and the read-back after a plan) */
const pathOf = (x, key) => '/api/v2/cmdb/' + (x.cmdb || 'system/sdwan') + '/' + x.table + (key != null ? '/' + encodeURIComponent(key) : '') + (x.vdom ? '?vdom=' + encodeURIComponent(x.vdom) : '');
async function live(x, read) {
  if (x.op === 'move' || (x.op === 'create' && x.move)) { const j = await read(pathOf(x, null)); const ids2 = listOf(j).map((r) => Number(r.id)); if (x.op === 'move') return ids2;
    const one = listOf(j).find((r) => Number(r.id) === Number(x.key)); return one ? Object.assign(normRule(one, ids2.indexOf(Number(x.key))), { _order: ids2 }) : null; }
  const j = await read(pathOf(x, x.key)); const r = listOf(j)[0] || (j && j.results && !Array.isArray(j.results) ? j.results : null); if (!r) return null;
  return x.kind === 'sdwan-service' ? normRule(r, 0) : x.kind === 'sdwan-hc' ? normHc(r) : normMember(r);
}
const strip = (o) => { if (!o || typeof o !== 'object' || Array.isArray(o)) return o; const c = Object.assign({}, o); delete c.seq; delete c._order; return c; };
const unchanged = (liveObj, before) => same(strip(liveObj), strip(before));
function verify(x, after) {
  if (x.op === 'delete') return after === null;
  if (x.op === 'move') { const i = after.indexOf(Number(x.key)), t = after.indexOf(Number(x.data.target)); return i >= 0 && t >= 0 && (x.data.where === 'before' ? i === t - 1 : i === t + 1); }
  if (!after) return false;
  if (x.op === 'create' && x.move) { const o = after._order || [], i = o.indexOf(Number(x.key)), t = o.indexOf(Number(x.move.target)); if (!(i >= 0 && i === t - 1)) return false; }
  return Object.keys(x.want || {}).every((k) => same(after[k], x.want[k]));
}
// the traffic a plan would move (impact): which sessions to count, as parameters for the impact query
function impactScope(x, cfg) {
  const iface = (s) => (cfg.members.find((m) => m.seq === s) || {}).interface;
  if (x.kind === 'sdwan-member') return { links: [iface(x.key)].filter(Boolean), what: 'the traffic on member ' + iface(x.key) };
  if (x.kind === 'sdwan-hc') { const R = cfg.rules.filter((r) => r.health_check.includes(x.key) || r.sla.some((s) => s.hc === x.key)); return { rules: R.map((r) => r.id), names: R.map((r) => r.name), what: 'the traffic of the rule(s) using health check ' + x.key + ': ' + (R.map((r) => r.id).join(', ') || 'none') }; }
  if (x.op === 'create') { const apps = (x.want.apps || []).map((id) => (cfg._names && cfg._names.apps[id] && cfg._names.apps[id].name)).filter(Boolean);
    return { apps, isdb: x.scope_isdb || x.want.isdb || [], app_groups: x.want.app_groups || [], what: 'the traffic of the applications / services it names (' + (apps.slice(0, 5).join(', ') || (x.want.isdb || []).slice(0, 5).join(', ') || 'by destination') + ') - the sessions it would take over' }; }
  return { rules: [Number(x.key)], names: [x.before && x.before.name].filter(Boolean), what: 'the traffic rule ' + x.key + ' carries now' };
}

/* ------------------------------------------------------------------ the module */
const READS = { sdwan: '/api/v2/cmdb/system/sdwan', appgroups: '/api/v2/cmdb/application/group', addresses: '/api/v2/cmdb/firewall/address', addrgrps: '/api/v2/cmdb/firewall/addrgrp', usergroups: '/api/v2/cmdb/user/group' };
const NAMES = { apps: '/api/v2/cmdb/application/name', isdb: '/api/v2/cmdb/firewall/internet-service-name' };
const LEGACY = { sdwan: '/api/v2/cmdb/system/virtual-wan-link', isdb: '/api/v2/cmdb/firewall/internet-service' };
const CONNECT = {
  read: 'Read the SD-WAN configuration: the FortiGate\'s read-only REST API admin profile needs read access to Network (system sdwan), Security Profiles (application list) and Firewall (addresses, internet services) - then Read now.',
  logs: FT.CONNECT, write: 'Changes need, for this FortiGate, a WRITE key (FortiGate Administration → the FortiGate → Write access) and writing switched on by an administrator; then a plan proposed by an operator, approved by a different person and run by the approver.' };
const BYTES = "(toUInt64OrZero(fields['sentbyte']) + toUInt64OrZero(fields['rcvdbyte']))";

function createFgtSdwan(deps) {
  const state = deps.state, L = deps.log || { info() {}, warn() {}, error() {} }, now = deps.now || Date.now, config = deps.config || {};
  const col = state.collection('fgt_sdwan'), setc = state.collection('fgt_sdwan_settings'), stats = new Map();
  const M = () => deps.fgtManage || null, F = () => deps.fmgApi || null, Nn = () => deps.netopsInstance || null, CH = () => deps.ch || null;
  const db = (config.clickhouse && config.clickhouse.database) || 'siem', memo = createMemo({ ttl: 60000, max: 100, now });
  const iso = () => new Date(now()).toISOString();
  const settings = () => Object.assign({}, DEF, ((setc.get('settings') || {}).values) || {});
  function mgr() { const m = M(); if (!m) throw new HttpError(503, 'FortiGate Administration - Policy & Objects is not on this SIEM'); return m; }
  // a FortiGate's FortiOS version and host names (the traffic logs name it by its host name)
  function about(d) {
    const out = { version: null, hosts: [d.name] }, n = Nn(), f = F();
    if (d.via === 'lan' && n && n.poller) { const s = n.poller.snapshot(d.inv_id) || {}; out.version = (s.system || {}).version || null; if ((s.system || {}).name) out.hosts.push(s.system.name); out.snap = s; }
    else if (f) { let fl = []; try { fl = f.fleet().devices || []; } catch (e) { fl = []; /* the fleet is not readable: the version stays unknown */ } const x = fl.find((y) => y.name === d.name); if (x) { out.version = x.firmware || null; if (x.hostname) out.hosts.push(x.hostname); out.fleet = x; } }
    out.hosts = uniq(out.hosts.filter(Boolean).map((h) => String(h).toLowerCase())); return out;
  }
  // read one FortiGate's SD-WAN configuration (each part on its own: a part that fails is said, the others still show)
  async function read(id, who) {
    const m = mgr(), d = m.dev(id), vd = m.vdomOf ? m.vdomOf(d.id) : null, q = (p) => p + (vd ? '?vdom=' + encodeURIComponent(vd) : ''), raw = {}, errors = [], ab = about(d);
    const get = async (k, p, alt) => { try { let r = await m.readPath(d.id, q(p)); if ((r == null || (Array.isArray(r.results) && !r.results.length && k === 'sdwan')) && alt) { r = await m.readPath(d.id, q(alt)); if (r != null) raw._legacy = raw._legacy || []; if (r != null) raw._legacy.push(k); } raw[k] = r; }
      catch (e) { if (alt) { try { raw[k] = await m.readPath(d.id, q(alt)); (raw._legacy = raw._legacy || []).push(k); return; } catch (e2) { errors.push(k + ': ' + clip(e2.message, 200)); return; } } errors.push(k + ': ' + clip(e.message, 200)); } };
    for (const [k, p] of Object.entries(READS)) await get(k, p, LEGACY[k]);
    if (!raw.sdwan) { const prev = col.get(d.id); col.put(Object.assign({}, prev || { id: d.id }, { id: d.id, last_try: iso(), last_errors: errors })); throw new HttpError(502, d.name + ': the SD-WAN configuration was not read - ' + (errors[0] || 'no answer') + '. ' + CONNECT.read); }
    const prev = col.get(d.id), fresh = !prev || !prev.names || now() - Date.parse(prev.names_at || 0) > NAMES_TTL;
    let names2 = prev && prev.names;
    if (fresh) { const nr = {}; for (const [k, p] of Object.entries(NAMES)) await get(k, p, LEGACY[k]).then(() => { nr[k] = raw[k]; });
      names2 = parseNames(nr); }
    const config2 = parseConfig(raw, { version: ab.version, base: (raw._legacy || []).includes('sdwan') ? 'virtual-wan-link' : 'sdwan' });
    const doc = { id: d.id, device: d.name, via: d.via, vdom: vd, at: iso(), by: who || 'system', errors, config: config2, objects: parseObjects(raw), names: names2, names_at: fresh ? iso() : prev.names_at, stale: false };
    col.put(doc); stats.delete(d.id); memo.clear();
    if (errors.length) L.warn('fortigate sdwan: parts not read', { device: d.name, n: errors.length });
    return doc;
  }
  // the traffic of one FortiGate from the SIEM's traffic logs (24 h per rule / link / app; users COUNTED per rule; 7 d per rule)
  async function traffic(hosts) {
    const c = CH(); if (!c || typeof c.query !== 'function') return { configured: false, note: 'The SIEM log store is not connected - the traffic per rule needs the FortiGate traffic logs. ' + CONNECT.logs };
    const t = now(), p = { f: { type: 'Int64', value: t - DAY }, t: { type: 'Int64', value: t }, s7: { type: 'Int64', value: t - 7 * DAY }, h: { type: 'Array(String)', value: hosts } };
    const W = (from) => `ts >= fromUnixTimestamp64Milli({${from}:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64}) AND src_type = 'fortigate' AND fields['type'] = 'traffic' AND has({h:Array(String)}, lower(host))`;
    const q = (tag, sql) => c.query(`/*q:${tag}*/ ` + sql, p, { readonly: true, timeout_ms: 30000 });
    const [rows, users, r7] = await Promise.all([
      q('sdw_rows', `SELECT fields['vwlid'] AS vid, fields['vwlname'] AS vname, fields['dstintf'] AS link, fields['app'] AS app, any(fields['appcat']) AS cat, sum(${BYTES}) AS bytes, count() AS n FROM ${db}.events WHERE ${W('f')} AND fields['dstintf'] != '' AND action != 'blocked' GROUP BY vid, vname, link, app ORDER BY bytes DESC LIMIT 20000`),
      q('sdw_users', `SELECT fields['vwlid'] AS vid, fields['vwlname'] AS vname, uniqExactIf(user, user != '') AS u FROM ${db}.events WHERE ${W('f')} AND fields['dstintf'] != '' AND action != 'blocked' GROUP BY vid, vname LIMIT 2000`),
      q('sdw_rules7', `SELECT fields['vwlid'] AS vid, fields['vwlname'] AS vname, count() AS n FROM ${db}.events WHERE ${W('s7')} AND (fields['vwlid'] != '' OR fields['vwlname'] != '') GROUP BY vid, vname LIMIT 2000`)]);
    const N2 = (v) => { const x = Number(v); return Number.isFinite(x) ? x : 0; }, idOf = (v) => (v === '0' ? '' : clip(v, 12));
    const R = arr(rows).map((x) => ({ vid: idOf(x.vid), vname: clip(x.vname, 35), link: clip(x.link, 35), app: clip(x.app, 80), cat: clip(x.cat, 60), bytes: N2(x.bytes), n: N2(x.n) }));
    if (!R.length && !arr(r7).length) return { configured: false, note: 'No traffic log of this FortiGate reached the SIEM in 24 h. ' + CONNECT.logs };
    return { configured: true, window: '24 h', rows: R, users: arr(users).map((x) => ({ vid: idOf(x.vid), vname: clip(x.vname, 35), u: N2(x.u) })), rules7: arr(r7).map((x) => ({ vid: idOf(x.vid), vname: clip(x.vname, 35), n: N2(x.n) })),
      sdwan_fields: arr(r7).length > 0, note: arr(r7).length ? '' : 'The traffic logs carry no SD-WAN fields (vwlid / vwlname) yet - "no traffic in 7 days" is not judged.' };
  }
  // 24 h link quality from the poll's history (LAN FortiGates: net_metrics path_* and util_pct)
  async function history(d) {
    const c = CH(); if (d.via !== 'lan' || !c || typeof c.query !== 'function') return null;
    const rows = await c.query(`/*q:sdw_hist*/ SELECT key, metric, avg(value) AS a, count() AS n FROM ${db}.net_metrics WHERE device = {dev:String} AND ts >= now() - INTERVAL 24 HOUR AND metric IN ('path_latency_ms', 'path_jitter_ms', 'path_loss_pct', 'util_pct') GROUP BY key, metric LIMIT 2000`,
      { dev: { type: 'String', value: d.inv_id } }, { readonly: true, timeout_ms: 20000 });
    const H = {}, r1 = (x) => Math.round(Number(x) * 10) / 10;
    for (const r of arr(rows)) { const k = String(r.key || ''), iface = r.metric === 'util_pct' ? k : k.split('/').pop(); const h = H[iface] || (H[iface] = { n: 0 });
      if (r.metric === 'util_pct') h.util_pct = r1(r.a); else { const f = { path_latency_ms: 'latency', path_jitter_ms: 'jitter', path_loss_pct: 'loss' }[r.metric]; h[f] = h[f] == null ? r1(r.a) : Math.max(h[f], r1(r.a)); h.n = Math.max(h.n, Number(r.n) || 0); } }
    return H;
  }
  function liveOf(d, ab) {
    let rows = []; try { rows = FT.slaRows(Nn(), F()); } catch (e) { L.warn('fortigate sdwan: link state not read', { err: clip(e.message, 160) }); rows = []; }
    const mine = rows.filter((r) => String(r.fortigate).toLowerCase() === d.name.toLowerCase() || ab.hosts.includes(String(r.fortigate_host || '').toLowerCase()));
    const util = {}; for (const i of arr(ab.snap && ab.snap.interfaces)) { const u = Math.max(num(i.util_in) || 0, num(i.util_out) || 0); if (i.util_in != null || i.util_out != null) util[i.name] = Math.round(u * 10) / 10; }
    return { rows: mine, util };
  }
  async function compute(id, canName) {
    const m = mgr(), d = m.dev(id), doc = col.get(d.id), ab = about(d);
    if (!doc || !doc.config) return { device: d.name, id: d.id, via: d.via, read: false, last_try: doc ? doc.last_try : null, last_errors: doc ? doc.last_errors : [], note: 'Not read yet. ' + CONNECT.read, connect: CONNECT };
    const cfg = Object.assign({}, doc.config, { _objects: doc.objects, _names: doc.names }), lv = liveOf(d, ab), Ls = linkState(cfg, lv.rows, lv.util);
    let T = null, H = null;
    try { T = await traffic(ab.hosts); } catch (e) { T = { configured: false, note: 'The traffic logs could not be read now: ' + clip(e.message, 160) }; L.warn('fortigate sdwan: traffic not read', { device: d.name, err: clip(e.message, 160) }); }
    try { H = await history(d); } catch (e) { H = null; L.warn('fortigate sdwan: link history not read', { device: d.name, err: clip(e.message, 160) }); }
    const S = steering(cfg, doc.objects, doc.names, Ls, T && T.configured ? T : null, { canName });
    const recos = recommendations(cfg, doc.objects, doc.names, Ls, S, H, settings(), iso());
    const links = cfg.members.map((mm) => { const x = Ls[mm.interface], tb = (T && T.configured ? T.rows : []).filter((r) => r.link === mm.interface).reduce((n, r) => n + r.bytes, 0), q = quality(Ls, H, mm.interface);
      return { seq: mm.seq, interface: mm.interface, zone: mm.zone, gateway: mm.gateway, cost: mm.cost, priority: mm.priority, status: mm.status, state: x.state, latency: x.latency, jitter: x.jitter, loss: x.loss, util_pct: x.util_pct,
        health: Object.entries(x.hcs).map(([hc, h]) => ({ health_check: hc, state: h.state, latency: h.latency, jitter: h.jitter, loss: h.loss, sla: (cfg.health_checks.find((y) => y.name === hc) || { sla: [] }).sla.map((s) => ({ id: s.id, met: slaMet(cfg, Ls, mm.interface, { hc, id: s.id }) })) })),
        day: H && H[mm.interface] ? { latency: q.latency, jitter: q.jitter, loss: q.loss, util_pct: q.util_pct, basis: q.basis } : null, bytes_24h: T && T.configured ? tb : null }; });
    const plans = m.list({ device: d.id }).filter((x) => String(x.type).startsWith('sdwan-')).slice(0, 50);
    const k = { rules: S.rules.length, enabled: S.rules.filter((r) => r.status === 'enable').length, links: links.length, links_down: links.filter((l) => l.state === 'down').length,
      links_out_of_sla: links.filter((l) => l.state === 'up' && l.health.some((h) => h.sla.some((s) => s.met === false))).length, rules_links_bad: S.rules.filter((r) => r.flags.includes('links-down')).length,
      shadowed: S.rules.filter((r) => r.flags.includes('shadowed')).length, unused: S.rules.filter((r) => r.flags.includes('no-traffic-7d')).length,
      implicit_apps: S.implicit.apps.length, recommendations: recos.length, plans_waiting: plans.filter((x) => x.status === 'proposed').length, plans_approved: plans.filter((x) => x.status === 'approved').length };
    stats.set(d.id, { at: iso(), device: d.name, kpis: k });
    return { device: d.name, id: d.id, via: d.via, vdom: doc.vdom, read: true, at: doc.at, by: doc.by, errors: doc.errors, stale: !!doc.stale, version: cfg.version, base: cfg.base, status: cfg.status, flags: cfg.flags,
      zones: cfg.zones, health_checks: cfg.health_checks, links, rules: S.rules, implicit: S.implicit, unmatched_rules: S.unmatched_rules, kpis: k, recommendations: recos,
      presets: Object.keys(PRESETS).map((p) => presetFields(cfg, doc.names, p)), app_groups: doc.objects.app_groups.map((g) => g.name), user_groups: doc.objects.user_groups,
      addresses: doc.objects.addresses.map((a) => a.name).concat(doc.objects.addrgrps.map((g) => g.name)).slice(0, 2000),
      traffic: T ? { configured: !!T.configured, note: T.note || '', window: '24 h', logged: !!(T.sdwan_fields) } : null, settings: settings(), named: !!canName,
      write: m.writeView().find((w) => w.id === d.id) || null, plans, types: TYPES, modes: MODES, connect: CONNECT };
  }
  // the plans and the write switch change between two reads: always taken now, never from the 60 s memo
  async function view(id, canName) {
    const v = await memo.get(id + '|' + (canName ? 1 : 0), () => compute(id, canName)); if (!v || !v.read) return v;
    const m = mgr(), plans = m.list({ device: v.id }).filter((x) => String(x.type).startsWith('sdwan-')).slice(0, 50);
    const kpis = Object.assign({}, v.kpis, { plans_waiting: plans.filter((x) => x.status === 'proposed').length, plans_approved: plans.filter((x) => x.status === 'approved').length });
    const st = stats.get(v.id); if (st) st.kpis = Object.assign({}, st.kpis, { plans_waiting: kpis.plans_waiting });
    return Object.assign({}, v, { plans, kpis, write: m.writeView().find((w) => w.id === v.id) || null });
  }
  async function lookupX(id, q) {
    const m = mgr(), d = m.dev(id), doc = col.get(d.id); if (!doc || !doc.config) throw new HttpError(409, d.name + ': read its SD-WAN configuration first (Read now)');
    const t = target(q, doc.names), ab = about(d), lv = liveOf(d, ab), cfg = Object.assign({}, doc.config, { _objects: doc.objects }), Ls = linkState(cfg, lv.rows, lv.util); let extra = null;
    // an IP: ask the FortiGate which internet services it belongs to (read key; a fixed monitor path)
    if (t.kind === 'ip') { try { const r = await m.readPath(d.id, '/api/v2/monitor/firewall/internet-service-match?ip=' + t.ip + '&is_ipv6=false' + (doc.vdom ? '&vdom=' + doc.vdom : ''));
      extra = { isdb_for_ip: listOf(r).map((x) => clip(x.name || (doc.names.isdb_by_id || {})[x.id] || '', 80)).filter(Boolean).slice(0, 20) }; } catch (e) { extra = { isdb_error: clip(e.message, 160) }; /* said in the answer: ISDB not matched for this IP */ } }
    const r = lookup(cfg, doc.objects, doc.names, Ls, q, extra);
    if (extra && extra.isdb_error) r.note = 'The FortiGate was not asked which internet services ' + t.ip + ' belongs to (' + extra.isdb_error + ') - ISDB rules are judged by name only.';
    if (extra && extra.isdb_for_ip) r.resolved.isdb_for_ip = extra.isdb_for_ip;
    return Object.assign({ device: d.name }, r);
  }
  // impact of a plan: sessions / bytes / user COUNT in the last 24 h of the traffic it would move
  async function impact(x) {
    const c = CH(), doc = col.get(x.device_id); if (!doc) return { note: 'not estimated - the SD-WAN read is gone' };
    if (!c || typeof c.query !== 'function') return { note: 'not estimated - the SIEM log store is not connected' };
    const m = mgr(), d = m.dev(x.device_id), ab = about(d), cfg = Object.assign({}, doc.config, { _names: doc.names }), sc = impactScope(x, cfg), t = now();
    const P = { f: { type: 'Int64', value: t - DAY }, t: { type: 'Int64', value: t }, h: { type: 'Array(String)', value: ab.hosts }, links: { type: 'Array(String)', value: sc.links || [] },
      ids: { type: 'Array(String)', value: (sc.rules || []).map(String) }, nms: { type: 'Array(String)', value: sc.names || [] }, apps: { type: 'Array(String)', value: sc.apps || [] }, isdb: { type: 'Array(String)', value: sc.isdb || [] } };
    const cond = sc.links ? "has({links:Array(String)}, fields['dstintf'])" : sc.rules ? "(has({ids:Array(String)}, fields['vwlid']) OR has({nms:Array(String)}, fields['vwlname']))" : "(has({apps:Array(String)}, fields['app']) OR has({isdb:Array(String)}, fields['dstinetsvc']))";
    const r = await c.query(`/*q:sdw_impact*/ SELECT count() AS n, sum(${BYTES}) AS bytes, uniqExactIf(user, user != '') AS u, uniqExact(src_ip) AS ips FROM ${db}.events WHERE ts >= fromUnixTimestamp64Milli({f:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64}) AND src_type = 'fortigate' AND fields['type'] = 'traffic' AND has({h:Array(String)}, lower(host)) AND action != 'blocked' AND ${cond} LIMIT 1`, P, { readonly: true, timeout_ms: 30000 });
    const o = arr(r)[0] || {}, N2 = (v) => Number(v) || 0;
    return { window: '24 h', sessions: N2(o.n), bytes: N2(o.bytes), users: N2(o.u), sources: N2(o.ips), scope: sc.what, at: iso(), note: N2(o.n) ? 'From the FortiGate traffic logs in the SIEM - counts only.' : 'No traffic of this scope in the last 24 h (or the traffic logs do not reach the SIEM).' };
  }
  function summary() {
    const m = M(); let devs = []; try { devs = m ? m.devices() : []; } catch (e) { devs = []; L.warn('fortigate sdwan: devices not listed', { err: clip(e.message, 160) }); }
    const read = devs.filter((d) => { const x = col.get(d.id); return x && x.config; });
    const k = { fortigates: devs.length, read: read.length, rules: 0, links: 0, links_down: 0, links_out_of_sla: 0, rules_links_bad: 0, shadowed: 0, unused: 0, implicit_apps: 0, recommendations: 0, plans_waiting: 0, computed: 0 };
    for (const d of read) { const s = stats.get(d.id); const c = col.get(d.id).config; if (!s) { k.rules += c.rules.length; k.links += c.members.length; continue; } k.computed++;
      for (const f of ['rules', 'links', 'links_down', 'links_out_of_sla', 'rules_links_bad', 'shadowed', 'unused', 'implicit_apps', 'recommendations']) k[f] += s.kpis[f] || 0; }
    try { k.plans_waiting = m ? m.list({ status: 'proposed' }).filter((x) => String(x.type).startsWith('sdwan-')).length : 0; } catch (e) { k.plans_waiting = 0; L.warn('fortigate sdwan: plans not listed', { err: clip(e.message, 160) }); }
    return { configured: read.length > 0, at: iso(), kpis: k, note: !devs.length ? 'No FortiGate in FortiGate Administration yet - add one (Integration Hub → Fortinet FortiGate, or by its management IP).' : !read.length ? 'No FortiGate\'s SD-WAN configuration read yet - SD-WAN steering → pick a FortiGate → Read now (operator). ' + CONNECT.read : '', page: 'sdwan-steering.html' };
  }
  function devices() { return mgr().devices().map((d) => { const x = col.get(d.id); return { id: d.id, name: d.name, via: d.via, read: !!(x && x.config), at: x ? x.at || null : null, rules: x && x.config ? x.config.rules.length : null, links: x && x.config ? x.config.members.length : null, errors: x ? (x.errors || x.last_errors || []).length : 0 }; }); }
  function setSettings(b, by) { const s = Object.assign({}, ((setc.get('settings') || {}).values) || {}); for (const k of Object.keys(DEF)) if (b[k] !== undefined) s[k] = b[k]; setc.put({ id: 'settings', values: s, by, at: iso() }); memo.clear(); stats.clear(); return settings(); }
  // background: every 15 min the counts of every FortiGate read (traffic + link state); every 6 h its configuration re-read
  let timer = null;
  const job = guard('netops.sdwan.refresh', async () => {
    try { if (settings().refresh !== false && M()) for (const d of M().devices()) { const x = col.get(d.id); if (!x || !x.config) continue;
      if (now() - Date.parse(x.at || 0) > REREAD_MS) await read(d.id, 'system').catch((e) => { L.warn('fortigate sdwan: background read failed', { device: d.name, err: clip(e.message, 160) }); });
      await compute(d.id, false).catch((e) => { L.warn('fortigate sdwan: background view failed', { device: d.name, err: clip(e.message, 160) }); }); } }
    finally { if (timer !== null && !deps.noTimers) { timer = setTimeout(job, REFRESH_MS); if (timer.unref) timer.unref(); } }
  });
  function start() { if (deps.noTimers || timer) return; timer = setTimeout(job, 5 * 60000); if (timer.unref) timer.unref(); }
  function stop() { if (timer) clearTimeout(timer); timer = null; }
  return { read, view, compute, lookup: lookupX, impact, summary, devices, settings, setSettings, start, stop, doc: (id) => col.get(id), markStale: (id) => { col.patch(id, (c) => Object.assign(c, { stale: true })); memo.clear(); stats.delete(id); }, TYPES };
}

function register(api, deps) {
  if (!deps.state) return;
  const P = prefixOf(deps), X = deps.fgtSdwan || (deps.fgtSdwan = createFgtSdwan(deps)), B = `${P}/netops/fortigate-admin/sdwan`;
  const dId = (ctx) => param(String(ctx.params.id || ''), 'device'), named = (ctx) => (RANK[String(ctx.role || '').toLowerCase()] || 0) >= RANK.operator;
  api.route('GET', `${B}/summary`, wrap(deps, null, () => X.summary()));
  api.route('GET', `${B}/devices`, wrap(deps, 'analyst', () => ({ devices: X.devices(), connect: CONNECT })));
  api.route('GET', `${B}/devices/:id`, wrap(deps, 'analyst', async (ctx) => {
    const canName = named(ctx), v = await X.view(dId(ctx), canName);
    // a rule's local user names are personal data: operators see them and that view is audited; analysts get the count (PDPL)
    if (canName && v.read && v.rules.some((r) => Array.isArray(r.match.users) && r.match.users.length)) audit(ctx, 'netops.fortigate.sdwan.view_named', v.id, { rules_with_users: v.rules.filter((r) => Array.isArray(r.match.users) && r.match.users.length).length });
    return Object.assign({}, v, { role: ctx.role || 'viewer' });
  }));
  api.route('POST', `${B}/devices/:id/read`, wrap(deps, 'operator', async (ctx) => {
    body(ctx.body).done(); const r = await X.read(dId(ctx), ctx.user);
    audit(ctx, 'netops.fortigate.sdwan.read', r.id, { rules: r.config.rules.length, members: r.config.members.length, errors: r.errors.length });
    return X.view(r.id, named(ctx));
  }));
  api.route('GET', `${B}/devices/:id/lookup`, wrap(deps, 'analyst', async (ctx) => {
    const q = String((ctx.query || {}).q || '').trim(); if (!q) throw new HttpError(400, 'q: an application, an internet service, a host name or an IPv4 address');
    return X.lookup(dId(ctx), q);
  }));
  api.route('GET', `${B}/settings`, wrap(deps, 'analyst', () => ({ settings: X.settings(), defaults: DEF })));
  api.route('PUT', `${B}/settings`, wrap(deps, 'admin', (ctx) => {
    const b = body(ctx.body).num('rt_jitter_ms', { min: 1, max: 1000 }).num('rt_loss_pct', { min: 0.1, max: 50 }).num('rt_latency_ms', { min: 10, max: 2000 }).num('busy_util_pct', { min: 30, max: 100 })
      .num('idle_util_pct', { min: 1, max: 90 }).num('bulk_share_pct', { min: 1, max: 100 }).num('min_app_mb', { min: 1, max: 100000 }).bool('refresh')
      .rule((o) => (o.idle_util_pct != null && o.busy_util_pct != null && o.idle_util_pct >= o.busy_util_pct ? 'idle_util_pct: lower than busy_util_pct' : null)).done();
    const s = X.setSettings(b, ctx.user); audit(ctx, 'netops.fortigate.sdwan.settings', 'settings', b); return { settings: s };
  }));
  X.start();
}

module.exports = { register, createFgtSdwan, parseConfig, parseNames, parseObjects, steering, lookup, target, matchOne, covers, shadows, linkState, usesNow, slaMet, recommendations, presetFields, plan, live, verify, unchanged, impactScope, ruleCmdb, TYPES, MODES, PRESETS, DEF, WRITABLE, CONNECT };
