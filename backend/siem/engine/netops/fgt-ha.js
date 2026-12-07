// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * FortiGate High Availability (HA) monitoring - READ ONLY. Every FortiGate the platform reads directly (standalone by address, LAN by
 * its management IP; no FortiManager needed) is asked, with its read-only REST API key, three GETs beside the poll it already gets:
 *   /api/v2/monitor/system/ha-peer        the members: serial, host name, priority, virtual cluster, the primary flag
 *   /api/v2/monitor/system/ha-checksums   per member: is_root_primary / is_manage_primary and the configuration checksums (all /
 *                                         global / root) - a member is in sync when its checksum is the primary's
 *   /api/v2/cmdb/system/ha                mode (standalone / a-p / a-a), group name / id, priority, override, session pickup,
 *                                         heartbeat interfaces and their priorities, monitored interfaces, uptime margin, unicast
 * and the interface monitor (/api/v2/monitor/system/interface, already read) for the link of each heartbeat / monitored port.
 * Nothing is ever written: no HA setting, no failover, no "execute ha" - the platform has no call that could. A change is a MANUAL
 * four-eyes plan (proposed by a person, approved by a DIFFERENT person with the firewall approval scope, applied by a person in the
 * FortiGate GUI and marked applied) that the next read verifies.
 * Each call is caught on its own: one the API admin's profile may not read (HTTP 401 / 403) or this FortiOS does not have (404) is
 * "not read: <why>" with what to give the profile - never a value made up. Field names differ between FortiOS 6.4 / 7.0 / 7.2 / 7.4
 * (6.4 says master, 7.x primary; hbdev / monitor are quoted strings or lists): parseHa() reads several names and says which matched.
 *
 * The model (pure, tested): one cluster per HA group - two FortiGates added separately by their own management IPs are ONE cluster
 * when they share members' serials (and the group name / id where both were read); the members side by side with the primary, the
 * sync state per member, heartbeat links (configured vs up), monitored interfaces, session pickup, override, priorities, FortiOS per
 * member and the last failover. The HA history (fgt_ha_history: the primary and the members per read, kept only when it changes,
 * 90 days) finds a failover with no log at all: the primary's serial changed, or a member disappeared / came back. The FortiGate HA
 * event logs in the SIEM (type=event subtype=ha) add the reason and the time when they are sent.
 *
 *   GET  {P}/netops/fortigate-ha                         viewer    clusters, standalone, not read, findings, timeline, plans
 *   GET  {P}/netops/fortigate-ha/plans                   viewer    the HA change plans
 *   POST {P}/netops/fortigate-ha/plans                   operator  {type, cluster, reason, window?} - a PERSON proposes   audited
 *   POST {P}/netops/fortigate-ha/plans/:id/decide        approve:eng:security {decision, comment?} - a different person    audited
 *   POST {P}/netops/fortigate-ha/plans/:id/applied       operator  {note?} - a person applied it in the GUI; the read verifies audited
 */
const { body, param } = require('../util/check');
const { HttpError, wrap, audit, prefixOf } = require('../soc/routeutil');
const { guard } = require('../util/errors');
const SC = require('../approvers/scopes');

const PATHS = { peer: '/api/v2/monitor/system/ha-peer', checksums: '/api/v2/monitor/system/ha-checksums', config: '/api/v2/cmdb/system/ha', interfaces: '/api/v2/monitor/system/interface' };
const WHAT = { peer: 'HA members (ha-peer)', checksums: 'configuration sync (ha-checksums)', config: 'HA settings (system ha)' };
const MIN = 60000, HOUR = 3600000, DAY = 86400000, KEEP_MS = 90 * DAY, VERIFY_MS = 48 * HOUR;
const SEV = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const SCOPE_FIX = 'Give the REST API admin\'s profile read access to System (System → Admin Profiles → the API admin\'s profile → System: Read) - the HA status and settings are read with that scope';
const ADD_LINK = 'connections.html?onboard=new&type=fortigate#netonboard';
const clip = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, n);
const num = (v) => (v === null || v === undefined || v === '' || !Number.isFinite(Number(v)) ? null : Number(v));
const iso = (ms) => new Date(ms).toISOString();

/* ---------------- parsing (pure): tolerant of FortiOS 6.4 / 7.0 / 7.2 / 7.4 field names ---------------- */
// why a call was not read, and what to change - from the read's error text (collectors.js / fmg.js say "HTTP 403" / "refused")
function whyNot(msg) {
  const m = String(msg == null ? '' : msg);
  if (/HTTP 40[13]|refused the (API key|credentials)/i.test(m)) return { why: 'the API admin\'s profile may not read it (' + ((/HTTP 40[13]/.exec(m) || ['refused'])[0]) + ')', fix: SCOPE_FIX };
  if (/HTTP 404/.test(m)) return { why: 'this FortiOS does not answer this endpoint (HTTP 404)', fix: 'Read it on the FortiGate (System → HA); an upgrade to a supported FortiOS brings the endpoint' };
  if (/timeout|ETIMEDOUT|ECONNRE|EHOSTUNREACH|no answer/i.test(m)) return { why: 'no answer from the FortiGate (' + clip(m, 80) + ')', fix: 'Check the FortiGate answers the platform (FortiGate Administration → its read state)' };
  return { why: clip(m, 160) || 'no answer', fix: 'Check the FortiGate answers the platform (FortiGate Administration → its read state)' };
}
function pick(o, keys, seen, where) {
  if (!o || typeof o !== 'object') return undefined;
  for (const k of keys) if (o[k] !== undefined && o[k] !== null && o[k] !== '') { if (seen) seen.add(where + '.' + k); return o[k]; }
  return undefined;
}
// FortiOS answers yes / no as booleans, 0 / 1 or enable / disable depending on the call and version
function flag(v) {
  if (v === true || v === 1) return true; if (v === false || v === 0) return false;
  const s = String(v == null ? '' : v).trim().toLowerCase();
  if (/^(1|true|yes|enable|enabled|on|primary|master)$/.test(s)) return true;
  if (/^(0|false|no|disable|disabled|off|secondary|slave|backup|standby)$/.test(s)) return false;
  return null;
}
const listOf = (r) => (Array.isArray(r) ? r : r && typeof r === 'object' ? Object.values(r) : []);
// heartbeat interfaces: '"port3" 50 "port4" 50' (a quoted string, 6.4 / 7.x cmdb) or [{name | interface-name, priority}] (a list)
function hbList(v) {
  if (Array.isArray(v)) return v.map((x) => (typeof x === 'string' ? { name: clip(x, 40), priority: null } : { name: clip((x && (x.name || x['interface-name'] || x.interface_name || x.interface)) || '', 40), priority: num(x && x.priority) })).filter((x) => x.name).slice(0, 16);
  const out = [];
  for (const tok of String(v == null ? '' : v).match(/"[^"]*"|\S+/g) || []) {
    const s = tok.replace(/^"|"$/g, '').trim(); if (!s) continue;
    if (/^\d+$/.test(s) && out.length && out[out.length - 1].priority == null) out[out.length - 1].priority = Number(s); else out.push({ name: clip(s, 40), priority: null });
  }
  return out.slice(0, 16);
}
const nameList = (v) => hbList(v).map((x) => x.name);
// interface link state from the interface monitor: raw results ({port1: {name, link}} / [...]) or the poller's [{name, oper}]
function linkMap(ifs) {
  const m = new Map(); if (ifs && !Array.isArray(ifs) && ifs.results !== undefined) ifs = ifs.results;   // { results } as the REST call answers
  for (const i of listOf(ifs)) { if (!i || !i.name) continue; const up = i.oper != null ? i.oper === 'up' : i.link != null ? flag(i.link) : i.status != null ? /^up$/i.test(String(i.status)) : null; if (up != null) m.set(String(i.name), up ? 'up' : 'down'); }
  return m;
}
/* parseHa({ peer, checksums, config, interfaces, self }) - each call as { results } or { error }; self = the FortiGate's own status
 * read { serial, hostname, firmware }. Returns the HA picture of ONE read, with what was not read and the field names that matched. */
function parseHa(R, at) {
  R = R || {}; const seen = new Set(), notRead = [], self = R.self || {};
  for (const k of ['peer', 'checksums', 'config']) if (!R[k] || R[k].error !== undefined) { const w = whyNot(R[k] ? R[k].error : 'not asked'); notRead.push({ what: WHAT[k], path: PATHS[k], why: w.why, fix: w.fix }); }
  const ok = (k) => R[k] && R[k].error === undefined;
  // settings (cmdb system ha): the object, or a one-element list on some versions; the group password is never kept (not even read out)
  let cfg = null;
  if (ok('config')) {
    const c = Array.isArray(R.config.results) ? R.config.results[0] : R.config.results;
    if (c && typeof c === 'object') {
      const g = (k) => pick(c, [k, k.replace(/-/g, '_')], seen, 'system/ha');
      const mode = String(g('mode') || '').toLowerCase();
      cfg = { mode: /^(standalone|a-p|a-a)$/.test(mode) ? mode : mode ? clip(mode, 20) : null, group_name: g('group-name') != null ? clip(g('group-name'), 64) : null, group_id: num(g('group-id')),
        priority: num(g('priority')), override: flag(g('override')), session_pickup: flag(g('session-pickup')), session_pickup_connectionless: flag(g('session-pickup-connectionless')),
        hbdev: hbList(g('hbdev')), monitor: nameList(g('monitor')), uptime_diff_margin: num(g('ha-uptime-diff-margin')), hb_interval: num(g('hb-interval')), hb_lost_threshold: num(g('hb-lost-threshold')),
        unicast: flag(g('unicast-hb')) ? { on: true, peer: clip(g('unicast-hb-peerip') || '', 45), peers: listOf(g('unicast-peers')).map((p) => clip((p && (p['peer-ip'] || p.peer_ip)) || '', 45)).filter(Boolean).slice(0, 8) } : (flag(g('unicast-hb')) === false ? { on: false } : null),
        mgmt_reserved: flag(g('ha-mgmt-status')) };
    } else notRead.push({ what: WHAT.config, path: PATHS.config, why: 'the FortiGate returned no HA settings', fix: SCOPE_FIX });
  }
  // members (ha-peer): 6.4 "master", 7.x "primary"; a list, or an object keyed by serial on some builds
  const members = new Map(), add = (serial) => { if (!members.has(serial)) members.set(serial, { serial, hostname: '', priority: null, vcluster: null, primary: null, is_manage_primary: null, is_root_primary: null, checksum: null, in_sync: null, firmware: null, uptime_s: null, sources: [] }); return members.get(serial); };
  const peers = ok('peer') ? listOf(R.peer.results) : [];
  for (const p of peers) {
    // a member is known by its serial; an answer without one (not seen on a real FortiOS, but tolerated) by its host name
    const hn = clip(pick(p, ['hostname', 'host_name', 'name'], seen, 'ha-peer') || '', 64), sn = clip(pick(p, ['serial_no', 'serial', 'sn', 'serial_number'], seen, 'ha-peer'), 32) || hn; if (!sn) continue;
    const m = add(sn); m.sources.push('ha-peer'); m.hostname = hn;
    m.priority = num(pick(p, ['priority', 'prio'], seen, 'ha-peer'));
    m.vcluster = num(pick(p, ['vcluster_id', 'vcluster', 'vcluster-id'], seen, 'ha-peer'));
    const pr = pick(p, ['primary', 'is_primary', 'master', 'is_master', 'role', 'ha_role'], seen, 'ha-peer'); if (pr !== undefined) m.primary = flag(pr);
    const up = num(pick(p, ['uptime', 'up_time'], seen, 'ha-peer')); if (up != null) m.uptime_s = up;
    const fw = pick(p, ['version', 'os_version', 'firmware'], seen, 'ha-peer'); if (fw) m.firmware = (String(fw).match(/\d+\.\d+\.\d+/) || [null])[0];
  }
  // sync (ha-checksums): 6.4 is_manage_master / is_root_master, 7.x is_manage_primary / is_root_primary
  const sums = ok('checksums') ? listOf(R.checksums.results) : [], anon = [];
  for (const c of sums) {
    const sn = clip(pick(c, ['serial_no', 'serial', 'sn'], seen, 'ha-checksums'), 32);
    if (!sn) { const a = c && (c.checksum || c.checksums); if (a && a.all) anon.push(String(a.all)); continue; }   // no serial: compared among themselves only
    const m = add(sn); m.sources.push('ha-checksums');
    const mp = pick(c, ['is_manage_primary', 'is_manage_master'], seen, 'ha-checksums'), rp = pick(c, ['is_root_primary', 'is_root_master'], seen, 'ha-checksums');
    if (mp !== undefined) m.is_manage_primary = flag(mp); if (rp !== undefined) m.is_root_primary = flag(rp);
    const cs = pick(c, ['checksum', 'checksums'], seen, 'ha-checksums');
    if (cs && typeof cs === 'object') m.checksum = { all: clip(cs.all || '', 64) || null, global: clip(cs.global || '', 64) || null, root: clip(cs.root || '', 64) || null };
  }
  // the FortiGate itself: its own status read gives its serial, name and FortiOS (ha-peer does not carry the FortiOS)
  const selfSn = clip(self.serial || '', 32);
  const mode = cfg && cfg.mode ? cfg.mode : null;
  // without the settings: two members, or one that is not this FortiGate, is a cluster (ha-peer lists the members; assumed to include itself)
  const enabled = mode ? mode !== 'standalone' : members.size >= 2 || (selfSn && [...members.keys()].some((s) => s !== selfSn)) ? true : ok('peer') ? false : null;
  if (enabled && selfSn && !members.has(selfSn)) { const m = add(selfSn); m.hostname = clip(self.hostname || '', 64); m.sources.push('status'); }
  if (selfSn && members.has(selfSn)) { const m = members.get(selfSn); m.firmware = (String(self.firmware || '').match(/\d+\.\d+\.\d+/) || [m.firmware])[0]; m.self = true; if (!m.hostname) m.hostname = clip(self.hostname || '', 64); }
  const list = [...members.values()];
  // the primary: the ha-peer flag, else the managing primary of the checksums, else the root primary; per virtual cluster
  const claim = (m) => (m.primary != null ? m.primary : m.is_manage_primary != null ? m.is_manage_primary : m.is_root_primary != null ? m.is_root_primary : null);
  const byVc = new Map(); for (const m of list) if (claim(m) === true) { const v = m.vcluster == null ? 0 : m.vcluster; (byVc.get(v) || byVc.set(v, []).get(v)).push(m.serial); }
  const vcs = [...byVc.keys()].sort((a, b) => a - b), primaries = vcs.length ? byVc.get(vcs[0]) : [];
  const split = [...byVc.values()].some((x) => x.length > 1);
  const primary = primaries.length === 1 ? primaries[0] : null;
  for (const m of list) m.role = primaries.includes(m.serial) ? 'primary' : claim(m) === false || (primary && m.serial !== primary) ? 'secondary' : 'unknown';
  // in sync: the member's checksum (all, else global + root) against the primary's
  const P = primary ? members.get(primary) : null, key = (c) => (c ? c.all || (c.global && c.root ? c.global + '/' + c.root : null) : null), ref = P ? key(P.checksum) : null;
  for (const m of list) m.in_sync = ref && key(m.checksum) ? key(m.checksum) === ref : null;
  const known = list.filter((m) => m.in_sync != null);
  const links = linkMap(R.interfaces);
  const hb = cfg ? cfg.hbdev.map((h) => Object.assign({}, h, { link: links.has(h.name) ? links.get(h.name) : null })) : [];
  const mon = cfg ? cfg.monitor.map((n) => ({ name: n, link: links.has(n) ? links.get(n) : null })) : [];
  list.sort((a, b) => (a.role === 'primary' ? -1 : 0) - (b.role === 'primary' ? -1 : 0) || a.serial.localeCompare(b.serial));
  return { at: at || null, read: ok('peer') || !!cfg, peer_read: ok('peer'), enabled, mode: mode || (enabled ? 'unknown' : enabled === false ? 'standalone' : null),
    group_name: cfg ? cfg.group_name : null, group_id: cfg ? cfg.group_id : null, settings: cfg, self_serial: selfSn || null, self_hostname: clip(self.hostname || '', 64) || null,
    members: list.map((m) => ({ serial: m.serial, hostname: m.hostname, role: m.role, priority: m.priority, vcluster: m.vcluster, in_sync: m.in_sync, firmware: m.firmware || null, uptime_s: m.uptime_s, self: !!m.self, checksum: m.checksum ? (m.checksum.all || '').slice(0, 12) || null : null })),
    primary, primaries: [...new Set([].concat(...byVc.values()))], split_brain: split, heartbeat: hb, monitored: mon,
    in_sync: known.length >= 2 ? known.every((m) => m.in_sync) : known.some((m) => m.in_sync === false) ? false : anon.length >= 2 ? anon.every((x) => x === anon[0]) : null,
    not_read: notRead, fields: [...seen].sort(),
    // what analyze.js / troubleshoot.js already read
    state: 'members ' + list.length, peer_state: list.map((m) => m.hostname || m.serial).join(', ') };
}
// a FortiManager-managed FortiGate: FortiManager's device list gives the mode and the members (no settings, no checksums)
function fromFmgDevice(d) {
  if (!d || !d.ha_mode || d.ha_mode === 'standalone') return d && d.ha_mode === 'standalone' ? { read: true, peer_read: true, enabled: false, mode: 'standalone', members: [], not_read: [], heartbeat: [], monitored: [], settings: null, primaries: [], fields: [] } : null;
  const members = (d.ha_members || []).map((m) => ({ serial: clip(m.serial || '', 32), hostname: clip(m.name || '', 64), role: m.role === 'primary' ? 'primary' : 'secondary', priority: null, vcluster: null, in_sync: null, firmware: null, uptime_s: null, self: false, checksum: null, status: m.status }));
  const prim = members.filter((m) => m.role === 'primary').map((m) => m.serial);
  return { read: true, peer_read: true, enabled: true, mode: d.ha_mode, group_name: null, group_id: null, settings: null, members, primary: prim.length === 1 ? prim[0] : null, primaries: prim, split_brain: prim.length > 1, heartbeat: [], monitored: [], in_sync: null,
    not_read: [{ what: 'HA settings and sync', path: 'FortiManager device list', why: 'read through FortiManager: only the mode and the members', fix: 'The settings, checksums and links are read when the FortiGate is also read directly (its own read-only API key)' }], fields: ['fortimanager.ha_mode', 'fortimanager.ha_slave'] };
}

/* ---------------- history (pure helpers; the store is a state collection) ---------------- */
const sigOf = (ha) => JSON.stringify({ e: !!ha.enabled, p: ha.primary || null, m: (ha.members || []).map((m) => [m.serial, m.in_sync, m.role]).sort((a, b) => String(a[0]).localeCompare(String(b[0]))) });
function histRecord(dev, ha, at, prevAt) {
  return { id: dev + '|' + iso(at), dev, at: iso(at), prev_at: prevAt || null, enabled: !!ha.enabled, mode: ha.mode || null, group: ha.group_name || null, primary: ha.primary || null,
    members: (ha.members || []).map((m) => ({ serial: m.serial, hostname: m.hostname || '', role: m.role, in_sync: m.in_sync })) };
}
// the events of one cluster from its readers' records: a failover (the primary changed), a member lost / back, sync lost / back
function historyEvents(records) {
  const byDev = new Map(); for (const r of records || []) (byDev.get(r.dev) || byDev.set(r.dev, []).get(r.dev)).push(r);
  const ev = [], nm = (r, sn) => { const m = (r.members || []).find((x) => x.serial === sn); return (m && m.hostname) || sn; };
  for (const L of byDev.values()) {
    L.sort((a, b) => a.at.localeCompare(b.at));
    for (let i = 1; i < L.length; i++) {
      const a = L[i - 1], b = L[i], t = Date.parse(b.at), from = b.prev_at ? Date.parse(b.prev_at) : Date.parse(a.at);
      if (a.primary && b.primary && a.primary !== b.primary) ev.push({ kind: 'failover', at: t, from_at: from, from: a.primary, from_name: nm(a, a.primary), to: b.primary, to_name: nm(b, b.primary), source: 'history' });
      const sa = new Set((a.members || []).map((m) => m.serial)), sb = new Set((b.members || []).map((m) => m.serial));
      for (const s of sa) if (!sb.has(s)) ev.push({ kind: 'member-lost', at: t, from_at: from, serial: s, name: nm(a, s), source: 'history' });
      for (const s of sb) if (!sa.has(s)) ev.push({ kind: 'member-back', at: t, from_at: from, serial: s, name: nm(b, s), source: 'history' });
      for (const m of b.members || []) { const p = (a.members || []).find((x) => x.serial === m.serial); if (p && p.in_sync !== false && m.in_sync === false) ev.push({ kind: 'out-of-sync', at: t, from_at: from, serial: m.serial, name: m.hostname || m.serial, source: 'history' });
        if (p && p.in_sync === false && m.in_sync === true) ev.push({ kind: 'in-sync', at: t, from_at: from, serial: m.serial, name: m.hostname || m.serial, source: 'history' }); }
    }
  }
  // two readers of one cluster record the same change: one event within 15 minutes
  ev.sort((a, b) => a.at - b.at); const out = [];
  for (const e of ev) if (!out.some((x) => x.kind === e.kind && (x.to || x.serial) === (e.to || e.serial) && (x.from || '') === (e.from || '') && Math.abs(x.at - e.at) < 15 * MIN)) out.push(e);
  return out;
}
// since when a member has been out of sync, from the records (the first record of the latest run of in_sync === false)
function outOfSyncSince(records, serial) {
  const L = (records || []).slice().sort((a, b) => a.at.localeCompare(b.at)); let since = null, atLeast = false;
  for (let i = 0; i < L.length; i++) { const m = (L[i].members || []).find((x) => x.serial === serial);
    if (m && m.in_sync === false) { if (since == null) { since = Date.parse(L[i].at); atLeast = i === 0; } } else since = null; }
  return since == null ? null : { since, at_least: atLeast };
}

/* ---------------- the model (pure) ---------------- */
const keyOf = (s) => String(s == null ? '' : s).replace(/[^A-Za-z0-9_.-]/g, '_');
const LOGKIND = [['failover', /(primary|master).{0,60}(chang|moved|elect|switch|from)|fail-?over|state (changed|moved).{0,80}(primary|master)|role.{0,20}chang/i], ['state', /state (changed|moved)/i],
  ['member-lost', /member.{0,30}(left|lost|leave|removed|down|offline)|peer.{0,20}(lost|down|left)|out of (the )?cluster/i], ['heartbeat', /heartbeat|hbdev/i], ['out-of-sync', /out of sync|not synchroni[sz]ed|sync.{0,30}fail|checksum.{0,30}(mismatch|differ)/i]];
function logKind(t) { for (const [k, re] of LOGKIND) if (re.test(t)) return k; return 'other'; }
/* model(reads, records, logs, now) - reads: [{ dev, name, via, site, ip, conn, at, self: {serial, hostname, firmware, model}, ha }]
 * records: the history; logs: [{ at, host, text, role, serial }] (the SIEM's HA event logs). */
function model(reads, records, logs, now) {
  const T = now || Date.now(), R = (reads || []).filter(Boolean);
  const inCluster = R.filter((r) => r.ha && r.ha.enabled), standalone = [], notRead = [];
  for (const r of R) {
    if (r.ha && r.ha.enabled) continue;
    if (r.ha && r.ha.enabled === false) standalone.push({ name: r.name, via: r.via, site: r.site || '', model: (r.self && r.self.model) || '', serial: (r.self && r.self.serial) || '', note: 'No HA: a single FortiGate (informational - a site that needs to stay up through a hardware fault needs a second unit in HA)', not_read: (r.ha.not_read || []).slice(0, 3) });
    else notRead.push({ name: r.name, via: r.via, site: r.site || '', at: r.at ? iso(r.at) : null, items: r.ha && r.ha.not_read && r.ha.not_read.length ? r.ha.not_read : [{ what: 'HA', path: PATHS.peer, why: r.conn === 'down' ? 'the FortiGate is not answering the platform' : r.no_key ? 'no API key - only reachability is read' : 'not read yet', fix: r.no_key ? 'Integration Hub → the FortiGate → Add API key (a read-only REST API admin)' : 'FortiGate Administration → the FortiGate → its read state' }] });
  }
  // one cluster per HA group: reads that share a member serial (and the group, where both were read) are merged
  const parent = inCluster.map((_, i) => i), find = (i) => (parent[i] === i ? i : (parent[i] = find(parent[i])));
  const sers = inCluster.map((r) => new Set((r.ha.members || []).map((m) => m.serial).concat(r.self && r.self.serial ? [r.self.serial] : []).filter(Boolean)));
  const gk = (r) => (r.ha.group_name != null || r.ha.group_id != null ? String(r.ha.group_name || '') + '#' + String(r.ha.group_id == null ? '' : r.ha.group_id) : null);
  for (let i = 0; i < inCluster.length; i++) for (let j = i + 1; j < inCluster.length; j++) {
    const share = [...sers[i]].some((s) => sers[j].has(s)), gi = gk(inCluster[i]), gj = gk(inCluster[j]);
    if (share && (gi == null || gj == null || gi === gj)) parent[find(j)] = find(i);
  }
  const groups = new Map(); inCluster.forEach((r, i) => { const k = find(i); (groups.get(k) || groups.set(k, []).get(k)).push(r); });
  const clusters = [];
  for (const rs of groups.values()) {
    rs.sort((a, b) => (b.at || 0) - (a.at || 0));
    const fresh = rs[0], H = fresh.ha, devs = rs.map((r) => r.dev);
    const withCfg = rs.find((r) => r.ha.settings) || null, S = withCfg ? withCfg.ha.settings : null;
    // members: the freshest read's list, each member's FortiOS from its own status read (a member added to the platform)
    const mem = new Map(); for (const r of rs.slice().reverse()) for (const m of r.ha.members || []) mem.set(m.serial, Object.assign({}, mem.get(m.serial) || {}, m, { firmware: m.firmware || (mem.get(m.serial) || {}).firmware || null }));
    const freshSet = new Set((H.members || []).map((m) => m.serial));
    for (const r of rs) if (r.self && r.self.serial && mem.has(r.self.serial)) { const m = mem.get(r.self.serial); m.firmware = (String(r.self.firmware || '').match(/\d+\.\d+\.\d+/) || [m.firmware])[0]; m.read_as = r.name; m.via = r.via; m.ip = r.ip || ''; m.heartbeat = r.ha.heartbeat || []; m.monitored = r.ha.monitored || []; }
    const members = [...mem.values()].filter((m) => freshSet.has(m.serial) || !H.peer_read).map((m) => ({ serial: m.serial, hostname: m.hostname || '', role: m.serial === H.primary ? 'primary' : m.role === 'primary' && H.primary ? 'secondary' : m.role, priority: m.priority, in_sync: m.in_sync, firmware: m.firmware || null, uptime_s: m.uptime_s,
      read_as: m.read_as || null, via: m.via || null, ip: m.ip || '', heartbeat: m.heartbeat || null, monitored: m.monitored || null, status: m.status || 'up' }));
    // split brain: two primaries in one read, or two readers (read within 10 minutes of each other) each with a different primary
    const recent = rs.filter((r) => r.ha.primary && (fresh.at || 0) - (r.at || 0) < 10 * MIN), prims = new Set(recent.map((r) => r.ha.primary));
    const split = rs.some((r) => r.ha.split_brain) || prims.size > 1;
    const recs = (records || []).filter((x) => devs.includes(x.dev)), hev = historyEvents(recs);
    const name = (fresh.ha.group_name || '').trim() || members.map((m) => m.hostname).filter(Boolean).sort()[0] || fresh.name;
    const id = ('ha-' + keyOf(fresh.ha.group_id == null ? 'x' : fresh.ha.group_id) + '-' + keyOf(devs.slice().sort()[0])).slice(0, 80);
    // the SIEM's HA event logs for any name of this cluster (the FortiGates' devname is their host name)
    const names = new Set([].concat(rs.map((r) => String(r.name).toLowerCase()), members.map((m) => String(m.hostname || '').toLowerCase())).filter(Boolean));
    const lg = (logs || []).filter((l) => names.has(String(l.host || '').toLowerCase())).map((l) => ({ kind: logKind(l.text), at: l.at, host: l.host, text: clip(l.text, 300), role: l.role || '', serial: l.serial || '', source: 'log' }));
    // a log line about a failover the history also saw gives its reason; it is not counted twice
    for (const e of hev.filter((x) => x.kind === 'failover')) { const l = lg.find((x) => x.kind === 'failover' && !x.merged && x.at >= (e.from_at || e.at) - 5 * MIN && x.at <= e.at + 5 * MIN); if (l) { l.merged = true; e.text = l.text; e.log_at = l.at; } }
    const events = hev.concat(lg).sort((a, b) => b.at - a.at);
    const failovers = events.filter((e) => e.kind === 'failover' && !e.merged);
    const last = failovers[0] || null;
    const c = { id, name, group_name: fresh.ha.group_name, group_id: fresh.ha.group_id, mode: (S && S.mode) || fresh.ha.mode, members, primary: H.primary || null,
      primary_name: H.primary ? ((members.find((m) => m.serial === H.primary) || {}).hostname || H.primary) : null, split_brain: split,
      settings: S ? { session_pickup: S.session_pickup, override: S.override, priority: S.priority, hbdev: S.hbdev, monitor: S.monitor, uptime_diff_margin: S.uptime_diff_margin, hb_interval: S.hb_interval, hb_lost_threshold: S.hb_lost_threshold, unicast: S.unicast, mgmt_reserved: S.mgmt_reserved } : null,
      heartbeat: withCfg ? withCfg.ha.heartbeat : [], monitored: withCfg ? withCfg.ha.monitored : [],
      reads: rs.map((r) => ({ name: r.name, via: r.via, site: r.site || '', ip: r.ip || '', at: r.at ? iso(r.at) : null, serial: (r.self && r.self.serial) || '', not_read: r.ha.not_read || [], fields: r.ha.fields || [] })),
      peer_read: rs.some((r) => r.ha.peer_read), site: rs.map((r) => r.site).find(Boolean) || '', in_sync: members.some((m) => m.in_sync === false) ? false : members.filter((m) => m.in_sync != null).length >= 2 ? true : null,
      last_failover: last ? { at: iso(last.at), from_at: last.from_at ? iso(last.from_at) : null, from: last.from_name || last.from || null, to: last.to_name || last.to || null, source: last.source, text: last.text || null } : null,
      timeline: events.filter((e) => T - e.at <= KEEP_MS).slice(0, 300).map((e) => Object.assign({}, e, { at: iso(e.at), from_at: e.from_at ? iso(e.from_at) : null })),
      not_read: [].concat(...rs.map((r) => (r.ha.not_read || []).map((x) => Object.assign({ fortigate: r.name }, x)))) };
    c.findings = findings(c, recs, failovers, T);
    c.worst = c.findings.reduce((w, f) => (SEV[f.severity] > SEV[w] ? f.severity : w), 'info');
    clusters.push(c);
  }
  clusters.sort((a, b) => SEV[b.worst] - SEV[a.worst] || a.name.localeCompare(b.name));
  const all = [].concat(...clusters.map((c) => c.findings));
  return { clusters, standalone, not_read: notRead,
    kpis: { clusters: clusters.length, members: clusters.reduce((n, c) => n + c.members.length, 0), out_of_sync: clusters.reduce((n, c) => n + c.members.filter((m) => m.in_sync === false).length, 0),
      failovers_7d: clusters.reduce((n, c) => n + c.timeline.filter((e) => e.kind === 'failover' && T - Date.parse(e.at) <= 7 * DAY).length, 0), split_brain: clusters.filter((c) => c.split_brain).length,
      critical: all.filter((f) => f.severity === 'critical').length, high: all.filter((f) => f.severity === 'high').length, standalone: standalone.length, not_read: notRead.length } };
}
const ago = (ms) => (ms < HOUR ? Math.max(1, Math.round(ms / MIN)) + ' min' : ms < 2 * DAY ? Math.round(ms / HOUR) + ' h' : Math.round(ms / DAY) + ' days');
const when = (ms) => iso(ms).replace('T', ' ').slice(0, 16) + ' UTC';
// the findings of one cluster: severity, why it matters and the fix (a GUI path); plan = the manual change plan that fixes it
function findings(c, recs, failovers, T) {
  const F = [], add = (severity, code, title, why, fix, extra) => F.push(Object.assign({ severity, code, title, why, fix }, extra || {}));
  const S = c.settings, M = c.members, label = (m) => m.hostname || m.serial;
  if (c.split_brain) add('critical', 'ha-split-brain', 'Split brain: two members both act as primary', 'The members cannot hear each other on the heartbeat links, so each takes over the traffic - sessions drop, addresses conflict and the configurations drift apart.', 'Restore the heartbeat now: check the heartbeat cables / switch ports (System → HA → Heartbeat interfaces) on both units. One unit steps back to secondary when they hear each other again; the next read confirms it.');
  // a member lost: fewer members than in the last 7 days of history, or than a cluster has (2)
  const wk = recs.filter((r) => T - Date.parse(r.at) <= 7 * DAY && r.enabled), most = Math.max(0, ...wk.map((r) => (r.members || []).length));
  const missing = new Set(); for (const r of wk) for (const m of r.members || []) if (!M.some((x) => x.serial === m.serial)) missing.add(m.hostname || m.serial);
  if (c.peer_read && (M.length < 2 || M.length < most)) add('critical', 'ha-member-lost', M.length < 2 ? 'Only one member in the cluster - no redundancy' : (most - M.length) + ' member(s) missing from the cluster' + (missing.size ? ': ' + [...missing].join(', ') : ''), 'The cluster runs on one unit: a fault on it stops the traffic of every site behind it.', 'On the primary, System → HA lists the members. Check the missing unit is powered on, its heartbeat cables and that it runs the same FortiOS; when it rejoins, the next read clears this.', { members_now: M.length, members_before: Math.max(most, 2) });
  // failovers: the primary changed (history or the HA event logs)
  const f24 = failovers.filter((e) => T - e.at <= DAY), f7 = failovers.filter((e) => T - e.at <= 7 * DAY);
  if (f7.length) { const e = f7[0];
    add(f24.length ? 'high' : 'medium', f7.length >= 3 ? 'ha-flapping' : 'ha-failover', (f7.length >= 3 ? f7.length + ' failovers in 7 days (flapping)' : 'Failover ' + ago(T - e.at) + ' ago') + ' - ' + (e.from_name || e.from ? (e.from_name || e.from) + ' → ' + (e.to_name || e.to) : 'primary changed'),
      'The primary changed at ' + when(e.at) + (e.from_at ? ' (between ' + when(e.from_at) + ' and then)' : '') + (e.text ? ' - the log says: ' + clip(e.text, 160) : '') + '. Sessions without session pickup dropped; a failover means the old primary lost a monitored link, its heartbeat or rebooted.',
      'Log & Report → Events → HA events for the reason; System → HA for the members\' uptime. ' + (f7.length >= 3 ? 'Repeated failovers: check the monitored interfaces and the heartbeat links, and whether override keeps taking the primary back.' : 'If it was not planned, check the old primary\'s monitored links and power.'), { at: iso(e.at), from: e.from_name || e.from || null, to: e.to_name || e.to || null, count_7d: f7.length, count_24h: f24.length }); }
  // out of sync, and for how long
  for (const m of M.filter((x) => x.in_sync === false)) { const s = outOfSyncSince(recs, m.serial), dur = s ? T - s.since : null;
    add(dur != null && dur < 30 * MIN ? 'medium' : 'high', 'ha-out-of-sync', label(m) + ' is out of sync with the primary' + (dur != null ? ' for ' + (s.at_least ? 'at least ' : '') + ago(dur) : ''), 'Its configuration checksum differs from the primary\'s: if it takes over now it runs an older configuration (rules, addresses, VPNs).',
      'System → HA: the member shows "Not synchronized". Compare the checksums (Dashboard → HA status, or the read-only CLI "diagnose sys ha checksum cluster"). If it stays out of sync, a person re-synchronises it on the FortiGate in a quiet period - plan it here.', { member: label(m), since: s ? iso(s.since) : null, plan: 'resync' }); }
  // heartbeat: one link only, or a link down
  if (S) {
    if (S.hbdev.length === 1) add('medium', 'ha-heartbeat-single', 'Only one heartbeat interface (' + S.hbdev[0].name + ')', 'If that one cable, port or switch fails, the units stop hearing each other and both become primary (split brain).', 'System → HA → Heartbeat interfaces: add a second interface on another port (and another path), with its own priority - plan it here.', { plan: 'second-heartbeat' });
    if (!S.hbdev.length) add('high', 'ha-heartbeat-none', 'No heartbeat interface configured', 'A cluster without a heartbeat link cannot work as a cluster.', 'System → HA → Heartbeat interfaces: select two interfaces - plan it here.', { plan: 'second-heartbeat' });
    if (!S.monitor.length) add('medium', 'ha-no-monitor', 'No monitored interfaces', 'A failed WAN or LAN cable on the primary does not move the traffic to the secondary - the cluster only fails over when the whole unit fails.', 'System → HA → Monitor interfaces: add the WAN and LAN ports whose failure should move the traffic - plan it here.', { plan: 'monitor-interfaces' });
    if (S.session_pickup === false && c.mode !== 'standalone') add('medium', 'ha-session-pickup-off', 'Session pickup is off - sessions drop on a failover', 'Every connection through the firewall (VPN, RDP, database, calls) is cut when the secondary takes over.', 'System → HA → Session pickup: Enable (it synchronises to the other member) - plan it here.', { plan: 'session-pickup' });
    if (S.override === true) add(failovers.filter((e) => T - e.at <= 7 * DAY).length >= 2 ? 'medium' : 'info', 'ha-override-on', 'Override is enabled', 'The unit with the higher priority takes the primary role back whenever it returns - a second failover each time (flapping risk). Informational unless failovers repeat.', 'System → HA: keep override only if the primary must always be the same unit; otherwise disable it - plan it here.', { plan: 'override-off' });
  }
  for (const m of M) { const down = [].concat((m.heartbeat || []).filter((h) => h.link === 'down').map((h) => 'heartbeat ' + h.name), (m.monitored || []).filter((h) => h.link === 'down').map((h) => 'monitored ' + h.name));
    if (down.length) add(down.some((x) => /^heartbeat/.test(x)) ? 'high' : 'medium', 'ha-link-down', label(m) + ': ' + down.join(', ') + ' down', /^heartbeat/.test(down[0]) ? 'A heartbeat link is down: one more failure and the units split.' : 'A monitored interface is down on this member.', 'Check the cable / switch port (Network → Interfaces shows the link) on ' + label(m) + '.', { member: label(m) }); }
  // FortiOS per member (known for the members the platform reads itself)
  const fw = [...new Set(M.map((m) => m.firmware).filter(Boolean))];
  if (fw.length > 1) add('high', 'ha-firmware-mismatch', 'Members run different FortiOS: ' + M.filter((m) => m.firmware).map((m) => label(m) + ' ' + m.firmware).join(', '), 'Members with different FortiOS do not synchronise and may not form the cluster after a reboot.', 'System → Firmware: run the same FortiOS on every member - upgrade the cluster as one in a window (a firmware plan here).', { plan: 'align-firmware' });
  const pr = M.map((m) => m.priority).filter((p) => p != null);
  if (pr.length >= 2 && new Set(pr).size < pr.length) add(S && S.override ? 'medium' : 'low', 'ha-priority-tie', 'Members have the same priority (' + pr[0] + ')', 'The primary is then chosen by uptime (and serial) - not by your choice' + (S && S.override ? '; with override on, the choice can flap.' : '.'), 'System → HA → Device priority: give the unit that should be primary the higher priority (e.g. 200 and 100) - plan it here.', { plan: 'priorities' });
  // read from one member only: when the members have their own management IPs, both should be added
  if (c.reads.length === 1 && M.length >= 2) { const other = M.filter((m) => !m.read_as).map(label);
    add('info', 'ha-single-read', 'Read through one member only (' + c.reads[0].name + ')', 'The other member' + (other.length ? ' (' + other.join(', ') + ')' : '') + ' is seen only through ' + c.reads[0].name + ': if that address stops answering, the platform loses the whole cluster - and its own FortiOS and links are not read.',
      'If the secondary has its own management IP (System → HA → Management interface reservation), add it too: + Add firewalls → the onboarding assistant.', { add_secondary: { link: ADD_LINK, members: other } }); }
  const nr = c.not_read.filter((x) => x.what !== 'HA settings and sync');
  if (nr.length) add('low', 'ha-not-read', 'Part of the HA state not read: ' + nr.map((x) => x.what + ' on ' + x.fortigate).join('; ').slice(0, 300), nr[0].why, nr[0].fix);
  return F.sort((a, b) => SEV[b.severity] - SEV[a.severity]);
}

/* ---------------- the manual four-eyes plans (a person applies them in the FortiGate GUI; the next read verifies) ---------------- */
const PLAN_TYPES = {
  'session-pickup': { title: 'Turn on session pickup', steps: ['FortiGate GUI on the primary: System → HA', 'Session pickup: Enable', 'OK - the setting synchronises to the other member'], verify: (c) => !!(c.settings && c.settings.session_pickup === true) },
  'second-heartbeat': { title: 'Add a second heartbeat link', steps: ['Cable a second port between the members (another path / switch where possible)', 'FortiGate GUI on the primary: System → HA → Heartbeat interfaces', 'Add the second port with its priority; OK'], verify: (c) => !!(c.settings && c.settings.hbdev.length >= 2) },
  'monitor-interfaces': { title: 'Monitor the WAN and LAN interfaces', steps: ['FortiGate GUI on the primary: System → HA → Monitor interfaces', 'Add the WAN and LAN ports whose failure should fail over; OK'], verify: (c) => !!(c.settings && c.settings.monitor.length >= 1) },
  'override-off': { title: 'Turn off override', steps: ['FortiGate GUI on the primary: System → HA', 'Override: Disable (CLI: config system ha / set override disable - typed by the person)', 'OK'], verify: (c) => !!(c.settings && c.settings.override === false) },
  priorities: { title: 'Give the members different priorities', steps: ['FortiGate GUI on each member: System → HA → Device priority', 'The unit that should be primary: the higher value (e.g. 200), the other lower (e.g. 100)'], verify: (c) => { const p = c.members.map((m) => m.priority).filter((x) => x != null); return p.length >= 2 && new Set(p).size === p.length; } },
  resync: { title: 'Re-synchronise the configuration', steps: ['In a quiet period, on the FortiGate: compare the checksums (Dashboard → HA status)', 'Re-synchronise the out-of-sync member following Fortinet\'s HA guide - done by the person on the FortiGate, never by the platform'], verify: (c) => c.members.length >= 2 && c.members.every((m) => m.in_sync === true) },
  'align-firmware': { title: 'Run the same FortiOS on every member', steps: ['Back up the configuration (FortiGate Administration → Back up now)', 'In the maintenance window: System → Firmware on the primary - the cluster upgrades its members one after the other'], verify: (c) => { const f = c.members.map((m) => m.firmware); return f.length >= 2 && f.every(Boolean) && new Set(f).size === 1; } },
};

/* ---------------- the engine ---------------- */
function createFgtHa({ state, netops, fmg, ch, config, log, now, dedupLan } = {}) {
  if (!state) throw new Error('fortigate ha needs state');
  const L = log || { info() {}, warn() {}, error() {} }, NOW = now || Date.now;
  const hist = state.collection('fgt_ha_history'), cur = state.collection('fgt_ha_cursor'), plans = state.collection('fgt_ha_plans');
  const NO = () => (typeof netops === 'function' ? netops() : netops), F = () => (typeof fmg === 'function' ? fmg() : fmg), CH = () => (typeof ch === 'function' ? ch() : ch);
  const db = (config && config.clickhouse && config.clickhouse.database) || 'siem';
  // every FortiGate the platform reads, with its HA read: standalone / FortiManager (fmg.js) and LAN (the network poller)
  function reads() {
    const out = []; let fl = [];
    const f = F(); if (f) { try { fl = f.fleet().devices || []; } catch (e) { L.warn('fortigate ha: the FortiGate fleet was not read', { err: clip(e.message, 160) }); fl = []; } }
    for (const d of fl) out.push({ dev: String(d.id || d.name), name: String(d.name || ''), via: d.via === 'direct' ? 'direct' : 'fmg', site: d.site || '', ip: d.ip || d.host || '', conn: d.conn, at: d.last_seen ? Date.parse(d.last_seen) : null,
      self: { serial: d.serial || '', hostname: d.hostname || '', firmware: d.firmware || '', model: d.model || '' }, ha: d.via === 'direct' ? d.ha || null : fromFmgDevice(d) });
    const n = NO();
    if (n && n.inventory && n.poller) {
      let lan = (n.inventory.list() || []).filter((d) => d && d.vendor === 'fortigate');
      if (dedupLan) { try { const keep = new Set(dedupLan(fl, lan.map((d) => ({ name: d.name, ip: d.ip, id: d.id, hostname: ((n.poller.snapshot(d.id) || {}).system || {}).name }))).map((x) => x.id)); lan = lan.filter((d) => keep.has(d.id)); } catch (e) { L.warn('fortigate ha: LAN de-duplication failed', { err: clip(e.message, 160) }); /* every LAN FortiGate is listed */ } }
      for (const d of lan) { const s = n.poller.snapshot(d.id) || null, sys = (s && s.system) || {};
        out.push({ dev: 'lan:' + d.id, name: String(d.name || d.id), via: 'lan', site: d.site || '', ip: d.ip || '', conn: s ? (s.ok ? 'up' : 'down') : 'unknown', at: s ? s.at : null, no_key: !!(s && (s.errors || []).some((e) => /credentials are not set/.test(e))),
          self: { serial: sys.serial || '', hostname: sys.name || '', firmware: sys.version || '', model: String(sys.model || '').trim() }, ha: s && s.ha && Array.isArray(s.ha.members) ? s.ha : null }); }
    }
    return out;
  }
  // the history: one record per reader when what it sees changes (the primary, the members, their sync), 90 days
  function record(R) {
    let n = 0;
    for (const r of R) {
      const ha = r.ha; if (!ha || !ha.peer_read || !r.at || r.via === 'fmg' && !ha.members.length) continue;
      const c = cur.get(r.dev); if (c && Date.parse(c.last_at) >= r.at) continue;   // this read is already counted
      if (!ha.enabled && !c) continue;                                              // a standalone FortiGate that never was in a cluster
      const sig = sigOf(ha);
      if (!c || c.sig !== sig) { hist.put(histRecord(r.dev, ha, r.at, c ? c.last_at : null)); n++; }
      cur.put({ id: r.dev, sig, last_at: iso(r.at) });
    }
    // retention: 90 days, but the latest record of each reader stays (what it sees now started then)
    const t = NOW(), latest = new Map(); for (const x of hist.all()) if (!latest.has(x.dev) || latest.get(x.dev).at < x.at) latest.set(x.dev, x);
    for (const x of hist.all((y) => t - Date.parse(y.at) > KEEP_MS)) if (latest.get(x.dev) !== x) hist.remove(x.id);
    return n;
  }
  // the FortiGate HA event logs the SIEM keeps (type=event subtype=ha, parse/fortigate.js keeps logdesc and the HA fields)
  async function haLogs() {
    const c = CH(); if (!c || typeof c.query !== 'function') return { state: 'unavailable', rows: [], why: 'the SIEM log store is not connected' };
    const p = { f: { type: 'Int64', value: NOW() - KEEP_MS } };
    try {
      const rows = await c.query(`/*q:fgt_ha_logs*/ SELECT toUnixTimestamp(ts) AS t, host, if(fields['logdesc'] != '', fields['logdesc'], '') AS d, message AS m, fields['ha_role'] AS role, fields['sn'] AS sn, fields['sync_status'] AS sy
        FROM ${db}.events WHERE ts >= fromUnixTimestamp64Milli({f:Int64}) AND src_type = 'fortigate' AND fields['subtype'] = 'ha' ORDER BY ts DESC LIMIT 1000`, p, { readonly: true, timeout_ms: 10000 });
      return { state: rows.length ? 'ok' : 'no-data', rows: rows.map((r) => ({ at: Number(r.t) * 1000, host: clip(r.host, 64), text: clip([r.d, r.m, r.sy ? 'sync ' + r.sy : ''].filter(Boolean).join(' - '), 300), role: clip(r.role, 30), serial: clip(r.sn, 32) })).filter((r) => Number.isFinite(r.at)),
        why: rows.length ? '' : 'No FortiGate HA event logs in the SIEM yet: send the FortiGate event logs (Log & Report → Log Settings → Event logging: System / HA) to the SIEM' };
    } catch (e) { L.warn('fortigate ha: HA event logs not read', { err: clip(e.message, 160) }); return { state: 'unavailable', rows: [], why: 'the SIEM log store did not answer' }; }
  }
  function verifyPlans(m) {
    const t = NOW(), out = [];
    for (const p of plans.all((x) => x.status === 'verifying')) {
      const c = m.clusters.find((x) => x.id === p.cluster) || m.clusters.find((x) => x.reads.some((r) => (p.devices || []).includes(r.name)));
      const T = PLAN_TYPES[p.type], readAt = c ? Math.max(0, ...c.reads.map((r) => (r.at ? Date.parse(r.at) : 0))) : 0;
      if (c && T && readAt > Date.parse(p.applied_at) && T.verify(c)) { out.push(plans.patch(p.id, (x) => Object.assign(x, { status: 'done', verified_at: iso(t), history: x.history.concat({ at: iso(t), by: 'system', what: 'verified by the read at ' + iso(readAt) }) }))); }
      else if (t - Date.parse(p.applied_at) > VERIFY_MS) out.push(plans.patch(p.id, (x) => Object.assign(x, { status: 'failed', error: c ? 'the reads since it was applied do not show it' : 'the cluster is not read any more', history: x.history.concat({ at: iso(t), by: 'system', what: 'not verified within 48 h' }) })));
    }
    for (const p of out) { L.info('fortigate ha: plan ' + p.status, { id: p.id, type: p.type }); try { if (typeof state.audit === 'function') state.audit({ by: 'system', role: 'system', ip: '', action: 'netops.fortigate_ha.plan.' + (p.status === 'done' ? 'verified' : 'not_verified'), target: p.id, detail: { type: p.type, cluster: p.cluster } }); } catch (e) { L.warn('fortigate ha: audit not written', { err: clip(e.message, 120) }); /* the plan state is kept; the log line records it */ } }
    return out;
  }
  const planList = () => plans.all().sort((a, b) => String(b.id).localeCompare(String(a.id)));
  function compute(logs) { const R = reads(); try { record(R); } catch (e) { L.warn('fortigate ha: history not recorded', { err: clip(e.message, 160) }); /* the view still shows the reads */ } const m = model(R, hist.all(), logs, NOW()); verifyPlans(m); return m; }
  // without the logs (the AI tool, the overview column, the attention list): the reads and the history only
  function viewSync() { const m = compute([]); return Object.assign(m, { plans: planList().slice(0, 100), plan_types: Object.fromEntries(Object.entries(PLAN_TYPES).map(([k, v]) => [k, { title: v.title, steps: v.steps }])) }); }
  async function view() {
    const lg = await haLogs(), m = compute(lg.rows);
    return Object.assign(m, { logs: { state: lg.state, count: lg.rows.length, why: lg.why }, plans: planList().slice(0, 100), plan_types: Object.fromEntries(Object.entries(PLAN_TYPES).map(([k, v]) => [k, { title: v.title, steps: v.steps }])),
      paths: PATHS, scope: SCOPE_FIX, at: iso(NOW()) });
  }
  // HA findings as the attention list's rows (GET /fortimanager/fleet, Operations Command's FortiGate source)
  function attention() { const m = compute([]); const out = []; for (const c of m.clusters) for (const f of c.findings.filter((x) => SEV[x.severity] >= SEV.medium)) out.push({ device: 'HA ' + c.name, serial: '', adom: '', severity: f.severity, code: f.code, title: f.title, fix: f.fix, cluster: c.id }); return out; }
  // per FortiGate (by the name it has in the platform): its cluster summary for the overview's HA column
  function byDevice(m) {
    const o = {}; m = m || compute([]);
    for (const c of m.clusters) { const up = c.members.length, total = Math.max(up, ...c.findings.filter((f) => f.code === 'ha-member-lost').map((f) => f.members_before || 2));
      for (const r of c.reads) o[r.name] = { cluster: c.id, name: c.name, mode: c.mode, members: total, up, down: total - up, in_sync: c.in_sync, last_failover: c.last_failover ? c.last_failover.at : null, worst: c.worst, split_brain: c.split_brain, findings: c.findings.filter((f) => SEV[f.severity] >= SEV.medium).map((f) => ({ code: f.code, severity: f.severity, title: f.title })) }; }
    for (const s of m.standalone) o[s.name] = { mode: 'standalone', members: 1, up: 1, down: 0, in_sync: null, last_failover: null, worst: 'info', findings: [] };
    return o;
  }
  /* a plan: proposed by a PERSON (operator), approved by a different person with the firewall approval scope, applied by a person */
  let seq = 0;
  function nextId() { if (!seq) for (const p of plans.all()) { const n = Number(String(p.id).replace(/^HAP-/, '')); if (n > seq) seq = n; } seq++; return 'HAP-' + String(seq).padStart(6, '0'); }
  function propose(p, by) {
    if (!SC.isHuman(by)) throw new HttpError(403, 'an HA change plan is proposed by a person - ' + clip(by, 60) + ' is a service / AI identity');
    const T = PLAN_TYPES[p.type]; if (!T) throw new HttpError(400, 'type: one of ' + Object.keys(PLAN_TYPES).join(', '));
    const m = viewSync(), c = m.clusters.find((x) => x.id === p.cluster); if (!c) throw new HttpError(400, 'cluster: not a FortiGate HA cluster the platform reads (' + (m.clusters.map((x) => x.id).join(', ') || 'none yet') + ')');
    if (T.verify(c)) throw new HttpError(409, c.name + ': the last read already shows "' + T.title + '" - nothing to plan');
    if (planList().some((x) => x.cluster === c.id && x.type === p.type && ['proposed', 'approved', 'verifying'].includes(x.status))) throw new HttpError(409, 'a plan for "' + T.title + '" on ' + c.name + ' is already open');
    const at = iso(NOW());
    return plans.put({ id: nextId(), type: p.type, title: T.title + ' - ' + c.name, steps: T.steps, cluster: c.id, cluster_name: c.name, devices: c.reads.map((r) => r.name), reason: p.reason, window: p.window || null,
      status: 'proposed', proposed_by: by, proposed_at: at, history: [{ at, by, what: 'proposed' }], manual: true, note: 'Applied by a person in the FortiGate GUI - the platform never writes an HA setting; the next read verifies it' });
  }
  function decide(id, decision, by, comment) {
    const c = plans.get(id); if (!c) throw new HttpError(404, 'plan not found');
    if (c.status !== 'proposed') throw new HttpError(409, 'only a proposed plan is decided (this one is ' + c.status + ')');
    if (String(by).toLowerCase() === String(c.proposed_by).toLowerCase()) throw new HttpError(403, 'four-eyes: the person who proposed a plan does not approve it');
    if (decision === 'rejected' && !(comment && comment.length >= 5)) throw new HttpError(400, 'comment: say why it is rejected (at least 5 characters)');
    const at = iso(NOW());
    return plans.patch(id, (x) => Object.assign(x, { status: decision, decided_by: by, decided_at: at, comment: comment || '', history: x.history.concat({ at, by, what: decision }) }));
  }
  function applied(id, by, note) {
    const c = plans.get(id); if (!c) throw new HttpError(404, 'plan not found');
    if (c.status !== 'approved') throw new HttpError(409, 'only an approved plan is marked applied (this one is ' + c.status + ')');
    if (!SC.isHuman(by)) throw new HttpError(403, 'a person applies the plan in the FortiGate GUI and marks it');
    const at = iso(NOW());
    return plans.patch(id, (x) => Object.assign(x, { status: 'verifying', applied_by: by, applied_at: at, applied_note: note || '', history: x.history.concat({ at, by, what: 'applied in the FortiGate GUI - waiting for the next read' }) }));
  }
  let timer = null;
  function start(ms) { if (timer) return; const job = guard('netops.fortigate_ha.record', () => { record(reads()); }); timer = setInterval(job, Math.max(60000, ms || 120000)); if (timer.unref) timer.unref(); }
  function stop() { if (timer) clearInterval(timer); timer = null; }
  return { reads, record, view, viewSync, attention, byDevice, propose, decide, applied, plans: planList, start, stop, haLogs };
}

function register(api, deps) {
  if (!deps.state) return;
  const P = prefixOf(deps), log = deps.log || { info() {}, warn() {}, error() {} };
  const H = deps.fgtHa || (deps.fgtHa = createFgtHa({ state: deps.state, netops: () => deps.netopsInstance || null, fmg: () => deps.fmgApi || null, ch: () => deps.ch || null, config: deps.config, log, now: deps.now, dedupLan: require('./fgt-admin').dedupLan }));
  if (!deps.noTimers && !deps.noTimer && typeof H.start === 'function') H.start(((deps.config && deps.config.netops) || {}).interval_s * 1000 || 120000);
  api.route('GET', `${P}/netops/fortigate-ha`, wrap(deps, null, async (ctx) => Object.assign(await H.view(), { role: ctx.role || 'viewer', user: ctx.user || '' })));
  api.route('GET', `${P}/netops/fortigate-ha/plans`, wrap(deps, null, () => ({ plans: H.plans(), types: Object.fromEntries(Object.entries(PLAN_TYPES).map(([k, v]) => [k, v.title])) })));
  api.route('POST', `${P}/netops/fortigate-ha/plans`, wrap(deps, 'operator', async (ctx) => {
    const b = body(ctx.body).oneOf('type', Object.keys(PLAN_TYPES), { required: true }).str('cluster', { required: true, max: 80, id: true }).str('reason', { required: true, min: 10, max: 600 })
      .str('window', { max: 16, re: /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/, msg: 'window: YYYY-MM-DDTHH:MM (the maintenance window)' }).done();
    const p = H.propose(b, ctx.user);
    audit(ctx, 'netops.fortigate_ha.plan.propose', p.id, { type: p.type, cluster: p.cluster, devices: p.devices });
    log.info('fortigate ha: plan proposed', { id: p.id, type: p.type });
    return p;
  }));
  api.route('POST', `${P}/netops/fortigate-ha/plans/:id/decide`, wrap(deps, 'approve:eng:security', async (ctx) => {
    const id = param(String(ctx.params.id || ''), 'id'), b = body(ctx.body).oneOf('decision', ['approved', 'rejected'], { required: true }).str('comment', { max: 400 }).done();
    const p = H.decide(id, b.decision, ctx.user, b.comment);
    audit(ctx, 'netops.fortigate_ha.plan.' + (b.decision === 'approved' ? 'approve' : 'reject'), p.id, { type: p.type, cluster: p.cluster, comment: b.comment || '' });
    return p;
  }));
  api.route('POST', `${P}/netops/fortigate-ha/plans/:id/applied`, wrap(deps, 'operator', async (ctx) => {
    const id = param(String(ctx.params.id || ''), 'id'), b = body(ctx.body).str('note', { max: 400 }).done();
    const p = H.applied(id, ctx.user, b.note);
    audit(ctx, 'netops.fortigate_ha.plan.applied', p.id, { type: p.type, cluster: p.cluster, note: b.note || '' });
    return p;
  }));
}

module.exports = { register, createFgtHa, parseHa, fromFmgDevice, model, findings, historyEvents, outOfSyncSince, histRecord, sigOf, hbList, whyNot, logKind, PATHS, PLAN_TYPES, SCOPE_FIX };
