// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * FortiGate Traffic Logging (ui/fortigate-logging.html) - do the FortiGates log the sessions the SOC needs, and do those logs reach
 * the SIEM? FortiOS's default for a rule is "logtraffic utm": only security events are logged, never an ordinary allowed session - so
 * who talks to the domain controllers over LDAPS, or anything else the SIEM should see, is simply not there.
 * Read only, through the same FortiManager / direct read as the firewall audit (fmg.readAudit: policies, address and service objects,
 * log settings). For each FortiGate:
 *   rules     every enabled accept rule with its logging: all sessions / security events only / none. WATCHED rules - those whose
 *             destination objects include a watched address (the domain controllers from LDAPS Clients, plus addresses an
 *             administrator adds) and whose services include a watched port (LDAP by default) - are named apart: "can carry it" when
 *             the objects resolve to it, "may carry it" when an object could not be resolved (FQDN, geography, a missing object)
 *   sending   where the device sends its logs (FortiAnalyzer, syslog - and whether syslog points at this platform)
 *   arriving  what the SIEM actually received from it in the last 24 hours: traffic logs, other logs (security / event), nothing
 * A fix is a PROPOSAL through the FortiManager four-eyes change "Log all traffic of the rule" (policy-edit, log-all): a different
 * person with the firewall approval scope approves it, FortiManager's separate write key runs it. A standalone FortiGate gets the
 * FortiOS commands to give its owner. Logging every session raises log volume - the page says which rules matter most.
 *   GET  {P}/netops/fgt-logging            analyst   the last check
 *   POST {P}/netops/fgt-logging/check      operator  read the FortiGates and the SIEM now               audited
 *   PUT  {P}/netops/fgt-logging/settings   admin     {watch:[ip | cidr], ports:[n], use_dcs}           audited
 *   POST {P}/netops/fgt-logging/propose    operator  {device, policyids[], reason} - four-eyes change   audited
 */
const ZYB_ORG = require('../util/brand');
const { body, isIp } = require('../util/check');

const H = 3600e3;
const LDAP_PORTS = [389, 636, 3268, 3269];
const arr = (v) => (Array.isArray(v) ? v : v == null ? [] : [v]);
const names = (v) => arr(v).map((x) => String(x && typeof x === 'object' ? x.name || x.q_origin_key || '' : x)).filter(Boolean);
const err = (status, msg) => Object.assign(new Error(msg), { status });
const NAME = /^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,62}$/;

// ---- IPv4 helpers: an address object or a watched entry becomes [lo, hi] ranges of 32-bit numbers
const ip2n = (ip) => { const p = String(ip).split('.').map(Number); return p.length === 4 && p.every((x) => Number.isInteger(x) && x >= 0 && x <= 255) ? ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3] : null; };
const maskBits = (m) => { if (/^\d{1,2}$/.test(String(m))) return Number(m); const n = ip2n(m); if (n === null) return null; let b = 0; for (let i = 31; i >= 0; i--) { if ((n >>> i) & 1) b++; else break; } return b; };
function rangeOf(ip, bits) { const n = ip2n(ip); if (n === null || bits === null || bits < 0 || bits > 32) return null; const size = 2 ** (32 - bits), lo = Math.floor(n / size) * size; return [lo, lo + size - 1]; }
function cidr(s) { const m = /^(\d+\.\d+\.\d+\.\d+)(?:\/(\d{1,2}))?$/.exec(String(s).trim()); return m ? rangeOf(m[1], m[2] === undefined ? 32 : Number(m[2])) : null; }
const ALL = [[0, 4294967295]];

// address objects -> ranges (null = cannot tell: fqdn, geography, dynamic, missing)
function addrResolver(sections) {
  const A = new Map(arr(sections.address).map((a) => [a.name, a])), G = new Map(arr(sections.addrgrp).map((g) => [g.name, g]));
  function one(n, depth) {
    if (/^(all|any)$/i.test(n)) return ALL;
    if (depth > 8) return null;
    const a = A.get(n);
    if (a) {
      const t = String(a.type || 'ipmask');
      if (t === 'ipmask' || (t === '' && a.subnet)) { const sp = String(a.subnet || '').trim().split(/\s+|\//); const r = rangeOf(sp[0], maskBits(sp[1] === undefined ? 32 : sp[1])); return r ? [r] : null; }
      if (t === 'iprange') { const lo = ip2n(a['start-ip']), hi = ip2n(a['end-ip']); return lo !== null && hi !== null ? [[lo, hi]] : null; }
      return null;
    }
    const g = G.get(n);
    if (g) { const out = []; for (const m of names(g.member)) { const r = one(m, depth + 1); if (r === null) return null; out.push(...r); } return out; }
    return null;
  }
  return (list) => { const out = []; let unknown = false; for (const n of names(list)) { const r = one(n, 0); if (r === null) unknown = true; else out.push(...r); } return { ranges: out, unknown }; };
}
// service objects -> TCP/UDP port ranges (null = cannot tell)
function svcResolver(sections) {
  const S = new Map(arr(sections.service).map((s) => [s.name, s])), G = new Map(arr(sections.service_group).map((g) => [g.name, g]));
  const parse = (txt) => String(txt || '').trim().split(/\s+/).filter(Boolean).map((x) => { const d = x.split(':')[0], m = /^(\d+)(?:-(\d+))?$/.exec(d); return m ? [Number(m[1]), Number(m[2] || m[1])] : null; }).filter(Boolean);
  function one(n, depth) {
    if (/^(ALL|any)$/i.test(n) || /^ALL_(TCP|UDP)$/i.test(n)) return [[0, 65535]];
    if (/^LDAP$/i.test(n)) return [[389, 389]];
    if (/^LDAP_UDP$/i.test(n)) return [[389, 389]];
    if (depth > 8) return null;
    const s = S.get(n);
    if (s) { const p = parse(s['tcp-portrange']).concat(parse(s['udp-portrange'])); return p.length ? p : String(s.protocol || '').toUpperCase() === 'IP' && !Number(s['protocol-number']) ? [[0, 65535]] : []; }
    const g = G.get(n);
    if (g) { const out = []; for (const m of names(g.member)) { const r = one(m, depth + 1); if (r === null) return null; out.push(...r); } return out; }
    return null;
  }
  return (list) => { const out = []; let unknown = false; for (const n of names(list)) { const r = one(n, 0); if (r === null) unknown = true; else out.push(...r); } return { ranges: out, unknown }; };
}
const hits = (ranges, points) => points.some((p) => ranges.some(([lo, hi]) => p[0] <= hi && p[1] >= lo));

const LOG = (v) => { const x = String(v || '').toLowerCase(); return x === 'all' ? 'all' : x === 'disable' ? 'none' : 'utm'; };   // '' = the FortiOS default, utm
const LABEL = { all: 'all sessions', utm: 'security events only', none: 'nothing' };

// ---- the analysis of one read: devices (fmg.readAudit), what the SIEM received per device, the watched addresses and ports
function analyse({ devices = [], arrived = {}, watch = [], ports = LDAP_PORTS, platformIp = '', fleet = [], now = Date.now() } = {}) {
  const W = watch.map((w) => ({ label: w.label || w.value, range: cidr(w.value) })).filter((w) => w.range), P = ports.map((p) => [p, p]);
  const out = devices.map((r) => {
    const d = r.dev || {}, S = r.sections || {}, unread = r.unread || {}, name = String(d.name || ''), fl = fleet.find((f) => f.name === name) || {};
    const ra = addrResolver(S), rs = svcResolver(S);
    const rules = [];
    for (const p of arr(S.policies)) {
      if (String(p.status || 'enable') === 'disable' || String(p.action || '') !== 'accept') continue;
      const dst = ra(p.dstaddr), svc = rs(p.service), log = LOG(p.logtraffic);
      let watched = 'no', which = [];
      if (W.length) {
        which = W.filter((w) => hits(dst.ranges, [w.range])).map((w) => w.label);
        const portHit = hits(svc.ranges, P);
        if (which.length && portHit) watched = 'yes';
        else if ((which.length || dst.unknown) && (portHit || svc.unknown)) watched = 'maybe';
      }
      rules.push({ id: Number(p.policyid), name: String(p.name || '').slice(0, 80), src: names(p.srcintf).join(', '), dst_intf: names(p.dstintf).join(', '), srcaddr: names(p.srcaddr).slice(0, 8), dstaddr: names(p.dstaddr).slice(0, 8), service: names(p.service).slice(0, 8),
        log, log_label: LABEL[log], log_start: String(p['logtraffic-start'] || '') === 'enable', watched, watches: which, unresolved: dst.unknown || svc.unknown });
    }
    rules.sort((a, b) => ({ yes: 0, maybe: 1, no: 2 }[a.watched] - { yes: 0, maybe: 1, no: 2 }[b.watched]) || ({ none: 0, utm: 1, all: 2 }[a.log] - { none: 0, utm: 1, all: 2 }[b.log]) || a.id - b.id);
    const faz = S.faz && !Array.isArray(S.faz) ? S.faz : {}, sys = S.syslog && !Array.isArray(S.syslog) ? S.syslog : {}, ls = S.log_setting && !Array.isArray(S.log_setting) ? S.log_setting : {};
    const dest = [];
    if (String(faz.status || '') === 'enable') dest.push({ kind: 'FortiAnalyzer', server: String(faz.server || ''), to_siem: false });
    if (String(sys.status || '') === 'enable') dest.push({ kind: 'syslog', server: String(sys.server || ''), to_siem: !!platformIp && String(sys.server || '') === platformIp, port: Number(sys.port) || 514 });
    const A = arrived[name] || { traffic: 0, other: 0 };
    const policiesRead = !unread.policies, logRead = !unread.faz || !unread.syslog;
    const findings = [];
    const watchedBad = rules.filter((x) => x.watched !== 'no' && x.log !== 'all'), none = rules.filter((x) => x.log === 'none'), utm = rules.filter((x) => x.log === 'utm');
    if (!policiesRead) findings.push({ sev: 'high', id: 'LOG-READ', text: 'The rules could not be read (' + String(unread.policies).slice(0, 80) + ') - nothing here is a pass.' });
    for (const x of watchedBad) findings.push({ sev: 'high', id: 'LOG-WATCH', policy: x.id, text: 'Rule ' + x.id + (x.name ? ' "' + x.name + '"' : '') + ' ' + (x.watched === 'yes' ? 'carries' : 'may carry') + ' traffic to ' + (x.watches.join(', ') || 'a watched address') + ' but logs ' + x.log_label + ' - those sessions never reach the SIEM.' });
    if (none.length) findings.push({ sev: 'high', id: 'LOG-NONE', text: none.length + ' accept rule(s) log nothing: ' + none.slice(0, 12).map((x) => x.id).join(', ') + (none.length > 12 ? '…' : '') + '.' });
    if (utm.length) findings.push({ sev: 'medium', id: 'LOG-UTM', text: utm.length + ' accept rule(s) log security events only (the FortiOS default) - allowed sessions are not logged.' });
    if (logRead && !dest.length) findings.push({ sev: 'high', id: 'LOG-DEST', text: 'The device sends its logs nowhere (no FortiAnalyzer, no syslog).' });
    if (dest.length && !dest.some((x) => x.to_siem) && dest.some((x) => x.kind === 'FortiAnalyzer')) findings.push({ sev: 'low', id: 'LOG-FAZ', text: 'Logs go to FortiAnalyzer' + (dest[0].server ? ' (' + dest[0].server + ')' : '') + ': it must forward them to the SIEM (FortiAnalyzer -> System Settings -> Log Forwarding).' });
    if (!A.traffic && !A.other) findings.push({ sev: 'high', id: 'LOG-NOTHING', text: 'The SIEM received nothing from this FortiGate in the last 24 hours.' });
    else if (!A.traffic) findings.push({ sev: 'high', id: 'LOG-NOTRAFFIC', text: 'The SIEM received ' + A.other + ' security / event log(s) but no traffic log in the last 24 hours.' });
    const state = !policiesRead ? 'unknown' : watchedBad.length || !A.traffic ? 'bad' : none.length || utm.length ? 'partial' : 'good';
    return { name, serial: d.serial || '', model: d.model || '', site: d.site || fl.site || '', adom: d.adom || '', via: d.via === 'direct' ? 'direct' : 'fortimanager', package: d.package || fl.package || '',
      state, rules, kpis: { accept: rules.length, all: rules.filter((x) => x.log === 'all').length, utm: utm.length, none: none.length, watched: rules.filter((x) => x.watched !== 'no').length, watched_bad: watchedBad.length },
      dest, arrived: A, findings, unread: Object.keys(unread), fix: watchedBad.length ? 'config firewall policy\n' + watchedBad.map((x) => '    edit ' + x.id + '\n        set logtraffic all\n    next').join('\n') + '\nend' : '' };
  }).sort((a, b) => ({ bad: 0, unknown: 1, partial: 2, good: 3 }[a.state] - { bad: 0, unknown: 1, partial: 2, good: 3 }[b.state]) || a.name.localeCompare(b.name));
  const sum = (k) => out.reduce((t, x) => t + (x.kpis[k] || 0), 0);
  return { at: new Date(now).toISOString(), devices: out, watch: W.map((w) => w.label), ports,
    kpis: { devices: out.length, good: out.filter((x) => x.state === 'good').length, traffic_arriving: out.filter((x) => x.arrived.traffic > 0).length, nothing_arriving: out.filter((x) => !x.arrived.traffic && !x.arrived.other).length,
      accept: sum('accept'), all: sum('all'), utm: sum('utm'), none: sum('none'), watched: sum('watched'), watched_bad: sum('watched_bad') } };
}

function createFgtLogging({ state, log, now, fmg, search } = {}) {
  const L = log || { info() {}, warn() {}, error() {} }, NOW = now || Date.now, iso = () => new Date(NOW()).toISOString();
  const C = state.collection('fgt_logging');
  const get = (id, d) => (C.get(id) || {}).v || d;
  const put = (id, v) => C.put({ id, v, at: iso() });
  const F = () => (typeof fmg === 'function' ? fmg() : fmg);
  const settings = () => get('settings', { watch: [], ports: LDAP_PORTS, use_dcs: true });
  // the domain controllers come from LDAPS Clients (same state store), each as a /32
  function watchList() {
    const st = settings(), out = st.watch.map((v) => ({ value: v, label: v }));
    if (st.use_dcs) { const lc = (state.collection('ldaps_clients').get('settings') || {}).v || {}; for (const d of arr(lc.dcs)) if (d && isIp(String(d.ip)) && !out.some((x) => x.value === d.ip)) out.push({ value: d.ip, label: d.name + ' (' + d.ip + ')' }); }
    return out;
  }
  function view() {
    const last = get('last', null), st = settings(), f = F();
    return Object.assign({ settings: st, watch_resolved: watchList().map((w) => w.label), fortimanager: f ? f.status() : null }, last || { at: null, devices: [], kpis: null });
  }
  function setSettings(b0) {
    const b = body(b0 || {}).list('watch', { max: 50, item: 'str', itemMax: 18, def: [] }).list('ports', { max: 20, def: LDAP_PORTS }).bool('use_dcs', { def: true }).done();
    const bad = b.watch.filter((w) => !cidr(w)); if (bad.length) throw err(400, 'watch: an IPv4 address or network (10.0.1.10 or 10.0.1.0/24): ' + bad.slice(0, 3).join(', '));
    const pb = b.ports.filter((p) => !Number.isInteger(p) || p < 1 || p > 65535); if (pb.length || !b.ports.length) throw err(400, 'ports: whole numbers 1-65535, at least one');
    const v = { watch: [...new Set(b.watch.map((w) => w.trim()))], ports: [...new Set(b.ports)], use_dcs: b.use_dcs }; put('settings', v); return v;
  }
  // what the SIEM received per FortiGate in the last 24 h: traffic logs and everything else
  async function arrivedNow() {
    const out = {}; if (!search || typeof search.top !== 'function') return { map: out, error: 'the event store is not available' };
    const t = NOW(), from = t - 24 * H;
    try {
      const all = await search.top({ q: 'src_type:fortigate', from, to: t, field: 'host', limit: 100 }), tr = await search.top({ q: 'src_type:fortigate AND fields.type:traffic', from, to: t, field: 'host', limit: 100 });
      for (const v of all.values || []) out[v.v] = { traffic: 0, other: v.n };
      for (const v of tr.values || []) { const o = out[v.v] || (out[v.v] = { traffic: 0, other: 0 }); o.traffic = v.n; o.other = Math.max(0, o.other - v.n); }
      return { map: out };
    } catch (e) { L.warn('fgt-logging: SIEM count failed', { err: String(e.message).slice(0, 120) }); return { map: out, error: 'the SIEM count failed (' + String(e.message).slice(0, 100) + ')' }; }
  }
  async function check(who) {
    const f = F(); if (!f || typeof f.readAudit !== 'function') throw err(409, 'FortiManager (or a standalone FortiGate) is not connected - connect it in FortiGate Fleet settings first');
    let devices; try { devices = await f.readAudit(); } catch (e) { throw err(502, 'the FortiGates could not be read: ' + String(e.message).slice(0, 160)); }
    const A = await arrivedNow();
    const r = analyse({ devices, arrived: A.map, watch: watchList(), ports: settings().ports, platformIp: String(ZYB_ORG.platform_ip || ''), fleet: (f.fleet && (f.fleet().devices || [])) || [], now: NOW() });
    r.by = who; r.siem_error = A.error || null; put('last', r); return view();
  }
  // a fix: one FortiManager four-eyes change per rule (log all traffic of the rule)
  function propose(b0, who) {
    const b = body(b0 || {}).str('device', { required: true, max: 63 }).list('policyids', { required: true, max: 50 }).str('reason', { required: true, min: 10, max: 600 }).done();
    if (!NAME.test(b.device)) throw err(400, 'device: a FortiGate name');
    const last = get('last', null), d = last && last.devices.find((x) => x.name === b.device);
    if (!d) throw err(409, 'device: ' + b.device + ' is not in the last check - press Check now');
    if (d.via === 'direct') throw err(409, b.device + ' is a standalone FortiGate (not in FortiManager) - give its owner the FortiOS commands shown on the page');
    const ids = [...new Set(b.policyids.map(Number))];
    for (const id of ids) { const x = d.rules.find((y) => y.id === id); if (!Number.isInteger(id) || !x) throw err(400, 'policyids: ' + id + ' is not an accept rule of ' + b.device + ' in the last check'); if (x.log === 'all') throw err(409, 'policyids: rule ' + id + ' already logs all sessions'); }
    const f = F(); if (!f || typeof f.propose !== 'function') throw err(409, 'FortiManager is not connected');
    const made = ids.map((id) => f.propose({ type: 'policy-edit', devices: [b.device], policyid: id, op: 'log-all', package: d.package || undefined, reason: b.reason }, who));
    return { proposed: made.map((c) => ({ id: c.id, title: c.title, status: c.status })), note: 'A different person with the firewall approval scope approves each change in FortiGate Fleet -> Changes.' };
  }
  return { view, check, setSettings, propose };
}

function register(api, deps) {
  if (!deps.state) return;
  const { wrap, audit, prefixOf } = require('../soc/routeutil');
  const P = prefixOf(deps);
  const X = deps.fgtLogging || createFgtLogging({ state: deps.state, log: deps.log, now: deps.now, fmg: () => deps.fmgApi || null, search: deps.search });
  api.route('GET', `${P}/netops/fgt-logging`, wrap(deps, 'analyst', () => X.view()));
  api.route('POST', `${P}/netops/fgt-logging/check`, wrap(deps, 'operator', async (ctx) => { body(ctx.body || {}).done(); const v = await X.check(ctx.user); audit(ctx, 'netops.fgt_logging.check', 'fortigates', { devices: v.kpis && v.kpis.devices, watched_bad: v.kpis && v.kpis.watched_bad, siem_error: v.siem_error }); return v; }));
  api.route('PUT', `${P}/netops/fgt-logging/settings`, wrap(deps, 'admin', (ctx) => { const v = X.setSettings(ctx.body); audit(ctx, 'netops.fgt_logging.settings', 'watch', v); return v; }));
  api.route('POST', `${P}/netops/fgt-logging/propose`, wrap(deps, 'operator', (ctx) => { const r = X.propose(ctx.body, ctx.user); audit(ctx, 'netops.fgt_logging.propose', String((ctx.body || {}).device), { changes: r.proposed.map((c) => c.id), reason: String((ctx.body || {}).reason || '').slice(0, 200) }); return r; }));
}

module.exports = { register, createFgtLogging, analyse, addrResolver, svcResolver, LDAP_PORTS };
