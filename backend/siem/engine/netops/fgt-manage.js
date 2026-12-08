// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * FortiGate Administration - Policy & Objects, FortiManager-style ({P} = /api/soc; registered after netops/fgt-admin.js).
 * Every FortiGate whichever way it is connected (FortiManager, standalone, LAN by management IP - the FortiGate Administration
 * fleet): its firewall policies with hit counts and last use, address objects and groups, services and groups, schedules - each
 * object with WHERE IT IS USED - and a policy lint (shadowed / conflict, any-any, no logging, no inspection, unused, disabled -
 * the Firewall & Security Device Audit's own rules, fw-audit.js). Read only, through the read access the FortiGate already has.
 *
 * Changes are PLANS: one of a fixed list of operations, every field validated, the exact calls previewed (FortiManager JSON-RPC
 * for a FortiGate managed by FortiManager - written into its ADOM / policy package, then the package is installed by the existing
 * install-package plan; FortiOS REST for a standalone or LAN FortiGate) WITH the rollback calls built from the object as it was
 * when proposed. A DIFFERENT named person approves (never the proposer, never the person who asked the AI, never a service or AI
 * identity); only the approver runs it; the object is read again first and the plan refused when it changed since; after the
 * write it is read back, and the rollback applied when the read-back does not show the change. Writes need, per FortiGate, a
 * WRITE key (standalone: the one in the Integration Hub; LAN: stored here, sealed in secrets.json; FortiManager: its write key)
 * AND writing switched on for that FortiGate by an administrator - off by default. The read key never writes.
 *   GET  {P}/netops/fortigate-admin/manage/devices/:id/objects  analyst   policies + lint + hits, objects + where used, when read
 *   POST {P}/netops/fortigate-admin/manage/devices/:id/read     operator  read now                                        audited
 *   GET  {P}/netops/fortigate-admin/manage/plans                analyst   ?device=&status=
 *   POST {P}/netops/fortigate-admin/manage/plans                operator  {device, type, reason, ...} → the plan + preview  audited
 *   POST {P}/netops/fortigate-admin/manage/plans/:id/decide     approve:eng:security, a different person {decision, comment} audited
 *   POST {P}/netops/fortigate-admin/manage/plans/:id/run        operator, the approver only                               audited
 *   GET  {P}/netops/fortigate-admin/manage/write                viewer    per FortiGate: write on / key set (never the key)
 *   PUT  {P}/netops/fortigate-admin/manage/devices/:id/write    admin     {enabled, key?, fingerprint256?} (key: LAN only)  audited
 * SD-WAN steering (netops/fgt-sdwan.js) adds its operation types (sdwan-rule-create / -edit / -status / -move / -delete, sdwan-sla-edit,
 * sdwan-member-edit) to the same fixed list: validated against the FortiGate's SD-WAN read, the same preview / rollback / four-eyes /
 * re-read / read-back path, plus an impact estimate from the traffic logs (counts only).
 */
const SF = require('../secretfile');
const { writeJsonAtomic } = require('../onboard/store');
const { body, param } = require('../util/check');
const { HttpError, wrap, audit, prefixOf } = require('../soc/routeutil');
const FA = require('./fw-audit');
const XA = require('./fgt-admin');
const SDW = require('./fgt-sdwan');

const NAME = /^[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,62}$/;          // FortiOS object names: no quote, slash, control character
const PNAME = /^[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,34}$/;         // a policy name is at most 35 characters
const INTF = /^[A-Za-z0-9][A-Za-z0-9._-]{0,34}$/;
const VDOM = /^[A-Za-z0-9_-]{1,31}$/;
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const FQDN = /^(?=.{1,253}$)(\*\.)?[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
const AI_ID = /^(ai|system|svc|service)[:._-]/i;
const KINDS = {
  address: { label: 'address', cmdb: 'firewall/address', fmg: 'obj/firewall/address' },
  addrgrp: { label: 'address group', cmdb: 'firewall/addrgrp', fmg: 'obj/firewall/addrgrp' },
  service: { label: 'service', cmdb: 'firewall.service/custom', fmg: 'obj/firewall/service/custom' },
  svcgrp: { label: 'service group', cmdb: 'firewall.service/group', fmg: 'obj/firewall/service/group' },
  policy: { label: 'policy', cmdb: 'firewall/policy', fmg: 'firewall/policy' },
};
const TYPES = {
  'policy-create': 'Add a firewall policy', 'policy-edit': 'Change a firewall policy', 'policy-move': 'Move a firewall policy', 'policy-status': 'Enable / disable a firewall policy', 'policy-delete': 'Delete a firewall policy',
  'address-create': 'Add an address', 'address-edit': 'Change an address', 'address-delete': 'Delete an address',
  'addrgrp-create': 'Add an address group', 'addrgrp-edit': 'Change an address group', 'addrgrp-delete': 'Delete an address group',
  'service-create': 'Add a service', 'service-edit': 'Change a service', 'service-delete': 'Delete a service',
  'svcgrp-create': 'Add a service group', 'svcgrp-edit': 'Change a service group', 'svcgrp-delete': 'Delete a service group',
};
Object.assign(TYPES, SDW.TYPES);   // SD-WAN steering: the same plans, their own validation (fgt-sdwan.js plan)
const isSd = (x) => String((x && x.type) || '').startsWith('sdwan-');
const POLICY_FIELDS = ['name', 'srcintf', 'dstintf', 'srcaddr', 'dstaddr', 'service', 'action', 'schedule', 'logtraffic', 'nat', 'status', 'comments'];
const bad = (m) => new HttpError(400, m);
const arr = (x) => (Array.isArray(x) ? x : []);
const names = (x) => arr(x).map((y) => String((y && y.name) || y || '')).filter(Boolean);

/* ------------------------------------------------------------------ pure: the objects of one FortiGate, as read */
function normObjects(raw) {
  const R = (k) => arr(raw && raw[k] && (raw[k].results !== undefined ? raw[k].results : raw[k]));
  const hits = new Map(R('hits').map((h) => [Number(h.policyid), h]));
  const policies = R('policies').map((p, i) => { const h = hits.get(Number(p.policyid));
    return { policyid: Number(p.policyid), seq: i, name: String(p.name || ''), status: p.status === 'disable' ? 'disable' : 'enable', action: String(p.action || 'deny'),
      srcintf: names(p.srcintf), dstintf: names(p.dstintf), srcaddr: names(p.srcaddr), dstaddr: names(p.dstaddr), service: names(p.service), schedule: names(p.schedule)[0] || (typeof p.schedule === 'string' ? p.schedule : 'always'),
      logtraffic: String(p.logtraffic || ''), nat: p.nat === 'enable' ? 'enable' : 'disable', comments: String(p.comments || '').slice(0, 255),
      utm: p['utm-status'] === 'enable' || !!(p['av-profile'] || p['ips-sensor'] || p['webfilter-profile'] || p['application-list']),
      hits: h ? Number(h.hit_count || 0) : null, last_used: h && Number(h.last_used) ? Number(h.last_used) * 1000 : null, bytes: h ? Number(h.bytes || 0) : null }; });
  const addresses = R('addresses').map((a) => ({ name: String(a.name || ''), type: String(a.type || 'ipmask'), subnet: String(a.subnet || ''), start_ip: String(a['start-ip'] || ''), end_ip: String(a['end-ip'] || ''), fqdn: String(a.fqdn || ''), comment: String(a.comment || '').slice(0, 255) }));
  const addrgrps = R('addrgrps').map((g) => ({ name: String(g.name || ''), member: names(g.member), comment: String(g.comment || '').slice(0, 255) }));
  const services = R('services').map((v) => ({ name: String(v.name || ''), protocol: String(v.protocol || ''), tcp: String(v['tcp-portrange'] || ''), udp: String(v['udp-portrange'] || ''), sctp: String(v['sctp-portrange'] || ''), category: String(v.category || ''), comment: String(v.comment || '').slice(0, 255) }));
  const svcgrps = R('svcgrps').map((g) => ({ name: String(g.name || ''), member: names(g.member), comment: String(g.comment || '').slice(0, 255) }));
  const schedules = R('schedules').map((s) => ({ name: String(s.name || ''), day: String(s.day || ''), start: String(s.start || ''), end: String(s.end || '') }));
  return { policies, addresses, addrgrps, services, svcgrps, schedules };
}
// where each object is used: policies (source / destination / service / schedule) and groups (members)
function whereUsed(O) {
  const W = {}, add = (n, ref) => { (W[n] = W[n] || []).push(ref); };
  for (const p of O.policies) { for (const n of p.srcaddr) add('address:' + n, { policy: p.policyid, field: 'srcaddr' }); for (const n of p.dstaddr) add('address:' + n, { policy: p.policyid, field: 'dstaddr' });
    for (const n of p.service) add('service:' + n, { policy: p.policyid, field: 'service' }); add('schedule:' + p.schedule, { policy: p.policyid, field: 'schedule' }); }
  for (const g of O.addrgrps) for (const n of g.member) add('address:' + n, { group: g.name });
  for (const g of O.svcgrps) for (const n of g.member) add('service:' + n, { group: g.name });
  return W;
}
const usedOf = (W, kind, n) => W[(kind === 'service' || kind === 'svcgrp' ? 'service:' : kind === 'schedule' ? 'schedule:' : 'address:') + n] || [];
// the policy lint: the audit's own analysis (fw-audit.js rules / shadowed) over what was read
function lint(O, interfaces) {
  const S = { policies: O.policies.map((p) => ({ policyid: p.policyid, name: p.name, status: p.status, action: p.action, srcintf: p.srcintf.map((n) => ({ name: n })), dstintf: p.dstintf.map((n) => ({ name: n })),
    srcaddr: p.srcaddr.map((n) => ({ name: n })), dstaddr: p.dstaddr.map((n) => ({ name: n })), service: p.service.map((n) => ({ name: n })), schedule: p.schedule, logtraffic: p.logtraffic, 'utm-status': p.utm ? 'enable' : 'disable' })),
    hits: O.policies.filter((p) => p.hits != null).map((p) => ({ policyid: p.policyid, hit_count: p.hits })) };
  const RL = FA.rules(S), sh = new Map(FA.shadowed(RL).map((x) => [x.id, x]));
  const wan = new Set(arr(interfaces).filter((i) => i.role === 'wan').map((i) => i.name).concat(['wan', 'wan1', 'wan2', 'virtual-wan-link', 'sdwan']));
  const ALL = (L) => L.includes('all'), SALL = (L) => L.includes('ALL');
  const out = {};
  for (const p of O.policies) { const f = [], acc = p.status === 'enable' && p.action === 'accept';
    if (acc && p.hits === 0) f.push('unused'); if (sh.has(p.policyid) && p.status === 'enable') f.push(sh.get(p.policyid).conflict ? 'conflict' : 'shadowed');
    if (acc && ALL(p.srcaddr) && ALL(p.dstaddr) && SALL(p.service)) f.push('any-any'); if (acc && (p.logtraffic === 'disable' || p.logtraffic === '')) f.push('no-log');
    if (acc && p.srcintf.some((i) => wan.has(i)) && !p.utm) f.push('no-inspection'); if (p.status === 'disable') f.push('disabled');
    out[p.policyid] = { flags: f, shadowed_by: sh.has(p.policyid) ? sh.get(p.policyid).by : null }; }
  return out;
}

/* ------------------------------------------------------------------ pure: validation of each field */
const nm = (v, f, re) => { const s = String(v == null ? '' : v).trim(); if (!(re || NAME).test(s)) throw bad(f + ': letters, digits, space . _ ( ) + - (no quotes or slashes), up to ' + ((re || NAME) === PNAME ? 35 : 63) + ' characters'); return s; };
const list = (v, f, re, max) => { if (!Array.isArray(v) || !v.length || v.length > (max || 50)) throw bad(f + ': a list of 1 - ' + (max || 50) + ' names'); return [...new Set(v.map((x, i) => nm(x, f + '[' + i + ']', re)))]; };
const oneOf = (v, f, L) => { if (!L.includes(v)) throw bad(f + ': one of ' + L.join(', ')); return v; };
const text = (v, f, max) => { const s = String(v == null ? '' : v); if (/[\u0000-\u001f\u007f"\\]/.test(s) || s.length > max) throw bad(f + ': up to ' + max + ' characters, no quotes, backslashes or control characters'); return s.trim(); };
function subnet(v, f) {
  const m = /^(\S+)\/(\d{1,2})$/.exec(String(v || '').trim()) || /^(\S+)\s+(\d+\.\d+\.\d+\.\d+)$/.exec(String(v || '').trim());
  if (!m || !IPV4.test(m[1])) throw bad(f + ': an IPv4 subnet such as 10.20.0.0/24 or a host 10.20.0.5/32');
  let bits = Number(m[2]); if (m[2].includes('.')) { if (!IPV4.test(m[2])) throw bad(f + ': the mask is not valid'); const n = m[2].split('.').reduce((a, x) => a * 256 + Number(x), 0); bits = 32 - Math.log2(2 ** 32 - n); if (!Number.isInteger(bits)) throw bad(f + ': the mask is not contiguous'); }
  if (!(bits >= 0 && bits <= 32)) throw bad(f + ': prefix length 0 - 32');
  const mask = bits === 0 ? 0 : (2 ** 32 - 2 ** (32 - bits)), ip = m[1].split('.').reduce((a, x) => a * 256 + Number(x), 0);
  if (ip % (2 ** (32 - bits)) !== 0) throw bad(f + ': ' + m[1] + '/' + bits + ' has host bits set - the network is ' + [0, 0, 0, 0].map((_, i) => Math.floor((ip - ip % (2 ** (32 - bits))) / 256 ** (3 - i)) % 256).join('.') + '/' + bits);
  return m[1] + ' ' + [0, 0, 0, 0].map((_, i) => Math.floor(mask / 256 ** (3 - i)) % 256).join('.');
}
function portrange(v, f) {
  const parts = String(v || '').trim().split(/\s+/).filter(Boolean); if (!parts.length || parts.length > 16) throw bad(f + ': 1 - 16 ports or ranges such as 443 or 8000-8080, separated by spaces');
  for (const p of parts) { const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(p); if (!m) throw bad(f + ': ' + p + ' is not a port or a range'); const a = +m[1], b = m[2] ? +m[2] : a; if (!(a >= 1 && b <= 65535 && a <= b)) throw bad(f + ': ' + p + ' - ports are 1 - 65535, low to high'); }
  return parts.join(' ');
}

/* ------------------------------------------------------------------ pure: a plan - what changes, its calls and its rollback */
function find(O, kind, key) {
  if (kind === 'policy') return O.policies.find((p) => p.policyid === Number(key)) || null;
  return ({ address: O.addresses, addrgrp: O.addrgrps, service: O.services, svcgrp: O.svcgrps })[kind].find((x) => x.name === key) || null;
}
const exists = (O, kind, n) => (kind === 'addr' ? n === 'all' || !!find(O, 'address', n) || !!find(O, 'addrgrp', n) : kind === 'svc' ? n === 'ALL' || !!find(O, 'service', n) || !!find(O, 'svcgrp', n) : n === 'always' || O.schedules.some((s) => s.name === n));
// FortiOS cmdb body of an object / a policy (the same field names FortiManager uses)
function toCmdb(kind, o) {
  const M = (L) => L.map((n) => ({ name: n }));
  if (kind === 'address') return o.type === 'fqdn' ? { name: o.name, type: 'fqdn', fqdn: o.fqdn, comment: o.comment || '' } : o.type === 'iprange' ? { name: o.name, type: 'iprange', 'start-ip': o.start_ip, 'end-ip': o.end_ip, comment: o.comment || '' } : { name: o.name, type: 'ipmask', subnet: o.subnet, comment: o.comment || '' };
  if (kind === 'addrgrp' || kind === 'svcgrp') return { name: o.name, member: M(o.member), comment: o.comment || '' };
  if (kind === 'service') { const b = { name: o.name, protocol: 'TCP/UDP/SCTP', comment: o.comment || '' }; if (o.tcp) b['tcp-portrange'] = o.tcp; if (o.udp) b['udp-portrange'] = o.udp; if (o.sctp) b['sctp-portrange'] = o.sctp; return b; }
  const b = {}; for (const k of POLICY_FIELDS) if (o[k] !== undefined) b[k] = ['srcintf', 'dstintf', 'srcaddr', 'dstaddr', 'service'].includes(k) ? M(o[k]) : k === 'schedule' ? o[k] : o[k];
  if (o.policyid != null) b.policyid = o.policyid; return b;
}
function policyFields(p, O, partial) {
  const out = {}, has = (k) => p[k] !== undefined && p[k] !== null && p[k] !== '';
  if (!partial || has('name')) out.name = nm(p.name, 'name', PNAME);
  for (const k of ['srcintf', 'dstintf']) if (!partial || has(k)) out[k] = list(p[k], k, INTF, 16);
  for (const k of ['srcaddr', 'dstaddr']) if (!partial || has(k)) { out[k] = list(p[k], k, NAME, 50); const miss = out[k].filter((n) => !exists(O, 'addr', n)); if (miss.length) throw bad(k + ': not an address or group on this FortiGate: ' + miss.slice(0, 5).join(', ') + ' (add it first)'); }
  if (!partial || has('service')) { out.service = list(p.service, 'service', NAME, 50); const miss = out.service.filter((n) => !exists(O, 'svc', n)); if (miss.length) throw bad('service: not a service or group on this FortiGate: ' + miss.slice(0, 5).join(', ')); }
  if (!partial || has('action')) out.action = oneOf(p.action, 'action', ['accept', 'deny']);
  if (!partial || has('schedule')) { out.schedule = nm(p.schedule || 'always', 'schedule'); if (!exists(O, 'sched', out.schedule)) throw bad('schedule: not a schedule on this FortiGate: ' + out.schedule); }
  if (!partial || has('logtraffic')) out.logtraffic = oneOf(p.logtraffic || 'all', 'logtraffic', ['all', 'utm', 'disable']);
  if (!partial || has('nat')) out.nat = oneOf(p.nat || 'disable', 'nat', ['enable', 'disable']);
  if (!partial || has('status')) out.status = oneOf(p.status || 'enable', 'status', ['enable', 'disable']);
  if (has('comments')) out.comments = text(p.comments, 'comments', 255);
  if (partial && !Object.keys(out).length) throw bad('fields: name at least one policy field to change (' + POLICY_FIELDS.join(', ') + ')');
  return out;
}
function objectFields(kind, p, O, name) {
  if (kind === 'address') {
    const type = oneOf(p.addr_type || 'ipmask', 'addr_type', ['ipmask', 'iprange', 'fqdn']), o = { name, type, comment: p.comment ? text(p.comment, 'comment', 255) : '' };
    if (type === 'ipmask') o.subnet = subnet(p.subnet, 'subnet');
    if (type === 'iprange') { if (!IPV4.test(String(p.start_ip || '')) || !IPV4.test(String(p.end_ip || ''))) throw bad('start_ip / end_ip: two IPv4 addresses'); o.start_ip = p.start_ip; o.end_ip = p.end_ip; }
    if (type === 'fqdn') { if (!FQDN.test(String(p.fqdn || ''))) throw bad('fqdn: a host name such as portal.example.com'); o.fqdn = String(p.fqdn).toLowerCase(); }
    return o;
  }
  if (kind === 'addrgrp' || kind === 'svcgrp') {
    const member = list(p.member, 'member', NAME, 300), miss = member.filter((n) => !exists(O, kind === 'addrgrp' ? 'addr' : 'svc', n) || n === 'all' || n === 'ALL');
    if (miss.length) throw bad('member: not an ' + (kind === 'addrgrp' ? 'address' : 'service') + ' on this FortiGate (or "all"): ' + miss.slice(0, 5).join(', '));
    if (member.includes(name)) throw bad('member: a group cannot contain itself');
    return { name, member, comment: p.comment ? text(p.comment, 'comment', 255) : '' };
  }
  const o = { name, comment: p.comment ? text(p.comment, 'comment', 255) : '' };
  if (p.tcp) o.tcp = portrange(p.tcp, 'tcp'); if (p.udp) o.udp = portrange(p.udp, 'udp'); if (p.sctp) o.sctp = portrange(p.sctp, 'sctp');
  if (!o.tcp && !o.udp && !o.sctp) throw bad('tcp / udp / sctp: at least one port or range');
  return o;
}
// the calls for one operation: FortiOS REST (standalone / LAN) and FortiManager JSON-RPC (managed: ADOM objects / package)
function calls(op, kind, key, data, ctx) {
  const K = KINDS[kind], E = encodeURIComponent, v = ctx.vdom ? '?vdom=' + E(ctx.vdom) : '', base = '/api/v2/cmdb/' + K.cmdb;
  const fmgBase = kind === 'policy' ? '/pm/config/adom/' + ctx.adom + '/pkg/' + ctx.package + '/' + K.fmg : '/pm/config/adom/' + ctx.adom + '/' + K.fmg;
  if (op === 'create') return { fortios: [{ method: 'POST', path: base + v, body: data }], fmg: [{ method: 'add', url: fmgBase, data }] };
  if (op === 'update') return { fortios: [{ method: 'PUT', path: base + '/' + E(key) + v, body: data }], fmg: [{ method: 'update', url: fmgBase + '/' + E(key), data }] };
  if (op === 'delete') return { fortios: [{ method: 'DELETE', path: base + '/' + E(key) + v }], fmg: [{ method: 'delete', url: fmgBase + '/' + E(key) }] };
  if (op === 'move') return { fortios: [{ method: 'PUT', path: base + '/' + E(key) + '?action=move&' + data.where + '=' + Number(data.target) + (ctx.vdom ? '&vdom=' + E(ctx.vdom) : '') }], fmg: [{ method: 'move', url: fmgBase + '/' + E(key), option: data.where, target: String(Number(data.target)) }] };
  throw bad('operation not supported');
}
/* plan(O, p, ctx) - validates p against what the FortiGate has (O) and returns { type, kind, op, key, data, before, title, calls,
   rollback, verify }. ctx: { via: 'fmg' | 'direct' | 'lan', adom?, package?, vdom? }. Nothing here touches a device. */
function plan(O, p, ctx) {
  if (!TYPES[p.type] || isSd(p)) throw bad('type: one of ' + Object.keys(TYPES).filter((t) => !isSd({ type: t })).join(', '));
  const [kind, verb] = p.type.split('-'), K = KINDS[kind];
  if (ctx.via === 'fmg' && kind === 'policy' && !ctx.package) throw bad('package: this FortiGate\'s policy package is not known yet (FortiManager poll) - the policy is changed in its package');
  const W = whereUsed(O), out = { type: p.type, kind, title: TYPES[p.type] };
  if (kind === 'policy') {
    if (verb === 'create') { const f = policyFields(p, O, false); if (O.policies.some((x) => x.name && x.name === f.name)) throw bad('name: a policy named ' + f.name + ' already exists');
      Object.assign(out, { op: 'create', key: null, data: toCmdb('policy', f), before: null, title: 'Add policy "' + f.name + '" (' + f.srcaddr.join(',') + ' → ' + f.dstaddr.join(',') + ' ' + f.service.join(',') + ' ' + f.action + ')' }); }
    else {
      const id = Number(p.policyid); if (!Number.isInteger(id) || id < 0 || id > 1e6) throw bad('policyid: the policy id (a whole number)');
      const cur = find(O, 'policy', id); if (!cur) throw bad('policyid: policy ' + id + ' is not on this FortiGate (read it again if it was just added)');
      out.key = id; out.before = cur;
      if (verb === 'edit') { const f = policyFields(p, O, true), prev = {}; for (const k of Object.keys(f)) prev[k] = cur[k];
        if (Object.keys(f).every((k) => JSON.stringify(f[k]) === JSON.stringify(cur[k]))) throw bad('nothing to change: policy ' + id + ' already has these values');
        Object.assign(out, { op: 'update', data: toCmdb('policy', f), undo: toCmdb('policy', prev), title: 'Change policy ' + id + (cur.name ? ' "' + cur.name + '"' : '') + ': ' + Object.keys(f).join(', ') }); }
      if (verb === 'status') { const st = oneOf(p.status, 'status', ['enable', 'disable']); if (cur.status === st) throw bad('nothing to change: policy ' + id + ' is already ' + st + 'd');
        Object.assign(out, { op: 'update', data: { status: st }, undo: { status: cur.status }, title: (st === 'disable' ? 'Disable' : 'Enable') + ' policy ' + id + (cur.name ? ' "' + cur.name + '"' : '') }); }
      if (verb === 'move') { const where = oneOf(p.where, 'where', ['before', 'after']), t = Number(p.target); if (!find(O, 'policy', t) || t === id) throw bad('target: another policy id on this FortiGate');
        const seq = O.policies.map((x) => x.policyid), i = seq.indexOf(id), next = seq[i + 1], prevId = seq[i - 1];
        Object.assign(out, { op: 'move', data: { where, target: t }, undo: next != null ? { where: 'before', target: next } : { where: 'after', target: prevId }, title: 'Move policy ' + id + ' ' + where + ' ' + t }); }
      if (verb === 'delete') Object.assign(out, { op: 'delete', data: null, undo: toCmdb('policy', Object.assign({}, cur, { policyid: id })), title: 'Delete policy ' + id + (cur.name ? ' "' + cur.name + '"' : '') });
    }
  } else {
    const name = nm(p.name, 'name'), cur = find(O, kind, name);
    if (verb === 'create') { if (cur || (kind === 'address' && find(O, 'addrgrp', name)) || (kind === 'addrgrp' && find(O, 'address', name)) || (kind === 'service' && find(O, 'svcgrp', name)) || (kind === 'svcgrp' && find(O, 'service', name))) throw bad('name: ' + name + ' already exists on this FortiGate');
      Object.assign(out, { op: 'create', key: null, data: toCmdb(kind, objectFields(kind, p, O, name)), before: null, title: 'Add ' + K.label + ' ' + name }); }
    else {
      if (!cur) throw bad('name: no ' + K.label + ' named ' + name + ' on this FortiGate');
      out.key = name; out.before = cur;
      if (verb === 'edit') { const d = toCmdb(kind, objectFields(kind, p, O, name)); if (JSON.stringify(d) === JSON.stringify(toCmdb(kind, cur))) throw bad('nothing to change: ' + name + ' already has these values');
        Object.assign(out, { op: 'update', data: d, undo: toCmdb(kind, cur), title: 'Change ' + K.label + ' ' + name }); }
      if (verb === 'delete') { const u = usedOf(W, kind, name);
        // the safe-delete check: an object still in use is not deleted - the plan says where it is used
        if (u.length) throw bad('in use - ' + name + ' is used by ' + u.slice(0, 8).map((r) => (r.policy != null ? 'policy ' + r.policy + ' (' + r.field + ')' : 'group ' + r.group)).join(', ') + (u.length > 8 ? ' and ' + (u.length - 8) + ' more' : '') + ' - remove it there first');
        Object.assign(out, { op: 'delete', data: null, undo: toCmdb(kind, cur), title: 'Delete ' + K.label + ' ' + name }); }
    }
  }
  out.calls = calls(out.op, kind, out.key, out.data, ctx);
  const rk = out.op === 'create' ? (kind === 'policy' ? null : out.data.name) : out.key;
  out.rollback = out.op === 'create' ? (rk != null ? calls('delete', kind, rk, null, ctx) : { fortios: [], fmg: [], note: 'the new policy is deleted by its id once it is known (read back after the write)' })
    : out.op === 'delete' ? calls('create', kind, null, out.undo, ctx) : out.op === 'move' ? calls('move', kind, out.key, out.undo, ctx) : calls('update', kind, out.key, out.undo, ctx);
  return out;
}
const sameAs = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/* ------------------------------------------------------------------ the module */
const READS = { policies: '/api/v2/cmdb/firewall/policy', hits: '/api/v2/monitor/firewall/policy', addresses: '/api/v2/cmdb/firewall/address', addrgrps: '/api/v2/cmdb/firewall/addrgrp',
  services: '/api/v2/cmdb/firewall.service/custom', svcgrps: '/api/v2/cmdb/firewall.service/group', schedules: '/api/v2/cmdb/firewall.schedule/recurring', interfaces: '/api/v2/cmdb/system/interface' };

function createFgtManage(deps) {
  const state = deps.state, L = deps.log || { info() {}, warn() {}, error() {} }, now = deps.now || Date.now, config = deps.config || {};
  const cache = state.collection('fgt_objects'), plans = state.collection('fgt_plans'), setc = state.collection('fgt_manage'), sdc = state.collection('fgt_sdwan');
  const F = () => deps.fmgApi || null, N = () => deps.netopsInstance || null, H = deps.fgtHttp || require('./http');
  const secPath = (config._paths && config._paths.secrets) || null;
  const writeKeys = () => (config.secrets && config.secrets.netops && config.secrets.netops.fgt_write) || {};
  const settings = () => setc.get('settings') || { id: 'settings', write: {} };
  const iso = () => new Date(now()).toISOString();

  // every FortiGate of FortiGate Administration, with how it is reached
  function devices() {
    const f = F(), fl = f ? f.fleet().devices : [], n = N();
    const lan = n && n.inventory && n.poller ? XA.dedupLan(fl, XA.lanFortigates(n.inventory.list(), (id) => n.poller.snapshot(id), now())) : [];
    return fl.map((d) => ({ id: d.name, name: d.name, via: d.via === 'direct' ? 'direct' : 'fmg', adom: d.adom, package: d.package || null, ip: d.ip }))
      .concat(lan.map((d) => ({ id: d.id, name: d.name, via: 'lan', inv_id: d.inv_id, ip: d.ip })));
  }
  function dev(id) { const d = devices().find((x) => x.id === id || x.name === id); if (!d) throw new HttpError(404, 'FortiGate not found: ' + id); return d; }
  function vdomOf(d) { const v = (settings().vdom || {})[d.id]; return v && VDOM.test(v) ? v : null; }
  // the LAN FortiGate's API: its READ key from the inventory; writes with the WRITE key stored here (sealed)
  async function lanCall(d, method, p, b, write) {
    const n = N(), cred = (n.inventory.credentials(d.inv_id) || {}).api || {}, dv = n.inventory.get(d.inv_id) || {};
    const key = write ? (writeKeys()[d.inv_id] || {}).key : cred.token;
    if (!key) throw new HttpError(409, write ? d.name + ' has no write key - an administrator adds one (FortiGate Administration → the FortiGate → Write access)' : d.name + ' has no API key - Integration Hub → the FortiGate → Add API key');
    const tls = write ? { fingerprint256: (writeKeys()[d.inv_id] || {}).fingerprint256 || (cred.tls && cred.tls.fingerprint256) } : cred.tls || {};
    const r = await H.getRaw('https://' + (dv.api_host || dv.ip) + ':' + (cred.port || 443) + p, { method, timeoutMs: 20000, body: b == null ? undefined : JSON.stringify(b), headers: Object.assign({ Authorization: 'Bearer ' + key }, b == null ? {} : { 'Content-Type': 'application/json' }), tls });
    if (r.status === 401 || r.status === 403) throw new HttpError(502, d.name + ' refused the ' + (write ? 'write' : 'read') + ' key (HTTP ' + r.status + ')');
    if (r.status === 404 && method === 'GET') return null;
    if (r.status >= 300) throw new HttpError(502, d.name + ' answered HTTP ' + r.status + ' for ' + method + ' ' + p.split('?')[0] + (r.json && r.json.cli_error ? ': ' + String(r.json.cli_error).slice(0, 160) : ''));
    return r.json || {};
  }
  // the configuration backup as text (fgt-config.js): a LAN FortiGate with its READ key, the others through fmg.js
  async function readText(id, p) {
    const d = dev(id);
    if (d.via !== 'lan') return F().deviceText(d.name, p);
    if (!/^\/api\/v2\/monitor\/system\/config\/backup\?scope=(global|vdom)(&vdom=[A-Za-z0-9_-]{1,31})?$/.test(p)) throw bad('not an allowed FortiOS text read');
    const n = N(), cred = (n.inventory.credentials(d.inv_id) || {}).api || {}, dv = n.inventory.get(d.inv_id) || {};
    if (!cred.token) throw new HttpError(409, d.name + ' has no API key - Integration Hub → the FortiGate → Add API key');
    const r = await H.getRaw('https://' + (dv.api_host || dv.ip) + ':' + (cred.port || 443) + p, { timeoutMs: 30000, headers: { Authorization: 'Bearer ' + cred.token }, tls: cred.tls || {}, maxBytes: 16 * 1024 * 1024 });
    if (r.status === 401 || r.status === 403) throw new HttpError(502, d.name + ' refused the read key for the configuration backup (HTTP ' + r.status + ') - the REST API admin profile needs read access to System');
    if (r.status !== 200) throw new HttpError(502, d.name + ' answered HTTP ' + r.status + ' for the configuration backup');
    return r.text || '';
  }
  async function readPath(d, p) {
    if (d.via === 'lan') return lanCall(d, 'GET', p, null, false);
    return F().deviceGet(d.name, p);
  }
  // read every object of one FortiGate (each part on its own: one that fails is said, the others still show)
  async function read(id, who) {
    const d = dev(id), v = vdomOf(d), raw = {}, errors = [];
    for (const [k, p] of Object.entries(READS)) { try { raw[k] = await readPath(d, p + (v ? '?vdom=' + encodeURIComponent(v) : '')); } catch (e) { errors.push(k + ': ' + String(e.message).slice(0, 200)); } }
    const O = normObjects(raw), ifs = arr(raw.interfaces && raw.interfaces.results).map((i) => ({ name: String(i.name || ''), role: String(i.role || '') }));
    const doc = Object.assign({ id: d.id, at: iso(), by: who || 'system', via: d.via, vdom: v, errors, interfaces: ifs }, O);
    cache.put(doc); if (errors.length) L.warn('fortigate manage: parts not read', { device: d.name, n: errors.length });
    return doc;
  }
  function objects(id) {
    const d = dev(id), c = cache.get(d.id);
    if (!c) return { device: d.name, via: d.via, read: false, note: 'Not read yet - Read now (operator) reads its policies and objects.' };
    const W = whereUsed(c), LT = lint(c, c.interfaces);
    const withUse = (kind, L2) => L2.map((o) => Object.assign({}, o, { used_by: usedOf(W, kind, o.name).slice(0, 50), used: usedOf(W, kind, o.name).length }));
    const pol = c.policies.map((p) => Object.assign({}, p, LT[p.policyid] || { flags: [] }));
    const cnt = (f) => pol.filter((p) => p.flags.includes(f)).length;
    return { device: d.name, via: d.via, read: true, at: c.at, errors: c.errors, vdom: c.vdom, policies: pol, addresses: withUse('address', c.addresses), addrgrps: withUse('addrgrp', c.addrgrps),
      services: withUse('service', c.services), svcgrps: withUse('svcgrp', c.svcgrps), schedules: withUse('schedule', c.schedules),
      lint: { any_any: cnt('any-any'), no_log: cnt('no-log'), no_inspection: cnt('no-inspection'), unused: cnt('unused'), shadowed: cnt('shadowed'), conflict: cnt('conflict'), disabled: cnt('disabled') },
      unused_objects: withUse('address', c.addresses).concat(withUse('addrgrp', c.addrgrps)).filter((o) => !o.used).map((o) => o.name).slice(0, 200), write: writeState(d) };
  }
  function writeState(d) {
    const on = !!((settings().write || {})[d.id] || {}).on, f = F();
    const key = d.via === 'lan' ? !!(writeKeys()[d.inv_id] || {}).key : d.via === 'direct' ? !!(f && f.directHasWriteKey(d.name)) : !!(f && f.fmgWriteOn());
    return { on, key, ready: on && key, how: d.via === 'fmg' ? 'FortiManager write key (Integration Hub → FortiManager), then the package is installed' : d.via === 'direct' ? 'the standalone FortiGate\'s write key (Integration Hub → the FortiGate → Edit)' : 'a write key stored here for this FortiGate' };
  }

  // ---- plans
  function nextId() { let m = 0; for (const x of plans.all()) { const k = Number(String(x.id).slice(5)); if (k > m) m = k; } return 'FGPL-' + String(m + 1).padStart(6, '0'); }
  function propose(p, by) {
    const d = dev(String(p.device || '')), sd = isSd(p), c = sd ? sdc.get(d.id) : cache.get(d.id);
    if (!c || (sd && !c.config)) throw new HttpError(409, d.name + (sd ? ': read its SD-WAN configuration first (SD-WAN steering → Read now)' : ': read its policies and objects first (Read now)'));
    const reason = String(p.reason || '').trim(); if (reason.length < 10 || reason.length > 600) throw bad('reason: say why, 10 - 600 characters');
    const pl = sd ? SDW.plan(c, p, { via: d.via, device: d.name, vdom: c.vdom }) : plan(c, p, { via: d.via, adom: d.adom, package: d.package, vdom: c.vdom });
    const doc = Object.assign(pl, { id: nextId(), device: d.name, device_id: d.id, via: d.via, adom: d.adom || null, package: d.package || null, vdom: c.vdom || null, read_at: c.at, reason,
      status: 'proposed', proposed_by: by, requested_by: p.requested_by ? String(p.requested_by).slice(0, 120) : null, proposed_at: iso(), history: [{ at: iso(), by, what: 'proposed' }],
      shown: d.via === 'fmg' ? 'fmg' : 'fortios', needs_install: d.via === 'fmg' });
    return plans.put(doc);
  }
  function mustPlan(id) { const x = plans.get(id); if (!x) throw new HttpError(404, 'plan not found'); return x; }
  function decide(id, decision, who, comment) {
    const x = mustPlan(id), by = String(who.user || '');
    if (x.status !== 'proposed') throw new HttpError(409, 'only a proposed plan is decided (this one is ' + x.status + ')');
    if (AI_ID.test(by) || String(who.role || '') === 'system') throw new HttpError(403, 'four-eyes: a service or AI identity never approves - a named person does');
    if (by.toLowerCase() === String(x.proposed_by).toLowerCase()) throw new HttpError(403, 'four-eyes: the person who proposed a plan does not approve it');
    if (x.requested_by && by.toLowerCase() === String(x.requested_by).toLowerCase()) throw new HttpError(403, 'four-eyes: the AI proposed this at your request - another person approves it');
    if (decision === 'rejected' && !(comment && String(comment).trim().length >= 5)) throw bad('comment: say why it is rejected');
    return plans.patch(id, (y) => Object.assign(y, { status: decision, decided_by: by, decided_at: iso(), comment: String(comment || '').slice(0, 400), history: y.history.concat([{ at: iso(), by, what: decision }]) }));
  }
  // one call on the device: FortiOS REST (standalone through fmg.js with its write key; LAN with the key stored here), or FortiManager
  async function exec(x, d, cl) {
    if (x.shown === 'fmg') { const extra = Object.assign({}, cl.data !== undefined ? { data: cl.data } : {}, cl.option ? { option: cl.option, target: cl.target } : {}); return F().fmgObjects(cl.method, cl.url, extra); }
    if (d.via === 'direct') return F().directWrite(d.name, cl.method, cl.path, cl.body);
    return lanCall(d, cl.method, cl.path, cl.body, true);
  }
  async function liveObject(x, d) {
    if (isSd(x)) return SDW.live(x, (p) => readPath(d, p));
    const v = x.vdom ? '?vdom=' + encodeURIComponent(x.vdom) : '', K = KINDS[x.kind];
    if (x.kind === 'policy' && x.op === 'move') { const j = await readPath(d, READS.policies + v); return arr(j && j.results).map((p) => Number(p.policyid)); }
    if (x.key == null) return null;
    const j = await readPath(d, '/api/v2/cmdb/' + K.cmdb + '/' + encodeURIComponent(x.key) + v); const r = j && (Array.isArray(j.results) ? j.results[0] : j.results);
    if (!r) return null; const O = normObjects({ [x.kind === 'policy' ? 'policies' : x.kind === 'address' ? 'addresses' : x.kind === 'addrgrp' ? 'addrgrps' : x.kind === 'service' ? 'services' : 'svcgrps']: [r] });
    return (x.kind === 'policy' ? O.policies : x.kind === 'address' ? O.addresses : x.kind === 'addrgrp' ? O.addrgrps : x.kind === 'service' ? O.services : O.svcgrps)[0] || null;
  }
  const strip = (o) => { if (!o) return o; const c = Object.assign({}, o); delete c.seq; delete c.hits; delete c.last_used; delete c.bytes; delete c.used_by; delete c.used; return c; };
  async function run(id, who) {
    const x = mustPlan(id), by = String(who.user || '');
    if (x.status !== 'approved') throw new HttpError(409, 'a plan runs only once approved (this one is ' + x.status + ')');
    if (by.toLowerCase() !== String(x.decided_by).toLowerCase()) throw new HttpError(403, 'the approver runs the plan (' + x.decided_by + ') - it is carried out as that person');
    const d = dev(x.device_id), ws = writeState(d);
    if (!ws.on) throw new HttpError(409, 'writing is switched off for ' + d.name + ' - an administrator switches it on (FortiGate Administration → the FortiGate → Write access)');
    if (!ws.key) throw new HttpError(409, d.name + ' has no write key yet - ' + ws.how);
    const end = (status, what, extra) => plans.patch(id, (y) => Object.assign(y, extra || {}, { status, done_at: iso(), history: y.history.concat([{ at: iso(), by, what }]) }));
    plans.patch(id, (y) => Object.assign(y, { status: 'running', run_by: by, run_at: iso(), history: y.history.concat([{ at: iso(), by, what: 'run' }]) }));
    // 1) read it again: a plan made on an object that changed since is not applied
    let live;
    try { live = await liveObject(x, d); } catch (e) { return end('failed', 'not read before the change: ' + e.message, { error: e.message }); }
    if (x.op === 'move') { if (!live.includes(Number(x.key)) || !live.includes(Number(x.data.target))) return end('failed', (isSd(x) ? 'the SD-WAN rules' : 'the policies') + ' changed since the plan - propose it again', { error: 'changed since proposed' }); }
    else if (x.op === 'create') { if (live) return end('failed', isSd(x) ? 'an SD-WAN rule with id ' + x.key + ' now exists - propose it again' : 'an object with this name now exists - propose it again', { error: 'changed since proposed' }); }
    else if (!live || !(isSd(x) ? SDW.unchanged(live, x.before) : sameAs(strip(live), strip(x.before)))) return end('failed', (live ? x.key + ' changed since the plan' : x.key + ' is no longer there') + ' - propose it again', { error: 'changed since proposed' });
    // 2) write, 3) read back - the rollback when it does not show
    const C2 = x.calls[x.shown] || [];
    try { for (const cl of C2) await exec(x, d, cl); }
    catch (e) { return end('failed', 'the FortiGate / FortiManager refused: ' + String(e.message).slice(0, 300), { error: e.message }); }
    if (x.shown === 'fmg') { if (isSd(x)) markSd(d.id); return end('done', isSd(x) ? 'written in FortiManager (the FortiGate\'s device database) - propose the install to send it to the FortiGate' : 'written in FortiManager (ADOM ' + x.adom + (x.kind === 'policy' ? ', package ' + x.package : '') + ') - propose the package install to send it to the FortiGate', { needs_install: true }); }
    let after = null; try { after = await liveObject(Object.assign({}, x, x.op === 'create' && x.kind !== 'policy' && !isSd(x) ? { key: x.data.name } : {}), d); } catch (e) { after = undefined; /* the read-back failed: said below, not rolled back blindly */ }
    const ok = after === undefined ? null : isSd(x) ? SDW.verify(x, after) : x.op === 'delete' ? after === null : x.op === 'move' ? (() => { const i = after.indexOf(Number(x.key)), t = after.indexOf(Number(x.data.target)); return x.data.where === 'before' ? i === t - 1 : i === t + 1; })()
      : x.op === 'create' ? (x.kind === 'policy' ? true : !!after) : Object.keys(x.data).every((k) => { const a = toCmdb(x.kind, Object.assign({ name: after.name }, after))[k]; return a === undefined || sameAs(a, x.data[k]); });
    if (ok === false) {
      for (const cl of (x.rollback && x.rollback.fortios) || []) await exec(Object.assign({}, x, { shown: 'fortios' }), d, cl).catch((e) => { L.error('fortigate manage: rollback failed', { id, err: String(e.message).slice(0, 200) }); });
      return end('failed', 'the read-back did not show the change - rolled back', { error: 'verification failed', rolled_back: true });
    }
    if (isSd(x)) markSd(d.id); else cache.patch(d.id, (c) => Object.assign(c, { stale: true }));
    return end('done', ok === null ? 'written - not read back (the read failed); read the FortiGate again to check' : 'written and read back', {});
  }
  function markSd(id) { const S = deps.fgtSdwan; if (S && S.markStale) S.markStale(id); else if (sdc.get(id)) sdc.patch(id, (c) => Object.assign(c, { stale: true })); }
  // a plan with its impact estimate (SD-WAN: sessions / bytes / user count of the traffic it would move - counts only)
  async function proposeWithImpact(p, by) {
    const x = propose(p, by), S = deps.fgtSdwan; if (!isSd(x) || !S || !S.impact) return x;
    let imp; try { imp = await S.impact(x); } catch (e) { imp = { note: 'not estimated: ' + String(e.message).slice(0, 160) }; L.warn('fortigate manage: impact not estimated', { id: x.id, err: String(e.message).slice(0, 160) }); }
    return plans.patch(x.id, (y) => Object.assign(y, { impact: imp }));
  }
  function list(q) {
    return plans.all((x) => (!q.device || x.device === q.device || x.device_id === q.device) && (!q.status || x.status === q.status) && (!q.kind || (q.kind === 'sdwan') === isSd(x))).sort((a, b) => String(b.proposed_at).localeCompare(String(a.proposed_at))).slice(0, 200);
  }
  // ---- write access per FortiGate (administrator): on / off; a LAN FortiGate's write key sealed in secrets.json, never returned
  function setWrite(id, b, by) {
    const d = dev(id);
    if (b.key !== undefined) {
      if (d.via !== 'lan') throw bad('key: ' + (d.via === 'direct' ? 'a standalone FortiGate\'s write key is set in the Integration Hub (the FortiGate → Edit)' : 'a FortiManager-managed FortiGate is written through FortiManager\'s write key'));
      if (!/^[A-Za-z0-9]{20,64}$/.test(String(b.key))) throw bad('key: the FortiOS REST API key (20 - 64 letters and digits)');
      if (b.fingerprint256 && String(b.fingerprint256).replace(/[^0-9a-f]/gi, '').length !== 64) throw bad('fingerprint256: a SHA-256 certificate fingerprint');
      if (!secPath) throw new HttpError(500, 'secrets path unknown');
      let sec = {}; try { sec = SF.read(secPath) || {}; } catch (e) { if (e.code !== 'ENOENT') throw e; /* no secrets file yet: created here */ }
      sec.netops = sec.netops || {}; sec.netops.fgt_write = sec.netops.fgt_write || {};
      sec.netops.fgt_write[d.inv_id] = { key: String(b.key), fingerprint256: b.fingerprint256 ? String(b.fingerprint256).replace(/[^0-9a-f]/gi, '').toLowerCase() : undefined };
      writeJsonAtomic(secPath, sec); config.secrets = config.secrets || {}; config.secrets.netops = config.secrets.netops || {}; config.secrets.netops.fgt_write = sec.netops.fgt_write;
      L.info('fortigate manage: write key stored', { device: d.name, by });
    }
    if (b.enabled !== undefined) { const s = settings(); s.write = s.write || {}; s.write[d.id] = { on: !!b.enabled, by, at: iso() }; setc.put(Object.assign({ id: 'settings' }, s)); }
    if (b.vdom !== undefined) { if (b.vdom && !VDOM.test(String(b.vdom))) throw bad('vdom: a VDOM name (letters, digits, _ -)'); const s = settings(); s.vdom = s.vdom || {}; s.vdom[d.id] = b.vdom || null; setc.put(Object.assign({ id: 'settings' }, s)); }
    return Object.assign({ device: d.name }, writeState(d));
  }
  function writeView() { return devices().map((d) => Object.assign({ device: d.name, id: d.id, via: d.via }, writeState(d))); }
  return { devices, dev, read, readText, objects, propose, proposeWithImpact, decide, run, list, readPath: (id, p) => readPath(dev(id), p), vdomOf: (id) => vdomOf(dev(id)), setWrite, writeView, get: (id) => plans.get(id), plansOf: (id) => plans.all((x) => x.device_id === id), TYPES };
}

function register(api, deps) {
  if (!deps.state) return;
  const P = prefixOf(deps), M = deps.fgtManage || createFgtManage(deps); deps.fgtManage = M;
  const B = `${P}/netops/fortigate-admin/manage`, dId = (ctx) => param(String(ctx.params.id || ''), 'device'), pId = (ctx) => param(String(ctx.params.id || ''), 'plan');
  api.route('GET', `${B}/devices/:id/objects`, wrap(deps, 'analyst', (ctx) => M.objects(dId(ctx))));
  api.route('POST', `${B}/devices/:id/read`, wrap(deps, 'operator', async (ctx) => { body(ctx.body).done(); const r = await M.read(dId(ctx), ctx.user);
    audit(ctx, 'netops.fortigate.objects.read', r.id, { policies: r.policies.length, errors: r.errors.length }); return M.objects(r.id); }));
  api.route('GET', `${B}/plans`, wrap(deps, 'analyst', (ctx) => { const q = ctx.query || {}; return { plans: M.list({ device: q.device ? param(String(q.device), 'device') : '', status: q.status && ['proposed', 'approved', 'rejected', 'running', 'done', 'failed'].includes(q.status) ? q.status : '', kind: q.kind === 'sdwan' || q.kind === 'objects' ? q.kind : '' }), types: M.TYPES }; }));
  api.route('POST', `${B}/plans`, wrap(deps, 'operator', async (ctx) => {
    const src = ctx.body || {};
    const b = body(src).str('device', { required: true, max: 80, re: /^[A-Za-z0-9_.:-]{1,80}$/, msg: 'device: a FortiGate id' }).oneOf('type', Object.keys(TYPES), { required: true }).str('reason', { required: true, min: 10, max: 600 })
      .str('name', { max: 63 }).int('policyid', { min: 0, max: 1000000 }).int('target', { min: 0, max: 1000000 }).oneOf('where', ['before', 'after']).list('srcintf', { item: 'str', max: 16, itemMax: 35 }).list('dstintf', { item: 'str', max: 16, itemMax: 35 })
      .list('srcaddr', { item: 'str', max: 50, itemMax: 63 }).list('dstaddr', { item: 'str', max: 50, itemMax: 63 }).list('service', { item: 'str', max: 50, itemMax: 63 }).list('member', { item: 'str', max: 300, itemMax: 63 })
      .oneOf('action', ['accept', 'deny']).str('schedule', { max: 63 }).oneOf('logtraffic', ['all', 'utm', 'disable']).oneOf('nat', ['enable', 'disable']).oneOf('status', ['enable', 'disable']).str('comments', { max: 255 }).str('comment', { max: 255 })
      .oneOf('addr_type', ['ipmask', 'iprange', 'fqdn']).str('subnet', { max: 40 }).str('start_ip', { max: 15 }).str('end_ip', { max: 15 }).str('fqdn', { max: 253 }).str('tcp', { max: 120 }).str('udp', { max: 120 }).str('sctp', { max: 120 })
      // SD-WAN steering (fgt-sdwan.js validates each against the FortiGate's SD-WAN read: members, application / ISDB ids, health checks)
      .int('rule_id', { min: 1, max: 1000000 }).int('before', { min: 1, max: 1000000 }).oneOf('mode', ['manual', 'priority', 'sla', 'load-balance']).list('links', { item: 'str', max: 16, itemMax: 35 })
      .list('apps', { max: 200 }).list('app_groups', { item: 'str', max: 50, itemMax: 63 }).list('isdb', { item: 'str', max: 100, itemMax: 80 }).list('dst', { item: 'str', max: 50, itemMax: 63 }).list('src', { item: 'str', max: 50, itemMax: 63 })
      .list('groups', { item: 'str', max: 50, itemMax: 63 }).str('dst_port', { max: 11 }).oneOf('protocol', ['tcp', 'udp', 'any']).str('health_check', { max: 35 }).int('sla_id', { min: 1, max: 255 }).oneOf('lcf', ['latency', 'jitter', 'packet-loss'])
      .int('hold_down', { min: 0, max: 10000000 }).int('latency', { min: 1, max: 10000 }).int('jitter', { min: 1, max: 10000 }).int('loss', { min: 0, max: 100 }).str('interface', { max: 35 }).int('cost', { min: 0, max: 1000000 }).int('priority', { min: 0, max: 65535 }).done();
    if (b.apps && b.apps.some((a) => !Number.isInteger(a))) throw new HttpError(400, 'apps: a list of application ids (whole numbers)');
    const x = await M.proposeWithImpact(b, ctx.user);
    audit(ctx, 'netops.fortigate.plan.propose', x.id, { device: x.device, type: x.type, title: x.title }); return x;
  }));
  api.route('POST', `${B}/plans/:id/decide`, wrap(deps, 'approve:eng:security', (ctx) => {
    const b = body(ctx.body).oneOf('decision', ['approved', 'rejected'], { required: true }).str('comment', { max: 400 }).done();
    const x = M.decide(pId(ctx), b.decision, { user: ctx.user, role: ctx.role }, b.comment);
    audit(ctx, 'netops.fortigate.plan.' + (b.decision === 'approved' ? 'approve' : 'reject'), x.id, { device: x.device, type: x.type, proposed_by: x.proposed_by }); return x;
  }));
  api.route('POST', `${B}/plans/:id/run`, wrap(deps, 'operator', async (ctx) => {
    body(ctx.body).done(); const x = await M.run(pId(ctx), { user: ctx.user, role: ctx.role });
    audit(ctx, 'netops.fortigate.plan.run', x.id, { device: x.device, type: x.type, status: x.status, rolled_back: !!x.rolled_back }); return x;
  }));
  api.route('GET', `${B}/write`, wrap(deps, null, () => ({ devices: M.writeView() })));
  api.route('PUT', `${B}/devices/:id/write`, wrap(deps, 'admin', (ctx) => {
    const b = body(ctx.body).bool('enabled').str('key', { max: 64 }).str('fingerprint256', { max: 100 }).str('vdom', { max: 31 }).done();
    const r = M.setWrite(dId(ctx), b, ctx.user);
    audit(ctx, 'netops.fortigate.write', r.device, { enabled: b.enabled, key_set: b.key !== undefined, vdom: b.vdom }); return r;
  }));
}

module.exports = { register, createFgtManage, normObjects, whereUsed, lint, plan, subnet, portrange, TYPES, KINDS };
