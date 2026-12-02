// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// SYNTHETIC FortiOS for the Policy & Objects tests (engine/netops/fgt-manage.js) and the FortiGate Administration page test.
const NOW = Date.parse('2026-12-02T09:00:00Z');
const XSS = '<img src=x onerror=alert(1)>';
// a synthetic FortiOS: firewall objects and policies in memory, REST answers as FortiOS gives them
function fortios(o = {}) {
  const db = {
    'firewall/address': [{ name: 'all', type: 'ipmask', subnet: '0.0.0.0 0.0.0.0' }, { name: 'WEB-SRV', type: 'ipmask', subnet: '10.10.0.5 255.255.255.255' }, { name: 'VENDOR-NET', type: 'ipmask', subnet: '192.0.2.0 255.255.255.0', comment: 'vendor ' + XSS }, { name: 'OLD-HOST', type: 'ipmask', subnet: '10.9.9.9 255.255.255.255' }],
    'firewall/addrgrp': [{ name: 'SERVERS', member: [{ name: 'WEB-SRV' }] }],
    'firewall.service/custom': [{ name: 'ALL', protocol: 'IP' }, { name: 'HTTPS', protocol: 'TCP/UDP/SCTP', 'tcp-portrange': '443' }, { name: 'APP-8080', protocol: 'TCP/UDP/SCTP', 'tcp-portrange': '8080' }],
    'firewall.service/group': [],
    'firewall.schedule/recurring': [{ name: 'always', day: 'sunday monday tuesday wednesday thursday friday saturday' }],
    'firewall/policy': [
      { policyid: 1, name: 'allow-all', status: 'enable', action: 'accept', srcintf: [{ name: 'internal' }], dstintf: [{ name: 'wan1' }], srcaddr: [{ name: 'all' }], dstaddr: [{ name: 'all' }], service: [{ name: 'ALL' }], schedule: 'always', logtraffic: 'disable', nat: 'enable' },
      { policyid: 2, name: 'web-in', status: 'enable', action: 'accept', srcintf: [{ name: 'wan1' }], dstintf: [{ name: 'dmz' }], srcaddr: [{ name: 'all' }], dstaddr: [{ name: 'SERVERS' }], service: [{ name: 'HTTPS' }], schedule: 'always', logtraffic: 'all', nat: 'disable' },
      { policyid: 3, name: 'vendor', status: 'enable', action: 'accept', srcintf: [{ name: 'internal' }], dstintf: [{ name: 'wan1' }], srcaddr: [{ name: 'VENDOR-NET' }], dstaddr: [{ name: 'all' }], service: [{ name: 'HTTPS' }], schedule: 'always', logtraffic: 'all', nat: 'enable' }],
    'system/interface': [{ name: 'wan1', role: 'wan' }, { name: 'internal', role: 'lan' }, { name: 'dmz', role: 'dmz' }],
  };
  const calls = [];
  const getRaw = async (url, opt) => {
    const u = new URL(url), p = decodeURIComponent(u.pathname), m = opt.method || 'GET', key = (opt.headers.Authorization || '').slice(7);
    calls.push({ method: m, path: u.pathname + u.search, key, body: opt.body ? JSON.parse(opt.body) : undefined });
    if (m !== 'GET' && key !== 'WriteKeySynthetic0123456789') return { status: 403, json: null };
    if (m === 'GET' && key !== 'ReadKeySynthetic0123456789' && key !== 'WriteKeySynthetic0123456789') return { status: 401, json: null };
    // the configuration backup as text (fgt-config.js): built from the objects, with a password that must never be kept
    if (p === '/api/v2/monitor/system/config/backup') return { status: 200, json: null, text: ['#config-version=FGT60F-7.2.10-FW-build1234', 'config system admin', '    edit "admin"', '        set password ENC SyntheticAdminSecret==', '    next', 'end', 'config firewall address']
      .concat(db['firewall/address'].flatMap((x) => ['    edit "' + x.name + '"', '        set subnet ' + (x.subnet || ''), '    next'])).concat(['end']).join('\n') };
    if (p === '/api/v2/monitor/firewall/policy') return { status: 200, json: { results: [{ policyid: 1, hit_count: 9000, last_used: NOW / 1000 }, { policyid: 2, hit_count: 40 }, { policyid: 3, hit_count: 0 }] } };
    const mm = /^\/api\/v2\/cmdb\/(firewall(?:\.service|\.schedule)?\/[a-z]+|system\/interface)(?:\/(.+))?$/.exec(p); if (!mm) return { status: 404, json: null };
    const T = db[mm[1]] || (db[mm[1]] = []), k = mm[2], idk = mm[1] === 'firewall/policy' ? 'policyid' : 'name', at = k == null ? -1 : T.findIndex((x) => String(x[idk]) === k);
    if (m === 'GET') return k == null ? { status: 200, json: { results: T } } : at < 0 ? { status: 404, json: null } : { status: 200, json: { results: [T[at]] } };
    if (o.refuse) return { status: 500, json: { cli_error: 'synthetic refusal' } };
    const b = opt.body ? JSON.parse(opt.body) : {};
    if (m === 'POST') { if (idk === 'policyid' && b.policyid == null) b.policyid = Math.max(...T.map((x) => x.policyid)) + 1; T.push(b); return { status: 200, json: { mkey: b[idk] } }; }
    if (at < 0) return { status: 404, json: null };
    if (m === 'DELETE') { T.splice(at, 1); return { status: 200, json: {} }; }
    if (m === 'PUT' && u.searchParams.get('action') === 'move') { const [x] = T.splice(at, 1), t = T.findIndex((y) => String(y.policyid) === u.searchParams.get(u.searchParams.has('before') ? 'before' : 'after')); T.splice(u.searchParams.has('before') ? t : t + 1, 0, x); return { status: 200, json: {} }; }
    if (m === 'PUT') { if (!o.ignore) Object.assign(T[at], b); return { status: 200, json: {} }; }
    return { status: 405, json: null };
  };
  return { db, calls, getRaw };
}
module.exports = { fortios, NOW, XSS };
