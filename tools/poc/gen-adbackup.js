#!/usr/bin/env node
// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * gen-adbackup.js - writes ui/vendor/zyb-poc-adbackup.js: the POC data of AD Object Backup & Recovery (ad-backup.html), made by the REAL
 * comparison and anomaly detection (backend/itam engine/ad-backup.js norm, diff, counts, anomalies, planFor) over 15 SYNTHETIC daily
 * snapshots - a normal fortnight of joiners, leavers and moves, then a bad night: 38 project-site accounts disabled by a script, two
 * users deleted, a helpdesk account added to Domain Admins. Every name is invented.   node tools/poc/gen-adbackup.js
 */
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const ROOT = path.resolve(__dirname, '../..'), AB = require(path.join(ROOT, 'backend/itam/engine/ad-backup.js'));
const B = 'DC=safari,DC=poc', H = 36e5, START = Date.parse('2026-11-14T02:00:00Z');
let seed = 11; const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
const FIRST = ['Ahmed', 'Fatimah', 'Khalid', 'Noura', 'Omar', 'Sara', 'Faisal', 'Huda', 'Majed', 'Reem', 'Turki', 'Lama', 'Yousef', 'Abeer', 'Saad', 'Hessa', 'Nasser', 'Amal', 'Bandar', 'Dana'];
const OUS = ['OU=Staff,OU=HQ', 'OU=Jubail,OU=Project Sites', 'OU=Yanbu,OU=Project Sites'], GROUPS = ['Finance', 'Projects', 'HSE', 'Site Supervisors', 'VPN Users', 'Domain Admins'];
const gid = (n) => crypto.createHash('md5').update('poc' + n).digest('hex').replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5');
const users = [];
for (let i = 0; i < 160; i++) { const f = FIRST[i % 20], sam = f.toLowerCase() + (i >= 20 ? i : '') + '.poc', ou = i < 60 ? OUS[0] : i < 120 ? OUS[1] : OUS[2];
  users.push({ dn: 'CN=' + f + ' ' + i + ',' + ou + ',' + B, guid: gid(i), sid: 'S-1-5-21-9-' + (2000 + i), attrs: { objectClass: ['top', 'person', 'organizationalPerson', 'user'], sAMAccountName: sam, displayName: f + ' ' + i + ' (POC)', givenName: f, sn: 'POC ' + i, department: i < 60 ? (i % 3 ? 'Finance' : 'HSE') : 'Projects', title: i % 7 ? 'Engineer' : 'Supervisor', userAccountControl: '512',
    memberOf: [i < 60 ? (i % 3 ? 'CN=Finance,OU=Groups,' + B : 'CN=HSE,OU=Groups,' + B) : 'CN=Projects,OU=Groups,' + B].concat(i % 7 ? [] : ['CN=Site Supervisors,OU=Groups,' + B]).concat(i % 4 ? [] : ['CN=VPN Users,OU=Groups,' + B]), pwdLastSet: String(1e6 + i) } }); }
const groups = GROUPS.map((g, i) => ({ dn: 'CN=' + g + ',OU=Groups,' + B, guid: gid(1000 + i), attrs: { objectClass: ['top', 'group'], sAMAccountName: g, groupType: '-2147483646' } }));
const ous = OUS.concat(['OU=HQ', 'OU=Project Sites', 'OU=Groups', 'OU=Leavers']).map((o, i) => ({ dn: o + ',' + B, guid: gid(2000 + i), attrs: { objectClass: ['top', 'organizationalUnit'], ou: o.split(',')[0].slice(3) } }));
const pcs = Array.from({ length: 60 }, (_, i) => ({ dn: 'CN=PC-' + String(i).padStart(3, '0') + ',OU=Staff,OU=HQ,' + B, guid: gid(3000 + i), attrs: { objectClass: ['top', 'person', 'organizationalPerson', 'user', 'computer'], sAMAccountName: 'PC-' + i + '$', userAccountControl: '4096', operatingSystem: 'Windows 11 Enterprise' } }));
let cur = JSON.parse(JSON.stringify(users.concat(groups, ous, pcs)));
const snaps = [], meta = { recycle_bin: true, tombstone_days: 180, deleted_lifetime_days: 180, server: 'hqvadcmsfp1.safari.poc' };
const take = (day) => { const at = new Date(START + day * 24 * H).toISOString(); snaps.push({ id: 'ADB-' + at.slice(0, 16).replace(/[-:T]/g, '') + '-' + crypto.randomBytes(2).toString('hex'), at, by: 'system:ad-backup', objects: AB.norm(JSON.parse(JSON.stringify(cur))), meta }); };
const U = (i) => cur.find((o) => o.guid === gid(i));
take(0);
for (let d = 1; d <= 13; d++) {   // a normal fortnight: a leaver or two, a move, a joiner, a group change, password changes
  const a = Math.floor(rnd() * 160); if (U(a)) U(a).attrs.userAccountControl = '514';
  if (d % 3 === 0) { const m = Math.floor(rnd() * 60); if (U(m)) U(m).attrs.title = 'Senior Engineer'; }
  if (d % 4 === 0) { const g = Math.floor(rnd() * 160); if (U(g)) U(g).attrs.memberOf.push('CN=VPN Users,OU=Groups,' + B); }
  if (d % 5 === 0) { const n = 200 + d; cur.push({ dn: 'CN=New Joiner ' + n + ',OU=Staff,OU=HQ,' + B, guid: gid(n), attrs: { objectClass: ['top', 'person', 'user'], sAMAccountName: 'joiner' + n + '.poc', displayName: 'New Joiner ' + n + ' (POC)', department: 'Finance', userAccountControl: '512', memberOf: ['CN=Finance,OU=Groups,' + B], pwdLastSet: '1' } }); }
  for (let k = 0; k < 3; k++) { const p = Math.floor(rnd() * 160); if (U(p)) U(p).attrs.pwdLastSet = String(Number(U(p).attrs.pwdLastSet) + 1); }
  take(d);
}
// the bad night: a script disables 38 Jubail accounts, two users deleted, a helpdesk account added to Domain Admins, one moved
for (let i = 62; i < 100; i++) U(i).attrs.userAccountControl = '514';
U(5).attrs.memberOf.push('CN=Domain Admins,OU=Groups,' + B); U(14).attrs.department = 'Procurement'; U(14).attrs.memberOf = []; U(23).dn = 'CN=Ahmed 23 (moved),OU=Leavers,' + B;
cur = cur.filter((o) => o.guid !== gid(31) && o.guid !== gid(47));
take(14);
// the real comparison and anomalies, snapshot by snapshot
const meta2 = [], changesBy = {};
for (let i = 0; i < snaps.length; i++) {
  const S = snaps[i], c0 = { objects: S.objects.length, users: S.objects.filter((o) => o.kind === 'user').length, computers: S.objects.filter((o) => o.kind === 'computer').length, groups: S.objects.filter((o) => o.kind === 'group').length, ous: S.objects.filter((o) => o.kind === 'ou').length, contacts: 0, disabled_users: S.objects.filter((o) => o.kind === 'user' && o.enabled === false).length };
  let change = null;
  if (i) { const P = snaps[i - 1], ch = AB.diff(P, S), c = AB.counts(ch), hours = (Date.parse(S.at) - Date.parse(P.at)) / H, history = meta2.filter((x) => x.change).slice(-30).map((x) => ({ counts: x.change.counts, hours: x.change.hours }));
    change = { since: P.id, since_at: P.at, hours, counts: c, total: ch.length, anomalies: AB.anomalies({ counts: c, changes: ch }, hours, history, meta) }; changesBy[S.id] = { snapshot: S.id, since: P.id, since_at: P.at, total: ch.length, shown: ch.length, changes: ch }; }
  meta2.push({ id: S.id, at: S.at, by: S.by, counts: c0, sha256: crypto.createHash('sha256').update(JSON.stringify(S)).digest('hex'), bytes: Math.round(JSON.stringify(S).length / 7), change, meta });
}
const latest = meta2[meta2.length - 1], anoms = [];
for (const x of meta2.slice().reverse()) for (const a of (x.change && x.change.anomalies) || []) anoms.push(Object.assign({ snapshot: x.id, at: x.at }, a));
const first = snaps[0], last = snaps[snaps.length - 1], plans = [];
const pl = (id, guid, from, reason, status, extra) => { const o = first.objects.find((x) => x.id === guid), c = last.objects.find((x) => x.id === guid); plans.push(Object.assign({ id, snapshot: first.id, snapshot_at: first.at, objects: 1, actions: AB.planFor(o, o, c, meta, first.id).map((a) => Object.assign({ object: guid, name: o.sam }, a)), reason, status, by: 'nora.poc', at: new Date(Date.parse(last.at) + 2 * H).toISOString() }, extra || {})); };
pl('ADR-00002', gid(31), first.id, 'Deleted by mistake during the night - restore with its SID (POC)', 'proposed', { submitted_by: 'nora.poc', requests: [] });
pl('ADR-00001', gid(14), first.id, 'Department and groups changed by the same script (POC)', 'submitted', { submitted_by: 'nora.poc', requests: [{ label: 'Restore department of saad.poc', request: 'adr_7f3a', status: 'pending' }, { label: 'Add back to Finance', request: 'adr_7f3b', status: 'pending' }] });
const view = { settings: { enabled: true, keep_days: 35, hour: 2 }, vault: 'available', latest, kpis: Object.assign({ snapshots: meta2.length, oldest: meta2[0].at, anomalies_30d: anoms.length, high_30d: anoms.filter((a) => a.sev === 'high').length }, latest.counts),
  snapshots: meta2.slice().reverse().map((x) => ({ id: x.id, at: x.at, by: x.by, counts: x.counts, sha256: x.sha256, bytes: x.bytes, change: x.change ? { since: x.change.since, hours: x.change.hours, counts: x.change.counts, total: x.change.total, anomalies: x.change.anomalies.length } : null, meta: x.meta })),
  trend: meta2.filter((x) => x.change).map((x) => ({ at: x.at, hours: x.change.hours, counts: x.change.counts, anomalies: x.change.anomalies.length })), anomalies: anoms, findings: [{ sev: 'low', text: 'POC: illustrative directory, names and figures (synthetic).' }], plans, ai: { enabled: true } };
const objs = {}; for (const g of [gid(31), gid(14), gid(5), gid(70)]) { const o = first.objects.find((x) => x.id === g); objs[o.sam] = { id: g, kind: o.kind, name: o.attrs.displayName, deleted: !last.objects.some((x) => x.id === g), versions: snaps.slice().reverse().map((S) => { const v = S.objects.find((x) => x.id === g); return { snapshot: S.id, at: S.at, present: !!v, dn: v && v.dn, enabled: v ? v.enabled : null, member_of: v ? v.member_of.map((m) => m.replace(/^CN=([^,]+),.*$/, '$1')) : [], attrs: v ? v.attrs : null }; }) }; }
const out = '// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.\n'
  + '/* zyb-poc-adbackup.js - GENERATED by tools/poc/gen-adbackup.js (the real comparison and anomaly detection over SYNTHETIC snapshots) - do not edit by hand. POC mode only. */\n'
  + '(function () {\n  var V = ' + JSON.stringify(view) + ', CH = ' + JSON.stringify(changesBy) + ', OB = ' + JSON.stringify(objs) + ';\n'
  + '  window.ZYB_POC = (window.ZYB_POC || []).concat([\n'
  + '    { re: /^\\/api\\/itam\\/ad-backup$/, pages: [\'ad-backup.html\'], data: function () { return V; } },\n'
  + '    { re: /^\\/api\\/itam\\/ad-backup\\/snapshots\\/[^/]+\\/changes$/, pages: [\'ad-backup.html\'], data: function (u) { var c = CH[u.pathname.split(\'/\')[5]] || { changes: [], note: \'the first snapshot - nothing to compare with\', total: 0 }, t = u.searchParams.get(\'type\') || \'\', q = (u.searchParams.get(\'q\') || \'\').toLowerCase(); return Object.assign({}, c, { changes: c.changes.filter(function (x) { return (!t || x.type === t || (t === \'privileged\' && x.privileged)) && (!q || (x.sam + \' \' + x.name).toLowerCase().indexOf(q) >= 0); }) }); } },\n'
  + '    { re: /^\\/api\\/itam\\/ad-backup\\/object$/, pages: [\'ad-backup.html\'], data: function (u) { var q = (u.searchParams.get(\'q\') || \'\').toLowerCase(); for (var k in OB) if (k.indexOf(q) >= 0) return OB[k]; return { error: \'POC: try ' + Object.keys(objs).join(', ') + '\' }; } }\n'
  + '  ]);\n})();\n';
fs.writeFileSync(path.join(ROOT, 'ui/vendor/zyb-poc-adbackup.js'), out);
console.log('wrote ui/vendor/zyb-poc-adbackup.js: ' + meta2.length + ' snapshots, ' + anoms.length + ' anomalies (' + anoms.map((a) => a.kind).join(', ') + '), objects for ' + Object.keys(objs).join(', '));
