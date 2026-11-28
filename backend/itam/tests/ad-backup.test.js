// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// AD Object Backup & Recovery (engine/ad-backup.js) over a SYNTHETIC directory: snapshots sealed in the vault (no name in the store in
// clear) and integrity-checked; changes between snapshots (added, deleted, moved, disabled, attributes, groups - privileged flagged);
// explainable anomalies from each change kind's own history (median / MAD) and the fixed rules; one object across snapshots; recovery
// plans (AD Management requests for a user, a Recycle Bin script for a deleted object, recreate when the Recycle Bin is off),
// four-eyes, the frozen script, done and verified by the next snapshot; the export from a fake LDAPS directory never carries a LAPS
// password; roles, validation and the audit.
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os'), path = require('node:path'), crypto = require('node:crypto');
const { startApp } = require('./helpers');
const { registerDuty } = require('../engine/duty');
const AB = require('../engine/ad-backup');

const BASE = 'DC=safari,DC=syn', H = 36e5;
const gid = (n) => '0000' + String(n).padStart(4, '0') + '-0000-4000-8000-000000000000';
const U = (n, x) => Object.assign({ dn: 'CN=User ' + n + ',OU=Staff,' + BASE, guid: gid(n), sid: 'S-1-5-21-1-' + (1000 + n), attrs: { objectClass: ['top', 'person', 'organizationalPerson', 'user'], sAMAccountName: 'user' + n + '.syn', displayName: 'User ' + n + ' (synthetic)', department: 'Finance', title: 'Clerk', userAccountControl: '512', memberOf: ['CN=Finance,OU=Groups,' + BASE], pwdLastSet: '1000' } }, x || {});
const GR = (n, name) => ({ dn: 'CN=' + name + ',OU=Groups,' + BASE, guid: gid(900 + n), attrs: { objectClass: ['top', 'group'], sAMAccountName: name, groupType: '-2147483646' } });
function dir(mut) { const L = []; for (let i = 1; i <= 40; i++) L.push(U(i)); L.push(GR(1, 'Finance'), GR(2, 'Domain Admins'), { dn: 'OU=Staff,' + BASE, guid: gid(950), attrs: { objectClass: ['top', 'organizationalUnit'], ou: 'Staff' } }); if (mut) mut(L); return L; }
const by = (L, n) => L.find((o) => o.guid === gid(n));
const ADM = { user: 'syed', role: 'admin' }, ADM2 = { user: 'omar.syn', role: 'admin' }, OP = { user: 'nora.syn', role: 'operator' }, VW = { user: 'vera.syn', role: 'viewer' }, BOT = { user: 'ai:ad-recovery', role: 'admin' };

async function setup(t, { rb = true } = {}) {
  let T = Date.parse('2026-11-01T03:00:00Z'), current = dir();
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  const sealer = require('../engine/discovery/vault').createSealer({ keyFile: path.join(os.tmpdir(), 'adb-test-' + process.pid + '-' + crypto.randomBytes(3).toString('hex')), createKey: true, purpose: 'test' });
  const requests = [];
  const manage = { request: async (b, who) => { if (b.group && /Domain Admins/.test(b.group)) throw Object.assign(new Error('privileged group'), { status: 403 }); const r = { id: 'adr_' + (requests.length + 1), status: 'pending', b, who: who.user }; requests.push(r); return r; } };
  registerDuty(e.app.srv, e.app, { noTimer: true, now: () => T, python: process.env.PYTHON || 'python3', adBackupSealer: sealer, adBackupManage: manage,
    adBackupExport: async () => ({ objects: JSON.parse(JSON.stringify(current)), meta: { recycle_bin: rb, tombstone_days: 180, deleted_lifetime_days: 180, server: 'dc01.safari.syn' } }) });
  const call = (m, p, b, who) => e.req(m, p, Object.assign(b !== undefined ? { body: b } : {}, who || ADM));
  return { e, call, requests, sealer, set: (L) => { current = L; }, mut: (fn) => { fn(current); }, tick: (h) => { T += h * H; }, audits: (a) => e.app.store.auditTail(800).filter((x) => x.action === a) };
}

test('snapshots: sealed and integrity-checked; a normal history, then a bad day: explainable anomalies and the fixed rules', async (t) => {
  const s = await setup(t);
  assert.equal((await s.call('POST', '/ad-backup/snapshot', {}, VW)).status, 403);
  let r = await s.call('POST', '/ad-backup/snapshot', {}, OP); assert.equal(r.status, 200, r.raw); assert.equal(r.json.counts.users, 40); assert.equal(r.json.change, null, 'the first snapshot: nothing to compare');
  const raw = JSON.stringify(s.e.app.store.collection('ad_backup_blob').all()); assert.ok(!raw.includes('User 1 (synthetic)') && !raw.includes('user1.syn'), 'no name in the store in clear - sealed');
  // six normal days: one account disabled a day
  for (let d = 1; d <= 6; d++) { s.tick(24); s.mut((L) => { by(L, d).attrs.userAccountControl = '514'; }); r = await s.call('POST', '/ad-backup/snapshot', {}, OP); assert.equal(r.status, 200, r.raw); assert.equal(r.json.change.counts.disabled, 1); assert.equal(r.json.change.anomalies.length, 0, 'a normal day is not flagged (day ' + d + ')'); }
  // the bad day: 25 disabled, one added to Domain Admins, two deleted, one moved and renamed department
  s.tick(24);
  s.mut((L) => { for (let i = 10; i <= 34; i++) by(L, i).attrs.userAccountControl = '514'; by(L, 35).attrs.memberOf.push('CN=Domain Admins,OU=Groups,' + BASE); by(L, 36).attrs.department = 'Projects'; by(L, 36).attrs.memberOf = []; by(L, 37).dn = 'CN=User 37,OU=Leavers,' + BASE; L.splice(L.findIndex((o) => o.guid === gid(38)), 1); L.splice(L.findIndex((o) => o.guid === gid(39)), 1); });
  r = await s.call('POST', '/ad-backup/snapshot', {}, OP); assert.equal(r.status, 200, r.raw);
  const c = r.json.change; assert.equal(c.counts.disabled, 25); assert.equal(c.counts.deleted, 2); assert.equal(c.counts.moved, 1); assert.equal(c.counts.group_added, 1); assert.equal(c.counts.privileged, 1);
  const dis = c.anomalies.find((a) => a.kind === 'disabled'); assert.ok(dis, JSON.stringify(c.anomalies)); assert.match(dis.why, /25 disabled in 24 h - typically 1 a day \(25x\)/); assert.equal(dis.siem, 'event_code:4725'); assert.equal(dis.sev, 'high');
  const pv = c.anomalies.find((a) => a.kind === 'privileged'); assert.ok(pv.rule); assert.match(pv.why, /user35\.syn added to Domain Admins/);
  assert.ok(c.anomalies.some((a) => a.kind === 'concentrated' && /Staff/.test(a.why)), 'most of the day\'s disables in one OU');
  // the view: a viewer sees counts and the kind of anomaly, not the names
  let v = (await s.call('GET', '/ad-backup', undefined, VW)).json; assert.equal(v.kpis.snapshots, 8); assert.ok(v.anomalies.every((a) => !/user35/.test(a.why))); assert.deepEqual(v.plans, []);
  v = (await s.call('GET', '/ad-backup', undefined, OP)).json; assert.ok(v.anomalies.some((a) => /user35/.test(a.why))); assert.equal(v.trend.length, 7);
  // changes of the bad day, filtered
  const id = v.snapshots[0].id;
  r = await s.call('GET', '/ad-backup/snapshots/' + id + '/changes?type=privileged', undefined, OP); assert.equal(r.status, 200, r.raw); assert.equal(r.json.changes.length, 1); assert.equal(r.json.changes[0].group_name, 'Domain Admins');
  r = await s.call('GET', '/ad-backup/snapshots/' + id + '/changes?q=user36', undefined, OP); assert.deepEqual(r.json.changes.map((x) => x.type).sort(), ['group_removed', 'modified']);
  assert.equal((await s.call('GET', '/ad-backup/snapshots/' + id + '/changes', undefined, VW)).status, 403, 'names are for operators');
  // tamper: the stored hash no longer matches
  const col = s.e.app.store.collection('ad_backup_snap'), first = v.snapshots[v.snapshots.length - 1].id; col.patch(first, (x) => { x.sha256 = '0'.repeat(64); return x; });
  const X = s.e.app.addons.adBackup; assert.throws(() => X.open(first), /failed its integrity check/);
  for (const a of ['ad_backup.snapshot', 'ad_backup.changes']) assert.ok(s.audits(a).length, a);
});

test('recovery: one user back as it was (AD Management requests; a privileged group stays manual), a deleted user from the Recycle Bin with four-eyes, verified by the next snapshot', async (t) => {
  const s = await setup(t);
  await s.call('POST', '/ad-backup/snapshot', {}, OP); const snap1 = (await s.call('GET', '/ad-backup', undefined, OP)).json.snapshots[0].id;
  s.tick(24); s.mut((L) => { const u = by(L, 5); u.attrs.userAccountControl = '514'; u.attrs.department = 'Projects'; u.attrs.memberOf = ['CN=Domain Admins,OU=Groups,' + BASE]; u.dn = 'CN=User 5,OU=Leavers,' + BASE; L.splice(L.findIndex((o) => o.guid === gid(6)), 1); });
  await s.call('POST', '/ad-backup/snapshot', {}, OP);
  // one object across the snapshots
  let r = await s.call('GET', '/ad-backup/object?q=user6.syn', undefined, OP); assert.equal(r.status, 200, r.raw); assert.equal(r.json.deleted, true); assert.deepEqual(r.json.versions.map((x) => x.present), [false, true]);
  assert.equal((await s.call('GET', '/ad-backup/object?q=nobody.syn', undefined, OP)).status, 404);
  // the plan for user5
  assert.equal((await s.call('POST', '/ad-backup/plans', { guid: gid(5), snapshot: snap1, reason: 'short' }, OP)).status, 400);
  r = await s.call('POST', '/ad-backup/plans', { guid: gid(5), snapshot: snap1, reason: 'user5 was changed by mistake (synthetic)' }, OP); assert.equal(r.status, 200, r.raw);
  const labels = r.json.actions.map((a) => a.label).join(' | ');
  assert.match(labels, /Enable user5\.syn/); assert.match(labels, /Restore department of user5\.syn/); assert.match(labels, /Add user5\.syn back to Finance/); assert.match(labels, /Remove user5\.syn from Domain Admins - a privileged group: in Active Directory Users and Computers/); assert.match(labels, /Move user5\.syn back to OU=Staff/);
  assert.ok(r.json.actions.filter((a) => /Domain Admins/.test(a.label)).every((a) => a.type === 'manual'), 'a privileged group is never requested from here');
  const p1 = r.json.id;
  assert.equal((await s.call('POST', '/ad-backup/plans/' + p1 + '/submit', {}, { user: 'svc:sync', role: 'operator' })).status, 403);
  r = await s.call('POST', '/ad-backup/plans/' + p1 + '/submit', {}, OP); assert.equal(r.status, 200, r.raw); assert.equal(r.json.status, 'submitted');
  assert.deepEqual(s.requests.map((x) => x.b.action).sort(), ['add_group', 'enable', 'move', 'update']); assert.ok(s.requests.every((x) => x.who === 'nora.syn' && /Recovery ADR-00001 from AD backup/.test(x.b.reason)));
  assert.equal(s.requests.find((x) => x.b.action === 'update').b.department, 'Finance');
  // the deleted user6: the Recycle Bin, four-eyes here
  r = await s.call('POST', '/ad-backup/plans', { guid: gid(6), snapshot: snap1, reason: 'user6 deleted by mistake (synthetic)' }, OP); assert.equal(r.json.actions[0].type, 'recycle-bin');
  const p2 = r.json.id; await s.call('POST', '/ad-backup/plans/' + p2 + '/submit', {}, OP);
  assert.equal((await s.call('GET', '/ad-backup/plans/' + p2 + '/script')).status, 409, 'no script before approval');
  r = await s.call('POST', '/ad-backup/plans/' + p2 + '/decide', { decision: 'approved' }, { user: 'nora.syn', role: 'admin' }); assert.equal(r.status, 403); assert.match(r.json.error, /four-eyes/);
  r = await s.call('POST', '/ad-backup/plans/' + p2 + '/decide', { decision: 'approved' }, BOT); assert.equal(r.status, 403);
  assert.equal((await s.call('POST', '/ad-backup/plans/' + p2 + '/decide', { decision: 'approved' }, OP)).status, 403, 'an operator does not decide');
  r = await s.call('POST', '/ad-backup/plans/' + p2 + '/decide', { decision: 'approved', comment: 'ok' }, ADM2); assert.equal(r.status, 200, r.raw);
  r = await s.call('GET', '/ad-backup/plans/' + p2 + '/script'); assert.match(r.json.script, new RegExp("Get-ADObject -Filter 'objectGUID -eq ''" + gid(6) + "''' -IncludeDeletedObjects \\| Restore-ADObject")); assert.equal(r.json.sha256, crypto.createHash('sha256').update(r.json.script).digest('hex'));
  assert.equal((await s.call('GET', '/ad-backup/plans/' + p2 + '/script', undefined, OP)).status, 403);
  r = await s.call('POST', '/ad-backup/plans/' + p2 + '/done', { note: 'run on DC01 (synthetic)' }, OP); assert.equal(r.json.status, 'done');
  s.tick(24); s.mut((L) => { L.push(U(6)); }); await s.call('POST', '/ad-backup/snapshot', {}, OP);
  const pl = (await s.call('GET', '/ad-backup', undefined, OP)).json.plans.find((x) => x.id === p2); assert.equal(pl.status, 'verified'); assert.match(pl.verified_note, /shows the object\(s\) again/);
  for (const a of ['ad_backup.plan', 'ad_backup.submit', 'ad_backup.decide', 'ad_backup.script', 'ad_backup.done', 'ad_backup.object']) assert.ok(s.audits(a).length, a);
});

test('without the Recycle Bin: a deleted user is recreated (new SID, said), never with a privileged group; a mass deletion is flagged at once; settings', async (t) => {
  const s = await setup(t, { rb: false });
  s.mut((L) => { by(L, 7).attrs.memberOf.push('CN=Domain Admins,OU=Groups,' + BASE); });
  await s.call('POST', '/ad-backup/snapshot', {}, OP); const snap1 = (await s.call('GET', '/ad-backup', undefined, OP)).json.snapshots[0].id;
  s.tick(24); s.mut((L) => { for (let i = 1; i <= 12; i++) L.splice(L.findIndex((o) => o.guid === gid(i)), 1); }); const r0 = await s.call('POST', '/ad-backup/snapshot', {}, OP);
  assert.ok(r0.json.change.anomalies.some((a) => a.kind === 'deleted' && a.rule && /Recycle Bin is OFF/.test(a.why)), 'a mass deletion without the Recycle Bin is flagged without history');
  const v = (await s.call('GET', '/ad-backup', undefined, VW)).json; assert.ok(v.findings.some((f) => /Recycle Bin is OFF/.test(f.text)));
  const r = await s.call('POST', '/ad-backup/plans', { guid: gid(7), snapshot: snap1, reason: 'recreate user7 (synthetic)' }, OP);
  const a = r.json.actions[0]; assert.equal(a.type, 'recreate'); assert.match(a.label, /new SID/); assert.deepEqual(a.request.groups, ['Finance'], 'never a privileged group'); assert.equal(a.request.enable, false);
  for (const [b, re] of [[{ keep_days: 3 }, /keep_days/], [{ hour: 24 }, /hour/]]) { const x = await s.call('PUT', '/ad-backup/settings', b); assert.equal(x.status, 400); assert.match(x.json.error, re); }
  assert.equal((await s.call('PUT', '/ad-backup/settings', { keep_days: 60 }, OP)).status, 403);
  assert.equal((await s.call('PUT', '/ad-backup/settings', { keep_days: 60, hour: 3 })).json.keep_days, 60);
});

test('the export from a directory over LDAPS: GUIDs as text, groups from memberOf, never a LAPS password', async (t) => {
  const { makeCA, makeServerCert } = require('./helpers/x509'), { startFakeLdap, makeDirectory } = require('./helpers/fake-ldap'), { createAdWriter, EXPORT_ATTRS } = require('../engine/ad-writer');
  const ca = makeCA('Synthetic Root CA'), leaf = makeServerCert(ca, { cn: 'localhost', dns: ['localhost'], ip: ['127.0.0.1'] }), d = makeDirectory(), SVC = 'CN=svc-read,OU=Service,' + BASE;
  d.add(BASE, { objectClass: ['domain'] }); d.add('OU=Service,' + BASE, { objectClass: ['organizationalUnit'] }); d.add('OU=Staff,' + BASE, { objectClass: ['organizationalUnit'], ou: 'Staff' });
  d.add(SVC, { objectClass: ['top', 'person', 'user'], sAMAccountName: 'svc-read' });
  const g = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
  d.add('CN=PC-01,OU=Staff,' + BASE, { objectClass: ['top', 'person', 'organizationalPerson', 'user', 'computer'], sAMAccountName: 'PC-01$', objectGUID: g, 'ms-Mcs-AdmPwd': 'Synthetic-LAPS-Secret-1', 'msLAPS-Password': 'Synthetic-LAPS-Secret-2', userAccountControl: '4096', memberOf: ['CN=Workstations,OU=Staff,' + BASE] });
  const ld = await startFakeLdap({ key: leaf.key, cert: leaf.cert + ca.cert, dir: d, passwords: { [SVC]: 'Synthetic-Pass-1' } }); t.after(() => ld.close());
  const w = createAdWriter({ servers: ['ldaps://localhost:' + ld.port], ca: ca.cert, bindDN: SVC, password: 'Synthetic-Pass-1', baseDN: BASE });
  const r = await w.exportObjects({});
  const pc = r.objects.find((o) => /PC-01/.test(o.dn)); assert.ok(pc, JSON.stringify(r.objects.map((o) => o.dn)));
  assert.equal(pc.guid, '33221100-5544-7766-8899-aabbccddeeff', 'objectGUID in its text form'); assert.deepEqual(pc.attrs.memberOf, ['CN=Workstations,OU=Staff,' + BASE]);
  assert.ok(!JSON.stringify(r).includes('Synthetic-LAPS-Secret'), 'a LAPS password is never exported'); assert.ok(!EXPORT_ATTRS.some((a) => /laps|admpwd|password|fve|unicodepwd/i.test(a)));
  assert.equal(AB.norm(r.objects).find((o) => /PC-01/.test(o.dn)).kind, 'computer');
});
