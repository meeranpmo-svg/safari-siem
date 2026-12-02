// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Microsoft 365 & AD Audit (engine/soc/m365-audit.js). SYNTHETIC unified audit records go through the REAL parser (parse/m365.js) and
// then the detectors: non-owner access (known delegate, new pair, admin logon, Sync, outside actor; owner and system access ignored),
// the robust z / MAD baseline per mailbox, permission changes (FullAccess, SendAs, SendOnBehalf), forwarding, inbox rules that
// forward / delete, auditing turned off, bulk purges, eDiscovery exports and purges; subjects never reach the output. Email use from
// synthetic Graph CSV reports through the fixed allow-list, quota states, inactive-but-licensed, departments, growth from the daily
// history, concealed names detected. Licence / AD cross-checks. Routes: roles (viewer counts only, operator names, refused cases),
// validation 400s naming the field, audit records on every named read, CSV export (operators, audited, formula cells neutralised),
// settings (admin), the empty states that say what to enable, the query the route asks for parses.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const M = require('../engine/soc/m365-audit');
const parser = require('../engine/parse/m365');
const { parse: parseQuery } = require('../engine/api/query');
const { createState } = require('../engine/soc/state');
const { fakeApi } = require('./soc-fakes');

const H = 3600e3, DAY = 24 * H, NOW = Date.parse('2026-11-18T09:00:00Z'), D = 'corp.example';
const t = (ms) => new Date(ms).toISOString().slice(0, 19);   // the unified audit log writes UTC without a zone
const SUBJECT = 'Synthetic board minutes - confidential';
const P = (o) => Object.entries(o).map(([Name, Value]) => ({ Name, Value }));
const ev = (rec) => { const e = parser.parse(JSON.stringify(rec), { obj: rec }); e.tags = e.tags || []; e.fields = e.fields || {}; return e; };
let seq = 0;
const access = (actor, owner, ts, o = {}) => ev(Object.assign({ Id: 'syn-' + (++seq), CreationTime: t(ts), RecordType: 50, Workload: 'Exchange', Operation: 'MailItemsAccessed', UserId: actor, MailboxOwnerUPN: owner, LogonType: 2, ClientIPAddress: '10.20.30.40', ClientInfoString: 'Client=OWA', ResultStatus: 'Succeeded', OperationCount: 1,
  OperationProperties: [{ Name: 'MailAccessType', Value: 'Bind' }] }, o));
const cmdlet = (actor, op, params, ts, o = {}) => ev(Object.assign({ Id: 'syn-' + (++seq), CreationTime: t(ts), RecordType: 1, Workload: 'Exchange', Operation: op, UserId: actor, ResultStatus: 'True', ObjectId: params.Identity || '', Parameters: P(params) }, o));

function world() {
  const L = [];
  // a known delegate: the assistant reads the CEO's mailbox twice a day, every day
  for (let d = 1; d <= 34; d++) L.push(access('syn.assistant@' + D, 'syn.ceo@' + D, NOW - d * DAY + 2 * H, { OperationCount: 2 }));
  // the CFO's mailbox: IT opened it once a week as admin before, then 300 items in one day (spike + new pair? no - known pair)
  for (let d = 8; d <= 34; d += 7) L.push(access('syn.it@' + D, 'syn.cfo@' + D, NOW - d * DAY, { LogonType: 1 }));
  L.push(access('syn.it@' + D, 'syn.cfo@' + D, NOW - 2 * DAY, { LogonType: 1, OperationCount: 300 }));
  // a temp worker syncs the HR mailbox (new pair, Sync) and purges 150 items in it
  L.push(access('syn.temp@' + D, 'syn.hr@' + D, NOW - 3 * H, { OperationProperties: [{ Name: 'MailAccessType', Value: 'Sync' }] }));
  L.push(ev({ Id: 'syn-del', CreationTime: t(NOW - 2 * H), RecordType: 3, Workload: 'Exchange', Operation: 'HardDelete', UserId: 'syn.temp@' + D, MailboxOwnerUPN: 'syn.hr@' + D, LogonType: 2, ResultStatus: 'Succeeded',
    AffectedItems: Array.from({ length: 150 }, (_, i) => ({ Id: 'item' + i, Subject: SUBJECT + ' ' + i, ParentFolder: { Path: '\\Inbox' } })) }));
  // an owner deleting 20 of their own items: ordinary
  L.push(ev({ Id: 'syn-del2', CreationTime: t(NOW - 5 * H), RecordType: 3, Workload: 'Exchange', Operation: 'SoftDelete', UserId: 'syn.ceo@' + D, MailboxOwnerUPN: 'syn.ceo@' + D, LogonType: 0, ResultStatus: 'Succeeded', AffectedItems: Array.from({ length: 20 }, (_, i) => ({ Id: 'o' + i, Subject: SUBJECT })) }));
  // an outsider with delegate access
  L.push(access('attacker@evil.example', 'syn.ceo@' + D, NOW - 4 * H));
  // owner and system access: never findings
  L.push(access('syn.ceo@' + D, 'syn.ceo@' + D, NOW - H, { LogonType: 0, OperationCount: 900 }));
  L.push(access('NT AUTHORITY\\SYSTEM (Microsoft.Exchange.ServiceHost)', 'syn.ceo@' + D, NOW - H, { LogonType: 2 }));
  // permission changes
  L.push(cmdlet('syn.admin@' + D, 'Add-MailboxPermission', { Identity: 'syn.ceo@' + D, User: 'syn.it@' + D, AccessRights: 'FullAccess', AutoMapping: 'False' }, NOW - 6 * H));
  L.push(cmdlet('syn.admin@' + D, 'Add-RecipientPermission', { Identity: 'syn.cfo@' + D, Trustee: 'syn.temp@' + D, AccessRights: 'SendAs' }, NOW - 6 * H));
  L.push(cmdlet('syn.admin@' + D, 'Set-Mailbox', { Identity: 'syn.hr@' + D, GrantSendOnBehalfTo: 'syn.assistant@' + D }, NOW - 6 * H));
  // forwarding outside, no copy kept
  L.push(cmdlet('syn.temp@' + D, 'Set-Mailbox', { Identity: 'syn.hr@' + D, ForwardingSmtpAddress: 'smtp:drop@freemail.example', DeliverToMailboxAndForward: 'False' }, NOW - 7 * H));
  // inbox rules: forwards outside on payment words (a hostile, formula-looking name), and one that deletes password mail
  L.push(cmdlet('syn.cfo@' + D, 'New-InboxRule', { Mailbox: 'syn.cfo@' + D, Name: '=HYPERLINK("http://x")', ForwardTo: 'pay@freemail.example', SubjectContainsWords: 'invoice' }, NOW - 8 * H));
  L.push(cmdlet('syn.it@' + D, 'New-InboxRule', { Mailbox: 'syn.ceo@' + D, Name: 'tidy', DeleteMessage: 'True', SubjectContainsWords: 'password reset' }, NOW - 8 * H));
  // auditing off: organisation-wide, and one mailbox
  L.push(cmdlet('syn.admin@' + D, 'Set-OrganizationConfig', { AuditDisabled: 'True' }, NOW - 9 * H));
  L.push(cmdlet('syn.admin@' + D, 'Set-Mailbox', { Identity: 'syn.cfo@' + D, AuditEnabled: 'False' }, NOW - 9 * H));
  // eDiscovery (Audit.General): an export, a downloaded export and a purge
  L.push(ev({ Id: 'syn-scc1', CreationTime: t(NOW - 10 * H), RecordType: 18, Workload: 'SecurityComplianceCenter', Operation: 'New-ComplianceSearchAction', UserId: 'syn.legal@' + D, ResultStatus: 'True', Parameters: P({ SearchName: 'syn-case-1', Export: 'True' }) }));
  L.push(ev({ Id: 'syn-scc2', CreationTime: t(NOW - 10 * H), RecordType: 24, Workload: 'SecurityComplianceCenter', Operation: 'SearchExportDownloaded', UserId: 'syn.legal@' + D, ObjectId: 'syn-case-1' }));
  L.push(ev({ Id: 'syn-scc3', CreationTime: t(NOW - 10 * H), RecordType: 18, Workload: 'SecurityComplianceCenter', Operation: 'New-ComplianceSearchAction', UserId: 'syn.admin@' + D, ResultStatus: 'True', Parameters: P({ SearchName: 'syn-purge', Purge: 'True', PurgeType: 'HardDelete' }) }));
  return L;
}

test('mailbox audit: detectors, severities, reasons, the robust baseline, no subject anywhere', () => {
  const r = M.analyseMailbox(world(), NOW, { days: 7, internal: [D] });
  const find = (kind, fn) => r.findings.filter((f) => f.kind === kind && (!fn || fn(f)));
  const no = find('non-owner-access');
  assert.deepEqual(no.map((f) => f.actor + '>' + f.mailbox).sort(), ['attacker@evil.example>syn.ceo@' + D, 'syn.assistant@' + D + '>syn.ceo@' + D, 'syn.it@' + D + '>syn.cfo@' + D, 'syn.temp@' + D + '>syn.hr@' + D].sort(), 'owner and system access are not findings');
  const by = (a) => no.find((f) => f.actor.startsWith(a));
  assert.equal(by('syn.assistant').severity, 'low'); assert.match(by('syn.assistant').reasons.join(' '), /known delegate/);
  assert.equal(by('syn.temp').severity, 'high'); assert.match(by('syn.temp').reasons.join(' '), /Sync/); assert.match(by('syn.temp').reasons.join(' '), /first access/);
  assert.equal(by('attacker').severity, 'critical'); assert.match(by('attacker').reasons.join(' '), /outside the organisation/);
  assert.match(by('syn.it').reasons.join(' '), /logon type: admin/); assert.equal(by('syn.it').count, 300);
  // baseline: the CFO's mailbox spikes against a median of 0 (MAD floored at 1); the CEO's steady delegate does not
  const cfo = r.baseline.find((b) => b.mailbox === 'syn.cfo@' + D), ceo = r.baseline.find((b) => b.mailbox === 'syn.ceo@' + D);
  assert.ok(cfo.flagged && cfo.peak === 300 && cfo.median === 0 && cfo.z > 100, JSON.stringify(cfo)); assert.match(cfo.why, /robust z = /); assert.match(cfo.why, /floored at 1/);
  assert.equal(ceo.flagged, false, 'two a day against two a day');
  assert.equal(find('access-volume').length, 1); assert.equal(find('access-volume')[0].mailbox, 'syn.cfo@' + D);
  // permissions
  const perm = find('permission');
  assert.equal(perm.length, 3);
  assert.equal(perm.find((f) => /FullAccess/.test(f.detail.rights)).severity, 'high'); assert.match(perm.find((f) => /FullAccess/.test(f.detail.rights)).reasons.join(' '), /AutoMapping off/);
  assert.equal(perm.find((f) => f.detail.rights === 'SendAs').severity, 'high');
  assert.equal(perm.find((f) => f.detail.rights === 'SendOnBehalf').severity, 'medium');
  // forwarding outside without a copy
  const fw = find('forwarding'); assert.equal(fw.length, 1); assert.equal(fw[0].severity, 'critical'); assert.deepEqual(fw[0].detail.external, ['drop@freemail.example']); assert.match(fw[0].reasons.join(' '), /no copy kept/);
  // inbox rules
  const rules = find('inbox-rule'); assert.equal(rules.length, 2);
  const out = rules.find((f) => f.detail.external.length), del = rules.find((f) => f.detail.deletes);
  assert.equal(out.severity, 'critical'); assert.match(out.reasons.join(' '), /payment/);
  assert.equal(del.severity, 'high'); assert.match(del.reasons.join(' '), /created by syn\.it@corp\.example, not the mailbox owner/);
  // audit off
  const off = find('audit-off'); assert.equal(off.length, 2); assert.ok(off.every((f) => f.severity === 'critical')); assert.ok(off.some((f) => /whole organisation/.test(f.reasons[0])));
  // purges: 150 items by a non-owner within an hour; the owner's 20 are not flagged; the compliance purge is critical
  const pu = find('purge'); assert.equal(pu.length, 2);
  assert.equal(pu.find((f) => f.detail.op === 'HardDelete').count, 150); assert.equal(pu.find((f) => f.detail.op === 'HardDelete').severity, 'high');
  assert.equal(pu.find((f) => f.detail.cmdlet === 'New-ComplianceSearchAction').severity, 'critical');
  // eDiscovery exports
  const ed = find('ediscovery'); assert.equal(ed.length, 2); assert.ok(ed.every((f) => f.severity === 'high'), JSON.stringify(ed.map((f) => f.severity)));
  // every finding explains itself; no subject (clear or hashed) reaches the output
  assert.ok(r.findings.every((f) => f.reasons.length && SEV(f.severity)));
  const txt = JSON.stringify(r); assert.ok(!txt.includes('board minutes') && !txt.includes('sha256:'), 'subjects never in the output');
  assert.equal(r.series.length, 7); assert.ok(r.series.reduce((a, x) => a + x.accesses, 0) >= 300);
});
function SEV(s) { return ['critical', 'high', 'medium', 'low'].includes(s); }

const GB = 1073741824;
const USAGE = (rows) => '﻿Report Refresh Date,User Principal Name,Display Name,Is Deleted,Deleted Date,Created Date,Last Activity Date,Item Count,Storage Used (Byte),Issue Warning Quota (Byte),Prohibit Send Quota (Byte),Prohibit Send/Receive Quota (Byte),Deleted Item Count,Deleted Item Size (Byte),Deleted Item Quota (Byte),Has Archive,Recipient Type,Report Period\r\n'
  + rows.map((r) => ['2026-11-17', r[0], r[1], 'False', '', '2024-01-01', r[2], 1000, r[3] * GB, 98 * GB, 99 * GB, 100 * GB, 0, 0, 0, r[4] ? 'True' : 'False', r[5] || 'User', 7].join(',')).join('\r\n') + '\r\n';
const ACT = (rows) => 'Report Refresh Date,User Principal Name,Display Name,Is Deleted,Deleted Date,Last Activity Date,Send Count,Receive Count,Read Count,Meeting Created Count,Meeting Interacted Count,Assigned Products,Report Period\n'
  + rows.map((r) => ['2026-11-17', r[0], 'x', 'False', '', r[1], r[2], r[3], r[4], 0, 0, 'SPE_E3', 30].join(',')).join('\n') + '\n';
const MBX = [['syn.ceo@' + D, 'Syn CEO', '2026-11-16', 99.5, true], ['syn.cfo@' + D, 'Syn CFO', '2026-11-16', 98.5, false], ['syn.idle@' + D, 'Syn Idle', '2026-03-01', 2, false], ['syn.shared@' + D, 'Syn Shared', '2026-11-16', 3, false, 'Shared'],
  ['syn.a@' + D, 'Syn A', '2026-11-16', 10, false], ['syn.b@' + D, 'Syn B', '2026-11-16', 11, false], ['syn.c@' + D, 'Syn C', '2026-11-16', 12, false]];
const ACTS = [['syn.ceo@' + D, '2026-11-16', 400, 900, 800], ['syn.cfo@' + D, '2026-11-16', 120, 2000, 1500], ['syn.a@' + D, '2026-11-16', 5, 50, 40], ['syn.b@' + D, '2026-11-16', 6, 60, 50], ['syn.c@' + D, '2026-11-16', 7, 70, 60]];
const USERS = [
  { name: 'Syn CEO', upn: 'syn.ceo@' + D, dept: 'Executive Management', lic: 1, skus: ['SPE_E5'], enabled: true, last: '2026-11-16T08:00:00Z' },
  { name: 'Syn CFO', upn: 'syn.cfo@' + D, dept: 'Finance', lic: 2, skus: ['SPE_E3', 'EXCHANGESTANDARD'], enabled: true, last: '2026-11-16T08:00:00Z' },
  { name: 'Syn Idle', upn: 'syn.idle@' + D, dept: 'Finance', lic: 1, skus: ['SPE_E3'], enabled: true, last: '2026-03-01T08:00:00Z' },
  { name: 'Syn Shared', upn: 'syn.shared@' + D, dept: '', lic: 1, skus: ['EXCHANGESTANDARD'], enabled: true, last: null },
  { name: 'Syn Gone', upn: 'syn.gone@' + D, dept: 'Projects', lic: 1, skus: ['SPE_E3'], enabled: false, last: '2026-01-01T08:00:00Z' },
  { name: 'Syn AD-off', upn: 'syn.adoff@' + D, dept: 'Projects', lic: 1, skus: ['SPE_E3'], enabled: true, last: '2026-11-10T08:00:00Z' },
  { name: 'Syn A', upn: 'syn.a@' + D, dept: 'IT', lic: 1, skus: ['SPE_E3'], enabled: true, last: '2026-11-16T08:00:00Z' },
  { name: 'Syn B', upn: 'syn.b@' + D, dept: 'IT', lic: 1, skus: ['SPE_E3'], enabled: true, last: '2026-11-16T08:00:00Z' },
  { name: 'Syn C', upn: 'syn.c@' + D, dept: 'IT', lic: 1, skus: ['SPE_E3'], enabled: true, last: '2026-11-16T08:00:00Z' },
];
function graphStub(o = {}) {
  const calls = [];
  return { calls, status: () => ({ ready: o.ready !== false, missing: o.ready === false ? ['tenant ID missing'] : [] }),
    data: () => (o.noUsers ? { configured: false, reason: 'synthetic' } : { configured: true, updated: '2026-11-18T08:00:00Z', users: { total: USERS.length, list: o.users || USERS }, blocks: { users: { ok: true } } }),
    graphContent: async (u) => { calls.push(u); if (o.deny) throw Object.assign(new Error('HTTP 403'), { status: 403 }); return Buffer.from(/getMailboxUsageDetail/.test(u) ? (o.usage || USAGE(MBX)) : ACT(ACTS)); } };
}
const identity = { size: () => 3, lookup: (u) => (u === 'syn.adoff@' + D ? { sam: 'syn.adoff', disabled: true } : u === 'syn.a@' + D ? { sam: 'syn.a', disabled: false } : null),
  summary: () => ({ synced: '2026-11-18T06:00:00Z', dormant_days: 90, counts: { users: 3, enabled: 2, disabled: 1, privileged: 1, dormant: 0, pwd_never_expires: 1 }, privileged_groups: [{ name: 'Domain Admins', dn: 'CN=Domain Admins,DC=corp', members: 2, nested_members: 1 }], server: 'dc1.corp.example' }) };
const COL = { enabled: true, types: { 'Audit.Exchange': { subscribed: true, records: 10, last_end: NOW - H }, 'Audit.General': { subscribed: true } } };

async function setup(o = {}) {
  const state = await createState({ dir: fs.mkdtempSync(path.join(os.tmpdir(), 'sentra-m365aud-')) });
  const asked = [], events = o.events || world();
  const search = { fetchEvents: async (q) => { parseQuery(q.q); asked.push(q); return events; } };
  const graph = o.graph || graphStub(o.g || {});
  const X = M.createM365Audit({ state, graph, search, identity: o.identity === undefined ? identity : o.identity, config: { m365: { internal_domains: [D] } }, now: () => NOW, collector: o.collector === undefined ? () => COL : o.collector });
  const api = fakeApi({ realRanks: true }); M.register(api, { state, config: {}, m365AuditEngine: X, log: { warn() {}, error() {}, info() {}, every() {} } });
  return { api, X, state, asked, graph };
}

test('email use: Graph reports through the allow-list, quotas, inactive with a licence, departments, growth, concealed names', async () => {
  assert.ok(M.REPORT_PATHS.test("/reports/getEmailActivityUserDetail(period='D90')") && !M.REPORT_PATHS.test('/users') && !M.REPORT_PATHS.test("/reports/getMailboxUsageDetail(period='D7')/../../users"));
  const { X, state, graph } = await setup();
  state.collection('m365aud_daily').put({ id: '2026-10-18', total_mb: 100000, mailboxes: 7, sizes: { ['syn.cfo@' + D]: [60 * 1024, 900] } });
  const r = await X.read('syn.op');
  assert.equal(r.mailboxes, 7); assert.equal(r.concealed, false);
  assert.deepEqual(graph.calls.sort(), ["/reports/getEmailActivityUserDetail(period='D30')", "/reports/getEmailActivityUserDetail(period='D7')", "/reports/getEmailActivityUserDetail(period='D90')", "/reports/getMailboxUsageDetail(period='D7')"].sort(), 'only the four allow-listed reports');
  const v = X.emailUse('operator', 30), m = (u) => v.mailboxes.find((x) => x.upn === u);
  assert.equal(v.named, true); assert.equal(m('syn.ceo@' + D).quota_state, 'prohibit-send'); assert.equal(m('syn.cfo@' + D).quota_state, 'warning');
  assert.equal(m('syn.idle@' + D).inactive, true); assert.equal(m('syn.idle@' + D).licensed, true); assert.equal(v.kpis.inactive_licensed, 1, 'the idle user only');
  assert.equal(v.kpis.shared, 1); assert.equal(v.kpis.archive, 1); assert.equal(v.top_senders[0].upn, 'syn.ceo@' + D); assert.equal(v.top_receivers[0].upn, 'syn.cfo@' + D);
  assert.equal(m('syn.cfo@' + D).growth30_mb, Math.round((98.5 - 60) * 1024 * 10) / 10, 'growth against the daily history');
  assert.equal(v.departments[0].dept, 'Finance'); assert.equal(v.trend.length, 2);
  const vv = X.emailUse('viewer', 30);
  assert.equal(vv.named, false); assert.equal(vv.mailboxes, undefined); assert.equal(vv.top_senders, undefined);
  assert.ok(!JSON.stringify(vv).includes('syn.'), 'a viewer gets no names'); assert.ok(vv.departments.every((d) => d.mailboxes >= 3 || /Other departments/.test(d.dept)), 'small departments grouped for a viewer');
  // concealed: hashes are detected and never shown as people, even to an administrator
  const hashed = MBX.map((x, i) => [('B5B6E4B6CC8A3A2EF7CD4E0A64DB1B3' + i).slice(0, 32)].concat(x.slice(1)));
  const c = await setup({ g: { usage: USAGE(hashed) } }); const rc = await c.X.read('syn.op'); assert.equal(rc.concealed, true);
  const vc = c.X.emailUse('admin', 30); assert.equal(vc.named, false); assert.equal(vc.mailboxes, undefined); assert.match(vc.conceal_how, /Conceal user, group, and site names in all reports/); assert.match(vc.conceal_how, /Global Administrator/);
  await assert.rejects(c.X.exportTable({ table: 'email-use', period: 30 }), /Conceal user/);
  // a missing permission says which
  const d = await setup({ g: { deny: true } }); await assert.rejects(d.X.read('syn.op'), /Reports\.Read\.All/);
  // not connected: says what to connect
  const n = await setup({ g: { ready: false } }); assert.match(n.X.emailUse('operator', 30).note, /Reports\.Read\.All/); await assert.rejects(n.X.read('syn.op'), (e) => e.code === 409);
});

test('licence and AD cross-checks: disabled in Entra / AD, no sign-in, shared with a licence, overlapping plans; AD summary is counts only', async () => {
  const { X } = await setup(); await X.read('syn.op');
  const v = X.licence('operator'), C = v.checks;
  assert.deepEqual(C.disabled_entra.map((x) => x.upn), ['syn.gone@' + D]);
  assert.deepEqual(C.disabled_ad.map((x) => x.upn), ['syn.adoff@' + D]);
  assert.deepEqual(C.no_signin.map((x) => x.upn).sort(), ['syn.idle@' + D, 'syn.shared@' + D].sort());
  assert.deepEqual(C.shared_licensed.map((x) => x.upn), ['syn.shared@' + D]); assert.match(C.shared_licensed[0].reason, /needs none/);
  assert.deepEqual(C.overlap.map((x) => x.upn), ['syn.cfo@' + D]); assert.match(C.overlap[0].reason, /EXCHANGESTANDARD is already included in SPE_E3/);
  assert.equal(v.ad.state, 'ok'); assert.equal(v.ad.counts.disabled, 1); assert.ok(!JSON.stringify(v.ad).includes('dc1.corp'), 'no server details');
  const vv = X.licence('viewer'); assert.equal(vv.checks, undefined); assert.equal(vv.counts.overlap, 1); assert.ok(!JSON.stringify(vv).includes('syn.'), 'a viewer gets counts only');
  // sign-in not readable / no AD: the notes say what to grant
  const n = await setup({ identity: null, g: { users: USERS.map((u) => Object.assign({}, u, { last: undefined })) } });
  const nv = n.X.licence('operator'); assert.equal(nv.counts.no_signin, 0); assert.ok(nv.notes.some((x) => /AuditLog\.Read\.All/.test(x))); assert.equal(nv.ad.state, 'not_synced');
  const u = await setup({ g: { noUsers: true } }); assert.equal(u.X.licence('operator').state, 'not_read'); assert.match(u.X.licence('operator').note, /User\.Read\.All/);
});

test('routes: roles, validation, audit records, PDPL, CSV export, settings, empty states', async () => {
  const { api, asked } = await setup();
  let r = await api.call('GET', '/api/soc/m365-audit/mailbox?days=7', { role: 'viewer', user: 'syn.viewer' });
  assert.equal(r.status, 200); assert.equal(r.body.findings, undefined); assert.ok(r.body.kpis.findings > 10); assert.ok(!JSON.stringify(r.body).includes('syn.ceo'), 'a viewer: counts only');
  assert.match(r.body.note, /not proof/); assert.equal(api.audits.length, 0, 'no names, no audit record');
  assert.equal(asked[0].from, NOW - 35 * DAY, 'the window and its 28-day baseline');
  r = await api.call('GET', '/api/soc/m365-audit/mailbox?days=7&severity=critical', { role: 'operator', user: 'syn.op' });
  assert.equal(r.status, 200); assert.ok(r.body.findings.length >= 4 && r.body.findings.every((f) => f.severity === 'critical'));
  assert.ok(api.audits.some((a) => a.action === 'm365audit.mailbox.view' && a.user === 'syn.op' && a.detail.severity === 'critical'));
  r = await api.call('GET', '/api/soc/m365-audit/mailbox?days=90', { role: 'operator' }); assert.equal(r.status, 400); assert.match(r.body.error, /^days must be one of/);
  r = await api.call('GET', '/api/soc/m365-audit/mailbox?kind=everything', { role: 'operator' }); assert.equal(r.status, 400); assert.match(r.body.error, /^kind/);
  r = await api.call('GET', '/api/soc/m365-audit/email-use?period=365', { role: 'viewer' }); assert.equal(r.status, 400); assert.match(r.body.error, /^period/);
  // read now: operators, audited
  r = await api.call('POST', '/api/soc/m365-audit/email-use/read', { role: 'viewer', body: {} }); assert.equal(r.status, 403);
  r = await api.call('POST', '/api/soc/m365-audit/email-use/read', { role: 'operator', user: 'syn.op', body: {} }); assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.ok(api.audits.some((a) => a.action === 'm365audit.email-use.read'));
  r = await api.call('GET', '/api/soc/m365-audit/email-use?period=7', { role: 'admin', user: 'syn.admin' }); assert.ok(r.body.mailboxes.length === 7); assert.ok(api.audits.some((a) => a.action === 'm365audit.email-use.view' && a.detail.rows === 7));
  r = await api.call('GET', '/api/soc/m365-audit/licence', { role: 'analyst' }); assert.equal(r.body.checks, undefined, 'an analyst sees counts');
  r = await api.call('GET', '/api/soc/m365-audit/licence', { role: 'operator', user: 'syn.op' }); assert.ok(r.body.checks); assert.ok(api.audits.some((a) => a.action === 'm365audit.licence.view'));
  // CSV export: operators only, audited, formula cells neutralised
  r = await api.call('GET', '/api/soc/m365-audit/export?table=mailbox-findings&days=7', { role: 'viewer' }); assert.equal(r.status, 403);
  r = await api.call('GET', '/api/soc/m365-audit/export?table=mailbox-findings&days=7', { role: 'analyst' }); assert.equal(r.status, 403);
  r = await api.call('GET', '/api/soc/m365-audit/export?table=passwords', { role: 'operator' }); assert.equal(r.status, 400); assert.match(r.body.error, /^table must be one of/);
  r = await api.call('GET', '/api/soc/m365-audit/export?table=mailbox-findings&days=7', { role: 'operator', user: 'syn.exp' });
  assert.equal(r.status, 200); assert.match(r.body.csv, /^﻿Severity,Finding,Actor/); assert.ok(r.body.csv.includes('=HYPERLINK') && !/(^|,)"?[=+@]/m.test(r.body.csv), 'the hostile rule name is inside a cell, never at its start');
  assert.ok(!r.body.csv.includes('board minutes'));
  assert.ok(api.audits.some((a) => a.action === 'm365audit.export' && a.target === 'mailbox-findings' && a.user === 'syn.exp' && a.detail.rows > 10));
  for (const tb of ['mailbox-baseline', 'email-use', 'licence-checks']) { r = await api.call('GET', '/api/soc/m365-audit/export?table=' + tb, { role: 'operator' }); assert.equal(r.status, 200, tb + ' ' + JSON.stringify(r.body)); assert.ok(r.body.rows > 0, tb); }
  // settings: admin only, validated, audited
  r = await api.call('PUT', '/api/soc/m365-audit/settings', { role: 'operator', body: { z_threshold: 4 } }); assert.equal(r.status, 403);
  r = await api.call('PUT', '/api/soc/m365-audit/settings', { role: 'admin', body: { z_threshold: 50 } }); assert.equal(r.status, 400); assert.match(r.body.error, /^z_threshold must be at most 10/);
  r = await api.call('PUT', '/api/soc/m365-audit/settings', { role: 'admin', body: { z_threshold: 4, evil: 1 } }); assert.equal(r.status, 200); assert.deepEqual(r.body.changed, ['z_threshold']); assert.equal(r.body.values.evil, undefined);
  assert.ok(api.audits.some((a) => a.action === 'm365audit.settings'));
  // the AI: operators only
  r = await api.call('POST', '/api/soc/m365-audit/ask', { role: 'analyst', body: { question: 'who reads the CEO mailbox?' } }); assert.equal(r.status, 403);
  r = await api.call('POST', '/api/soc/m365-audit/ask', { role: 'operator', body: { question: 'x' } }); assert.ok(r.status === 400 || r.status === 503);
  // status lists the permissions to grant
  r = await api.call('GET', '/api/soc/m365-audit/status', { role: 'viewer' }); assert.ok(r.body.permissions.some((p) => /ActivityFeed\.Read/.test(p)) && r.body.permissions.some((p) => /Reports\.Read\.All/.test(p)));
});

test('empty states: no collector, no Audit.Exchange, subscribed but nothing yet - each says what to enable', async () => {
  let s = await setup({ events: [], collector: () => ({ enabled: false }) });
  let r = await s.X.mailboxView('viewer', { days: 7 }); assert.equal(r.collector.state, 'not_collected'); assert.match(r.empty, /ActivityFeed\.Read/); assert.match(r.empty, /Audit\.Exchange/);
  s = await setup({ events: [], collector: () => ({ enabled: true, types: { 'Audit.SharePoint': {} } }) });
  r = await s.X.mailboxView('viewer', { days: 7 }); assert.match(r.empty, /without the Audit\.Exchange content type/);
  s = await setup({ events: [] }); r = await s.X.mailboxView('viewer', { days: 7 }); assert.equal(r.collector.state, 'collected'); assert.match(r.empty, /AuditDisabled False/); assert.match(r.empty, /E3 or E5/);
  s = await setup({ events: [], collector: null }); r = await s.X.mailboxView('viewer', { days: 7 }); assert.equal(r.collector.state, 'not_collected');
});

test('overlaps and quota states', () => {
  assert.deepEqual(M.overlapsOf(['SPE_E5', 'SPE_E3']), [['SPE_E5', 'SPE_E3']]);
  assert.deepEqual(M.overlapsOf(['SPE_E3', 'POWER_BI_PRO']), []);
  assert.equal(M.quotaState({ size_mb: 95, warn_mb: 98, quota_mb: 100 }, 90), 'near');
  assert.equal(M.quotaState({ size_mb: 10, warn_mb: 98, quota_mb: 100 }, 90), 'ok');
  assert.equal(M.quotaState({ size_mb: null }, 90), 'unknown');
  assert.match(M.toCsv(['a'], [['+cmd'], ['-1'], ['@x'], ['ok,"q"']]), /'\+cmd\r\n'-1\r\n'@x\r\n"ok,""q"""/);
});
