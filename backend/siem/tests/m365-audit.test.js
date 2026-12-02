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

/* ---------------------------------------------------------------- mailbox usage audit */
// SYNTHETIC message trace records go through the REAL parser (parse/m365.js messageTrace); a fake ClickHouse checks the SQL the engine
// sends (tagged, parameterised, time-bounded, expanded rows left out, a row limit) and answers it by aggregating the synthetic events
// with the same rules, using only the parameters it was given.
const DM = 'sub.' + D;
let mid = 0;
const mt = (from, to, ts, o = {}) => parser.parse('', { obj: Object.assign({ id: 'mt-' + (++mid), senderAddress: from, recipientAddress: to, receivedDateTime: new Date(ts).toISOString(), status: 'Delivered', size: 9000, messageId: '<m' + mid + '@syn>' }, o) });
function trace() {
  const L = [];
  // syn.lina: 8 messages, all internal (one of them to three people: one message, three rows), a sub-domain counts as internal
  for (let i = 0; i < 7; i++) L.push(mt('syn.lina@' + D, 'syn.omar@' + (i % 2 ? DM : D), NOW - (i + 1) * DAY));
  for (const r of ['syn.a@' + D, 'syn.b@' + D, 'syn.c@' + D]) L.push(mt('syn.lina@' + D, r, NOW - 9 * DAY, { messageId: '<team@syn>' }));
  // syn.omar: 10 internal and ONE external: disqualified
  for (let i = 0; i < 10; i++) L.push(mt('syn.omar@' + D, 'syn.lina@' + D, NOW - (i + 1) * DAY));
  L.push(mt('syn.omar@' + D, 'buyer@partner.example', NOW - 3 * DAY));
  // syn.few: 3 internal, under the minimum of 5
  for (let i = 0; i < 3; i++) L.push(mt('syn.few@' + D, 'syn.lina@' + D, NOW - (i + 1) * DAY));
  // syn.dl: 6 internal; a distribution list it wrote to expanded to an outside member (mail-expanded): not the sender's choice, left out
  for (let i = 0; i < 6; i++) L.push(mt('syn.dl@' + D, 'all-staff@' + D, NOW - (i + 1) * DAY));
  L.push(mt('syn.dl@' + D, 'contractor@outside.example', NOW - 2 * DAY, { status: 'Expanded' }));
  // a failed delivery still counts as sent; messages with no id count one per row
  for (let i = 0; i < 5; i++) L.push(mt('syn.noid@' + D, 'syn.lina@' + D, NOW - (i + 1) * DAY, { messageId: undefined, status: i ? 'Delivered' : 'Failed' }));
  // inbound from outside: not an internal sender
  for (let i = 0; i < 9; i++) L.push(mt('news@vendor.example', 'syn.lina@' + D, NOW - (i + 1) * DAY));
  // outside the 90-day window: syn.old mailed outside 120 days ago, internal only since
  L.push(mt('syn.old@' + D, 'x@partner.example', NOW - 120 * DAY));
  for (let i = 0; i < 5; i++) L.push(mt('syn.old@' + D, 'syn.lina@' + D, NOW - (i + 1) * DAY));
  // the earliest trace event in the window: 85 days ago (a full 90-day window is covered)
  L.push(mt('syn.omar@' + D, 'syn.lina@' + D, NOW - 89 * DAY));
  return L;
}
function fakeCh(events, o = {}) {
  const calls = [];
  return { calls, query: async (sql, params, opts) => {
    calls.push({ sql, params, opts });
    if (o.fail) throw new Error('synthetic store down');
    const from = params.t_from.value, to = params.t_to.value, Dm = params.d.value;
    const dom = (a) => String(a).slice(String(a).indexOf('@') + 1).toLowerCase(), IN = (a) => Dm.some((x) => dom(a) === x || dom(a).endsWith('.' + x));
    const W = events.filter((e) => e.ts >= from && e.ts < to && e.src_type === 'm365' && e.host === 'exchange-mailflow' && e.action !== 'mail-expanded');
    if (/^\/\*q:m365aud_trace_cov\*\//.test(sql)) return [{ n: String(W.length), first: String(W.length ? Math.min(...W.map((e) => e.ts)) : 0) }];
    if (/^\/\*q:m365aud_trace_senders\*\//.test(sql)) {
      const G = new Map();
      for (const e of W) {
        if (!/@/.test(e.user) || !/@/.test(e.target_user) || !IN(e.user)) continue;
        const g = G.get(e.user) || G.set(e.user, { ids: new Set(), bare: 0, ext: 0, extD: new Set(), intD: new Set(), last: 0 }).get(e.user);
        if (e.fields.message_id) g.ids.add(e.fields.message_id); else g.bare++;
        if (IN(e.target_user)) g.intD.add(dom(e.target_user)); else { g.ext++; g.extD.add(dom(e.target_user)); }
        g.last = Math.max(g.last, e.ts);
      }
      return [...G.entries()].map(([sender, g]) => ({ sender, msgs: String(g.ids.size + g.bare), ext_rows: String(g.ext), ext_domains: String(g.extD.size), int_domains: [...g.intD].slice(0, 5), last: String(g.last) }))
        .sort((a, b) => b.msgs - a.msgs).slice(0, params.lim.value);
    }
    throw new Error('unexpected query: ' + sql.slice(0, 80));
  } };
}
const U2 = (rows) => 'Report Refresh Date,User Principal Name,Display Name,Is Deleted,Deleted Date,Created Date,Last Activity Date,Item Count,Storage Used (Byte),Issue Warning Quota (Byte),Prohibit Send Quota (Byte),Prohibit Send/Receive Quota (Byte),Deleted Item Count,Deleted Item Size (Byte),Deleted Item Quota (Byte),Has Archive,Recipient Type,Report Period\n'
  + rows.map((r) => ['2026-11-17', r[0], r[1], 'False', '', r[3] || '2024-01-01', r[2], 100, (r[4] || 1) * GB, 98 * GB, 99 * GB, 100 * GB, 0, 0, 0, 'False', r[5] || 'User', 7].join(',')).join('\n') + '\n';
const MBX2 = [['syn.lina@' + D, 'Syn Lina', '2026-11-16'], ['syn.omar@' + D, 'Syn Omar', '2026-11-16'], ['syn.quiet@' + D, 'Syn Quiet', '2026-11-10'], ['syn.nosend@' + D, 'Syn Nosend', '2026-11-15'],
  ['syn.idle100@' + D, 'Syn Idle100', '2026-08-10', '', 3], ['syn.idle200@' + D, 'Syn Idle200', '2026-05-01'], ['syn.idle400@' + D, 'Syn Idle400', '2025-10-01'], ['syn.never@' + D, 'Syn Never', ''],
  ['syn.newbie@' + D, 'Syn Newbie', '', '2026-11-10'], ['syn.room@' + D, 'Syn Room', '', '2024-01-01', 1, 'Shared'], ['syn.sharedq@' + D, 'Syn Shared Quiet', '2026-11-16', '', 1, 'Shared']];
const ACT2 = (p) => 'Report Refresh Date,User Principal Name,Display Name,Is Deleted,Deleted Date,Last Activity Date,Send Count,Receive Count,Read Count,Meeting Created Count,Meeting Interacted Count,Assigned Products,Report Period\n'
  + [['syn.lina@' + D, 40], ['syn.omar@' + D, 30], ['syn.quiet@' + D, 0], ['syn.sharedq@' + D, 0], ['syn.idle100@' + D, 0, '2026-08-10']].map((r) => ['2026-11-17', r[0], 'x', 'False', '', r[2] || '2026-11-16', r[1], 10, 10, 0, 0, 'SPE_E3', p].join(',')).join('\n') + '\n';
const USERS2 = [
  { name: 'Syn Lina', upn: 'syn.lina@' + D, dept: 'Claims', lic: 1, skus: ['SPE_E3'], enabled: true, last: '2026-11-16T08:00:00Z' },
  { name: 'Syn Omar', upn: 'syn.omar@' + D, dept: 'Claims', lic: 1, skus: ['SPE_E3'], enabled: true, last: '2026-11-16T08:00:00Z' },
  { name: 'Syn Quiet', upn: 'syn.quiet@' + D, dept: 'Finance', lic: 1, skus: ['SPE_E5'], enabled: true, last: '2026-11-10T08:00:00Z' },
  { name: 'Syn Nosend', upn: 'syn.nosend@' + D, dept: 'Finance', lic: 1, skus: ['SPE_E3'], enabled: true, last: '2026-11-15T08:00:00Z' },
  { name: 'Syn Idle100', upn: 'syn.idle100@' + D, dept: 'IT', lic: 1, skus: ['SPE_E3'], enabled: true, last: '2026-08-10T08:00:00Z' },
  { name: 'Syn Idle200', upn: 'syn.idle200@' + D, dept: 'IT', lic: 1, skus: ['EXCHANGESTANDARD'], enabled: true, last: null },
  { name: 'Syn Idle400', upn: 'syn.idle400@' + D, dept: 'IT', lic: 0, skus: [], enabled: true, last: '2025-10-01T08:00:00Z' },
  { name: 'Syn Never', upn: 'syn.never@' + D, dept: 'IT', lic: 1, skus: ['SPE_E3'], enabled: true, last: null },
  { name: 'Syn Newbie', upn: 'syn.newbie@' + D, dept: 'IT', lic: 1, skus: ['SPE_E3'], enabled: true, last: null },
  { name: 'Syn Room', upn: 'syn.room@' + D, dept: '', lic: 0, skus: [], enabled: true },
  { name: 'Syn Shared Quiet', upn: 'syn.sharedq@' + D, dept: '', lic: 1, skus: ['EXCHANGESTANDARD'], enabled: true, last: null },
  { name: 'Syn Few', upn: 'syn.few@' + D, dept: 'Claims', lic: 1, skus: ['SPE_E3'], enabled: true, last: '2026-11-16T08:00:00Z' },
];
async function usageSetup(o = {}) {
  const state = await createState({ dir: fs.mkdtempSync(path.join(os.tmpdir(), 'sentra-m365usage-')) });
  const graph = { status: () => ({ ready: true, missing: [] }), data: () => (o.noUsers ? { configured: false } : { configured: true, updated: '2026-11-18T08:00:00Z', users: { list: o.users || USERS2 }, blocks: { users: { ok: true } } }),
    graphContent: async (u) => Buffer.from(/getMailboxUsageDetail/.test(u) ? (o.usage || U2(MBX2)) : ACT2(/D30/.test(u) ? 30 : 90)) };
  const ch = o.ch || fakeCh(o.events || trace(), o.chOpts || {});
  const config = Object.assign({ m365: { internal_domains: [D] } }, o.config || {});
  const X = M.createM365Audit({ state, graph, search: { fetchEvents: async () => [] }, identity: null, config, now: () => NOW, collector: () => COL, ch, mailTrace: o.mailTrace === undefined ? null : o.mailTrace, brandDomain: o.brand });
  if (o.read !== false) await X.read('syn.setup');
  const api = fakeApi({ realRanks: true }); M.register(api, { state, config: {}, m365AuditEngine: X, log: { warn() {}, error() {}, info() {}, every() {} } });
  return { X, api, ch, state };
}

test('usage audit: the trace aggregation runs IN the database - tagged, parameterised, time-bounded, expanded rows out, a row limit', async () => {
  const { X, ch } = await usageSetup();
  await X.mailUsage('operator', 90);
  assert.equal(ch.calls.length, 2);
  for (const c of ch.calls) {
    assert.match(c.sql, /^\/\*q:m365aud_trace_(cov|senders)\*\/ SELECT /, 'tagged');
    assert.match(c.sql, /ts >= fromUnixTimestamp64Milli\(\{t_from:Int64\}\) AND ts < fromUnixTimestamp64Milli\(\{t_to:Int64\}\)/, 'time-bounded by parameters');
    assert.match(c.sql, /FROM siem\.events WHERE/); assert.match(c.sql, /src_type = 'm365' AND host = 'exchange-mailflow'/);
    assert.match(c.sql, /action != 'mail-expanded'/, 'distribution list expansion left out');
    assert.ok(!c.sql.includes(D) && !/syn\./.test(c.sql), 'no domain or address written into the SQL');
    assert.equal(c.opts.readonly, true); assert.equal(c.params.t_to.value - c.params.t_from.value, 90 * DAY); assert.equal(c.params.t_to.value, NOW);
    assert.deepEqual(c.params.d, { type: 'Array(String)', value: [D, 'safari.com.sa'].filter((x, i, a) => a.indexOf(x) === i) });
  }
  const snd = ch.calls.find((c) => /m365aud_trace_senders/.test(c.sql));
  assert.match(snd.sql, /\{d:Array\(String\)\}/); assert.match(snd.sql, /GROUP BY sender/); assert.match(snd.sql, /LIMIT \{lim:UInt32\}$/); assert.equal(snd.params.lim.value, M.SENDER_MAX);
  assert.match(snd.sql, /uniqExactIf\(fields\['message_id'\], fields\['message_id'\] != ''\) \+ countIf\(fields\['message_id'\] = ''\)/, 'distinct message ids, else rows');
  // a second view within 5 minutes is the same answer (qmemo), the database is not asked again
  await X.mailUsage('viewer', 90); assert.equal(ch.calls.length, 2);
  await X.mailUsage('viewer', 30); assert.equal(ch.calls.length, 4); assert.equal(ch.calls[3].params.t_to.value - ch.calls[3].params.t_from.value, 30 * DAY);
  // the database name comes from the config
  const state = await createState({ dir: fs.mkdtempSync(path.join(os.tmpdir(), 'sentra-m365usage-db-')) }), ch2 = fakeCh(trace());
  const api = fakeApi({ realRanks: true });
  M.register(api, { state, ch: ch2, config: { clickhouse: { database: 'siem_syn' }, m365: { internal_domains: [D] }, m365_audit: { enabled: false } }, noTimers: true, m365Mail: { status: () => ({ enabled: true, ready: true }) }, log: { warn() {}, error() {}, info() {}, every() {} } });
  const r = await api.call('GET', '/api/soc/m365-audit/mail-usage?window=30', { role: 'operator', user: 'syn.op' });
  assert.equal(r.status, 200, JSON.stringify(r.body)); assert.ok(ch2.calls.every((c) => /FROM siem_syn\.events WHERE/.test(c.sql)), 'deps.ch and the configured database are used');
});

test('usage audit: only internal recipients - minimum sent, one external recipient disqualifies, expanded rows ignored, message ids', async () => {
  const { X } = await usageSetup();
  const v = await X.mailUsage('operator', 90), io = v.internal_only;
  assert.equal(io.state, 'ok'); assert.equal(v.trace.state, 'ok');
  assert.deepEqual(io.rows.map((x) => x.upn), ['syn.lina@' + D, 'syn.dl@' + D, 'syn.noid@' + D, 'syn.old@' + D], 'omar mailed outside, few is under 5, inbound senders are not internal');
  const lina = io.rows[0];
  assert.equal(lina.sent, 8, 'the three-recipient message counts once'); assert.equal(lina.name, 'Syn Lina'); assert.equal(lina.dept, 'Claims'); assert.deepEqual(lina.skus, ['SPE_E3']);
  assert.equal(lina.window, 90); assert.match(lina.reason, /^8 messages in 90 days, all to /); assert.ok(lina.domains.includes(D) && lina.domains.includes(DM));
  assert.equal(io.rows.find((x) => x.upn === 'syn.noid@' + D).sent, 5, 'no message id: one per row; a failed delivery still counts');
  assert.equal(io.rows.find((x) => x.upn === 'syn.old@' + D).sent, 5, 'the external mail 120 days ago is outside the window');
  assert.equal(io.consider.length, 3); assert.match(io.consider.join(' '), /needs to send mail outside/); assert.match(io.consider.join(' '), /transport rule/); assert.match(io.consider.join(' '), /lighter licence/);
  assert.match(v.note, /not proof/); assert.equal(v.coverage.partial, false); assert.equal(v.kpis.internal_only, 4);
  // the minimum is a setting
  X.putSettings({ internal_only_min_sent: 6 }); const v6 = await X.mailUsage('operator', 90);
  assert.deepEqual(v6.internal_only.rows.map((x) => x.upn), ['syn.lina@' + D, 'syn.dl@' + D]); assert.equal(v6.internal_only.min_sent, 6);
});

test('usage audit: the internal domains - configured, else the Graph users\' sign-in names, else an empty state that says what to set', async () => {
  assert.deepEqual(M.mailDomainsOf({ configured: ['Corp.Example', 'bad domain'], brand: 'brand.example', users: USERS2 }), { domains: ['corp.example', 'brand.example'], source: 'configured' });
  assert.deepEqual(M.mailDomainsOf({ configured: [], brand: '', users: [{ upn: 'a@corp.example' }, { upn: 'guest_x#EXT#@corp.onmicrosoft.com', guest: true }, { upn: 'b@other.example' }] }), { domains: ['corp.example', 'other.example'], source: 'graph-users' });
  assert.deepEqual(M.mailDomainsOf({ configured: [], brand: '', users: [] }), { domains: [], source: 'none' });
  {
    let s = await usageSetup({ config: { m365: {} }, brand: '' }), v = await s.X.mailUsage('operator', 90);
    assert.equal(v.domains_source, 'graph-users'); assert.deepEqual(v.domains, [D]); assert.match(v.domains_note, /m365\.internal_domains is not set/);
    assert.ok(v.internal_only.rows.some((x) => x.upn === 'syn.lina@' + D), 'the fallback domains are used');
    s = await usageSetup({ config: { m365: {} }, noUsers: true, brand: '' }); v = await s.X.mailUsage('operator', 90);
    assert.equal(v.internal_only.state, 'no_domains'); assert.match(v.internal_only.note, /set m365\.internal_domains/); assert.equal(s.ch.calls.length, 0, 'nothing asked without domains');
    assert.equal(v.kpis.internal_only, null, 'no count is invented');
  }
  // only the brand domain: used, and the page is told to set the real list
  const b = await usageSetup({ config: { m365: {} }, brand: 'brand.example', users: [] }), vb = await b.X.mailUsage('operator', 90);
  assert.equal(vb.domains_source, 'brand'); assert.match(vb.domains_note, /taken from the brand domain/);
});

test('usage audit: licensed but sent nothing - both sources cross-checked, each row says which; shared mailboxes left out', async () => {
  const { X } = await usageSetup();
  const v = await X.mailUsage('operator', 90), L = v.licensed_silent.rows, by = Object.fromEntries(L.map((x) => [x.upn, x]));
  assert.deepEqual(Object.keys(by).sort(), ['syn.idle100@' + D, 'syn.idle200@' + D, 'syn.never@' + D, 'syn.newbie@' + D, 'syn.nosend@' + D, 'syn.quiet@' + D].sort(), 'lina / omar sent; shared and unlicensed left out');
  assert.equal(by['syn.quiet@' + D].source, 'both'); assert.equal(by['syn.quiet@' + D].sent_graph, 0); assert.equal(by['syn.quiet@' + D].sent_trace, 0); assert.match(by['syn.quiet@' + D].reason, /message trace \(90 days\) and Graph email activity \(90 days\)/);
  assert.equal(by['syn.nosend@' + D].source, 'trace'); assert.equal(by['syn.nosend@' + D].sent_graph, null); assert.match(by['syn.nosend@' + D].reason, /message trace only/);
  assert.equal(by['syn.newbie@' + D].new_mailbox, true, 'a mailbox created inside the window is marked new');
  assert.equal(v.kpis.licensed_silent, 6);
  // a 30-day window uses the 30-day Graph report
  const v30 = await X.mailUsage('operator', 30); assert.match(v30.licensed_silent.rows.find((x) => x.upn === 'syn.quiet@' + D).reason, /Graph email activity \(30 days\)/);
  // no message trace: the Graph report alone, said so; a Graph count of 0 is needed (an empty count is no evidence)
  const g = await usageSetup({ events: [] }), vg = await g.X.mailUsage('operator', 90);
  assert.deepEqual(vg.licensed_silent.rows.map((x) => x.upn).sort(), ['syn.idle100@' + D, 'syn.quiet@' + D].sort());
  assert.ok(vg.licensed_silent.rows.every((x) => x.source === 'graph' && /Graph email activity \(90 days\) only/.test(x.reason)));
  assert.match(vg.licensed_silent.note, /rests on the Graph report alone/);
  // the Graph report not read: an empty state, no list
  const n = await usageSetup({ read: false }), vn = await n.X.mailUsage('operator', 90);
  assert.equal(vn.licensed_silent.state, 'not_read'); assert.match(vn.licensed_silent.note, /Read now \(Reports\.Read\.All\)/); assert.equal(vn.idle.state, 'not_read'); assert.equal(vn.kpis.licensed_silent, null);
});

test('usage audit: idle tiers and never used, sorted by days idle, licence and last sign-in; the tiers are a setting', async () => {
  const { X } = await usageSetup();
  let v = await X.mailUsage('operator', 90), L = v.idle.rows;
  assert.deepEqual(L.map((x) => x.upn), ['syn.never@' + D, 'syn.room@' + D, 'syn.idle400@' + D, 'syn.idle200@' + D, 'syn.idle100@' + D], 'never first, then by days idle; a mailbox created 8 days ago is new, not idle');
  const by = Object.fromEntries(L.map((x) => [x.upn, x]));
  assert.equal(by['syn.idle100@' + D].tier, '90'); assert.equal(by['syn.idle100@' + D].days_idle, 100); assert.equal(by['syn.idle100@' + D].licensed, true); assert.equal(by['syn.idle100@' + D].size_mb, 3072);
  assert.equal(by['syn.idle200@' + D].tier, '180'); assert.equal(by['syn.idle200@' + D].last_signin, null, 'never signed in');
  assert.equal(by['syn.idle400@' + D].tier, '365'); assert.equal(by['syn.idle400@' + D].licensed, false);
  assert.equal(by['syn.never@' + D].tier, 'never'); assert.equal(by['syn.never@' + D].days_idle, null); assert.match(by['syn.never@' + D].reason, /no activity recorded since the mailbox was created/);
  assert.equal(by['syn.room@' + D].type, 'Shared'); assert.equal(by['syn.room@' + D].last_signin, undefined, 'no sign-in carried for it');
  assert.deepEqual(v.kpis.idle, { 90: 3, 180: 2, 365: 1 }); assert.equal(v.kpis.never, 2); assert.equal(v.kpis.idle_licensed, 3);
  X.putSettings({ idle_tiers: [60, 120] }); v = await X.mailUsage('operator', 90);
  assert.deepEqual(v.idle.tiers, [60, 120]); assert.deepEqual(v.kpis.idle, { 60: 3, 120: 2 }); assert.equal(v.idle.rows.find((x) => x.upn === 'syn.idle400@' + D).tier, '120');
});

test('usage audit: coverage shorter than the window is reported, and the reasons say how many days the counts cover', async () => {
  const L = trace().filter((e) => e.ts >= NOW - 20 * DAY).concat([mt('syn.omar@' + D, 'syn.lina@' + D, NOW - 19.5 * DAY)]);
  const { X } = await usageSetup({ events: L }), v = await X.mailUsage('operator', 90);
  assert.equal(v.coverage.partial, true); assert.equal(v.coverage.covered_days, 20); assert.equal(Date.parse(v.coverage.covered_from), Math.min(...L.filter((e) => e.action !== 'mail-expanded').map((e) => e.ts)));
  assert.match(v.coverage.note, /reaches back only to .* 20 of the 90 days\. Counts cover those 20 days, not 90\./);
  const lina = v.internal_only.rows.find((x) => x.upn === 'syn.lina@' + D); assert.match(lina.reason, /^8 messages in 20 days \(trace since \d{4}-\d{2}-\d{2}\), all to /); assert.equal(lina.covered_days, 20);
  assert.ok(!/in 90 days/.test(JSON.stringify(v.internal_only.rows)), 'no 90-day claim on 20 days of trace');
});

test('usage audit: empty states - trace not collected, collector running but nothing yet, the store failing, concealed names', async () => {
  let s = await usageSetup({ events: [] }), v = await s.X.mailUsage('operator', 90);
  assert.equal(v.internal_only.state, 'not_collected'); assert.match(v.internal_only.note, /^Exchange Online message trace is not collected - connect Microsoft 365 in the Integration Hub \(message trace\)/);
  assert.match(v.internal_only.note, /ExchangeMessageTrace\.Read\.All/); assert.equal(v.kpis.internal_only, null); assert.equal(v.internal_only.rows, undefined);
  s = await usageSetup({ events: [], mailTrace: () => ({ enabled: false, ready: true, missing: [] }) }); v = await s.X.mailUsage('operator', 90); assert.match(v.internal_only.note, /switched off: m365\.mailtrace is false/);
  s = await usageSetup({ events: [], mailTrace: () => ({ enabled: true, ready: false, missing: ['tenant ID missing'] }) }); v = await s.X.mailUsage('operator', 90); assert.match(v.internal_only.note, /Missing: tenant ID missing/);
  s = await usageSetup({ events: [], mailTrace: () => ({ enabled: true, ready: true, missing: [], last_poll_at: '2026-11-18T08:45:00Z', last_error: 'permission not granted: ExchangeMessageTrace.Read.All' }) });
  v = await s.X.mailUsage('operator', 90); assert.equal(v.internal_only.state, 'no_events'); assert.match(v.internal_only.note, /collector is running but no trace .* Last pull failed: permission not granted/);
  // the store fails: the trace part says so, the Graph lists still answer, nothing kept (the next view asks again)
  s = await usageSetup({ chOpts: { fail: true } }); v = await s.X.mailUsage('operator', 90);
  assert.equal(v.internal_only.state, 'failed'); assert.match(v.internal_only.note, /did not answer the message trace query/); assert.ok(v.idle.rows.length > 0);
  assert.ok(!JSON.stringify(v).includes('synthetic store down'), 'the store\'s own error text stays in the log'); await s.X.mailUsage('operator', 90); assert.equal(s.ch.calls.length, 4);
  // no event store at all
  const st = await createState({ dir: fs.mkdtempSync(path.join(os.tmpdir(), 'sentra-m365usage-noch-')) }); const X0 = M.createM365Audit({ state: st, config: { m365: { internal_domains: [D] } }, now: () => NOW });
  v = await X0.mailUsage('operator', 90); assert.equal(v.internal_only.state, 'no_store'); assert.equal(v.idle.state, 'not_read');
  // concealed: the trace list keeps real addresses; the Graph lists name no one, even for an administrator
  const hashed = MBX2.map((x, i) => [('C5B6E4B6CC8A3A2EF7CD4E0A64DB1B3' + i.toString(16)).slice(0, 32)].concat(x.slice(1)));
  s = await usageSetup({ usage: U2(hashed) }); v = await s.X.mailUsage('admin', 90);
  assert.equal(v.concealed, true); assert.ok(v.internal_only.rows.length > 0); assert.equal(v.licensed_silent.state, 'concealed'); assert.match(v.licensed_silent.note, /Conceal user/);
  assert.equal(v.idle.rows, undefined); assert.ok(v.idle.count > 0, 'counts still shown');
  await assert.rejects(s.X.exportTable({ table: 'idle-mailboxes', window: 90 }), /nothing to export: .*Conceal user/);
});

test('usage audit routes: viewer counts only, operator names and an audit record, validation naming the field, CSV export, settings', async () => {
  const { api } = await usageSetup();
  let r = await api.call('GET', '/api/soc/m365-audit/mail-usage', { role: 'viewer', user: 'syn.viewer' });
  assert.equal(r.status, 200); assert.equal(r.body.window, 90, 'the default window'); assert.equal(r.body.named, false);
  assert.equal(r.body.kpis.internal_only, 4); assert.equal(r.body.kpis.licensed_silent, 6); assert.equal(r.body.internal_only.rows, undefined); assert.equal(r.body.idle.rows, undefined);
  assert.ok(!JSON.stringify(r.body).includes('syn.'), 'a viewer gets no names'); assert.match(r.body.note, /operators and above \(PDPL\)/);
  assert.ok(!api.audits.some((a) => a.action === 'm365audit.mail-usage.view'), 'no names, no audit record');
  r = await api.call('GET', '/api/soc/m365-audit/mail-usage?window=180', { role: 'analyst', user: 'syn.an' }); assert.equal(r.status, 200); assert.equal(r.body.named, false, 'an analyst sees counts');
  r = await api.call('GET', '/api/soc/m365-audit/mail-usage?window=30', { role: 'operator', user: 'syn.op' });
  assert.equal(r.status, 200); assert.equal(r.body.named, true); assert.ok(r.body.internal_only.rows.length && r.body.licensed_silent.rows.length && r.body.idle.rows.length);
  const a = api.audits.find((x) => x.action === 'm365audit.mail-usage.view'); assert.ok(a && a.user === 'syn.op' && a.detail.window === 30 && a.detail.idle === 5, JSON.stringify(a));
  r = await api.call('GET', '/api/soc/m365-audit/mail-usage?window=60', { role: 'operator' }); assert.equal(r.status, 400); assert.match(r.body.error, /^window must be one of: 30, 90, 180/);
  r = await api.call('GET', '/api/soc/m365-audit/mail-usage?window=90&names=all', { role: 'viewer' }); assert.equal(r.status, 200); assert.equal(r.body.internal_only.rows, undefined, 'an undeclared field changes nothing');
  // CSV export: operators, audited, the window validated
  for (const tb of ['internal-only', 'licensed-silent', 'idle-mailboxes']) {
    r = await api.call('GET', '/api/soc/m365-audit/export?table=' + tb, { role: 'viewer' }); assert.equal(r.status, 403, tb);
    r = await api.call('GET', '/api/soc/m365-audit/export?table=' + tb, { role: 'analyst' }); assert.equal(r.status, 403, tb);
    r = await api.call('GET', '/api/soc/m365-audit/export?table=' + tb + '&window=180', { role: 'operator', user: 'syn.exp' }); assert.equal(r.status, 200, tb + ' ' + JSON.stringify(r.body)); assert.ok(r.body.rows > 0 && /^﻿/.test(r.body.csv), tb);
    assert.ok(api.audits.some((x) => x.action === 'm365audit.export' && x.target === tb && x.user === 'syn.exp' && x.detail.window === 180 && x.detail.rows === r.body.rows), tb + ' audited');
  }
  r = await api.call('GET', '/api/soc/m365-audit/export?table=internal-only&window=180', { role: 'operator' }); assert.match(r.body.csv, /^﻿Account,Name,Department,Licences,Messages sent/); assert.match(r.body.csv, /syn\.lina@corp\.example,Syn Lina,Claims,SPE_E3,8,180/);
  assert.equal(r.body.filename, 'internal-only-senders-180d.csv');
  r = await api.call('GET', '/api/soc/m365-audit/export?table=internal-only&window=7', { role: 'operator' }); assert.equal(r.status, 400); assert.match(r.body.error, /^window must be one of/);
  // settings: admin only, validated naming the field
  r = await api.call('PUT', '/api/soc/m365-audit/settings', { role: 'operator', body: { internal_only_min_sent: 3 } }); assert.equal(r.status, 403);
  r = await api.call('PUT', '/api/soc/m365-audit/settings', { role: 'admin', body: { internal_only_min_sent: 0 } }); assert.equal(r.status, 400); assert.match(r.body.error, /^internal_only_min_sent must be at least 1/);
  r = await api.call('PUT', '/api/soc/m365-audit/settings', { role: 'admin', body: { internal_only_min_sent: 'many' } }); assert.equal(r.status, 400); assert.match(r.body.error, /^internal_only_min_sent must be a whole number/);
  r = await api.call('PUT', '/api/soc/m365-audit/settings', { role: 'admin', body: { idle_tiers: [180, 90] } }); assert.equal(r.status, 400); assert.match(r.body.error, /^idle_tiers must be in ascending order/);
  r = await api.call('PUT', '/api/soc/m365-audit/settings', { role: 'admin', body: { idle_tiers: ['90', 180] } }); assert.equal(r.status, 400); assert.match(r.body.error, /^idle_tiers must be 1 to 4 whole numbers/);
  r = await api.call('PUT', '/api/soc/m365-audit/settings', { role: 'admin', body: { idle_tiers: [10] } }); assert.equal(r.status, 400); assert.match(r.body.error, /^idle_tiers/);
  r = await api.call('PUT', '/api/soc/m365-audit/settings', { role: 'admin', body: { idle_tiers: [30, 60, 90, 180, 365] } }); assert.equal(r.status, 400); assert.match(r.body.error, /^idle_tiers has more than 4 entries/);
  r = await api.call('PUT', '/api/soc/m365-audit/settings', { role: 'admin', user: 'syn.admin', body: { internal_only_min_sent: 10, idle_tiers: [60, 120, 400] } });
  assert.equal(r.status, 200); assert.deepEqual(r.body.changed, ['internal_only_min_sent', 'idle_tiers']); assert.deepEqual(r.body.values.idle_tiers, [60, 120, 400]);
  assert.ok(api.audits.some((x) => x.action === 'm365audit.settings' && x.user === 'syn.admin' && x.detail.changed.includes('idle_tiers')));
  r = await api.call('GET', '/api/soc/m365-audit/mail-usage', { role: 'viewer' }); assert.equal(r.body.kpis.internal_only, 0, 'the new minimum applies at once'); assert.deepEqual(Object.keys(r.body.kpis.idle), ['60', '120', '400']);
  r = await api.call('GET', '/api/soc/m365-audit/status', { role: 'viewer' }); assert.ok(r.body.permissions.some((p) => /ExchangeMessageTrace\.Read\.All/.test(p))); assert.equal(r.body.mail_trace.collected, false); assert.equal(r.body.settings.internal_only_min_sent, 10);
});

/* ---------------------------------------------------------------- shared mailboxes, forwarding & delegation */
// The current state IT Asset Management reads from Exchange Online (engine/exo-inventory.js there) arrives as a SYNTHETIC inventory and
// is read against SYNTHETIC Graph users, the AD snapshot, the Graph mailbox report and the audit log's inbox-rule findings.
const SYSINV = { role: 'admin', user: 'system:itam-exo-inventory' };
const mb = (address, o = {}) => Object.assign({ upn: address, address, name: address.split('@')[0], type: 'UserMailbox', fwd_smtp: '', fwd: null, keep_copy: false, send_on_behalf: [], hidden: false, audit: true, created: '2024-01-01T00:00:00Z', archive: 'None', disabled: null }, o);
function inventory(at, o = {}) {
  return { state: 'ok', at, by: 'syn.op', scope: 'shared+forwarding', partial: !!o.partial, perm_read: o.partial ? 3 : 5, perm_total: 5, capped: false, account_disabled_read: true,
    mailboxes: [
      mb('finance@' + D, { type: 'SharedMailbox', name: 'Finance (shared)', send_on_behalf: [{ address: 'syn.gone@' + D, raw: 'Syn Gone', type: 'UserMailbox' }] }),
      mb('hr-shared@' + D, { type: 'SharedMailbox', name: 'HR (shared)' }),
      mb('syn.ceo@' + D, { name: 'Syn CEO' }),
      mb('syn.omar@' + D, { fwd_smtp: 'omar.home@gmail.example' }),
      mb('syn.lina@' + D, { fwd: { address: 'syn.gone@' + D, type: 'UserMailbox', raw: 'Syn Gone' }, keep_copy: true }),
      mb('syn.x@' + D, { fwd: { address: '', type: 'not-found', raw: 'Old Contact' } }),
      mb('syn.int@' + D, { fwd_smtp: 'syn.lina@' + DM, keep_copy: true }),
    ],
    permissions: [
      { mailbox: 'finance@' + D, user: 'syn.lina@' + D, right: 'FullAccess' }, { mailbox: 'finance@' + D, user: 'syn.left@' + D, right: 'SendAs' },
      { mailbox: 'syn.ceo@' + D, user: 'syn.temp@' + D, right: 'SendAs' },
      { mailbox: 'finance@' + D, user: 'syn.many@' + D, right: 'FullAccess' }, { mailbox: 'syn.ceo@' + D, user: 'syn.many@' + D, right: 'FullAccess' },
    ].concat(o.extra || []),
    tenant: { remote_domains: [{ domain: '*', auto_forward: true }], outbound_policies: [{ name: 'Default', mode: 'On', default: true }] }, errors: {} };
}
const USERS3 = [
  { name: 'Finance (shared)', upn: 'finance@' + D, lic: 1, skus: ['EXCHANGESTANDARD'], enabled: true },
  { name: 'HR (shared)', upn: 'hr-shared@' + D, lic: 0, skus: [], enabled: false },
  { name: 'Syn CEO', upn: 'syn.ceo@' + D, lic: 1, skus: ['SPE_E5'], enabled: true }, { name: 'Syn Omar', upn: 'syn.omar@' + D, lic: 1, skus: ['SPE_E3'], enabled: true },
  { name: 'Syn Lina', upn: 'syn.lina@' + D, lic: 1, skus: ['SPE_E3'], enabled: true }, { name: 'Syn Gone', upn: 'syn.gone@' + D, lic: 1, skus: ['SPE_E3'], enabled: false },
  { name: 'Syn Temp', upn: 'syn.temp@' + D, lic: 1, skus: ['SPE_E3'], enabled: true }, { name: 'Syn Many', upn: 'syn.many@' + D, lic: 1, skus: ['SPE_E3'], enabled: true },
  { name: 'Syn X', upn: 'syn.x@' + D, lic: 1, enabled: true }, { name: 'Syn Int', upn: 'syn.int@' + D, lic: 1, enabled: true },
];
async function sharingSetup(o = {}) {
  const state = await createState({ dir: fs.mkdtempSync(path.join(os.tmpdir(), 'sentra-m365share-')) });
  const usage = U2([['finance@' + D, 'Finance (shared)', '2026-01-02', '', 2, 'Shared'], ['hr-shared@' + D, 'HR (shared)', '2026-11-16', '', 60, 'Shared']]);
  const graph = { status: () => ({ ready: true }), data: () => ({ configured: true, users: { list: USERS3 }, blocks: { users: { ok: true } } }), graphContent: async (u) => Buffer.from(/getMailboxUsageDetail/.test(u) ? usage : ACT2(90)) };
  const ev = [cmdlet('syn.cfo@' + D, 'New-InboxRule', { Mailbox: 'syn.cfo@' + D, Name: 'to home', ForwardTo: 'cfo.home@freemail.example' }, NOW - 5 * DAY)];
  const X = M.createM365Audit({ state, graph, search: { fetchEvents: async () => ev }, identity: o.identity || null, config: { m365: { internal_domains: [D], protected_accounts: ['SYN.CEO@' + D] }, m365_audit: { delegate_many: 2 } }, now: () => NOW, collector: () => COL, brandDomain: '' });
  await X.read('syn.setup');
  const api = fakeApi({ realRanks: true }); M.register(api, { state, config: {}, m365AuditEngine: X, log: { warn() {}, error() {}, info() {}, every() {} } });
  return { X, api };
}

test('sharing: shared mailboxes - sign-in enabled, licensed, no delegate, orphaned delegates, inactive', async () => {
  const { X } = await sharingSetup();
  X.receiveInventory(inventory(new Date(NOW - H).toISOString()));
  const v = await X.sharing('operator'), by = Object.fromEntries(v.shared.map((x) => [x.mailbox, x]));
  const fin = by['finance@' + D], hr = by['hr-shared@' + D];
  assert.deepEqual(fin.flags.sort(), ['inactive', 'licensed', 'orphaned', 'sign-in'].sort(), JSON.stringify(fin.flags));
  assert.equal(fin.sign_in, true); assert.match(fin.reasons.join(' '), /can sign in - block sign-in/); assert.match(fin.reasons.join(' '), /does not need/);
  assert.match(fin.reasons.join(' '), /2 delegate\(s\) disabled or gone: /); assert.deepEqual(fin.full_access.sort(), ['syn.lina@' + D, 'syn.many@' + D]); assert.deepEqual(fin.send_as, ['syn.left@' + D]); assert.deepEqual(fin.send_on_behalf, ['syn.gone@' + D]);
  assert.equal(fin.severity, 'high'); assert.match(fin.reasons.join(' '), /no activity since 2026-01-02/);
  assert.deepEqual(hr.flags.sort(), ['needs-licence', 'no-delegate'].sort(), 'sign-in blocked; 60 GB without a licence; nobody reads it'); assert.equal(hr.sign_in, false);
  assert.equal(v.kpis.shared, 2); assert.equal(v.kpis.shared_sign_in, 1); assert.equal(v.kpis.shared_licensed, 1); assert.equal(v.kpis.shared_no_delegate, 1); assert.equal(v.kpis.shared_inactive, 1);
  assert.match(v.note, /not proof/); assert.match(v.note, /HR Offboarding/); assert.equal(v.links.mail_admin, 'm365-mail-admin.html');
});

test('sharing: forwarding (current state) - external high, to a disabled account, to no recipient, internal; the tenant policy; inbox rules from the audit log', async () => {
  const { X } = await sharingSetup();
  X.receiveInventory(inventory(new Date(NOW - H).toISOString()));
  const v = await X.sharing('operator'), by = Object.fromEntries(v.forwarding.map((x) => [x.mailbox, x]));
  assert.equal(by['syn.omar@' + D].external, true); assert.equal(by['syn.omar@' + D].severity, 'high'); assert.match(by['syn.omar@' + D].reasons.join(' '), /outside the company to omar\.home@gmail\.example.*no copy kept/);
  assert.deepEqual(by['syn.lina@' + D].flags, ['disabled-target']); assert.match(by['syn.lina@' + D].reasons.join(' '), /forwards to syn\.gone@corp\.example, disabled in Entra ID.*a copy stays/);
  assert.deepEqual(by['syn.x@' + D].flags, ['no-recipient']); assert.match(by['syn.x@' + D].reasons[0], /does not exist \(Old Contact\)/);
  assert.equal(by['syn.int@' + D].external, false, 'a sub-domain is internal'); assert.equal(by['syn.int@' + D].severity, 'low');
  assert.equal(v.forwarding[0].mailbox, 'syn.omar@' + D, 'external first');
  assert.equal(v.kpis.forwarding, 4); assert.equal(v.kpis.forwarding_external, 1); assert.equal(v.kpis.forwarding_bad_target, 2);
  assert.equal(v.policy.read, true); assert.equal(v.policy.outbound_mode, 'On'); assert.equal(v.policy.remote_default_auto_forward, true); assert.match(v.policy.note, /forwarding outside the company is delivered/);
  assert.equal(v.rule_forwarding.length, 1); assert.equal(v.rule_forwarding[0].source, 'seen in the audit log'); assert.deepEqual(v.rule_forwarding[0].to, ['cfo.home@freemail.example']);
});

test('sharing: delegation - many mailboxes, orphaned, SendAs on a protected mailbox, new since the last snapshot and removed', async () => {
  const { X } = await sharingSetup();
  X.receiveInventory(inventory(new Date(NOW - DAY - H).toISOString()));
  let v = await X.sharing('operator'); assert.equal(v.kpis.new_grants, null, 'no earlier snapshot: nothing called new'); assert.equal(v.compared_with, null);
  const today = inventory(new Date(NOW - H).toISOString(), { extra: [{ mailbox: 'syn.ceo@' + D, user: 'syn.lina@' + D, right: 'FullAccess' }] });
  today.permissions = today.permissions.filter((g) => !(g.user === 'syn.left@' + D));
  X.receiveInventory(today); v = await X.sharing('operator');
  const g = (mbx, u, r) => v.delegation.find((x) => x.mailbox === mbx && x.user === u && x.right === r);
  assert.ok(g('syn.ceo@' + D, 'syn.temp@' + D, 'SendAs').flags.includes('protected-sendas')); assert.equal(g('syn.ceo@' + D, 'syn.temp@' + D, 'SendAs').severity, 'high');
  assert.ok(g('finance@' + D, 'syn.many@' + D, 'FullAccess').flags.includes('many')); assert.match(g('finance@' + D, 'syn.many@' + D, 'FullAccess').reasons.join(' '), /access to 2 mailboxes \(threshold 2\)/);
  assert.ok(g('finance@' + D, 'syn.gone@' + D, 'SendOnBehalf').flags.includes('orphaned'));
  const nw = g('syn.ceo@' + D, 'syn.lina@' + D, 'FullAccess'); assert.ok(nw.flags.includes('new')); assert.match(nw.reasons.join(' '), /new since the last snapshot \(2026-11-17\)/); assert.equal(nw.first_seen, '2026-11-18');
  assert.equal(g('syn.ceo@' + D, 'syn.temp@' + D, 'SendAs').first_seen, '2026-11-17');
  assert.equal(v.kpis.new_grants, 1); assert.deepEqual(v.removed, [{ mailbox: 'finance@' + D, user: 'syn.left@' + D, right: 'SendAs', last_seen: '2026-11-17' }]); assert.equal(v.kpis.removed_grants, 1);
  assert.equal(v.kpis.protected_sendas, 1); assert.equal(v.kpis.many, 2, 'syn.many and syn.lina (her new grant)'); assert.equal(v.delegation[0].severity, 'high');
  // a partial permission read is said, and a shared mailbox with no delegate is not called unread
  X.receiveInventory(inventory(new Date(NOW - H).toISOString(), { partial: true })); v = await X.sharing('operator');
  assert.ok(v.partial && v.notes.some((n) => /^3 of 5 mailboxes' permissions read/.test(n))); assert.match(v.shared.find((x) => x.mailbox === 'hr-shared@' + D).reasons.join(' '), /no delegate read \(the permission read was partial\)/);
});

test('sharing routes: only IT Asset Management sends; validation naming the entry; viewer counts, operator names audited; CSV; settings; empty states', async () => {
  const { api } = await sharingSetup();
  let r = await api.call('GET', '/api/soc/m365-audit/sharing', { role: 'viewer' }); assert.equal(r.status, 200); assert.equal(r.body.state, 'not_received');
  assert.match(r.body.how, /Exchange\.ManageAsApp/); assert.match(r.body.how, /View-Only Recipients/); assert.match(r.body.how, /HR Offboarding, Exchange Online settings/);
  r = await api.call('POST', '/api/soc/m365-audit/exo-inventory', { role: 'admin', user: 'syn.admin', body: inventory(new Date(NOW).toISOString()) }); assert.equal(r.status, 403, 'a person cannot post an inventory');
  r = await api.call('POST', '/api/soc/m365-audit/exo-inventory', Object.assign({ body: inventory(new Date(NOW).toISOString()) }, { role: 'operator', user: SYSINV.user })); assert.equal(r.status, 403);
  r = await api.call('POST', '/api/soc/m365-audit/exo-inventory', Object.assign({ body: { state: 'not_configured', at: new Date(NOW).toISOString(), how: 'set it up (synthetic)' } }, SYSINV)); assert.equal(r.status, 200);
  r = await api.call('GET', '/api/soc/m365-audit/sharing', { role: 'viewer' }); assert.equal(r.body.state, 'not_configured'); assert.equal(r.body.how, 'set it up (synthetic)');
  const bad = inventory(new Date(NOW).toISOString()); bad.mailboxes[2] = mb('not an address');
  r = await api.call('POST', '/api/soc/m365-audit/exo-inventory', Object.assign({ body: bad }, SYSINV)); assert.equal(r.status, 400); assert.match(r.body.error, /^mailboxes\[2\]\.address must be a mail address/);
  const bad2 = inventory(new Date(NOW).toISOString()); bad2.permissions[0].right = 'Owner';
  r = await api.call('POST', '/api/soc/m365-audit/exo-inventory', Object.assign({ body: bad2 }, SYSINV)); assert.equal(r.status, 400); assert.match(r.body.error, /^permissions\[0\]\.right must be FullAccess or SendAs/);
  r = await api.call('POST', '/api/soc/m365-audit/exo-inventory', Object.assign({ body: Object.assign(inventory('yesterday'), {}) }, SYSINV)); assert.equal(r.status, 400); assert.match(r.body.error, /^at must be a time/);
  r = await api.call('POST', '/api/soc/m365-audit/exo-inventory', Object.assign({ body: inventory(new Date(NOW - H).toISOString()) }, SYSINV)); assert.equal(r.status, 200); assert.equal(r.body.stored, true);
  assert.ok(api.audits.some((a) => a.action === 'm365audit.exo-inventory.received' && a.user === SYSINV.user && a.detail.mailboxes === 7));
  r = await api.call('GET', '/api/soc/m365-audit/sharing', { role: 'viewer', user: 'syn.viewer' });
  assert.equal(r.body.state, 'ok'); assert.equal(r.body.kpis.forwarding_external, 1); assert.equal(r.body.shared, undefined); assert.equal(r.body.delegation, undefined);
  assert.ok(!JSON.stringify(r.body).includes('syn.'), 'a viewer: counts only'); assert.ok(!api.audits.some((a) => a.action === 'm365audit.sharing.view'));
  r = await api.call('GET', '/api/soc/m365-audit/sharing', { role: 'operator', user: 'syn.op' }); assert.ok(r.body.shared.length && r.body.forwarding.length && r.body.delegation.length);
  assert.ok(api.audits.some((a) => a.action === 'm365audit.sharing.view' && a.user === 'syn.op' && a.detail.grants === r.body.delegation.length));
  for (const tb of ['shared-mailboxes', 'forwarding', 'delegation']) {
    r = await api.call('GET', '/api/soc/m365-audit/export?table=' + tb, { role: 'analyst' }); assert.equal(r.status, 403, tb);
    r = await api.call('GET', '/api/soc/m365-audit/export?table=' + tb, { role: 'operator', user: 'syn.exp' }); assert.equal(r.status, 200, tb + JSON.stringify(r.body)); assert.ok(r.body.rows > 0);
    assert.ok(api.audits.some((a) => a.action === 'm365audit.export' && a.target === tb && a.user === 'syn.exp'), tb);
  }
  r = await api.call('GET', '/api/soc/m365-audit/export?table=forwarding', { role: 'operator' }); assert.match(r.body.csv, /inbox rule \(seen in the audit log\)/);
  r = await api.call('PUT', '/api/soc/m365-audit/settings', { role: 'admin', body: { delegate_many: 1 } }); assert.equal(r.status, 400); assert.match(r.body.error, /^delegate_many must be at least 2/);
  r = await api.call('PUT', '/api/soc/m365-audit/settings', { role: 'admin', body: { delegate_many: 25 } }); assert.equal(r.status, 200);
  r = await api.call('GET', '/api/soc/m365-audit/sharing', { role: 'operator' }); assert.equal(r.body.kpis.many, 0); assert.equal(r.body.settings.delegate_many, 25);
  r = await api.call('GET', '/api/soc/m365-audit/sharing?names=1', { role: 'viewer' }); assert.equal(r.body.delegation, undefined, 'an undeclared field changes nothing');
  r = await api.call('GET', '/api/soc/m365-audit/status', { role: 'viewer' }); assert.equal(r.body.exchange_inventory.state, 'ok'); assert.ok(r.body.permissions.some((p) => /View-Only Recipients/.test(p)));
});
