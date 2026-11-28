// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Group Policy Editor (engine/gpo-editor.js) over a SYNTHETIC domain read-out: the order GPOs apply to an OU (link order, parent to
// child, block inheritance, enforced last, status, security filtering), the winning value and conflicts, the baseline, the findings
// (empty, unlinked, applies to nobody, SYSVOL mismatch), explainable ML (contained / near-duplicate, clusters, peer outliers); changes
// from the catalogue only, simulated first, four-eyes, a frozen script with its SHA-256, done, verified by the next read-out; drift
// explained or not; roles, validation and the audit.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { startApp } = require('./helpers');
const { registerDuty } = require('../engine/duty');
const GE = require('../engine/gpo-editor');

const D = 'DC=safari,DC=syn', OU = (x) => x + ',' + D;
const g = (n) => '00000000-0000-4000-8000-' + String(n).padStart(12, '0');
const R = (key, name, value) => ({ side: 'computer', ext: 'Registry', kind: 'RegistryValue', name: key + '\\' + name, value: String(value), category: '' });
const KEY = { lsa: 'HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Control\\Lsa', srv: 'HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Services\\LanmanServer\\Parameters', dns: 'HKEY_LOCAL_MACHINE\\Software\\Policies\\Microsoft\\Windows NT\\DNSClient', sys: 'HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System', wd: 'HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Control\\SecurityProviders\\WDigest' };
const ACC = (name, v) => ({ side: 'computer', ext: 'Security', kind: 'Account', name, value: String(v), category: '' });
const GPO = (id, name, settings, extra) => Object.assign({ id, name, status: 'AllSettingsEnabled', created: '2024-01-01T00:00:00Z', modified: '2026-10-01T00:00:00Z', owner: 'SAFARI\\Domain Admins', wmi: '', computer_version: 3, computer_sysvol: 3, user_version: 0, user_sysvol: 0, apply_to: ['NT AUTHORITY\\Authenticated Users'], settings }, extra || {});
const WS = [R(KEY.lsa, 'LmCompatibilityLevel', 5), R(KEY.srv, 'SMB1', 0), R(KEY.dns, 'EnableMulticast', 0), R(KEY.sys, 'EnableLUA', 1)];
function readout(at, mut) {
  const r = { generated_by: 'sentra-gpo-readout', version: 1, domain: 'safari.syn', domain_dn: D, at: at || '2026-11-27T08:00:00Z',
    gpos: [GPO(GE.DEFAULT_DOMAIN, 'Default Domain Policy', [ACC('MinimumPasswordLength', 8), ACC('PasswordComplexity', 'true'), ACC('LockoutBadCount', 0), ACC('ClearTextPassword', 'false')]),
      GPO(GE.DEFAULT_DC, 'Default Domain Controllers Policy', [{ side: 'computer', ext: 'Security', kind: 'SecurityOptions', name: 'MACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LDAPServerIntegrity', value: '1', category: '' }, { side: 'computer', ext: 'AuditSettings', kind: 'AuditSetting', name: 'Audit Credential Validation', value: '1', category: '' }]),
      GPO(g(1), 'Workstation Security', WS), GPO(g(2), 'Workstation Security - copy', WS.concat([R(KEY.wd, 'UseLogonCredential', 0)])),
      GPO(g(3), 'Old Hardening', [R(KEY.lsa, 'LmCompatibilityLevel', 3), R(KEY.lsa, 'NoLMHash', 1), R(KEY.lsa, 'RestrictAnonymous', 1)], { computer_version: 5, computer_sysvol: 4 }),
      GPO(g(4), 'Server Baseline', [R(KEY.srv, 'RequireSecuritySignature', 1), R(KEY.lsa, 'NoLMHash', 1), R(KEY.lsa, 'RestrictAnonymous', 1)]),
      GPO(g(5), 'Domain Enforced', [R(KEY.dns, 'EnableMulticast', 0), R(KEY.wd, 'UseLogonCredential', 0), R(KEY.sys, 'EnableLUA', 1)]),
      GPO(g(6), 'Empty GPO', []), GPO(g(7), 'Nobody', [R(KEY.sys, 'EnableLUA', 0)], { apply_to: [] }),
      GPO(g(8), 'Laptops <img src=x onerror=1>', [R(KEY.dns, 'EnableMulticast', 1), R(KEY.sys, 'EnableLUA', 1), R(KEY.srv, 'SMB1', 0)])],
    ous: [{ dn: D, block: false, links: [{ id: GE.DEFAULT_DOMAIN, order: 1, enabled: true, enforced: false }, { id: g(3), order: 2, enabled: true, enforced: false }, { id: g(5), order: 3, enabled: true, enforced: true }], computers: 0, users: 3 },
      { dn: OU('OU=Domain Controllers'), block: false, links: [{ id: GE.DEFAULT_DC, order: 1, enabled: true, enforced: false }], computers: 2, users: 0 },
      { dn: OU('OU=HQ'), block: false, links: [{ id: g(1), order: 1, enabled: true, enforced: false }], computers: 0, users: 0 },
      { dn: OU('OU=Computers,OU=HQ'), block: false, links: [{ id: g(2), order: 1, enabled: true, enforced: false }], computers: 120, users: 0 },
      { dn: OU('OU=Servers,OU=HQ'), block: true, links: [{ id: g(4), order: 1, enabled: true, enforced: false }], computers: 30, users: 0 },
      { dn: OU('OU=Sites'), block: false, links: [{ id: g(7), order: 1, enabled: true, enforced: false }, { id: g(8), order: 2, enabled: true, enforced: false }], computers: 40, users: 250 }] };
  if (mut) mut(r); return r;
}
const AD = { user: 'syed', role: 'admin' }, AD2 = { user: 'omar.syn', role: 'admin' }, OP = { user: 'nora.syn', role: 'operator' }, VW = { user: 'vera.syn', role: 'viewer' }, BOT = { user: 'ai:gpo-admin', role: 'admin' };
async function setup(t) {
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  registerDuty(e.app.srv, e.app, { noTimer: true, python: process.env.PYTHON || 'python3' });
  const call = (m, p, b, who) => e.req(m, p, Object.assign(b !== undefined ? { body: b } : {}, who || AD));
  return { e, call, audits: (a) => e.app.store.auditTail(500).filter((x) => x.action === a) };
}

test('effective settings: link order, parent to child, block inheritance, enforced last; status and security filtering; conflicts', () => {
  const ro = GE.cleanReadout(readout()), M = GE.model(ro), E = (dn) => GE.effective(M, M.ous.get(dn.toLowerCase()));
  const comp = E(OU('OU=Computers,OU=HQ'));
  assert.deepEqual(comp.applied.map((x) => x.name), ['Old Hardening', 'Default Domain Policy', 'Workstation Security', 'Workstation Security - copy', 'Domain Enforced'], 'root (link order 2 then 1), HQ, the OU, enforced last');
  const lm = comp.eff.computer.get('reg:hklm\\system\\currentcontrolset\\control\\lsa\\lmcompatibilitylevel'); assert.equal(lm.value, '5'); assert.equal(lm.gpo_name, 'Workstation Security - copy');
  const c = comp.conflicts.find((x) => /LmCompatibilityLevel/.test(x.label)); assert.equal(c.winner.value, '5'); assert.deepEqual(c.losers.map((x) => x.name), ['Old Hardening']);
  const srv = E(OU('OU=Servers,OU=HQ')); assert.deepEqual(srv.applied.map((x) => x.name), ['Server Baseline', 'Domain Enforced'], 'blocked inheritance: only its own link and the enforced one');
  const sites = E(OU('OU=Sites')); assert.ok(!sites.applied.some((x) => x.name === 'Nobody'), 'a GPO nobody may apply is not applied');
  assert.equal(sites.eff.computer.get('reg:hklm\\software\\policies\\microsoft\\windows nt\\dnsclient\\enablemulticast').value, '0', 'the enforced domain GPO wins over the OU\'s own');
  // the status switches a side off
  const ro2 = GE.cleanReadout(readout(null, (r) => { r.gpos.find((x) => x.id === g(2)).status = 'ComputerSettingsDisabled'; })), M2 = GE.model(ro2);
  assert.equal(GE.effective(M2, M2.ous.get(OU('OU=Computers,OU=HQ').toLowerCase())).eff.computer.get('reg:hklm\\system\\currentcontrolset\\control\\securityproviders\\wdigest\\uselogoncredential').gpo_name, 'Domain Enforced');
});

test('analysis: baseline, findings, explainable ML (contained / near-duplicate, clusters, outliers), drift', () => {
  const { out } = GE.analyse(GE.cleanReadout(readout()));
  const B = Object.fromEntries(out.baseline.map((b) => [b.id, b]));
  assert.equal(B['BL-PWLEN'].status, 'fail'); assert.match(B['BL-PWLEN'].evidence[0], /: 8 \(from "Default Domain Policy"\)/);
  assert.equal(B['BL-LOCKOUT'].status, 'fail'); assert.equal(B['BL-PWCOMPLEX'].status, 'pass'); assert.equal(B['BL-CLEARTEXT'].status, 'pass');
  assert.equal(B['BL-LDAPSIGN'].status, 'fail'); assert.equal(B['BL-LDAPSIGN'].cat, 'ldap-signing-dc'); assert.equal(B['BL-LDAPSIGN'].rec, '2');
  assert.equal(B['BL-LMCOMPAT'].status, 'fail'); assert.ok(B['BL-LMCOMPAT'].failing.some((x) => x.ou === 'Servers' && /not set/.test(x.value)), 'blocked Servers OU: not set = the Windows default');
  assert.ok(!B['BL-LMCOMPAT'].failing.some((x) => x.ou === 'Computers'));
  assert.equal(B['BL-LLMNR'].status, 'pass', 'the enforced domain GPO reaches every OU');
  const F = (id) => out.findings.filter((f) => f.id === id).map((f) => f.gpo_name);
  assert.deepEqual(F('GPO-EMPTY'), ['Empty GPO']); assert.ok(F('GPO-UNLINKED').includes('Empty GPO')); assert.deepEqual(F('GPO-NOBODY'), ['Nobody']); assert.deepEqual(F('GPO-REPLICATION'), ['Old Hardening']);
  assert.ok(out.findings.some((f) => f.id === 'GPO-CONFLICT' && /Workstation Security - copy/.test(f.text)));
  const p = out.ml.pairs.find((x) => [x.a, x.b].sort().join() === [g(1), g(2)].sort().join()); assert.equal(p.kind, 'contained'); assert.equal(p.contained.small_name, 'Workstation Security'); assert.ok(p.similarity >= 0.8);
  assert.ok(out.ml.clusters.some((c) => c.gpos.some((x) => x.id === g(1)) && c.gpos.some((x) => x.id === g(2))));
  const o = out.ml.outliers.find((x) => x.gpo === g(8)); assert.equal(o.value, '1'); assert.equal(o.majority, '0'); assert.match(o.of, /3 of 4/);
  assert.ok(out.kpis.retire_candidates >= 2); assert.equal(out.drift, null);
  assert.ok(out.score > 0 && out.score < 100);
  // drift: a GPO changed between two read-outs, no change recorded
  const before = GE.cleanReadout(readout()), after = GE.cleanReadout(readout('2026-11-28T08:00:00Z', (r) => { const x = r.gpos.find((q) => q.id === g(8)); x.computer_version = 9; x.settings[0].value = '0'; }));
  const d = GE.analyse(after, before, []).out; assert.equal(d.drift.unexplained, 1); assert.ok(d.findings.some((f) => f.id === 'GPO-DRIFT' && /enablemulticast: 1 -> 0/i.test(f.text)));
});

test('the read-out: validation; the script is read-only', () => {
  for (const [bad, re] of [[null, /not the read-out/], [{ a: 1 }, /not written by/], [{ generated_by: 'sentra-gpo-readout', domain_dn: 'nope', at: '2026-11-27T08:00:00Z' }, /domain distinguished name/], [{ generated_by: 'sentra-gpo-readout', domain_dn: D, at: 'x' }, /at is not a date/]]) assert.throws(() => GE.cleanReadout(bad), re);
  const ro = GE.cleanReadout(readout(null, (r) => { r.gpos.push({ id: 'not-a-guid', name: 'x', settings: [] }); r.ous.push({ dn: 'OU=Elsewhere,DC=other,DC=syn', links: [] }); }));
  assert.ok(!ro.gpos.some((x) => x.name === 'x') && !ro.ous.some((x) => /other/.test(x.dn)), 'bad ids and foreign OUs dropped');
  const sc = GE.readoutScript().split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');
  assert.match(sc, /Get-GPOReport -Guid \$g\.Id -ReportType Xml/); assert.match(sc, /Get-GPInheritance -Target \$t/);
  assert.doesNotMatch(sc, /\b(Set-GP|New-GP|Remove-GP|Backup-GP|Restore-GP|Import-GPO|Set-AD|New-AD|Remove-AD|Invoke-Expression)\w*/, 'only reads');
});

test('changes: catalogue only, simulated, four-eyes, a frozen script, done, verified by the next read-out; drift explained; roles and audit', async (t) => {
  const s = await setup(t);
  assert.equal((await s.call('GET', '/gpo', undefined, VW)).json.kpis, null, 'nothing yet');
  assert.equal((await s.call('GET', '/gpo/script', undefined, OP)).status, 403);
  const sc = await s.call('GET', '/gpo/script'); assert.equal(sc.status, 200); assert.equal(sc.json.file, 'sentra-gpo-readout.ps1');
  assert.equal((await s.call('POST', '/gpo/readout', { readout: JSON.stringify(readout()) }, OP)).status, 403);
  let r = await s.call('POST', '/gpo/readout', { readout: '﻿' + JSON.stringify(readout()) }); assert.equal(r.status, 200, r.raw); assert.equal(r.json.gpos, 10);
  r = await s.call('GET', '/gpo', undefined, VW); assert.equal(r.status, 200); assert.equal(r.json.kpis.gpos, 10); assert.equal(typeof r.json.gpos[0].apply_to, 'string', 'a viewer sees counts, not group names');
  r = await s.call('GET', '/gpo/gpos/' + g(1), undefined, OP); assert.equal(r.json.owner, 'SAFARI\\Domain Admins'); assert.ok(r.json.similar.length);
  assert.equal((await s.call('GET', '/gpo/gpos/' + g(1), undefined, VW)).json.owner, undefined);
  r = await s.call('GET', '/gpo/ou?dn=' + encodeURIComponent(OU('OU=Servers,OU=HQ')), undefined, VW); assert.equal(r.status, 200); assert.equal(r.json.block, true); assert.equal(r.json.applied.length, 2);
  // validation
  const P = (b, who) => s.call('POST', '/gpo/changes', b, who || OP);
  for (const [b, re, code] of [[{ op: 'set-registry', gpo: g(3), setting: 'free-registry', value: '1', reason: 'raise the LM level (synthetic)' }, /one of the catalogue/, 400],
    [{ op: 'set-registry', gpo: g(3), setting: 'lmcompat', value: '1', reason: 'raise the LM level (synthetic)' }, /value: for lmcompat one of 3, 5/, 400],
    [{ op: 'set-registry', gpo: g(99), setting: 'lmcompat', value: '5', reason: 'raise the LM level (synthetic)' }, /a GPO of the last read-out/, 400],
    [{ op: 'unlink', gpo: GE.DEFAULT_DOMAIN, ou: D, reason: 'clean up the domain links (synthetic)' }, /never disabled or removed/, 403],
    [{ op: 'gpo-status', gpo: GE.DEFAULT_DC, status: 'AllSettingsDisabled', reason: 'switch it off (synthetic)' }, /never switched off/, 403],
    [{ op: 'link', gpo: g(1), ou: OU('OU=HQ'), reason: 'link it again (synthetic)' }, /already linked/, 409],
    [{ op: 'link', gpo: g(1), ou: 'OU=Nowhere,' + D, reason: 'link it (synthetic)' }, /an OU \(or the domain\)/, 400],
    [{ op: 'delete-gpo', gpo: g(6), reason: 'it is empty (synthetic)' }, /op must be one of/, 400],
    [{ op: 'set-registry', gpo: g(3), setting: 'lmcompat', value: '5', reason: 'short' }, /reason/, 400]]) {
    const x = await P(b); assert.equal(x.status, code, JSON.stringify(b) + ' ' + x.raw); assert.match(x.json.error, re);
  }
  assert.equal((await P({ op: 'set-registry', gpo: g(3), setting: 'lmcompat', value: '5', reason: 'raise the LM level (synthetic)' }, VW)).status, 403);
  // the simulation: which OUs change, computers, risk
  r = await s.call('POST', '/gpo/simulate', { change: { op: 'set-registry', gpo: g(3), setting: 'lmcompat', value: '5' } }, OP); assert.equal(r.status, 200, r.raw);
  const dns = r.json.ous.map((x) => x.ou).sort(); assert.deepEqual(dns, ['Domain Controllers', 'Sites', 'safari.syn'], 'Computers already gets 5 from its own GPO; blocked Servers is untouched');
  assert.equal(r.json.computers, 42); assert.equal(r.json.risk, 'high', 'the domain level and the domain controllers'); assert.match(r.json.note, /INCLUDING the domain controllers/);
  r = await P({ op: 'set-registry', gpo: g(3), setting: 'lmcompat', value: '5', reason: 'raise the LM level to NTLMv2 only (synthetic)' }); assert.equal(r.status, 200, r.raw);
  const id = r.json.id; assert.equal(r.json.status, 'proposed'); assert.equal(r.json.impact.computers, 42); assert.equal(r.json.risk, 'high');
  assert.equal((await P({ op: 'set-registry', gpo: g(3), setting: 'lmcompat', value: '5', reason: 'the same again (synthetic)' })).status, 409, 'the same change waits once');
  // four-eyes
  assert.equal((await s.call('POST', '/gpo/changes/' + id + '/decide', { decision: 'approved' }, OP)).status, 403, 'an operator does not decide');
  r = await s.call('POST', '/gpo/changes/' + id + '/decide', { decision: 'approved' }, { user: 'nora.syn', role: 'admin' }); assert.equal(r.status, 403); assert.match(r.json.error, /four-eyes/);
  r = await s.call('POST', '/gpo/changes/' + id + '/decide', { decision: 'approved' }, BOT); assert.equal(r.status, 403); assert.match(r.json.error, /service \/ AI identity/);
  assert.equal((await s.call('GET', '/gpo/changes/' + id + '/script')).status, 409, 'no script before approval');
  r = await s.call('POST', '/gpo/changes/' + id + '/decide', { decision: 'approved', comment: 'ok' }, AD2); assert.equal(r.status, 200, r.raw); assert.equal(r.json.script, undefined, 'the script is fetched on its own');
  r = await s.call('GET', '/gpo/changes/' + id + '/script'); assert.equal(r.status, 200);
  assert.match(r.json.script, /Backup-GPO -Guid '00000000-0000-4000-8000-000000000003'/); assert.match(r.json.script, /Set-GPRegistryValue -Guid '00000000-0000-4000-8000-000000000003' -Key 'HKLM\\System\\CurrentControlSet\\Control\\Lsa' -ValueName 'LmCompatibilityLevel' -Type DWord -Value 5/);
  assert.match(r.json.script, /approved by omar\.syn/); assert.equal(r.json.sha256, crypto.createHash('sha256').update(r.json.script).digest('hex'));
  assert.equal((await s.call('GET', '/gpo/changes/' + id + '/script', undefined, OP)).status, 403);
  assert.equal((await s.call('POST', '/gpo/changes/' + id + '/done', { note: 'x' }, OP)).status, 400);
  r = await s.call('POST', '/gpo/changes/' + id + '/done', { note: 'run on DC01 by nora (synthetic)' }, OP); assert.equal(r.status, 200); assert.equal(r.json.status, 'done');
  // the next read-out shows it: verified, and its drift is explained; another GPO changed without a change is not
  const next = readout('2026-11-28T08:00:00Z', (x) => { const o = x.gpos.find((q) => q.id === g(3)); o.settings[0].value = '5'; o.computer_version = 6; o.computer_sysvol = 6; const l = x.gpos.find((q) => q.id === g(8)); l.computer_version = 7; l.settings[0].value = '0'; });
  r = await s.call('POST', '/gpo/readout', { readout: JSON.stringify(next) }); assert.equal(r.status, 200, r.raw); assert.deepEqual(r.json.verified, [{ id, ok: true }]);
  const v = (await s.call('GET', '/gpo', undefined, VW)).json; assert.equal(v.changes.find((x) => x.id === id).status, 'verified');
  assert.equal(v.drift.changed.find((x) => x.gpo === g(3)).explained, true); assert.equal(v.drift.changed.find((x) => x.gpo === g(8)).explained, false); assert.equal(v.kpis.drift, 1);
  assert.equal((await s.call('POST', '/gpo/readout', { readout: JSON.stringify(readout('2026-11-01T00:00:00Z')) })).status, 409, 'an older read-out is refused');
  // a rejected change needs a reason; an OU name with an apostrophe stays one PowerShell string
  r = await P({ op: 'new-gpo', name: 'Kiosk Lockdown', reason: 'kiosks need their own GPO (synthetic)' }); assert.equal(r.json.risk, 'low');
  assert.equal((await s.call('POST', '/gpo/changes/' + r.json.id + '/decide', { decision: 'rejected' }, AD2)).status, 400);
  assert.equal((await s.call('POST', '/gpo/changes/' + r.json.id + '/decide', { decision: 'rejected', comment: 'use the existing kiosk GPO' }, AD2)).json.status, 'rejected');
  const ch = { id: 'GPC-00099', title: 't', reason: 'r', proposed_by: 'a', decided_by: 'b', decided_at: '2026-11-28T00:00:00Z', change: { op: 'link', gpo: g(1), ou: "OU=O'Brien Team," + D, enforced: false } };
  assert.match(GE.script(ch), /New-GPLink -Guid '00000000-0000-4000-8000-000000000001' -Target 'OU=O''Brien Team,DC=safari,DC=syn' -LinkEnabled Yes -Enforced No/);
  for (const a of ['gpo.script', 'gpo.readout', 'gpo.change.propose', 'gpo.change.decide', 'gpo.change.script', 'gpo.change.done']) assert.ok(s.audits(a).length, a);
  assert.equal(s.audits('gpo.change.decide').find((x) => x.detail.decision === 'approved').detail.sha256.length, 64);
});
