#!/usr/bin/env node
// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * gen-gpo.js - writes ui/vendor/zyb-poc-gpo.js: the POC data of the Group Policy Editor (gpo-editor.html), made by the REAL analysis
 * (backend/itam engine/gpo-editor.js analyse, gpoDetail, ouDetail, simulate) over a SYNTHETIC domain - head office computers, laptops
 * and servers (blocking inheritance), project sites, kiosks; a 2016 hardening GPO in conflict with the current one, two copies of the
 * workstation GPO, an empty and an unlinked GPO, one applying to nobody, a SYSVOL mismatch, a change made outside the platform; changes
 * proposed (one by the AI), approved and verified. Every name is invented.   node tools/poc/gen-gpo.js
 */
const fs = require('fs'), path = require('path');
const ROOT = path.resolve(__dirname, '../..'), GE = require(path.join(ROOT, 'backend/itam/engine/gpo-editor.js'));
const D = 'DC=safari,DC=poc', OU = (x) => x + ',' + D, g = (n) => '6e1f0000-0000-4000-8000-' + String(n).padStart(12, '0');
const HK = { lsa: 'HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Control\\Lsa', srv: 'HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Services\\LanmanServer\\Parameters', wks: 'HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters', dns: 'HKEY_LOCAL_MACHINE\\Software\\Policies\\Microsoft\\Windows NT\\DNSClient', sys: 'HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System', wd: 'HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Control\\SecurityProviders\\WDigest', rdp: 'HKEY_LOCAL_MACHINE\\Software\\Policies\\Microsoft\\Windows NT\\Terminal Services', usb: 'HKEY_LOCAL_MACHINE\\Software\\Policies\\Microsoft\\Windows\\RemovableStorageDevices', ss: 'HKEY_CURRENT_USER\\Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop' };
const R = (k, n, v, side) => ({ side: side || 'computer', ext: 'Registry', kind: 'RegistryValue', name: HK[k] + '\\' + n, value: String(v), category: '' });
const P = (name, state, cat, side) => ({ side: side || 'computer', ext: 'Registry', kind: 'Policy', name, value: state, category: cat });
const A = (n, v) => ({ side: 'computer', ext: 'Security', kind: 'Account', name: n, value: String(v), category: 'Account Policies' });
const AU = (n, v) => ({ side: 'computer', ext: 'AuditSettings', kind: 'AuditSetting', name: n, value: String(v), category: 'Advanced Audit' });
const GPO = (id, name, settings, x) => Object.assign({ id, name, status: 'AllSettingsEnabled', created: '2023-03-01T08:00:00Z', modified: '2026-09-14T10:00:00Z', owner: 'SAFARI\\Domain Admins', wmi: '', computer_version: 4, computer_sysvol: 4, user_version: 2, user_sysvol: 2, apply_to: ['NT AUTHORITY\\Authenticated Users'], settings }, x || {});
const WS = [R('lsa', 'LmCompatibilityLevel', 5), R('lsa', 'NoLMHash', 1), R('srv', 'SMB1', 0), R('dns', 'EnableMulticast', 0), R('sys', 'EnableLUA', 1), R('wd', 'UseLogonCredential', 0), R('rdp', 'UserAuthentication', 1), P('Turn on PowerShell Script Block Logging', 'Enabled', 'Windows Components/Windows PowerShell')];
function domain(at, mut) {
  const r = { generated_by: 'sentra-gpo-readout', version: 1, domain: 'safari.poc', domain_dn: D, at,
    gpos: [GPO(GE.DEFAULT_DOMAIN, 'Default Domain Policy', [A('MinimumPasswordLength', 10), A('PasswordComplexity', 'true'), A('LockoutBadCount', 0), A('MaximumPasswordAge', 90), A('ClearTextPassword', 'false')], { created: '2012-05-02T08:00:00Z' }),
      GPO(GE.DEFAULT_DC, 'Default Domain Controllers Policy', [{ side: 'computer', ext: 'Security', kind: 'SecurityOptions', name: 'MACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LDAPServerIntegrity', value: '1', category: 'Security Options' }, AU('Audit Credential Validation', 3), AU('Audit Security Group Management', 3), AU('Audit Logon', 3)], { created: '2012-05-02T08:00:00Z' }),
      GPO(g(1), 'SEC - Workstation Hardening 2024', WS.concat([AU('Audit Logon', 3)])),
      GPO(g(2), 'SEC - Workstation Hardening 2024 (copy)', WS.concat([AU('Audit Logon', 3), R('usb', 'Deny_All', 1)])),
      GPO(g(3), 'OLD - Hardening 2016', [R('lsa', 'LmCompatibilityLevel', 3), R('lsa', 'RestrictAnonymous', 1), R('wks', 'RequireSecuritySignature', 1), P('Turn off Windows Defender Antivirus', 'Disabled', 'Windows Components/Windows Defender')], { created: '2016-02-10T08:00:00Z', modified: '2019-06-01T08:00:00Z', computer_version: 12, computer_sysvol: 11 }),
      GPO(g(4), 'SRV - Server Baseline', [R('srv', 'RequireSecuritySignature', 1), R('lsa', 'RestrictAnonymous', 1), R('lsa', 'NoLMHash', 1), R('srv', 'SMB1', 0), AU('Audit Logon', 3), R('lsa', 'RunAsPPL', 1)]),
      GPO(g(5), 'DOM - Enforced Security', [R('dns', 'EnableMulticast', 0), R('wd', 'UseLogonCredential', 0)]),
      GPO(g(6), 'USR - Screen Lock', [R('ss', 'ScreenSaverIsSecure', '1', 'user'), R('ss', 'ScreenSaveTimeOut', '900', 'user')]),
      GPO(g(7), 'PRJ - Site Laptops', [R('dns', 'EnableMulticast', 1), R('sys', 'EnableLUA', 1), R('usb', 'Deny_All', 0), R('srv', 'SMB1', 0)]),
      GPO(g(8), 'KSK - Kiosk Lockdown', [R('sys', 'EnableLUA', 1), R('usb', 'Deny_All', 1), P('Prevent access to the command prompt', 'Enabled', 'System', 'user')], { status: 'ComputerSettingsDisabled' }),
      GPO(g(9), 'TEST - Printer Mapping', []), GPO(g(10), 'TEMP - Migration 2022', [R('dns', 'EnableMulticast', 1)]),
      GPO(g(11), 'HR - Restricted Desktop', [P('Remove Run menu from Start Menu', 'Enabled', 'Start Menu and Taskbar', 'user')], { apply_to: [] })],
    ous: [{ dn: D, block: false, links: [{ id: GE.DEFAULT_DOMAIN, order: 1, enabled: true, enforced: false }, { id: g(3), order: 2, enabled: true, enforced: false }, { id: g(5), order: 3, enabled: true, enforced: true }, { id: g(6), order: 4, enabled: true, enforced: false }], computers: 0, users: 12 },
      { dn: OU('OU=Domain Controllers'), block: false, links: [{ id: GE.DEFAULT_DC, order: 1, enabled: true, enforced: false }], computers: 3, users: 0 },
      { dn: OU('OU=HQ'), block: false, links: [{ id: g(1), order: 1, enabled: true, enforced: false }], computers: 0, users: 0 },
      { dn: OU('OU=Computers,OU=HQ'), block: false, links: [{ id: g(2), order: 1, enabled: true, enforced: false }], computers: 310, users: 0 },
      { dn: OU('OU=Laptops,OU=HQ'), block: false, links: [], computers: 140, users: 0 },
      { dn: OU('OU=Staff,OU=HQ'), block: false, links: [{ id: g(11), order: 1, enabled: true, enforced: false }], computers: 0, users: 420 },
      { dn: OU('OU=Servers,OU=HQ'), block: true, links: [{ id: g(4), order: 1, enabled: true, enforced: false }], computers: 85, users: 0 },
      { dn: OU('OU=Project Sites'), block: false, links: [{ id: g(7), order: 1, enabled: true, enforced: false }], computers: 0, users: 0 },
      { dn: OU('OU=Jubail,OU=Project Sites'), block: false, links: [], computers: 96, users: 380 },
      { dn: OU('OU=Yanbu,OU=Project Sites'), block: false, links: [{ id: g(10), order: 1, enabled: false, enforced: false }], computers: 64, users: 210 },
      { dn: OU('OU=Kiosks'), block: false, links: [{ id: g(8), order: 1, enabled: true, enforced: false }], computers: 18, users: 0 }] };
  if (mut) mut(r); return r;
}
const prev = GE.cleanReadout(domain('2026-11-14T07:00:00Z', (r) => { const k = r.gpos.find((x) => x.id === g(7)); k.computer_version = 6; k.settings[2].value = '1'; }));
const ro = GE.cleanReadout(domain('2026-11-28T06:30:00Z', (r) => { const k = r.gpos.find((x) => x.id === g(7)); k.computer_version = 8; k.computer_sysvol = 8; }));
const ISO = (h) => new Date(Date.parse('2026-11-28T09:00:00Z') - h * 3600e3).toISOString();
const C = (id, c, reason, status, extra) => Object.assign({ id, change: c, gpo: c.gpo || null, title: GE.TITLE(c), reason, status, proposed_by: 'nora.poc', at: ISO(40), readout_at: ro.at }, extra || {});
const changes = [
  C('GPC-00003', { op: 'set-registry', gpo: g(3), gpo_name: 'OLD - Hardening 2016', setting: 'lmcompat', value: '5' }, 'NCA ECC 2-2-3: refuse LM and NTLMv1 everywhere the 2016 GPO still applies (POC)', 'proposed', { proposed_by: 'ai:gpo-admin', on_behalf_of: 'nora.poc', at: ISO(2) }),
  C('GPC-00002', { op: 'set-registry', gpo: GE.DEFAULT_DC, gpo_name: 'Default Domain Controllers Policy', setting: 'ldap-signing-dc', value: '2' }, 'Require LDAP signing on the domain controllers (POC)', 'approved', { decided_by: 'syed.poc', decided_at: ISO(20), sha256: 'POC' }),
  C('GPC-00001', { op: 'link', gpo: g(6), gpo_name: 'USR - Screen Lock', ou: D, ou_name: 'safari.poc', enforced: false }, 'Lock unattended screens after 15 minutes for everyone (POC)', 'verified', { decided_by: 'syed.poc', decided_at: ISO(300), done_by: 'omar.poc', done_at: ISO(290), verified_at: ISO(3), verified_note: 'the read-out of 2026-11-28 06:30 shows it' })];
const { out, M, E } = GE.analyse(ro, prev, changes, Date.parse('2026-11-28T09:00:00Z'));
for (const c of changes) { const im = GE.simulate(ro, E, c.change); c.risk = im.risk; c.impact = { note: im.note, affected_ous: im.affected_ous || 0, computers: im.computers, users: im.users, changes: im.changes, sample: (im.ous || []).slice(0, 10) }; }
const A0 = { out, M, E };
const view = Object.assign({}, out, { catalogue: GE.CAT.map((c) => ({ id: c.id, title: c.title, side: c.side, values: c.values, rec: c.rec, nca: c.nca, why: c.why, dc: !!c.dc })), ops: GE.OPS, statuses: ['AllSettingsEnabled', 'UserSettingsDisabled', 'ComputerSettingsDisabled', 'AllSettingsDisabled'], changes, ai: { enabled: true } });
view.insights = ['POC: illustrative domain, GPOs and figures (synthetic).'].concat(view.insights);
const gpos = Object.fromEntries(ro.gpos.map((x) => [x.id, GE.gpoDetail(A0, x.id, true)])), ous = Object.fromEntries(ro.ous.map((o) => [o.dn.toLowerCase(), GE.ouDetail(A0, M.ous.get(o.dn.toLowerCase()))]));
const out2 = '// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.\n'
  + '/* zyb-poc-gpo.js - GENERATED by tools/poc/gen-gpo.js (the real analysis over a SYNTHETIC domain) - do not edit by hand. POC mode only. */\n'
  + '(function () {\n  var V = ' + JSON.stringify(view) + ', GD = ' + JSON.stringify(gpos) + ', OD = ' + JSON.stringify(ous) + ';\n'
  + '  window.ZYB_POC = (window.ZYB_POC || []).concat([\n'
  + '    { re: /^\\/api\\/itam\\/gpo$/, pages: [\'gpo-editor.html\'], data: function () { return V; } },\n'
  + '    { re: /^\\/api\\/itam\\/gpo\\/gpos\\/[0-9a-fA-F-]+$/, pages: [\'gpo-editor.html\'], data: function (u) { return GD[u.pathname.split(\'/\').pop().toLowerCase()] || { error: \'not in the POC data\' }; } },\n'
  + '    { re: /^\\/api\\/itam\\/gpo\\/ou$/, pages: [\'gpo-editor.html\'], data: function (u) { return OD[String(u.searchParams.get(\'dn\') || \'\').toLowerCase()] || { error: \'not in the POC data\' }; } }\n'
  + '  ]);\n})();\n';
fs.writeFileSync(path.join(ROOT, 'ui/vendor/zyb-poc-gpo.js'), out2);
console.log('wrote ui/vendor/zyb-poc-gpo.js: score ' + out.score + ', ' + out.kpis.gpos + ' GPOs, ' + out.kpis.baseline_fail + ' baseline fails, ' + out.kpis.conflicts + ' conflicts, ' + out.ml.clusters.length + ' merge clusters, ' + out.kpis.outliers + ' outliers, drift ' + out.kpis.drift);
