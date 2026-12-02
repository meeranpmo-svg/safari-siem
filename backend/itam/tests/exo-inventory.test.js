// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Exchange Online inventory for the Microsoft 365 & AD Audit (engine/exo-inventory.js on engine/exo.js + exo/exo-run.ps1): the three
// READ-ONLY operations are on the fixed list in JS AND in the script, and the script uses only Get-* cmdlets for them; their
// parameters are validated before PowerShell starts; the runner's answer is parsed and capped; which mailboxes' permissions are read
// (shared first, then forwarding, all on request); a partial read says "N of M"; the routes: viewer counts, operator names (audited),
// read now for a person (operator, audited, a service refused, failures audited), settings admin-only with 400s naming the field;
// not configured -> 409 with what to set up, and that state is sent to the SIEM; the snapshot is sent to the SIEM as the module's own
// service identity. SYNTHETIC data only.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs'), path = require('path');
const { startApp } = require('./helpers');
const { registerDuty } = require('../engine/duty');
const EXO = require('../engine/exo');
const INV = require('../engine/exo-inventory');

const ADM = { user: 'syed', role: 'admin' }, OP = { user: 'omar.syn', role: 'operator' }, VW = { user: 'vera.syn', role: 'viewer' };
const APPID = '66666666-7777-8888-9999-000000000000', PFX_PW = 'Synthetic-Pfx-Pass-7';
const PS = fs.readFileSync(path.join(__dirname, '..', 'engine', 'exo', 'exo-run.ps1'), 'utf8');

const MBX = { mailboxes: [
  { upn: 'Finance.Shared@corp.syn', address: 'finance@corp.syn', name: 'Finance (shared)', type: 'SharedMailbox', fwd_smtp: '', fwd: null, keep_copy: false, send_on_behalf: [{ raw: 'Lina', address: 'syn.lina@corp.syn', type: 'UserMailbox' }], hidden: false, audit: true, created: '2024-01-01T00:00:00Z', archive: 'None', disabled: false },
  { upn: 'syn.omar@corp.syn', address: 'syn.omar@corp.syn', name: 'Syn Omar', type: 'UserMailbox', fwd_smtp: 'omar.home@gmail.example', fwd: null, keep_copy: false, send_on_behalf: [], hidden: false, audit: true, created: '2024-01-01T00:00:00Z', archive: 'None' },
  { upn: 'syn.lina@corp.syn', address: 'syn.lina@corp.syn', name: 'Syn Lina <b>', type: 'UserMailbox', fwd_smtp: '', fwd: null, keep_copy: false, send_on_behalf: [], hidden: false, audit: true, created: 'not a date', archive: 'None' },
  { upn: 'not-an-address', address: '', name: 'dropped', type: 'UserMailbox' },
], capped: false, account_disabled_read: true };

async function setup(t, stub, o = {}) {
  const calls = [], pushed = [];
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  e.app.discovery = Object.assign(e.app.discovery || {}, { siem: { call: async (m, p, who, b) => { pushed.push({ m, p, who, b }); return { status: o.siemStatus || 200, json: { stored: true } }; } } });
  registerDuty(e.app.srv, e.app, { noTimer: true, python: process.env.PYTHON || 'python3', exoRun: async (op, p) => { calls.push({ op, p }); return stub(op, p); } });
  const call = (m, p, b, who) => e.req(m, p, Object.assign(b !== undefined ? { body: b } : {}, who));
  if (o.configure !== false) { const r = await call('POST', '/offboarding/exo', { enabled: true, organization: 'corp.onmicrosoft.com', app_id: APPID, cert_path: '/etc/sentra/exo-app.pfx', cert_password: PFX_PW }, ADM); assert.equal(r.status, 200, JSON.stringify(r.json)); }
  return { e, call, calls, pushed };
}
const okStub = (perm) => (op) => (op === 'inv-mailboxes' ? { ok: true, data: MBX }
  : op === 'inv-permissions' ? { ok: true, data: perm || { items: [{ mailbox: 'finance@corp.syn', user: 'syn.lina@corp.syn', right: 'FullAccess' }, { mailbox: 'finance@corp.syn', user: 'syn.gone@corp.syn', right: 'SendAs' }, { mailbox: 'x', user: 'y', right: 'Owner' }], read: 2, total: 2, failed: 0 } }
    : op === 'inv-tenant' ? { ok: true, data: { remote_domains: [{ domain: '*', auto_forward: false }], outbound_policies: [{ name: 'Default', mode: 'Automatic', default: true }] } } : { ok: false, error: 'unexpected ' + op });

test('the operations: read-only, on the fixed list in JS and in the script; the script uses only Get-* cmdlets for them', async () => {
  for (const op of ['inv-mailboxes', 'inv-permissions', 'inv-tenant']) { assert.ok(EXO.OPS.includes(op) && EXO.INV_OPS.includes(op), op + ' in JS'); }
  const psOps = /\$ops = @\(([^)]*)\)/.exec(PS)[1].match(/'([a-z-]+)'/g).map((x) => x.slice(1, -1));
  assert.deepEqual(psOps, EXO.OPS, 'the script and JS carry the same list');
  for (const op of EXO.INV_OPS) {
    const start = PS.indexOf("      '" + op + "' {"); assert.ok(start > 0, op + ' has a branch in the script');
    const next = PS.slice(start + 10).search(/\n      '[a-z-]+' \{/), block = PS.slice(start, next > 0 ? start + 10 + next : undefined);
    const verbs = [...block.matchAll(/\b([A-Z][a-z]+)-([A-Z][A-Za-z]+)\b/g)].map((m) => m[0]).filter((x) => !['ForEach-Object', 'Where-Object', 'Select-Object', 'Out-Result', 'Resolve-Rcpt'].includes(x));
    assert.ok(verbs.length > 0 && verbs.every((v) => /^Get-/.test(v)), op + ' uses only Get-* cmdlets: ' + verbs.join(', '));
    assert.ok(!/\b(Set|Add|Remove|New|Enable|Disable|Update|Clear|Start|Stop)-[A-Z]/.test(block), op + ' changes nothing');
  }
  assert.match(PS, /'inv-permissions'[\s\S]*\$deadline = \(Get-Date\)\.AddSeconds\(\$p\.seconds\)/, 'the permission read is bounded in time');
  assert.match(PS, /Get-EXOMailbox -ResultSize \$p\.max/, 'the mailbox read is bounded in size');
  assert.match(PS, /if \(\$in\.op -eq 'inv-permissions'\) \{[\s\S]*seconds must be a whole number 30-1800[\s\S]*identities must be mailbox addresses/, 'validated again in the script');
  // JS validation before PowerShell starts
  const X = EXO.createExo({ store: { collection: () => ({ get: () => null, put() {} }) }, config: {} }, { sealer: { available: () => true, unavailableReason: () => '', seal: () => 'x', unseal: () => 'x' }, run: () => ({ ok: true, data: {} }) });
  assert.match((await X.run('inv-mailboxes', {})).error, /max must be a whole number 1-50000/);
  assert.match((await X.run('inv-mailboxes', { max: 100, identity: 'a@b.com' })).error, /unexpected parameter/);
  assert.match((await X.run('inv-permissions', { identities: ['a@corp.syn', '; Remove-Mailbox'], seconds: 60 })).error, /identities must be a list/);
  assert.match((await X.run('inv-permissions', { identities: ['a@corp.syn'], seconds: 5 })).error, /seconds must be a whole number 30-1800/);
  assert.deepEqual(await X.run('inv-remove-permissions', {}), { ok: false, error: 'operation not allowed' });
  assert.equal((await X.run('inv-tenant', {})).ok, true);
});

test('parsing and targets: addresses checked and lower-cased, strings capped, a bad entry dropped; shared first, then forwarding, all on request', () => {
  const M = INV.parseMailboxes(MBX);
  assert.deepEqual(M.mailboxes.map((m) => m.address), ['finance@corp.syn', 'syn.omar@corp.syn', 'syn.lina@corp.syn']); assert.equal(M.mailboxes[0].upn, 'finance.shared@corp.syn');
  assert.equal(M.mailboxes[2].created, null, 'a bad date is dropped'); assert.equal(M.mailboxes[1].disabled, null); assert.equal(M.mailboxes[0].disabled, false);
  assert.deepEqual(INV.permTargets(M.mailboxes, 'shared+forwarding'), ['finance@corp.syn', 'syn.omar@corp.syn']);
  assert.deepEqual(INV.permTargets(M.mailboxes, 'all'), ['finance@corp.syn', 'syn.omar@corp.syn', 'syn.lina@corp.syn']);
  const P = INV.parsePermissions({ items: [{ mailbox: 'A@Corp.Syn', user: 'B@corp.syn', right: 'FullAccess' }, { mailbox: 'a@corp.syn', user: 'c', right: 'Owner' }], read: 3, total: 5, failed: 'x' });
  assert.deepEqual(P, { items: [{ mailbox: 'a@corp.syn', user: 'b@corp.syn', right: 'FullAccess' }], read: 3, total: 5, failed: 0 });
  assert.deepEqual(INV.parseTenant({}), { remote_domains: null, outbound_policies: null });
});

test('routes: read now for a person (audited), viewer counts / operator names (audited), sent to the SIEM as the module\'s identity, partial read', async (t) => {
  const { call, calls, pushed, e } = await setup(t, okStub());
  let r = await call('GET', '/exo/inventory', undefined, VW); assert.equal(r.status, 200); assert.equal(r.json.state, 'not_read'); assert.match(r.json.how, /Read now/);
  r = await call('POST', '/exo/inventory/read', {}, VW); assert.equal(r.status, 403, 'a viewer cannot read now');
  r = await call('POST', '/exo/inventory/read', {}, { user: 'svc:robot', role: 'operator' }); assert.equal(r.status, 403, 'a service identity cannot');
  r = await call('POST', '/exo/inventory/read', {}, OP); assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.equal(r.json.mailboxes, 3); assert.equal(r.json.shared, 1); assert.equal(r.json.forwarding, 1); assert.equal(r.json.grants, 2); assert.equal(r.json.partial, false); assert.equal(r.json.tenant_read, true);
  assert.deepEqual(calls.map((c) => c.op), ['inv-mailboxes', 'inv-permissions', 'inv-tenant']); assert.deepEqual(calls[1].p, { identities: ['finance@corp.syn', 'syn.omar@corp.syn'], seconds: 600 }); assert.deepEqual(calls[0].p, { max: 20000 });
  assert.equal(pushed.length, 1); assert.equal(pushed[0].p, '/m365-audit/exo-inventory'); assert.equal(pushed[0].who.user, 'system:itam-exo-inventory'); assert.equal(pushed[0].b.state, 'ok'); assert.equal(pushed[0].b.mailboxes.length, 3);
  assert.ok(!JSON.stringify(pushed).includes(PFX_PW), 'no secret leaves');
  const aud = e.app.store.auditTail(50);
  assert.ok(aud.some((a) => a.action === 'exo.inventory.read' && a.by === 'omar.syn' && a.detail.grants === 2 && a.detail.pushed === true));
  r = await call('GET', '/exo/inventory', undefined, VW); assert.equal(r.json.named, false); assert.equal(r.json.list, undefined); assert.equal(r.json.shared, 1); assert.ok(!JSON.stringify(r.json).includes('syn.'), 'a viewer: counts only');
  assert.ok(!e.app.store.auditTail(50).some((a) => a.action === 'exo.inventory.view'));
  r = await call('GET', '/exo/inventory', undefined, OP); assert.equal(r.json.named, true); assert.equal(r.json.list.length, 2); assert.equal(r.json.permissions.length, 2); assert.match(r.json.note, /never from here/);
  assert.ok(e.app.store.auditTail(50).some((a) => a.action === 'exo.inventory.view' && a.by === 'omar.syn'));
  // partial: the read stopped at its time limit
  const p = await setup(t, okStub({ items: [], read: 40, total: 120, failed: 1 }));
  r = await p.call('POST', '/exo/inventory/read', {}, OP); assert.equal(r.json.partial, true); assert.match(r.json.partial_note, /^40 of 120 mailboxes' permissions read within 600 s/);
  // the mailbox read fails: 502, the failure audited
  const f = await setup(t, () => ({ ok: false, error: 'The role assigned to application isn\'t supported' }));
  r = await f.call('POST', '/exo/inventory/read', {}, OP); assert.equal(r.status, 409); assert.match(r.json.error, /mailboxes not read: The role assigned/);
  assert.ok(f.e.app.store.auditTail(50).some((a) => a.action === 'exo.inventory.read' && a.detail.ok === false));
});

test('not configured: 409 with what to set up (read-only role enough), the state sent to the SIEM; settings admin-only and validated', async (t) => {
  const { call, pushed, e } = await setup(t, okStub(), { configure: false });
  let r = await call('GET', '/exo/inventory', undefined, VW); assert.equal(r.json.ready, false); assert.match(r.json.how, /Exchange\.ManageAsApp/); assert.match(r.json.how, /View-Only Recipients/);
  r = await call('POST', '/exo/inventory/read', {}, OP); assert.equal(r.status, 409); assert.match(r.json.error, /Exchange Online PowerShell is not set up/); assert.match(r.json.error, /a read-only role is enough/);
  assert.equal(pushed[0].b.state, 'not_configured'); assert.match(pushed[0].b.how, /HR Offboarding, Exchange Online settings/);
  r = await call('POST', '/exo/inventory/settings', { perm_scope: 'all' }, OP); assert.equal(r.status, 403);
  r = await call('POST', '/exo/inventory/settings', { perm_scope: 'everything' }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^perm_scope must be one of/);
  r = await call('POST', '/exo/inventory/settings', { perm_seconds: 5 }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^perm_seconds must be at least 30/);
  r = await call('POST', '/exo/inventory/settings', {}, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /nothing to change/);
  r = await call('POST', '/exo/inventory/settings', { perm_scope: 'all', perm_seconds: 900, evil: 1 }, ADM); assert.equal(r.status, 200); assert.equal(r.json.perm_scope, 'all'); assert.equal(r.json.evil, undefined);
  assert.ok(e.app.store.auditTail(50).some((a) => a.action === 'exo.inventory.settings' && a.by === 'syed'));
});
