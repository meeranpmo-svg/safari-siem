// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Azure managed from one place (engine/azure-cloud.js) against a fake Azure, SYNTHETIC tenant: the fleet overview worst first with its
// states and filters (the page, GET /azure-cloud/fleet and the AI share filterVms; tags only for operators), the subscriptions strip,
// the Maintain lists (viewers: counts only), the names read audited, manual plans four-eyes (proposer, AI and service identities refused,
// verified by the next read), Unified Patch Management reading the Update Manager assessment, the brand helper, and the pinned
// allow-list: no Azure write call except the existing VM power actions on the action credential.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { startApp } = require('./helpers');
const { fakeAzure, SUB, TEN, APP, APP2, VM, NSG } = require('./azure-fake');
const AZ = require('../engine/azure-cloud');

const ADM = { user: 'admin.syn', role: 'admin' }, ADM2 = { user: 'admin2.syn', role: 'admin' }, OP = { user: 'op.syn', role: 'operator' }, VIEW = { user: 'vera.syn', role: 'viewer' };
const AI = { user: 'ai:azure-cloud', role: 'admin' }, SVC = { user: 'system:azure-cloud', role: 'admin' };
const DISK = '/subscriptions/' + SUB + '/resourcegroups/rg-syn/providers/microsoft.compute/disks/old-data';

async function setup(t, o = {}) {
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  const calls = [];
  require('../engine/duty').registerDuty(e.app.srv, e.app, { noTimer: true, azureRequest: fakeAzure(calls, o), azureEgress: async () => ({ code: 'open', ms: 3 }) });
  const call = (m, p, b, who) => e.req(m, p, Object.assign(b !== undefined ? { body: b } : {}, who));
  const mk = (label, client, secret) => { const x = e.app.discovery.createCredential({ kind: 'azure', label, target: { tenant_id: TEN, client_id: client, subscriptions: [SUB] }, secret: { client_secret: secret } }, ADM); return x.credential ? x.credential.id : x.id; };
  const readId = mk('Azure reader (synthetic)', APP, 'Synthetic-Read-1'), actId = mk('Azure VM operator (synthetic)', APP2, 'Synthetic-Act-1');
  await call('PUT', '/azure-cloud/settings', { credential_id: readId, action_credential_id: actId }, ADM);
  await call('POST', '/azure-cloud/refresh', {}, OP);
  return { e, call, calls, o };
}
const fixture = () => ({
  disks: [{ id: '/x/d1', name: 'web-os', managedBy: VM('web-syn'), state: 'Attached', sizeGb: 128 }, { id: DISK, name: 'old-data', managedBy: '', state: 'Unattached', sizeGb: 512, sku: 'Premium_LRS', resourceGroup: 'rg-syn' }],
  backups: [{ vm: VM('db-syn'), lastBackup: new Date(Date.now() - 3600000).toISOString(), health: 'Passed', state: 'Protected' }, { vm: VM('app-syn'), lastBackup: new Date(Date.now() - 9 * 86400000).toISOString(), health: 'Unhealthy', state: 'Protected' }],
});

test('azure fleet: worst first with states, filters shared by page / route / AI, the subscriptions strip, viewers see no tags', async (t) => {
  const { e, call } = await setup(t, fixture());
  let v = (await call('GET', '/azure-cloud', undefined, OP)).json;
  assert.deepEqual(v.vms.map((x) => x.name), ['web-syn', 'app-syn', 'db-syn'], 'worst first');
  const W = v.vms[0], A = v.vms[1], D = v.vms[2];
  assert.equal(W.risk_band, 'high'); assert.equal(W.backup_state, 'none'); assert.equal(W.patch_state, 'critical'); assert.equal(W.defender_state, 'high'); assert.equal(W.open_ports[0].nsg, 'nsg-syn'); assert.equal(W.os_family, 'Windows');
  assert.equal(A.backup_state, 'failed'); assert.equal(A.patch_state, 'current'); assert.deepEqual(A.cost, ['stopped but billed']); assert.equal(A.defender_state, 'healthy');
  assert.equal(D.backup_state, 'ok'); assert.equal(D.patch_state, 'not assessed'); assert.deepEqual(D.cost, ['right-size to Standard_E4s_v5']);
  assert.deepEqual(v.filters.backup, ['none', 'failed', 'ok']); assert.deepEqual(v.filters.tags, ['owner']); assert.deepEqual(v.filters.regions, ['uaenorth', 'westeurope']);
  assert.deepEqual(v.subscriptions.map((s) => [s.id, s.vms, s.high, s.reader]), [[SUB, 3, 1, 'read']], 'one row per subscription: VMs, high risk, Reader (read: VMs came from it)');
  const f = async (q, who) => (await call('GET', '/azure-cloud/fleet?' + new URLSearchParams(q), undefined, who || OP)).json;
  assert.deepEqual((await f({ backup: 'failed' })).rows.map((x) => x.name), ['app-syn']);
  assert.deepEqual((await f({ patch: 'critical' })).rows.map((x) => x.name), ['web-syn']);
  assert.deepEqual((await f({ region: 'westeurope' })).rows.map((x) => x.name), ['db-syn']);
  assert.deepEqual((await f({ power: 'stopped', os: 'Linux' })).rows.map((x) => x.name), ['app-syn']);
  assert.deepEqual((await f({ risk: 'high' })).rows.map((x) => x.name), ['web-syn']);
  assert.deepEqual((await f({ defender: 'high' })).rows.map((x) => x.name), ['web-syn']);
  assert.deepEqual((await f({ resource_group: 'rg-syn', subscription: SUB })).rows.length, 3);
  assert.deepEqual((await f({ tag: 'owner=b.syn' })).rows.map((x) => x.name), ['db-syn'], 'tag key=value');
  assert.deepEqual((await f({ tag: 'owner' })).rows.map((x) => x.name), ['web-syn', 'db-syn'], 'tag key, worst first');
  assert.equal((await f({ tag: 'owner=b.syn' }, VIEW)).rows.length, 3, 'a viewer\'s tag filter is ignored - never answered from hidden data');
  assert.equal((await f({ q: '10.50.1.9' })).rows[0].name, 'db-syn');
  let r = await call('GET', '/azure-cloud/fleet?backup=maybe', undefined, OP); assert.equal(r.status, 400); assert.match(r.json.error, /^backup must be one of/);
  r = await call('GET', '/azure-cloud/fleet?os=Solaris', undefined, OP); assert.equal(r.status, 400); assert.match(r.json.error, /^os/);
  assert.deepEqual(AZ.filterVms(v.vms, { patch: 'critical' }).map((x) => x.name), ['web-syn'], 'the same function');
  const vv = (await call('GET', '/azure-cloud', undefined, VIEW)).json; assert.deepEqual(vv.filters.tags, []); assert.ok(vv.vms.every((x) => !Object.keys(x.tags).length));
  // the names read: audited for operators, once per 10 minutes, never for viewers
  const names = e.app.store.auditTail(200).filter((a) => a.action === 'azure.read.names'); assert.equal(names.length, 1); assert.equal(names[0].by, 'op.syn');
  assert.ok(!e.app.store.auditTail(200).some((a) => a.action === 'azure.read.names' && a.by === 'vera.syn'));
  // a refused section is "not read", never "none" (no risk points from what was not read)
  const n = await setup(t, { dataStatus: {}, noBackupSection: true });
  n.e.app.store.collection('azure_cloud').patch('snapshot', (s) => { s.sections.backup = { ok: false, error: 'authz' }; s.raw.backup = []; return s; });
  const nv = (await n.call('GET', '/azure-cloud', undefined, OP)).json; assert.ok(nv.vms.every((x) => x.backup_state === 'not read')); assert.ok(nv.vms.every((x) => !x.reasons.some((y) => /Azure Backup/.test(y)))); assert.equal(nv.maintain.backup.not_read, true);
});

test('azure maintain: the lists to act on; a viewer sees counts only', async (t) => {
  const { call } = await setup(t, fixture());
  const M = (await call('GET', '/azure-cloud', undefined, OP)).json.maintain;
  assert.deepEqual(M.backup.none.map((x) => x.name), ['web-syn']); assert.deepEqual(M.backup.failed.map((x) => x.name), ['app-syn']); assert.equal(M.backup.old.length, 0);
  assert.deepEqual(M.patches.vms.map((x) => [x.name, x.critical, x.security]), [['web-syn', 3, 2]]); assert.deepEqual(M.patches.not_assessed.map((x) => x.name), ['db-syn']);
  assert.deepEqual(M.defender.vms.map((x) => [x.name, x.high]), [['web-syn', 1]]);
  assert.deepEqual(M.ports.map((x) => [x.name, x.port, x.label, x.nsg, x.rule, x.public]), [['web-syn', 3389, 'RDP', 'nsg-syn', 'allow-rdp', true]]);
  assert.deepEqual(M.cost.orphan_disks.map((x) => [x.id, x.size_gb]), [[DISK.toLowerCase(), 512]]); assert.equal(M.cost.orphan_ips.length, 1); assert.deepEqual(M.cost.stopped_billed.map((x) => x.name), ['app-syn']);
  assert.deepEqual(M.cost.rightsize.map((x) => [x.name, x.target_sku]), [['db-syn', 'Standard_E4s_v5']]); assert.equal(M.register.length, 3);
  const MV = (await call('GET', '/azure-cloud', undefined, VIEW)).json.maintain;
  assert.equal(MV.counts_only, true); assert.equal(MV.backup.none, 1); assert.equal(MV.ports, 1); assert.equal(MV.cost.orphan_disks, 1); assert.ok(!JSON.stringify(MV).includes('web-syn'), 'no names in the viewer\'s Maintain');
});

test('azure manual plans: four-eyes - the proposer, AI and service identities refused; verified by the next read', async (t) => {
  const { e, call, calls, o } = await setup(t, fixture());
  const W = VM('web-syn');
  const plan = (b, who) => call('POST', '/azure-cloud/plans', b, who);
  assert.equal((await plan({ kind: 'backup-enable', target: W, reason: 'no restore point (synthetic)' }, VIEW)).status, 403);
  assert.equal((await plan({ kind: 'backup-enable', target: W, reason: 'no restore point (synthetic)' }, Object.assign({}, AI, { role: 'operator' }))).status, 403, 'an AI never proposes on its own');
  assert.equal((await plan({ kind: 'backup-enable', target: W, reason: 'no restore point (synthetic)' }, Object.assign({}, SVC, { role: 'operator' }))).status, 403, 'nor a service identity');
  let r = await plan({ kind: 'delete-vm', target: W, reason: 'nope nope nope' }, OP); assert.equal(r.status, 400); assert.match(r.json.error, /^kind must be one of/);
  r = await plan({ kind: 'backup-enable', target: W, reason: 'short' }, OP); assert.equal(r.status, 400); assert.match(r.json.error, /^reason/);
  r = await plan({ kind: 'backup-enable', target: '/etc/passwd', reason: 'no restore point (synthetic)' }, OP); assert.equal(r.status, 400); assert.match(r.json.error, /^target/);
  r = await plan({ kind: 'backup-enable', target: VM('db-syn'), reason: 'already backed up (synthetic)' }, OP); assert.equal(r.status, 409); assert.match(r.json.error, /nothing to change/);
  r = await plan({ kind: 'nsg-close', target: W, reason: 'RDP to the internet (synthetic)' }, OP); assert.equal(r.status, 400); assert.match(r.json.error, /^port is required/);
  r = await plan({ kind: 'nsg-close', target: W, port: 22, reason: 'SSH to the internet (synthetic)' }, OP); assert.equal(r.status, 409); assert.match(r.json.error, /^port: 22 is not open/);
  const P1 = (await plan({ kind: 'backup-enable', target: W, reason: 'no restore point (synthetic)', extra: 'dropped' }, OP)).json; assert.equal(P1.status, 'proposed'); assert.equal(P1.proposed_by, 'op.syn'); assert.equal(P1.extra, undefined);
  assert.equal((await plan({ kind: 'backup-enable', target: W, reason: 'no restore point again (synthetic)' }, OP)).status, 409, 'one open plan per change');
  const P2 = (await plan({ kind: 'nsg-close', target: W, port: 3389, reason: 'RDP to the internet (synthetic)' }, ADM)).json; assert.equal(P2.nsg, 'nsg-syn'); assert.equal(P2.rule, 'allow-rdp');
  const P3 = (await plan({ kind: 'disk-delete', target: DISK, reason: 'paid for nothing (synthetic)' }, OP)).json; assert.equal(P3.target_name, 'old-data');
  const P4 = (await plan({ kind: 'patch-install', target: W, reason: 'critical patches (synthetic)', window: 'Friday 02:00' }, OP)).json;
  // decisions: admin, a person, never the proposer
  const dec = (id, b, who) => call('POST', '/azure-cloud/plans/' + id + '/decide', b, who);
  assert.equal((await dec(P1.id, { decision: 'approved' }, OP)).status, 403, 'an operator does not approve');
  assert.equal((await dec(P1.id, { decision: 'approved' }, AI)).status, 403, 'never an AI identity'); assert.match((await dec(P1.id, { decision: 'approved' }, AI)).json.error, /service \/ AI identity/);
  assert.equal((await dec(P1.id, { decision: 'approved' }, SVC)).status, 403, 'never a service identity');
  r = await dec(P2.id, { decision: 'approved' }, ADM); assert.equal(r.status, 403); assert.match(r.json.error, /four-eyes/);
  r = await dec(P1.id, { decision: 'rejected' }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^comment/);
  r = await dec(P1.id, { decision: 'maybe' }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^decision/);
  for (const p of [P1, P2, P3, P4]) assert.equal((await dec(p.id, { decision: 'approved', comment: 'ok (synthetic)' }, p.proposed_by === 'admin.syn' ? ADM2 : ADM)).json.status, 'approved');
  assert.equal((await dec(P1.id, { decision: 'approved' }, ADM)).status, 409, 'decided once');
  r = await call('POST', '/azure-cloud/plans/' + P1.id + '/done', { note: 'x' }, OP); assert.equal(r.status, 400); assert.match(r.json.error, /^note/);
  assert.equal((await call('POST', '/azure-cloud/plans/' + P1.id + '/done', { note: 'enabled in the portal (synthetic)' }, VIEW)).status, 403);
  assert.equal((await call('POST', '/azure-cloud/plans/' + P1.id + '/done', { note: 'enabled in the portal (synthetic)' }, AI)).status, 403);
  assert.equal((await call('POST', '/azure-cloud/plans/' + P1.id + '/done', { note: 'enabled in the portal (synthetic)' }, OP)).json.status, 'done');
  // the next read: nothing changed yet → still open, with the check
  calls.length = 0; await call('POST', '/azure-cloud/refresh', {}, OP);
  let v = (await call('GET', '/azure-cloud', undefined, OP)).json, pl = (id) => v.plans.find((p) => p.id === id);
  assert.equal(pl(P1.id).status, 'done'); assert.match(pl(P1.id).check.why, /no backup yet/);
  // a person made the changes in the portal: the next read verifies each
  o.backups = o.backups.concat([{ vm: W, lastBackup: new Date().toISOString(), health: 'Passed', state: 'Protected' }]);
  o.nsg = []; o.disks = o.disks.slice(0, 1); o.patches = [{ vm: W, critical: 0, security: 0, other: 1 }];
  await call('POST', '/azure-cloud/refresh', {}, OP);
  v = (await call('GET', '/azure-cloud', undefined, OP)).json;
  for (const p of [P1, P2, P3, P4]) assert.equal(pl(p.id).status, 'verified', p.kind + ': ' + JSON.stringify(pl(p.id).check));
  assert.match(pl(P2.id).check.why, /no longer open/);
  const au = e.app.store.auditTail(300), acts = au.map((a) => a.action);
  for (const a of ['azure.plan.propose', 'azure.plan.approve', 'azure.plan.done', 'azure.plan.verified']) assert.ok(acts.includes(a), a);
  assert.equal(au.find((a) => a.action === 'azure.plan.verified').by, 'system:azure-cloud');
  assert.ok(!calls.some((c) => !(c.method === 'POST' && /oauth2|ResourceGraph/.test(c.url)) && !(c.method === 'GET' && /\/subscriptions\?api-version=2022-12-01$/.test(c.url))), 'plans write nothing to Azure: the reads only (token, Resource Graph, GET /subscriptions)');
  const vv = (await call('GET', '/azure-cloud', undefined, VIEW)).json; assert.ok(vv.plans.every((p) => p.proposed_by === undefined && p.reason === undefined), 'a viewer sees no people or reasons');
});

test('azure allow-list pinned: every call is a token, a Resource Graph query, GET /subscriptions or an approved VM power action', async (t) => {
  const { call, calls } = await setup(t, fixture());
  await call('POST', '/azure-cloud/connect/step', { step: 'app', state: 'done' }, ADM);
  await call('POST', '/azure-cloud/connect/credentials', { tenant_id: TEN, client_id: APP, client_secret: 'Synthetic-Read-1', subscriptions: [SUB] }, ADM);
  await call('POST', '/azure-cloud/connect/check', { step: 'all' }, OP); await call('POST', '/azure-cloud/connect/check', { step: 'first_read' }, OP);
  await call('POST', '/azure-cloud/plans', { kind: 'ip-release', target: '/subscriptions/' + SUB + '/resourcegroups/rg-syn/providers/microsoft.network/publicipaddresses/pip-web2', reason: 'paid for nothing (synthetic)' }, OP);
  const ch = (await call('POST', '/azure-cloud/actions', { vm_id: VM('app-syn'), action: 'deallocate', reason: 'stopped and billed (synthetic)' }, OP)).json;
  await call('POST', '/azure-cloud/actions/' + ch.id + '/decide', { decision: 'approve' }, ADM);
  const kinds = calls.map((c) => /oauth2\/v2\.0\/token$/.test(c.url) && c.method === 'POST' ? 'token' : /\/providers\/Microsoft\.ResourceGraph\/resources\?api-version=2021-03-01$/.test(c.url) && c.method === 'POST' ? 'graph'
    : /\/subscriptions\?api-version=2022-12-01$/.test(c.url) && c.method === 'GET' ? 'subscriptions' : /\/virtualmachines\/[a-z0-9._-]+\/(start|powerOff|deallocate|restart)\?api-version=2024-07-01$/.test(c.url) && c.method === 'POST' ? 'power' : 'OTHER ' + c.method + ' ' + c.url);
  assert.deepEqual([...new Set(kinds)].sort(), ['graph', 'power', 'subscriptions', 'token']);
  const power = calls.filter((c, i) => kinds[i] === 'power'); assert.equal(power.length, 1); assert.equal(power[0].auth, 'Bearer bearer-4444', 'the power action with the action credential only');
  const q = calls.filter((c, i) => kinds[i] === 'graph').map((c) => JSON.parse(c.body).query); assert.ok(q.every((x) => /^(Resources|ResourceContainers|ComputeResources|RecoveryServicesResources|PatchAssessmentResources|AdvisorResources|SecurityResources)\b/.test(x) && !/\b(update|delete|set|patch)\s*\(/i.test(x)), 'Resource Graph read queries only');
  // and in the source: the only request methods the two modules can send
  const src = (f) => fs.readFileSync(path.join(__dirname, '..', 'engine', f), 'utf8');
  const methods = (s) => (s.match(/method: '([A-Z]+)'/g) || []).map((m) => m.slice(9, -1)).sort();
  assert.deepEqual(methods(src('azure-cloud.js')), ['POST', 'POST', 'POST'], 'azure-cloud.js: token, Resource Graph, the existing power action');
  assert.deepEqual(methods(src('azure-connect.js')), ['GET', 'POST', 'POST'], 'azure-connect.js: GET /subscriptions, token, Resource Graph');
  assert.deepEqual(methods(src('azure-perf.js')), ['GET'], 'azure-perf.js: GET only (subscriptions, metrics, VM sizes - behind its own path allow-list)');
  assert.deepEqual(Object.values(AZ.ACTIONS).sort(), ['deallocate', 'powerOff', 'restart', 'start'], 'the power actions are unchanged');
  assert.ok(!/method: '(PUT|PATCH|DELETE)'/.test(src('azure-cloud.js') + src('azure-connect.js') + src('azure-perf.js')), 'no PUT / PATCH / DELETE request to Azure');
});

test('azure elsewhere: Unified Patch Management reads Update Manager for Azure VMs in the register; the brand keeps the page on', async (t) => {
  const { e, call } = await setup(t, fixture());
  await call('POST', '/azure-cloud/register', { ids: [VM('web-syn'), VM('db-syn')] }, OP);
  const m = e.app.addons.patchHub.model(), W = m.items.find((i) => i.name === 'web-syn'), D = m.items.find((i) => i.name === 'db-syn');
  assert.equal(W.status, 'behind'); assert.ok(W.signals.some((s) => s.source === 'Azure Update Manager' && /3 critical/.test(s.text))); assert.equal(W.page, 'azure-cloud.html'); assert.equal(W.vendor, 'azure');
  assert.ok(D.signals.some((s) => s.source === 'Azure Update Manager' && /not assessed/.test(s.text)));
  assert.equal(m.sources.find((s) => s.id === 'azure').state, 'live');
  const B = require('../engine/brand'), real = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', '..', 'brand', 'brand.json'), 'utf8'));
  assert.ok(!real.pages_off.includes('azure-cloud'), 'Azure Cloud Servers is on for the organisation'); assert.equal(B.pageFor('azure-cloud.html', real), 'azure-cloud.html');
  assert.equal(B.pageFor('azure-cloud.html#maintain', real), 'azure-cloud.html#maintain');
  const chk = e.app.addons.azureCloud.connect.checklist(); assert.equal(chk.places.find((p) => p.key === 'patch').state, 'ok'); assert.match(chk.places.find((p) => p.key === 'patch').detail, /2 Azure VM/);
  void NSG;
});
