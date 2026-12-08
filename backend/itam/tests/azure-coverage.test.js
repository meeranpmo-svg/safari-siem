// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Every Azure server, and why one is missing (engine/azure-cloud.js) against a fake Azure, SYNTHETIC tenant: Uniform scale-set
// instances (ComputeResources) with their scale sets, Azure Arc servers (Connected / Disconnected, agent, on-premises name, the Update
// Manager assessment joined), classic VMs flagged retired - read, joined, risk with reasons, kind filter (400 naming the field); the
// Coverage view: a subscription without Reader, one not in the credential's list, one listed but not visible, the tenant total said to be
// unknowable with the management-group Reader fix, sections not enabled vs no permission, servers with unknown power, the Resource Graph
// page cap hit and reported (never silent), servers in the asset register the read did not return ("N of M servers seen"); viewers get no
// names; the summary stays backward compatible and adds counts only.
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp } = require('./helpers');
const { fakeAzure, SUB, SUB2, SUB3, SUB4, TEN, APP, VM } = require('./azure-fake');

const ADM = { user: 'admin.syn', role: 'admin' }, OP = { user: 'op.syn', role: 'operator' }, VIEW = { user: 'vera.syn', role: 'viewer' };
const RGP = '/subscriptions/' + SUB + '/resourceGroups/';
const SS = RGP + 'rg-syn/providers/Microsoft.Compute/virtualMachineScaleSets/vmss-web';
const ARC = (n) => RGP + 'rg-arc/providers/Microsoft.HybridCompute/machines/' + n;
const CLS = RGP + 'rg-old/providers/Microsoft.ClassicCompute/virtualMachines/legacy-syn';
const kinds = () => ({
  vmssVms: [0, 1].map((i) => ({ id: SS + '/virtualMachines/' + i, name: 'vmss-web_' + i, location: 'uaenorth', resourceGroup: 'rg-syn', subscriptionId: SUB, tags: {}, osType: 'Linux', vmSize: 'Standard_D2s_v5', powerState: i ? '' : 'PowerState/running', computerName: 'vmss-web00000' + i })),
  scaleSets: [{ id: SS, name: 'vmss-web', location: 'uaenorth', resourceGroup: 'rg-syn', subscriptionId: SUB, tags: { owner: 'c.syn' }, sku: 'Standard_D2s_v5', capacity: 2, mode: 'Uniform', osType: 'Linux' },
    { id: RGP + 'rg-syn/providers/Microsoft.Compute/virtualMachineScaleSets/vmss-flex', name: 'vmss-flex', location: 'uaenorth', resourceGroup: 'rg-syn', subscriptionId: SUB, tags: {}, sku: 'Standard_D4s_v5', capacity: 0, mode: 'Flexible' }],
  arc: [{ id: ARC('onprem-db1'), name: 'onprem-db1', location: 'uaenorth', resourceGroup: 'rg-arc', subscriptionId: SUB, tags: {}, status: 'Disconnected', lastChange: '2026-11-30T08:00:00Z', osType: 'windows', osSku: 'Windows Server 2019 Datacenter', agent: '1.45', machine: 'ONPREM-DB1', fqdn: 'onprem-db1.corp.example' },
    { id: ARC('onprem-app1'), name: 'onprem-app1', location: 'uaenorth', resourceGroup: 'rg-arc', subscriptionId: SUB, tags: { owner: 'd.syn' }, status: 'Connected', lastChange: '2026-12-01T08:00:00Z', osType: 'linux', osSku: 'Ubuntu 22.04', agent: '1.46', machine: 'onprem-app1', fqdn: 'onprem-app1.corp.example' }],
  arcExt: [{ machine: ARC('onprem-app1').toLowerCase(), ext: 'AzureMonitorLinuxAgent' }],
  classic: [{ id: CLS, name: 'legacy-syn', location: 'westeurope', resourceGroup: 'rg-old', subscriptionId: SUB, tags: {}, size: 'Small', status: 'ReadyRole', osType: 'Windows' }],
  patches: [{ vm: VM('web-syn'), critical: 3, security: 2, other: 1 }, { vm: VM('app-syn'), critical: 0, security: 0 }, { vm: ARC('onprem-app1'), critical: 2, security: 1, other: 0 }],
  visible: [{ id: SUB, name: 'Production (synthetic)' }, { id: SUB2, name: 'Dev (synthetic)' }, { id: SUB3, name: 'Sandbox (synthetic)' }],
});

async function setup(t, o, extra) {
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  const calls = [];
  require('../engine/duty').registerDuty(e.app.srv, e.app, Object.assign({ noTimer: true, azureRequest: fakeAzure(calls, o), azureEgress: async () => ({ code: 'open', ms: 3 }) }, extra || {}));
  const call = (m, p, b, who) => e.req(m, p, Object.assign(b !== undefined ? { body: b } : {}, who));
  const x = e.app.discovery.createCredential({ kind: 'azure', label: 'Azure reader (synthetic)', target: { tenant_id: TEN, client_id: APP, subscriptions: o.listed || [SUB] }, secret: { client_secret: 'Synthetic-Read-1' } }, ADM);
  await call('PUT', '/azure-cloud/settings', { credential_id: x.credential ? x.credential.id : x.id }, ADM);
  const r = await call('POST', '/azure-cloud/refresh', {}, OP); assert.equal(r.status, 200, r.text);
  return { e, call, calls };
}

test('azure kinds: scale-set instances, Arc servers and classic VMs read and joined - badges, risk with reasons, kind filter', async (t) => {
  const { call } = await setup(t, kinds());
  const v = (await call('GET', '/azure-cloud', undefined, OP)).json, by = (n) => v.vms.find((x) => x.name === n);
  assert.deepEqual(v.totals.by_kind, { vm: 3, vmss: 2, arc: 2, classic: 1 }); assert.equal(v.totals.vms, 8); assert.equal(v.totals.arc_disconnected, 1); assert.equal(v.totals.scale_sets, 2);
  const I = by('vmss-web_0'), I1 = by('vmss-web_1'), D = by('onprem-db1'), A = by('onprem-app1'), C = by('legacy-syn');
  assert.equal(I.kind, 'vmss'); assert.equal(I.kind_label, 'Scale-set instance'); assert.equal(I.scale_set.name, 'vmss-web'); assert.equal(I.power, 'running'); assert.equal(I.computer_name, 'vmss-web000000');
  assert.equal(I.backup_state, 'not applicable', 'Azure VM backup does not cover scale-set instances - not "none"'); assert.equal(I.patch_state, 'not applicable');
  assert.ok(!I.reasons.some((r) => /Azure Backup|patch assessment/.test(r)), 'no risk points for what does not apply: ' + I.reasons.join('|'));
  assert.equal(I.owner, 'c.syn', 'an instance without tags carries its scale set\'s');
  assert.equal(I1.power, 'unknown'); assert.equal(I1.unknown.power, true);
  assert.equal(D.kind, 'arc'); assert.equal(D.power, 'disconnected'); assert.equal(D.arc.machine, 'ONPREM-DB1'); assert.equal(D.arc.agent_version, '1.45'); assert.equal(D.arc.ama, false); assert.equal(D.os_family, 'Windows');
  assert.ok(D.reasons.some((r) => /Azure Arc agent disconnected since 2026-11-30/.test(r)), D.reasons.join('|'));
  assert.equal(A.power, 'connected'); assert.equal(A.arc.ama, true); assert.equal(A.patch_state, 'critical', 'the Update Manager assessment joins Arc servers'); assert.deepEqual([A.patches.critical, A.patches.security], [2, 1]);
  assert.equal(A.backup_state, 'not applicable');
  assert.equal(C.kind, 'classic'); assert.equal(C.power, 'running'); assert.match(C.retired, /retired/); assert.ok(C.reasons.some((r) => /classic VM - the classic \(ASM\) platform is retired/.test(r)));
  assert.ok(v.insights.some((i) => /Arc server\(s\) disconnected/.test(i.title) && i.servers.includes('onprem-db1')));
  assert.ok(v.insights.some((i) => i.level === 'crit' && /classic VM/.test(i.title)));
  assert.ok(!v.insights.find((i) => /Hybrid Benefit/.test(i.title)).servers.includes('onprem-db1'), 'Hybrid Benefit is about Azure VMs, not Arc');
  assert.deepEqual(v.filters.kinds, ['vm', 'vmss', 'arc', 'classic']);
  const S = v.scale_sets.find((s) => s.name === 'vmss-web'); assert.deepEqual([S.capacity, S.sku, S.mode, S.instances_read], [2, 'Standard_D2s_v5', 'Uniform', 2]);
  assert.match(v.scale_sets.find((s) => s.name === 'vmss-flex').note, /Flexible/);
  // the kind filter: page, route and AI share filterVms
  const f = async (q) => (await call('GET', '/azure-cloud/fleet?' + new URLSearchParams(q), undefined, OP));
  assert.deepEqual((await f({ kind: 'arc' })).json.rows.map((x) => x.name).sort(), ['onprem-app1', 'onprem-db1']);
  assert.deepEqual((await f({ kind: 'arc', power: 'disconnected' })).json.rows.map((x) => x.name), ['onprem-db1']);
  assert.deepEqual((await f({ kind: 'classic' })).json.rows.map((x) => x.name), ['legacy-syn']);
  const r = await f({ kind: 'mainframe' }); assert.equal(r.status, 400); assert.match(r.json.error, /^kind must be one of: vm, vmss, arc, classic/);
  // power actions stay on standalone VMs: an Arc machine or a scale-set instance cannot be powered from here
  for (const id of [ARC('onprem-db1'), SS + '/virtualMachines/0']) { const p = await call('POST', '/azure-cloud/actions', { vm_id: id, action: 'restart', reason: 'not a standalone VM (synthetic)' }, OP); assert.equal(p.status, 400); assert.match(p.json.error, /^vm_id/); }
  // a patch plan may target an Arc server; a resize may not
  let p = await call('POST', '/azure-cloud/plans', { kind: 'patch-install', target: ARC('onprem-app1'), reason: 'two critical patches waiting (synthetic)' }, OP); assert.equal(p.status, 200, p.text); assert.equal(p.json.target_name, 'onprem-app1');
  p = await call('POST', '/azure-cloud/plans', { kind: 'resize', target: ARC('onprem-app1'), to: 'Standard_D2s_v5', reason: 'not an Azure VM size (synthetic)' }, OP); assert.equal(p.status, 400); assert.match(p.json.error, /^target: an Azure virtual machine resource id$/);
});

test('azure coverage: subscriptions without Reader / not in the list / not visible, the tenant unknowable, sections, unknown power, register gaps', async (t) => {
  const o = Object.assign(kinds(), { listed: [SUB, SUB2, SUB4], dataStatus: {} });
  const { e, call } = await setup(t, o);
  // a server in the asset register as Azure that the read does not return (e.g. in a subscription the app cannot read)
  e.app.assets.create({ name: 'hidden-syn', type: 'server', status: 'in_use', vendor: 'Microsoft Azure', tags: ['azure', 'cloud'], notes: 'Azure VM /subscriptions/' + SUB2 + '/x' }, OP);
  const C = (await call('GET', '/azure-cloud/coverage', undefined, OP)).json, sub = (id) => C.subscriptions.find((s) => s.id === id);
  assert.equal(sub(SUB).state, 'read'); assert.equal(sub(SUB).reader, 'yes'); assert.deepEqual(sub(SUB).servers, { vm: 3, vmss: 2, arc: 2, classic: 1 });
  assert.equal(sub(SUB2).state, 'no reader'); assert.equal(sub(SUB2).reader, 'no'); assert.match(sub(SUB2).why, /Reader is not effective/); assert.equal(sub(SUB2).fix.cli, 'az role assignment create --assignee <client-id of zyb-azure-read> --role Reader --scope /subscriptions/' + SUB2);
  assert.equal(sub(SUB3).state, 'not in list'); assert.match(sub(SUB3).fix.text, /subscription list in Connect Azure/);
  assert.equal(sub(SUB4).state, 'not visible'); assert.equal(sub(SUB4).visible, false); assert.match(sub(SUB4).why, /no role on it/);
  assert.equal(C.tenant.visible, 3); assert.equal(C.tenant.total, null, 'how many subscriptions the tenant holds is not knowable with this access - never guessed');
  assert.match(C.tenant.why, /cannot be counted/); assert.equal(C.tenant.fix.cli, 'az role assignment create --assignee <client-id of zyb-azure-read> --role Reader --scope /providers/Microsoft.Management/managementGroups/<mg-id>');
  assert.deepEqual([C.servers.seen, C.servers.known_missing, C.servers.expected], [8, 1, 9]); assert.deepEqual(C.servers.known_missing_names, ['hidden-syn']);
  assert.equal(C.headline, 'You see 8 of 9 server(s) - and an unknown number in 3 subscription(s) the app cannot read');
  assert.deepEqual([C.unknown.power, C.unknown.names], [1, ['vmss-web_1']]);
  const sec = (k) => C.sections.find((s) => s.key === k);
  assert.equal(sec('vms').state, 'read'); assert.equal(sec('arc').state, 'read'); assert.equal(sec('shutdown').state, 'none found');
  assert.ok(C.gaps.some((g) => g.key === 'missing') && C.gaps.some((g) => g.key === 'arc') && C.gaps.some((g) => g.key === 'tenant' && g.sev === 'info'));
  // a viewer: the same picture without server names
  const CV = (await call('GET', '/azure-cloud/coverage', undefined, VIEW)).json; assert.equal(CV.servers.known_missing_names, undefined); assert.equal(CV.unknown.names, undefined); assert.equal(CV.servers.known_missing, 1);
  // sections: not enabled (nothing returned) vs no permission (403) - each with its own fix
  e.app.store.collection('azure_cloud').patch('snapshot', (s) => { s.sections.backup = { ok: true, rows: 0 }; s.raw.backup = []; s.sections.defender = { ok: false, error: 'authz' }; s.raw.defender = []; return s; });
  const C2 = (await call('GET', '/azure-cloud/coverage', undefined, OP)).json, s2 = (k) => C2.sections.find((s) => s.key === k);
  assert.equal(s2('backup').state, 'not enabled'); assert.match(s2('backup').fix, /Recovery Services vault/);
  assert.equal(s2('defender').state, 'no permission'); assert.match(s2('defender').fix, /Security Reader/);
  // the same in the counts-only summary (backward compatible: the earlier fields are all still there)
  const S = (await call('GET', '/azure-cloud/summary', undefined, VIEW)).json;
  for (const k of ['connected', 'read', 'vms', 'risk', 'backup', 'patches', 'defender', 'ports', 'cost', 'not_in_register', 'subscriptions', 'network', 'approvals_waiting', 'plans', 'dynamics', 'connect', 'errors']) assert.ok(k in S, k);
  assert.deepEqual(S.by_kind, { vm: 3, vmss: 2, arc: 2, classic: 1 }); assert.deepEqual(S.arc, { total: 2, connected: 1, disconnected: 1, expired: 0 });
  assert.deepEqual([S.coverage.servers_seen, S.coverage.servers_expected, S.coverage.known_missing, S.coverage.unread_subscriptions], [8, 9, 1, 3]);
  assert.deepEqual(S.coverage.subscriptions, { visible: 3, read: 1, no_reader: 1, not_in_list: 1, not_visible: 1 }); assert.deepEqual(S.coverage.sections_not_read, ['defender']);
  assert.equal(S.performance, null, 'no metrics read yet: null, never 0'); assert.equal(S.rightsizing, null);
  assert.ok(!/hidden-syn|onprem-db1|c\.syn|d\.syn|"tags"|"owner"/.test(JSON.stringify(S)), 'counts only - no server, tag or person name in the summary');
});

test('azure coverage: a Resource Graph answer cut at the page cap is reported, never silent; the subscription list refused is said', async (t) => {
  const o = { endlessVmPages: true, vms: ['web-syn', 'app-syn', 'db-syn'].map((n) => ({ id: VM(n), name: n, location: 'uaenorth', resourceGroup: 'rg-syn', subscriptionId: SUB, tags: {}, osType: 'Linux', vmSize: 'Standard_B2s', powerState: 'PowerState/running' })) };
  const { e, call, calls } = await setup(t, o, { azureGraphMaxPages: 3 });
  assert.equal(calls.filter((c) => /ResourceGraph/.test(c.url) && /microsoft\.compute\/virtualmachines'/.test(JSON.parse(c.body).query) && !/patch/.test(JSON.parse(c.body).query)).length, 3, 'stopped at the cap');
  const v = (await call('GET', '/azure-cloud', undefined, OP)).json;
  assert.equal(v.sections.vms.truncated, true); assert.equal(v.sections.vms.pages, 3); assert.equal(v.totals.by_kind.vm, 3, 'the same row on every page counts once');
  const C = (await call('GET', '/azure-cloud/coverage', undefined, OP)).json, s = C.sections.find((x) => x.key === 'vms');
  assert.equal(s.state, 'truncated'); assert.match(s.fix, /the rest of this section is NOT shown/); assert.deepEqual(C.truncated, ['vms']);
  assert.ok(C.gaps.some((g) => g.sev === 'high' && /Virtual machines: truncated/.test(g.text)));
  const S = (await call('GET', '/azure-cloud/summary', undefined, VIEW)).json; assert.deepEqual(S.coverage.truncated, ['vms']);
  // the subscription list refused by Azure: said, and the tenant count is unknown
  e.app.store.collection('azure_cloud').patch('snapshot', (x) => { x.sections.visible_subs = { ok: false, error: 'authz' }; x.raw.visible_subs = []; return x; });
  const C2 = (await call('GET', '/azure-cloud/coverage', undefined, OP)).json;
  assert.equal(C2.tenant.visible, null); assert.match(C2.headline, /the subscription list was not read/); assert.ok(C2.gaps.some((g) => g.key === 'visible_subs'));
  const au = e.app.store.auditTail(50).find((a) => a.action === 'azure.refresh'); assert.equal(au.by, 'op.syn');
});
