// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// GET /azure-cloud/summary (engine/azure-cloud.js) - what Operations Command, Network Estate and the SOC copilot read, against a fake
// Azure, SYNTHETIC tenant: not connected; counts and states only (no tag, owner, subscription name or person - the only names are the
// infrastructure ones of the open management ports: VM, NSG, rule); a section not read is null, never 0; Reader missing per
// subscription; approvals waiting; the network view (egress check, public IPs, VNets per region, the hybrid link "not read"); any
// signed-in role; the Connect Azure checklist names Operations Command.
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp } = require('./helpers');
const { fakeAzure, SUB, SUB2, TEN, APP, VM, NSG } = require('./azure-fake');

const ADM = { user: 'admin.syn', role: 'admin' }, OP = { user: 'op.syn', role: 'operator' }, VIEW = { user: 'vera.syn', role: 'viewer' };
const VNET = (v) => '/subscriptions/' + SUB + '/resourcegroups/rg-syn/providers/microsoft.network/virtualnetworks/' + v + '/subnets/default';
const PIP = '/subscriptions/' + SUB + '/resourcegroups/rg-syn/providers/microsoft.network/publicipaddresses/pip-web';

async function setup(t, o = {}) {
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  require('../engine/duty').registerDuty(e.app.srv, e.app, { noTimer: true, azureRequest: fakeAzure([], o), azureEgress: async (h) => ({ code: h === 'management.azure.com' ? 'timeout' : 'open', ms: 4 }) });
  const call = (m, p, b, who) => e.req(m, p, Object.assign(b !== undefined ? { body: b } : {}, who));
  return { e, call };
}
const O = () => ({ visible: [{ id: SUB, name: 'Production (synthetic)' }, { id: SUB2, name: 'Dev (synthetic)' }], readerSubs: [SUB],
  vms: [{ id: VM('web-syn'), name: 'web-syn', location: 'uaenorth', resourceGroup: 'rg-syn', subscriptionId: SUB, tags: { owner: 'secret.owner.syn' }, osType: 'Windows', vmSize: 'Standard_D4s_v5', powerState: 'PowerState/running' },
    { id: VM('app-syn'), name: 'app-syn', location: 'uaenorth', resourceGroup: 'rg-syn', subscriptionId: SUB, tags: {}, osType: 'Linux', vmSize: 'Standard_B2s', powerState: 'PowerState/stopped' },
    { id: VM('db-syn'), name: 'db-syn', location: 'westeurope', resourceGroup: 'rg-syn', subscriptionId: SUB, tags: { owner: 'b.syn' }, osType: 'Windows', vmSize: 'Standard_E8s_v5', powerState: 'PowerState/deallocated' }],
  nics: [{ vm: VM('web-syn'), nsg: NSG, privateIp: '10.50.0.4', publicIpId: PIP, subnet: VNET('vnet-hub') }, { vm: VM('app-syn'), nsg: '', privateIp: '10.50.0.5', publicIpId: '', subnet: VNET('vnet-hub') }, { vm: VM('db-syn'), nsg: '', privateIp: '10.50.1.9', publicIpId: '', subnet: VNET('vnet-eu') }] });

test('azure summary: not connected, then counts and states only; a section not read is null; Reader missing; approvals waiting', async (t) => {
  const { e, call } = await setup(t, O());
  let s = (await call('GET', '/azure-cloud/summary', undefined, VIEW)).json;
  assert.equal(s.connected, false); assert.equal(s.read, false); assert.equal(s.vms, null);
  await call('POST', '/azure-cloud/connect/step', { step: 'app', state: 'done' }, ADM);
  await call('POST', '/azure-cloud/connect/credentials', { tenant_id: TEN, client_id: APP, client_secret: 'Synthetic-Read-1', subscriptions: [SUB, SUB2] }, ADM);
  s = (await call('GET', '/azure-cloud/summary', undefined, VIEW)).json; assert.equal(s.connected, true); assert.equal(s.read, false); assert.equal(s.connect.current, 'egress');
  await call('POST', '/azure-cloud/connect/check', { step: 'egress' }, OP); await call('POST', '/azure-cloud/connect/check', { step: 'subscriptions' }, OP); await call('POST', '/azure-cloud/refresh', {}, OP);
  await call('POST', '/azure-cloud/plans', { kind: 'backup-enable', target: VM('web-syn'), reason: 'no restore point (synthetic)' }, OP);
  await call('POST', '/azure-cloud/actions', { vm_id: VM('app-syn'), action: 'deallocate', reason: 'stopped and billed (synthetic)' }, OP);
  const r = await call('GET', '/azure-cloud/summary', undefined, VIEW); assert.equal(r.status, 200, 'any signed-in role'); s = r.json;
  assert.deepEqual(s.vms, { total: 3, running: 1, stopped: 1, deallocated: 1, other: 0 });
  assert.equal(s.risk.high, 1); assert.deepEqual(s.backup, { protected: 1, old: 0, none: 2, failed: 0 }); assert.deepEqual(s.patches, { critical: 1, security: 0, current: 1, not_assessed: 1 });
  assert.deepEqual(s.defender, { vms_unhealthy: 1, findings: 1, high: 1 }); assert.deepEqual(s.ports, { vms: 1, internet: 1 });
  assert.deepEqual(s.cost, { orphan_disks: 1, orphan_ips: 1, stopped_billed: 1, rightsize: 1, advisor_savings: 413, currency: 'USD' }); assert.equal(s.not_in_register, 3);
  assert.deepEqual(s.approvals_waiting, { plans: 1, power: 1 });
  assert.equal(s.subscriptions.reader_missing, 1, 'Dev has no Reader'); assert.equal(s.subscriptions.reader_checked, true);
  const txt = JSON.stringify(s);
  assert.ok(!/secret\.owner\.syn|b\.syn|op\.syn|admin\.syn|"tags"|"owner"/.test(txt), 'no tag, owner or person: ' + txt);
  assert.deepEqual(s.subscriptions.by_subscription.map((x) => [x.name, x.vms, x.running, x.high, x.reader]), [['Dev (synthetic)', 0, 0, 0, 'no'], ['Safari Production (synthetic)', 3, 1, 1, 'yes']], 'per subscription: name and counts');
  assert.equal(s.subscriptions.reader_ok, 1); assert.equal(s.cost.advisor_savings, 413); assert.equal(s.cost.currency, 'USD');
  assert.deepEqual(s.plans, { waiting: 1, done_month: 0, verified_month: 0 }); assert.equal(s.history, null, 'no history kept: no trend');
  // the network view
  const N = s.network; assert.deepEqual(N.egress.hosts.map((h) => h.host + ':' + h.code), ['login.microsoftonline.com:open', 'management.azure.com:timeout']); assert.equal(N.egress.state, 'fail');
  assert.equal(N.public_ip_vms, 1); assert.equal(N.orphan_ips, 1); assert.equal(N.vnets, 2);
  assert.deepEqual(N.regions, [{ region: 'uaenorth', vms: 2, vnets: 1 }, { region: 'westeurope', vms: 1, vnets: 1 }]);
  assert.deepEqual(N.open_ports, [{ vm: 'web-syn', port: 3389, label: 'RDP', nsg: 'nsg-syn', rule: 'allow-rdp', internet: true }]);
  assert.equal(N.hybrid.state, 'not read');
  // a section Azure refused is "not read" (null) - never 0
  e.app.store.collection('azure_cloud').patch('snapshot', (x) => { x.sections.backup = { ok: false, error: 'authz' }; x.sections.defender = { ok: false, error: 'authz' }; x.sections.nsg = { ok: false, error: 'authz' }; x.raw.backup = []; x.raw.defender = []; x.raw.nsg = []; return x; });
  s = (await call('GET', '/azure-cloud/summary', undefined, VIEW)).json;
  assert.equal(s.backup, null); assert.equal(s.defender, null); assert.equal(s.ports, null); assert.equal(s.network.open_ports, null);
  assert.deepEqual(s.errors.map((x) => x.section).sort(), ['backup', 'defender', 'nsg']);
  // the checklist now names Operations Command
  const ops = e.app.addons.azureCloud.connect.checklist().places.find((p) => p.key === 'ops'); assert.equal(ops.page, 'ops-command.html'); assert.equal(ops.state, 'ok');
});

test('azure summary: the Dynamics 365 integration VMs by one tag - admin only, validated (400 naming the field), audited; not linked without it', async (t) => {
  const { e, call } = await setup(t, O());
  await call('POST', '/azure-cloud/connect/credentials', { tenant_id: TEN, client_id: APP, client_secret: 'Synthetic-Read-1', subscriptions: [SUB] }, ADM);
  await call('POST', '/azure-cloud/refresh', {}, OP);
  let s = (await call('GET', '/azure-cloud/summary', undefined, VIEW)).json;
  assert.equal(s.dynamics.tag, null); assert.equal(s.dynamics.vms, null); assert.match(s.dynamics.note, /not linked - tag the integration VMs, e.g. role=dynamics/);
  assert.equal((await call('PUT', '/azure-cloud/dynamics-tag', { tag: 'owner=b.syn' }, OP)).status, 403, 'an operator does not set it');
  assert.equal((await call('PUT', '/azure-cloud/dynamics-tag', { tag: 'owner=b.syn' }, { user: 'ai:azure-cloud', role: 'admin' })).status, 403, 'never an AI identity');
  for (const bad of ['role', '=x', 'a=b=c', 'ro le=x']) { const r = await call('PUT', '/azure-cloud/dynamics-tag', { tag: bad }, ADM); assert.equal(r.status, 400, bad); assert.match(r.json.error, /^tag: key=value/); }
  const r = await call('PUT', '/azure-cloud/dynamics-tag', { tag: 'owner=b.syn', extra: 'dropped' }, ADM); assert.equal(r.status, 200, r.text); assert.equal(r.json.dynamics_tag, 'owner=b.syn');
  s = (await call('GET', '/azure-cloud/summary', undefined, VIEW)).json;
  assert.deepEqual(s.dynamics.vms, [{ name: 'db-syn', power: 'deallocated', risk_band: 'low', backup_state: 'ok' }], 'the tagged VM: name, power, risk, backup - never the tag of another VM');
  assert.ok(!JSON.stringify(s).includes('secret.owner.syn'), 'no other tag value leaks');
  const au = e.app.store.auditTail(50).find((a) => a.action === 'azure.settings.dynamics_tag'); assert.equal(au.by, 'admin.syn'); assert.equal(au.detail.tag, 'owner=b.syn');
  assert.equal((await call('PUT', '/azure-cloud/dynamics-tag', { tag: '' }, ADM)).json.dynamics_tag, null, 'cleared');
});
