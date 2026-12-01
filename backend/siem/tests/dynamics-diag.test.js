// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Dynamics 365 slowness diagnosis (engine/netops/dynamics-diag.js): SSL deep inspection without a Microsoft exemption found in
// the FortiGate configuration; the causes ranked from the measured evidence (not measured, unreachable, network path with the
// SD-WAN member out of SLA, firewall load, SSL inspection, Microsoft's side, inside the report); the fix for SSL inspection
// is a FortiGate change PROPOSED on the administrator's exemption list (never written here); roles, validation, audit.
// SYNTHETIC data only.
const test = require('node:test');
const assert = require('node:assert/strict');
const D = require('../engine/netops/dynamics-diag');
const { fakeApi, tmpDir, quietLog } = require('./soc-fakes');
const { createState } = require('../engine/soc/state');

const dev = (sections, name = 'FGT-SYN-HQ') => ({ dev: { name }, sections });
const POL = (o) => Object.assign({ policyid: 7, name: 'LAN to Internet', action: 'accept', status: 'enable', 'ssl-ssh-profile': 'deep-inspection', dstaddr: [{ name: 'all' }] }, o || {});

test('ssl findings: a deep-inspecting internet rule without a Microsoft exemption; exempted, certificate-only and denied rules are not', () => {
  const deep = { name: 'deep-inspection', https: { status: 'deep-inspection' }, 'ssl-exempt': [{ type: 'fortiguard-category', 'fortiguard-category': 31 }] };
  const exempt = { name: 'deep-ms', https: { status: 'deep-inspection' }, 'ssl-exempt': [{ type: 'wildcard-fqdn', 'wildcard-fqdn': 'g-microsoft' }] };
  const cert = { name: 'certificate-inspection', https: { status: 'certificate-inspection' } };
  assert.deepEqual(D.sslFindings([dev({ ssl_profiles: [deep], policies: [POL()] })]).map((x) => [x.device, x.policy, x.profile]), [['FGT-SYN-HQ', 7, 'deep-inspection']]);
  assert.equal(D.sslFindings([dev({ ssl_profiles: [exempt], policies: [POL({ 'ssl-ssh-profile': 'deep-ms' })] })]).length, 0, 'Microsoft exempted');
  assert.equal(D.sslFindings([dev({ ssl_profiles: [cert], policies: [POL({ 'ssl-ssh-profile': 'certificate-inspection' })] })]).length, 0, 'certificate inspection only');
  assert.equal(D.sslFindings([dev({ ssl_profiles: [deep], policies: [POL({ action: 'deny' }), POL({ status: 'disable' })] })]).length, 0, 'deny / disabled rules');
});

test('rank: the causes from the evidence, most likely first, each with its fix', () => {
  assert.equal(D.rank({ dyn: null }).verdict, 'not-measured');
  const where = (v, o) => Object.assign({ verdict: v, rtt_now: 90, rtt_base: 88, wait_now: 300, wait_base: 290, text: 'x' }, o || {});
  let r = D.rank({ dyn: { where: where('service', { wait_now: 2400 }), down: [] }, fleet: { devices: [] }, ssl: [] });
  assert.equal(r.verdict, 'microsoft'); assert.match(r.causes[0].evidence[0], /2400 ms now, normally 290 ms; the network round trip is normal/); assert.equal(r.causes[0].fixes[0].kind, 'microsoft-ticket');
  r = D.rank({ dyn: { where: where('network', { rtt_now: 260 }), down: [] }, fleet: { devices: [{ name: 'FGT-SYN-HQ', metrics: { cpu: 20, mem: 30 }, links: [{ member: 'wan1', state: 'up', sla_ok: false, loss: 4, latency: 210 }] }] }, ssl: [] });
  assert.equal(r.verdict, 'network-path'); assert.equal(r.causes[0].confidence, 'high'); assert.ok(r.causes[0].evidence.some((e) => /wan1: out of SLA, 4 % loss, 210 ms/.test(e)));
  r = D.rank({ dyn: { where: where('normal'), down: [] }, fleet: { devices: [{ name: 'FGT-SYN-HQ', metrics: { cpu: 93, mem: 40 }, links: [] }] }, ssl: [{ device: 'FGT-SYN-HQ', policy: 7, name: 'LAN', profile: 'deep-inspection' }] });
  assert.deepEqual(r.causes.map((c) => c.id), ['firewall-load', 'ssl-inspection']); assert.equal(r.causes[1].fixes[0].fix, 'ssl-exempt');
  r = D.rank({ dyn: { where: where('normal'), down: [] }, fleet: { devices: [] }, ssl: [] });
  assert.equal(r.verdict, 'inside-dynamics'); assert.ok(r.causes[0].fixes[0].steps.some((s) => /batch job/.test(s)));
  r = D.rank({ dyn: { where: where('down'), down: [{ name: 'Dynamics 365 - syn', last: { error: 'timed out' } }] }, fleet: null, ssl: [] });
  assert.equal(r.verdict, 'unreachable');
});

test('routes: operator diagnoses (audited, FortiGate configuration read-only), admin sets the exemption list, the fix is a proposed FortiGate change', async () => {
  const dir = tmpDir(), state = createState({ dir, log: quietLog }), proposed = [];
  const fmgApi = { status: () => ({ configured: true }), fleet: () => ({ devices: [{ name: 'FGT-SYN-HQ', via: 'direct', adom: 'standalone', metrics: { cpu: 30, mem: 40 }, links: [] }] }),
    readAudit: async () => [dev({ ssl_profiles: [{ name: 'deep-inspection', https: { status: 'deep-inspection' } }], policies: [POL()] })],
    propose: (p, by) => { proposed.push([p, by]); return { id: 'FGCH-00000' + proposed.length, title: 'Add ' + p.value, status: 'proposed' }; } };
  const syntheticInstance = { view: () => ({ checks: [{ name: 'Dynamics 365 - syn-live.operations.dynamics.com', app: 'Microsoft Dynamics 365', url: 'https://syn-live.operations.dynamics.com/', status: 'up', d1: { uptime_pct: 100 }, last: { ok: true },
    where: { verdict: 'service', rtt_now: 90, rtt_base: 88, wait_now: 2400, wait_base: 300 } }] }) };
  const deps = { state, log: quietLog, fmgApi, syntheticInstance, config: { fortimanager: { access_lists: [{ id: 'ssl-exempt', kind: 'address', adom: 'standalone', target: 'SSL-EXEMPT', label: 'SSL exemptions' }, { id: 'web', kind: 'url', adom: 'standalone', target: '1' }] } } };
  const api = fakeApi({ realRanks: true }); D.register(api, deps);
  assert.equal((await api.call('GET', '/api/soc/netops/dynamics/diagnose', { role: 'analyst', user: 'ana.syn' })).status, 403);
  let r = await api.call('GET', '/api/soc/netops/dynamics/diagnose', { role: 'operator', user: 'nora.syn' });
  assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.verdict, 'microsoft'); assert.ok(r.body.causes.some((c) => c.id === 'ssl-inspection'));
  assert.equal(r.body.causes.find((c) => c.id === 'ssl-inspection').fixes[0].can_propose, false, 'no exemption list chosen yet');
  assert.match(r.body.measured.configuration, /1 FortiGate configuration/); assert.ok(api.audits.some((a) => a.action === 'netops.dynamics.diagnose'));
  assert.equal((await api.call('POST', '/api/soc/netops/dynamics/fix', { role: 'operator', user: 'nora.syn', body: { fix: 'ssl-exempt' } })).status, 409);
  assert.equal((await api.call('PUT', '/api/soc/netops/dynamics/settings', { role: 'operator', user: 'nora.syn', body: { ssl_exempt_list: 'ssl-exempt' } })).status, 403);
  r = await api.call('PUT', '/api/soc/netops/dynamics/settings', { role: 'admin', user: 'syed.syn', body: { ssl_exempt_list: 'web' } }); assert.equal(r.status, 400); assert.match(JSON.stringify(r.body), /address group/);
  assert.equal((await api.call('PUT', '/api/soc/netops/dynamics/settings', { role: 'admin', user: 'syed.syn', body: { ssl_exempt_list: 'ssl-exempt' } })).status, 200);
  assert.equal((await api.call('POST', '/api/soc/netops/dynamics/fix', { role: 'operator', user: 'nora.syn', body: { fix: 'rm -rf' } })).status, 400);
  r = await api.call('POST', '/api/soc/netops/dynamics/fix', { role: 'operator', user: 'nora.syn', body: { fix: 'ssl-exempt' } });
  assert.equal(r.status, 200); assert.deepEqual(proposed.map((p) => [p[0].type, p[0].list, p[0].op, p[0].value, p[0].devices.join(), p[1]]), [['access-list', 'ssl-exempt', 'add', 'syn-live.operations.dynamics.com', 'FGT-SYN-HQ', 'nora.syn'], ['access-list', 'ssl-exempt', 'add', 'login.microsoftonline.com', 'FGT-SYN-HQ', 'nora.syn']], 'proposed, for a second person to approve');
  assert.ok(api.audits.some((a) => a.action === 'netops.dynamics.fix.propose' && a.detail.changes.length === 2));
  require('node:fs').rmSync(dir, { recursive: true, force: true });
});
