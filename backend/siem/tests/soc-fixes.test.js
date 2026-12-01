// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// One-click fixes for APPROVED response actions (engine/soc/fixes.js): only approved actions; fw.block_ip runs through the
// FortiGate allow / block change on the SOC block list - proposed as the requester, approved as the approver (four-eyes kept),
// run by the person pressing Run; private IPs refused; a list that is not an address group refused; hand-offs to Falcon / AD;
// "done" for actions carried out elsewhere; recorded on the approval, in the case timeline and the audit log; roles and the
// refused case; a service identity cannot run a fix. SYNTHETIC data only.
const test = require('node:test');
const assert = require('node:assert/strict');
const { createState } = require('../engine/soc/state');
const { createAlerts } = require('../engine/soc/alerts');
const { createCases } = require('../engine/soc/cases');
const { fakeApi, tmpDir, quietLog } = require('./soc-fakes');
const FX = require('../engine/soc/fixes');

function world(extra = {}) {
  const dir = tmpDir(), state = createState({ dir, log: quietLog }), alerts = createAlerts({ state, log: quietLog }), cases = createCases({ state, alerts, log: quietLog });
  const calls = [];
  const fmgApi = { fleet: () => ({ devices: [{ name: 'FGT-SYN-HQ', adom: 'standalone', via: 'direct' }, { name: 'FGT-SYN-BR', adom: 'Sites' }] }),
    propose: (p, by) => { calls.push(['propose', p, by]); return { id: 'FGCH-00000' + calls.length, proposed_by: by, requested_by: p.requested_by }; },
    decide: (id, d, by) => { const pr = calls.find((c) => c[0] === 'propose'); if (by === pr[2] || by === pr[1].requested_by) throw new Error('four-eyes'); calls.push(['decide', id, d, by]); },
    run: async (id, by) => { calls.push(['run', id, by]); return { id, status: extra.runStatus || 'done' }; } };
  const config = { fortimanager: { access_lists: [{ id: 'soc-block', kind: 'address', adom: 'standalone', target: 'SOC-BLOCK', label: 'SOC block list' }, { id: 'web', kind: 'url', adom: 'standalone', target: '3' }] } };
  const deps = { state, alerts, cases, config, log: quietLog, fmgApi };
  const api = fakeApi({ realRanks: true }); FX.register(api, deps);
  const c = cases.create({ title: 'Synthetic case', severity: 3 }, 'omar.syn');
  const apr = (o) => { const a = Object.assign({ id: 'APR-00000' + (state.collection('approvals').size() + 1), case_id: c.id, task_id: 'T1', action_id: 'fw.block_ip', title: 'Block external IP on FortiGate', target_type: 'ips_external', targets: ['203.0.113.77'], params: {}, rationale: 'synthetic',
    status: 'approved', requested_at: Date.now(), requested_by: 'omar.syn', decided_at: Date.now(), decided_by: 'syed.syn', comment: '', execution: 'not-executed-by-engine' }, o); state.collection('approvals').put(a); return a; };
  return { api, state, cases, calls, apr, c, dir };
}

test('fixes: approved fw.block_ip runs on the SOC block list as requester / approver / runner; validation; hand-offs; done; audit', async () => {
  const w = world(); const A = w.apr(), P = w.apr({ status: 'pending' }), I = w.apr({ targets: ['10.1.2.3'] }), E = w.apr({ action_id: 'edr.isolate_host', title: 'Network-isolate the endpoint', targets: ['pc-syn-7'] });
  let r = await w.api.call('GET', '/api/soc/soc/fixes', { role: 'analyst', user: 'ana.syn' }); assert.equal(r.status, 403, 'operators and above');
  r = await w.api.call('GET', '/api/soc/soc/fixes', { role: 'operator', user: 'nora.syn' });
  assert.ok(!r.body.fixes.some((x) => x.id === P.id), 'only approved actions'); assert.equal(r.body.fixes.find((x) => x.id === A.id).fix.mode, 'person', 'no block list set: a person blocks it');
  assert.match(r.body.fixes.find((x) => x.id === A.id).fix.how, /Set the SOC block list/);
  assert.equal(r.body.fixes.find((x) => x.id === E.id).fix.mode, 'handoff'); assert.equal(r.body.fixes.find((x) => x.id === E.id).fix.page, 'crowdstrike.html');
  // settings: admin only, address group only
  assert.equal((await w.api.call('PUT', '/api/soc/soc/fixes/settings', { role: 'operator', user: 'nora.syn', body: { block_list: 'soc-block' } })).status, 403);
  r = await w.api.call('PUT', '/api/soc/soc/fixes/settings', { role: 'admin', user: 'syed.syn', body: { block_list: 'web' } }); assert.equal(r.status, 400); assert.match(JSON.stringify(r.body), /address group/);
  assert.equal((await w.api.call('PUT', '/api/soc/soc/fixes/settings', { role: 'admin', user: 'syed.syn', body: { block_list: 'soc-block' } })).status, 200);
  assert.ok(w.api.audits.some((x) => x.action === 'soc.fixes.settings'));
  // run
  assert.equal((await w.api.call('POST', '/api/soc/soc/fixes/' + P.id + '/run', { role: 'operator', user: 'nora.syn' })).status, 409, 'not approved: refused');
  r = await w.api.call('POST', '/api/soc/soc/fixes/' + I.id + '/run', { role: 'operator', user: 'nora.syn' }); assert.equal(r.status, 400); assert.match(JSON.stringify(r.body), /internal addresses/);
  assert.equal((await w.api.call('POST', '/api/soc/soc/fixes/' + A.id + '/run', { role: 'operator', user: 'ai:soc-analyst' })).status, 403, 'a service / AI identity cannot run a fix');
  assert.equal((await w.api.call('POST', '/api/soc/soc/fixes/BAD/run', { role: 'operator', user: 'nora.syn' })).status, 400);
  r = await w.api.call('POST', '/api/soc/soc/fixes/' + A.id + '/run', { role: 'operator', user: 'nora.syn' });
  assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.execution.status, 'done');
  const [pr, de, ru] = w.calls;
  assert.deepEqual([pr[0], pr[1].type, pr[1].list, pr[1].op, pr[1].value, pr[1].devices.join(), pr[2], pr[1].requested_by], ['propose', 'access-list', 'soc-block', 'add', '203.0.113.77', 'FGT-SYN-HQ', 'omar.syn', 'omar.syn'], 'proposed as the requester, on the standalone FortiGates of the list');
  assert.deepEqual([de[0], de[2], de[3], ru[0], ru[2]], ['decide', 'approved', 'syed.syn', 'run', 'nora.syn'], 'approved as the approver, run by the person');
  assert.match(pr[1].reason, new RegExp(A.id));
  assert.equal((await w.api.call('POST', '/api/soc/soc/fixes/' + A.id + '/run', { role: 'operator', user: 'nora.syn' })).status, 409, 'carried out once');
  assert.ok(w.cases.get(w.c.id).timeline.some((t) => new RegExp(A.id + ' carried out').test(t.text || t.what || JSON.stringify(t))), 'in the case timeline');
  assert.ok(w.api.audits.some((x) => x.action === 'soc.fixes.run' && x.target === A.id && x.detail.results[0].change));
  // a hand-off carried out elsewhere: marked done with a note
  assert.equal((await w.api.call('POST', '/api/soc/soc/fixes/' + E.id + '/run', { role: 'operator', user: 'nora.syn' })).status, 409, 'a hand-off is not run here');
  assert.equal((await w.api.call('POST', '/api/soc/soc/fixes/' + E.id + '/done', { role: 'operator', user: 'nora.syn', body: {} })).status, 400, 'a note is required');
  r = await w.api.call('POST', '/api/soc/soc/fixes/' + E.id + '/done', { role: 'operator', user: 'nora.syn', body: { note: 'contained in Falcon (synthetic)' } });
  assert.equal(r.status, 200); assert.equal(r.body.execution.status, 'done'); assert.match(r.body.execution.how, /contained in Falcon/);
  require('node:fs').rmSync(w.dir, { recursive: true, force: true });
});

test('fixes: a FortiGate change that fails is recorded as failed, not done', async () => {
  const w = world({ runStatus: 'failed' }); const A = w.apr();
  await w.api.call('PUT', '/api/soc/soc/fixes/settings', { role: 'admin', user: 'syed.syn', body: { block_list: 'soc-block' } });
  const r = await w.api.call('POST', '/api/soc/soc/fixes/' + A.id + '/run', { role: 'operator', user: 'nora.syn' });
  assert.equal(r.body.execution.status, 'failed'); assert.ok(w.cases.get(w.c.id).timeline.some((t) => /FAILED/.test(JSON.stringify(t))));
  require('node:fs').rmSync(w.dir, { recursive: true, force: true });
});
