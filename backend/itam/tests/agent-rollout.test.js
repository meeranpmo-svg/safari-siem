// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Agent rollout for Windows administrators (engine/agent-rollout.js + deployment keys in engine/agentgw.js) over SYNTHETIC assets:
// which Windows computers have no agent / a silent one / a connected one (Linux, printers, retired assets left out); a deployment key
// enrols ONLY the computers it names (short name, any case, FQDN accepted), each once, and is used up when all have enrolled; it
// expires; it can be revoked; the one-time keys still work as before; roles (viewer and operator refused a key, a service identity
// refused), validation errors, the audit record (no key in it), the key never stored or listed in clear.
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp } = require('./helpers');
const R = require('../engine/agent-rollout');

const ADM = { user: 'syed.syn', role: 'admin' }, OP = { user: 'nora.syn', role: 'operator' }, VW = { user: 'vera.syn', role: 'viewer' };
async function world(t, cfg) {
  const h = await startApp({ noAi: true, config: cfg }); t.after(() => h.close());
  R.registerAgentRollout(h.app.srv, h.app, R.createAgentRollout(h.app));
  const A = h.app.store.collection('assets');
  [['a1', 'HQ-FS-01', 'server', 'Windows Server 2022'], ['a2', 'HQ-SQL-01', 'vm', 'Windows Server 2019'], ['a3', 'HQ-PC-007', 'workstation', 'Windows 11'], ['a4', 'NEW-SRV-09', 'server', null],
    ['a5', 'LNX-WEB-01', 'server', 'Ubuntu 22.04'], ['a6', 'PRN-01', 'printer', null], ['a7', 'OLD-PC-01', 'workstation', 'Windows 10']].forEach(([id, name, type, os]) =>
    A.put({ id, name, hostname: name.toLowerCase() + '.corp.syn', type, os, status: id === 'a7' ? 'retired' : 'in_use', site: 'HQ (synthetic)' }));
  const enrol = (token, hostname) => h.req('POST', '/agent/enrol', { user: '', role: '', body: { token, hostname, platform: 'windows' } });
  return { h, enrol };
}

test('rollout view: Windows computers with their agent state; Linux, printers and retired assets left out', async (t) => {
  const { h, enrol } = await world(t);
  const tok = (await h.req('POST', '/settings/agent-tokens', { body: { note: 'one' }, ...ADM })).json.token;
  assert.equal((await enrol(tok, 'HQ-FS-01')).status, 200);
  assert.equal((await h.req('GET', '/agents/rollout', VW)).status, 403, 'a viewer does not see the rollout');
  const r = await h.req('GET', '/agents/rollout', OP); assert.equal(r.status, 200, r.text);
  assert.deepEqual(r.json.computers.map((c) => [c.host, c.state]), [['HQ-PC-007', 'none'], ['HQ-SQL-01', 'none'], ['NEW-SRV-09', 'none'], ['HQ-FS-01', 'connected']]);
  assert.equal(r.json.kpis.windows, 4); assert.equal(r.json.kpis.connected, 1); assert.equal(r.json.kpis.none, 3); assert.equal(r.json.kpis.servers, 3);
  assert.equal(r.json.computers.find((c) => c.host === 'NEW-SRV-09').os_unknown, true, 'operating system not known yet: offered, marked');
});

test('a deployment key enrols only the computers it names, each once; used up when all enrolled; audited without the key', async (t) => {
  const { h, enrol } = await world(t);
  assert.equal((await h.req('POST', '/agents/rollout/key', { ...OP, body: { hosts: ['HQ-SQL-01'] } })).status, 403, 'an operator does not create keys');
  assert.equal((await h.req('POST', '/agents/rollout/key', { user: 'svc:deploy', role: 'admin', body: { hosts: ['HQ-SQL-01'] } })).status, 403, 'a service identity does not');
  for (const b of [{}, { hosts: [] }, { hosts: ['bad name!'] }, { hosts: ['HQ-SQL-01'], hours: 169 }, { hosts: ['x'.repeat(300)] }, { hosts: Array.from({ length: 501 }, (_, i) => 'PC-' + i) }])
    assert.equal((await h.req('POST', '/agents/rollout/key', { ...ADM, body: b })).status, 400, JSON.stringify(b).slice(0, 60));
  const k = await h.req('POST', '/agents/rollout/key', { ...ADM, body: { hosts: ['hq-sql-01.corp.syn', 'HQ-PC-007', 'HQ-PC-007'], hours: 48, site: 'HQ (synthetic)', extra: 'dropped' } });
  assert.equal(k.status, 200, k.text); assert.deepEqual(k.json.hosts, ['HQ-SQL-01', 'HQ-PC-007']); assert.equal(k.json.kind, 'deployment');
  assert.ok(Date.parse(k.json.expires_at) - Date.now() > 47 * 36e5);
  const tok = k.json.token;
  let e = await enrol(tok, 'HQ-FS-01'); assert.equal(e.status, 401); assert.equal(e.json.code, 'enrol_not_listed', 'a computer not on the list is refused');
  e = await enrol(tok, 'hq-sql-01'); assert.equal(e.status, 200, 'any case'); assert.ok(e.json.agent_key);
  e = await enrol(tok, 'HQ-SQL-01'); assert.equal(e.status, 401); assert.equal(e.json.code, 'enrol_used', 'each computer once');
  let list = (await h.req('GET', '/agents/rollout', OP)).json.deployments; assert.equal(list[0].hosts, 2); assert.equal(list[0].enrolled, 1); assert.equal(list[0].used_at, null);
  e = await enrol(tok, 'HQ-PC-007'); assert.equal(e.status, 200);
  list = (await h.req('GET', '/agents/rollout', OP)).json.deployments; assert.equal(list[0].enrolled, 2); assert.ok(list[0].used_at, 'used up when every computer enrolled');
  e = await enrol(tok, 'NEW-SRV-09'); assert.equal(e.status, 401);
  const view = (await h.req('GET', '/agents/rollout', OP)).json; assert.equal(view.computers.find((c) => c.host === 'HQ-SQL-01').state, 'connected');
  const all = JSON.stringify(h.app.store.auditTail(500)) + JSON.stringify(view) + JSON.stringify(h.app.store.collection('enrol_tokens').all()) + JSON.stringify((await h.req('GET', '/settings/agent-tokens', ADM)).json);
  assert.ok(!all.includes(tok), 'the key is never stored, listed or audited in clear');
  const iss = h.app.store.auditTail(500).find((a) => a.action === 'agent.token.issue'); assert.equal(iss.by, 'syed.syn'); assert.equal(iss.detail.deployment_hosts, 2);
  assert.ok(h.app.store.auditTail(500).filter((a) => a.action === 'agent.enrol').length === 2);
});

test('a deployment key expires and can be revoked; one-time keys are unchanged', async (t) => {
  const { h, enrol } = await world(t);
  const k = (await h.req('POST', '/agents/rollout/key', { ...ADM, body: { hosts: ['HQ-SQL-01', 'HQ-PC-007'], hours: 1 } })).json;
  h.app.store.collection('enrol_tokens').all().forEach((x) => { if (x.kind === 'deployment') h.app.store.collection('enrol_tokens').patch(x.id, (o) => { o.expires_at = new Date(Date.now() - 1000).toISOString(); return o; }); });
  let e = await enrol(k.token, 'HQ-SQL-01'); assert.equal(e.status, 401); assert.equal(e.json.code, 'enrol_expired');
  const k2 = (await h.req('POST', '/agents/rollout/key', { ...ADM, body: { hosts: ['HQ-SQL-01'] } })).json;
  assert.equal((await h.req('POST', '/settings/agent-tokens/' + k2.token.slice(0, 8) + '/revoke', ADM)).status, 200);
  e = await enrol(k2.token, 'HQ-SQL-01'); assert.equal(e.status, 401); assert.equal(e.json.code, 'enrol_bad_token', 'revoked');
  assert.equal((await h.req('POST', '/settings/agent-tokens', { ...ADM, body: { hours: 5 } })).status, 400, 'hours only with hosts');
  const one = (await h.req('POST', '/settings/agent-tokens', { ...ADM, body: { note: 'one' } })).json; assert.equal(one.kind, 'one-time');
  assert.equal((await enrol(one.token, 'ANY-PC')).status, 200, 'a one-time key enrols any computer once'); assert.equal((await enrol(one.token, 'OTHER-PC')).status, 401);
});
