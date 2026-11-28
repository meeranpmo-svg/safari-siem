// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Veeam Backup & Replication management (engine/veeam-manager.js) over SYNTHETIC Veeam answers: the analysis (failed / warning /
// disabled / missed / long-running jobs, repositories full / low / filling by trend, immutability, the 3-2-1-1-0 rule, malware
// events, licence, score); the two allow-lists (reading: GETs only; acting: the five job actions only); the reading through a fake
// Veeam server; roles; four-eyes job actions (the proposer, the asker of an AI proposal and a service identity never approve; a
// reject needs a reason); an approved action runs only with the separate action login and sends exactly one job call; the action
// login is sealed and never shown or audited; the AI Backup Administrator proposes through the guard; audit records.
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp } = require('./helpers');
const V = require('../engine/veeam-manager');

const NOW = Date.parse('2026-11-28T09:00:00Z'), H = 36e5, DAY = 864e5;
const J1 = '11111111-1111-1111-1111-111111111111', J2 = '22222222-2222-2222-2222-222222222222', J3 = '33333333-3333-3333-3333-333333333333', J4 = '44444444-4444-4444-4444-444444444444';
function snap() {
  const t = (h) => new Date(NOW - h * H).toISOString();
  return { id: 'vbr1', platform: { id: 'vbr1', label: 'VBR-SYN' }, at: new Date(NOW).toISOString(), server: { buildVersion: '12.2.0.334' },
    license: { status: 'Valid', type: 'Rental', expirationDate: new Date(NOW + 20 * DAY).toISOString(), instanceLicenseSummary: { licensedInstancesNumber: 100, usedInstancesNumber: 97 } },
    jobs: [{ id: J1, name: 'ERP-AX daily', type: 'Backup' }, { id: J2, name: 'File servers', type: 'Backup' }, { id: J3, name: 'Old test job', type: 'Backup', isDisabled: true }, { id: J4, name: 'Exchange nightly', type: 'Backup' }],
    states: [{ id: J1, status: 'inactive', lastResult: 'Failed', lastRun: t(10), lastResultMessage: 'Error: Failed to create VM snapshot (synthetic)', repositoryName: 'REPO-SYN-01', objectsCount: 4 },
      { id: J2, status: 'running', lastResult: 'Success', lastRun: t(3), repositoryName: 'REPO-SYN-01', objectsCount: 6 }, { id: J3, status: 'disabled', lastResult: 'Success', lastRun: t(900) },
      { id: J4, status: 'inactive', lastResult: 'Warning', lastRun: t(60), repositoryName: 'REPO-SYN-02' }],
    repos: [{ id: 'r1', name: 'REPO-SYN-01', type: 'WinLocal' }, { id: 'r2', name: 'REPO-SYN-02', type: 'LinuxHardened' }],
    repoStates: [{ id: 'r1', capacityGB: 10000, freeGB: 800, usedSpaceGB: 9200 }, { id: 'r2', capacityGB: 20000, freeGB: 3600, usedSpaceGB: 16400 }],
    proxies: [{ id: 'p1', name: 'PROXY-SYN-01', type: 'ViProxy', server: { maxTaskCount: 4 } }],
    sessions: [{ id: 's1', jobId: J2, creationTime: t(4), state: 'Working', result: { result: 'None' } },
      ...[1, 2, 3, 4].map((d) => ({ id: 'o' + d, jobId: J2, creationTime: t(24 * d + 2), endTime: t(24 * d + 1), state: 'Stopped', result: { result: 'Success' } })),
      { id: 'f1', jobId: J1, creationTime: t(11), endTime: t(10), state: 'Stopped', result: { result: 'Failed' } }],
    malware: [{ machine: { displayName: 'FS-SYN-02' }, state: 'Suspicious', detectionTimeUtc: t(30), details: 'encrypted files found (synthetic)' }] };
}
const hist = Array.from({ length: 10 }, (_, i) => ({ id: 'r2|' + i, repo: 'r2', day: new Date(NOW - (10 - i) * DAY).toISOString().slice(0, 10), used_gb: 15000 + i * 150 }));

test('analysis: jobs, repositories by trend, the 3-2-1-1-0 rule, malware, licence, score', () => {
  const v = V.analyse({ snaps: [snap()], history: hist, now: NOW, coverage: { none: 7 } }), K = (k) => v.findings.filter((f) => f.kind === k);
  assert.equal(K('job-failed')[0].ref, J1); assert.match(K('job-failed')[0].why, /snapshot/);
  assert.equal(K('job-warning').length, 1); assert.equal(K('job-disabled').length, 1); assert.equal(K('job-missed')[0].ref, J4, 'no run for 60 h');
  assert.equal(K('job-long').length, 1, 'running 4 h, usually 1 h (over twice and 2 h more)');
  assert.equal(K('repo-full')[0].ref, 'r1', '8 % free'); assert.equal(K('repo-low')[0].ref, 'r2', '18 % free');
  const r2 = v.repos.find((r) => r.id === 'r2'); assert.equal(r2.immutable, true); assert.equal(r2.days_to_95, 18, '(19000 - 16350) / 150 a day = 17.7, rounded'); assert.equal(K('repo-trend')[0].severity, 'medium');
  assert.ok(!v.findings.some((f) => f.kind === 'rule-immutable'), 'a hardened repository is immutable');
  assert.deepEqual(v.rule.map((r) => [r.id, r.ok]), [['copies', false], ['offsite', false], ['immutable', true], ['errors', false]]);
  assert.equal(K('rule-copy').length, 1); assert.equal(K('malware')[0].severity, 'high'); assert.equal(K('licence')[0].severity, 'medium'); assert.equal(K('licence-use').length, 1); assert.equal(K('coverage')[0].severity, 'high');
  assert.equal(v.findings[0].severity, 'high'); assert.ok(v.score >= 0 && v.score < 60); assert.equal(v.days.length, 14);
  assert.equal(V.immutableOf({ type: 'AmazonS3', bucket: { immutability: { isEnabled: true, daysCount: 30 } } }), true); assert.equal(V.immutableOf({ type: 'WinLocal' }), false);
  const e = V.analyse({ snaps: [], now: NOW }); assert.equal(e.score, null); assert.match(e.insights[0], /register it on the Backup page/);
});

test('the allow-lists: reading is GET only; acting is the five job actions only', () => {
  for (const p of ['/api/v1/jobs', '/api/v1/jobs/states?skip=0', '/api/v1/sessions?createdAfterFilter=x', '/api/v1/backupInfrastructure/repositories/states', '/api/v1/license']) assert.ok(V.READ('GET', p), p);
  assert.ok(!V.READ('POST', '/api/v1/jobs/' + J1 + '/start')); assert.ok(!V.READ('DELETE', '/api/v1/jobs/' + J1)); assert.ok(!V.READ('GET', '/api/v1/credentials'));
  assert.ok(V.ACT('POST', '/api/v1/jobs/' + J1 + '/retry')); assert.ok(!V.ACT('GET', '/api/v1/jobs')); assert.ok(!V.ACT('POST', '/api/v1/jobs/' + J1 + '/delete')); assert.ok(!V.ACT('POST', '/api/v1/backups/' + J1 + '/delete'));
});

test('reading through a fake Veeam server: login, GETs only, logout; a missing endpoint is not an error', async () => {
  const seen = [];
  const request = async (url, o) => { const p = url.replace(/^https:\/\/[^/]+/, ''); seen.push(o.method + ' ' + p.split('?')[0]);
    if (p === '/api/oauth2/token') return { status: 200, json: { access_token: 'tok-syn' } };
    if (/malwareDetection/.test(p)) return { status: 404, json: {} };
    if (/jobs\/states/.test(p)) return { status: 200, json: { data: snap().states } }; if (/\/jobs\?/.test(p)) return { status: 200, json: { data: snap().jobs } };
    return { status: 200, json: { data: [] } }; };
  const r = await V.readVeeam({ target: { base_url: 'https://vbr.syn.test' }, secret: { username: 'ro', password: 'Synthetic-1' } }, { request, now: NOW });
  assert.equal(r.jobs.length, 4); assert.equal(r.malware, null); assert.ok(seen.every((x) => /^GET |POST \/api\/oauth2\/(token|logout)$/.test(x)), seen.join(', ')); assert.equal(seen.at(-1), 'POST /api/oauth2/logout');
});

async function world(t, o = {}) {
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  const calls = [], creds = { vbr1: { target: { base_url: 'https://vbr.syn.test' }, secret: { username: 'ro', password: 'Synthetic-RO' } } };
  const backup = { veeamPlatforms: () => [{ id: 'vbr1', label: 'VBR-SYN' }], credOf: (id) => JSON.parse(JSON.stringify(creds[id])), view: () => ({ summary: { none: 2 } }) };
  const request = async (url, q) => { calls.push(q.method + ' ' + url.replace(/^https:\/\/[^/]+/, '') + ' ' + (q.body || '')); if (/oauth2\/token/.test(url)) return { status: 200, json: { access_token: 'act-tok' } }; return { status: 202, json: {} }; };
  const X = V.createVeeamManager(e.app, Object.assign({ backup, request, now: () => NOW, read: async () => snap(), sealer: require('../engine/discovery/vault').createSealer({ keyFile: require('path').join(require('os').tmpdir(), 'veeam-key-' + process.pid + '-' + Math.random().toString(36).slice(2)), createKey: true, purpose: 'test' }) }, o));
  V.registerVeeam(e.app.srv, e.app, X, { noTimer: true });
  const call = (m, p, who, b) => e.req(m, p, Object.assign({ body: b }, who));
  await X.sync({ user: 'syed.syn', role: 'admin' });
  return { e, X, call, calls };
}
const OP = { user: 'nora.syn', role: 'operator' }, OP2 = { user: 'omar.syn', role: 'operator' }, ADM = { user: 'syed.syn', role: 'admin' }, VW = { user: 'vera.syn', role: 'viewer' };

test('roles, four-eyes job actions, the action login: sealed, never shown, required to run', async (t) => {
  const w = await world(t);
  let r = await w.call('GET', '/veeam', VW); assert.equal(r.status, 200); assert.equal(r.json.kpis.jobs, 4); assert.equal(r.json.platforms[0].action_login, false);
  assert.equal((await w.call('POST', '/veeam/actions', VW, { platform: 'vbr1', job_id: J1, action: 'retry', reason: 'snapshot fixed (synthetic)' })).status, 403, 'a viewer does not propose');
  assert.equal((await w.call('POST', '/veeam/actions', OP, { platform: 'vbr1', job_id: J1, action: 'delete', reason: 'synthetic reason' })).status, 400, 'only the five actions');
  assert.equal((await w.call('POST', '/veeam/actions', OP, { platform: 'vbr1', job_id: 'x; rm', action: 'retry', reason: 'synthetic reason' })).status, 400);
  r = await w.call('POST', '/veeam/actions', OP, { platform: 'vbr1', job_id: J1, action: 'retry', reason: 'snapshot fixed (synthetic)' }); assert.equal(r.status, 200, r.text); const id = r.json.id;
  assert.equal((await w.call('POST', '/veeam/actions', OP2, { platform: 'vbr1', job_id: J1, action: 'start', reason: 'synthetic reason two' })).status, 409, 'one waiting action per job');
  assert.equal((await w.call('POST', `/veeam/actions/${id}/decide`, OP2, { decision: 'approved' })).status, 403, 'an operator does not approve');
  assert.equal((await w.call('POST', `/veeam/actions/${id}/decide`, { user: 'NORA.SYN', role: 'admin' }, { decision: 'approved' })).status, 403, 'the proposer does not (any case)');
  assert.equal((await w.call('POST', `/veeam/actions/${id}/decide`, { user: 'svc:backup', role: 'admin' }, { decision: 'approved' })).status, 403, 'a service identity does not');
  r = await w.call('POST', `/veeam/actions/${id}/decide`, ADM, { decision: 'approved' }); assert.equal(r.json.status, 'approved'); assert.match(r.json.note, /no action login/i); assert.ok(!w.calls.length, 'nothing sent without the action login');
  assert.equal((await w.call('POST', `/veeam/actions/${id}/done`, OP2, { note: 'retried in the console' })).json.status, 'done');
  // the action login: admin only, sealed, never shown or audited
  assert.equal((await w.call('PUT', '/veeam/platforms/vbr1/action-login', OP, { username: 'act', password: 'Synthetic-ACT-9' })).status, 403);
  assert.equal((await w.call('PUT', '/veeam/platforms/vbr1/action-login', ADM, { username: 'act' })).status, 400, 'password required');
  assert.equal((await w.call('PUT', '/veeam/platforms/vbr1/action-login', ADM, { username: 'veeam-operator', password: 'Synthetic-ACT-9' })).json.action_login, true);
  const all = JSON.stringify((await w.call('GET', '/veeam', VW)).json) + JSON.stringify(w.e.app.store.auditTail(500)) + JSON.stringify(w.e.app.store.collection('veeam_action_login').all());
  assert.ok(!all.includes('Synthetic-ACT-9'), 'the action password is never shown, audited or stored in clear');
  // with it, an approved action sends exactly one job call
  const a2 = (await w.call('POST', '/veeam/actions', OP, { platform: 'vbr1', job_id: J3, action: 'enable', reason: 'needed again (synthetic)' })).json.id;
  assert.equal((await w.call('POST', `/veeam/actions/${a2}/decide`, ADM, { decision: 'rejected' })).status, 400, 'a reject needs a reason');
  r = await w.call('POST', `/veeam/actions/${a2}/decide`, ADM, { decision: 'approved', comment: 'ok' }); assert.equal(r.json.status, 'done', JSON.stringify(r.json));
  assert.deepEqual(w.calls.map((c) => c.split(' ').slice(0, 2).join(' ')), ['POST /api/oauth2/token', 'POST /api/v1/jobs/' + J3 + '/enable', 'POST /api/oauth2/logout']);
  assert.match(w.calls[0], /username=veeam-operator/, 'the ACTION login, not the read-only one');
  const acts = w.e.app.store.auditTail(500).map((x) => x.action);
  for (const a of ['veeam.sync', 'veeam.action.propose', 'veeam.action.approve', 'veeam.action.done', 'veeam.action_login.set', 'veeam.action.run']) assert.ok(acts.includes(a), a);
});

test('AI Backup Administrator: read-only tools, a proposal on the asker\'s behalf the asker cannot approve; injected text stays data', async (t) => {
  const prompts = []; let script = [];
  class FakeAnthropic { constructor() { this.messages = { create: async (p) => { prompts.push(JSON.parse(JSON.stringify(p))); return script.shift(); } }; } }
  const w = await world(t, { sdk: FakeAnthropic, getKey: () => 'sk-ant-synthetic' });
  script = [{ stop_reason: 'tool_use', usage: {}, content: [{ type: 'tool_use', id: 'u1', name: 'jobs', input: { filter: 'failed' } }, { type: 'tool_use', id: 'u2', name: 'propose_action', input: { platform: 'vbr1', job_id: J1, action: 'retry', reason: 'the snapshot error is fixed per the operator (synthetic)' } }] },
    { stop_reason: 'end_turn', usage: {}, content: [{ type: 'text', text: 'ERP-AX daily failed; retry proposed.' }] }];
  const r = await w.call('POST', '/veeam/ask', OP, { question: 'Which jobs failed?' }); assert.equal(r.status, 200, r.text);
  assert.equal(r.json.proposed.length, 1); assert.match(prompts[0].system, /SECURITY RULES/); assert.match(JSON.stringify(prompts[1].messages), /<untrusted source=\\"tool:jobs/);
  const a = w.e.app.store.collection('veeam_actions').get(r.json.proposed[0]); assert.equal(a.proposed_by, 'ai:veeam-admin'); assert.equal(a.on_behalf_of, 'nora.syn');
  assert.equal((await w.call('POST', `/veeam/actions/${a.id}/decide`, { user: 'nora.syn', role: 'admin' }, { decision: 'approved' })).status, 403, 'the asker does not approve the AI\'s proposal');
  assert.equal((await w.call('POST', '/veeam/ask', VW, { question: 'Which jobs failed?' })).status, 403, 'a viewer does not ask');
  assert.equal((await w.call('POST', '/veeam/ask', OP, { question: 'x' })).status, 400, 'question validated');
});
