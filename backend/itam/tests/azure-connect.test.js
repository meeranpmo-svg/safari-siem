// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// The "Connect Azure" assistant (engine/azure-connect.js through engine/azure-cloud.js) against a fake Azure and a fake egress probe,
// SYNTHETIC tenant: step 1 confirmed by a person, step 2 GUID validation (400 naming the field, the Secret ID refused), sealed in the
// vault and chosen as the read credential, admin only (operator, viewer, AI refused); egress results mapped (timeout / refused / DNS /
// TLS inspected) naming the platform server and the two hosts and pointing at FortiGate Administration; AADSTS codes mapped without
// echoing the secret; the subscription / Reader check against fake ARM / Resource Graph answers (and the credential's own list);
// optional data checks; the separate action app; the first read with its checklist; progress stored per connection, resumable, audited.
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp } = require('./helpers');
const { fakeAzure, SUB, SUB2, TEN, APP, APP2 } = require('./azure-fake');
const AC = require('../engine/azure-connect');

const ADM = { user: 'admin.syn', role: 'admin' }, OP = { user: 'op.syn', role: 'operator' }, VIEW = { user: 'vera.syn', role: 'viewer' }, BOT = { user: 'ai:engineer', role: 'admin' };
const SECRET = 'Synthetic-Read-1~abcDEF.ghi_JKL';

async function setup(t, o = {}) {
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  const calls = [], probes = [], logs = [], P = { code: o.egress || 'open' };
  const az = fakeAzure(calls, o);
  require('../engine/duty').registerDuty(e.app.srv, e.app, { noTimer: true, azureRequest: (u, q) => az(u, q), azureEgress: async (host, port) => { probes.push(host + ':' + port); return typeof P.code === 'function' ? P.code(host) : { code: P.code, ms: 12, detail: P.code === 'tls' ? 'SELF_SIGNED_CERT_IN_CHAIN' : '' }; } });
  for (const k of ['info', 'warn', 'error', 'every']) { const f = e.app.log[k]; e.app.log[k] = function (...a) { logs.push(JSON.stringify(a)); return f && f.apply(this, a); }; }
  const call = (m, p, b, who) => e.req(m, p, Object.assign(b !== undefined ? { body: b } : {}, who));
  return { e, call, calls, probes, logs, P };
}
const creds = (over) => Object.assign({ tenant_id: TEN, client_id: APP, client_secret: SECRET, subscriptions: [SUB] }, over || {});

test('connect azure: steps 1-2 - a person confirms the app registration; the credential is validated, sealed, admin only', async (t) => {
  const { e, call } = await setup(t);
  let v = (await call('GET', '/azure-cloud/connect', undefined, OP)).json;
  assert.deepEqual(v.steps.map((s) => s.key), ['app', 'credentials', 'egress', 'signin', 'subscriptions', 'data', 'action', 'first_read']);
  assert.equal(v.current, 'app'); assert.equal(v.connected, false);
  assert.match(v.guide.app.portal.join(' | '), /App registrations → \+ New registration/); assert.ok(v.guide.app.cli.some((x) => /az ad sp create-for-rbac --name zyb-azure-read --role Reader --scopes \/subscriptions\/<subscription-id>/.test(x)));
  assert.match(v.guide.who_runs, /never signs in to Azure as you/); assert.match(v.guide.secret_rule, /shown ONCE/); assert.match(v.guide.app.portal.join(' '), /VALUE column/);
  const vv = (await call('GET', '/azure-cloud/connect', undefined, VIEW)).json; assert.equal(vv.guide, undefined, 'a viewer: step states only'); assert.equal(vv.steps[0].detail, undefined);
  // step 1: confirmed by a person, admin
  assert.equal((await call('POST', '/azure-cloud/connect/step', { step: 'app', state: 'done' }, OP)).status, 403);
  assert.equal((await call('POST', '/azure-cloud/connect/step', { step: 'app', state: 'done' }, BOT)).status, 403, 'never an AI identity');
  let r = await call('POST', '/azure-cloud/connect/step', { step: 'app', state: 'skipped' }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^state/);
  r = await call('POST', '/azure-cloud/connect/step', { step: 'signin', state: 'done' }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^step/);
  r = await call('POST', '/azure-cloud/connect/step', { step: 'app', state: 'done' }, ADM); assert.equal(r.status, 200, r.text); assert.equal(r.json.current, 'credentials', 'resumes at the next step');
  // step 2: validation - 400 naming the field
  for (const [b, re] of [[creds({ tenant_id: 'not-a-guid' }), /^tenant_id: the Directory \(tenant\) ID/], [creds({ client_id: '1234' }), /^client_id: the Application \(client\) ID/], [creds({ client_id: TEN }), /^client_id: this is the tenant ID/],
    [creds({ client_secret: '66666666-6666-4666-8666-666666666666' }), /^client_secret: this is the secret's ID/], [creds({ client_secret: 'two words here' }), /^client_secret: the secret contains a space/],
    [creds({ subscriptions: ['nope'] }), /^subscriptions\[0\]: a subscription ID/], [creds({ tenant_id: undefined }), /^tenant_id is required/], [creds({ client_secret: undefined }), /^client_secret is required/]]) {
    r = await call('POST', '/azure-cloud/connect/credentials', b, ADM); assert.equal(r.status, 400, JSON.stringify(b)); assert.match(r.json.error, re); assert.ok(!r.text.includes(SECRET));
  }
  assert.equal((await call('POST', '/azure-cloud/connect/credentials', creds(), OP)).status, 403, 'an operator does not enter credentials');
  assert.equal((await call('POST', '/azure-cloud/connect/credentials', creds(), VIEW)).status, 403);
  assert.equal((await call('POST', '/azure-cloud/connect/credentials', creds(), BOT)).status, 403, 'never an AI identity');
  r = await call('POST', '/azure-cloud/connect/credentials', creds({ extra: 'dropped' }), ADM); assert.equal(r.status, 200, r.text);
  assert.ok(!r.text.includes(SECRET), 'the secret never comes back'); assert.equal(r.json.current, 'egress'); assert.equal(r.json.steps[0].state, 'pass', 'step 1 carried over from the draft');
  const cid = r.json.connection.credential_id; assert.match(cid, /^cr_[0-9a-f]{12}$/); assert.equal(r.json.connection.tenant_id, TEN);
  const V = e.app.discovery.vault, c = V.open(cid); assert.equal(c.kind, 'azure'); assert.equal(c.secret.client_secret, SECRET, 'sealed in the vault'); c.release();
  assert.equal((await call('GET', '/azure-cloud', undefined, ADM)).json.settings.credential_id, cid, 'chosen as the read credential');
  // a new tenant / client never reuses the stored secret
  r = await call('POST', '/azure-cloud/connect/credentials', { tenant_id: TEN, client_id: APP2 }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^client_secret: required when the tenant ID or client ID changes/);
  r = await call('POST', '/azure-cloud/connect/credentials', { tenant_id: TEN, client_id: APP, subscriptions: [SUB, SUB2] }, ADM); assert.equal(r.status, 200, 'same app: the list changes, the secret is kept');
  assert.equal(r.json.connection.credential_id, cid); assert.deepEqual(r.json.connection.subscriptions, [SUB, SUB2]);
  const au = e.app.store.auditTail(200), cr = au.filter((x) => x.action === 'azure.connect.credentials');
  assert.equal(cr.length, 2); assert.equal(cr[0].by, 'admin.syn'); assert.equal(cr[0].role, 'admin'); assert.ok(au.some((x) => x.action === 'azure.connect.step' && x.target === 'app'));
  assert.ok(!JSON.stringify(au).includes(SECRET), 'no secret in the audit trail');
});

test('connect azure: step 3 egress - each failure mapped to a fix naming the platform server, the two hosts and FortiGate Administration', async (t) => {
  const { e, call, probes, P } = await setup(t, { egress: 'timeout' });
  let r = await call('POST', '/azure-cloud/connect/check', { step: 'egress' }, VIEW); assert.equal(r.status, 403, 'a viewer runs no check');
  r = await call('POST', '/azure-cloud/connect/check', { step: 'bogus' }, OP); assert.equal(r.status, 400); assert.match(r.json.error, /^step must be one of/);
  r = await call('POST', '/azure-cloud/connect/check', { step: 'egress' }, OP); assert.equal(r.status, 200, r.text);
  const x = r.json.result; assert.equal(x.state, 'fail'); assert.deepEqual(probes, ['login.microsoftonline.com:443', 'management.azure.com:443']);
  assert.match(x.hosts[0].detail, /timed out/); assert.match(x.fix, /10\.0\.1\.49/); assert.match(x.fix, /login\.microsoftonline\.com and management\.azure\.com/); assert.match(x.fix, /FortiGate Administration/); assert.match(x.fix, /four-eyes/);
  assert.deepEqual(x.link, { page: 'fortigate-admin.html', label: 'FortiGate Administration' });
  for (const [code, re] of [['refused', /refused the connection/], ['dns', /cannot resolve/], ['tls', /does not trust/], ['reset', /reset during the TLS handshake/], ['unreachable', /unreachable/]]) {
    P.code = code; r = await call('POST', '/azure-cloud/connect/check', { step: 'egress' }, OP); assert.match(r.json.result.hosts[1].detail, re, code); assert.ok(r.json.result.fix, code); }
  P.code = 'tls'; r = await call('POST', '/azure-cloud/connect/check', { step: 'egress' }, OP); assert.match(r.json.result.fix, /SSL deep inspection/); assert.match(r.json.result.fix, /never switches certificate checks off/);
  P.code = (h) => ({ code: h === 'management.azure.com' ? 'timeout' : 'open', ms: 5 });
  r = await call('POST', '/azure-cloud/connect/check', { step: 'egress' }, OP); assert.equal(r.json.result.state, 'fail'); assert.equal(r.json.result.hosts[0].state, 'pass'); assert.equal(r.json.result.hosts[1].code, 'timeout');
  P.code = 'open'; r = await call('POST', '/azure-cloud/connect/check', { step: 'egress' }, OP); assert.equal(r.json.result.state, 'pass'); assert.equal(r.json.view.steps.find((s) => s.key === 'egress').state, 'pass');
  assert.ok(e.app.store.auditTail(50).filter((a) => a.action === 'azure.connect.egress').length >= 8);
  // the pure mapping
  assert.equal(AC.egressText('management.azure.com', { code: 'open', ms: 30 }).state, 'pass');
  assert.match(AC.egressText('login.microsoftonline.com', { code: 'timeout' }).fix, /Policy & Objects plan/);
});

test('connect azure: step 4 sign-in - AADSTS codes mapped to plain fixes; the secret is never echoed', async (t) => {
  const cases = [[90002, 'tenant', /Directory \(tenant\) ID/], [700016, 'client', /Application \(client\) ID/], [7000215, 'secret', /"Secret ID" was copied instead of the secret's VALUE/], [7000222, 'secret-expired', /\+ New client secret/],
    [7000112, 'disabled', /Enabled for users to sign-in/], [53003, 'conditional-access', /Conditional Access/]];
  for (const [code, kind, fix] of cases) {
    const { e, call, logs } = await setup(t, { aadsts: code, echoSecret: true });
    await call('POST', '/azure-cloud/connect/step', { step: 'app', state: 'done' }, ADM); await call('POST', '/azure-cloud/connect/credentials', creds(), ADM);
    await call('POST', '/azure-cloud/connect/check', { step: 'egress' }, OP);
    const r = await call('POST', '/azure-cloud/connect/check', { step: 'signin' }, OP); assert.equal(r.status, 200, r.text);
    const x = r.json.result; assert.equal(x.state, 'fail'); assert.equal(x.code, 'AADSTS' + code); assert.equal(x.kind, kind); assert.match(x.fix, fix, String(code));
    assert.ok(!r.text.includes(SECRET), 'the secret is not in the answer (' + code + ')'); assert.ok(!/Trace ID/.test(x.microsoft || ''));
    assert.ok(!JSON.stringify(e.app.store.auditTail(50)).includes(SECRET) && !logs.join('').includes(SECRET), 'nor in the audit or the log');
    const s = (await call('GET', '/azure-cloud/connect', undefined, OP)).json; assert.equal(s.current, 'signin', 'resumes at the failing step'); assert.ok(!JSON.stringify(s).includes(SECRET));
  }
  // the code is taken from the description when error_codes is missing
  assert.equal(AC.aadCode({ json: { error_description: 'AADSTS700016: Application with identifier x was not found' } }), '700016');
  const sx = AC.signinText({ status: 401, json: { error_description: 'AADSTS7000215: bad secret ' + SECRET } }, 9, SECRET); assert.ok(!JSON.stringify(sx).includes(SECRET)); assert.equal(sx.kind, 'secret');
  const { call } = await setup(t);
  await call('POST', '/azure-cloud/connect/credentials', creds({ client_secret: 'Synthetic-Read-1' }), ADM);
  const ok = (await call('POST', '/azure-cloud/connect/check', { step: 'signin' }, OP)).json.result; assert.equal(ok.state, 'pass'); assert.match(ok.detail, /Signed in/);
});

test('connect azure: step 5 subscriptions and Reader against fake ARM / Resource Graph; the credential\'s list compared', async (t) => {
  const { e, call, calls } = await setup(t, { visible: [{ id: SUB, name: 'Production (synthetic)' }, { id: SUB2, name: 'Dev (synthetic)' }], readerSubs: [SUB] });
  assert.equal((await call('POST', '/azure-cloud/connect/check', { step: 'subscriptions' }, OP)).status, 409, 'step 2 first');
  await call('POST', '/azure-cloud/connect/credentials', creds({ client_secret: 'Synthetic-Read-1', subscriptions: [] }), ADM);
  let r = await call('POST', '/azure-cloud/connect/check', { step: 'subscriptions' }, OP); assert.equal(r.status, 200, r.text);
  let x = r.json.result; assert.equal(x.state, 'warn'); assert.equal(x.read, 1); assert.equal(x.missing, 1);
  const dev = x.subs.find((s) => s.id === SUB2); assert.equal(dev.reader, 'no'); assert.match(dev.fix.portal.join(' → '), /Subscriptions → Dev \(synthetic\) → Access control \(IAM\)/); assert.match(dev.fix.portal.join(' '), /Role: Reader/);
  assert.equal(dev.fix.cli, 'az role assignment create --assignee <client-id of zyb-azure-read> --role Reader --scope /subscriptions/' + SUB2);
  assert.equal(x.subs.find((s) => s.id === SUB).reader, 'yes');
  assert.ok(calls.some((c) => c.method === 'GET' && /\/subscriptions\?api-version/.test(c.url)), 'ARM GET /subscriptions');
  // the customer's own list: a subscription it names that the app cannot see
  await call('POST', '/azure-cloud/connect/credentials', { tenant_id: TEN, client_id: APP, subscriptions: [SUB, '77777777-7777-4777-8777-777777777777'] }, ADM);
  x = (await call('POST', '/azure-cloud/connect/check', { step: 'subscriptions' }, OP)).json.result;
  const ghost = x.subs.find((s) => s.id === '77777777-7777-4777-8777-777777777777'); assert.equal(ghost.visible, false); assert.equal(ghost.reader, 'no'); assert.match(ghost.why, /no role/);
  assert.equal(x.subs.find((s) => s.id === SUB2).in_list, false, 'visible but not in the list: not read'); assert.equal(x.not_in_list, 1); assert.equal(x.state, 'warn');
  // the strip on the page reads it
  const v = (await call('GET', '/azure-cloud', undefined, OP)).json; assert.ok(v.subscriptions.some((s) => s.id === '77777777-7777-4777-8777-777777777777' && s.reader === 'no'));
  // nothing visible at all
  const z = await setup(t, { visible: [] }); await z.call('POST', '/azure-cloud/connect/credentials', creds({ client_secret: 'Synthetic-Read-1', subscriptions: [] }), ADM);
  x = (await z.call('POST', '/azure-cloud/connect/check', { step: 'subscriptions' }, OP)).json.result; assert.equal(x.state, 'fail'); assert.match(x.detail, /sees no subscription/); assert.match(x.fix, /Reader role/);
  assert.ok(e.app.store.auditTail(50).some((a) => a.action === 'azure.connect.subscriptions' && a.by === 'op.syn'));
});

test('connect azure: step 6 optional data checks, step 7 the separate action app, step 8 the first read and its checklist', async (t) => {
  const { e, call } = await setup(t, { dataStatus: { defender: 403, backup: 'empty' } });
  await call('POST', '/azure-cloud/connect/step', { step: 'app', state: 'done' }, ADM);
  await call('POST', '/azure-cloud/connect/credentials', creds({ client_secret: 'Synthetic-Read-1' }), ADM);
  let x = (await call('POST', '/azure-cloud/connect/check', { step: 'data' }, OP)).json.result;
  const st = Object.fromEntries(x.items.map((i) => [i.key, i.state])); assert.deepEqual(st, { defender: 'no permission', backup: 'not enabled', updates: 'present', advisor: 'present' });
  assert.match(x.items[0].fix, /Security Reader/); assert.match(x.items[1].fix, /\+ Backup/); assert.equal(x.state, 'warn');
  // step 7: a separate app; the read app's client ID is refused; admin only; chosen only when it signs in
  assert.equal((await call('POST', '/azure-cloud/connect/action', { client_id: APP2, client_secret: 'Synthetic-Act-1' }, OP)).status, 403);
  let r = await call('POST', '/azure-cloud/connect/action', { client_id: APP, client_secret: 'Synthetic-Act-1' }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^client_id: use a separate app/);
  r = await call('POST', '/azure-cloud/connect/action', { client_id: APP2, client_secret: 'Wrong-secret-0001' }, ADM); assert.equal(r.status, 200); assert.equal(r.json.result.state, 'fail');
  assert.equal((await call('GET', '/azure-cloud', undefined, ADM)).json.settings.action_credential_id, null, 'a failing action app is not chosen');
  r = await call('POST', '/azure-cloud/connect/action', { client_id: APP2, client_secret: 'Synthetic-Act-1' }, ADM); assert.equal(r.json.result.state, 'pass');
  const S = (await call('GET', '/azure-cloud', undefined, ADM)).json.settings; assert.ok(S.action_credential_id && S.action_credential_id !== S.credential_id, 'the action credential is chosen and separate');
  assert.match(r.json.view.guide.action.cli[0], /--role "Virtual Machine Contributor"/);
  // step 8
  x = (await call('POST', '/azure-cloud/connect/check', { step: 'first_read' }, OP)).json; assert.equal(x.result.vms, 3);
  const pl = Object.fromEntries(x.result.places.map((p) => [p.key, p])); assert.equal(pl.azure.page, 'azure-cloud.html'); assert.equal(pl.azure.state, 'ok'); assert.equal(pl.register.state, 'partly'); assert.match(pl.register.detail, /0 of 3/);
  assert.equal(pl.patch.page, 'patch-management.html'); assert.equal(pl.ops.state, 'ok'); assert.equal(pl.ops.page, 'ops-command.html');
  // the Maintain → Connection re-check runs every read-only check again
  x = (await call('POST', '/azure-cloud/connect/check', { step: 'all' }, OP)).json.result; assert.deepEqual(Object.keys(x).sort(), ['action', 'data', 'egress', 'signin', 'subscriptions']);
  const steps = (await call('GET', '/azure-cloud/connect', undefined, OP)).json; assert.equal(steps.done, true, 'every required step passed'); assert.equal(steps.current, null);
  const au = e.app.store.auditTail(200).map((a) => a.action); for (const a of ['azure.connect.data', 'azure.connect.action.save', 'azure.connect.action', 'azure.connect.first_read', 'azure.refresh']) assert.ok(au.includes(a), a);
});

test('connect azure: progress is per connection - a new read credential starts its own checks', async (t) => {
  const { e, call } = await setup(t);
  await call('POST', '/azure-cloud/connect/step', { step: 'app', state: 'done' }, ADM);
  await call('POST', '/azure-cloud/connect/credentials', creds({ client_secret: 'Synthetic-Read-1' }), ADM);
  await call('POST', '/azure-cloud/connect/check', { step: 'signin' }, OP);
  const id1 = (await call('GET', '/azure-cloud', undefined, ADM)).json.settings.credential_id;
  assert.ok(e.app.store.collection('azure_connect').get('conn:' + id1).steps.signin.state === 'pass');
  // the secret is rotated: the sign-in shows "not checked" again until it is re-run
  await call('POST', '/azure-cloud/connect/credentials', creds({ client_secret: 'Synthetic-Read-2' }), ADM);
  const v = (await call('GET', '/azure-cloud/connect', undefined, OP)).json; assert.equal(v.steps.find((s) => s.key === 'signin').state, 'not checked'); assert.equal(v.current, 'egress');
});
