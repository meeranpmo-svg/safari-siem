// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Cloud Data Stores - "I added Azure but see nothing" (engine/collect/cloud-data.js diagnoseAzure + fixFor, cloud-data-routes.js
// GET /cloud-data/azure-diagnosis) through the REAL API server with STUBBED Azure and a STUBBED IT Asset Management (the discovery
// client), SYNTHETIC data only: the Azure answer → cause → fix mapping (403 AuthorizationPermissionMismatch → Storage Blob Data Reader
// with the exact CLI, 403 AuthorizationFailure → the storage firewall and the platform's egress IP, ARM AuthorizationFailed → Reader,
// DNS, timeout, sign-in, shared key off); refused accounts kept as rows "not scanned: <cause>"; the diagnosis steps; when Azure is not
// connected here but Azure Cloud Servers is, its storage accounts as "seen in Azure Cloud Servers - content not scanned yet" (read as a
// viewer, no ITAM credential involved); roles (settings admin only, the refused case 403), validation naming the field, audit records.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentra-cdd-')), keyFile = path.join(dir, 'secrets.key');
fs.writeFileSync(keyFile, crypto.randomBytes(32).toString('hex'), { mode: 0o440 });
process.env.SENTRA_SIEM_SECRETS_KEY = keyFile;
const SF = require('../engine/secretfile'); SF._reset();
const { createApi } = require('../engine/api/server');
const { createState } = require('../engine/soc/state');
const CD = require('../engine/collect/cloud-data');
const ROUTES = require('../engine/collect/cloud-data-routes');

const SUB = '00000000-0000-4000-8000-000000000001', TENANT = '00000000-0000-4000-8000-0000000000aa', APP = '00000000-0000-4000-8000-0000000000bb';
const SECRET = 'SYNTHETIC-OWN-APP-SECRET-5678', PROXY = 'P'.repeat(32), IP = '192.0.2.10';
const RID = (n) => `/subscriptions/${SUB}/resourceGroups/rg-data/providers/Microsoft.Storage/storageAccounts/${n}`;
const xml = (s) => ({ status: 200, headers: { 'content-type': 'application/xml' }, body: '<?xml version="1.0" encoding="UTF-8"?>' + s });
const azErr = (status, code, msg) => ({ status, headers: {}, body: `<?xml version="1.0"?><Error><Code>${code}</Code><Message>${msg}</Message></Error>` });
const json = (o) => ({ status: 200, headers: { 'content-type': 'application/json' }, body: JSON.stringify(o) });

// a synthetic tenant: one account read, one without the data role, one behind its firewall, one that does not resolve, one that times out
function azure(calls) {
  return async (req) => {
    calls.push(req);
    const u = new URL(req.url), h = u.hostname;
    if (h === 'login.microsoftonline.com') return json({ access_token: 'SYNTHETIC-TOKEN', expires_in: 3600 });
    if (h === 'management.azure.com') {
      if (u.pathname === '/subscriptions') return json({ value: [{ subscriptionId: SUB, state: 'Enabled' }] });
      return json({ value: ['synok', 'synperm', 'synfw', 'syndns', 'synslow'].map((n) => ({ id: RID(n), name: n, location: 'saudiarabiacentral', properties: { allowBlobPublicAccess: false, networkAcls: { defaultAction: n === 'synfw' ? 'Deny' : 'Allow' }, encryption: { keySource: 'Microsoft.Storage', services: { blob: { enabled: true } } } } })) });
    }
    const acct = h.split('.')[0];
    if (acct === 'synperm') return azErr(403, 'AuthorizationPermissionMismatch', 'This request is not authorized to perform this operation using this permission.');
    if (acct === 'synfw') return azErr(403, 'AuthorizationFailure', 'This request is not authorized to perform this operation.');
    if (acct === 'syndns') throw Object.assign(new Error('getaddrinfo ENOTFOUND syndns.blob.core.windows.net'), { code: 'ENOTFOUND' });
    if (acct === 'synslow') throw new Error('timed out after 30 s');
    if (u.searchParams.get('comp') === 'list' && u.pathname === '/') return xml('<EnumerationResults><Containers><Container><Name>docs</Name><Properties></Properties></Container></Containers><NextMarker/></EnumerationResults>');
    return xml('<EnumerationResults><Blobs></Blobs><NextMarker/></EnumerationResults>');
  };
}
// IT Asset Management's Azure Cloud Servers (the discovery client), stubbed: what GET /azure-cloud/data-stores?kind=storage answers a viewer
function itam(asked, o = {}) {
  return { async azureDataStores(q, who) { asked.push({ q, who }); if (o.fail) throw Object.assign(new Error('discovery not reachable (ECONNREFUSED)'), { status: 502 });
    return { connected: true, read: true, at: '2026-12-08T06:00:00Z', rows: [
      { kind: 'storage', name: 'synok', subscription: SUB, subscription_name: 'Production (synthetic)', location: 'saudiarabiacentral', in_kingdom: true, public: false, public_why: 'selected networks only', network: { default_action: 'Deny', private_endpoints: 1 }, findings: [] },
      { kind: 'storage', name: 'synitamonly', subscription: SUB, subscription_name: 'Production (synthetic)', location: 'westeurope', in_kingdom: false, public: true, public_why: 'anonymous blob access allowed', network: { default_action: 'Allow', private_endpoints: 0 }, findings: [{ code: 'public_blob' }, { code: 'outside_kingdom' }] },
      { kind: 'sql', name: 'not-a-storage-account', findings: [] }] }; } };
}
const as = (role) => ({ 'X-Sentra-Proxy-Secret': PROXY, 'X-Auth-User': 'syn.' + role, 'X-Auth-Role': role });
function req(port, method, p, role, b) {
  return new Promise((ok, no) => {
    const data = b === undefined ? null : Buffer.from(JSON.stringify(b));
    const r = http.request({ host: '127.0.0.1', port, method, path: p, headers: Object.assign({ 'Content-Type': 'application/json' }, data ? { 'Content-Length': data.length } : {}, as(role)) }, (res) => {
      let s = ''; res.on('data', (c) => { s += c; }); res.on('end', () => { let j = null; try { j = JSON.parse(s); } catch (e) { j = null; } ok({ status: res.statusCode, json: j, raw: s }); });
    });
    r.on('error', no); if (data) r.write(data); r.end();
  });
}
async function server(sub, deps0) {
  const sd = path.join(dir, sub); fs.mkdirSync(sd);
  const sec = path.join(sd, 'secrets.json'); SF.write(sec, { proxy_secret: PROXY });
  const config = { api_prefix: '/api/soc' };
  Object.defineProperty(config, 'secrets', { value: SF.read(sec), enumerable: false, writable: true });
  Object.defineProperty(config, '_paths', { value: { secrets: sec }, enumerable: false });
  const state = await createState({ dir: path.join(sd, 'state') }), audits = [], logs = [];
  const log = { info() {}, warn: (...a) => logs.push(JSON.stringify(a)), error: (...a) => logs.push(JSON.stringify(a)), every: (...a) => logs.push(JSON.stringify(a)) };
  const api = createApi({ port: 0, audit: (e) => audits.push(e), proxySecret: PROXY, log });
  const deps = Object.assign({ state, config, log, noTimers: true }, deps0);
  ROUTES.register(api, deps);
  const { port } = await api.start();
  return { X: deps.cloudDataInstance, audits, logs, call: (...a) => req(port, ...a), stop: () => api.stop() };
}

test('fixFor: what Azure answered → the cause and the exact fix', () => {
  const c = { account: 'synperm', resource_id: RID('synperm'), subscription: SUB, client_id: APP, egress_ip: IP };
  let f = CD.fixFor('synperm.blob.core.windows.net: HTTP 403 AuthorizationPermissionMismatch: This request is not authorized to perform this operation using this permission.', c);
  assert.equal(f.cause, 'permission'); assert.match(f.title, /no Storage Blob Data Reader/); assert.match(f.fix, /Reader alone lists the account but not its containers/);
  assert.equal(f.cli, `az role assignment create --assignee ${APP} --role "Storage Blob Data Reader" --scope ${RID('synperm')}`);
  f = CD.fixFor('synfw.blob.core.windows.net: HTTP 403 AuthorizationFailure: This request is not authorized to perform this operation.', Object.assign({}, c, { account: 'synfw' }));
  assert.equal(f.cause, 'firewall'); assert.match(f.fix, /egress IP \(192\.0\.2\.10\)/); assert.match(f.fix, /private endpoint/); assert.equal(f.cli, 'az storage account network-rule add --account-name synfw --ip-address 192.0.2.10');
  f = CD.fixFor('management.azure.com: HTTP 403 AuthorizationFailed: The client does not have authorization to perform action Microsoft.Storage/storageAccounts/read', c);
  assert.equal(f.cause, 'reader'); assert.equal(f.cli, `az role assignment create --assignee ${APP} --role Reader --scope /subscriptions/${SUB}`);
  assert.equal(CD.fixFor('syndns.blob.core.windows.net: getaddrinfo ENOTFOUND syndns.blob.core.windows.net', { account: 'syndns' }).cause, 'dns');
  assert.match(CD.fixFor('getaddrinfo EAI_AGAIN x', { account: 'syndns' }).fix, /privatelink\.blob\.core\.windows\.net/);
  assert.equal(CD.fixFor('synslow.blob.core.windows.net: timed out after 30 s', { account: 'synslow' }).cause, 'egress');
  assert.equal(CD.fixFor(new Error('connect ECONNREFUSED 192.0.2.20:443')).cause, 'egress');
  assert.equal(CD.fixFor('sign-in to Microsoft Entra ID failed: no token returned').cause, 'signin');
  assert.equal(CD.fixFor('login.microsoftonline.com: HTTP 401 invalid_client: AADSTS7000215').cause, 'signin');
  assert.equal(CD.fixFor('x: HTTP 403 KeyBasedAuthenticationNotPermitted: Key based authentication is not permitted').cause, 'shared_key_disabled');
  assert.equal(CD.fixFor('no account key stored for synx').cause, 'no_key');
  const fb = CD.fixFor('x: HTTP 403', { account: 'synx' }); assert.equal(fb.cause, 'forbidden'); assert.match(fb.cli, /Storage Blob Data Reader/); assert.match(fb.also, /network-rule add/);
  assert.equal(CD.fixFor('something new').cause, 'unknown');
  // without the context, placeholders - never an invented id or address
  f = CD.fixFor('HTTP 403 AuthorizationPermissionMismatch', {}); assert.match(f.cli, /--assignee <client-id of the app> .*storageAccounts\/<account>$/);
  assert.match(CD.fixFor('AuthorizationFailure', { account: 'a' }).cli, /--ip-address <platform-public-egress-ip>$/);
});

test('refused accounts stay rows ("not scanned: <cause>"); the diagnosis says why, step by step, with the fix per account', async () => {
  const calls = [], asked = [];
  const S = await server('d1', { cloudHttp: azure(calls), discoveryClient: itam(asked) });
  try {
    // validation names the field; the refused case: settings are admin only
    let r = await S.call('POST', '/api/soc/cloud-data/settings', 'admin', { azure: { egress_ip: '999.1.2.3' } }); assert.equal(r.status, 400); assert.match(r.json.error, /^azure\.egress_ip: the platform server's public IPv4 address/);
    assert.equal((await S.call('POST', '/api/soc/cloud-data/settings', 'operator', { azure: { egress_ip: IP } })).status, 403);
    r = await S.call('POST', '/api/soc/cloud-data/settings', 'admin', { azure: { enabled: true, egress_ip: IP } }); assert.equal(r.status, 200, r.raw);
    assert.ok(S.audits.some((a) => a.action === 'cloud-data.settings' && a.by === 'syn.admin' && a.detail.changed.includes('azure.egress_ip')));
    r = await S.call('POST', '/api/soc/cloud-data/credentials', 'admin', { provider: 'azure', tenant_id: TENANT, client_id: APP, client_secret: SECRET }); assert.equal(r.status, 200, r.raw);
    // before a scan: the diagnosis says "Scan now"
    let d = (await S.call('GET', '/api/soc/cloud-data/azure-diagnosis', 'viewer')).json;
    assert.equal(d.scanned_ever, false); assert.equal(d.credentials, 'own'); assert.equal(d.steps.find((x) => x.key === 'scan').state, 'todo'); assert.match(d.steps.find((x) => x.key === 'scan').fix, /Scan now/);
    assert.match(d.headline, /^Last scan: never scanned/);
    assert.equal((await S.call('POST', '/api/soc/cloud-data/scan', 'operator', {})).status, 200); await S.X.idle();
    // every account listed stays a row; the refused ones say why
    const v = (await S.call('GET', '/api/soc/cloud-data/stores', 'viewer')).json, row = (a) => v.stores.find((x) => x.account === a);
    assert.deepEqual(v.stores.map((x) => x.account).sort(), ['syndns', 'synfw', 'synok', 'synperm', 'synslow'], 'no account vanishes');
    assert.equal(row('synok').state, 'scanned'); assert.equal(row('synok').diagnosis, null);
    assert.equal(row('synperm').state, 'not scanned: data plane refused - the app has no Storage Blob Data Reader role'); assert.equal(row('synperm').diagnosis.cause, 'permission');
    assert.equal(row('synperm').diagnosis.cli, `az role assignment create --assignee ${APP} --role "Storage Blob Data Reader" --scope ${RID('synperm')}`, 'the exact scope from Resource Manager');
    assert.deepEqual([row('synfw').diagnosis.cause, row('syndns').diagnosis.cause, row('synslow').diagnosis.cause], ['firewall', 'dns', 'egress']);
    assert.match(row('synfw').diagnosis.cli, /--account-name synfw --ip-address 192\.0\.2\.10$/);
    // the diagnosis: listed (control plane) vs read (data plane), each refused account with its cause
    d = (await S.call('GET', '/api/soc/cloud-data/azure-diagnosis', 'viewer')).json;
    assert.deepEqual(d.accounts, { listed: 5, read: 1, refused: 4 });
    const st = (k) => d.steps.find((x) => x.key === k);
    assert.deepEqual(['enabled', 'credentials', 'scan', 'control', 'data'].map((k) => st(k).state), ['ok', 'ok', 'ok', 'ok', 'warn']);
    assert.match(st('data').detail, /1 of 5 account\(s\) read; refused: no data role \(synperm\); storage firewall \(synfw\); DNS \(syndns\); no connection \(synslow\)/);
    assert.deepEqual(d.refused.map((x) => [x.account, x.cause]).sort(), [['syndns', 'dns'], ['synfw', 'firewall'], ['synperm', 'permission'], ['synslow', 'egress']]);
    // Azure Cloud Servers asked as a viewer, storage only; an account it sees that was not scanned here is said
    assert.deepEqual(asked[asked.length - 1], { q: { kind: 'storage' }, who: { user: 'syn.viewer', role: 'viewer' } });
    assert.equal(st('itam').state, 'warn'); assert.deepEqual(d.itam.not_scanned_here.map((x) => [x.name, x.state, x.in_kingdom]), [['synitamonly', 'seen in Azure Cloud Servers - content not scanned yet', false]]);
    assert.ok(!d.itam.accounts.some((x) => x.name === 'not-a-storage-account'), 'storage accounts only');
    assert.ok(S.audits.some((a) => a.action === 'data.read' && a.target === '/api/soc/cloud-data/azure-diagnosis' && a.by === 'syn.viewer'), 'the read is audited');
    // read-only, and no secret in any answer, audit or log
    assert.deepEqual([...new Set(calls.filter((c) => c.method !== 'GET').map((c) => new URL(c.url).hostname))], ['login.microsoftonline.com']);
    const all = JSON.stringify(d) + JSON.stringify(v) + JSON.stringify(S.audits) + S.logs.join('\n'); assert.ok(!all.includes(SECRET) && !all.includes('SYNTHETIC-TOKEN'), 'no secret anywhere');
  } finally { await S.stop(); S.X.stop(); }
});

test('Azure not connected here, Connect Azure is: say so, list its storage accounts as "content not scanned yet" - its credential is never copied', async () => {
  const asked = [];
  const S = await server('d2', { cloudHttp: async () => { throw new Error('no Azure call expected'); }, discoveryClient: itam(asked) });
  try {
    const d = (await S.call('GET', '/api/soc/cloud-data/azure-diagnosis', 'analyst')).json, st = (k) => d.steps.find((x) => x.key === k);
    assert.deepEqual([st('enabled').state, st('credentials').state, st('scan').state, st('control').state, st('data').state, st('itam').state], ['fail', 'fail', 'todo', 'todo', 'todo', 'warn']);
    assert.equal(d.credentials, 'none'); assert.match(st('credentials').fix, /Microsoft 365 app.*dedicated app registration.*never copied here/);
    assert.match(d.headline, /Azure scanning switched on: off.*Azure Cloud Servers \(Connect Azure\) is connected, but its credential is not shared with this scanner: connect Azure here/);
    assert.deepEqual(d.itam.not_scanned_here.map((x) => x.name), ['synok', 'synitamonly']); assert.match(st('itam').fix, /credential of Azure Cloud Servers is not shared/);
    assert.ok(!/client_secret|SYNTHETIC/.test(JSON.stringify(d)), 'nothing secret is asked or shown');
    // the M365 app ticked but not configured: said, not assumed
    S.X.saveSettings({ azure: { use_m365_app: true } }, 'syn.admin');
    assert.equal((await S.call('GET', '/api/soc/cloud-data/azure-diagnosis', 'viewer')).json.credentials, 'm365 missing');
  } finally { await S.stop(); S.X.stop(); }
  // Azure Cloud Servers not reachable: the diagnosis still answers, the step says so
  const S2 = await server('d3', { discoveryClient: itam([], { fail: true }) });
  try {
    const d = (await S2.call('GET', '/api/soc/cloud-data/azure-diagnosis', 'viewer')).json, it = d.steps.find((x) => x.key === 'itam');
    assert.equal(it.state, 'warn'); assert.match(it.detail, /could not be asked \(discovery not reachable/); assert.ok(S2.logs.some((l) => /ITAM Azure inventory was not readable/.test(l)));
  } finally { await S2.stop(); S2.X.stop(); }
  // no discovery client wired: no ITAM step at all, never a guess
  const S3 = await server('d4', {});
  try { const d = (await S3.call('GET', '/api/soc/cloud-data/azure-diagnosis', 'viewer')).json; assert.equal(d.itam, null); assert.ok(!d.steps.some((x) => x.key === 'itam')); }
  finally { await S3.stop(); S3.X.stop(); }
});
