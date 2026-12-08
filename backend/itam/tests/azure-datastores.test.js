// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Azure data stores (engine/azure-datastores.js through engine/azure-cloud.js) against a fake Azure with SYNTHETIC stores of every kind:
// storage accounts (one in another API version's shape), Azure SQL with databases / firewall / TDE, a Managed Instance, Cosmos DB in two
// regions, PostgreSQL and MySQL flexible servers, a Key Vault and a Recovery Services vault. Each kind read and normalised; the findings
// with their reasons; in the Kingdom true / false / null and the administrator's regions; one section refused hides nothing else; the
// summary additive (counts only, null when not read); the Coverage line; the filters and their validation (400 naming the field); the
// store plans (validation, roles with the refused case, four-eyes: not the proposer, never an AI or service identity; verified by the next
// read); audit records; tags only for operators.
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp } = require('./helpers');
const { fakeAzure, dataStoresFixture, DSID, SUB, TEN, APP } = require('./azure-fake');
const DS = require('../engine/azure-datastores');

const ADM = { user: 'admin.syn', role: 'admin' }, ADM2 = { user: 'admin2.syn', role: 'admin' }, OP = { user: 'op.syn', role: 'operator' }, VIEW = { user: 'vera.syn', role: 'viewer' };
const low = (s) => s.toLowerCase();

async function setup(t, o = {}) {
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  const calls = [];
  require('../engine/duty').registerDuty(e.app.srv, e.app, { noTimer: true, azureRequest: fakeAzure(calls, o), azureEgress: async () => ({ code: 'open', ms: 3 }) });
  const call = (m, p, b, who) => e.req(m, p, Object.assign(b !== undefined ? { body: b } : {}, who));
  const x = e.app.discovery.createCredential({ kind: 'azure', label: 'Azure reader (synthetic)', target: { tenant_id: TEN, client_id: APP, subscriptions: [SUB] }, secret: { client_secret: 'Synthetic-Read-1' } }, ADM);
  assert.equal((await call('PUT', '/azure-cloud/settings', { credential_id: x.credential ? x.credential.id : x.id }, ADM)).status, 200);
  return { e, call, calls, read: async () => { const r = await call('POST', '/azure-cloud/refresh', {}, OP); assert.equal(r.status, 200, r.text); return r.json; } };
}
const byName = (v, n) => v.data_stores.stores.find((s) => s.name === n);
const codes = (s) => s.findings.map((f) => f.code).sort();

test('azure data stores: every kind read and normalised, the findings with their reasons, in the Kingdom true / false / null', async (t) => {
  const { e, call, read, calls } = await setup(t, { dataStores: dataStoresFixture() });
  await read();
  const v = (await call('GET', '/azure-cloud', undefined, OP)).json, D = v.data_stores;
  assert.equal(D.read, true); assert.deepEqual(D.counts.by_kind, { storage: 3, sql: 1, sql_mi: 1, cosmos: 1, postgres: 1, mysql: 1, keyvault: 1, backup_vault: 1 });
  assert.deepEqual([D.counts.total, D.counts.public, D.counts.outside_kingdom, D.counts.in_kingdom, D.counts.findings_high], [10, 5, 6, 3, 3]);
  // storage: public blob access, open network, TLS 1.0, shared key, outside the Kingdom, no soft delete, not backed up, no CMK
  const P = byName(v, 'stpublicsyn');
  assert.deepEqual([P.kind, P.kind_label, P.location, P.in_kingdom, P.public, P.sku, P.tls_min], ['storage', 'Storage account', 'westeurope', false, true, 'Standard_LRS', 'TLS1_0']);
  assert.deepEqual(codes(P), ['no_cmk', 'no_soft_delete', 'not_backed_up', 'open_network', 'outside_kingdom', 'public_blob', 'shared_key', 'tls_old']);
  const why = (s, c) => s.findings.find((f) => f.code === c);
  assert.equal(why(P, 'public_blob').sev, 'high'); assert.match(why(P, 'public_blob').reason, /allowBlobPublicAccess is true/); assert.equal(why(P, 'public_blob').plan, 'store-public-off');
  assert.match(why(P, 'open_network').reason, /default action Allow/); assert.match(why(P, 'tls_old').reason, /TLS1_0 - clients may connect with TLS 1\.0/);
  assert.match(why(P, 'outside_kingdom').reason, /westeurope - not a region inside the Kingdom.*PDPL/); assert.equal(why(P, 'no_cmk').sev, 'info');
  assert.deepEqual([P.details.blob_soft_delete, P.details.versioning, P.backup.state], [false, false, 'no']); assert.equal(P.findings[0].sev, 'high', 'worst first');
  // in the Kingdom, private endpoint, customer key, backed up through an Azure Backup instance: no finding
  const K = byName(v, 'stksasyn'); assert.deepEqual([K.in_kingdom, K.public, K.network.private_endpoints, K.encryption.cmk, K.backup.state, K.details.blob_soft_delete_days], [true, false, 1, true, 'yes', 14]); assert.deepEqual(K.findings, []);
  // another API version's shape (lower-case keys) still read; no region reported → in the Kingdom null, never guessed
  const N = byName(v, 'stnoregion'); assert.deepEqual([N.in_kingdom, N.public, N.details.allow_blob_public_access, N.details.blob_service], [null, false, false, 'not reported']); assert.deepEqual(codes(N), ['not_backed_up']);
  // SQL: firewall open to the internet and to every Azure service, TDE off on a database, TLS 1.0, SQL logins allowed; backups built in
  const S = byName(v, 'sql-syn');
  assert.deepEqual(codes(S), ['aad_only_off', 'outside_kingdom', 'sql_azure_services', 'sql_firewall_open', 'tde_off', 'tls_old']);
  assert.match(why(S, 'sql_firewall_open').reason, /"AllowAll" allows 0\.0\.0\.0 - 255\.255\.255\.255/); assert.match(why(S, 'tde_off').reason, /Disabled on claims-db/);
  assert.deepEqual(S.databases, [{ name: 'claims-db', sku: 'GP_Gen5_2', tier: 'GeneralPurpose', status: 'Online', tde: 'Disabled', backup_redundancy: 'Geo' }]);
  assert.equal(S.backup.state, 'built-in'); assert.match(S.backup.why, /point-in-time restore.*Geo/); assert.equal(S.public, true);
  // Managed Instance and MySQL in the Kingdom, closed; Cosmos DB in two regions (one outside) → false; PostgreSQL public (firewall not read: low)
  assert.deepEqual([byName(v, 'mi-syn').in_kingdom, byName(v, 'mi-syn').public, byName(v, 'mi-syn').findings.length], [true, false, 0]);
  const M = byName(v, 'mysql-syn'); assert.deepEqual([M.in_kingdom, M.public, M.public_why, M.backup.why, M.findings.length], [true, false, 'private access (VNet integration)', 'automatic backups kept 35 day(s)', 0]);
  const C = byName(v, 'cosmos-syn'); assert.deepEqual([C.locations, C.in_kingdom, C.public, C.tls_min], [['saudiarabiacentral', 'uaenorth'], false, true, 'Tls12']);
  assert.deepEqual(codes(C), ['cosmos_key_write', 'no_cmk', 'open_network', 'outside_kingdom']); assert.match(why(C, 'outside_kingdom').reason, /in uaenorth/);
  const G = byName(v, 'pg-syn'); assert.equal(why(G, 'open_network').sev, 'low'); assert.match(why(G, 'open_network').reason, /firewall rules allow - the rules themselves are not in the read/); assert.match(G.details.ssl_enforcement, /^not read/);
  // Key Vault (labelled next to the data): no purge protection, no network rules; backup vault without soft delete
  const V = byName(v, 'kv-syn'); assert.match(V.kind_label, /Key Vault \(keys and secrets next to the data\)/); assert.deepEqual(codes(V), ['kv_no_purge', 'open_network', 'outside_kingdom']);
  assert.match(why(V, 'kv_no_purge').reason, /not set \(Azure omits it when off\)/); assert.equal(V.details.access_model, 'Azure RBAC'); assert.equal(V.backup.state, 'not applicable');
  const B = byName(v, 'rsv-syn'); assert.deepEqual(codes(B), ['no_soft_delete', 'outside_kingdom']); assert.match(why(B, 'no_soft_delete').reason, /ransomware/);
  // read-only: every Azure call is the sign-in, a Resource Graph query or the subscription list
  assert.ok(calls.every((c) => (c.method === 'POST' && /oauth2|ResourceGraph/.test(c.url)) || (c.method === 'GET' && /\/subscriptions\?api-version/.test(c.url))), 'nothing written to Azure');
  // the administrator's regions inside the Kingdom (saudiarabia* always): validated, audited, applied to the analysis at once
  let r = await call('PUT', '/azure-cloud/settings', { credential_id: v.settings.credential_id, kingdom_regions: ['Riyadh City!'] }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^kingdom_regions: Azure region names/);
  r = await call('PUT', '/azure-cloud/settings', { credential_id: v.settings.credential_id, kingdom_regions: ['uaenorth'] }, OP); assert.equal(r.status, 403, 'an operator does not set it');
  r = await call('PUT', '/azure-cloud/settings', { credential_id: v.settings.credential_id, kingdom_regions: ['uaenorth'] }, ADM); assert.equal(r.status, 200, r.text);
  assert.equal(byName(r.json, 'sql-syn').in_kingdom, true); assert.equal(byName(r.json, 'stpublicsyn').in_kingdom, false); assert.deepEqual(r.json.kingdom_regions, ['uaenorth']);
  assert.ok(e.app.store.auditTail(50).some((a) => a.action === 'azure.settings' && a.by === 'admin.syn' && a.detail.changed.includes('kingdom_regions')), 'audited');
  // the filters: the page, the route and the AI share them; validation names the field
  const f = (q, who) => call('GET', '/azure-cloud/data-stores?' + new URLSearchParams(q), undefined, who || OP);
  assert.deepEqual((await f({ kind: 'storage', public: 'yes' })).json.rows.map((s) => s.name), ['stpublicsyn']);
  assert.deepEqual((await f({ finding: 'sql_firewall_open' })).json.rows.map((s) => s.name), ['sql-syn']);
  assert.deepEqual((await f({ in_kingdom: 'unknown' })).json.rows.map((s) => s.name), ['stnoregion']);
  assert.deepEqual((await f({ region: 'westeurope' })).json.rows.map((s) => s.name), ['stpublicsyn']);
  for (const [q, re] of [[{ kind: 'blob' }, /^kind must be one of: storage, sql/], [{ in_kingdom: 'maybe' }, /^in_kingdom must be one of: yes, no, unknown/], [{ finding: 'all' }, /^finding must be one of/], [{ public: 'true' }, /^public must be one of/]]) {
    const x = await f(q); assert.equal(x.status, 400, JSON.stringify(q)); assert.match(x.json.error, re); }
});

test('azure data stores: a refused section hides nothing else; the summary is additive (counts only, null when not read); Coverage says N in M, K not read', async (t) => {
  const { e, call, read } = await setup(t, { dataStores: dataStoresFixture(), dsStatus: { ds_sql: 403, ds_kv: 500 } });
  let s = (await call('GET', '/azure-cloud/summary', undefined, VIEW)).json; assert.equal(s.data_stores, null, 'not read yet: null, never 0');
  await read();
  const v = (await call('GET', '/azure-cloud', undefined, OP)).json, D = v.data_stores;
  assert.equal(D.read, true); assert.ok(!D.stores.some((x) => x.kind === 'sql' || x.kind === 'keyvault')); assert.equal(D.stores.length, 8, 'the other kinds are all there');
  assert.deepEqual(D.kinds_not_read.map((k) => [k.kind, k.error]), [['sql', 'authz'], ['keyvault', 'protocol']]);
  assert.equal(D.sections.ds_sql, 'no permission'); assert.equal(D.sections.ds_storage, 'read');
  s = (await call('GET', '/azure-cloud/summary', undefined, VIEW)).json;
  assert.deepEqual(s.data_stores, { total: 8, by_kind: { storage: 3, sql: null, sql_mi: 1, cosmos: 1, postgres: 1, mysql: 1, keyvault: null, backup_vault: 1 }, public: 3, open_network: 3, outside_kingdom: 4, findings_high: 1, stores_high: 1, not_read: 2 });
  assert.ok(!JSON.stringify(s.data_stores).includes('stpublicsyn') && !JSON.stringify(s).includes('a.syn'), 'counts only: no store name, no tag');
  for (const k of ['vms', 'risk', 'coverage', 'network', 'subscriptions']) assert.ok(k in s, 'the existing fields stay: ' + k);
  // the Coverage card: the line, and the sections not read with their fix
  const C = v.coverage; assert.equal(C.data_stores.line, '8 data store(s) in 1 subscription(s); 2 kind(s) not read: Azure SQL server, Key Vault');
  const sec = C.sections.find((x) => x.key === 'ds_sql'); assert.deepEqual([sec.label, sec.state], ['Azure SQL servers', 'no permission']); assert.ok(C.gaps.some((g) => /Azure SQL servers: no permission/.test(g.text)));
  assert.ok(s.errors.some((x) => x.section === 'ds_sql'), 'the summary names the section not read');
  // a read from before data stores existed (no data-store section in it): null, and the page says to Refresh
  e.app.store.collection('azure_cloud').patch('snapshot', (x) => { for (const k of Object.keys(x.sections)) if (/^ds_/.test(k)) delete x.sections[k]; return x; });
  s = (await call('GET', '/azure-cloud/summary', undefined, VIEW)).json; assert.equal(s.data_stores, null); assert.ok(s.vms, 'the servers still read');
  const v2 = (await call('GET', '/azure-cloud', undefined, VIEW)).json; assert.equal(v2.data_stores.read, false); assert.match(v2.data_stores.note, /from before data stores were added - press Refresh/);
  assert.match(v2.coverage.data_stores.line, /^Data stores not read yet - press Refresh/);
  // nothing found at all: an empty state that says what was looked for - never a sample row
  const { call: c2, read: r2 } = await setup(t, {}); await r2();
  const v3 = (await c2('GET', '/azure-cloud', undefined, VIEW)).json; assert.equal(v3.data_stores.stores.length, 0); assert.match(v3.data_stores.empty, /^No data store in the subscriptions read \(storage accounts, Azure SQL/);
  assert.deepEqual((await c2('GET', '/azure-cloud/summary', undefined, VIEW)).json.data_stores.by_kind.storage, 0, 'read and none: 0 (not null)');
});

test('azure data stores: tags for operators only (audited), a viewer sees the configuration; the SIEM reads the storage accounts as a viewer', async (t) => {
  const { e, call, read } = await setup(t, { dataStores: dataStoresFixture({ tags: { owner: 'b.syn', costcentre: 'synthetic-42' } }) });
  await read();
  const vv = (await call('GET', '/azure-cloud', undefined, VIEW)).json, P = byName(vv, 'stpublicsyn');
  assert.equal(P.tags, undefined); assert.equal(P.tags_hidden, true); assert.ok(!JSON.stringify(vv.data_stores).includes('b.syn'), 'no tag value for a viewer'); assert.ok(P.findings.length, 'the findings are configuration, shown');
  const vo = (await call('GET', '/azure-cloud', undefined, OP)).json; assert.deepEqual(byName(vo, 'stpublicsyn').tags, { owner: 'b.syn', costcentre: 'synthetic-42' });
  const r = await call('GET', '/azure-cloud/data-stores?kind=storage', undefined, OP); assert.equal(r.status, 200);
  assert.ok(e.app.store.auditTail(50).some((a) => a.action === 'azure.read.names' && a.by === 'op.syn'), 'the operator\'s read of tags is audited');
  const rv = (await call('GET', '/azure-cloud/data-stores?kind=storage', undefined, VIEW)).json;
  assert.deepEqual(rv.rows.map((x) => x.name).sort(), ['stksasyn', 'stnoregion', 'stpublicsyn']); assert.ok(rv.rows.every((x) => x.tags === undefined)); assert.equal(rv.connected, true);
});

test('azure data stores: plans validated (400 naming the field), roles, four-eyes by a person, audited, verified by the next read; no Azure write', async (t) => {
  const fx = dataStoresFixture(), o = { dataStores: fx };
  const { e, call, read, calls } = await setup(t, o);
  await read();
  const P = low(DSID.pub), plan = (b, who) => call('POST', '/azure-cloud/plans', Object.assign({ reason: 'anonymous access on a store (synthetic)' }, b), who || OP);
  // validation names the field
  let r = await plan({ kind: 'store-public-off', target: '/subscriptions/x/whatever' }); assert.equal(r.status, 400); assert.match(r.json.error, /^target: an Azure data store resource id/);
  r = await plan({ kind: 'store-everything-off', target: P }); assert.equal(r.status, 400); assert.match(r.json.error, /^kind must be one of: /);
  r = await plan({ kind: 'kv-purge-protection', target: P }); assert.equal(r.status, 400); assert.match(r.json.error, /^target: kv-purge-protection does not apply to a Storage account/);
  r = await plan({ kind: 'sql-firewall-close', target: low(DSID.sql), finding: 'public_blob' }); assert.equal(r.status, 400); assert.match(r.json.error, /^finding: one of sql_firewall_open, sql_azure_services/);
  r = await plan({ kind: 'store-public-off', target: P, reason: 'short' }); assert.equal(r.status, 400); assert.match(r.json.error, /^reason must be at least 10/);
  r = await plan({ kind: 'store-public-off', target: P.replace('stpublicsyn', 'stgonesyn') }); assert.equal(r.status, 404); assert.match(r.json.error, /^target: not a data store in the last Azure read/);
  r = await plan({ kind: 'tls-min-1.2', target: low(DSID.ksa) }); assert.equal(r.status, 409); assert.match(r.json.error, /^nothing to change: the last read already shows no longer/);
  // roles: a viewer cannot propose; an operator can; the AI / a service identity never on its own
  assert.equal((await plan({ kind: 'store-public-off', target: P }, VIEW)).status, 403);
  assert.equal((await plan({ kind: 'store-public-off', target: P }, { user: 'system:sync', role: 'operator' })).status, 403);
  r = await plan({ kind: 'store-public-off', target: P }); assert.equal(r.status, 200, r.text);
  const id = r.json.id; assert.deepEqual([r.json.kind, r.json.target_name, r.json.finding, r.json.store_kind, r.json.status, r.json.proposed_by], ['store-public-off', 'stpublicsyn', 'public_blob', 'storage', 'proposed', 'op.syn']);
  assert.equal((await plan({ kind: 'store-public-off', target: P })).status, 409, 'one open plan per change');
  const fw = await plan({ kind: 'sql-firewall-close', target: low(DSID.sql), finding: 'sql_azure_services', reason: 'every Azure tenant can reach the login (synthetic)' }); assert.equal(fw.status, 200, fw.text); assert.equal(fw.json.finding, 'sql_azure_services');
  // four-eyes: an operator does not decide; the proposer does not approve; never an AI or service identity; a different administrator does
  assert.equal((await call('POST', '/azure-cloud/plans/' + id + '/decide', { decision: 'approved' }, OP)).status, 403);
  r = await call('POST', '/azure-cloud/plans/' + id + '/decide', { decision: 'approved' }, { user: 'op.syn', role: 'admin' }); assert.equal(r.status, 403); assert.match(r.json.error, /^four-eyes/);
  r = await call('POST', '/azure-cloud/plans/' + id + '/decide', { decision: 'approved' }, { user: 'ai:azure-cloud', role: 'admin' }); assert.equal(r.status, 403); assert.match(r.json.error, /service \/ AI identity/);
  r = await call('POST', '/azure-cloud/plans/' + id + '/decide', { decision: 'maybe' }, ADM2); assert.equal(r.status, 400); assert.match(r.json.error, /^decision must be one of/);
  r = await call('POST', '/azure-cloud/plans/' + id + '/decide', { decision: 'approved', comment: 'checked with the owner' }, ADM2); assert.equal(r.status, 200, r.text); assert.equal(r.json.status, 'approved');
  r = await call('POST', '/azure-cloud/plans/' + id + '/done', { note: 'anonymous access disabled in the portal' }, OP); assert.equal(r.status, 200);
  // a person changed it in the portal: the next read sees it and verifies the plan
  fx.ds_storage[0].properties.allowBlobPublicAccess = false;
  await read();
  const p = (await call('GET', '/azure-cloud', undefined, OP)).json.plans.find((x) => x.id === id); assert.equal(p.status, 'verified'); assert.match(p.check.why, /no longer in the last read/);
  const A = e.app.store.auditTail(100);
  assert.ok(A.some((a) => a.action === 'azure.plan.propose' && a.target === id && a.by === 'op.syn' && a.role === 'operator' && a.detail.finding === 'public_blob'), 'the proposal: who, role, what');
  assert.ok(A.some((a) => a.action === 'azure.plan.approve' && a.target === id && a.by === 'admin2.syn' && a.detail.proposed_by === 'op.syn'));
  assert.ok(A.some((a) => a.action === 'azure.plan.verified' && a.target === id && a.by === 'system:azure-cloud'));
  assert.ok(calls.every((c) => (c.method === 'POST' && /oauth2|ResourceGraph/.test(c.url)) || (c.method === 'GET' && /\/subscriptions\?api-version/.test(c.url))), 'no Azure write: a person changes it in the portal');
  // the plan kinds the page offers carry the kinds and findings they apply to
  const k = (await call('GET', '/azure-cloud', undefined, VIEW)).json.plan_kinds['store-network-restrict']; assert.deepEqual([k.target, k.finding], ['store', ['open_network']]);
});

test('azure data stores (unit): TLS spellings, regions, defensive property reads', () => {
  assert.deepEqual(['TLS1_0', 'TLS1_2', '1.1', '1.2', 'None', 'Tls', 'Tls11', 'Tls12', null, ''].map(DS.tlsVer), [1, 1.2, 1.1, 1.2, 1, 1, 1.1, 1.2, null, null]);
  assert.deepEqual(['Saudi Arabia Central', 'saudiarabiaeast', 'uaenorth', '', 'global', null].map((l) => DS.inKingdom(l, [])), [true, true, false, null, null, null]);
  assert.equal(DS.inKingdom('UAE North', ['uaenorth']), true, 'a region the administrator lists');
  assert.equal(DS.get({ NetworkAcls: { DefaultAction: 'Deny' } }, 'networkAcls.defaultAction'), 'Deny'); assert.equal(DS.get({ a: 1 }, 'a.b.c'), null); assert.equal(DS.get(null, 'a'), null);
  const D = DS.analyse({ at: 't', sections: { ds_storage: { ok: true } }, raw: { ds_storage: [{ id: DSID.pub, name: 'x', location: 'westeurope', properties: 'not json' }] } }, {});
  assert.equal(D.stores[0].public, null, 'properties not readable: not reported, never assumed'); assert.deepEqual(D.stores[0].findings.map((f) => f.code), ['outside_kingdom']);
  assert.equal(D.stores[0].backup.state, 'not read', 'the backup sections were not read');
});
