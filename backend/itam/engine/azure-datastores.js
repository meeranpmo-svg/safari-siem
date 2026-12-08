// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Azure data stores - the inventory of Azure Cloud Servers (engine/azure-cloud.js) beyond compute, READ ONLY through Azure Resource
 * Graph with the SAME Connect Azure credential (an app registration holding "Reader": the control plane only - no data is read, no
 * key is listed, nothing is written). From the customer: "azure cloud data store which we added already but we can not see".
 *   kinds       storage accounts, Azure SQL servers (with their databases, firewall rules and TDE), SQL Managed Instances, Cosmos DB
 *               accounts, PostgreSQL / MySQL flexible servers, Key Vaults (next to the data - secrets and keys, labelled as such) and
 *               Recovery Services / Backup vaults (they hold the copies; used to answer "backed up?")
 *   sections    one Resource Graph query per kind (DQ), each read on its own by azure-cloud.js's refresh: a refused or failed section
 *               hides nothing else and is "not read" - never "none". properties are projected whole and read with get() (keys
 *               matched without case), so a different API-version shape gives null ("not reported"), never a guess
 *   in Kingdom  true for saudiarabia* and the regions an administrator lists (settings kingdom_regions), false for any other region,
 *               null when Azure reports no region (or "global"); a multi-region Cosmos DB account is false if any region is outside
 *   findings    rules in code, each with its reason (FINDINGS): public blob access, open to all networks, SQL firewall open to the
 *               internet / to every Azure service, TDE off, TLS below 1.2, shared key access, outside the Kingdom (PDPL / NCA), no
 *               soft delete, Key Vault without purge protection, not backed up (storage, when the backup sections were read -
 *               otherwise "not read"), SQL authentication allowed, key-based metadata writes (Cosmos), no customer-managed key (info)
 *   plans       MANUAL four-eyes plans (STORE_PLANS - azure-cloud.js validates and records them): a person changes the setting in the
 *               Azure portal and the next read verifies the finding is gone. No Azure write is added.
 * PDPL: a store name is an Azure resource name; tags (which can name people) are for operators only, and never reach the AI.
 */
const low = (v) => String(v == null ? '' : v).toLowerCase();
const clip = (s, n) => String(s == null ? '' : s).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n || 200);
const RG = (type, extra) => "Resources | where type =~ '" + type + "'" + (extra || '') + ' | project id, name, location, resourceGroup, subscriptionId, tags, kind, sku = tostring(sku.name), tier = tostring(sku.tier), properties';

// Resource Graph queries - one per section (read on its own by azure-cloud.js)
const DQ = {
  ds_storage: RG('microsoft.storage/storageaccounts'),
  ds_blobsvc: "Resources | where type =~ 'microsoft.storage/storageaccounts/blobservices' | project id, properties",
  ds_sql: RG('microsoft.sql/servers'),
  ds_sqldb: "Resources | where type =~ 'microsoft.sql/servers/databases' | where name !~ 'master' | project id, name, location, sku = tostring(sku.name), tier = tostring(sku.tier), properties",
  ds_sqlfw: "Resources | where type =~ 'microsoft.sql/servers/firewallrules' | project id, name, start = tostring(properties.startIpAddress), end = tostring(properties.endIpAddress)",
  ds_sqltde: "Resources | where type =~ 'microsoft.sql/servers/databases/transparentdataencryption' | project id, state = tostring(properties.state)",
  ds_sqlmi: RG('microsoft.sql/managedinstances'),
  ds_cosmos: RG('microsoft.documentdb/databaseaccounts'),
  ds_pg: RG('microsoft.dbforpostgresql/flexibleservers'),
  ds_mysql: RG('microsoft.dbformysql/flexibleservers'),
  ds_kv: RG('microsoft.keyvault/vaults'),
  ds_vaults: "Resources | where type in~ ('microsoft.recoveryservices/vaults', 'microsoft.dataprotection/backupvaults') | project id, name, type, location, resourceGroup, subscriptionId, tags, sku = tostring(sku.name), properties",
  ds_dpbackup: "RecoveryServicesResources | where type =~ 'microsoft.dataprotection/backupvaults/backupinstances' | project res = tolower(tostring(properties.dataSourceInfo.resourceID)), ds = tostring(properties.dataSourceInfo.datasourceType), status = tostring(properties.protectionStatus.status)",
};
const SEC_LABEL = { ds_storage: 'Storage accounts', ds_blobsvc: 'Blob service (soft delete, versioning)', ds_sql: 'Azure SQL servers', ds_sqldb: 'Azure SQL databases', ds_sqlfw: 'Azure SQL firewall rules',
  ds_sqltde: 'Azure SQL transparent data encryption', ds_sqlmi: 'SQL Managed Instances', ds_cosmos: 'Cosmos DB accounts', ds_pg: 'PostgreSQL flexible servers', ds_mysql: 'MySQL flexible servers',
  ds_kv: 'Key Vaults', ds_vaults: 'Recovery Services / Backup vaults', ds_dpbackup: 'Azure Backup instances (blobs, disks, databases)' };
const KINDS = ['storage', 'sql', 'sql_mi', 'cosmos', 'postgres', 'mysql', 'keyvault', 'backup_vault'];
const KIND_LABEL = { storage: 'Storage account', sql: 'Azure SQL server', sql_mi: 'SQL Managed Instance', cosmos: 'Cosmos DB account', postgres: 'PostgreSQL flexible server', mysql: 'MySQL flexible server',
  keyvault: 'Key Vault (keys and secrets next to the data)', backup_vault: 'Backup vault (holds the backup copies)' };
const KIND_SECTION = { storage: 'ds_storage', sql: 'ds_sql', sql_mi: 'ds_sqlmi', cosmos: 'ds_cosmos', postgres: 'ds_pg', mysql: 'ds_mysql', keyvault: 'ds_kv', backup_vault: 'ds_vaults' };
const STORE_ID = /^\/subscriptions\/[0-9a-f-]{36}\/resourcegroups\/[a-z0-9._()-]{1,90}\/providers\/microsoft\.(storage\/storageaccounts|sql\/servers|sql\/managedinstances|documentdb\/databaseaccounts|dbforpostgresql\/flexibleservers|dbformysql\/flexibleservers|keyvault\/vaults|recoveryservices\/vaults|dataprotection\/backupvaults)\/[a-z0-9._-]{1,64}$/;

// the rules: code → severity, title and the plan kind that fixes it (null: no simple portal change - said in the reason)
const FINDINGS = {
  public_blob: { sev: 'high', title: 'Anonymous (public) blob access allowed', plan: 'store-public-off' },
  sql_firewall_open: { sev: 'high', title: 'SQL firewall open to the whole internet', plan: 'sql-firewall-close' },
  tde_off: { sev: 'high', title: 'Transparent data encryption off on a database', plan: null },
  open_network: { sev: 'medium', title: 'Open to all networks', plan: 'store-network-restrict' },
  sql_azure_services: { sev: 'medium', title: 'SQL firewall allows every Azure service (any tenant\'s)', plan: 'sql-firewall-close' },
  tls_old: { sev: 'medium', title: 'Minimum TLS below 1.2', plan: 'tls-min-1.2' },
  outside_kingdom: { sev: 'medium', title: 'Data stored outside the Kingdom (PDPL / NCA)', plan: null },
  no_soft_delete: { sev: 'medium', title: 'No soft delete', plan: 'soft-delete-on' },
  kv_no_purge: { sev: 'medium', title: 'Key Vault without purge protection', plan: 'kv-purge-protection' },
  shared_key: { sev: 'low', title: 'Shared key (account key) access enabled', plan: 'shared-key-off' },
  not_backed_up: { sev: 'low', title: 'Not backed up by Azure Backup', plan: null },
  aad_only_off: { sev: 'low', title: 'SQL authentication (passwords) allowed', plan: null },
  cosmos_key_write: { sev: 'low', title: 'Account keys can change metadata', plan: null },
  no_cmk: { sev: 'info', title: 'No customer-managed key (Microsoft-managed encryption)', plan: null },
};
const SEV_RANK = { high: 3, medium: 2, low: 1, info: 0 };

// MANUAL plans for a data store: a person makes the change in the Azure portal, the next read verifies the finding is gone
const STORE_PLANS = {
  'store-public-off': { label: 'Disallow anonymous blob access on the storage account', finding: ['public_blob'], kinds: ['storage'],
    steps: ['Check with the owner that no application reads these blobs anonymously (a SAS or Entra access replaces it)', 'Azure portal → the storage account → Settings → Configuration → Allow Blob anonymous access: Disabled → Save', 'The next read verifies it'] },
  'store-network-restrict': { label: 'Restrict the network (selected networks / private endpoint)', finding: ['open_network'], kinds: ['storage', 'keyvault', 'cosmos', 'sql_mi', 'postgres', 'mysql'],
    steps: ['List who must reach it (application subnets, the platform server\'s egress IP, Azure services)', 'Azure portal → the resource → Networking → Public network access: Enabled from selected virtual networks and IP addresses (or Disabled with a private endpoint) → add those networks / IPs → Save', 'Test the applications; the next read verifies it'] },
  'sql-firewall-close': { label: 'Close the SQL firewall rule open to the internet / every Azure service', finding: ['sql_firewall_open', 'sql_azure_services'], kinds: ['sql'],
    steps: ['Azure portal → the SQL server → Security → Networking → Firewall rules', 'Delete the rule 0.0.0.0 - 255.255.255.255 (and untick "Allow Azure services and resources to access this server" unless a named service needs it) → add only the client IPs / a private endpoint → Save', 'The next read verifies it'] },
  'tls-min-1.2': { label: 'Set the minimum TLS version to 1.2', finding: ['tls_old'], kinds: ['storage', 'sql', 'sql_mi', 'cosmos'],
    steps: ['Check old clients (TLS 1.0 / 1.1) with the owner', 'Azure portal → the resource → Configuration (storage) / Networking → Connectivity (SQL) / Networking (Cosmos DB) → Minimum TLS version: 1.2 → Save', 'The next read verifies it'] },
  'shared-key-off': { label: 'Disallow shared key (account key) access', finding: ['shared_key'], kinds: ['storage'],
    steps: ['Move the applications to Entra ID (managed identity) or user-delegation SAS first - an account key gives full access', 'Azure portal → the storage account → Settings → Configuration → Allow storage account key access: Disabled → Save', 'The next read verifies it'] },
  'soft-delete-on': { label: 'Turn soft delete on', finding: ['no_soft_delete'], kinds: ['storage', 'keyvault', 'backup_vault'],
    steps: ['Storage: Azure portal → the account → Data protection → Enable soft delete for blobs (and containers), a retention of 7-30 days → Save', 'Key Vault: soft delete is set when created - a vault without it is re-created and its secrets moved (plan with the owner)', 'Backup vault: Properties → Security settings → Soft delete: On → Save', 'The next read verifies it'] },
  'kv-purge-protection': { label: 'Turn purge protection on (Key Vault)', finding: ['kv_no_purge'], kinds: ['keyvault'],
    steps: ['Note: once on, purge protection cannot be turned off - a deleted vault or secret stays recoverable for the retention period', 'Azure portal → the Key Vault → Settings → Properties → Purge protection: Enable → Save', 'The next read verifies it'] },
};

/* ---------- reading a property bag defensively: keys matched without case, a missing key is null */
function get(o, path) {
  let cur = o;
  for (const k of String(path).split('.')) {
    if (cur == null || typeof cur !== 'object') return null;
    if (Object.prototype.hasOwnProperty.call(cur, k)) { cur = cur[k]; continue; }
    const lk = k.toLowerCase(), hit = Object.keys(cur).find((x) => x.toLowerCase() === lk);
    cur = hit === undefined ? null : cur[hit];
  }
  return cur === undefined ? null : cur;
}
const bool = (v) => (v === true || v === false ? v : /^(true|false)$/i.test(String(v == null ? '' : v)) ? /^true$/i.test(String(v)) : null);
const str = (v) => (v == null || v === '' ? null : typeof v === 'object' ? null : String(v));
const arr = (v) => (Array.isArray(v) ? v : []);
const props = (x) => { let p = x && x.properties; if (typeof p === 'string') { try { p = JSON.parse(p); } catch (e) { p = null; /* not JSON: every property "not reported" */ } } return p && typeof p === 'object' ? p : {}; };
// TLS versions in every spelling Azure uses: TLS1_0 / TLS1_2 (storage), 1.0 / 1.2 / None (SQL), Tls / Tls11 / Tls12 (Cosmos DB)
function tlsVer(v) { if (v == null || v === '') return null; const s = low(v); if (s === 'none' || s === 'tls') return 1.0; const m = /(\d)[._]?(\d)/.exec(s); return m ? Number(m[1] + '.' + m[2]) : null; }
// a region in any form ("UAE North" from Cosmos DB, "uaenorth" elsewhere)
const region = (v) => low(v).replace(/[\s_-]+/g, '') || null;
function inKingdom(loc, list) { const r = region(loc); if (!r || r === 'global') return null; return /^saudiarabia/.test(r) || (list || []).map(region).includes(r); }
const DEFAULT_KINGDOM = ['saudiarabiacentral', 'saudiarabiaeast'];

/* ---------- the analysis: every store normalised, its findings with their reasons */
function analyse(sn, opts = {}) {
  const R = (sn && sn.raw) || {}, sec = (sn && sn.sections) || {}, KL = (opts.kingdom && opts.kingdom.length ? opts.kingdom : DEFAULT_KINGDOM);
  const read = (k) => !!sec[k] && sec[k].ok !== false, rows = (k) => (read(k) ? R[k] || [] : []);
  const subName = {}; for (const s of R.subs || []) subName[low(s.subscriptionId)] = s.name;
  // the joins: blob service per account, databases / firewall rules / TDE per SQL server, backup instances per resource
  const blobOf = {}; for (const b of rows('ds_blobsvc')) blobOf[low(b.id).split('/blobservices/')[0]] = props(b);
  const tdeOf = {}; for (const t of rows('ds_sqltde')) tdeOf[low(t.id).split('/transparentdataencryption/')[0]] = str(t.state);
  const dbOf = {}; for (const d of rows('ds_sqldb')) { const p = props(d), srv = low(d.id).split('/databases/')[0]; (dbOf[srv] = dbOf[srv] || []).push({ name: clip(d.name, 128), sku: str(d.sku), tier: str(d.tier),
    status: str(get(p, 'status')), backup_redundancy: str(get(p, 'currentBackupStorageRedundancy')) || str(get(p, 'requestedBackupStorageRedundancy')), tde: read('ds_sqltde') ? (tdeOf[low(d.id)] || null) : null }); }
  const fwOf = {}; for (const f of rows('ds_sqlfw')) { const srv = low(f.id).split('/firewallrules/')[0]; (fwOf[srv] = fwOf[srv] || []).push({ name: clip(f.name, 128), start: str(f.start), end: str(f.end) }); }
  // firewall rules are known only when the section was read AND Resource Graph returned rules at all (a tenant whose index holds none
  // cannot tell "no rule" from "not indexed": said, never assumed closed)
  const fwKnown = read('ds_sqlfw') && rows('ds_sqlfw').length > 0;
  const dpOf = new Set(rows('ds_dpbackup').map((x) => low(x.res)).filter(Boolean));
  const rsOf = new Set(read('backup') ? (R.backup || []).map((x) => low(x.vm)).filter(Boolean) : []);
  const bkRead = read('ds_dpbackup') && read('backup');
  const stores = [], seen = new Set();
  const add = (kind, x, n) => {
    const id = low(x.id); if (!id || seen.has(id)) return; seen.add(id);
    const F = [], f = (code, reason, sev) => F.push({ code, sev: sev || FINDINGS[code].sev, title: FINDINGS[code].title, reason, plan: FINDINGS[code].plan });
    const locs = (n.locations && n.locations.length ? n.locations : [x.location]).map(region).filter(Boolean);
    const ks = locs.map((l) => inKingdom(l, KL)), ik = !ks.length ? null : ks.some((v) => v === false) ? false : ks.every((v) => v === true) ? true : null;
    if (ik === false) f('outside_kingdom', 'in ' + locs.filter((l, i) => ks[i] === false).join(', ') + ' - not a region inside the Kingdom' + (KL.length ? ' (' + KL.join(', ') + ' and saudiarabia*)' : '') + '; PDPL needs a transfer basis for personal data and NCA ECC / CCC expect it hosted in the Kingdom');
    for (const g of n.findings || []) f(g[0], g[1], g[2]);
    F.sort((a, b) => SEV_RANK[b.sev] - SEV_RANK[a.sev] || a.code.localeCompare(b.code));
    const tags = x.tags && typeof x.tags === 'object' ? x.tags : {};
    stores.push(Object.assign({ id, kind, kind_label: KIND_LABEL[kind], name: clip(x.name, 128), subscription: low(x.subscriptionId), subscription_name: subName[low(x.subscriptionId)] || null, resource_group: clip(x.resourceGroup, 90),
      location: region(x.location), locations: locs, in_kingdom: ik, sku: str(x.sku) || null, tier: str(x.tier) || null, public: n.public === undefined ? null : n.public, public_why: n.public_why || null,
      network: n.network || null, tls_min: n.tls || null, encryption: n.encryption || null, backup: n.backup || { state: 'not applicable', why: '' }, details: n.details || {}, created: n.created || null, tags,
      findings: F, worst: F.length ? F[0].sev : null, high: F.filter((y) => y.sev === 'high').length }, n.extra || {}));
  };
  // ---- storage accounts
  for (const x of rows('ds_storage')) {
    const p = props(x), pna = str(get(p, 'publicNetworkAccess')), acl = str(get(p, 'networkAcls.defaultAction')), pe = arr(get(p, 'privateEndpointConnections')).length;
    const anon = bool(get(p, 'allowBlobPublicAccess')), tls = str(get(p, 'minimumTlsVersion')), sk = get(p, 'allowSharedKeyAccess'), ksrc = str(get(p, 'encryption.keySource'));
    const open = low(pna) === 'disabled' ? false : acl == null ? null : low(acl) === 'allow';
    const bp = blobOf[low(x.id)], sd = bp ? bool(get(bp, 'deleteRetentionPolicy.enabled')) : null, ver = bp ? bool(get(bp, 'isVersioningEnabled')) : null;
    const fs = [];
    if (anon === true) fs.push(['public_blob', 'allowBlobPublicAccess is true: a container set to "blob" or "container" access is readable by anyone on the internet, without a sign-in']);
    if (open === true) fs.push(['open_network', 'public network access ' + (pna ? pna.toLowerCase() : 'not set') + ', network rules default action Allow - every network can reach it' + (pe ? ' (it also has ' + pe + ' private endpoint(s))' : '')]);
    const tv = tlsVer(tls); if (tv != null && tv < 1.2) fs.push(['tls_old', 'minimumTlsVersion ' + tls + ' - clients may connect with TLS ' + tv.toFixed(1)]);
    if (sk === true || sk === 'true') fs.push(['shared_key', 'allowSharedKeyAccess is true: the account keys (full access to all data) work']);
    else if (sk == null && Object.keys(p).length) fs.push(['shared_key', 'allowSharedKeyAccess is not set - Azure treats that as allowed: the account keys (full access to all data) work']);
    if (sd === false) fs.push(['no_soft_delete', 'blob soft delete is off: a deleted or overwritten blob cannot be recovered']);
    if (low(ksrc) === 'microsoft.storage') fs.push(['no_cmk', 'encryption with Microsoft-managed keys (keySource Microsoft.Storage) - a customer-managed key in Key Vault gives control over the key']);
    const prot = dpOf.has(low(x.id)) || rsOf.has(low(x.id));
    const backup = !bkRead ? { state: 'not read', why: 'the Azure Backup sections were not read with this credential' } : prot ? { state: 'yes', why: dpOf.has(low(x.id)) ? 'an Azure Backup instance protects its blobs' : 'a protected file share in a Recovery Services vault' } : { state: 'no', why: 'no Azure Backup instance (blobs) or protected file share for this account in the vaults read' };
    if (backup.state === 'no') fs.push(['not_backed_up', backup.why + (sd === true || ver === true ? ' (soft delete / versioning only protect against deletion, not a lost account or region)' : '')]);
    add('storage', x, { findings: fs, public: anon === true || open === true ? true : open === false ? false : null,
      public_why: anon === true ? 'anonymous blob access allowed' : open === true ? 'open to all networks' : open === false ? (low(pna) === 'disabled' ? 'public network access disabled' : 'selected networks only' + (pe ? ', ' + pe + ' private endpoint(s)' : '')) : 'network rules not reported',
      network: { public_network_access: pna, default_action: acl, private_endpoints: pe }, tls, encryption: { key_source: ksrc, cmk: ksrc ? low(ksrc) === 'microsoft.keyvault' : null }, backup, created: str(get(p, 'creationTime')),
      details: { kind: str(x.kind), access_tier: str(get(p, 'accessTier')), allow_blob_public_access: anon, https_only: bool(get(p, 'supportsHttpsTrafficOnly')), allow_shared_key_access: sk == null ? null : bool(sk),
        hns: bool(get(p, 'isHnsEnabled')), blob_soft_delete: sd, blob_soft_delete_days: bp ? get(bp, 'deleteRetentionPolicy.days') : null, versioning: ver, blob_service: bp ? 'read' : read('ds_blobsvc') ? 'not reported' : 'not read' } });
  }
  // ---- Azure SQL servers (databases, firewall rules, TDE)
  for (const x of rows('ds_sql')) {
    if (/analytics/i.test(x.kind || '')) continue;   // a Synapse workspace's server is not a SQL server of its own
    const p = props(x), id = low(x.id), pna = str(get(p, 'publicNetworkAccess')), tls = str(get(p, 'minimalTlsVersion')), aad = bool(get(p, 'administrators.azureADOnlyAuthentication')), pe = arr(get(p, 'privateEndpointConnections')).length;
    const rules = fwOf[id] || [], dbs = dbOf[id] || [], closed = low(pna) === 'disabled';
    const any = rules.filter((r) => r.start === '0.0.0.0' && r.end === '255.255.255.255'), az = rules.filter((r) => r.start === '0.0.0.0' && r.end === '0.0.0.0');
    const fs = [];
    if (!closed && fwKnown && any.length) fs.push(['sql_firewall_open', 'firewall rule ' + any.map((r) => '"' + r.name + '"').join(', ') + ' allows 0.0.0.0 - 255.255.255.255 with public network access ' + (pna || 'on') + ': the login page is reachable from the whole internet']);
    if (!closed && fwKnown && az.length) fs.push(['sql_azure_services', '"Allow Azure services" (0.0.0.0 - 0.0.0.0) lets any Azure resource, in any customer\'s subscription, reach the login page']);
    const tv = tlsVer(tls); if (tv != null && tv < 1.2) fs.push(['tls_old', 'minimalTlsVersion ' + tls + (low(tls) === 'none' ? ' - no minimum' : '')]);
    if (aad === false) fs.push(['aad_only_off', 'azureADOnlyAuthentication is false: SQL logins with passwords are accepted beside Entra ID']);
    const off = dbs.filter((d) => low(d.tde) === 'disabled'); if (off.length) fs.push(['tde_off', 'transparent data encryption is Disabled on ' + off.map((d) => d.name).join(', ')]);
    add('sql', x, { findings: fs, public: closed ? false : !fwKnown ? null : any.length ? true : false,
      public_why: closed ? 'public network access disabled' : !fwKnown ? 'firewall rules not read' : any.length ? 'firewall open to the internet' : az.length ? 'firewall allows every Azure service' : rules.length ? rules.length + ' firewall rule(s), none open to the internet' : 'no firewall rule: only private endpoints / VNet rules',
      network: { public_network_access: pna, private_endpoints: pe, firewall: fwKnown ? rules.map((r) => ({ name: r.name, start: r.start, end: r.end })) : null }, tls, backup: { state: 'built-in', why: 'automatic backups with point-in-time restore (Azure SQL)' + (dbs.some((d) => d.backup_redundancy) ? ', redundancy ' + [...new Set(dbs.map((d) => d.backup_redundancy).filter(Boolean))].join(' / ') : '') },
      encryption: { tde: dbs.length && read('ds_sqltde') ? (off.length ? 'off on ' + off.length : dbs.every((d) => low(d.tde) === 'enabled') ? 'on' : 'partly reported') : 'not read', cmk: null },
      details: { version: str(get(p, 'version')), state: str(get(p, 'state')), entra_only: aad, databases_read: read('ds_sqldb'), firewall_read: fwKnown, tde_read: read('ds_sqltde') && rows('ds_sqltde').length > 0 },
      extra: { databases: dbs.map((d) => ({ name: d.name, sku: d.sku, tier: d.tier, status: d.status, tde: d.tde, backup_redundancy: d.backup_redundancy })) } });
  }
  // ---- SQL Managed Instances
  for (const x of rows('ds_sqlmi')) {
    const p = props(x), pub = bool(get(p, 'publicDataEndpointEnabled')), tls = str(get(p, 'minimalTlsVersion')), aad = bool(get(p, 'administrators.azureADOnlyAuthentication')), fs = [];
    if (pub === true) fs.push(['open_network', 'the public data endpoint is enabled (port 3342) - reachable from the internet, subject to the subnet\'s NSG']);
    const tv = tlsVer(tls); if (tv != null && tv < 1.2) fs.push(['tls_old', 'minimalTlsVersion ' + tls]);
    if (aad === false) fs.push(['aad_only_off', 'azureADOnlyAuthentication is false: SQL logins with passwords are accepted']);
    add('sql_mi', x, { findings: fs, public: pub, public_why: pub === true ? 'public data endpoint enabled' : pub === false ? 'VNet only (no public data endpoint)' : 'not reported', network: { public_data_endpoint: pub }, tls,
      backup: { state: 'built-in', why: 'automatic backups with point-in-time restore (Managed Instance)' }, details: { entra_only: aad, vcores: get(p, 'vCores'), storage_gb: get(p, 'storageSizeInGB'), state: str(get(p, 'state')) } });
  }
  // ---- Cosmos DB accounts
  for (const x of rows('ds_cosmos')) {
    const p = props(x), pna = str(get(p, 'publicNetworkAccess')), vnet = bool(get(p, 'isVirtualNetworkFilterEnabled')), ips = arr(get(p, 'ipRules')), pe = arr(get(p, 'privateEndpointConnections')).length;
    const tls = str(get(p, 'minimalTlsVersion')), kw = bool(get(p, 'disableKeyBasedMetadataWriteAccess')), bt = str(get(p, 'backupPolicy.type')), kvk = str(get(p, 'keyVaultKeyUri'));
    const locs = arr(get(p, 'locations')).map((l) => get(l, 'locationName')).filter(Boolean);
    const open = low(pna) === 'disabled' ? false : vnet === null && !Object.keys(p).length ? null : vnet !== true && !ips.length;
    const fs = [];
    if (open === true) fs.push(['open_network', 'public network access ' + (pna ? pna.toLowerCase() : 'on') + ', no virtual-network filter and no IP rule - every network can reach the account']);
    const tv = tlsVer(tls); if (tv != null && tv < 1.2) fs.push(['tls_old', 'minimalTlsVersion ' + tls]);
    if (kw !== true && Object.keys(p).length) fs.push(['cosmos_key_write', 'disableKeyBasedMetadataWriteAccess is ' + (kw === false ? 'false' : 'not set') + ': whoever holds an account key can change databases and containers']);
    if (!kvk && Object.keys(p).length) fs.push(['no_cmk', 'no keyVaultKeyUri - encrypted with Microsoft-managed keys']);
    add('cosmos', x, { locations: locs.length ? locs : null, findings: fs, public: open, public_why: open === true ? 'open to all networks' : open === false ? (low(pna) === 'disabled' ? 'public network access disabled' : 'filtered (' + (vnet ? 'VNet' : '') + (vnet && ips.length ? ' + ' : '') + (ips.length ? ips.length + ' IP rule(s)' : '') + ')') : 'not reported',
      network: { public_network_access: pna, vnet_filter: vnet, ip_rules: ips.length, private_endpoints: pe }, tls, encryption: { cmk: Object.keys(p).length ? !!kvk : null },
      backup: { state: bt ? 'built-in' : 'not read', why: bt ? bt + ' backup' + (bt === 'Periodic' && get(p, 'backupPolicy.periodicModeProperties.backupRetentionIntervalInHours') ? ', kept ' + get(p, 'backupPolicy.periodicModeProperties.backupRetentionIntervalInHours') + ' h' : '') : 'backup policy not reported' },
      details: { api: str(x.kind), key_based_metadata_write: kw === null ? null : !kw, local_auth_disabled: bool(get(p, 'disableLocalAuth')), consistency: str(get(p, 'consistencyPolicy.defaultConsistencyLevel')) } });
  }
  // ---- PostgreSQL / MySQL flexible servers (SSL enforcement is a server parameter, not in Resource Graph: "not read")
  for (const [kind, sk] of [['postgres', 'ds_pg'], ['mysql', 'ds_mysql']]) for (const x of rows(sk)) {
    const p = props(x), pna = str(get(p, 'network.publicNetworkAccess')), sub = str(get(p, 'network.delegatedSubnetResourceId')), days = get(p, 'backup.backupRetentionDays'), geo = str(get(p, 'backup.geoRedundantBackup'));
    const ha = str(get(p, 'highAvailability.mode')), enc = str(get(p, 'dataEncryption.type')), fs = [];
    const open = sub ? false : low(pna) === 'disabled' ? false : low(pna) === 'enabled' ? true : null;
    if (open === true) fs.push(['open_network', 'public access is enabled (no VNet integration): reachable from the internet for the IPs its firewall rules allow - the rules themselves are not in the read', 'low']);
    if (low(enc) === 'systemmanaged') fs.push(['no_cmk', 'data encryption SystemManaged (Microsoft-managed keys)']);
    add(kind, x, { findings: fs, public: open, public_why: sub ? 'private access (VNet integration)' : open === true ? 'public access enabled' : open === false ? 'public access disabled' : 'not reported',
      network: { public_network_access: pna, vnet_integration: !!sub }, tls: null, encryption: { cmk: enc ? low(enc) === 'azurekeyvault' : null },
      backup: { state: days != null ? 'built-in' : 'not read', why: days != null ? 'automatic backups kept ' + days + ' day(s)' + (geo ? ', geo-redundant ' + geo.toLowerCase() : '') : 'backup retention not reported' },
      details: { version: str(get(p, 'version')), state: str(get(p, 'state')), high_availability: ha, ssl_enforcement: 'not read (a server parameter: require_secure_transport)', storage_gb: get(p, 'storage.storageSizeGB') } });
  }
  // ---- Key Vaults (next to the data: the keys and secrets that open it)
  for (const x of rows('ds_kv')) {
    const p = props(x), sd = bool(get(p, 'enableSoftDelete')), pp = bool(get(p, 'enablePurgeProtection')), pna = str(get(p, 'publicNetworkAccess')), acl = str(get(p, 'networkAcls.defaultAction'));
    const rbac = bool(get(p, 'enableRbacAuthorization')), pe = arr(get(p, 'privateEndpointConnections')).length, fs = [];
    const open = low(pna) === 'disabled' ? false : acl == null ? (Object.keys(p).length ? true : null) : low(acl) === 'allow';
    if (sd === false) fs.push(['no_soft_delete', 'enableSoftDelete is false: a deleted key or secret is gone at once']);
    if (pp !== true && Object.keys(p).length) fs.push(['kv_no_purge', 'enablePurgeProtection is ' + (pp === false ? 'false' : 'not set (Azure omits it when off)') + ': a deleted vault or secret can be purged before the retention ends']);
    if (open === true) fs.push(['open_network', acl == null ? 'no network rules: every network can reach the vault' : 'network rules default action Allow: every network can reach the vault']);
    add('keyvault', x, { findings: fs, public: open, public_why: open === true ? 'open to all networks' : open === false ? (low(pna) === 'disabled' ? 'public network access disabled' : 'selected networks only') : 'not reported',
      network: { public_network_access: pna, default_action: acl, private_endpoints: pe }, backup: { state: 'not applicable', why: 'protected by soft delete and purge protection' },
      details: { soft_delete: sd, soft_delete_days: get(p, 'softDeleteRetentionInDays'), purge_protection: pp === true, access_model: rbac === true ? 'Azure RBAC' : rbac === false ? 'access policies' : null } });
  }
  // ---- Recovery Services / Backup vaults (they hold the copies of the data)
  for (const x of rows('ds_vaults')) {
    const p = props(x), dp = /dataprotection/i.test(x.type || x.id), sds = str(get(p, dp ? 'securitySettings.softDeleteSettings.state' : 'securitySettings.softDeleteSettings.softDeleteState'));
    const imm = str(get(p, 'securitySettings.immutabilitySettings.state')), fs = [];
    if (sds && /^(disabled|off)$/i.test(sds)) fs.push(['no_soft_delete', 'soft delete is ' + sds + ': a deleted backup is gone at once (ransomware deletes backups first)']);
    add('backup_vault', x, { findings: fs, public: null, public_why: 'not applicable', backup: { state: 'not applicable', why: 'it holds the backups' },
      details: { type: dp ? 'Backup vault (Data Protection)' : 'Recovery Services vault', soft_delete: sds, immutability: imm, redundancy: str(get(p, 'redundancySettings.standardTierStorageRedundancy')) || str(get(arr(get(p, 'storageSettings'))[0], 'type')) } });
  }
  stores.sort((a, b) => b.high - a.high || (SEV_RANK[b.worst] || -1) - (SEV_RANK[a.worst] || -1) || a.name.localeCompare(b.name));
  const kindsRead = KINDS.filter((k) => read(KIND_SECTION[k])), notRead = KINDS.filter((k) => !read(KIND_SECTION[k]));
  const D = { read: kindsRead.length > 0, at: sn ? sn.at : null, stores, kinds_read: kindsRead, kinds_not_read: notRead.map((k) => ({ kind: k, label: KIND_LABEL[k], section: KIND_SECTION[k], error: sec[KIND_SECTION[k]] ? sec[KIND_SECTION[k]].error || 'error' : 'not read yet' })),
    sections: Object.fromEntries(Object.keys(DQ).map((k) => [k, !sec[k] ? 'not read yet' : sec[k].ok === false ? (sec[k].error === 'authz' ? 'no permission' : sec[k].error || 'error') : 'read'])), fw_known: fwKnown, backup_read: bkRead, kingdom: KL };
  return D;
}

/* ---------- filters (the page, GET /azure-cloud/data-stores and the AI use the same rules) */
const TRI = ['yes', 'no', 'unknown'];
const tri = (v) => (v === true ? 'yes' : v === false ? 'no' : 'unknown');
function filterStores(L, f = {}) {
  const q = low(f.q).trim();
  return L.filter((s) => (!f.kind || s.kind === f.kind) && (!f.subscription || s.subscription === low(f.subscription) || low(s.subscription_name) === low(f.subscription)) && (!f.region || s.location === region(f.region))
    && (!f.in_kingdom || tri(s.in_kingdom) === f.in_kingdom) && (!f.public || tri(s.public) === f.public) && (!f.finding || s.findings.some((x) => x.code === f.finding))
    && (!q || low([s.name, s.resource_group, s.location, s.sku].join(' ')).includes(q)));
}
function readStoreFilters(src, body) {
  const b = body(src || {}).oneOf('kind', KINDS).str('subscription', { max: 100 }).str('region', { max: 60 }).oneOf('in_kingdom', TRI).oneOf('public', TRI).oneOf('finding', Object.keys(FINDINGS)).str('q', { max: 120 }).int('limit', { min: 1, max: 1000 });
  return b.done();
}
// what a role sees: tags for operators only (they can name people); the rest is Azure configuration
function forRole(s, op) { return Object.assign({}, s, { tags: op ? s.tags : undefined, tags_hidden: !op && Object.keys(s.tags || {}).length > 0 ? true : undefined }); }
function counts(L) {
  const by = Object.fromEntries(KINDS.map((k) => [k, L.filter((s) => s.kind === k).length]));
  const fc = {}; for (const s of L) for (const f of s.findings) fc[f.code] = (fc[f.code] || 0) + 1;
  return { total: L.length, by_kind: by, public: L.filter((s) => s.public === true).length, outside_kingdom: L.filter((s) => s.in_kingdom === false).length, in_kingdom: L.filter((s) => s.in_kingdom === true).length,
    findings_high: L.reduce((n, s) => n + s.findings.filter((f) => f.sev === 'high').length, 0), stores_high: L.filter((s) => s.high > 0).length, by_finding: fc, subscriptions: new Set(L.map((s) => s.subscription)).size };
}
// GET /azure-cloud (data_stores): the list, counts, filter options, what was not read and why
function view(D, op, notReadSubs) {
  if (!D) return { read: false, note: 'Azure has not been read yet - Refresh (or Connect Azure)', stores: [] };
  if (!D.read) return { read: false, note: 'The data stores were not read: ' + (D.kinds_not_read.every((k) => k.error === 'not read yet') ? 'the last read is from before data stores were added - press Refresh' : 'no Reader on the data services (' + [...new Set(D.kinds_not_read.map((k) => k.error))].join(', ') + ') - give zyb-azure-read the Reader role on the subscriptions'), stores: [], kinds_not_read: D.kinds_not_read };
  const L = D.stores, C = counts(L), uniq = (fn) => [...new Set(L.map(fn).filter(Boolean))].sort();
  const empty = L.length ? null : 'No data store in the ' + (D.kinds_read.length === KINDS.length ? '' : 'kinds read in the ') + 'subscriptions read (storage accounts, Azure SQL, Managed Instances, Cosmos DB, PostgreSQL, MySQL, Key Vaults, backup vaults)'
    + (notReadSubs ? ' - ' + notReadSubs + ' subscription(s) the app cannot read are not included (Coverage says which and the fix)' : '');
  return { read: true, at: D.at, counts: C, empty, stores: L.map((s) => forRole(s, op)), kinds_not_read: D.kinds_not_read, sections: D.sections, fw_known: D.fw_known, backup_read: D.backup_read, kingdom: D.kingdom,
    rules: Object.fromEntries(Object.entries(FINDINGS).map(([k, x]) => [k, { sev: x.sev, title: x.title, plan: x.plan }])), kind_labels: KIND_LABEL,
    filters: { kinds: KINDS.filter((k) => L.some((s) => s.kind === k)), subscriptions: [...new Map(L.map((s) => [s.subscription, { id: s.subscription, name: s.subscription_name || s.subscription }])).values()], regions: uniq((s) => s.location),
      findings: Object.keys(FINDINGS).filter((k) => L.some((s) => s.findings.some((f) => f.code === k))) } };
}
// GET /azure-cloud/summary (data_stores): counts only, null when not read; a kind whose section was not read is null in by_kind
function summaryOf(D) {
  if (!D || !D.read) return null;
  const C = counts(D.stores), notRead = new Set(D.kinds_not_read.map((k) => k.kind));
  const open = D.stores.filter((s) => s.findings.some((f) => f.code === 'open_network' || f.code === 'sql_firewall_open')).length;   // open to all networks or the internet
  return { total: C.total, by_kind: Object.fromEntries(KINDS.map((k) => [k, notRead.has(k) ? null : C.by_kind[k]])), public: C.public, open_network: open, outside_kingdom: C.outside_kingdom, findings_high: C.findings_high, stores_high: C.stores_high, not_read: notRead.size };
}
// the Coverage card: "N data stores in M subscriptions; K kind(s) not read"
function coverageOf(D) {
  if (!D) return null;
  const C = counts(D.stores), nr = D.kinds_not_read;
  return { read: D.read, total: C.total, subscriptions: C.subscriptions, not_read: nr.length, not_read_kinds: nr.map((k) => k.label),
    line: !D.read ? 'Data stores not read' + (nr.every((k) => k.error === 'not read yet') ? ' yet - press Refresh' : ' (no Reader on the data services)') : C.total + ' data store(s) in ' + C.subscriptions + ' subscription(s)' + (nr.length ? '; ' + nr.length + ' kind(s) not read: ' + nr.map((k) => k.label.split(' (')[0]).join(', ') : '; every kind read') };
}
// a store plan's check on the analysed read: ok = the finding is gone
function planCheck(D, p, def) {
  const s = D && D.stores.find((x) => x.id === low(p.target)); if (!s) return { ok: false, why: D && D.read ? 'not in the last read' : 'data stores not read' };
  const codes = p.finding && def.finding.includes(p.finding) ? [p.finding] : def.finding, still = s.findings.filter((f) => codes.includes(f.code));
  return { ok: !still.length, why: still.length ? still.map((f) => f.title).join('; ') + ' - still in the last read' : 'no longer in the last read (' + codes.map((c) => FINDINGS[c].title).join(' / ') + ')' };
}
// for the AI: no tag, the findings with their reasons and the plan kind that fixes each
const forModel = (s) => ({ id: s.id, kind: s.kind, name: s.name, subscription: s.subscription_name || s.subscription, resource_group: s.resource_group, location: s.location, locations: s.locations, in_kingdom: s.in_kingdom,
  sku: s.sku, public: s.public, public_why: s.public_why, tls_min: s.tls_min, backup: s.backup, network: s.network, findings: s.findings.map((f) => ({ code: f.code, sev: f.sev, title: f.title, reason: f.reason, plan_kind: f.plan })) });

module.exports = { DQ, SEC_LABEL, KINDS, KIND_LABEL, KIND_SECTION, FINDINGS, STORE_PLANS, STORE_ID, TRI, analyse, filterStores, readStoreFilters, view, summaryOf, coverageOf, planCheck, forModel, inKingdom, tlsVer, get, DEFAULT_KINGDOM };
