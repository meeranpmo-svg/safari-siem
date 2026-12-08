// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// A fake Azure (sign-in, Resource Graph, Resource Manager) with SYNTHETIC servers, for tests/azure-cloud.test.js and the page test.
const SUB2 = '55555555-5555-4555-8555-555555555555', SUB3 = '66666666-6666-4666-8666-666666666666', SUB4 = '77777777-7777-4777-8777-777777777777';
const SUB = '11111111-1111-4111-8111-111111111111', TEN = '22222222-2222-4222-8222-222222222222', APP = '33333333-3333-4333-8333-333333333333', APP2 = '44444444-4444-4444-8444-444444444444';
const VM = (n) => '/subscriptions/' + SUB + '/resourcegroups/rg-syn/providers/microsoft.compute/virtualmachines/' + n;
const NSG = '/subscriptions/' + SUB + '/resourcegroups/rg-syn/providers/microsoft.network/networksecuritygroups/nsg-syn';
const PIP = '/subscriptions/' + SUB + '/resourcegroups/rg-syn/providers/microsoft.network/publicipaddresses/pip-web';

const DSQ = [['ds_dpbackup', /backupvaults\/backupinstances/], ['ds_vaults', /'microsoft\.recoveryservices\/vaults', 'microsoft\.dataprotection\/backupvaults'/], ['ds_blobsvc', /storageaccounts\/blobservices/],
  ['ds_storage', /microsoft\.storage\/storageaccounts'/], ['ds_sqltde', /transparentdataencryption/], ['ds_sqlfw', /servers\/firewallrules/], ['ds_sqldb', /microsoft\.sql\/servers\/databases'/],
  ['ds_sql', /microsoft\.sql\/servers'/], ['ds_sqlmi', /managedinstances/], ['ds_cosmos', /documentdb/], ['ds_pg', /dbforpostgresql/], ['ds_mysql', /dbformysql/], ['ds_kv', /keyvault\/vaults/]];
function fakeAzure(calls, o = {}) {
  return async (url, req) => {
    calls.push({ url, method: req.method, body: req.body, auth: req.headers && req.headers.Authorization });
    if (/oauth2\/v2\.0\/token$/.test(url)) { const f = new URLSearchParams(req.body);
      // Microsoft's error answer: the AADSTS code in error_codes and error_description (o.echoSecret: a description that, against
      // all expectation, carries the secret - the platform must still never show it)
      if (o.aadsts) return { status: o.aadsts === 7000215 || o.aadsts === 7000222 ? 401 : 400, json: { error: 'invalid_request', error_codes: o.noCodes ? undefined : [o.aadsts],
        error_description: 'AADSTS' + o.aadsts + ': synthetic description' + (o.echoSecret ? ' client_secret=' + f.get('client_secret') + ' ' + f.get('client_secret') : '') + '.\r\nTrace ID: 00000000-synthetic\r\nCorrelation ID: 00000000-synthetic' } };
      return /Synthetic-(Read|Act)/.test(f.get('client_secret')) ? { status: 200, json: { access_token: 'bearer-' + f.get('client_id').slice(0, 4) } } : { status: 401, json: {} }; }
    if (/ResourceGraph/.test(url)) {
      const q = JSON.parse(req.body).query, R = (data) => ({ status: 200, json: { data } });
      // the data stores (engine/azure-datastores.js): o.dataStores[section] rows (none unless a test gives them), o.dsStatus[section] an
      // HTTP status that refuses that section only
      const ds = DSQ.find(([, re]) => re.test(q));
      if (ds) { const st = (o.dsStatus || {})[ds[0]]; return st ? { status: st, json: {} } : R((o.dataStores || {})[ds[0]] || []); }
      if (/securescores/.test(q) && o.noDefender) return { status: 403, json: {} };
      if (/resources\/subscriptions/.test(q)) { const subs = JSON.parse(req.body).subscriptions, can = o.readerSubs || [SUB];
        if (subs && /limit 1/.test(q)) return subs.every((x) => can.includes(x)) ? R(subs.map((x) => ({ subscriptionId: x }))) : (o.readerStatus ? { status: o.readerStatus, json: {} } : R([]));
        return R([{ subscriptionId: SUB, name: 'Safari Production (synthetic)' }]); }
      if (/limit 1/.test(q) && o.dataStatus && o.dataStatus[(/securescores/.test(q) && 'defender') || (/protecteditems/.test(q) && 'backup') || (/patchassessment/.test(q) && 'updates') || (/advisor/.test(q) && 'advisor')] !== undefined) {
        const st = o.dataStatus[(/securescores/.test(q) && 'defender') || (/protecteditems/.test(q) && 'backup') || (/patchassessment/.test(q) && 'updates') || 'advisor'];
        return st === 'empty' ? R([]) : { status: st, json: {} }; }
      // the kinds beyond standalone VMs (o.vmssVms, o.scaleSets, o.arc, o.arcExt, o.classic, o.shutdown) - none unless a test gives them
      if (/virtualmachinescalesets\/virtualmachines'/.test(q)) return R(o.vmssVms || []);
      if (/virtualmachinescalesets'/.test(q)) return R(o.scaleSets || []);
      if (/hybridcompute\/machines\/extensions/.test(q)) return R(o.arcExt || []);
      if (/hybridcompute\/machines'/.test(q) && !/patch/.test(q)) return R(o.arc || []);
      if (/classiccompute/.test(q)) return R(o.classic || []);
      if (/devtestlab\/schedules/.test(q)) return R(o.shutdown || []);
      // o.endlessVmPages: every page of the VM query says there is another (the page cap must stop it and report it)
      if (/virtualmachines'/.test(q) && !/patch/.test(q) && o.endlessVmPages) return { status: 200, json: { data: o.vms || [], $skipToken: 'more-synthetic' } };
      if (/virtualmachines'/.test(q) && !/patch/.test(q)) return R(o.vms || [
        { id: VM('web-syn'), name: 'web-syn', location: 'uaenorth', resourceGroup: 'rg-syn', subscriptionId: SUB, tags: { owner: 'a.syn' }, osType: 'Windows', osName: 'Windows Server 2022', vmSize: 'Standard_D4s_v5', powerState: 'PowerState/running', licenseType: '' },
        { id: VM('app-syn'), name: 'app-syn', location: 'uaenorth', resourceGroup: 'rg-syn', subscriptionId: SUB, tags: {}, osType: 'Linux', vmSize: 'Standard_B2s', powerState: 'PowerState/stopped' },
        { id: VM('db-syn'), name: 'db-syn', location: 'westeurope', resourceGroup: 'rg-syn', subscriptionId: SUB, tags: { owner: 'b.syn' }, osType: 'Windows', vmSize: 'Standard_E8s_v5', powerState: 'PowerState/deallocated', licenseType: 'Windows_Server' }]);
      if (/networkinterfaces/.test(q)) return R(o.nics || [{ vm: VM('web-syn'), nsg: NSG, privateIp: '10.50.0.4', publicIpId: PIP, subnet: '' }, { vm: VM('app-syn'), nsg: '', privateIp: '10.50.0.5', publicIpId: '', subnet: '' }, { vm: VM('db-syn'), nsg: '', privateIp: '10.50.1.9', publicIpId: '', subnet: '' }]);
      if (/publicipaddresses/.test(q)) return R([{ id: PIP, name: 'pip-web', ip: '203.0.113.10', attached: 'x', sku: 'Standard' }, { id: PIP + '2', name: 'pip-old', ip: '203.0.113.11', attached: '', sku: 'Standard', resourceGroup: 'rg-syn' }]);
      if (/compute\/disks/.test(q)) return R(o.disks || [{ id: 'd1', name: 'web-os', managedBy: VM('web-syn'), state: 'Attached', sizeGb: 128 }, { id: 'd2', name: 'old-data', managedBy: '', state: 'Unattached', sizeGb: 512, sku: 'Premium_LRS', resourceGroup: 'rg-syn' }]);
      if (/networksecuritygroups/.test(q)) return R(o.nsg || [{ nsg: NSG, rule: 'allow-rdp', port: '3389', ports: [], subnets: [] }]);
      if (/protecteditems/.test(q)) return R((o.backups || [{ vm: VM('db-syn'), lastBackup: new Date(Date.now() - 3600000).toISOString(), health: 'Passed', state: 'Protected' }]));
      if (/patchassessmentresults/.test(q)) return R(o.patches || [{ vm: VM('web-syn'), critical: 3, security: 2, other: 1 }, { vm: VM('app-syn'), critical: 0, security: 0 }]);
      if (/advisor/.test(q)) return R([{ res: VM('db-syn'), category: 'Cost', impact: 'High', problem: 'Right-size or shutdown underutilized virtual machines', savings: 412.5, currency: 'USD', targetSku: 'Standard_E4s_v5' }]);
      if (/securescores/.test(q)) return R([{ subscriptionId: SUB, current: 31.5, max: 45 }]);
      if (/assessments/.test(q)) return R([{ res: VM('web-syn'), name: 'Management ports should be closed', severity: 'High' }]);
      return R([]);
    }
    // ARM: the subscriptions the app can see (GET only)
    if (/\/subscriptions\?api-version/.test(url) && req.method === 'GET') return { status: 200, json: { value: (o.visible || [{ id: SUB, name: 'Safari Production (synthetic)' }]).map((x) => ({ subscriptionId: x.id, displayName: x.name, state: 'Enabled' })) } };
    if (/\/(start|powerOff|deallocate|restart)\?api-version/.test(url)) return { status: o.actStatus || 202, json: null, text: '' };
    // Azure Monitor metrics (GET, per resource): o.metrics(resourceId, query) → { status, json } (default: no data - 404)
    if (/\/providers\/Microsoft\.Insights\/metrics\?api-version=2023-10-01&/.test(url) && req.method === 'GET') { const u = new URL(url), id = u.pathname.split('/providers/Microsoft.Insights/metrics')[0]; return o.metrics ? o.metrics(id, u.searchParams) : { status: 404, json: null }; }
    // the sizes of a region (GET): o.sizes (default: 403 - the table is used)
    if (/\/providers\/Microsoft\.Compute\/locations\/[a-z0-9]+\/vmSizes\?api-version=2024-07-01$/.test(url) && req.method === 'GET') return o.sizes ? { status: 200, json: { value: o.sizes } } : { status: 403, json: {} };
    return { status: 404, json: null };
  };
}

// Azure Monitor's answer for one resource: hourly points from fn(i) → { cpu, cpuMax, mem, os, data, netIn, netOut } (a field left out = no value)
function metricsAnswer(params, fn) {
  const [from, to] = String(params.get('timespan')).split('/'), step = params.get('interval') === 'PT5M' ? 300000 : 3600000, t0 = Date.parse(from), n = Math.round((Date.parse(to) - t0) / step);
  const pts = (pick) => Array.from({ length: n }, (_, i) => Object.assign({ timeStamp: new Date(t0 + i * step).toISOString() }, pick(fn(i, t0 + i * step) || {})));
  const M = (name, pick) => ({ name: { value: name }, timeseries: [{ data: pts(pick) }], errorCode: 'Success' });
  return { status: 200, json: { value: [M('Percentage CPU', (x) => (x.cpu == null ? {} : { average: x.cpu, maximum: x.cpuMax == null ? x.cpu : x.cpuMax })), M('Available Memory Bytes', (x) => (x.mem == null ? {} : { average: x.mem, minimum: x.mem })),
    M('OS Disk IOPS Consumed Percentage', (x) => (x.os == null ? {} : { average: x.os })), M('Data Disk IOPS Consumed Percentage', (x) => (x.data == null ? {} : { average: x.data })),
    M('Network In Total', (x) => (x.netIn == null ? {} : { total: x.netIn })), M('Network Out Total', (x) => (x.netOut == null ? {} : { total: x.netOut }))] } };
}

// SYNTHETIC data stores (engine/azure-datastores.js), one or more of every kind, as Resource Graph returns them (properties whole; one
// account with lower-case keys - another API version's shape). o.<section> replaces a section's rows, o.tags the first account's tags.
const DSRG = '/subscriptions/' + SUB + '/resourceGroups/rg-data/providers/';
const ST = (n) => DSRG + 'Microsoft.Storage/storageAccounts/' + n, SQL = DSRG + 'Microsoft.Sql/servers/sql-syn';
const DSID = { pub: ST('stpublicsyn'), ksa: ST('stksasyn'), noregion: ST('stnoregion'), sql: SQL, mi: DSRG + 'Microsoft.Sql/managedInstances/mi-syn', cosmos: DSRG + 'Microsoft.DocumentDB/databaseAccounts/cosmos-syn',
  pg: DSRG + 'Microsoft.DBforPostgreSQL/flexibleServers/pg-syn', mysql: DSRG + 'Microsoft.DBforMySQL/flexibleServers/mysql-syn', kv: DSRG + 'Microsoft.KeyVault/vaults/kv-syn', rsv: DSRG + 'Microsoft.RecoveryServices/vaults/rsv-syn' };
function dataStoresFixture(o = {}) {
  const base = (id, name, location, extra) => Object.assign({ id, name, location, resourceGroup: 'rg-data', subscriptionId: SUB, tags: {} }, extra);
  return Object.assign({
    ds_storage: [base(DSID.pub, 'stpublicsyn', 'westeurope', { tags: o.tags || { owner: 'a.syn' }, kind: 'StorageV2', sku: 'Standard_LRS', properties: { allowBlobPublicAccess: true, minimumTlsVersion: 'TLS1_0', allowSharedKeyAccess: true,
        supportsHttpsTrafficOnly: true, publicNetworkAccess: 'Enabled', networkAcls: { defaultAction: 'Allow' }, encryption: { keySource: 'Microsoft.Storage' }, creationTime: '2025-01-01T00:00:00Z' } }),
      base(DSID.ksa, 'stksasyn', 'saudiarabiacentral', { kind: 'StorageV2', sku: 'Standard_ZRS', properties: { allowBlobPublicAccess: false, minimumTlsVersion: 'TLS1_2', allowSharedKeyAccess: false, publicNetworkAccess: 'Enabled',
        networkAcls: { defaultAction: 'Deny' }, privateEndpointConnections: [{ id: 'pe-syn' }], encryption: { keySource: 'Microsoft.Keyvault' } } }),
      base(DSID.noregion, 'stnoregion', '', { kind: 'StorageV2', sku: 'Standard_LRS', properties: { allowblobpublicaccess: false, minimumtlsversion: 'TLS1_2', allowsharedkeyaccess: false, networkacls: { defaultaction: 'Deny' } } })],
    ds_blobsvc: [{ id: DSID.pub + '/blobServices/default', properties: { deleteRetentionPolicy: { enabled: false }, isVersioningEnabled: false } }, { id: DSID.ksa + '/blobServices/default', properties: { deleteRetentionPolicy: { enabled: true, days: 14 }, isVersioningEnabled: true } }],
    ds_sql: [base(SQL, 'sql-syn', 'uaenorth', { kind: 'v12.0', properties: { publicNetworkAccess: 'Enabled', minimalTlsVersion: '1.0', administrators: { azureADOnlyAuthentication: false }, version: '12.0' } })],
    ds_sqldb: [{ id: SQL + '/databases/claims-db', name: 'claims-db', location: 'uaenorth', sku: 'GP_Gen5_2', tier: 'GeneralPurpose', properties: { status: 'Online', currentBackupStorageRedundancy: 'Geo' } }],
    ds_sqlfw: [{ id: SQL + '/firewallRules/AllowAll', name: 'AllowAll', start: '0.0.0.0', end: '255.255.255.255' }, { id: SQL + '/firewallRules/AllowAllWindowsAzureIps', name: 'AllowAllWindowsAzureIps', start: '0.0.0.0', end: '0.0.0.0' }],
    ds_sqltde: [{ id: SQL + '/databases/claims-db/transparentDataEncryption/current', state: 'Disabled' }],
    ds_sqlmi: [base(DSID.mi, 'mi-syn', 'saudiarabiacentral', { sku: 'GP_Gen5', tier: 'GeneralPurpose', properties: { publicDataEndpointEnabled: false, minimalTlsVersion: '1.2', administrators: { azureADOnlyAuthentication: true } } })],
    ds_cosmos: [base(DSID.cosmos, 'cosmos-syn', 'saudiarabiacentral', { kind: 'GlobalDocumentDB', properties: { publicNetworkAccess: 'Enabled', isVirtualNetworkFilterEnabled: false, ipRules: [], disableKeyBasedMetadataWriteAccess: false,
      backupPolicy: { type: 'Continuous' }, locations: [{ locationName: 'Saudi Arabia Central' }, { locationName: 'UAE North' }], minimalTlsVersion: 'Tls12' } })],
    ds_pg: [base(DSID.pg, 'pg-syn', 'uaenorth', { sku: 'Standard_D2s_v3', tier: 'GeneralPurpose', properties: { network: { publicNetworkAccess: 'Enabled' }, backup: { backupRetentionDays: 7, geoRedundantBackup: 'Disabled' }, highAvailability: { mode: 'Disabled' }, version: '16', dataEncryption: { type: 'SystemManaged' } } })],
    ds_mysql: [base(DSID.mysql, 'mysql-syn', 'saudiarabiacentral', { sku: 'Standard_B1ms', tier: 'Burstable', properties: { network: { publicNetworkAccess: 'Disabled', delegatedSubnetResourceId: DSRG + 'Microsoft.Network/virtualNetworks/vnet-syn/subnets/db' }, backup: { backupRetentionDays: 35 }, version: '8.0.21' } })],
    ds_kv: [base(DSID.kv, 'kv-syn', 'uaenorth', { properties: { enableSoftDelete: true, softDeleteRetentionInDays: 90, enableRbacAuthorization: true, publicNetworkAccess: 'Enabled' } })],
    ds_vaults: [base(DSID.rsv, 'rsv-syn', 'uaenorth', { type: 'microsoft.recoveryservices/vaults', sku: 'RS0', properties: { securitySettings: { softDeleteSettings: { softDeleteState: 'Disabled' } }, redundancySettings: { standardTierStorageRedundancy: 'GeoRedundant' } } })],
    ds_dpbackup: [{ res: DSID.ksa.toLowerCase(), ds: 'Microsoft.Storage/storageAccounts/blobServices', status: 'ProtectionConfigured' }],
  }, o.sections || {});
}

module.exports = { fakeAzure, metricsAnswer, dataStoresFixture, DSID, SUB, SUB2, SUB3, SUB4, TEN, APP, APP2, VM, NSG };
