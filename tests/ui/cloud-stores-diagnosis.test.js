// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Cloud Data Stores (cloud-stores.html) - "Azure added but nothing to see": the diagnosis block over the REAL SIEM routes AND the REAL
// collector (engine/collect/cloud-data.js) with Azure STUBBED and IT Asset Management (the discovery client) STUBBED, SYNTHETIC data only.
//  1. nothing connected here, Azure Cloud Servers connected: the headline says so, the steps say what is off, its storage accounts are
//     listed as "seen in Azure Cloud Servers - content not scanned yet" (no credential is copied from it);
//  2. an administrator switches Azure on with a dedicated app and the egress IP (a bad IP is refused naming azure.egress_ip): "Saved" and
//     a "Scan now" prompt because nothing was scanned yet;
//  3. after the scan: one account read, the refused ones stay rows "not scanned: <cause>" with the exact fix - Storage Blob Data Reader
//     with the account's resource id, the storage firewall with the egress IP, DNS, no connection;
//  4. a viewer sees the diagnosis, no Connect tab; a hostile account name stays text; no page error.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node cloud-stores-diagnosis.test.js
const http = require('http'), fs = require('fs'), os = require('os'), path = require('path'), crypto = require('crypto');
const DASH = path.resolve(__dirname, '../../ui');
const SIEM = process.env.SENTRA_SIEM_DIR || path.resolve(__dirname, '../../backend/siem');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentra-cdd-ui-')), keyFile = path.join(dir, 'secrets.key');
fs.writeFileSync(keyFile, crypto.randomBytes(32).toString('hex'), { mode: 0o440 }); process.env.SENTRA_SIEM_SECRETS_KEY = keyFile;
const SF = require(path.join(SIEM, 'engine/secretfile')); SF._reset();
const R = require(path.join(SIEM, 'engine/collect/cloud-data-routes'));
const { createState } = require(path.join(SIEM, 'engine/soc/state'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const RANK = { viewer: 1, analyst: 2, operator: 3, admin: 4 }; let ROLE = 'admin';
const SUB = '00000000-0000-4000-8000-000000000001', APP = '00000000-0000-4000-8000-0000000000bb', IP = '192.0.2.10', XSS = 'synx<img src=x onerror="window.__xss=1">';
const RID = (a) => `/subscriptions/${SUB}/resourceGroups/rg-data/providers/Microsoft.Storage/storageAccounts/${a}`;
const json = (o) => ({ status: 200, headers: { 'content-type': 'application/json' }, body: JSON.stringify(o) });
const xml = (s) => ({ status: 200, headers: { 'content-type': 'application/xml' }, body: '<?xml version="1.0" encoding="UTF-8"?>' + s });
const azErr = (status, code, msg) => ({ status, headers: {}, body: `<?xml version="1.0"?><Error><Code>${code}</Code><Message>${msg}</Message></Error>` });
async function azure(req) {
  const u = new URL(req.url), h = u.hostname;
  if (h === 'login.microsoftonline.com') return json({ access_token: 'SYNTHETIC-TOKEN', expires_in: 3600 });
  if (h === 'management.azure.com') {
    if (u.pathname === '/subscriptions') return json({ value: [{ subscriptionId: SUB, state: 'Enabled' }] });
    return json({ value: ['synok', 'synperm', 'synfw', 'syndns'].map((a) => ({ id: RID(a), name: a, location: 'saudiarabiacentral', properties: { allowBlobPublicAccess: false, networkAcls: { defaultAction: a === 'synfw' ? 'Deny' : 'Allow' }, encryption: { keySource: 'Microsoft.Storage', services: { blob: { enabled: true } } } } })) });
  }
  const a = h.split('.')[0];
  if (a === 'synperm') return azErr(403, 'AuthorizationPermissionMismatch', 'This request is not authorized to perform this operation using this permission.');
  if (a === 'synfw') return azErr(403, 'AuthorizationFailure', 'This request is not authorized to perform this operation.');
  if (a === 'syndns') throw Object.assign(new Error('getaddrinfo ENOTFOUND syndns.blob.core.windows.net'), { code: 'ENOTFOUND' });
  if (u.pathname === '/' && u.searchParams.get('comp') === 'list') return xml('<EnumerationResults><Containers><Container><Name>docs</Name><Properties></Properties></Container></Containers><NextMarker/></EnumerationResults>');
  return xml('<EnumerationResults><Blobs></Blobs><NextMarker/></EnumerationResults>');
}
const asked = [];
const itam = { async azureDataStores(q, who) { asked.push({ q, who }); return { connected: true, read: true, rows: [
  { kind: 'storage', name: 'synok', subscription_name: 'Production (synthetic)', location: 'saudiarabiacentral', in_kingdom: true, public: false, public_why: 'selected networks only', network: { default_action: 'Deny' }, findings: [] },
  { kind: 'storage', name: 'synitamonly', subscription_name: 'Production (synthetic)', location: 'westeurope', in_kingdom: false, public: true, public_why: 'anonymous blob access allowed', network: { default_action: 'Allow' }, findings: [{ code: 'public_blob' }] },
  { kind: 'storage', name: XSS, subscription_name: 'Production (synthetic)', location: 'uaenorth', in_kingdom: false, public: null, findings: [] }] }; } };

(async () => {
  const sec = path.join(dir, 'secrets.json'); SF.write(sec, {});
  const config = {}; Object.defineProperty(config, 'secrets', { value: SF.read(sec), enumerable: false, writable: true }); Object.defineProperty(config, '_paths', { value: { secrets: sec }, enumerable: false });
  const state = await createState({ dir: path.join(dir, 'state') });
  const routes = {}, audits = [], api = { route: (m, p, fn) => { routes[m + ' ' + p] = fn; } }, deps = { state, config, log: { info() {}, warn() {}, error() {}, every() {} }, noTimers: true, cloudHttp: azure, discoveryClient: itam };
  R.register(api, deps); const X = deps.cloudDataInstance;
  const srv = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x'), u = url.pathname, send = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u === '/dashboards/whoami.json') return send(200, { user: ROLE + '.syn', role: ROLE });
    const key = Object.keys(routes).find((k) => { const [m, p] = k.split(' '); return m === req.method && new RegExp('^' + p.replace(/:[a-z]+/g, '([^/]+)') + '$').test(u); });
    if (key) { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', async () => { let out = null;
      const ctx = { query: Object.fromEntries(url.searchParams), body: b ? JSON.parse(b) : {}, params: {}, role: ROLE, user: ROLE + '.syn', ip: '10.0.0.5', path: u, headers: {},
        ok: (x) => { out = [200, x]; return out; }, fail: (s, m) => { out = [s, { error: m }]; return out; },
        need: (r) => { if ((RANK[ROLE] || 0) < RANK[r]) { out = [403, { error: 'requires role ' + r }]; return false; } return true; }, audit: (a, t, d) => audits.push({ a, t, d, by: ROLE }) };
      try { const rv = await routes[key](ctx); if (!out) out = [200, rv]; } catch (e) { out = [e.status || 500, { error: e.status ? e.message : 'internal error' }]; }
      send(out[0], out[1]); }); return; }
    if (u.startsWith('/api/')) return send(404, { error: 'not in this test' });
    const f = path.join(DASH, u.replace(/^\/dashboards\//, '')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (e, d) => { if (e) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': f.endsWith('.js') ? 'application/javascript' : f.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/cloud-stores.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const wait = (p, fn, arg) => p.waitForFunction(fn, arg, { timeout: 15000 }).then(() => true, () => false);
  const T = (p, s) => p.textContent(s).then((x) => x || '', () => '');
  try {
    const p = await (await browser.newContext({ viewport: { width: 1500, height: 1000 } })).newPage(); p.on('pageerror', (e) => errs.push(e.message));
    // 1. nothing connected here; Azure Cloud Servers is
    await p.goto(url);
    ok(await wait(p, () => !document.getElementById('azdiag').hidden && /azhl/.test(document.getElementById('azd').innerHTML)), 'the diagnosis block shows');
    ok(/Azure scanning switched on: off.*Connect Azure\) is connected, but its credential is not shared with this scanner: connect Azure here/.test(await T(p, '#azhl')), 'headline: off here, connected in Azure Cloud Servers - connect here: ' + await T(p, '#azhl'));
    ok(/fix this/.test(await T(p, '[data-step="enabled"]')) && /fix this[\s\S]*never copied here/.test(await T(p, '[data-step="credentials"]')), 'the steps say what is off and that the ITAM credential is never copied');
    const it = await T(p, '#azitam');
    ok(/synitamonly[\s\S]*westeurope[\s\S]*anonymous blob access allowed[\s\S]*seen in Azure Cloud Servers - content not scanned yet/.test(it) && /synok/.test(it), 'Azure Cloud Servers\' storage accounts listed as not scanned yet');
    ok(/<img src=x/.test(it) && !(await p.evaluate(() => window.__xss)), 'a hostile account name stays text');
    ok(asked.length && asked.every((a) => a.q.kind === 'storage' && a.who.role === 'viewer'), 'IT Asset Management asked as a viewer, storage only');
    ok(/egress IP/.test(await T(p, '#azd')), 'no egress IP yet: the page says where to enter it');

    // 2. connect Azure here: a bad egress IP refused naming the field, then saved, "Scan now" offered
    await p.click('#tab-conn'); await p.check('#az-en'); await p.fill('#az-tenant', '00000000-0000-4000-8000-0000000000aa'); await p.fill('#az-client', APP); await p.fill('#az-secret', 'SYNTHETIC-OWN-APP-SECRET-5678');
    await p.fill('#az-egress', '999.0.0.1'); await p.click('#f-azure button[type=submit]');
    ok(await wait(p, () => /azure\.egress_ip/.test(document.querySelector('[data-msg="azure"]').textContent)), 'a bad egress IP is refused naming azure.egress_ip');
    ok(await p.inputValue('#az-secret') === '', 'the secret field is cleared even when refused');
    await p.fill('#az-secret', 'SYNTHETIC-OWN-APP-SECRET-5678'); await p.fill('#az-egress', IP); await p.click('#f-azure button[type=submit]');
    ok(await wait(p, () => document.querySelector('[data-msg="azure"]').textContent === 'Saved.' && !!document.getElementById('scan2')), 'saved, and "Scan now" offered because nothing was scanned yet');
    ok(/not been scanned yet/.test(await T(p, '#az-scanp')), 'the prompt says why');
    ok(audits.some((a) => a.a === 'cloud-data.settings' && a.by === 'admin') && !JSON.stringify(audits).includes('SYNTHETIC-OWN-APP-SECRET'), 'settings audited, no secret in the audit');
    await p.click('#scan2'); ok(await wait(p, () => /Scan started/.test(document.body.textContent)), 'the scan starts from the prompt');
    await X.idle();

    // 3. after the scan: refused accounts stay rows with the cause and the exact fix
    await p.click('[data-tab="stores"]'); await p.click('#refresh');
    ok(await wait(p, () => /azref/.test(document.getElementById('azd').innerHTML)), 'refused accounts listed in the diagnosis');
    const rf = await T(p, '#azref');
    ok(rf.includes(`az role assignment create --assignee ${APP} --role "Storage Blob Data Reader" --scope ${RID('synperm')}`), 'no data role: the exact role assignment with the account\'s resource id');
    ok(/synfw[\s\S]*not scanned: [\s\S]*firewall[\s\S]*az storage account network-rule add --account-name synfw --ip-address 192\.0\.2\.10/.test(rf), 'storage firewall: the egress IP to allow');
    ok(/syndns[\s\S]*not scanned/.test(rf), 'DNS failure said');
    ok(/1 of 4 account\(s\) read/.test(await T(p, '[data-step="data"]')), 'control vs data plane: 1 of 4 read');
    const st = await T(p, '#stores');
    ok(/synperm[\s\S]*not scanned: data plane refused/.test(st) && /docs/.test(st), 'the stores table keeps the refused account as a row with its cause');
    ok(/synitamonly/.test(await T(p, '#azitam')) && !/synok/.test(await T(p, '#azitam')), 'only accounts not scanned here stay in the Azure Cloud Servers list');

    // 4. a viewer: the diagnosis, no Connect tab
    ROLE = 'viewer'; await p.reload();
    ok(await wait(p, () => /azref/.test(document.getElementById('azd').innerHTML)) && !(await p.isVisible('#tab-conn')), 'a viewer sees the diagnosis, no Connect tab');  } finally { await browser.close(); srv.close(); X.stop(); }
  ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
