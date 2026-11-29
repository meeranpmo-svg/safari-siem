// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// POST /netops/devices/:id/tls/peek - the HTTPS certificate a device presents (FortiGate / Palo Alto), to compare before it is pinned
// with the device's API key: administrators only, devices in the inventory only (never an arbitrary address), the port validated,
// the fingerprint in the pin format, a device without a certificate or not answering said, audited. SYNTHETIC devices.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { createState } = require('../engine/soc/state');
const routes = require('../engine/netops/routes');

const FP = 'AB:'.repeat(31) + 'AB';
test('tls peek: the certificate of an inventory device, admin only, validated, audited', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentra-tls-')), secrets = path.join(dir, 'secrets.json'); fs.writeFileSync(secrets, '{}', { mode: 0o600 });
  const state = await createState({ dir: path.join(dir, 'state') }), config = { netops: { enabled: false } };
  Object.defineProperty(config, 'secrets', { value: {}, enumerable: false, writable: true }); Object.defineProperty(config, '_paths', { value: { secrets }, enumerable: false });
  const poller = { snapshot: () => null, snapshots: () => ({}), stats: () => ({}), forget() {}, start() {}, pollDevice: async (id) => ({ device_id: id, ok: true }) };
  const N = routes.createNetops({ state, config, log: { info() {}, warn() {}, error() {} }, poller });
  const peeks = []; let mode = 'ok';
  const tlsPeek = async (host, port) => { peeks.push(host + ':' + port); if (mode === 'none') return {}; if (mode === 'down') { const e = new Error('no answer'); e.status = 504; throw e; } return { fingerprint256: FP.toLowerCase(), subject: { CN: 'FGT-SYN' }, issuer: { CN: 'FGT-SYN' }, valid_to: 'Dec 31 00:00:00 2030 GMT' }; };
  const R = {}, audits = []; routes.register({ route: (m, p, h) => { R[m + ' ' + p] = h; } }, { state, config, log: { error() {}, info() {} }, netops: N, tlsPeek });
  const RANK = { viewer: 0, analyst: 1, operator: 2, admin: 3 };
  const call = async (role, id, b) => { const o = {}; const ctx = { role, user: role + '.syn', body: b || {}, params: { id }, query: {}, need(r) { if (RANK[role] < RANK[r]) { o.status = 403; return false; } return true; }, audit: (a, t, d) => audits.push({ a, t, d }), fail(c, m) { o.status = c; o.error = m; } };
    try { const rv = await R['POST /api/soc/netops/devices/:id/tls/peek'](ctx); if (rv !== undefined && !o.status) { o.status = 200; o.body = rv; } } catch (e) { o.status = e.status || e.code || 500; o.error = e.message; } return o; };
  N.inventory.put({ id: 'fgt-syn', name: 'FGT-SYN', vendor: 'fortigate', ip: '10.20.0.1', role: 'firewall' }, 'admin');
  assert.equal((await call('operator', 'fgt-syn')).status, 403, 'operator refused'); assert.equal(peeks.length, 0);
  assert.equal((await call('admin', 'nope')).status, 404, 'only an inventory device');
  assert.equal((await call('admin', 'fgt-syn', { port: 70000 })).status, 400, 'port validated');
  let r = await call('admin', 'fgt-syn', { port: 8443 }); assert.equal(r.status, 200, JSON.stringify(r));
  assert.equal(r.body.fingerprint256, FP, 'the pin format'); assert.equal(r.body.self_signed, true); assert.equal(r.body.host, '10.20.0.1'); assert.deepEqual(peeks, ['10.20.0.1:8443']);
  assert.ok(audits.some((a) => a.a === 'netops.tls.peek' && a.t === 'fgt-syn' && a.d.fingerprint === FP));
  mode = 'none'; r = await call('admin', 'fgt-syn'); assert.equal(r.status, 502); assert.match(r.error, /no certificate/); assert.equal(peeks.at(-1), '10.20.0.1:443', 'port 443 by default');
  mode = 'down'; r = await call('admin', 'fgt-syn'); assert.equal(r.status, 504);
  // the fingerprint shown is what the API login pins
  const c = N.inventory.setCredentials('fgt-syn', { api: { token: 'synthetic-token-1', fingerprint256: FP } }, 'admin'); assert.ok(c.api);
});
