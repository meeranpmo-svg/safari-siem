// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// H3C Wireless for the page tests, through the REAL engine (backend/siem/engine/netops/h3c-wlan.js + netops routes) over the
// SIMULATED WX controller of its own tests (backend/siem/tests/h3c-wlan-fixtures.js - SYNTHETIC outputs: 6 APs, AP-03 down,
// AP-05 busy, co-channel overlaps, a rogue radio, a hostile SSID, client lines carrying synthetic identities the engine drops).
//   const W = await wlan({ configured?: false, read?: false })
//   await W.get(role)    → { status, body }   GET /api/soc/netops/h3c-wlan as that role
//   W.engine / W.netops / W.deps                the engine (forAI for the copilot's wireless_status tool), netops, deps
const path = require('path'), fs = require('fs'), os = require('os');
const SIEM = path.resolve(__dirname, '../../backend/siem');
async function wlan(o = {}) {
  const { createState } = require(path.join(SIEM, 'engine/soc/state'));
  const routes = require(path.join(SIEM, 'engine/netops/routes')), WL = require(path.join(SIEM, 'engine/netops/h3c-wlan'));
  const { fakeWx } = require(path.join(SIEM, 'tests/h3c-wlan-fixtures')), { fakeApi } = require(path.join(SIEM, 'tests/soc-fakes'));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wlan-stub-')), secrets = path.join(dir, 'secrets.json'); fs.writeFileSync(secrets, '{}');
  const state = await createState({ dir: path.join(dir, 'state') }), wx = fakeWx({ xss: true });
  const config = { netops: { enabled: false }, state_dir: path.join(dir, 'state') };
  Object.defineProperty(config, 'secrets', { value: { netops: {} }, enumerable: false }); Object.defineProperty(config, '_paths', { value: { secrets }, enumerable: false });
  const log = { info() {}, warn() {}, error() {}, every() {} }, poller = { snapshot: () => null, snapshots: () => ({}), stats: () => ({}), forget() {}, start() {}, pollDevice: async () => ({}) };
  const N = routes.createNetops({ state, config, log, poller, cliRunner: wx.fn }), api = fakeApi({ realRanks: true }), deps = { state, config, log, netops: N, noTimers: true };
  routes.register(api, deps); WL.register(api, deps);
  if (o.configured !== false) {
    N.inventory.put({ id: 'wx-syn', name: 'WX2880X-SYN', vendor: 'h3c-comware', ip: '10.20.30.2', site: 'HQ (synthetic)', role: 'wlc' }, 'admin');
    N.inventory.setCredentials('wx-syn', { ssh: { username: 'zyb-ro', password: 'Read-only-1' } }, 'admin'); await N.cli.fetchHostKey('wx-syn'); N.cli.trustHostKey('wx-syn', 'SHA256:wx2880x', 'admin');
    if (o.read !== false) { const r = await api.call('POST', '/api/soc/netops/h3c-wlan/controllers/wx-syn/read', { role: 'operator', user: 'omar.syn' }); if (r.status !== 200) throw new Error('wlan stub: read failed ' + JSON.stringify(r.body).slice(0, 200)); }
  }
  return { engine: deps.h3cWlan, netops: N, deps, api, get: (role) => api.call('GET', '/api/soc/netops/h3c-wlan', { role: role || 'operator', user: (role || 'operator') + '.syn' }), cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}
module.exports = { wlan };
