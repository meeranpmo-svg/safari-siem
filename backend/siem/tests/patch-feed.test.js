// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Patch feed (engine/netops/patch-feed.js): the H3C switch firmware (with the open upgrade plan per switch), the FortiGate fleet
// (FortiManager / standalone / LAN) with the target per model, FortiGuard's offer, licence dates and the read error - a pinned
// certificate that no longer matches is cert_error - and the H3C wireless versions ("not parsed" kept as such); a part that is
// not installed or fails is said, the others still come back; the route is a read for viewers and refuses an unsigned caller.
// SYNTHETIC devices only.
const test = require('node:test');
const assert = require('node:assert/strict');
const PF = require('../engine/netops/patch-feed');
const { fakeApi } = require('./soc-fakes');

function deps(o = {}) {
  const d = { log: { warn() {}, every() {} }, now: () => Date.parse('2026-12-01T08:00:00Z') };
  if (!o.noH3c) d.h3cInstance = { firmware: () => ({ targets: { 'S5130S-28S-EI': 'R6343P05' }, switches: [
    { id: 'sw-a', name: 'CORE-SW1', ip: '10.1.0.2', site: 'HQ', model: 'S5130S-28S-EI', version: '7.1.070, Release 6343P03', release: 'R6343P03', comware: 7, target: 'R6343P05', behind: true, read_at: 1, can_read: true },
    { id: 'sw-b', name: 'ACC-SW9', ip: '10.1.0.9', site: 'HQ', model: 'S5130S-28S-EI', version: '', release: null, comware: null, target: 'R6343P05', behind: false, read_at: null, can_read: false }],
    plans: [{ id: 'H3FW-000001', status: 'approved', switches: ['sw-a'], target: 'R6343P05', window: '2026-12-05T22:00' }, { id: 'H3FW-000000', status: 'done', switches: ['sw-b'], target: 'R6343P05' }] }) };
  if (!o.noFmg) d.fmgApi = { status: () => ({ configured: true }), changes: () => [{ id: 'FMC-1', type: 'firmware-upgrade', status: 'proposed', devices: ['FGT-HQ'], version: '7.2.10', window: '2026-12-06T23:00' }],
    fleet: () => { if (o.fmgThrows) throw new Error('state store locked'); return { status: { last_poll_at: '2026-12-01T07:50:00Z', last_error: 'FGT-BR2: device certificate does not match the pinned fingerprint' },
      models: [{ model: 'FortiGate-200F', target: '7.2.10' }, { model: 'FortiGate-60F', target: null }],
      devices: [{ id: 'FG2K', name: 'FGT-HQ', serial: 'FG200FSYN0001', model: 'FortiGate-200F', firmware: '7.2.8', conn: 'up', site: 'HQ', ip: '10.1.0.1', fw: { latest_branch: '7.2.11', latest: '7.6.1', at: '2026-11-30T00:00:00Z' },
        licences: [{ name: 'forticare', expires: '2027-03-01', status: 'licensed' }, { name: 'antivirus', expires: '2026-11-20', status: 'expired' }] },
      { id: 'direct:FGT-BR2', name: 'FGT-BR2', via: 'direct', model: '', firmware: '', conn: 'down', host: 'br2.example.invalid' }] }; } };
  if (!o.noWlan) d.h3cWlan = { view: () => ({ configured: true, controllers: [{ id: 'wx-syn', name: 'WX2880X-SYN', ip: '10.20.30.2', site: 'HQ', at: 5, error: '', ssh: true, hostkey: true, system: { version: '7.1.064, Release 5447P03', release: 'R5447P03', model: 'WX2880X', parsed: true, note: '' } }],
    aps: [{ name: 'AP-01', controller: 'wx-syn', model: 'WA6320', state: 'up', version: 'E2448P02', version_raw: 'E2448P02' }, { name: 'AP-02', controller: 'wx-syn', model: 'WA6320', state: 'up', version: '' }],
    sections: { apver: { parsed: true, rows: 1, note: '' } } }) };
  d.netopsInstance = { inventory: { list: () => [{ id: 'fw-lan', name: 'FGT-LAB', vendor: 'fortigate', ip: '10.9.9.1' }] }, poller: { snapshot: () => ({ at: Date.parse('2026-12-01T07:59:00Z'), ok: true, system: { version: 'v7.4.4', model: 'FortiGate-60F' }, errors: [] }) } };
  return d;
}

test('one read of what the SIEM holds: switches with their plan, FortiGates with target / offer / licences / certificate error, wireless versions', () => {
  const f = PF.createPatchFeed(deps()).feed();
  assert.equal(f.switches.state, 'live');
  const a = f.switches.items.find((x) => x.id === 'sw-a'); assert.deepEqual([a.release, a.target, a.behind, a.plan.id, a.plan.status], ['R6343P03', 'R6343P05', true, 'H3FW-000001', 'approved']);
  assert.equal(f.switches.items.find((x) => x.id === 'sw-b').plan, null, 'a finished plan is not the switch\'s open plan');
  assert.equal(f.fortigates.state, 'live'); assert.equal(f.fortigates.items.length, 3, 'FortiManager, standalone and LAN');
  const hq = f.fortigates.items.find((x) => x.name === 'FGT-HQ');
  assert.deepEqual([hq.firmware, hq.target, hq.offered_branch, hq.error, hq.cert_error, hq.plan.id], ['7.2.8', '7.2.10', '7.2.11', '', false, 'FMC-1']);
  assert.deepEqual(hq.licences.map((l) => [l.name, l.expires]), [['forticare', '2027-03-01'], ['antivirus', '2026-11-20']]);
  const br = f.fortigates.items.find((x) => x.name === 'FGT-BR2');
  assert.equal(br.cert_error, true); assert.match(br.error, /pinned fingerprint/); assert.equal(br.firmware, '');
  const lab = f.fortigates.items.find((x) => x.name === 'FGT-LAB'); assert.equal(lab.via, 'lan'); assert.equal(lab.firmware, 'v7.4.4');
  assert.equal(f.fortigates.advisories.connected, false); assert.match(f.fortigates.advisories.why, /PSIRT advisory feed not connected/);
  assert.equal(f.wireless.state, 'live'); assert.equal(f.wireless.verified, false); assert.match(f.wireless.note, /not yet verified against a real WX2880X/);
  assert.deepEqual([f.wireless.controllers[0].version, f.wireless.controllers[0].model, f.wireless.controllers[0].parsed], ['R5447P03', 'WX2880X', true]);
  assert.equal(f.wireless.aps.find((x) => x.name === 'AP-02').version, '', 'an AP whose version was not read has none - never guessed');
  assert.ok(!JSON.stringify(f).match(/api_key|password|secret/i), 'no credential in the feed');
});

test('a part not installed or failing is said; the others still come back', () => {
  let f = PF.createPatchFeed(deps({ noH3c: true, noWlan: true, noFmg: true })).feed();
  assert.equal(f.switches.state, 'not_installed'); assert.equal(f.wireless.state, 'not_installed');
  assert.equal(f.fortigates.state, 'live', 'the LAN FortiGate still lists without FortiManager');
  f = PF.createPatchFeed(deps({ fmgThrows: true })).feed();
  assert.equal(f.fortigates.state, 'error'); assert.match(f.fortigates.why, /fortigates could not be read: state store locked/); assert.equal(f.switches.state, 'live');
  const d = deps({ noFmg: true }); d.netopsInstance = null;
  assert.equal(PF.createPatchFeed(d).feed().fortigates.state, 'not_connected');
  assert.ok(PF.CERT.test('unable to verify the first certificate') && !PF.CERT.test('ETIMEDOUT'));
});

test('route: a read declared for viewers and above; a caller the server refuses gets nothing', async () => {
  const api = fakeApi({ realRanks: true }), d = deps(); PF.register(api, d);
  assert.ok(api.has('GET', '/api/soc/netops/patch-feed'));
  const r = await api.call('GET', '/api/soc/netops/patch-feed', { role: 'viewer', user: 'system:itam-patching' });
  assert.equal(r.status, 200); assert.equal(r.body.switches.items.length, 2);
  // the role check is the server's ctx.need('viewer'): when it refuses (no session / no role) the handler never reads
  const asked = [], h = api.routes.find((x) => x.pattern === '/api/soc/netops/patch-feed').handler;
  const out = await h({ path: '/api/soc/netops/patch-feed', role: '', user: '', need: (w) => { asked.push(w); return false; }, fail: (c, m) => ({ status: c, error: m }) });
  assert.deepEqual(asked, ['viewer']); assert.equal(out, undefined, 'refused: nothing returned');
});
