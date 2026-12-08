// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Network node history (engine/netops/npm-history.js + GET /netops/npm/history): the NPM counts sampled every 10 minutes for 8 days,
// counts only (no node name, address or site stored), null before the poller has read anything (never 0), daily / hourly means per
// Riyadh day or hour, one metric or all; the route: any signed-in role reads it (viewer), a caller without a role is refused,
// days / step / metric validated with a 400 naming the field; a read writes no audit record. SYNTHETIC devices.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { createNpmHistory, countsOf, IDS } = require('../engine/netops/npm-history');
const { createState } = require('../engine/soc/state');

const quiet = { info() {}, warn() {}, error() {}, debug() {} };
const H = 3600000, DAY = 86400000;

test('counts only, null before anything is polled; the names never reach a sample', () => {
  assert.deepEqual(countsOf({ counts: { up: 0, unknown: 3, unpolled: 1 }, total: 4, polled: false, high_interfaces: 0 }),
    { up: null, warning: null, critical: null, unknown: null, hot_interfaces: null, total: 4 }, 'not polled yet: not sampled, never 0');
  assert.deepEqual(countsOf({ counts: { up: 5, critical: 1, unknown: 1, unpolled: 2 }, total: 9, polled: true, high_interfaces: 2 }),
    { up: 5, warning: 0, critical: 1, unknown: 3, hot_interfaces: 2, total: 9 });
  assert.deepEqual(IDS, ['up', 'warning', 'critical', 'unknown', 'hot_interfaces', 'total']);
});

test('samples are kept 8 days and averaged per Riyadh day and per hour', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npmh-'));
  try {
    const state = await createState({ dir });
    let t = Date.parse('2026-12-01T09:00:00Z'), V = { counts: { up: 8, warning: 1, critical: 1 }, total: 10, polled: true, high_interfaces: 1, vendors: [{ vendor: 'Cisco IOS', nodes: [{ name: 'CORE-SW1-SYN', ip: '10.0.0.1' }] }] };
    const NH = createNpmHistory({ state, view: () => V, now: () => t });
    NH.sample(); t += 10 * 60000; V = Object.assign({}, V, { counts: { up: 6, warning: 1, critical: 3 } }); NH.sample();
    const stored = JSON.stringify(state.collection('npm_samples').all());
    assert.ok(!/CORE-SW1|10\.0\.0\.1/.test(stored), 'no node name or address in a sample');
    let h = NH.history({ days: 1, step: 'hour' });
    assert.equal(h.step, 'hour'); assert.equal(h.total_samples, 2);
    const last = h.series.critical.length - 1;
    assert.equal(h.series.critical[last], 2, 'the hour is the mean of its samples'); assert.equal(h.samples[last], 2);
    assert.ok(h.series.critical.slice(0, last).every((v) => v === null), 'an hour without a sample is null, never 0');
    assert.equal(h.labels.critical, 'Nodes down or critical'); assert.equal(h.bad_when.critical, 'up'); assert.equal(h.bad_when.up, 'down');
    // a day later, 9 days later: the old samples leave the store after 8 days
    t += DAY; NH.sample();
    h = NH.history({ days: 3, step: 'day', metric: 'critical' });
    assert.deepEqual(Object.keys(h.series), ['critical'], 'one metric when asked');
    assert.equal(h.buckets.length, 3); assert.deepEqual(h.series.critical.slice(-2), [2, 3]);
    t += 9 * DAY; NH.sample();
    assert.equal(state.collection('npm_samples').all().length, 1, 'samples older than 8 days are removed');
    // not polled: the sample keeps the total, the state counts are null
    V = { counts: { unknown: 4 }, total: 4, polled: false };
    t += H; NH.sample(); h = NH.history({ days: 1, step: 'hour' });
    assert.equal(h.series.total[h.series.total.length - 1], 4); assert.equal(h.series.critical[h.series.critical.length - 1], null, 'not polled: not sampled, never 0'); assert.equal(h.samples[h.samples.length - 1], 1);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('the sampling loop runs through the job guard and reschedules after a failure', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npmh-'));
  try {
    const state = await createState({ dir }); let calls = 0;
    const NH = createNpmHistory({ state, view: () => { calls++; if (calls === 1) throw new Error('synthetic failure'); return { counts: { up: 1 }, total: 1, polled: true, high_interfaces: 0 }; } });
    NH.start({ firstMs: 1, everyMs: 5 });
    await new Promise((r) => setTimeout(r, 60)); NH.stop();
    assert.ok(calls >= 2, 'a failing sample did not stop the loop: ' + calls);
    assert.ok(state.collection('npm_samples').all().length >= 1);
    assert.throws(() => createNpmHistory({ state }), /needs state and view/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('route: viewer reads, a caller without a role is refused, every field validated (400 names it), no audit on a read', async () => {
  const routes = require('../engine/netops/routes');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npmh-')), secrets = path.join(dir, 'secrets.json'); fs.writeFileSync(secrets, '{}', { mode: 0o600 });
  try {
    const state = await createState({ dir: path.join(dir, 'state') });
    const config = { netops: { enabled: false }, soc_analyst: { enabled: false } };
    Object.defineProperty(config, 'secrets', { value: {}, enumerable: false, writable: true });
    Object.defineProperty(config, '_paths', { value: { secrets }, enumerable: false });
    const snaps = { sw1: { at: 1, ok: true, errors: [], reach: { rtt_avg_ms: 2 }, interfaces: [{ name: 'Po1', oper: 'up', util_in: 91, util_out: 5 }] }, fw1: { at: 1, ok: false, errors: ['ping: no reply'] } };
    const poller = { snapshot: (id) => snaps[id] || null, snapshots: () => snaps, stats: () => ({}), forget() {}, start() {}, pollDevice: async () => ({}) };
    const N = routes.createNetops({ state, config, log: quiet, poller });
    N.inventory.put({ id: 'sw1', name: 'SW1-SYN', vendor: 'cisco-ios', ip: '10.0.0.2', site: 'Riyadh', poll: { snmp: true } }, 'syed');
    N.inventory.put({ id: 'fw1', name: 'FW1-SYN', vendor: 'fortigate', ip: '10.0.0.1', site: 'Riyadh', poll: { snmp: true } }, 'syed');
    const R = {}; routes.register({ route: (m, p, h) => { R[m + ' ' + p] = h; } }, { state, config, log: quiet, netops: N, noTimer: true });
    const RANK = { viewer: 0, analyst: 1, operator: 2, admin: 3 }, audits = [];
    const call = async (role, query) => { const o = {}; const ctx = { role, user: 'vera.syn', body: {}, params: {}, query: query || {},
      need(r) { if (!(role in RANK) || RANK[role] < RANK[r]) { o.s = 403; return false; } return true; }, ok(b) { o.s = 200; o.b = b; return b; }, fail(c, msg) { o.s = c; o.b = { error: msg }; }, audit(a, t, d) { audits.push({ a, t, d }); } };
      const r = await R['GET /api/soc/netops/npm/history'](ctx); if (o.s == null && r !== undefined) { o.s = 200; o.b = r; } return o; };
    N.npmHistory.sample();
    const v = await call('viewer', { days: '2', step: 'hour' });
    assert.equal(v.s, 200); assert.equal(v.b.step, 'hour'); assert.equal(v.b.total_samples, 1);
    const L = v.b.series.critical.length - 1; assert.equal(v.b.series.critical[L], 1); assert.equal(v.b.series.up[L], 1); assert.equal(v.b.series.hot_interfaces[L], 1);
    assert.ok(!/SW1-SYN|FW1-SYN|10\.0\.0\./.test(JSON.stringify(v.b)), 'counts only - no node name or address');
    assert.equal((await call('admin', { metric: 'critical' })).b.labels.critical, 'Nodes down or critical');
    assert.equal((await call('', {})).s, 403, 'a caller without a role is refused');
    for (const [q, field] of [[{ days: '9' }, 'days'], [{ days: 'x' }, 'days'], [{ step: 'week' }, 'step'], [{ metric: 'names' }, 'metric']]) {
      const r = await call('viewer', q); assert.equal(r.s, 400, JSON.stringify(q)); assert.match(r.b.error, new RegExp('^' + field + ' '), r.b.error);
    }
    assert.equal(audits.length, 0, 'a read is not audited');
    const npm = await R['GET /api/soc/netops/npm']({ role: 'viewer', user: 'u', params: {}, query: {}, need: () => true, ok: (b) => b });
    assert.equal(npm.total, 2, 'the NPM summary itself is unchanged');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
