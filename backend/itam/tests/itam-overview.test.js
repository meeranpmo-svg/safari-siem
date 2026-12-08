// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// ITAM Overview (engine/itam-overview.js) over SYNTHETIC data: the health score is withheld below 3 measured parts and never counts
// an unmeasured part as good; with data it is the weighted mean of the measured parts, itemised; actions come from the modules
// (findings, renewals, duplicates, ghosts) ranked with the page that fixes them; a module that throws is named in errors; viewers do
// not get purchasing (operator route) and see it as "operators"; the daily snapshot feeds the trend; viewers read; unauthenticated refused.
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp } = require('./helpers');
const { registerDuty } = require('../engine/duty');

const ADM = { user: 'syed', role: 'admin' }, VW = { user: 'vera.syn', role: 'viewer' };
const ago = (d) => new Date(Date.now() - d * 86400000).toISOString();
async function setup(t) {
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  registerDuty(e.app.srv, e.app, { noTimer: true, python: process.env.PYTHON || 'python3' });
  const call = (m, p, b, who) => e.req(m, p, Object.assign(b !== undefined ? { body: b } : {}, who));
  return { e, call };
}

test('empty register: score withheld, nothing counted as good, honest modules', async (t) => {
  const { call } = await setup(t);
  const v = (await call('GET', '/itam/overview', undefined, VW)).json;
  assert.equal(v.health.score, null); assert.match(v.health.why, /withheld/);
  assert.ok(v.health.components.every((c) => c.measured === false && c.points === 0), 'no part counted without data');
  assert.equal(v.tiles.assets, 0);
  assert.equal(v.modules.find((m) => m.key === 'purchasing').state, 'operators', 'viewer: purchasing is for operators');
  assert.equal(v.budget, null);
});

test('with data: weighted score, itemised, actions ranked with links, errors named, trend', async (t) => {
  const { e, call } = await setup(t);
  const A = e.app.store.collection('assets'), now = new Date().toISOString();
  for (let i = 0; i < 4; i++) A.put({ id: 'w' + i, name: 'WS-SYN-' + i, type: 'workstation', status: 'in_use', networked: true, site: 'Riyadh', serial: 'SERSYN' + i, owner: 'o' + i, department: 'IT', vendor: 'SynV', model: 'M1', last_seen: ago(1), updated_at: now });
  A.put({ id: 'dup', name: 'WS-SYN-0b', type: 'workstation', status: 'in_use', serial: 'SERSYN0', last_seen: ago(1), updated_at: now });
  A.put({ id: 'ghost', name: 'SRV-SYN-OLD', type: 'server', status: 'retired', networked: true, last_seen: ago(1), updated_at: now });
  e.app.store.collection('findings').put({ id: 'f1', key: 'k1', kind: 'warranty_expired', severity: 'high', asset_id: 'w1', title: 'Warranty expired on WS-SYN-1', status: 'open', created_at: ago(40), evidence: {} });
  // a closed stocktake gives the accuracy part
  e.app.store.collection('stocktakes').put({ id: 'stk_syn', name: 'SYN', site: 'Riyadh', status: 'closed', opened_at: ago(10), closed_at: ago(9), expected: ['w0', 'w1', 'w2', 'w3'], scanned: [{ asset_id: 'w0' }, { asset_id: 'w1' }, { asset_id: 'w2' }], unexpected: [], missing: ['w3'] });
  const v = (await call('GET', '/itam/overview', undefined, ADM)).json;
  const C = Object.fromEntries(v.health.components.map((c) => [c.key, c]));
  assert.ok(C.quality.measured && C.stocktake.measured && C.findings.measured, 'three parts measured');
  assert.equal(C.stocktake.value, 75); assert.equal(C.licences.measured, false); assert.equal(C.licences.points, 0);
  const m = v.health.components.filter((c) => c.measured), w = m.reduce((n, c) => n + c.weight, 0);
  assert.equal(v.health.score, Math.round(m.reduce((n, c) => n + c.weight * c.value, 0) / w), 'weighted mean of the measured parts');
  assert.ok(Math.abs(m.reduce((n, c) => n + c.points, 0) - v.health.score) <= 1, 'points add up to the score');
  const titles = v.actions.map((a) => a.title).join(' | ');
  assert.match(titles, /Warranty expired on WS-SYN-1/); assert.match(titles, /duplicate/); assert.match(titles, /retired asset\(s\) still seen/);
  assert.ok(v.actions.every((a) => /\.html$/.test(a.href)), 'every action links to the page that fixes it');
  for (let i = 1; i < v.actions.length; i++) assert.ok(v.actions[i - 1].priority >= v.actions[i].priority, 'ranked');
  assert.equal(v.tiles.assets, 5); assert.equal(v.modules.find((x) => x.key === 'purchasing').state, 'ok', 'admin gets purchasing');
  // a module that throws is named, the rest still answer
  const orig = e.app.addons.softwareStudio.analyse; e.app.addons.softwareStudio.analyse = () => { throw new Error('synthetic failure'); };
  const v2 = (await call('GET', '/itam/overview?fresh=1', undefined, ADM)).json; e.app.addons.softwareStudio.analyse = orig;   // fresh: not the 60 s cached answer
  assert.deepEqual(v2.errors, [{ module: 'software', error: 'synthetic failure' }]); assert.equal(v2.modules.find((x) => x.key === 'software').state, 'error'); assert.equal(v2.tiles.assets, 5);
  // trend
  const s = await e.app.addons.itamOverview.snapshot(); assert.equal(s.score, v.health.score);
  const v3 = (await call('GET', '/itam/overview', undefined, VW)).json; assert.equal(v3.trend.length, 1); assert.equal(v3.trend[0].score, v.health.score);
  assert.equal((await e.req('GET', '/itam/overview', { user: '', role: '' })).status >= 400, true, 'needs a signed-in role');
});

// from the field (slow pages): the overview rebuilt seven module analyses on every request - it is now shared for 60 s per role,
// callers at the same moment share one computation, and ?fresh=1 computes now
test('overview shared: two loads compute once, callers at once share, fresh=1 recomputes, bad fresh refused', async (t) => {
  const { e, call } = await setup(t);
  let n = 0; const inv = e.app.addons.inventoryIntel, orig = inv.view.bind(inv); inv.view = (q) => { n++; return orig(q); };
  await Promise.all([call('GET', '/itam/overview', undefined, VW), call('GET', '/itam/overview', undefined, VW)]);
  assert.equal(n, 1, 'two callers at once: one computation');
  await call('GET', '/itam/overview', undefined, VW); assert.equal(n, 1, 'within 60 s: the kept answer');
  await call('GET', '/itam/overview?fresh=1', undefined, VW); assert.equal(n, 2, 'fresh=1: computed now');
  assert.equal((await call('GET', '/itam/overview?fresh=2', undefined, VW)).status, 400);
});

// GET /itam/overview/history: the daily snapshots as one series per measure (counts and percentages only), null on a day with no
// snapshot and for a measure an older snapshot did not keep (never 0); viewer reads, nobody unauthenticated; days / metric validated
test('history: daily series from the snapshots, nulls for missing days, roles and validation', async (t) => {
  const { e, call } = await setup(t);
  const S = e.app.store.collection('itam_overview_snapshots'), day = (d) => new Date(Date.now() - d * 86400000).toISOString().slice(0, 10);
  S.put({ id: day(3), day: day(3), score: 61, measured: 3 });   // an older snapshot: the score only
  S.put({ id: day(1), day: day(1), score: 64, measured: 3, assets: 120, quality: 71.5, findings_open: 9, findings_top: 2, renewals_due: 1, licences_over: 0, unlicensed: null });
  const r = await call('GET', '/itam/overview/history?days=4', undefined, VW); assert.equal(r.status, 200);
  const h = r.json; assert.equal(h.step, 'day'); assert.deepEqual(h.buckets, [day(3), day(2), day(1), day(0)]);
  assert.deepEqual(h.series.score, [61, null, 64, null], 'no snapshot is null, never 0');
  assert.deepEqual(h.series.assets, [null, null, 120, null], 'a measure the older snapshot did not keep is null');
  assert.deepEqual(h.series.unlicensed, [null, null, null, null]); assert.equal(h.series.licences_over[2], 0, 'a real 0 stays 0');
  assert.equal(h.snapshots, 2); assert.equal(h.labels.findings_open, 'Open findings'); assert.equal(h.bad_when.quality, 'down');
  const one = (await call('GET', '/itam/overview/history?days=2&metric=quality', undefined, VW)).json;
  assert.deepEqual(Object.keys(one.series), ['quality']); assert.deepEqual(one.series.quality, [71.5, null]);
  // the daily job keeps the counts from now on
  await e.app.addons.itamOverview.snapshot(); const today = S.get(day(0));
  assert.equal(today.assets, 0); assert.ok('findings_open' in today && 'quality' in today, 'counts kept in the snapshot');
  assert.ok(!/"name"|"owner"|"user"/.test(JSON.stringify(h)), 'no asset or person in the history');
  for (const [q, re] of [['days=91', /days must be at most 90/], ['days=x', /days must be a whole number/], ['metric=nope', /metric must be one of/]]) {
    const b = await call('GET', '/itam/overview/history?' + q, undefined, VW); assert.equal(b.status, 400, q); assert.match(b.json.error, re);
  }
  assert.equal((await e.req('GET', '/itam/overview/history', { user: '', role: '' })).status >= 400, true, 'needs a signed-in role');
});
