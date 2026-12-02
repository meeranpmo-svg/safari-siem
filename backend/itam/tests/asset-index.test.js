// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Asset matching performance (engine/model/asset-index.js, engine/assets.js): the index by MAC / serial / host name / identity key
// gives the SAME answers as the full scan (decideMatch, duplicateCandidates) and stays right after puts, patches and removals;
// lifecycle capped at 100 (a person's events kept longest, the rest counted); a sighting that only moves last_seen within
// 5 min is not written. SYNTHETIC assets only.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'); const os = require('node:os'); const path = require('node:path');
const { createStore } = require('../engine/store');
const merge = require('../engine/model/merge');
const { indexFor, matchKeys, duplicateKeys } = require('../engine/model/asset-index');
const { createAssets, capLifecycle, LIFECYCLE_MAX } = require('../engine/assets');

const quiet = { info() {}, warn() {}, error() {}, every() {} };
function mk(t) { const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'asset-index-')); t.after(() => fs.rmSync(dir, { recursive: true, force: true })); return createStore({ dir, log: quiet }); }
const mac12 = (i) => 'aabbcc' + ((i >> 8) & 255).toString(16).padStart(2, '0') + '00' + (i & 255).toString(16).padStart(2, '0');

function seed(S, n) {
  const C = S.collection('assets');
  for (let i = 0; i < n; i++) {
    // overlaps on purpose: every 7th shares a MAC with the previous, every 11th a serial, every 5th a host name, some disposed
    C.put({ id: 'as_syn' + i, name: 'host-syn-' + (i % 5 === 0 ? 'shared' : i) + (i % 3 ? '.corp.syn.test' : ''), mac: mac12(i % 7 === 0 && i ? i - 1 : i),
      serial: i % 4 ? 'SN-SYN-' + (i % 11 === 0 ? 'X' : i) : null, mgmt_ip: '10.9.' + (i >> 8) + '.' + (i & 255), status: i % 13 === 0 ? 'disposed' : 'in_use',
      sources: i % 6 === 0 ? [{ source: 'agent', keys: ['mac:' + mac12(5000 + i)] }] : [], tags: [], prov: {}, locked: {} });
  }
}
const probes = (n) => {
  const out = [];
  for (let i = 0; i < n + 3; i += 1) out.push({ mac: 'AA-BB-CC-' + mac12(i).slice(6, 8) + '-00-' + mac12(i).slice(10), serial: 'sn-syn-' + (i % 9 === 0 ? 'x' : i), hostname: 'HOST-SYN-' + (i % 10 === 0 ? 'SHARED' : i) + '.other.syn', name: 'host-syn-' + i, mgmt_ip: '10.9.0.' + i, macs: i % 6 === 0 ? [mac12(5000 + i)] : [] });
  return out;
};
const full = (S) => S.collection('assets').all((x) => x.status !== 'disposed');
const strip = (d) => ({ match: d.match ? d.match.id : null, ambiguous: d.ambiguous, candidates: d.candidates.map((c) => [c.asset.id, c.score, c.strong]) });

test('index = full scan: decideMatch and duplicateCandidates give the same answers, also after put / patch / remove', (t) => {
  const S = mk(t); seed(S, 120); const ix = indexFor(S), C = S.collection('assets');
  const check = (label) => {
    let narrowed = 0;
    for (const f of probes(120)) {
      const keys = merge.identityKeys(f), cand = ix.candidates(matchKeys(keys));
      narrowed = Math.max(narrowed, cand.length);
      assert.deepEqual(strip(merge.decideMatch(keys, cand)), strip(merge.decideMatch(keys, full(S))), label + ' decideMatch ' + JSON.stringify(f));
      assert.deepEqual(merge.duplicateCandidates(f, ix.candidates(duplicateKeys(f))), merge.duplicateCandidates(f, C.all()), label + ' duplicates ' + JSON.stringify(f));
    }
    assert.ok(narrowed < 40, label + ': a probe looks at a few assets, not all 120 (' + narrowed + ')');
  };
  check('built');
  C.put(Object.assign({}, C.get('as_syn8'), { mac: mac12(9), serial: 'SN-SYN-X', name: 'host-syn-shared' }));       // keys changed
  C.patch('as_syn14', (a) => { a.status = 'in_use'; });   // was not disposed; 13 → un-dispose below
  C.patch('as_syn13', (a) => { a.status = 'in_use'; });
  C.patch('as_syn26', (a) => { a.status = 'disposed'; });
  C.remove('as_syn9'); C.put({ id: 'as_syn9', name: 'host-syn-9', mac: mac12(9), sources: [], tags: [], prov: {}, locked: {} });   // re-added: moves to the end
  C.put({ id: 'as_synNEW', name: 'HOST-SYN-SHARED', serial: 'sn-syn-3', sources: [{ source: 'sensor', keys: ['mac:' + mac12(5006)] }], tags: [], prov: {}, locked: {} });
  check('after changes');
});

test('upsert matches through the index: a sighting lands on the asset a full scan picks', (t) => {
  const S = mk(t); seed(S, 60);
  const A = createAssets({ store: S, audit: () => {} });
  const r = A.upsert({ name: 'x-syn', serial: 'SN-SYN-21' }, 'agent', { source_id: 'ag-syn-1', at: '2026-11-30T08:00:00.000Z' });
  assert.equal(r.assetId, 'as_syn21'); assert.equal(r.created, false);
  const d = A.duplicates({ mac: mac12(15), hostname: 'nothing-syn' });
  assert.deepEqual(d.map((x) => [x.asset_id, x.strength]), [['as_syn15', 'strong']]);
  const fresh = A.upsert({ name: 'brand-new-syn', serial: 'SN-NEW-SYN' }, 'agent', { source_id: 'ag-syn-2' });
  assert.equal(fresh.created, true);
  assert.equal(A.upsert({ name: 'other-syn', serial: 'SN-NEW-SYN' }, 'sensor', { source_id: 's-syn' }).assetId, fresh.assetId, 'a just-created asset is found through the index');
});

test('lifecycle: capped at 100, a person\'s events kept longest, the rest counted', () => {
  const a = { lifecycle: [{ event: 'repair', at: '2026-01-01' }] };
  for (let i = 0; i < 150; i++) a.lifecycle.push({ event: 'seen', at: '2026-02-01', detail: { i } });
  a.lifecycle.push({ event: 'assign', at: '2026-03-01' });
  capLifecycle(a);
  assert.equal(a.lifecycle.length, LIFECYCLE_MAX); assert.equal(a.lifecycle_dropped, 52);
  assert.equal(a.lifecycle[0].event, 'repair', 'the oldest seen events went first'); assert.equal(a.lifecycle[a.lifecycle.length - 1].event, 'assign');
  assert.equal(a.lifecycle[1].detail.i, 52);
  const many = { lifecycle: Array.from({ length: 130 }, (_, i) => ({ event: 'repair', at: String(i) })) }; capLifecycle(many);
  assert.equal(many.lifecycle.length, 100); assert.equal(many.lifecycle[0].at, '30'); assert.equal(many.lifecycle_dropped, 30);
});

test('lifecycle through upsert: a busy asset stays at 100 events', (t) => {
  const S = mk(t); const A = createAssets({ store: S, audit: () => {} });
  const id = A.upsert({ name: 'busy-syn', serial: 'SN-BUSY-SYN' }, 'agent', { source_id: 'b' }).assetId;
  for (let i = 0; i < 130; i++) A.upsert({ name: 'busy-syn', serial: 'SN-BUSY-SYN', os: 'SynOS ' + i }, 'agent', { source_id: 'b', at: new Date(Date.UTC(2026, 10, 1, 0, i)).toISOString() });
  const a = S.collection('assets').get(id);
  assert.equal(a.lifecycle.length, 100); assert.ok(a.lifecycle_dropped >= 30); assert.equal(a.os, 'SynOS 129');
});

test('a sighting that only moves last_seen within 5 min is not written; a change or a new source is', (t) => {
  const S = mk(t); const A = createAssets({ store: S, audit: () => {} });
  let writes = 0; S.onChange('assets', () => { writes++; });
  const f = { name: 'quiet-syn', serial: 'SN-QUIET-SYN', mgmt_ip: '10.9.9.9' };
  const id = A.upsert(f, 'discovery', { source_id: 'd1', at: '2026-11-29T08:00:00.000Z' }).assetId;
  A.upsert(f, 'discovery', { source_id: 'd1', at: '2026-11-30T08:00:00.000Z' });   // the first sighting of the new record: its source and provenance are recorded
  const w0 = writes;
  const r = A.upsert(f, 'discovery', { source_id: 'd1', at: '2026-11-30T08:02:00.000Z' });
  assert.equal(r.unchanged, true); assert.equal(writes, w0, 'same facts 2 min later: not written');
  assert.equal(S.collection('assets').get(id).last_seen, '2026-11-30T08:00:00.000Z');
  A.upsert(f, 'discovery', { source_id: 'd1', at: '2026-11-30T08:06:00.000Z' }); assert.equal(writes, w0 + 1, '6 min after the last write: written');
  assert.equal(S.collection('assets').get(id).last_seen, '2026-11-30T08:06:00.000Z');
  A.upsert(Object.assign({}, f, { os: 'SynOS 2' }), 'discovery', { source_id: 'd1', at: '2026-11-30T08:07:00.000Z' }); assert.equal(writes, w0 + 2, 'a changed fact: written');
  A.upsert(f, 'agent', { source_id: 'a1', at: '2026-11-30T08:07:30.000Z' }); assert.equal(writes, w0 + 3, 'a new source: written');
});
