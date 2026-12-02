// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// engine/store.js compaction and loading (from the field: pages stalled while the engine was busy; the audit found the
// 5,000-write snapshot running INSIDE the put that crossed the threshold, stringifying the whole collection on the request,
// and a failed snapshot only logged): the put returns before the snapshot runs; writes made while it runs are kept; a crash
// mid-compaction loses nothing; a failed snapshot is recorded on Platform Health; an unreadable snapshot is set aside instead
// of refusing to start; an unreadable journal line is skipped. Synthetic data only.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createStore } = require('../engine/store');
const { createErrors } = require('../engine/errors');

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'itam-store-'));
const tick = () => new Promise((r) => setImmediate(r));
const quiet = { info() {}, warn() {}, error() {}, every() {} };
async function until(fn, ms = 5000) { const t0 = Date.now(); while (!fn()) { if (Date.now() - t0 > ms) return false; await new Promise((r) => setTimeout(r, 10)); } return true; }

test('the put that crosses the snapshot threshold returns before the snapshot is written; the data is all there after', async () => {
  const dir = tmp(), st = createStore({ dir, log: quiet }), c = st.collection('things'), snap = path.join(dir, 'things.snap.json');
  for (let i = 0; i < 4999; i++) c.put({ id: 'a' + i, v: i, pad: 'x'.repeat(50) });
  c.put({ id: 'a4999', v: 4999 });
  assert.equal(fs.existsSync(snap), false, 'the snapshot is not written inside the put');
  await tick(); c.put({ id: 'during', v: 1 });   // a write while the compaction is running (it yields between slices)
  assert.ok(await until(() => fs.existsSync(snap)), 'the snapshot is written shortly after, off the request path');
  assert.ok(await until(() => !fs.readdirSync(dir).some((f) => /\.jsonl\.r\d+$/.test(f))), 'the rotated journal is deleted once in the snapshot');
  const again = createStore({ dir, log: quiet }).collection('things');
  assert.equal(again.size(), 5001); assert.equal(again.get('a123').v, 123); assert.equal(again.get('during').v, 1, 'the write made during the compaction is kept');
});

test('a crash in the middle of a compaction loses nothing: snapshot + rotated journal + journal are replayed in order', () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, 'things.snap.json'), JSON.stringify({ at: 1, items: [{ id: 'a', v: 1 }, { id: 'gone', v: 1 }] }));
  fs.writeFileSync(path.join(dir, 'things.jsonl.r1'), JSON.stringify({ op: 'put', o: { id: 'a', v: 2 } }) + '\n' + JSON.stringify({ op: 'del', id: 'gone' }) + '\n');
  fs.writeFileSync(path.join(dir, 'things.jsonl'), JSON.stringify({ op: 'put', o: { id: 'b', v: 3 } }) + '\n');
  const c = createStore({ dir, log: quiet }).collection('things');
  assert.equal(c.get('a').v, 2); assert.equal(c.get('b').v, 3); assert.equal(c.get('gone'), null);
});

test('a failed snapshot is recorded on Platform Health and its journal is kept', async () => {
  const dir = tmp(), errors = createErrors({ log: quiet }), st = createStore({ dir, log: quiet, errors }), c = st.collection('things');
  fs.mkdirSync(path.join(dir, 'things.snap.json'));   // the snapshot cannot be renamed into place
  for (let i = 0; i < 5000; i++) c.put({ id: 'a' + i, v: i });
  assert.ok(await until(() => errors.view().jobs.some((j) => j.name === 'store.snapshot' && j.failures > 0)), 'recorded as a failing job');
  const j = errors.view().jobs.find((x) => x.name === 'store.snapshot'); assert.match(j.last_error, /collection things/);
  fs.rmdirSync(path.join(dir, 'things.snap.json'));
  const again = createStore({ dir, log: quiet }).collection('things'); assert.equal(again.size(), 5000, 'nothing lost: the journals are replayed');
});

test('an unreadable snapshot is set aside and the journal is loaded (the engine still starts); a bad journal line is skipped', () => {
  const dir = tmp(); const warns = [];
  fs.writeFileSync(path.join(dir, 'things.snap.json'), '{"at":1,"items":[{"id":"a"');   // cut off
  fs.writeFileSync(path.join(dir, 'things.jsonl'), JSON.stringify({ op: 'put', o: { id: 'b', v: 2 } }) + '\nnot json\n' + JSON.stringify({ op: 'put', o: { id: 'c', v: 3 } }) + '\n');
  const errors = createErrors({ log: quiet });
  const c = createStore({ dir, log: Object.assign({}, quiet, { warn: (m) => warns.push(m) }), errors }).collection('things');
  assert.equal(c.get('b').v, 2); assert.equal(c.get('c').v, 3);
  assert.ok(fs.readdirSync(dir).some((f) => /^things\.snap\.json\.bad-\d+$/.test(f)), 'the unreadable snapshot is kept aside');
  assert.ok(errors.view().jobs.some((j) => j.name === 'store.snapshot' && /unreadable snapshot/.test(j.last_error)), 'and recorded');
  assert.ok(warns.some((m) => /unreadable journal lines ignored/.test(m)));
});
