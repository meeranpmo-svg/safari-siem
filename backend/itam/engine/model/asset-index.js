// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// An index of the assets collection by identity key (serial / uuid / tag / MAC / ip+name / name, the keys their sightings carry)
// and by short host name - so matching one sighting (merge.decideMatch) or one discovered device (merge.duplicateCandidates) looks
// at the few assets that share a key instead of every asset. From the field: a Hyper-V host with 200 VMs against 5,000 assets
// was 1,000,000 asset comparisons per report.
//
// The index only narrows: it returns a SUPERSET of the assets that can match, in the collection's own order, and the caller runs the
// same pure function (decideMatch / duplicateCandidates) over it - so the answer is the one a full scan gives (tests/asset-index).
// Kept up to date through store.onChange('assets') (put / patch / remove); rebuilt from the collection every rebuildMs (10 min) as a
// safety net for a record changed in place without a write. A store without onChange: null - the caller scans as before.
//
//   indexFor(store) → { candidates(keys[]) → asset[], size(), rebuild() } | null    one index per store
const merge = require('./merge');

const lc = (v) => String(v == null ? '' : v).trim().toLowerCase();
const shortName = (v) => lc(v).split('.')[0];
const byStore = new WeakMap();

function keysOf(a) {
  if (!a || a.status === 'disposed') return [];
  const ks = new Set(merge.assetKeys(a).map((x) => x.k));
  if (a.name) ks.add('host:' + shortName(a.name));
  return [...ks];
}

function createAssetIndex(store, opts = {}) {
  const col = store.collection('assets'), now = opts.now || Date.now, rebuildMs = opts.rebuildMs || 600000;
  const byKey = new Map();   // key -> Set(id)
  const keysById = new Map(); // id -> keys[]
  const order = new Map();   // id -> position, mirroring the collection's own (Map insertion) order
  let seq = 0, builtAt = 0;
  function drop(id) { for (const k of keysById.get(id) || []) { const s = byKey.get(k); if (s) { s.delete(id); if (!s.size) byKey.delete(k); } } keysById.delete(id); }
  function add(a) {
    if (!order.has(a.id)) order.set(a.id, seq++);
    const ks = keysOf(a); keysById.set(a.id, ks);
    for (const k of ks) { let s = byKey.get(k); if (!s) byKey.set(k, (s = new Set())); s.add(a.id); }
  }
  function rebuild() { byKey.clear(); keysById.clear(); order.clear(); seq = 0; for (const a of col.all()) add(a); builtAt = now(); }
  store.onChange('assets', (id, op) => {
    if (!builtAt) return;   // not built yet: the first query builds it
    drop(id);
    if (op === 'del') { order.delete(id); return; }
    const a = col.get(id); if (a) add(a); else order.delete(id);
  });
  function candidates(keys) {
    if (!builtAt || now() - builtAt > rebuildMs) rebuild();
    const ids = new Set();
    for (const k of keys || []) for (const id of byKey.get(k) || []) ids.add(id);
    return [...ids].sort((x, y) => order.get(x) - order.get(y)).map((id) => col.get(id)).filter((a) => a && a.status !== 'disposed');
  }
  return { candidates, rebuild, size: () => keysById.size };
}

function indexFor(store, opts) {
  if (!store || typeof store.onChange !== 'function' || typeof store.collection !== 'function') return null;
  let ix = byStore.get(store); if (!ix) { ix = createAssetIndex(store, opts); byStore.set(store, ix); }
  return ix;
}

// the keys to look up for a sighting's identity keys (decideMatch) and for a discovered device (duplicateCandidates)
const matchKeys = (identityKeys) => (identityKeys || []).map((x) => x.k);
function duplicateKeys(f) {
  f = f || {};
  const hex12 = (v) => lc(v).replace(/[^0-9a-f]/g, '');
  const out = [];
  for (const m of [f.mac].concat(Array.isArray(f.macs) ? f.macs : [])) { const h = hex12(m); if (h.length === 12) out.push('mac:' + h); }
  if (f.serial && lc(f.serial).length >= 3) out.push('serial:' + lc(f.serial));
  const host = shortName(f.hostname || f.name || ''); if (host.length >= 3) out.push('host:' + host);
  return out;
}

module.exports = { indexFor, createAssetIndex, matchKeys, duplicateKeys, keysOf };
