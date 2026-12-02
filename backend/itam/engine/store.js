// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * State store — append-only JSON-lines journals + snapshots plus a hash-chained audit journal.
 * Same proven implementation as sentra-grcai/engine/store.js (sentra-siem state.js lineage).
 *
 *   createStore({ dir, log, fsync })
 *     → { collection(name) → { get, all, put, patch, remove, size }, onChange(name, fn(id, op)),
 *         audit(entry) → rec, auditTail(n, filter), verifyAudit() → {ok, checked, bad_at?}, snapshot(), close() }
 *
 * Layout (dir = /var/lib/sentra-itam/state):
 *   <name>.jsonl / <name>.snap.json   collection journal + snapshot (compaction = snapshot, then truncate journal)
 *   <name>.jsonl.r<N>                 a journal rotated away by a compaction that is running (or failed): replayed after the
 *                                     snapshot and before <name>.jsonl, deleted once a snapshot that includes it is written
 *
 * Compaction after COMPACT_AT writes (from the field: it ran INSIDE the put that crossed the threshold, stringifying the whole
 * collection synchronously - a large collection blocked every page for seconds): the put only rotates the journal (a rename)
 * and schedules the snapshot; the snapshot is written off the request path in slices (the event loop is given back between
 * them), fsync'd and renamed into place, then the rotated journal is deleted. A crash at any point loses nothing (snapshot +
 * rotated journals + journal are replayed in order; replaying a journal over a newer snapshot gives the same state). A
 * snapshot that fails is logged and recorded on Platform Health (job "store.snapshot"), and its journals stay for the next try;
 * a journal past JOURNAL_WARN bytes is warned about. Loading streams the files (no 512 MB string limit), skips a line that
 * cannot be parsed, and sets an unreadable snapshot aside (.bad-<time>) instead of refusing to start.
 *   audit-YYYYMM.jsonl                audit journal, never compacted. Each record carries seq, prev (hash of the
 *                                     previous record) and hash = sha256(prev + "\n" + JSON of the record without
 *                                     `hash`). Editing or deleting any line breaks the chain.
 *
 * Retire/dispose set a status and append a lifecycle event; the record and its audit trail stay. `remove` is used for
 * internal/ephemeral collections and by the admin asset delete (engine/asset-delete.js), which audits a snapshot.
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const { StringDecoder } = require('node:string_decoder');

const NAME_RE = /^[a-z][a-z0-9_-]{0,40}$/;
const COMPACT_AT = 5000, JOURNAL_WARN = 256 * 1048576, SLICE_ITEMS = 2000, SLICE_BYTES = 4 * 1048576;

// every line of a file, read in 1 MB pieces (a journal can be larger than the longest string V8 allows); ENOENT is no file
function forEachLine(file, fn) {
  let fd; try { fd = fs.openSync(file, 'r'); } catch (e) { if (e.code === 'ENOENT') return false; throw e; }
  try {
    const buf = Buffer.allocUnsafe(1048576), dec = new StringDecoder('utf8'); let rest = '', n;
    while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
      const parts = (rest + dec.write(buf.subarray(0, n))).split('\n'); rest = parts.pop();
      for (const l of parts) if (l) fn(l);
    }
    rest += dec.end(); if (rest) fn(rest);
  } finally { fs.closeSync(fd); }
  return true;
}
const GENESIS = '0'.repeat(64);
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

function chainHash(rec) {
  const { hash, ...rest } = rec; // eslint-disable-line no-unused-vars
  return sha256(rest.prev + '\n' + JSON.stringify(rest));
}

function createStore(opts = {}) {
  const dir = opts.dir;
  if (!dir) throw new Error('createStore needs dir');
  const log = opts.log || { info() {}, warn() {}, error() {} };
  // Platform Health: the engine's error register (main.js passes app.errors), else the process-wide one
  const errs = () => opts.errors || require('./errors').shared();
  const report = (e) => { try { errs().report('store.snapshot', e); } catch (x) { /* reporting never breaks a write */ } };
  const every = (key, ms, lvl, msg, f) => { if (typeof log.every === 'function') log.every(key, ms, lvl, msg, f); else if (log[lvl]) log[lvl](msg, f); };
  const doFsync = !!opts.fsync;
  fs.mkdirSync(dir, { recursive: true });
  const cols = new Map();
  const RING = 5000;
  const ring = [];
  let auditFd = null; let auditMonth = ''; let lastHash = GENESIS; let seq = 0;

  function auditFiles() { return fs.readdirSync(dir).filter((f) => /^audit-\d{6}\.jsonl$/.test(f)).sort(); }

  (function loadAuditTail() {
    const files = auditFiles();
    for (let i = Math.max(0, files.length - 2); i < files.length; i++) {
      const lines = fs.readFileSync(path.join(dir, files[i]), 'utf8').split('\n');
      for (const line of lines) {
        if (!line) continue;
        let rec; try { rec = JSON.parse(line); } catch { continue; }
        ring.push(rec); if (ring.length > RING) ring.shift();
        if (rec.hash) { lastHash = rec.hash; seq = rec.seq || seq; }
      }
    }
  })();

  function openCollection(name) {
    if (!NAME_RE.test(name)) throw new Error(`invalid collection name ${name}`);
    const jpath = path.join(dir, `${name}.jsonl`);
    const spath = path.join(dir, `${name}.snap.json`);
    const items = new Map();
    let snapText = null;
    try { snapText = fs.readFileSync(spath, 'utf8'); } catch (e) { if (e.code !== 'ENOENT') throw e; }
    if (snapText !== null) {
      try { const snap = JSON.parse(snapText); for (const o of snap.items || []) items.set(o.id, o); }
      catch (e) {
        // an unreadable snapshot is set aside (kept for the administrator) and the journals are loaded - never a refusal to start
        const aside = spath + '.bad-' + Date.now(); try { fs.renameSync(spath, aside); } catch (x) { /* it stays where it is; the next snapshot replaces it */ }
        log.error('store: unreadable snapshot set aside - the collection is loaded from its journals', { name, err: e.message, aside });
        report(new Error('collection ' + name + ': unreadable snapshot set aside (' + aside + ')'));
      }
    }
    snapText = null;
    // rotated journals (a compaction that was running or failed), oldest first, then the journal
    const rotated = fs.readdirSync(dir).map((f) => { const m = new RegExp('^' + name + '\\.jsonl\\.r(\\d+)$').exec(f); return m ? { n: +m[1], f: path.join(dir, f) } : null; }).filter(Boolean).sort((a, b) => a.n - b.n);
    let bad = 0;
    const apply = (line) => {
      let rec; try { rec = JSON.parse(line); } catch { bad++; return; }
      if (rec.op === 'put' && rec.o && rec.o.id !== undefined) items.set(rec.o.id, rec.o);
      else if (rec.op === 'del') items.delete(rec.id);
    };
    for (const r of rotated) forEachLine(r.f, apply);
    forEachLine(jpath, apply);
    if (bad) log.warn('store: unreadable journal lines ignored', { name, bad });
    let bytes = 0; try { bytes = fs.statSync(jpath).size; } catch (e) { if (e.code !== 'ENOENT') throw e; }
    const col = { name, jpath, spath, items, fd: fs.openSync(jpath, 'a'), writes: 0, bytes, gen: 0, compacting: false, rot: rotated.length ? rotated[rotated.length - 1].n : 0 };
    cols.set(name, col);
    return col;
  }

  function append(col, rec) {
    const line = JSON.stringify(rec) + '\n';
    fs.writeSync(col.fd, line);
    if (doFsync) fs.fsyncSync(col.fd);
    col.writes++; col.bytes += Buffer.byteLength(line);
    if (col.bytes > JOURNAL_WARN) every('store-journal-' + col.name, 3600000, 'warn', 'store: a collection journal is large - its compaction is not keeping up or keeps failing', { name: col.name, mb: Math.round(col.bytes / 1048576) });
    // the request that crosses the threshold only schedules the compaction; it never waits for it
    if (col.writes >= COMPACT_AT && !col.compacting) { col.compacting = true; setImmediate(() => { compactAsync(col).catch(() => { /* recorded inside */ }); }); }
  }

  // the rotated journals up to n are in a snapshot now: delete them
  function dropRotated(col, upTo) {
    for (const f of fs.readdirSync(dir)) {
      const m = new RegExp('^' + col.name + '\\.jsonl\\.r(\\d+)$').exec(f);
      if (m && +m[1] <= upTo) { try { fs.unlinkSync(path.join(dir, f)); } catch (e) { if (e.code !== 'ENOENT') log.warn('store: rotated journal not deleted', { name: col.name, err: e.message }); } }
    }
  }
  // the journal becomes <name>.jsonl.r<N>; new writes go to a fresh journal (a rename: nothing is copied, nothing lost)
  function rotate(col) {
    fs.closeSync(col.fd);
    const n = ++col.rot;
    fs.renameSync(col.jpath, col.jpath + '.r' + n);
    col.fd = fs.openSync(col.jpath, 'a'); col.writes = 0; col.bytes = 0;
    return n;
  }
  const tick = () => new Promise((r) => setImmediate(r));
  // off the request path, in slices: the items as they were at the rotation (puts replace objects, they never mutate them)
  async function compactAsync(col) {
    const gen = ++col.gen, tmp = col.spath + '.atmp';
    let fd = null, n = 0;
    try {
      n = rotate(col);
      const list = [...col.items.values()];
      fd = fs.openSync(tmp, 'w');
      fs.writeSync(fd, '{"at":' + Date.now() + ',"items":[');
      let buf = '', cnt = 0;
      for (let i = 0; i < list.length; i++) {
        buf += (i ? ',' : '') + JSON.stringify(list[i]);
        if (++cnt >= SLICE_ITEMS || buf.length >= SLICE_BYTES) { fs.writeSync(fd, buf); buf = ''; cnt = 0; await tick(); }
      }
      fs.writeSync(fd, buf + ']}'); fs.fsyncSync(fd); fs.closeSync(fd); fd = null;
      if (col.gen !== gen || !cols.has(col.name)) { fs.unlinkSync(tmp); return; }   // a newer snapshot was written meanwhile: keep that one
      fs.renameSync(tmp, col.spath);
      dropRotated(col, n);
      report(null);
    } catch (e) {
      if (fd !== null) { try { fs.closeSync(fd); } catch (x) { /* already closed */ } }
      try { fs.unlinkSync(tmp); } catch (x) { /* nothing to remove */ }
      log.error('store: snapshot failed - its journals are kept and replayed; the next compaction tries again', { name: col.name, err: e.message });
      report(new Error('collection ' + col.name + ': ' + e.message));
      throw e;
    } finally { col.compacting = false; }
  }

  // the synchronous snapshot (the 6-hourly compaction and close): the whole collection, then the journal and every rotated one go
  function snapshotCol(col) {
    col.gen++;
    const tmp = col.spath + '.tmp';
    const fd = fs.openSync(tmp, 'w');
    try { fs.writeSync(fd, JSON.stringify({ at: Date.now(), items: [...col.items.values()] })); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    fs.renameSync(tmp, col.spath);
    fs.closeSync(col.fd);
    fs.writeFileSync(col.jpath, '');
    col.fd = fs.openSync(col.jpath, 'a');
    col.writes = 0; col.bytes = 0;
    dropRotated(col, col.rot);
  }

  // change listeners per collection (asset-propagate.js): called after a write, never able to fail it
  const listeners = new Map();
  function onChange(name, fn) { if (!listeners.has(name)) listeners.set(name, []); listeners.get(name).push(fn); }
  function notify(name, id, op) { for (const fn of listeners.get(name) || []) { try { fn(id, op); } catch (e) { /* a listener never breaks a write; it reports through its own guard */ } } }
  function collection(name) {
    const col = cols.get(name) || openCollection(name);
    return {
      get: (id) => col.items.get(id) || null,
      all(filter) { const out = []; for (const o of col.items.values()) if (!filter || filter(o)) out.push(o); return out; },
      size: () => col.items.size,
      put(obj) {
        if (!obj || obj.id === undefined || obj.id === null || obj.id === '') throw new Error(`put into ${name} needs id`);
        const o = JSON.parse(JSON.stringify(obj));
        append(col, { op: 'put', o });
        col.items.set(o.id, o);
        notify(name, o.id, 'put');
        return o;
      },
      patch(id, fn) {
        const cur = col.items.get(id);
        if (!cur) return null;
        const copy = JSON.parse(JSON.stringify(cur));
        const res = fn(copy);
        const next = res && typeof res === 'object' ? res : copy;
        next.id = id;
        append(col, { op: 'put', o: next });
        col.items.set(id, next);
        notify(name, id, 'put');
        return next;
      },
      remove(id) {
        if (!col.items.has(id)) return false;
        append(col, { op: 'del', id });
        col.items.delete(id);
        notify(name, id, 'del');
        return true;
      },
    };
  }

  function audit(entry) {
    const at = entry.at || new Date().toISOString();
    const rec = Object.assign({ seq: seq + 1, at }, entry, { seq: seq + 1, at, prev: lastHash });
    delete rec.hash;
    rec.hash = chainHash(rec);
    const month = at.slice(0, 7).replace('-', '');
    if (month !== auditMonth) {
      if (auditFd !== null) fs.closeSync(auditFd);
      auditFd = fs.openSync(path.join(dir, `audit-${month}.jsonl`), 'a');
      auditMonth = month;
    }
    fs.writeSync(auditFd, JSON.stringify(rec) + '\n');
    if (doFsync) fs.fsyncSync(auditFd);
    seq = rec.seq; lastHash = rec.hash;
    ring.push(rec); if (ring.length > RING) ring.shift();
    return rec;
  }

  function auditTail(n = 100, filter) {
    const out = [];
    for (let i = ring.length - 1; i >= 0 && out.length < n; i--) if (!filter || filter(ring[i])) out.push(ring[i]);
    return out;
  }

  function verifyAudit() {
    let prev = GENESIS; let checked = 0;
    for (const f of auditFiles()) {
      const lines = fs.readFileSync(path.join(dir, f), 'utf8').split('\n');
      for (let i = 0; i < lines.length; i++) {
        if (!lines[i]) continue;
        let rec; try { rec = JSON.parse(lines[i]); } catch { return { ok: false, checked, bad_at: `${f}:${i + 1}`, reason: 'unreadable line' }; }
        if (rec.prev !== prev || chainHash(rec) !== rec.hash) return { ok: false, checked, bad_at: `${f}:${i + 1}`, reason: 'hash chain broken' };
        prev = rec.hash; checked++;
      }
    }
    return { ok: true, checked, head: prev };
  }

  function snapshot() {
    for (const col of cols.values()) {
      if (!col.writes) continue;
      try { snapshotCol(col); } catch (e) { log.error('store: snapshot failed', { name: col.name, err: e.message }); report(new Error('collection ' + col.name + ': ' + e.message)); }
    }
  }

  return {
    collection, onChange, audit, auditTail, verifyAudit, snapshot, dir,
    close() {
      snapshot();
      for (const col of cols.values()) { try { fs.closeSync(col.fd); } catch { /* ignore */ } }
      cols.clear();
      if (auditFd !== null) { try { fs.closeSync(auditFd); } catch { /* ignore */ } auditFd = null; auditMonth = ''; }
    },
  };
}

module.exports = { createStore, sha256, chainHash, GENESIS };
