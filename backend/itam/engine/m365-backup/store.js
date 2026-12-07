// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * m365-backup/store.js - the content-addressed, compressed, encrypted chunk store over one or more targets (targets.js).
 *
 *   chunks    every item (a mail's MIME, a file's bytes) is cut into fixed 4 MiB pieces. A piece's id is HMAC-SHA256(data key,
 *             SHA-256(piece)) - the same attachment or file held by many people is stored ONCE, and the id reveals nothing about the
 *             content to whoever reads the bucket (a plain hash would let anyone test "is this known file in the backup?").
 *             Fixed-size pieces dedup whole files and appended files; an edit in the middle of a large file re-stores the pieces
 *             after it (content-defined chunking is not done - said so).
 *   compress  zstd (node:zlib, Node 22.15+) when this Node has it, else Brotli; the algorithm is a byte in each piece, so either is
 *             read back. A piece that does not shrink (JPEG, ZIP, Office files) is kept uncompressed.
 *   encrypt   AES-256-GCM, a fresh random 96-bit nonce per piece, the piece id as additional data (a piece cannot be swapped for
 *             another). The data key is 32 random bytes kept SEALED by the platform vault (discovery/vault.js createSealer) - never on
 *             the target, never logged or returned.
 *   format    'M3B1' | alg (0 none, 1 zstd, 2 brotli) | nonce 12 | tag 16 | ciphertext
 *   manifests one per run per scope: the full state of the scope at that point in time (item id -> name, path, size, modified,
 *             SHA-256 of the whole item, its piece ids, tombstone date for a deleted item). Encrypted the same way; a copy is kept
 *             in the engine's data folder for fast browsing and restore. A manifest alone restores its point in time.
 *   index     the pieces known to be on each target (an append-only local file, loaded at start): a piece already there is not
 *             uploaded again. After every write the target is asked (HEAD) for the size it holds.
 *   prune     mark-and-sweep: the pieces referenced by every manifest still kept are marked; every other piece on the target is
 *             deleted - unless the target's immutability lock still holds it (then it is left and retried next time).
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const zlib = require('node:zlib');

const CHUNK = 4 * 1024 * 1024, MAGIC = Buffer.from('M3B1');
const HAS_ZSTD = typeof zlib.zstdCompressSync === 'function';
const bad = (msg, status = 400) => Object.assign(new Error(msg), { status });
const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');

function compress(buf) {
  if (buf.length < 64) return [0, buf];
  const c = HAS_ZSTD ? zlib.zstdCompressSync(buf) : zlib.brotliCompressSync(buf, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 5 } });
  return c.length < buf.length * 0.97 ? [HAS_ZSTD ? 1 : 2, c] : [0, buf];
}
function decompress(alg, buf) {
  if (alg === 0) return buf;
  if (alg === 1) { if (!HAS_ZSTD) throw bad('this piece is zstd-compressed and this Node has no zstd - run Node 22.15 or later', 500); return zlib.zstdDecompressSync(buf); }
  if (alg === 2) return zlib.brotliDecompressSync(buf);
  throw bad('unknown compression in a backup piece', 500);
}
function seal(key, aad, plain) {
  const [alg, body] = compress(plain), iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  c.setAAD(Buffer.from(aad)); const ct = Buffer.concat([c.update(body), c.final()]);
  return Buffer.concat([MAGIC, Buffer.from([alg]), iv, c.getAuthTag(), ct]);
}
function open(key, aad, buf) {
  if (!buf || buf.length < 33 || !buf.subarray(0, 4).equals(MAGIC)) throw bad('not a backup piece (corrupted or foreign object)', 500);
  const alg = buf[4], iv = buf.subarray(5, 17), tag = buf.subarray(17, 33), d = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });   // a tag shorter than 16 bytes is refused
  d.setAAD(Buffer.from(aad)); d.setAuthTag(tag);
  let plain; try { plain = Buffer.concat([d.update(buf.subarray(33)), d.final()]); } catch (e) { throw bad('a backup piece failed authentication (altered, or the data key changed)', 500); }
  return decompress(alg, plain);
}

/* createChunkStore({ dir, key: Buffer(32), targets: [{id, t, role}], now }) */
function createChunkStore(o) {
  const key = o.key; if (!Buffer.isBuffer(key) || key.length !== 32) throw bad('the backup data key is not available', 503);
  const dir = o.dir; fs.mkdirSync(path.join(dir, 'manifests'), { recursive: true, mode: 0o700 });
  const now = o.now || Date.now;
  const idx = new Map();   // target id -> Map(piece id -> stored size)
  const idxFile = (tid) => path.join(dir, 'index-' + tid + '.tsv');
  function index(tid) {
    if (idx.has(tid)) return idx.get(tid);
    const m = new Map(); let txt = ''; try { txt = fs.readFileSync(idxFile(tid), 'utf8'); } catch (e) { if (e.code !== 'ENOENT') throw e; }
    for (const l of txt.split('\n')) { if (!l) continue; const [id, n] = l.split('\t'); if (n === '-') m.delete(id); else m.set(id, Number(n)); }
    idx.set(tid, m); return m;
  }
  const remember = (tid, id, n) => { index(tid).set(id, n); fs.appendFileSync(idxFile(tid), id + '\t' + n + '\n', { mode: 0o600 }); };
  const forget = (tid, id) => { index(tid).delete(id); fs.appendFileSync(idxFile(tid), id + '\t-\n', { mode: 0o600 }); };
  const pieceId = (buf) => crypto.createHmac('sha256', key).update(sha256(buf)).digest('hex');
  const ckey = (id) => 'chunks/' + id.slice(0, 2) + '/' + id;
  const primary = () => (o.targets || []).find((x) => x.role !== 'copy') || (o.targets || [])[0];
  const stats = { logical: 0, unique: 0, stored: 0, pieces_new: 0, pieces_dedup: 0 };

  /* store one item's bytes; returns { sha256, size, chunks[] } - written to the primary target (copies follow in the copy job) */
  async function putItem(buf, opt = {}) {
    const P = primary(); if (!P) throw bad('no storage target is set - an administrator adds one in Settings', 409);
    const ids = [], bounds = [];
    // cut points (opt.cuts, e.g. around each large MIME part): pieces never cross them, so an attachment is the same pieces in
    // every message that carries it; inside a segment, 4 MiB pieces
    const cuts = [0].concat((opt.cuts || []).filter((c) => c > 0 && c < buf.length).sort((a, b) => a - b), [buf.length]);
    for (let i = 0; i + 1 < cuts.length; i++) for (let off = cuts[i]; off < cuts[i + 1]; off += CHUNK) bounds.push([off, Math.min(cuts[i + 1], off + CHUNK)]);
    if (!bounds.length) bounds.push([0, 0]);
    for (const [from, to] of bounds) {
      const piece = buf.subarray(from, to), id = pieceId(piece);
      ids.push(id); stats.logical += piece.length;
      if (index(P.id).has(id)) { stats.pieces_dedup++; continue; }
      const enc = seal(key, id, piece), r = await P.t.put(ckey(id), enc, { lockUntil: opt.lockUntil });
      const h = await P.t.head(ckey(id));   // verification after the write: the target holds what was sent
      if (!h || h.size !== enc.length) throw Object.assign(bad('the storage target did not keep a backup piece (size check failed)', 502), { cls: 'storage' });
      remember(P.id, id, enc.length); stats.unique += piece.length; stats.stored += enc.length; stats.pieces_new++;
      if (r && r.locked_until) stats.locked = true;
    }
    return { sha256: sha256(buf), size: buf.length, chunks: ids };
  }
  /* read an item back: every piece fetched, authenticated, decompressed; the whole item's SHA-256 must match */
  async function getItem(item, from) {
    const T = from || primary(); const parts = [];
    for (const id of item.chunks) {
      const enc = await T.t.get(ckey(id)); if (!enc) throw bad('a backup piece is missing on ' + T.id, 500);
      const plain = open(key, id, enc); if (pieceId(plain) !== id) throw bad('a backup piece does not match its id', 500);
      parts.push(plain);
    }
    const buf = Buffer.concat(parts);
    if (sha256(buf) !== item.sha256) throw bad('the restored item does not match the hash recorded at backup time', 500);
    return buf;
  }
  // ---- manifests: encrypted, on every target and in the local folder
  const mkey = (scopeId, runId) => 'manifests/' + safe(scopeId) + '/' + safe(runId) + '.m3m';
  async function putManifest(m) {
    const plain = Buffer.from(JSON.stringify(m)), enc = seal(key, 'manifest|' + m.scope + '|' + m.run, plain), k = mkey(m.scope, m.run);
    const f = path.join(dir, k); fs.mkdirSync(path.dirname(f), { recursive: true, mode: 0o700 }); fs.writeFileSync(f + '.tmp', enc, { mode: 0o600 }); fs.renameSync(f + '.tmp', f);
    for (const T of o.targets || []) { if (T.role === 'copy') continue; await T.t.put(k, enc); const h = await T.t.head(k); if (!h || h.size !== enc.length) throw Object.assign(bad('the storage target did not keep a manifest', 502), { cls: 'storage' }); }
    return k;
  }
  function getManifest(scopeId, runId) {
    let enc; try { enc = fs.readFileSync(path.join(dir, mkey(scopeId, runId))); } catch (e) { if (e.code === 'ENOENT') return null; throw e; }
    return JSON.parse(open(key, 'manifest|' + scopeId + '|' + runId, enc).toString('utf8'));
  }
  function dropManifestLocal(scopeId, runId) { try { fs.unlinkSync(path.join(dir, mkey(scopeId, runId))); } catch (e) { if (e.code !== 'ENOENT') throw e; } }

  /* the copy job (3-2-1): every piece and manifest the primary holds that a copy target lacks is copied there */
  async function copyTo(T) {
    const P = primary(); if (!P || P.id === T.id) return { copied: 0 };
    let copied = 0; const have = index(T.id);
    for (const [id] of index(P.id)) { if (have.has(id)) continue; const enc = await P.t.get(ckey(id)); if (!enc) continue; await T.t.put(ckey(id), enc); const h = await T.t.head(ckey(id)); if (h && h.size === enc.length) { remember(T.id, id, enc.length); copied++; } }
    for (const k of await P.t.list('manifests/')) { if (await T.t.head(k)) continue; const enc = await P.t.get(k); if (enc) { await T.t.put(k, enc); copied++; } }
    return { copied };
  }
  /* mark-and-sweep over every target: keep = the manifests still retained (scope|run) */
  async function prune(keep) {
    const marked = new Set(); let manifests = 0;
    for (const { scope, run } of keep) { const m = getManifest(scope, run); if (!m) continue; manifests++; for (const it of Object.values(m.items || {})) for (const c of it.chunks || []) marked.add(c); }
    const out = { marked: marked.size, manifests, deleted: 0, locked: 0, freed: 0, manifests_deleted: 0 };
    const keepM = new Set(keep.map((x) => mkey(x.scope, x.run)));
    for (const T of o.targets || []) {
      for (const k of await T.t.list('chunks/')) {
        const id = k.split('/').pop(); if (marked.has(id)) continue;
        try { const n = index(T.id).get(id) || 0; if (await T.t.del(k)) { out.deleted++; out.freed += n; } forget(T.id, id); } catch (e) { if (e.locked) out.locked++; else throw e; }
      }
      for (const k of await T.t.list('manifests/')) { if (keepM.has(k)) continue; try { if (await T.t.del(k)) out.manifests_deleted++; } catch (e) { if (e.locked) out.locked++; else throw e; } }
    }
    return out;
  }
  function unique(tid) { let n = 0; for (const v of index(tid).values()) n += v; return { pieces: index(tid).size, stored_bytes: n }; }
  return { putItem, getItem, putManifest, getManifest, dropManifestLocal, copyTo, prune, stats, unique, primary, pieceId };
}
function safe(s) { return String(s).replace(/[^A-Za-z0-9._=-]/g, '_').slice(0, 200); }

module.exports = { createChunkStore, seal, open, compress, decompress, CHUNK, HAS_ZSTD, sha256 };
