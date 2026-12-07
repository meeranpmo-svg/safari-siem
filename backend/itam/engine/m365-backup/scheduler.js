// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * m365-backup/scheduler.js - one backup run of one scope, incremental by Graph change tracking, resumable; the GFS retention;
 * the priority queue with a concurrency limit.
 *
 *   backupScope({ scope, run, graph, chunks, prev (the last manifest or null), checkpoint, saveCheckpoint, now, tombstoneDays, onItem })
 *     mail       GET /users/{id}/mailFolders/delta (folders) and, per folder, /mailFolders/{fid}/messages/delta; each new or changed
 *                message is read as MIME (/messages/{id}/$value) and stored as an .eml; '@removed' -> a tombstone
 *     onedrive / sharepoint   GET /drives/{id}/root/delta; a changed file (its cTag / size changed) is downloaded - over 16 MiB in
 *                8 MiB ranges, each range retried on its own; a deleted item -> a tombstone; folders give each file its path
 *     The first run (no delta link) is a full sync; later runs fetch only the changes. A delta link Graph no longer accepts (410)
 *     starts a full sync again. The new delta links are kept only when the run finishes - a failed run starts again from the last
 *     good links, and what it already stored is found by dedup (nothing is uploaded twice).
 *     Checkpoint: after every page (at most every 20 s) the position (the next page link, the folders done, the items so far) is
 *     saved ENCRYPTED in the engine's data folder; a run cut off by a restart (the platform restarts on updates) is "interrupted",
 *     not failed, and resumes from there.
 *   gfsKeep(runs, policy, now, pinned)  which good runs to keep: the newest; per day / ISO week / month / year the newest run, for the
 *     last daily / weekly / monthly / yearly N; every pinned run (the last good point before a ransomware-like run)
 *   pool(items, n, fn)  at most n scopes at a time
 * Not in scope: SharePoint lists (non-library list items) and OneDrive / SharePoint version history - each run keeps the CURRENT
 * version (every run is a point in time, so the history builds up in the backup itself); reading every old version would multiply
 * the Graph calls per file.
 */
const A = require('./analytics');

const RANGE_OVER = 16 * 1024 * 1024, RANGE = 8 * 1024 * 1024;
const clean = (v, m) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, m || 300);

async function backupScope(o) {
  const { scope, graph, chunks } = o, now = o.now || Date.now;
  const prevItems = (o.prev && o.prev.items) || {}, ck = o.checkpoint || null;
  const items = ck ? ck.items : JSON.parse(JSON.stringify(prevItems)), folders = ck ? ck.folders : Object.assign({}, (o.prev && o.prev.folders) || {});
  const links = ck ? ck.links : JSON.parse(JSON.stringify(scope.delta || {}));
  const done = new Set(ck ? ck.done : []);
  const st = ck ? ck.st : { fetched: 0, bytes: 0, pages: 0, full: !Object.keys(scope.delta || {}).length };
  let lastSave = 0;
  const save = async (where) => { if (!o.saveCheckpoint || now() - lastSave < (o.checkpointMs == null ? 20000 : o.checkpointMs)) return; lastSave = now(); await o.saveCheckpoint({ run: o.run, scope: scope.id, items, folders, links, done: [...done], st, where }); };
  const tomb = (id) => { if (items[id] && !items[id].deleted_at) items[id].deleted_at = new Date(now()).toISOString(); };

  async function pages(start, key, onPage) {
    let url = (ck && ck.where && ck.where.key === key && ck.where.next) || start, full = false;
    for (let i = 0; i < 100000 && url; i++) {
      const j = await graph.get(url);
      if (j._gone) { if (full) throw Object.assign(new Error('Graph refused a fresh delta query'), { status: 502, cls: 'graph' }); full = true; delete links[key]; st.full = true; url = o.fresh(key); continue; }
      await onPage(j.value || []); st.pages++;
      if (j['@odata.nextLink']) { url = j['@odata.nextLink']; await save({ key, next: url }); continue; }
      if (j['@odata.deltaLink']) links[key] = j['@odata.deltaLink'];
      url = null;
    }
  }
  if (scope.workload === 'mail') {
    const u = encodeURIComponent(scope.user_id);
    o.fresh = (key) => (key === 'folders' ? '/v1.0/users/' + u + '/mailFolders/delta?$select=id,displayName,parentFolderId' : '/v1.0/users/' + u + '/mailFolders/' + encodeURIComponent(key.slice(2)) + '/messages/delta?$select=id,subject,receivedDateTime,lastModifiedDateTime,changeKey');
    await pages(links.folders || o.fresh('folders'), 'folders', async (L) => { for (const f of L) { if (f['@removed']) delete folders[f.id]; else folders[f.id] = { name: clean(f.displayName, 200), parent: f.parentFolderId || null }; } });
    for (const fid of Object.keys(folders)) {
      const key = 'f:' + fid; if (done.has(key)) continue;
      await pages(links[key] || o.fresh(key), key, async (L) => {
        for (const m of L) {
          if (m['@removed']) { tomb(m.id); continue; }
          const p = items[m.id]; if (p && !p.deleted_at && m.changeKey && p.ck === m.changeKey) continue;
          const mime = await graph.getBytes('/v1.0/users/' + u + '/messages/' + encodeURIComponent(m.id) + '/$value');
          const put = await chunks.putItem(mime.body, { cuts: mimeCuts(mime.body) });
          items[m.id] = { kind: 'mail', name: clean(m.subject, 300), path: (folders[fid] || {}).name || '', folder: fid, size: put.size, sha256: put.sha256, chunks: put.chunks, mtime: m.lastModifiedDateTime || m.receivedDateTime || null, ck: m.changeKey || null };
          st.fetched++; st.bytes += put.size; if (o.onItem) o.onItem(items[m.id]);
        }
      });
      done.add(key); await save({ key: 'between' });
    }
    for (const fid of Object.keys(links)) if (fid.startsWith('f:') && !folders[fid.slice(2)]) delete links[fid];
  } else {
    const d = encodeURIComponent(scope.drive_id);
    o.fresh = () => '/v1.0/drives/' + d + '/root/delta';
    await pages(links.drive || o.fresh('drive'), 'drive', async (L) => {
      for (const it of L) {
        if (it.deleted) { tomb(it.id); delete folders[it.id]; continue; }
        if (it.folder || it.root) { folders[it.id] = { name: it.root ? '' : clean(it.name, 255), parent: (it.parentReference && it.parentReference.id) || null }; continue; }
        if (!it.file) continue;
        const p = items[it.id], size = Number(it.size) || 0;
        if (p && !p.deleted_at && p.ctag && p.ctag === it.cTag && p.size === size) { if (p.name !== it.name) { p.name = clean(it.name, 255); } continue; }
        const url = '/v1.0/drives/' + d + '/items/' + encodeURIComponent(it.id) + '/content';
        let buf;
        if (size > RANGE_OVER) {
          const parts = []; for (let off = 0; off < size; off += RANGE) { const end = Math.min(size, off + RANGE) - 1; let tries = 0;
            for (;;) { try { const r = await graph.getBytes(url, { range: [off, end] }); parts.push(r.body.length > end - off + 1 ? r.body.subarray(off, end + 1) : r.body); break; } catch (e) { if (++tries >= 3) throw e; } } }
          buf = Buffer.concat(parts);
        } else buf = (await graph.getBytes(url)).body;
        const put = await chunks.putItem(buf);
        items[it.id] = { kind: 'file', name: clean(it.name, 255), path: pathOf(folders, it.parentReference && it.parentReference.id), size: put.size, sha256: put.sha256, chunks: put.chunks, mtime: it.lastModifiedDateTime || null, ctag: it.cTag || null, entropy: A.entropy(buf) };
        st.fetched++; st.bytes += put.size; if (o.onItem) o.onItem(items[it.id]);
      }
    });
  }
  // tombstones are kept for tombstoneDays, then leave the CURRENT state (older points still hold them)
  const cut = now() - (o.tombstoneDays || 90) * 864e5;
  for (const [id, it] of Object.entries(items)) if (it.deleted_at && Date.parse(it.deleted_at) < cut) delete items[id];
  return { items, folders, links, st };
}
/* the cut points around each large top-level MIME part (an attachment): the part's own bytes (its headers and base64 body) are
   the same in every message that carries the same file, so they dedup; the boundary lines (different per message) are not in them */
function mimeCuts(buf) {
  const head = buf.subarray(0, 65536).toString('latin1'), end = head.indexOf('\r\n\r\n'); if (end < 0) return [];
  const m = /boundary="?([^";\r\n]{1,200})"?/i.exec(head.slice(0, end).replace(/\r\n[ \t]+/g, ' ')); if (!m) return [];
  const mark = Buffer.from('\r\n--' + m[1], 'latin1'), out = []; let at = buf.indexOf(mark, end);
  while (at >= 0) {
    const eol = buf.indexOf('\r\n', at + mark.length); if (eol < 0) break;
    const start = eol + 2, next = buf.indexOf(mark, start); if (next < 0) break;
    if (next - start >= 32768) out.push(start, next);
    at = next;
  }
  return out;
}
function pathOf(folders, id) { const out = []; let k = id, n = 0; while (k && folders[k] && n++ < 64) { if (folders[k].name) out.unshift(folders[k].name); k = folders[k].parent; } return out.join('/'); }

const PERIODS = { daily: (t) => new Date(t).toISOString().slice(0, 10), weekly: (t) => { const d = new Date(t); const day = (d.getUTCDay() + 6) % 7; d.setUTCDate(d.getUTCDate() - day); return d.toISOString().slice(0, 10); }, monthly: (t) => new Date(t).toISOString().slice(0, 7), yearly: (t) => new Date(t).toISOString().slice(0, 4) };
/* runs: [{id, at, status}] (good ones count); policy {daily, weekly, monthly, yearly}; pinned: Set of run ids */
function gfsKeep(runs, policy, pinned) {
  const good = runs.filter((r) => r.status === 'ok' || r.status === 'partial').sort((a, b) => Date.parse(b.at) - Date.parse(a.at)), keep = new Set();
  if (good[0]) keep.add(good[0].id);
  for (const [k, fn] of Object.entries(PERIODS)) {
    const n = Math.max(0, Number((policy || {})[k]) || 0), seen = new Set();
    for (const r of good) { const p = fn(Date.parse(r.at)); if (seen.has(p)) continue; if (seen.size >= n) break; seen.add(p); keep.add(r.id); }
  }
  for (const r of runs) if (pinned && pinned.has(r.id)) keep.add(r.id);
  return keep;
}
async function pool(items, n, fn) {
  let i = 0; const out = [];
  await Promise.all(Array.from({ length: Math.max(1, Math.min(n, items.length)) }, async () => { while (i < items.length) { const k = i++; out[k] = await fn(items[k], k); } }));
  return out;
}

module.exports = { backupScope, gfsKeep, pool, pathOf, mimeCuts, PERIODS };
