// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * m365-backup/restore.js - what an APPROVED restore or export does (m365-backup.js decides who may: four-eyes, a person).
 *   restore({ graph (the RESTORE app, mode write), chunks, manifest, ids, dest, label })
 *     mail      a "Restored-<date>-<request>" folder is created in the destination mailbox; each message is created from its MIME
 *               (POST /users/{id}/messages, Content-Type text/plain, base64) and moved into that folder. Graph creates a message
 *               from MIME as a draft - the content, headers and attachments are the original's (said on the page).
 *     files     a "Restored-<date>-<request>" folder is created at the root of the destination drive; each file is uploaded into it
 *               (up to 4 MiB in one PUT, larger through an upload session in 5 MiB ranges), always with conflictBehavior=fail. The
 *               original path is kept in the name ("Finance - Q3 - budget.xlsx"); duplicates get " (2)".
 *     Nothing is ever written outside that folder, nothing is overwritten (graph.js refuses any other write).
 *   exportZip({ chunks, manifest, ids, file })   a ZIP (stored, CRC-32) of .eml / files written to the engine's data folder - never
 *               the web root; the one-time link and its expiry are m365-backup.js's
 */
const fs = require('node:fs');

const SMALL = 4 * 1024 * 1024, PART = 5 * 1024 * 1024;   // upload ranges: a multiple of 320 KiB as Graph requires
const nameSafe = (s) => String(s || 'item').replace(/[\u0000-\u001f\u007f"*:<>?/\\|#%]/g, '_').replace(/^[\s.]+|[\s.]+$/g, '').slice(0, 200) || 'item';

function restoredName(date, label) { return 'Restored-' + date + (label ? '-' + String(label).replace(/[^A-Za-z0-9]/g, '').slice(0, 20) : ''); }

async function restore(o) {
  const { graph, chunks, manifest, ids, dest } = o, date = new Date((o.now || Date.now)()).toISOString().slice(0, 10), folderName = restoredName(date, o.label);
  const out = { folder: folderName, restored: 0, failed: 0, bytes: 0, errors: [] };
  const pickItems = ids && ids.length ? ids.map((id) => [id, manifest.items[id]]).filter(([, it]) => it && !it.deleted_at || it && o.includeDeleted) : Object.entries(manifest.items).filter(([, it]) => !it.deleted_at);
  if (dest.kind === 'mail') {
    const u = encodeURIComponent(dest.user_id);
    const f = await graph.send('POST', '/v1.0/users/' + u + '/mailFolders', { displayName: folderName });
    for (const [, it] of pickItems) {
      if (it.kind !== 'mail') continue;
      try {
        const mime = await chunks.getItem(it);
        const m = await graph.send('POST', '/v1.0/users/' + u + '/messages', mime.toString('base64'), { 'Content-Type': 'text/plain' });
        await graph.send('POST', '/v1.0/users/' + u + '/messages/' + encodeURIComponent(m.id) + '/move', { destinationId: f.id });
        out.restored++; out.bytes += it.size;
      } catch (e) { out.failed++; if (out.errors.length < 5) out.errors.push(String(e.message).slice(0, 160)); }
    }
  } else {
    const d = encodeURIComponent(dest.drive_id);
    const f = await graph.send('POST', '/v1.0/drives/' + d + '/root/children', { name: folderName, folder: {}, '@microsoft.graph.conflictBehavior': 'fail' });
    const used = new Set();
    for (const [, it] of pickItems) {
      if (it.kind !== 'file') continue;
      let nm = nameSafe([it.path, it.name].filter(Boolean).join(' - ').replace(/\//g, ' - ')), k = 2; const base = nm;
      while (used.has(nm.toLowerCase())) { const m = /^(.*?)(\.[^.]{1,12})?$/.exec(base); nm = m[1] + ' (' + k++ + ')' + (m[2] || ''); } used.add(nm.toLowerCase());
      try {
        const buf = await chunks.getItem(it), seg = '/v1.0/drives/' + d + '/items/' + encodeURIComponent(f.id) + ':/' + encodeURIComponent(nm) + ':';
        if (buf.length <= SMALL) await graph.send('PUT', seg + '/content?@microsoft.graph.conflictBehavior=fail', buf);
        else { const s = await graph.send('POST', seg + '/createUploadSession', { item: { '@microsoft.graph.conflictBehavior': 'fail' } }); for (let off = 0; off < buf.length; off += PART) await graph.putRange(s.uploadUrl, buf.subarray(off, Math.min(buf.length, off + PART)), off, buf.length); }
        out.restored++; out.bytes += it.size;
      } catch (e) { out.failed++; if (out.errors.length < 5) out.errors.push(String(e.message).slice(0, 160)); }
    }
  }
  return out;
}

// ---- a ZIP file (stored entries), enough for .eml and files; names UTF-8 (flag 0x0800)
const CRC = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
function crc32(b) { let c = 0xffffffff; for (let i = 0; i < b.length; i++) c = CRC[(c ^ b[i]) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }
async function exportZip(o) {
  const { chunks, manifest, ids, file } = o, fd = fs.openSync(file, 'w', 0o600), central = []; let off = 0, count = 0, bytes = 0; const used = new Set();
  const write = (b) => { fs.writeSync(fd, b); off += b.length; };
  try {
    const list = ids && ids.length ? ids.map((id) => manifest.items[id]).filter(Boolean) : Object.values(manifest.items).filter((it) => !it.deleted_at);
    for (const it of list) {
      const data = await chunks.getItem(it);
      let nm = (it.kind === 'mail' ? nameSafe(it.path || 'Mail') + '/' + nameSafe(it.name || 'message').slice(0, 120) + '.eml' : (it.path ? it.path.split('/').map(nameSafe).join('/') + '/' : '') + nameSafe(it.name));
      for (let k = 2; used.has(nm); k++) nm = nm.replace(/(\.[^./]{1,12})?$/, ' (' + k + ')$1'); used.add(nm);
      const name = Buffer.from(nm, 'utf8'), crc = crc32(data), h = Buffer.alloc(30);
      h.writeUInt32LE(0x04034b50, 0); h.writeUInt16LE(20, 4); h.writeUInt16LE(0x0800, 6); h.writeUInt16LE(0, 8); h.writeUInt32LE(0, 10); h.writeUInt32LE(crc, 14); h.writeUInt32LE(data.length, 18); h.writeUInt32LE(data.length, 22); h.writeUInt16LE(name.length, 26); h.writeUInt16LE(0, 28);
      const at = off; write(h); write(name); write(data);
      const c = Buffer.alloc(46); c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 4); c.writeUInt16LE(20, 6); c.writeUInt16LE(0x0800, 8); c.writeUInt16LE(0, 10); c.writeUInt32LE(0, 12); c.writeUInt32LE(crc, 16); c.writeUInt32LE(data.length, 20); c.writeUInt32LE(data.length, 24); c.writeUInt16LE(name.length, 28); c.writeUInt32LE(at, 42);
      central.push(Buffer.concat([c, name])); count++; bytes += data.length;
      if (off > 3.9e9) throw Object.assign(new Error('the export is larger than 4 GB - choose fewer items'), { status: 400 });
    }
    const cd = Buffer.concat(central), cdAt = off; write(cd);
    const e = Buffer.alloc(22); e.writeUInt32LE(0x06054b50, 0); e.writeUInt16LE(count, 8); e.writeUInt16LE(count, 10); e.writeUInt32LE(cd.length, 12); e.writeUInt32LE(cdAt, 16); write(e);
  } finally { fs.closeSync(fd); }
  return { count, bytes };
}

module.exports = { restore, exportZip, crc32, restoredName, nameSafe };
