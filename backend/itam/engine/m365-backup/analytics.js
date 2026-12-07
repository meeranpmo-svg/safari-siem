// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * m365-backup/analytics.js - the machine learning of Microsoft 365 Backup. Pure functions over METADATA only (counts, sizes, times,
 * extensions, entropy measured on bytes in this engine): no mail or file content ever leaves the engine, and nothing here is sent
 * to an AI except these figures.
 *   entropy(buf)                 Shannon entropy of the first 64 KiB, bits per byte (encrypted data is close to 8)
 *   changeStats(prev, next, ...) per run and scope: added / modified / deleted / renamed, new extensions, known ransomware extensions,
 *                                ransom-note names, items whose content became high-entropy although their type is not compressed
 *   ransomware(history, stats)   a robust z (median / MAD) of the change rate against the scope's OWN history (at least 5 earlier
 *                                runs) plus the known-extension and entropy signals -> {hit, severity, reasons[]}
 *   forecast(points, capacity)   least-squares growth per day and the days until the target is full (95 %)
 *   bestWindow(hourly, hours)    the consecutive hours with the fewest throttles per request and the best throughput - a SUGGESTION
 *   failing(runs)                scopes whose runs keep failing or slowing
 */
const RANSOM_EXT = new Set(['locked', 'encrypted', 'crypt', 'crypted', 'cry', 'crypz', 'cerber', 'locky', 'zepto', 'wncry', 'wnry', 'wcry', 'lockbit', 'conti', 'ryuk', 'akira', 'blackcat', 'alphv', 'hive', 'phobos', 'djvu', 'clop', 'royal', 'basta', 'rhysida', 'medusa', 'babuk', 'maze', 'revil', 'sodinokibi', 'darkside', 'makop', 'dharma', 'stop', 'enc', 'pay2key', 'lock', 'kraken']);
const NOTE = /(?:^|[_\-. ])(read_?me|how_?to|restore|recover|decrypt|help)[_\-. ]?(?:files?|decrypt|recover|restore|instructions?|me)?.*\.(txt|html?|hta|url)$/i;
const NOTE2 = /(decrypt|ransom|recover[_-]?files|how[_-]to[_-]back|restore[_-]my[_-]files)/i;
// types that are compressed or encrypted by nature: high entropy there is normal
const DENSE = new Set(['zip', '7z', 'rar', 'gz', 'tgz', 'bz2', 'xz', 'zst', 'jpg', 'jpeg', 'png', 'gif', 'webp', 'heic', 'mp3', 'mp4', 'm4a', 'mov', 'avi', 'mkv', 'wmv', 'docx', 'xlsx', 'pptx', 'docm', 'xlsm', 'pptm', 'odt', 'ods', 'pdf', 'msi', 'cab', 'iso', 'pst', 'ost', 'vhdx', 'pfx', 'p12', 'gpg', 'pgp', 'kdbx', 'apk', 'jar', 'dll', 'exe', 'eml']);

function entropy(buf) {
  const b = buf.subarray(0, 65536); if (!b.length) return 0;
  const f = new Array(256).fill(0); for (let i = 0; i < b.length; i++) f[b[i]]++;
  let h = 0; for (const c of f) if (c) { const p = c / b.length; h -= p * Math.log2(p); }
  return Math.round(h * 1000) / 1000;
}
const extOf = (name) => { const m = /\.([A-Za-z0-9]{1,12})$/.exec(String(name || '')); return m ? m[1].toLowerCase() : ''; };

/* prev / next: {itemId: {name, size, mtime, entropy?, deleted_at?}}; known: extensions seen in the scope before */
function changeStats(prev, next, known) {
  const s = { added: 0, modified: 0, deleted: 0, renamed: 0, items: 0, bytes: 0, new_ext: {}, ransom_ext: 0, notes: 0, entropy_jumps: 0, high_entropy: 0 };
  const seen = new Set(known || []);
  for (const [id, it] of Object.entries(next || {})) {
    if (it.deleted_at) { if (prev && prev[id] && !prev[id].deleted_at) s.deleted++; continue; }
    s.items++; s.bytes += it.size || 0;
    const p = prev && prev[id], e = extOf(it.name);
    if (!p || p.deleted_at) s.added++;
    else { if (p.name !== it.name) s.renamed++; if (p.sha256 !== it.sha256) s.modified++; }
    const changed = !p || p.sha256 !== it.sha256 || p.name !== it.name;
    if (!changed) continue;
    if (e && !seen.has(e)) { s.new_ext[e] = (s.new_ext[e] || 0) + 1; }
    if (e && RANSOM_EXT.has(e)) s.ransom_ext++;
    if (NOTE.test(it.name || '') && NOTE2.test(it.name || '')) s.notes++;
    if (typeof it.entropy === 'number' && it.entropy > 7.6 && !DENSE.has(e)) { s.high_entropy++; if (p && typeof p.entropy === 'number' && p.entropy < 6.5) s.entropy_jumps++; }
  }
  return s;
}
const median = (a) => { if (!a.length) return null; const q = a.slice().sort((x, y) => x - y), m = q.length >> 1; return q.length % 2 ? q[m] : (q[m - 1] + q[m]) / 2; };
const rate = (st) => (st.modified + st.deleted + st.renamed) / Math.max(1, st.items + st.deleted);

/* history: earlier change stats of this scope (oldest first); st: this run's */
function ransomware(history, st) {
  const reasons = []; let score = 0;
  const H = (history || []).map(rate), x = rate(st), changes = st.modified + st.deleted + st.renamed;
  let z = null;
  if (H.length >= 5) { const md = median(H), mad = median(H.map((v) => Math.abs(v - md))) || 0; z = (x - md) / Math.max(1.4826 * mad, 0.01); if (z >= 6 && changes >= 50) { score += 2; reasons.push('change rate ' + Math.round(x * 100) + ' % against a usual ' + Math.round(md * 100) + ' % (robust z ' + Math.round(z) + ')'); } }
  if (st.ransom_ext >= 3) { score += 3; reasons.push(st.ransom_ext + ' item(s) renamed to a known ransomware extension'); }
  if (st.notes >= 1) { score += 2; reasons.push(st.notes + ' ransom-note-like file name(s)'); }
  if (st.entropy_jumps >= 20 || (st.high_entropy >= 20 && st.high_entropy / Math.max(1, changes) > 0.5)) { score += 2; reasons.push(st.entropy_jumps + ' item(s) whose content became random-looking (encrypted) and ' + st.high_entropy + ' high-entropy changes'); }
  const newExt = Object.entries(st.new_ext || {}).filter(([, n]) => n >= 20); if (newExt.length && changes >= 50) { score += 1; reasons.push('a new extension on many items: ' + newExt.map(([e, n]) => '.' + e + ' ' + n).join(', ')); }
  const hit = score >= 3 || (score >= 2 && reasons.length >= 2);
  return { hit, severity: score >= 5 ? 'critical' : score >= 3 ? 'high' : hit ? 'medium' : null, score, z: z == null ? null : Math.round(z * 10) / 10, reasons, change_rate: Math.round(x * 1000) / 1000, changes };
}

/* points: [[dayIndex, usedBytes]] oldest first; capacity bytes (null = unknown) */
function forecast(points, capacity) {
  const k = points.length; if (k < 3) return { per_day: null, days_to_full: null, note: 'needs at least 3 days of history' };
  let sx = 0, sy = 0, sxy = 0, sxx = 0; for (const [x, y] of points) { sx += x; sy += y; sxy += x * y; sxx += x * x; }
  const d = k * sxx - sx * sx; if (!d) return { per_day: null, days_to_full: null, note: 'flat history' };
  const b = (k * sxy - sx * sy) / d, a = (sy - b * sx) / k, last = a + b * points[k - 1][0];
  if (!capacity) return { per_day: Math.round(b), days_to_full: null, note: 'the target reports no capacity - set a quota to get a fill date' };
  if (b <= 0) return { per_day: Math.round(b), days_to_full: null, note: 'not growing' };
  return { per_day: Math.round(b), days_to_full: Math.max(0, Math.floor((capacity * 0.95 - last) / b)), note: '' };
}

/* hourly: {hour(0-23): {req, throttled, bytes, ms}}; hours: the window length -> {start, end, throttle_rate, mbps} */
function bestWindow(hourly, hours) {
  const L = Math.max(1, Math.min(23, hours || 6)), H = (h) => hourly[h] || hourly[String(h)] || { req: 0, throttled: 0, bytes: 0, ms: 0 };
  let total = 0; for (let h = 0; h < 24; h++) total += H(h).req;
  if (total < 50) return null;
  let best = null;
  for (let s = 0; s < 24; s++) {
    let req = 0, thr = 0, bytes = 0, ms = 0; for (let i = 0; i < L; i++) { const x = H((s + i) % 24); req += x.req; thr += x.throttled; bytes += x.bytes; ms += x.ms; }
    if (!req) continue;
    const tr = thr / req, mbps = ms ? bytes / 1048576 / (ms / 1000) : 0, sc = tr * 10 - Math.min(mbps, 100) / 100;
    if (!best || sc < best.sc) best = { start: s, end: (s + L) % 24, throttle_rate: Math.round(tr * 1000) / 1000, mbps: Math.round(mbps * 10) / 10, sc };
  }
  if (best) delete best.sc;
  return best;
}
/* does [start, end) overlap the working hours [ws, we)? (hours 0-24, a window may wrap midnight) */
function overlaps(start, end, ws, we) { const set = (a, b) => { const o = new Set(); for (let h = a; h !== b; h = (h + 1) % 24) o.add(h); return o; }; const A = set(start, end), B = set(ws, we); for (const h of A) if (B.has(h)) return true; return false; }

/* runs: [{scope, status, ms, at}] newest last */
function failing(runs) {
  const by = {}; for (const r of runs || []) (by[r.scope] = by[r.scope] || []).push(r);
  const out = [];
  for (const [scope, L] of Object.entries(by)) {
    const last = L.slice(-5), fails = last.filter((r) => r.status === 'failed').length;
    const ok = L.filter((r) => r.status === 'ok' && r.ms).map((r) => r.ms), md = median(ok.slice(0, -3)) || null, recent = ok.slice(-3);
    const slowing = md && recent.length === 3 && recent.every((m) => m > md * 1.5);
    if (fails >= 3 || slowing) out.push({ scope, fails_of_last5: fails, slowing: !!slowing, why: fails >= 3 ? fails + ' of the last ' + last.length + ' runs failed' : 'the last 3 runs took over 1.5x the usual time' });
  }
  return out;
}

module.exports = { entropy, extOf, changeStats, ransomware, forecast, bestWindow, overlaps, failing, RANSOM_EXT, median, rate };
