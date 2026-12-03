// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * FortiGate Administration - configuration revisions ({P} = /api/soc; registered after netops/fgt-manage.js).
 * A read-only backup of each FortiGate's configuration (FortiOS /api/v2/monitor/system/config/backup - through FortiManager's
 * proxy, a standalone FortiGate's read key or a LAN FortiGate's read key), every day and on demand. SECRETS ARE REMOVED BEFORE
 * ANYTHING IS STORED: every "set <name> <value>" whose name is a password / key / secret / community / token / certificate
 * content, every "ENC <value>" and every quoted private-key / certificate block becomes "<removed>" - so a revision can be
 * read, compared and downloaded without carrying a credential, and it can never be restored as it is (a person restores in
 * FortiManager / on the FortiGate; the difference shows what to change). A new revision is kept only when the configuration
 * changed; it is marked "changed outside the platform" when no Policy & Objects plan ran on that FortiGate since the last one.
 * Revisions live as files under the state directory (fgt-config/<device>/<n>.conf, mode 0640), at most 60 per FortiGate.
 *   GET  {P}/netops/fortigate-admin/config/devices/:id/revisions       analyst   the revisions (when, size, sections changed, outside)
 *   POST {P}/netops/fortigate-admin/config/devices/:id/backup          operator  take one now                              audited
 *   GET  {P}/netops/fortigate-admin/config/revisions/:rev/diff         analyst   ?against=<rev> (default: the one before)
 *   GET  {P}/netops/fortigate-admin/config/revisions/:rev/text         admin     the (scrubbed) configuration - download    audited
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { body, param } = require('../util/check');
const { HttpError, wrap, audit, prefixOf } = require('../soc/routeutil');
const { guard } = require('../util/errors');

const KEEP = 60, DAY = 86400000;
const SECRET_NAME = /(pass(wd|word|phrase)?|psk|secret|private-?key|(^|-)key$|^key|token|community|certificate|cert-?content|auth-?pwd|priv-?pwd|ppk|radius-?secret|ldap-?pwd|^pwd$|-pwd$)/i;
// pure: the configuration with every secret value removed (and how many were removed)
function scrub(text) {
  const out = [], L = String(text || '').replace(/\r\n/g, '\n').split('\n'); let skip = false, removed = 0; const stack = [];
  for (const line of L) {
    if (skip) { if (/"\s*$/.test(line) || /-----END [A-Z ]+-----"?\s*$/.test(line)) skip = false; continue; }
    const t = line.trim(); if (/^config\s/.test(t)) stack.push(t.slice(7)); else if (t === 'end' && stack.length) stack.pop();
    const m = /^(\s*set\s+)("?[A-Za-z0-9_-]+"?)(\s+)(.*)$/.exec(line);
    // an SNMP v1 / v2c community's name IS its secret (config system snmp community → set name)
    const snmpName = m && m[2].replace(/"/g, '') === 'name' && /snmp community/.test(stack.join(' > '));
    if (m && (snmpName || SECRET_NAME.test(m[2].replace(/"/g, '')))) {
      removed++; out.push(m[1] + m[2] + m[3] + '<removed>');
      const v = m[4]; if (/^"/.test(v) && !/^".*"\s*$/.test(v)) skip = true;   // a quoted value over several lines (a private key)
      continue;
    }
    if (/-----BEGIN [A-Z ]*(PRIVATE KEY|CERTIFICATE)-----/.test(line)) { removed++; out.push(line.replace(/-----BEGIN[\s\S]*$/, '<removed>')); if (!/-----END/.test(line)) skip = true; continue; }
    const e = line.replace(/\bENC\s+\S+/g, () => { removed++; return 'ENC <removed>'; });
    out.push(e);
  }
  return { text: out.join('\n'), removed };
}
// pure: a line diff (Myers, O((N+M)D)) as hunks with three lines of context; too many differences → a summary only
function diff(a, b, maxD = 6000) {
  const A = String(a || '').split('\n'), B = String(b || '').split('\n'), N = A.length, M = B.length, MAX = Math.min(N + M, maxD), off = MAX + 1;
  const V = new Int32Array(2 * MAX + 3).fill(-1), trace = []; V[off + 1] = 0; let D = -1;
  outer: for (let d = 0; d <= MAX; d++) {
    trace.push(V.slice());
    for (let k = -d; k <= d; k += 2) {
      let x = (k === -d || (k !== d && V[off + k - 1] < V[off + k + 1])) ? V[off + k + 1] : V[off + k - 1] + 1, y = x - k;
      while (x < N && y < M && A[x] === B[y]) { x++; y++; }
      V[off + k] = x; if (x >= N && y >= M) { D = d; break outer; }
    }
  }
  if (D < 0) return { too_large: true, hunks: [], added: null, removed: null };
  const ops = []; let x = N, y = M;
  for (let d = D; d > 0; d--) { const Vd = trace[d], k = x - y, pk = (k === -d || (k !== d && Vd[off + k - 1] < Vd[off + k + 1])) ? k + 1 : k - 1, px = Vd[off + pk], py = px - pk;
    while (x > px && y > py) { ops.push([' ', A[x - 1]]); x--; y--; }
    if (x === px) ops.push(['+', B[y - 1]]); else ops.push(['-', A[x - 1]]); x = px; y = py; }
  while (x > 0 && y > 0) { ops.push([' ', A[x - 1]]); x--; y--; }
  ops.reverse();
  const hunks = []; let cur = null, ai = 0, bi = 0;
  ops.forEach((o, i) => {
    const near = ops.slice(Math.max(0, i - 3), i + 4).some((z) => z[0] !== ' ');
    if (near) { if (!cur) { cur = { a: ai + 1, b: bi + 1, lines: [] }; hunks.push(cur); } cur.lines.push(o[0] + o[1]); } else cur = null;
    if (o[0] !== '+') ai++; if (o[0] !== '-') bi++;
  });
  return { too_large: false, hunks: hunks.slice(0, 200), more: Math.max(0, hunks.length - 200), added: ops.filter((o) => o[0] === '+').length, removed: ops.filter((o) => o[0] === '-').length };
}
// pure: the "config ..." sections a set of changed lines falls in
function sections(text, changedLines) {
  const L = String(text || '').split('\n'), stack = [], at = [];
  for (const line of L) { const t = line.trim(); if (/^config\s/.test(t)) stack.push(t.slice(7)); else if (t === 'end' && stack.length) stack.pop(); at.push(stack.join(' > ')); }
  return [...new Set(changedLines.filter((n) => n >= 1 && n <= at.length).map((n) => at[n - 1]).filter(Boolean))].slice(0, 30);
}

function createFgtConfig(deps) {
  const state = deps.state, L = deps.log || { info() {}, warn() {}, error() {} }, now = deps.now || Date.now, config = deps.config || {};
  const meta = state.collection('fgt_revisions'), M = () => deps.fgtManage;
  const dir = path.join(config.state_dir || deps.stateDir || '/var/lib/sentra-siem', 'fgt-config');
  const safe = (id) => String(id).replace(/[^A-Za-z0-9_.-]/g, '_');
  const file = (r) => path.join(dir, safe(r.device_id), r.n + '.conf');
  const revsOf = (id) => meta.all((x) => x.device_id === id).sort((a, b) => b.n - a.n);
  async function backup(id, who, source) {
    const m = M(); if (!m) throw new HttpError(503, 'FortiGate Administration is not on this SIEM');
    const d = m.dev(id), raw = await m.readText(d.id, '/api/v2/monitor/system/config/backup?scope=global');
    if (!/^\s*#config-version=|^\s*config\s/m.test(raw)) throw new HttpError(502, d.name + ' did not return a FortiOS configuration (the answer did not look like one)');
    const s = scrub(raw), hash = crypto.createHash('sha256').update(s.text).digest('hex'), prev = revsOf(d.id)[0], at = new Date(now()).toISOString();
    if (prev && prev.hash === hash) { meta.patch(prev.id, (x) => Object.assign(x, { checked_at: at })); return { unchanged: true, revision: Object.assign({}, prev, { checked_at: at }) }; }
    const n = prev ? prev.n + 1 : 1;
    // changed outside the platform: no Policy & Objects plan ran on this FortiGate since the revision before
    const ran = prev ? m.plansOf(d.id).filter((x) => x.run_at && x.run_at > prev.at && ['done', 'failed'].includes(x.status)).map((x) => x.id) : [];
    let changed = [], df = null;
    if (prev) { try { df = diff(fs.readFileSync(file(prev), 'utf8'), s.text); changed = sections(s.text, df.hunks.flatMap((h) => { let b = h.b; const out = []; for (const l of h.lines) { if (l[0] !== '-') { if (l[0] === '+') out.push(b); b++; } } return out; })); } catch (e) { df = null; L.warn('fortigate config: the previous revision was not read', { device: d.name, err: String(e.message).slice(0, 160) }); } }
    const r = { id: d.id + ':' + n, device_id: d.id, device: d.name, n, at, checked_at: at, hash, lines: s.text.split('\n').length, removed_secrets: s.removed, by: who || 'system', source: source || 'manual',
      outside: !!prev && !ran.length, plans_since: ran, added: df ? df.added : null, deleted: df ? df.removed : null, sections: changed };
    fs.mkdirSync(path.dirname(file(r)), { recursive: true, mode: 0o750 }); fs.writeFileSync(file(r), s.text, { mode: 0o640 });
    meta.put(r);
    for (const old of revsOf(d.id).slice(KEEP)) { try { fs.unlinkSync(file(old)); } catch (e) { if (e.code !== 'ENOENT') L.warn('fortigate config: an old revision file was not removed', { id: old.id, err: e.code }); /* gone already: the record goes */ } meta.remove(old.id); }
    if (r.outside) L.info('fortigate config: changed outside the platform', { device: d.name, n });
    return { unchanged: false, revision: r };
  }
  function list(id) { const m = M(), d = m.dev(id); return { device: d.name, revisions: revsOf(d.id).slice(0, KEEP), outside: revsOf(d.id).filter((x) => x.outside).length }; }
  function rev(revId) { const r = meta.get(revId); if (!r) throw new HttpError(404, 'revision not found'); return r; }
  function text(revId) { const r = rev(revId); return { revision: r, text: fs.readFileSync(file(r), 'utf8') }; }
  function compare(revId, against) {
    const r = rev(revId), o = against ? rev(against) : revsOf(r.device_id).find((x) => x.n < r.n);
    if (!o) return { revision: r, against: null, note: 'The first revision of this FortiGate - nothing to compare it with yet.' };
    if (o.device_id !== r.device_id) throw new HttpError(400, 'against: a revision of the same FortiGate');
    const [older, newer] = o.n < r.n ? [o, r] : [r, o];
    return Object.assign({ revision: newer, against: older }, diff(fs.readFileSync(file(older), 'utf8'), fs.readFileSync(file(newer), 'utf8')));
  }
  // every day: a backup of each FortiGate (one failing does not stop the others); rescheduled in finally
  let timer = null;
  const daily = guard('netops.fgtconfig.daily', async () => {
    try { const m = M(); if (!m) return; for (const d of m.devices()) { try { await backup(d.id, 'system:fgt-config', 'scheduled'); } catch (e) { if (L.every) L.every('fgtconfig:' + d.id, 6 * 3600000, 'warn', 'fortigate config: backup failed', { device: d.name, err: String(e.message).slice(0, 200) }); else L.warn('fortigate config: backup failed', { device: d.name, err: String(e.message).slice(0, 200) }); } } }
    finally { if (!deps.noTimers) { timer = setTimeout(daily, DAY); if (timer.unref) timer.unref(); } }
  });
  function start() { if (deps.noTimers || timer) return; timer = setTimeout(daily, 30 * 60000); if (timer.unref) timer.unref(); }
  // the newest revision of every FortiGate (FortiGate Administration's fleet overview: last backup, changed outside the platform)
  function latestAll() { const out = {}; for (const r of meta.all()) { const c = out[r.device_id]; if (!c || r.n > c.n) out[r.device_id] = { device: r.device, at: r.at, checked_at: r.checked_at || r.at, n: r.n, outside: !!r.outside }; } return out; }
  return { backup, list, text, compare, start, daily, latestAll };
}

function register(api, deps) {
  if (!deps.state) return;
  const P = prefixOf(deps), C = deps.fgtConfig || createFgtConfig(deps); deps.fgtConfig = C; C.start();
  const B = `${P}/netops/fortigate-admin/config`, dId = (ctx) => param(String(ctx.params.id || ''), 'device'), rId = (ctx) => param(String(ctx.params.rev || ''), 'revision');
  api.route('GET', `${B}/devices/:id/revisions`, wrap(deps, 'analyst', (ctx) => C.list(dId(ctx))));
  api.route('POST', `${B}/devices/:id/backup`, wrap(deps, 'operator', async (ctx) => { body(ctx.body).done(); const r = await C.backup(dId(ctx), ctx.user, 'manual');
    audit(ctx, 'netops.fortigate.config.backup', r.revision.id, { unchanged: r.unchanged, outside: !!r.revision.outside, removed_secrets: r.revision.removed_secrets }); return r; }));
  api.route('GET', `${B}/revisions/:rev/diff`, wrap(deps, 'analyst', (ctx) => { const q = ctx.query || {}; return C.compare(rId(ctx), q.against ? param(String(q.against), 'against') : ''); }));
  api.route('GET', `${B}/revisions/:rev/text`, wrap(deps, 'admin', (ctx) => { const r = C.text(rId(ctx)); audit(ctx, 'netops.fortigate.config.download', r.revision.id, { lines: r.revision.lines }); return r; }));
}

module.exports = { register, createFgtConfig, scrub, diff, sections };
