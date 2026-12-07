// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Microsoft 365 Backup (ui/m365-backup.html) - the organisation's mailboxes, OneDrive and SharePoint backed up natively through
 * Microsoft Graph, and Veeam Backup for Microsoft 365 monitored next to it, in one coverage view. A brand-gated module: on only
 * when the brand setting lists it in modules_on (brand.EXCLUSIVE); everywhere else every route answers 404 "not part of this
 * installation" and the page, the Operations Command / Network Estate cards and the SOC copilot tool are not offered.
 *
 * Engine pieces (engine/m365-backup/):
 *   graph.js      the Graph client: BACKUP app (read: Mail.Read, Files.Read.All, Sites.Read.All, User.Read.All, Group.Read.All) and
 *                 an optional, separate RESTORE app (Mail.ReadWrite, Files.ReadWrite.All, Sites.ReadWrite.All) - strict allow-lists,
 *                 429 / 503 Retry-After, per-tenant concurrency
 *   scheduler.js  one incremental run per scope (delta queries), checkpoint / resume, GFS retention, the queue
 *   store.js      content-addressed chunks (keyed SHA-256), zstd / Brotli, AES-256-GCM per chunk, manifests, mark-and-sweep
 *   targets.js    local / NAS path, S3-compatible (SigV4, Object Lock), Azure Blob (Shared Key / SAS, immutability)
 *   restore.js    an approved restore into a Restored-<date> folder (never overwriting), an approved export (ZIP, one-time link)
 *   veeam365.js   VB365 REST v7 / v8, read only, certificate pin
 *   analytics.js  ransomware / anomaly detection on metadata, storage forecast, quiet-hour learning, failure prediction
 *
 * PDPL: backed-up mail and files are personal data. They stay encrypted on the targets the organisation chose; they never go to a
 * log, an audit record, the AI or any page except an approved restore / export. Viewers see counts; operators see names (every such
 * read audited); the AI sees counts, sizes and HASHED scope references only.
 *
 * Routes ({P} = /api/itam/m365-backup) - every route 404 when the module is off:
 *   GET  {P}                              viewer    the page (names for operators, audited)
 *   GET  {P}/summary                      viewer    counts only, no names (Operations Command, Network Estate, the SOC copilot)
 *   GET  {P}/scopes/:id/items             operator  ?run= the items of one point in time (names)                     audited
 *   POST {P}/run                          operator  {workload?, scope?} back up now                                     audited
 *   POST {P}/restore-test                 operator  read back a sample now                                              audited
 *   GET  {P}/requests                     operator  restore / export requests
 *   POST {P}/requests                     operator  {kind, scope, run, items?, dest_scope?, reason}  a person proposes   audited
 *   POST {P}/requests/:id/decide          admin     {decision, comment}  a different person; never the proposer / an AI  audited
 *   GET  {P}/exports/:token               operator  the approved export, once, by its requester, before it expires     audited
 *   POST {P}/ask                          operator  {question}  read-only tools over metadata; may DRAFT a request      audited
 *   PUT  {P}/settings                     admin     schedule, window, concurrency, retention, VIPs, restore test         audited
 *   PUT  {P}/apps/:kind                   admin     backup | restore: {tenant_id, client_id, client_secret} | {remove}   audited (never the secret)
 *   POST {P}/apps/:kind/test              admin     sign in and read one page                                           audited
 *   PUT  {P}/targets/:id                  admin     {kind, label, role, ...} keys sealed                                audited
 *   DELETE {P}/targets/:id                admin                                                                         audited
 *   POST {P}/targets/:id/test             admin     writable, free space, immutability                                  audited
 *   PUT  {P}/veeam                        admin     {base_url, api_version, tls_fingerprint, username, password} | {remove}  audited
 *   POST {P}/veeam/sync                   operator  read VB365 now                                                     audited
 *   POST {P}/prune                        admin     apply the retention now                                            audited
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { body, param } = require('./check');
const { guardOf } = require('./errors');
const { isHuman } = require('./approve-scopes');
const G = require('./ai-guard');
const graphMod = require('./m365-backup/graph');
const { makeTarget } = require('./m365-backup/targets');
const { createChunkStore, seal, open, HAS_ZSTD } = require('./m365-backup/store');
const SCH = require('./m365-backup/scheduler');
const REST = require('./m365-backup/restore');
const V365 = require('./m365-backup/veeam365');
const A = require('./m365-backup/analytics');

const MODULE = 'm365-backup', H = 36e5, DAY = 864e5;
const WORKLOADS = ['mail', 'onedrive', 'sharepoint'];
const WL = { mail: 'Mailboxes', onedrive: 'OneDrive', sharepoint: 'SharePoint' };
const httpErr = (status, msg) => Object.assign(new Error(msg), { status });
const s = (v, m = 200) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, m);
const same = (a, b) => String(a || '').trim().toLowerCase() === String(b || '').trim().toLowerCase();
const RANK = { viewer: 1, operator: 2, admin: 3 };
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const FP = /^([0-9A-Fa-f]{2}:?){32}$/;
const DEFAULTS = Object.freeze({ every_hours: 24, window: { start: 20, end: 6 }, concurrency: 4, rpo_hours: 24, tombstone_days: 90,
  retention: { mail: { daily: 14, weekly: 8, monthly: 12, yearly: 3 }, onedrive: { daily: 14, weekly: 8, monthly: 12, yearly: 3 }, sharepoint: { daily: 14, weekly: 8, monthly: 12, yearly: 3 } },
  vips: [], workloads: ['mail', 'onedrive', 'sharepoint'], restore_test: { sample: 20, every_days: 7 }, business_hours: { start: 7, end: 18 } });

function isOn(brand) { return !((brand && brand.modules_off) || []).includes(MODULE); }

function createM365Backup(app, opts = {}) {
  const store = app.store, now = opts.now || Date.now, iso = (t) => new Date(t == null ? now() : t).toISOString();
  const brand = opts.brand || require('./brand');
  const col = (n) => store.collection('m365bk_' + n);
  const cfgC = col('cfg'), scopesC = col('scopes'), runsC = col('runs'), reqC = col('requests'), testsC = col('tests'), flagsC = col('flags'), learnC = col('learn'), usageC = col('usage'), expC = col('exports');
  const dc = (app.config && app.config.discovery) || {};
  const sealer = opts.sealer || require('./discovery/vault').createSealer({ keyFile: dc.vault_key_file, createKey: dc.vault_create_key !== false, purpose: 'sentra-itam-m365-backup' });
  const dir = opts.dir || path.join((app.config && app.config.data_dir) || '/var/lib/sentra-itam', 'm365-backup');
  const L = app.log || { warn() {}, info() {}, every() {} };
  const audit = (who, action, target, detail) => { if (app.audit) app.audit({ by: who.user, role: who.role || '', ip: who.ip || '', action: 'm365backup.' + action, target, detail }); };
  const SYS = { user: 'system:m365-backup', role: 'admin' };
  const gate = () => { if (!isOn(brand)) throw httpErr(404, 'Microsoft 365 Backup is not part of this installation'); };
  const person = (who, what) => { if (!isHuman(who.user)) throw httpErr(403, 'a person ' + what + ': ' + s(who.user, 60) + ' is a service or AI identity'); };
  const rank = (who) => RANK[who && who.role] || 0;

  // ---- settings
  const settings = () => { const c = cfgC.get('settings') || {}; return Object.assign({}, DEFAULTS, c, { window: Object.assign({}, DEFAULTS.window, c.window), retention: Object.assign({}, DEFAULTS.retention, c.retention), restore_test: Object.assign({}, DEFAULTS.restore_test, c.restore_test), business_hours: Object.assign({}, DEFAULTS.business_hours, c.business_hours) }); };
  function setSettings(b0, who) {
    person(who, 'changes the backup settings');
    const b = body(b0).int('every_hours', { min: 1, max: 168 }).int('concurrency', { min: 1, max: 16 }).int('rpo_hours', { min: 1, max: 720 }).int('tombstone_days', { min: 7, max: 3650 })
      .list('workloads', { item: WORKLOADS, max: 3, unique: true }).list('vips', { item: 'str', itemMax: 200, max: 500, unique: true }).done();
    const src = b0 || {}, out = {};
    if (src.window !== undefined) { const w = body(src.window).int('start', { required: true, min: 0, max: 23 }).int('end', { required: true, min: 0, max: 24 }).done(); out.window = w; }
    if (src.business_hours !== undefined) out.business_hours = body(src.business_hours).int('start', { required: true, min: 0, max: 23 }).int('end', { required: true, min: 1, max: 24 }).done();
    if (src.restore_test !== undefined) out.restore_test = body(src.restore_test).int('sample', { required: true, min: 1, max: 500 }).int('every_days', { required: true, min: 1, max: 90 }).done();
    if (src.retention !== undefined) {
      if (!src.retention || typeof src.retention !== 'object' || Array.isArray(src.retention)) throw httpErr(400, 'retention must be an object per workload');
      out.retention = {}; for (const k of Object.keys(src.retention)) { if (!WORKLOADS.includes(k)) throw httpErr(400, 'retention.' + s(k, 30) + ' is not a workload (mail, onedrive, sharepoint)');
        out.retention[k] = body(src.retention[k]).int('daily', { required: true, min: 1, max: 366 }).int('weekly', { required: true, min: 0, max: 520 }).int('monthly', { required: true, min: 0, max: 240 }).int('yearly', { required: true, min: 0, max: 30 }).done(); }
    }
    if ((b.vips || []).some((v) => !/^[^\s@<>"']{1,64}@[A-Za-z0-9.-]{1,253}$/.test(v))) throw httpErr(400, 'vips must be user principal names (name@domain)');
    const cur = cfgC.get('settings') || {}, next = Object.assign({}, cur, b, out, { id: 'settings', retention: Object.assign({}, cur.retention, out.retention || {}) });
    cfgC.put(next);
    const changed = Object.keys(Object.assign({}, b, out)); audit(who, 'settings.update', 'settings', { changed, vips: (next.vips || []).length });
    for (const sc of scopesC.all()) { const v = (next.vips || []).some((x) => same(x, sc.owner)); if (!!sc.vip !== v) scopesC.patch(sc.id, (o) => { o.vip = v; return o; }); }
    return settings();
  }

  // ---- the data key (sealed by the vault) and the apps / targets / Veeam login (sealed)
  function dataKey() {
    let r = cfgC.get('datakey');
    if (!r) { const k = crypto.randomBytes(32); r = cfgC.put({ id: 'datakey', enc: sealer.seal('datakey', k.toString('hex')), at: iso() }); audit(SYS, 'datakey.create', 'datakey', { alg: 'aes-256-gcm' }); }
    return Buffer.from(sealer.unseal('datakey', r.enc), 'hex');
  }
  const appRec = (kind) => cfgC.get('app:' + kind);
  function setApp(kind, b0, who) {
    person(who, 'sets the Microsoft 365 app'); if (!['backup', 'restore'].includes(kind)) throw httpErr(400, 'kind must be backup or restore');
    if (b0 && b0.remove === true) { cfgC.remove('app:' + kind); audit(who, 'app.remove', kind, {}); return { kind, set: false }; }
    const b = body(b0).str('tenant_id', { required: true, re: GUID, msg: 'tenant_id must be the Entra tenant id (a GUID)' }).str('client_id', { required: true, re: GUID, msg: 'client_id must be the application (client) id (a GUID)' }).str('client_secret', { required: true, min: 8, max: 512 }).done();
    cfgC.put({ id: 'app:' + kind, tenant_id: b.tenant_id, client_id: b.client_id, enc: sealer.seal('app:' + kind, b.client_secret), by: who.user, at: iso() });
    audit(who, 'app.set', kind, { tenant_id: b.tenant_id, client_id: b.client_id, secret_set: true });   // never the secret
    return { kind, set: true, tenant_id: b.tenant_id, client_id: b.client_id };
  }
  const appView = (kind) => { const a = appRec(kind); return a ? { set: true, tenant_id: a.tenant_id, client_id: a.client_id, by: a.by, at: a.at, last_test: a.last_test || null } : { set: false }; };
  const EG = () => cfgC.get('egress') || { id: 'egress', graph: null, login: null };
  function onEvent(workload) {
    return (e) => {
      const h = new Date(e.at || now()).getUTCHours(), id = (workload || 'all') + '|' + h, x = learnC.get(id) || { id, workload: workload || 'all', hour: h, req: 0, throttled: 0, bytes: 0, ms: 0 };
      if (e.kind === 'request') { x.req++; x.bytes += e.bytes || 0; x.ms += e.ms || 0; } else if (e.kind === 'throttle' && e.status === 429) x.throttled++;
      if (e.kind !== 'login') learnC.put(x);
      if (e.kind === 'login' || e.kind === 'request') { const k = e.kind === 'login' ? 'login' : 'graph', st = e.status ? 'ok' : e.cls || 'unreachable'; const eg = EG(); if (!eg[k] || eg[k].state !== st || now() - Date.parse(eg[k].at) > 6e5) { eg[k] = { state: st, at: iso() }; cfgC.put(eg); } }
    };
  }
  function graphFor(kind, workload) {
    const a = appRec(kind); if (!a) throw httpErr(409, kind === 'backup' ? 'the backup app is not set - an administrator adds it in Settings' : 'the restore app is not set - an administrator adds it in Settings (it is separate from the backup app)');
    return graphMod.createGraph({ tenant: a.tenant_id, clientId: a.client_id, secret: () => sealer.unseal('app:' + kind, a.enc), mode: kind === 'restore' ? 'write' : 'read', graphBase: opts.graphBase, loginBase: opts.loginBase, request: opts.request, sleep: opts.sleep, now, maxInFlight: Math.max(2, settings().concurrency * 2), onEvent: onEvent(workload) });
  }
  const targetRecs = () => cfgC.all((x) => String(x.id).startsWith('target:')).map((x) => x).sort((a, b) => (a.role === 'copy') - (b.role === 'copy') || a.id.localeCompare(b.id));
  function setTarget(id, b0, who) {
    person(who, 'sets a storage target'); param(id, 'target');
    const src = b0 || {}, base = body(src).oneOf('kind', ['local', 's3', 'azure'], { required: true }).str('label', { required: true, max: 80 }).oneOf('role', ['primary', 'copy'], { def: 'primary' }).int('quota_gb', { min: 1, max: 10000000 }).done();
    let pub, secret = null;
    if (base.kind === 'local') pub = body(src).str('path', { required: true, max: 250, re: /^\/[A-Za-z0-9._/ -]{1,249}$/, msg: 'path must be an absolute path on the platform server, e.g. /mnt/m365-backup' }).done();
    else if (base.kind === 's3') {
      pub = body(src).str('endpoint', { required: true, max: 200, re: /^https:\/\/[A-Za-z0-9.-]+(:\d{1,5})?$|^http:\/\/127\.0\.0\.1:\d{1,5}$/, msg: 'endpoint must be https://<host>[:port]' }).str('region', { def: 'us-east-1', max: 40, re: /^[a-z0-9-]{2,40}$/, msg: 'region must look like me-central-1' })
        .str('bucket', { required: true, max: 63, re: /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/, msg: 'bucket is not a valid bucket name' }).bool('path_style', { def: true }).oneOf('lock_mode', ['COMPLIANCE', 'GOVERNANCE'], { def: 'COMPLIANCE' }).int('lock_days', { min: 1, max: 3650, def: 30 })
        .str('tls_fingerprint', { max: 95, re: FP, msg: 'tls_fingerprint must be a SHA-256 fingerprint' }).done();
      const sb = body(src).str('access_key', { max: 128 }).str('secret_key', { max: 256 }).done(); if (sb.access_key || sb.secret_key) { if (!sb.access_key || !sb.secret_key) throw httpErr(400, 'access_key and secret_key go together'); secret = { access_key: sb.access_key, secret_key: sb.secret_key }; }
    } else {
      pub = body(src).str('account', { required: true, max: 24, re: /^[a-z0-9]{3,24}$/, msg: 'account must be the storage account name' }).str('container', { required: true, max: 63, re: /^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$/, msg: 'container is not a valid container name' })
        .str('endpoint', { max: 200, re: /^https:\/\/[A-Za-z0-9.-]+(:\d{1,5})?$|^http:\/\/127\.0\.0\.1:\d{1,5}(\/[a-z0-9]+)?$/, msg: 'endpoint must be https://<host>' }).oneOf('lock_mode', ['Unlocked', 'Locked'], { def: 'Unlocked' }).int('lock_days', { min: 1, max: 3650, def: 30 }).done();
      const sb = body(src).str('sas', { max: 2000 }).str('account_key', { max: 200 }).done(); if (sb.sas && sb.account_key) throw httpErr(400, 'give a SAS token or the account key, not both');
      if (sb.account_key && !/^[A-Za-z0-9+/=]{40,200}$/.test(sb.account_key)) throw httpErr(400, 'account_key must be the base64 storage account key'); if (sb.sas || sb.account_key) secret = sb.sas ? { sas: sb.sas } : { account_key: sb.account_key };
    }
    const cur = cfgC.get('target:' + id);
    if (cur && cur.kind !== base.kind) throw httpErr(409, 'a target keeps its kind - remove it and add a new one');
    if (base.kind !== 'local' && !secret && !(cur && cur.enc)) throw httpErr(400, base.kind === 's3' ? 'access_key and secret_key are required' : 'a SAS token or the account key is required');
    // a changed address re-points where the stored key is sent: the key must be given again in the same request
    if (cur && cur.enc && !secret && ['endpoint', 'bucket', 'account', 'container', 'tls_fingerprint'].some((k) => (cur[k] || '') !== (pub[k] || ''))) throw httpErr(400, 'the address changed: give the key again with it');
    const rec = Object.assign({ id: 'target:' + id }, base, pub, { enc: secret ? sealer.seal('target:' + id, JSON.stringify(secret)) : cur ? cur.enc : null, by: who.user, at: iso(), reach: cur ? cur.reach : null });
    makeTarget(rec, () => ({}), {});   // shape check (throws 400)
    cfgC.put(rec);
    audit(who, cur ? 'target.update' : 'target.create', id, { kind: base.kind, role: base.role, key_set: !!secret, changed: cur ? Object.keys(pub).filter((k) => cur[k] !== pub[k]) : Object.keys(pub) });
    return targetView(rec);
  }
  function removeTarget(id, who) { person(who, 'removes a storage target'); param(id, 'target'); const cur = cfgC.get('target:' + id); if (!cur) throw httpErr(404, 'no target ' + id); cfgC.remove('target:' + id); audit(who, 'target.remove', id, { kind: cur.kind }); return { ok: true }; }
  const secretOf = (rec) => () => (rec.enc ? JSON.parse(sealer.unseal(rec.id, rec.enc)) : {});
  const targetObjs = () => targetRecs().map((r) => ({ id: r.id.slice(7), label: r.label, role: r.role, kind: r.kind, rec: r, t: makeTarget(r, secretOf(r), { request: opts.request, now }) }));
  let CS = null, csKey = '';
  function chunks() {
    const T = targetObjs(), k = T.map((x) => x.id + ':' + x.rec.at).join('|');
    if (!CS || csKey !== k) { CS = createChunkStore({ dir, key: dataKey(), targets: T, now }); csKey = k; }
    return CS;
  }
  function targetView(r) { return { id: r.id.slice(7), kind: r.kind, label: r.label, role: r.role, path: r.path, endpoint: r.endpoint, region: r.region, bucket: r.bucket, path_style: r.path_style, account: r.account, container: r.container, lock_mode: r.lock_mode, lock_days: r.lock_days, quota_gb: r.quota_gb || null, tls_fingerprint: r.tls_fingerprint || '', key_set: !!r.enc, reach: r.reach || null, info: r.info || null, by: r.by, at: r.at }; }
  async function probeTarget(T) {
    try { const i = await T.t.info(); const rec = cfgC.patch(T.rec.id, (o) => { o.reach = { ok: true, state: 'ok', at: iso() }; o.info = { total_bytes: i.total_bytes, free_bytes: i.free_bytes, immutability: i.immutability, at: iso() }; return o; }); T.rec = rec; return { ok: true, info: i }; }
    catch (e) { const st = e.cls || 'unreachable'; cfgC.patch(T.rec.id, (o) => { o.reach = { ok: false, state: st, why: s(e.message, 200), at: iso() }; return o; }); L.every('m365bk:target:' + T.id, 600000, 'warn', 'm365-backup: a storage target is not reachable', { target: T.id, cls: st }); return { ok: false, state: st, why: s(e.message, 200) }; }
  }
  async function testTarget(id, who) {
    person(who, 'tests a storage target'); param(id, 'target'); const T = targetObjs().find((x) => x.id === id); if (!T) throw httpErr(404, 'no target ' + id);
    const r = await probeTarget(T); let write = null;
    if (r.ok) { try { const k = 'probe/' + crypto.randomBytes(6).toString('hex'), b = seal(dataKey(), 'probe', Buffer.from('probe')); await T.t.put(k, b, { lockUntil: now() + DAY }); const h = await T.t.head(k); write = !!(h && h.size === b.length); try { await T.t.del(k); } catch (e) { /* a locked probe stays until its one-day lock ends: harmless */ } } catch (e) { write = false; r.why = s(e.message, 200); } }
    audit(who, 'target.test', id, { ok: r.ok && write !== false, state: r.state || 'ok', write });
    return Object.assign(r, { write });
  }

  // ---- discovery of the scopes (once a day): mailboxes and OneDrive per user, SharePoint document libraries per site
  async function discover() {
    const g = graphFor('backup', 'discover'), seen = new Set(), S = settings(), t = iso();
    const up = (rec) => { seen.add(rec.id); const cur = scopesC.get(rec.id); scopesC.put(Object.assign({}, cur || { created_at: t, delta: {} }, rec, { vip: (S.vips || []).some((v) => same(v, rec.owner)), seen_at: t })); };
    let url = '/v1.0/users?$select=id,userPrincipalName,displayName,mail,accountEnabled&$top=999';
    for (let i = 0; url && i < 1000; i++) { const j = await g.get(url);
      for (const u of j.value || []) { if (u.accountEnabled === false || !u.id) continue; const base = { user_id: u.id, owner: s(u.userPrincipalName, 200).toLowerCase(), display: s(u.displayName, 200) };
        if (u.mail && S.workloads.includes('mail')) up(Object.assign({ id: 'mail:' + u.id, workload: 'mail' }, base));
        if (S.workloads.includes('onedrive')) { try { const d = await g.get('/v1.0/users/' + encodeURIComponent(u.id) + '/drive?$select=id'); if (d && d.id) up(Object.assign({ id: 'od:' + u.id, workload: 'onedrive', drive_id: d.id }, base)); } catch (e) { if (e.status !== 404) throw e; /* no OneDrive for this user (not licensed / never opened): nothing to back up */ } } }
      url = j['@odata.nextLink'] || null; }
    if (S.workloads.includes('sharepoint')) {
      url = '/v1.0/sites/getAllSites?$select=id,webUrl,displayName&$top=999';
      for (let i = 0; url && i < 1000; i++) { const j = await g.get(url);
        for (const st of j.value || []) { if (!st.id || /\/personal\//i.test(st.webUrl || '')) continue;
          const dr = await g.get('/v1.0/sites/' + encodeURIComponent(st.id) + '/drives?$select=id,name');
          for (const d of dr.value || []) up({ id: 'sp:' + d.id, workload: 'sharepoint', site_id: st.id, drive_id: d.id, owner: s(st.webUrl, 300).toLowerCase(), display: s(st.displayName, 160) + (d.name ? ' / ' + s(d.name, 80) : '') }); }
        url = j['@odata.nextLink'] || null; }
    }
    for (const sc of scopesC.all((x) => !seen.has(x.id) && !x.gone_at)) scopesC.patch(sc.id, (o) => { o.gone_at = t; return o; });
    cfgC.put(Object.assign(cfgC.get('discover') || {}, { id: 'discover', at: t, scopes: seen.size }));
    return { scopes: seen.size };
  }

  // ---- one run of one scope
  const ckFile = (id) => path.join(dir, 'checkpoints', id.replace(/[^A-Za-z0-9._=-]/g, '_') + '.ck');
  function loadCk(id) { try { return JSON.parse(open(dataKey(), 'ck|' + id, fs.readFileSync(ckFile(id))).toString('utf8')); } catch (e) { if (e.code === 'ENOENT') return null; L.every('m365bk:ck', 600000, 'warn', 'm365-backup: a checkpoint could not be read - the run starts again from the last delta links', { err: s(e.message, 120) }); return null; } }
  function saveCk(id, c) { fs.mkdirSync(path.dirname(ckFile(id)), { recursive: true, mode: 0o700 }); const f = ckFile(id); fs.writeFileSync(f + '.tmp', seal(dataKey(), 'ck|' + id, Buffer.from(JSON.stringify(c))), { mode: 0o600 }); fs.renameSync(f + '.tmp', f); }
  function dropCk(id) { try { fs.unlinkSync(ckFile(id)); } catch (e) { if (e.code !== 'ENOENT') throw e; } }
  let stopping = false;
  const newRunId = () => 'R' + now().toString(36) + crypto.randomBytes(3).toString('hex');
  async function runScope(sc) {
    const ck = loadCk(sc.id), runId = ck ? ck.run : newRunId(), t0 = now(), C = chunks(), before = Object.assign({}, C.stats);
    const prevRun = sc.last_good ? runsC.get(sc.last_good) : null, prev = prevRun ? C.getManifest(sc.id, prevRun.id) : null;
    runsC.put(Object.assign(runsC.get(runId) || {}, { id: runId, scope: sc.id, workload: sc.workload, at: iso(t0), status: 'running', resumed: !!ck }));
    try {
      const r = await SCH.backupScope({ scope: sc, run: runId, graph: graphFor('backup', sc.workload), chunks: C, prev, checkpoint: ck, saveCheckpoint: (c) => saveCk(sc.id, c), now, tombstoneDays: settings().tombstone_days, checkpointMs: opts.checkpointMs });
      const m = { scope: sc.id, run: runId, at: iso(t0), workload: sc.workload, items: r.items, folders: r.folders };
      await C.putManifest(m);
      // the anomaly detector on metadata: this run against the scope's own history
      const known = new Set(Object.values((prev && prev.items) || {}).map((x) => A.extOf(x.name)).filter(Boolean));
      const st = A.changeStats(prev ? prev.items : null, r.items, [...known]);
      const hist = runsC.all((x) => x.scope === sc.id && x.stats && (x.status === 'ok' || x.status === 'partial')).sort((a, b) => a.at.localeCompare(b.at)).slice(-30).map((x) => x.stats);
      const rw = prev ? A.ransomware(hist, st) : { hit: false };
      const ms = now() - t0, mb = r.st.bytes / 1048576, after = C.stats;
      const run = runsC.patch(runId, (o) => Object.assign(o, { status: 'ok', ended: iso(), ms, full: !!r.st.full, fetched: r.st.fetched, bytes: r.st.bytes, items: st.items, mbps: ms ? Math.round(mb / (ms / 1000) * 100) / 100 : null,
        stats: { added: st.added, modified: st.modified, deleted: st.deleted, renamed: st.renamed, items: st.items, ransom_ext: st.ransom_ext, notes: st.notes, high_entropy: st.high_entropy, entropy_jumps: st.entropy_jumps, new_ext: Object.keys(st.new_ext).length },
        new_pieces: after.pieces_new - before.pieces_new, dedup_pieces: after.pieces_dedup - before.pieces_dedup, anomaly: rw.hit ? { severity: rw.severity, reasons: rw.reasons, z: rw.z } : null }));
      scopesC.patch(sc.id, (o) => { o.delta = r.links; o.last_run = runId; o.last_run_at = run.at; o.last_status = 'ok'; o.items = st.items; o.bytes = st.bytes; o.fails = 0; if (!rw.hit) { o.last_good = runId; o.last_good_at = run.at; } else o.suspect = runId; return o; });
      if (rw.hit) {
        // the run is flagged and not used as "the last good point"; the previous good run is pinned against pruning
        const f = flagsC.put({ id: 'F' + runId, run: runId, scope: sc.id, workload: sc.workload, at: iso(), severity: rw.severity, reasons: rw.reasons, z: rw.z, pinned: prevRun ? prevRun.id : null, status: 'open' });
        if (prevRun) runsC.patch(prevRun.id, (o) => { o.pinned = true; return o; });
        audit(SYS, 'anomaly.flag', f.id, { workload: sc.workload, severity: f.severity, pinned: f.pinned, changes: rw.changes });
        L.every('m365bk:anomaly', 60000, 'warn', 'm365-backup: a ransomware-like change pattern in a backup run', { workload: sc.workload, severity: rw.severity, run: runId });
      }
      dropCk(sc.id);
      return run;
    } catch (e) {
      const interrupted = stopping, cls = e.cls || 'error';
      const run = runsC.patch(runId, (o) => Object.assign(o, { status: interrupted ? 'interrupted' : 'failed', ended: iso(), ms: now() - t0, error: s(e.message, 240), cls }));
      scopesC.patch(sc.id, (o) => { o.last_run = runId; o.last_run_at = run.at; o.last_status = run.status; if (!interrupted) o.fails = (o.fails || 0) + 1; return o; });
      if (!interrupted) { dropCk(sc.id); L.every('m365bk:run:' + cls, 600000, 'warn', 'm365-backup: a backup run failed', { workload: sc.workload, cls, err: s(e.message, 160) }); }
      return run;
    }
  }
  // a run still "running" when this process starts was cut off by a restart: interrupted, not failed; its checkpoint resumes it
  for (const r of runsC.all((x) => x.status === 'running')) runsC.patch(r.id, (o) => { o.status = 'interrupted'; o.ended = o.ended || iso(); return o; });

  const inWindow = (t) => { const w = settings().window, h = new Date(t).getHours(); return w.start === w.end % 24 ? true : w.start < w.end ? h >= w.start && h < w.end : h >= w.start || h < w.end; };
  function dueScopes(filter) {
    const S = settings(), t = now();
    return scopesC.all((x) => !x.gone_at && S.workloads.includes(x.workload) && (!filter || filter(x)) && (fs.existsSync(ckFile(x.id)) || !x.last_run_at || t - Date.parse(x.last_run_at) >= S.every_hours * H * 0.95))
      .sort((a, b) => (b.vip ? 1 : 0) - (a.vip ? 1 : 0) || (a.last_good_at ? 1 : 0) - (b.last_good_at ? 1 : 0) || String(a.last_good_at || '').localeCompare(String(b.last_good_at || '')));
  }
  let busy = false;
  async function runNow(filter, force) {
    if (busy) return { started: false, why: 'a backup is already running' };
    if (!appRec('backup') || !targetRecs().length) return { started: false, why: 'not set up' };
    busy = true;
    try {
      const d = cfgC.get('discover'); if (!d || now() - Date.parse(d.at) > DAY || !scopesC.all().length) await discover();
      for (const T of targetObjs()) await probeTarget(T);
      const L0 = force ? scopesC.all((x) => !x.gone_at && (!filter || filter(x))) : dueScopes(filter);
      const res = await SCH.pool(L0, settings().concurrency, (sc) => (stopping ? null : runScope(sc)));
      const C = chunks(); for (const T of targetObjs().filter((x) => x.role === 'copy')) { try { await C.copyTo(T); } catch (e) { L.every('m365bk:copy', 600000, 'warn', 'm365-backup: the copy job did not finish', { target: T.id, err: s(e.message, 160) }); } }
      recordUsage();
      return { started: true, runs: res.filter(Boolean).length, failed: res.filter((r) => r && r.status === 'failed').length };
    } finally { busy = false; }
  }
  function recordUsage() {
    const day = iso().slice(0, 10), C = chunks();
    for (const T of targetObjs()) { const u = C.unique(T.id); usageC.put({ id: T.id + '|' + day, target: T.id, day, stored_bytes: u.stored_bytes, pieces: u.pieces }); }
    for (const o of usageC.all((x) => Date.parse(x.day) < now() - 400 * DAY)) usageC.remove(o.id);
  }

  // ---- retention (GFS) and mark-and-sweep
  async function prune(who) {
    const S = settings(), keepAll = [], drop = [];
    for (const sc of scopesC.all()) {
      const runs = runsC.all((x) => x.scope === sc.id), pinned = new Set(runs.filter((r) => r.pinned).map((r) => r.id));
      const keep = SCH.gfsKeep(runs, S.retention[sc.workload], pinned);
      for (const r of runs) { if (keep.has(r.id)) keepAll.push({ scope: sc.id, run: r.id }); else if (r.status === 'ok' || r.status === 'partial') drop.push(r); }
    }
    const C = chunks();
    for (const r of drop) { C.dropManifestLocal(r.scope, r.id); runsC.patch(r.id, (o) => { o.status = 'pruned'; o.pruned_at = iso(); return o; }); }
    const out = await C.prune(keepAll);
    for (const r of runsC.all((x) => (x.status === 'failed' || x.status === 'interrupted' || x.status === 'pruned') && Date.parse(x.at) < now() - 120 * DAY)) runsC.remove(r.id);
    audit(who || SYS, 'retention.prune', 'retention', { runs_pruned: drop.length, points_kept: keepAll.length, pieces_deleted: out.deleted, pieces_locked: out.locked, bytes_freed: out.freed });
    cfgC.put({ id: 'prune', at: iso(), out });
    return Object.assign({ runs_pruned: drop.length, points_kept: keepAll.length }, out);
  }

  // ---- the restore test: N items from the newest points, read back, decrypted, hash compared
  async function restoreTest(who) {
    const C = chunks(), n = settings().restore_test.sample, t0 = now(), cand = [];
    for (const sc of scopesC.all((x) => x.last_good)) { const m = C.getManifest(sc.id, sc.last_good); if (!m) continue; for (const [id, it] of Object.entries(m.items)) if (!it.deleted_at) cand.push([sc, id, it]); }
    const pick = []; for (let i = 0; i < n && cand.length; i++) pick.push(cand.splice(crypto.randomInt(cand.length), 1)[0]);
    let passed = 0, failed = 0; const why = [];
    for (const [, , it] of pick) { try { await C.getItem(it); passed++; } catch (e) { failed++; if (why.length < 3) why.push(s(e.message, 120)); } }
    const r = testsC.put({ id: 'T' + now().toString(36), at: iso(), sampled: pick.length, passed, failed, ms: now() - t0, why, by: (who || SYS).user, result: !pick.length ? 'nothing to test' : failed ? 'failed' : 'passed' });
    audit(who || SYS, 'restore_test.run', r.id, { sampled: r.sampled, passed, failed });
    for (const o of testsC.all().sort((a, b) => b.at.localeCompare(a.at)).slice(60)) testsC.remove(o.id);
    return r;
  }

  // ---- Veeam Backup for Microsoft 365
  function setVeeam(b0, who) {
    person(who, 'sets the VB365 connection');
    if (b0 && b0.remove === true) { cfgC.remove('veeam'); cfgC.remove('veeam_snap'); audit(who, 'veeam.remove', 'veeam', {}); return { set: false }; }
    const b = body(b0).str('base_url', { required: true, max: 200, re: /^https:\/\/[A-Za-z0-9.-]+(:\d{1,5})?$|^http:\/\/127\.0\.0\.1:\d{1,5}$/, msg: 'base_url must be https://<VB365 server>:4443' }).oneOf('api_version', ['v7', 'v8'], { def: 'v8' })
      .str('tls_fingerprint', { max: 95, re: FP, msg: 'tls_fingerprint must be the SHA-256 fingerprint of the VB365 certificate' }).str('username', { max: 128 }).str('password', { max: 256 }).done();
    const cur = cfgC.get('veeam'); if ((!b.username || !b.password) && !(cur && cur.enc)) throw httpErr(400, 'username and password are required');
    if (cur && cur.enc && !(b.username && b.password) && (cur.base_url !== b.base_url || (cur.tls_fingerprint || '') !== (b.tls_fingerprint || ''))) throw httpErr(400, 'the address or pin changed: give the password again with it');
    cfgC.put({ id: 'veeam', base_url: b.base_url, api_version: b.api_version, tls_fingerprint: b.tls_fingerprint || '', enc: b.username && b.password ? sealer.seal('veeam', JSON.stringify({ username: b.username, password: b.password })) : cur.enc, by: who.user, at: iso() });
    audit(who, 'veeam.set', 'veeam', { base_url: b.base_url, api_version: b.api_version, pinned: !!b.tls_fingerprint, login_set: true });
    return { set: true, base_url: b.base_url };
  }
  async function syncVeeam(who) {
    const c = cfgC.get('veeam'); if (!c) return { set: false };
    let snap;
    try { snap = await (opts.veeamRead || V365.read)(c, () => JSON.parse(sealer.unseal('veeam', c.enc)), { request: opts.request, now }); cfgC.put({ id: 'veeam_snap', snap: V365.normalise(snap), error: null, at: iso() }); }
    catch (e) { const cur = cfgC.get('veeam_snap') || { id: 'veeam_snap' }; cfgC.put(Object.assign(cur, { error: s(e.message, 200), cls: e.cls || 'error', error_at: iso() })); L.every('m365bk:veeam', 600000, 'warn', 'm365-backup: VB365 could not be read', { cls: e.cls || 'error', err: s(e.message, 160) }); }
    const v = cfgC.get('veeam_snap');
    if (who) audit(who, 'veeam.sync', 'veeam', { ok: !v.error, jobs: v.snap ? v.snap.jobs.length : 0 });
    return { ok: !v.error, error: v.error || null };
  }

  // ---- coverage, RPO, storage, learning: the figures every view is built from (COUNTS)
  function figures() {
    const t = now(), S = settings(), V = (cfgC.get('veeam_snap') || {}).snap || null;
    const vUsers = new Set(V ? V.users.filter((u) => u.backed_up).map((u) => u.upn) : []), vSites = V ? V.sites.map((x) => x.url) : [];
    const all = scopesC.all((x) => !x.gone_at), per = {};
    for (const w of WORKLOADS) per[w] = { workload: w, label: WL[w], total: 0, native: 0, veeam: 0, both: 0, none: 0, protected_pct: null, rpo_hours: null, rpo_target_hours: S.rpo_hours, rpo_ok: null, last_state: 'none', failed_scopes: 0, mbps: null, scopes: [] };
    for (const sc of all) {
      const P = per[sc.workload]; if (!P) continue; P.total++;
      const nat = !!sc.last_good_at && t - Date.parse(sc.last_good_at) < Math.max(S.every_hours * 3, S.rpo_hours * 2) * H;
      const vee = sc.workload === 'sharepoint' ? vSites.some((u) => sc.owner && sc.owner.startsWith(u.replace(/\/+$/, ''))) : vUsers.has(String(sc.owner || '').toLowerCase());
      const k = nat && vee ? 'both' : nat ? 'native' : vee ? 'veeam' : 'none'; P[k]++; sc._cov = k;
      if (sc.last_good_at) { const age = (t - Date.parse(sc.last_good_at)) / H; P.rpo_hours = P.rpo_hours == null ? age : Math.max(P.rpo_hours, age); }
      if (sc.last_status === 'failed') P.failed_scopes++;
      P.scopes.push(sc);
    }
    // Veeam only (the native app not set up): the users VB365 protects count as the total
    if (!all.length && V) { per.mail.total = per.mail.veeam = vUsers.size; per.onedrive.total = per.onedrive.veeam = vUsers.size; per.sharepoint.total = per.sharepoint.veeam = vSites.length; }
    for (const P of Object.values(per)) {
      P.protected_pct = P.total ? Math.round(100 * (P.total - P.none) / P.total) : null;
      if (P.rpo_hours != null) { P.rpo_hours = Math.round(P.rpo_hours * 10) / 10; P.rpo_ok = P.rpo_hours <= P.rpo_target_hours; }
      const runs = runsC.all((r) => r.workload === P.workload && r.status !== 'pruned').sort((a, b) => b.at.localeCompare(a.at)), last = runs.filter((r) => r.at === (runs[0] || {}).at || Date.parse(r.at) > Date.parse((runs[0] || {}).at || 0) - 12 * H);
      P.last_state = !runs.length ? 'none' : last.some((r) => r.status === 'running') && busy ? 'running' : last.every((r) => r.status === 'ok') ? 'ok' : last.every((r) => r.status === 'failed') ? 'failed' : last.some((r) => r.status === 'interrupted') && !last.some((r) => r.status === 'failed') ? 'interrupted' : 'partial';
      const sp = runs.filter((r) => r.mbps != null && r.bytes > 1048576).slice(0, 20); P.mbps = sp.length ? Math.round(A.median(sp.map((r) => r.mbps)) * 10) / 10 : null;
      P.last_run_at = runs[0] ? runs[0].at : null;
    }
    const targets = targetObjs().map((T) => { const r = T.rec, i = r.info || {}, hist = usageC.all((u) => u.target === T.id).sort((a, b) => a.day.localeCompare(b.day)).slice(-60), cap = i.total_bytes || (r.quota_gb ? r.quota_gb * 1073741824 : null);
      const base0 = hist.length ? Date.parse(hist[0].day) : 0, fc = A.forecast(hist.map((u) => [(Date.parse(u.day) - base0) / DAY, u.stored_bytes]), cap);
      const used = i.total_bytes != null && i.free_bytes != null ? i.total_bytes - i.free_bytes : hist.length ? hist[hist.length - 1].stored_bytes : null;
      const free = i.free_bytes != null ? i.free_bytes : cap != null && used != null ? Math.max(0, cap - used) : null;
      let days = fc.days_to_full; if (days == null && free != null && fc.per_day > 0) days = Math.floor(free / fc.per_day);
      return { id: T.id, label: r.label, kind: r.kind, role: r.role, reach: r.reach ? r.reach.state : 'not checked', reach_at: r.reach ? r.reach.at : null, used_bytes: used, free_bytes: free, capacity_bytes: cap, growth_per_day: fc.per_day, days_to_full: days, forecast_note: fc.note, immutable: !!(i.immutability && i.immutability.on), immutability_mode: i.immutability ? i.immutability.mode || null : null }; });
    const C = CS || null, st = C ? C.stats : null;
    const logical = runsC.all((r) => r.status === 'ok').reduce((a, r) => a + (r.bytes || 0), 0);
    const ratio = st && st.stored ? { dedup: st.unique ? Math.round(100 * st.logical / st.unique) / 100 : null, compression: st.stored ? Math.round(100 * st.unique / st.stored) / 100 : null } : { dedup: null, compression: null };
    const tests = testsC.all().sort((a, b) => b.at.localeCompare(a.at)), lastTest = tests[0] || null;
    const testState = !lastTest ? (all.some((x) => x.last_good) ? 'due' : 'none') : lastTest.result === 'failed' ? 'failed' : t - Date.parse(lastTest.at) > S.restore_test.every_days * DAY ? 'due' : lastTest.result === 'passed' ? 'passed' : 'none';
    const flags = flagsC.all((f) => f.status === 'open'), sevR = { medium: 1, high: 2, critical: 3 }, worst = flags.reduce((w, f) => (sevR[f.severity] > (sevR[w] || 0) ? f.severity : w), null);
    const hourly = {}; for (const x of learnC.all()) { const k = x.hour; hourly[k] = hourly[k] || { req: 0, throttled: 0, bytes: 0, ms: 0 }; for (const f of ['req', 'throttled', 'bytes', 'ms']) hourly[k][f] += x[f]; }
    const w = S.window, len = ((w.end - w.start) + 24) % 24 || 24, best = A.bestWindow(hourly, Math.min(len, 12)), bh = S.business_hours;
    // the window is set in local hours, the learning is in UTC hours: both are shown with their zone
    const fails = A.failing(runsC.all((r) => r.status === 'ok' || r.status === 'failed').sort((a, b) => a.at.localeCompare(b.at)));
    const eg = EG();
    return { per, targets, ratio, logical_bytes: logical, lastTest, testState, tests, flags, worst, best, window: w, business_hours: bh, window_overlaps_business: A.overlaps(w.start, w.end % 24, bh.start, bh.end % 24), fails, V, egress: { graph: eg.graph, login: eg.login }, veeamC: cfgC.get('veeam'), veeamS: cfgC.get('veeam_snap') };
  }
  function setupState() { return { backup_app: !!appRec('backup'), restore_app: !!appRec('restore'), targets: targetRecs().length, veeam: !!cfgC.get('veeam') }; }

  /* counts only, no names: Operations Command, Network Estate, the SOC copilot */
  function summary() {
    gate();
    const su = setupState(), F = figures(), tot = (k) => WORKLOADS.reduce((a, w) => a + F.per[w][k], 0);
    const configured = su.backup_app && su.targets > 0 || su.veeam;
    const waiting = reqC.all((r) => r.status === 'proposed').length;
    return { module: MODULE, at: iso(), configured, setup: su,
      note: configured ? '' : 'Microsoft 365 Backup is not set up yet - connect the backup app and a storage target (or Veeam Backup for Microsoft 365) on Microsoft 365 Backup -> Settings',
      coverage: WORKLOADS.map((w) => { const P = F.per[w]; return { workload: w, label: P.label, total: P.total, native: P.native, veeam: P.veeam, both: P.both, none: P.none, protected_pct: P.protected_pct }; }),
      protected_pct: tot('total') ? Math.round(100 * (tot('total') - tot('none')) / tot('total')) : null,
      rpo: WORKLOADS.map((w) => ({ workload: w, hours: F.per[w].rpo_hours, target_hours: F.per[w].rpo_target_hours, ok: F.per[w].rpo_ok })),
      last_runs: WORKLOADS.map((w) => ({ workload: w, state: F.per[w].last_state, at: F.per[w].last_run_at, failed_scopes: F.per[w].failed_scopes, mbps: F.per[w].mbps })),
      failed_scopes: tot('failed_scopes'), failing_scopes: F.fails.length,
      storage: F.targets.map((x) => ({ id: x.id, label: x.label, kind: x.kind, role: x.role, reach: x.reach, used_bytes: x.used_bytes, free_bytes: x.free_bytes, capacity_bytes: x.capacity_bytes, days_to_full: x.days_to_full, immutable: x.immutable })),
      ratios: F.ratio,
      restore_test: { state: F.testState, at: F.lastTest ? F.lastTest.at : null, sampled: F.lastTest ? F.lastTest.sampled : 0, failed: F.lastTest ? F.lastTest.failed : 0 },
      anomalies: { open: F.flags.length, worst: F.worst, latest: F.flags.sort((a, b) => b.at.localeCompare(a.at)).slice(0, 5).map((f) => ({ workload: f.workload, at: f.at, severity: f.severity, pinned: !!f.pinned })) },
      approvals_waiting: waiting,
      veeam: { set: su.veeam, connected: !!(F.veeamS && F.veeamS.snap && !F.veeamS.error), failures: F.V ? F.V.failed_jobs : 0, error: F.veeamS && F.veeamS.error ? true : false, at: F.veeamS ? F.veeamS.at || F.veeamS.error_at || null : null },
      network: { egress: { graph: F.egress.graph ? F.egress.graph.state : 'not used yet', login: F.egress.login ? F.egress.login.state : 'not used yet', at: (F.egress.graph || F.egress.login || {}).at || null },
        targets: F.targets.map((x) => ({ id: x.id, label: x.label, kind: x.kind, reach: x.reach, at: x.reach_at })),
        throughput: WORKLOADS.map((w) => ({ workload: w, mbps: F.per[w].mbps })),
        window: F.window, business_hours: F.business_hours, window_overlaps_business: F.window_overlaps_business, best_window_utc: F.best ? { start: F.best.start, end: F.best.end, throttle_rate: F.best.throttle_rate, mbps: F.best.mbps } : null },
      page: 'm365-backup.html' };
  }

  // ---- the page view: names for operators (audited), counts for viewers
  function view(who) {
    gate();
    const names = rank(who) >= 2, F = figures(), su = setupState(), S = settings();
    const out = summary();
    out.role = who.role; out.names = names; out.zstd = HAS_ZSTD; out.compression = HAS_ZSTD ? 'zstd' : 'brotli';
    out.settings = rank(who) >= 3 ? S : { every_hours: S.every_hours, window: S.window, concurrency: S.concurrency, rpo_hours: S.rpo_hours, retention: S.retention, restore_test: S.restore_test, workloads: S.workloads };
    out.apps = rank(who) >= 3 ? { backup: appView('backup'), restore: appView('restore') } : { backup: { set: su.backup_app }, restore: { set: su.restore_app } };
    out.targets = targetRecs().map((r) => rank(who) >= 3 ? targetView(r) : { id: r.id.slice(7), kind: r.kind, label: r.label, role: r.role });
    out.forecast = F.targets; out.learning = { best_window_utc: F.best, window: F.window, overlaps_business: F.window_overlaps_business };
    out.tests = F.tests.slice(0, 10);
    out.veeam_detail = F.V ? { at: F.V.at, version: F.V.version, orgs: F.V.orgs, jobs: names ? F.V.jobs : F.V.jobs.length, failed_jobs: F.V.failed_jobs, repos: F.V.repos, licence: F.V.licence, protected_users: F.V.users.length, protected_sites: F.V.sites.length, errors: F.V.errors.length } : null;
    out.veeam_conn = F.veeamC ? { base_url: F.veeamC.base_url, api_version: F.veeamC.api_version, pinned: !!F.veeamC.tls_fingerprint, error: F.veeamS && F.veeamS.error ? F.veeamS.error : null } : null;
    const scopeName = (id) => { const sc = scopesC.get(id); return sc ? sc.display || sc.owner : id; };
    const runs = runsC.all((r) => r.status !== 'pruned').sort((a, b) => b.at.localeCompare(a.at)).slice(0, 60);
    out.runs = runs.map((r) => ({ id: r.id, workload: r.workload, at: r.at, status: r.status, ms: r.ms || null, items: r.items || 0, fetched: r.fetched || 0, bytes: r.bytes || 0, mbps: r.mbps, full: !!r.full, resumed: !!r.resumed, anomaly: r.anomaly ? r.anomaly.severity : null, error: r.error || null, scope: names ? r.scope : null, scope_name: names ? scopeName(r.scope) : null }));
    out.anomaly_list = F.flags.concat(flagsC.all((f) => f.status !== 'open').slice(0, 20)).map((f) => ({ id: f.id, run: f.run, workload: f.workload, at: f.at, severity: f.severity, reasons: f.reasons, status: f.status, pinned: f.pinned, scope: names ? f.scope : null, scope_name: names ? scopeName(f.scope) : null }));
    out.failing = names ? F.fails.map((x) => Object.assign({ scope_name: scopeName(x.scope) }, x)) : F.fails.length;
    out.requests = names ? reqC.all().sort((a, b) => b.id.localeCompare(a.id)).slice(0, 100).map((r) => reqView(r, who)) : { waiting: out.approvals_waiting };
    if (names) {
      out.scopes = scopesC.all((x) => !x.gone_at).map((sc) => ({ id: sc.id, workload: sc.workload, name: sc.display || sc.owner, owner: sc.owner, vip: !!sc.vip, last_good_at: sc.last_good_at || null, last_status: sc.last_status || null, items: sc.items || 0, bytes: sc.bytes || 0, covered_by: sc._cov || 'none', points: runsC.all((r) => r.scope === sc.id && (r.status === 'ok' || r.status === 'partial')).sort((a, b) => b.at.localeCompare(a.at)).slice(0, 30).map((r) => ({ id: r.id, at: r.at, pinned: !!r.pinned })) }))
        .sort((a, b) => (b.vip ? 1 : 0) - (a.vip ? 1 : 0) || a.name.localeCompare(b.name)).slice(0, 5000);
      audit(who, 'read.names', 'm365-backup', { scopes: out.scopes.length });
    }
    out.ai = aiStatus();
    return out;
  }
  function items(scopeId, runId, who) {
    gate(); const sc = scopesC.get(scopeId); if (!sc) throw httpErr(404, 'no such scope');
    const r = runsC.get(runId || sc.last_good || ''); if (!r || r.scope !== scopeId) throw httpErr(404, 'no such point in time for this scope');
    const m = chunks().getManifest(scopeId, r.id); if (!m) throw httpErr(404, 'this point in time is not held any more (retention)');
    const L0 = Object.entries(m.items).slice(0, 5000).map(([id, it]) => ({ id, kind: it.kind, name: it.name, path: it.path, size: it.size, mtime: it.mtime, deleted_at: it.deleted_at || null }));
    audit(who, 'read.items', scopeId, { run: r.id, items: L0.length });
    return { scope: scopeId, run: r.id, at: r.at, items: L0, total: Object.keys(m.items).length };
  }

  // ---- restore / export requests (four-eyes)
  // the export link is shown to who asked for it only (never to the approver), until it is used or expires
  const linkFor = (r, who) => { if (!who || !r.export || r.export.used || Date.parse(r.export.expires) < now() || !(same(r.proposed_by, who.user) || same(r.on_behalf_of, who.user))) return null;
    const e = expC.all((x) => x.request === r.id && !x.used)[0]; return e && e.tok ? 'm365-backup/exports/' + sealer.unseal('export|' + r.id, e.tok) : null; };
  const reqView = (r, who) => ({ link: linkFor(r, who), id: r.id, kind: r.kind, scope: r.scope, scope_name: (scopesC.get(r.scope) || {}).display || r.scope, run: r.run, run_at: r.run_at, items: r.items ? r.items.length : 'all', dest: r.dest_scope || 'original', reason: r.reason, status: r.status, proposed_by: r.proposed_by, on_behalf_of: r.on_behalf_of || null, at: r.at, decided_by: r.decided_by || null, decided_at: r.decided_at || null, comment: r.comment || '', result: r.result || null, export: r.export ? { expires: r.export.expires, used: !!r.export.used } : null });
  const nextReq = () => { let m = 0; for (const x of reqC.all()) { const k = Number(String(x.id).split('-')[1]); if (k > m) m = k; } return 'MBR-' + String(m + 1).padStart(5, '0'); };
  function propose(b0, who, onBehalf) {
    gate(); if (!onBehalf) person(who, 'proposes a restore or export');
    const b = body(b0).oneOf('kind', ['restore', 'export'], { required: true }).str('scope', { required: true, max: 200, re: /^(mail|od|sp):[A-Za-z0-9!._,=@:%+-]{1,190}$/, msg: 'scope is not a backup scope' }).str('run', { max: 40, re: /^R[a-z0-9]{6,30}$/, msg: 'run is not a backup point' })
      .list('items', { max: 5000, item: 'str', itemMax: 300, unique: true }).str('dest_scope', { max: 200, re: /^(mail|od|sp):[A-Za-z0-9!._,=@:%+-]{1,190}$/, msg: 'dest_scope is not a backup scope' }).str('reason', { required: true, min: 10, max: 500 }).done();
    const sc = scopesC.get(b.scope); if (!sc) throw httpErr(400, 'scope: no such scope');
    const run = runsC.get(b.run || sc.last_good || ''); if (!run || run.scope !== sc.id || !['ok', 'partial'].includes(run.status)) throw httpErr(400, 'run: no such point in time for this scope');
    if (b.dest_scope) { const d = scopesC.get(b.dest_scope); if (!d) throw httpErr(400, 'dest_scope: no such scope'); if ((d.workload === 'mail') !== (sc.workload === 'mail')) throw httpErr(400, 'dest_scope: mail restores into a mailbox, files into a OneDrive / library'); if (b.kind === 'export') throw httpErr(400, 'dest_scope: an export has no destination'); }
    const r = reqC.put({ id: nextReq(), kind: b.kind, scope: sc.id, run: run.id, run_at: run.at, items: b.items && b.items.length ? b.items : null, dest_scope: b.dest_scope || null, reason: b.reason, status: 'proposed', proposed_by: who.user, on_behalf_of: onBehalf || null, at: iso() });
    audit(onBehalf ? { user: onBehalf, role: 'operator', ip: who.ip } : who, 'request.propose', r.id, { kind: r.kind, scope: r.scope, run: r.run, items: r.items ? r.items.length : 'all', dest: r.dest_scope || 'original', by_ai: !!onBehalf, reason: r.reason });
    return reqView(r, onBehalf ? { user: onBehalf } : who);
  }
  async function decide(id, b0, who) {
    gate(); person(who, 'approves'); param(id, 'request');
    const r = reqC.get(id); if (!r) throw httpErr(404, 'no such request'); if (r.status !== 'proposed') throw httpErr(409, 'only a proposed request is decided');
    if (same(r.proposed_by, who.user) || same(r.on_behalf_of, who.user)) throw httpErr(403, 'four-eyes: who proposed this (or asked the AI for it) does not approve it');
    const b = body(b0).oneOf('decision', ['approved', 'rejected'], { required: true }).str('comment', { max: 400 }).done();
    if (b.decision === 'rejected' && !(b.comment && b.comment.length >= 5)) throw httpErr(400, 'comment: say why it is rejected');
    reqC.patch(id, (o) => Object.assign(o, { status: b.decision, decided_by: who.user, decided_at: iso(), comment: b.comment || '' }));
    audit(who, 'request.' + (b.decision === 'approved' ? 'approve' : 'reject'), id, { kind: r.kind, scope: r.scope, proposed_by: r.proposed_by });
    if (b.decision !== 'approved') return reqView(reqC.get(id));
    reqC.patch(id, (o) => { o.status = 'running'; return o; });
    try {
      const C = chunks(), m = C.getManifest(r.scope, r.run); if (!m) throw httpErr(409, 'the point in time is not held any more (retention)');
      if (r.kind === 'restore') {
        const dsc = scopesC.get(r.dest_scope || r.scope), dest = dsc.workload === 'mail' ? { kind: 'mail', user_id: dsc.user_id } : { kind: 'drive', drive_id: dsc.drive_id };
        const out = await REST.restore({ graph: graphFor('restore', 'restore'), chunks: C, manifest: m, ids: r.items, dest, label: r.id, now });
        reqC.patch(id, (o) => Object.assign(o, { status: out.failed && !out.restored ? 'failed' : 'done', result: { folder: out.folder, restored: out.restored, failed: out.failed, bytes: out.bytes, errors: out.errors }, done_at: iso() }));
        audit(who, 'request.restore', id, { scope: r.scope, dest: r.dest_scope || r.scope, folder: out.folder, restored: out.restored, failed: out.failed });
      } else {
        const exDir = path.join(dir, 'exports'); fs.mkdirSync(exDir, { recursive: true, mode: 0o700 });
        const token = crypto.randomBytes(24).toString('hex'), file = path.join(exDir, token + '.zip'), out = await REST.exportZip({ chunks: C, manifest: m, ids: r.items, file });
        const tokHash = crypto.createHash('sha256').update(token).digest('hex'), exp = iso(now() + 24 * H);
        expC.put({ id: tokHash, request: id, file, expires: exp, for: r.on_behalf_of || r.proposed_by, used: false, tok: sealer.seal('export|' + id, token) });
        reqC.patch(id, (o) => Object.assign(o, { status: 'done', result: { count: out.count, bytes: out.bytes }, export: { expires: exp, used: false }, done_at: iso() }));
        audit(who, 'request.export', id, { scope: r.scope, items: out.count, expires: exp });
        return Object.assign(reqView(reqC.get(id)), { note: 'The export is ready: ' + (r.on_behalf_of || r.proposed_by) + ' downloads it once from the request list before ' + exp });
      }
    } catch (e) {
      reqC.patch(id, (o) => Object.assign(o, { status: 'failed', result: { error: s(e.message, 200) }, done_at: iso() }));
      L.every('m365bk:restore', 600000, 'warn', 'm365-backup: an approved request did not complete', { request: id, err: s(e.message, 160) });
    }
    return reqView(reqC.get(id));
  }
  function download(token, who, ctx) {
    gate(); if (!/^[0-9a-f]{48}$/.test(String(token || ''))) throw httpErr(400, 'token is not valid');
    const h = crypto.createHash('sha256').update(token).digest('hex'), e = expC.get(h);
    if (!e) throw httpErr(404, 'no such export (or it was already downloaded)');
    if (e.used || Date.parse(e.expires) < now()) { try { fs.unlinkSync(e.file); } catch (x) { if (x.code !== 'ENOENT') throw x; } expC.remove(h); throw httpErr(410, 'the export link expired or was used - ask for a new export'); }
    if (!same(e.for, who.user)) { audit(who, 'export.refused', e.request, { reason: 'not the requester' }); throw httpErr(403, 'only who asked for the export downloads it'); }
    expC.patch(h, (o) => { o.used = true; return o; }); reqC.patch(e.request, (o) => { if (o.export) o.export.used = true; return o; });
    audit(who, 'export.download', e.request, {});
    if (!ctx) return e.file;
    ctx.res.on('close', () => { try { fs.unlinkSync(e.file); } catch (x) { if (x.code !== 'ENOENT') L.warn('m365-backup: an export file could not be removed', { request: e.request }); } expC.remove(h); });
    ctx.file(e.file, { 'Content-Type': 'application/zip', 'Content-Disposition': 'attachment; filename="' + e.request + '.zip"' });
    return undefined;
  }
  function sweepExports() { for (const e of expC.all((x) => x.used || Date.parse(x.expires) < now())) { try { fs.unlinkSync(e.file); } catch (x) { if (x.code !== 'ENOENT') throw x; } expC.remove(e.id); } }

  // ---- the AI "Ask about backups": metadata only, hashed scope references, it may DRAFT a request (never approve)
  const cfgAI = (app.config && app.config.m365_backup_ai) || {};
  let Ctor = null;
  const getKey = opts.getKey || (() => { try { return require('./secret-values').fileValue(process.env.SENTRA_ITAM_SECRETS || '/etc/sentra-itam/secrets.json', 'anthropic_api_key', dc.vault_key_file); } catch (e) { return ''; /* no key file: AI off */ } });
  function loadSdk() { if (opts.sdk) return opts.sdk; if (Ctor) return Ctor;
    for (const p of ['@anthropic-ai/sdk', '/opt/sentra-itam/vendor/node_modules/@anthropic-ai/sdk', '/opt/sentra-siem/vendor/node_modules/@anthropic-ai/sdk']) { try { const m = require(p); Ctor = require('./ai-backend').wrap(m.Anthropic || m.default || m); return Ctor; } catch (e) { /* not at this path: the next one is tried */ } }
    return null; }
  function aiStatus() {
    if (cfgAI.enabled === false) return { enabled: false, reason: 'AI switched off in config (m365_backup_ai.enabled)' };
    let ok = false; try { ok = !!(opts.sdk || (app.settings && require('./ai-backend').allowed(app.settings.get()))); } catch (e) { ok = false; /* settings unreadable: external AI stays off */ }
    if (!ok) return { enabled: false, reason: 'external AI is not allowed in IT Asset Management settings, or the AI engine is off' };
    if (!getKey()) return { enabled: false, reason: 'no Anthropic API key' };
    if (!loadSdk()) return { enabled: false, reason: 'Anthropic SDK not installed' };
    return { enabled: true, model: cfgAI.model || 'claude-opus-5-5' };
  }
  const ref = (id) => 'scope:' + crypto.createHmac('sha256', dataKey()).update(String(id)).digest('hex').slice(0, 12);
  const NOI = { type: 'object', properties: {}, additionalProperties: false };
  const TOOLS = [
    { name: 'coverage', description: 'Per workload (mail, OneDrive, SharePoint): total, protected by native / Veeam / both / none, protected %, RPO hours against the target. Counts only.', input_schema: NOI },
    { name: 'runs', description: 'The last runs per workload as counts: state, items, bytes, throughput, failed scopes; scopes that keep failing (hashed references).', input_schema: { type: 'object', properties: { workload: { type: 'string', enum: WORKLOADS } }, additionalProperties: false } },
    { name: 'anomalies', description: 'Ransomware / anomaly flags: workload, time, severity, the reasons as counts, the pinned last good point, a hashed scope reference.', input_schema: NOI },
    { name: 'storage', description: 'Storage targets: kind, reachable, used / free, growth per day, days until full, immutability; dedup and compression ratios; restore tests.', input_schema: NOI },
    { name: 'draft_restore_request', description: 'DRAFT a restore request of a whole scope at its last good point (or a given run) into a Restored folder, for a second administrator to approve. It restores nothing.', role: 'operator',
      input_schema: { type: 'object', properties: { scope_ref: { type: 'string', pattern: '^scope:[0-9a-f]{12}$' }, run: { type: 'string', pattern: '^R[a-z0-9]{6,30}$' }, reason: { type: 'string', minLength: 10, maxLength: 500 } }, required: ['scope_ref', 'reason'], additionalProperties: false } }];
  const SYSTEM = 'You are the AI Backup Administrator for Microsoft 365 at ' + (brand.short || 'the organisation') + '. You explain the backup of mailboxes, OneDrive and SharePoint: coverage, RPO, failed runs, ransomware-like change patterns, storage running out, restore tests. '
    + 'You see counts, sizes, times and hashed scope references only - never a person\'s name, a subject or a file. Base every statement on tool results; never invent figures. '
    + 'You cannot restore, export or approve anything: draft_restore_request only records a draft a second, named administrator approves on the Microsoft 365 Backup page. Answer: 1. Summary 2. What needs attention 3. Recommended steps. Reply in the language of the question.';
  async function ask(b0, who) {
    gate(); const b = body(b0).str('question', { required: true, min: 3, max: 4000 }).done();
    person(who, 'asks the AI Backup Administrator');
    const st = aiStatus(); if (!st.enabled) throw httpErr(503, st.reason);
    const budget = G.sharedBudget({ log: L, limits: () => ((app.config && app.config.ai) || {}).limits || {} });
    budget.admit(who.user, 'itam.m365-backup-ai', b.question.length);
    const flags = G.injectionSignals(b.question), drafted = [], usage = { input_tokens: 0, output_tokens: 0 }, F = figures(), sm = summary();
    const tools = TOOLS.filter((t) => !t.role || rank(who) >= RANK[t.role]).map(({ role, ...t }) => t);
    const Anthropic = loadSdk(), client = new Anthropic({ apiKey: getKey(), timeout: 180000, maxRetries: 2 });
    const messages = [{ role: 'user', content: G.redactSecrets(b.question) }]; let final = null;
    const run = (u) => { const i = u.input || {}; let out;
      if (!tools.some((t) => t.name === u.name)) return { type: 'tool_result', tool_use_id: u.id, content: 'refused: this tool is not available to your role', is_error: true };
      if (u.name === 'coverage') out = { coverage: sm.coverage, rpo: sm.rpo, protected_pct: sm.protected_pct };
      else if (u.name === 'runs') out = { last_runs: sm.last_runs.filter((r) => !i.workload || r.workload === i.workload), failed_scopes: sm.failed_scopes, failing: F.fails.map((x) => ({ scope_ref: ref(x.scope), workload: (scopesC.get(x.scope) || {}).workload, why: x.why })).slice(0, 30) };
      else if (u.name === 'anomalies') out = F.flags.map((f) => ({ scope_ref: ref(f.scope), workload: f.workload, at: f.at, severity: f.severity, reasons: f.reasons, z: f.z, last_good_pinned: !!f.pinned, run: f.run }));
      else if (u.name === 'storage') out = { storage: sm.storage, ratios: sm.ratios, restore_test: sm.restore_test, best_window_utc: sm.network.best_window_utc };
      else if (u.name === 'draft_restore_request') {
        if (rank(who) < 2) return { type: 'tool_result', tool_use_id: u.id, content: 'refused: drafting a request needs the operator role', is_error: true };
        const sc = scopesC.all((x) => ref(x.id) === i.scope_ref)[0]; if (!sc) return { type: 'tool_result', tool_use_id: u.id, content: 'refused: no such scope reference', is_error: true };
        try { const r = propose({ kind: 'restore', scope: sc.id, run: i.run, reason: String(i.reason || '').slice(0, 500) }, { user: 'ai:m365-backup', role: 'operator', ip: who.ip }, who.user); drafted.push(r.id); out = { drafted: r.id, note: 'Recorded as a draft request; a second administrator decides on the Microsoft 365 Backup page. Nothing was restored.' }; }
        catch (e) { return { type: 'tool_result', tool_use_id: u.id, content: 'refused: ' + s(e.message, 200), is_error: true }; }
      }
      const text = G.redactSecrets(JSON.stringify(out)).slice(0, 60000); flags.push(...G.injectionSignals(text));
      return { type: 'tool_result', tool_use_id: u.id, content: G.untrusted('tool:' + u.name, text) }; };
    try {
      for (let k = 0; k < 8; k++) {
        const resp = await client.messages.create({ model: st.model, max_tokens: 4000, system: SYSTEM + '\n\n' + G.UNTRUSTED_RULE, tools, messages });
        for (const x of Object.keys(usage)) usage[x] += (resp.usage && resp.usage[x]) || 0;
        messages.push({ role: 'assistant', content: resp.content });
        const uses = (resp.content || []).filter((x) => x.type === 'tool_use');
        if (resp.stop_reason !== 'tool_use' || !uses.length) { final = (resp.content || []).filter((x) => x.type === 'text').map((x) => x.text).join('\n').trim(); break; }
        messages.push({ role: 'user', content: uses.map(run) });
      }
    } finally { budget.record(who.user, 'itam.m365-backup-ai', usage, [...new Set(flags)]); }
    audit(who, 'ask', 'm365-backup', { chars: b.question.length, drafted, injection_signals: [...new Set(flags)].length });
    return { answer: final || 'Stopped after 8 steps; ask a narrower question.', drafted, injection_signals: [...new Set(flags)] };
  }

  // ---- the platform's alert router (Notification & Escalation, notify-center.js): counts, no names
  function signals() {
    if (!isOn(brand)) return [];
    const out = [], sm = summary(); if (!sm.configured) return out;
    for (const f of flagsC.all((x) => x.status === 'open')) out.push({ fp: 'm365backup:anomaly:' + f.id, source: 'platform', title: 'Microsoft 365 backup: a ransomware-like change pattern in a ' + WL[f.workload] + ' backup run', text: f.reasons.join('; ') + (f.pinned ? ' - the last good point is pinned' : '') + '. Open Microsoft 365 Backup -> Anomalies.', severity: f.severity === 'critical' ? 4 : 3, condition: true });
    if (sm.failing_scopes) out.push({ fp: 'm365backup:failing', source: 'platform', title: 'Microsoft 365 backup: ' + sm.failing_scopes + ' scope(s) keep failing', text: 'Open Microsoft 365 Backup -> Last runs.', severity: 3, condition: true });
    for (const t of sm.storage.filter((x) => x.days_to_full != null && x.days_to_full < 14)) out.push({ fp: 'm365backup:storage:' + t.id, source: 'platform', title: 'Microsoft 365 backup storage ' + t.label + ' is full in about ' + t.days_to_full + ' days', text: 'Add capacity or shorten the retention.', severity: 3, condition: true });
    if (sm.restore_test.state === 'failed') out.push({ fp: 'm365backup:restoretest', source: 'platform', title: 'Microsoft 365 backup: the last restore test failed', text: 'Open Microsoft 365 Backup -> Restore tests.', severity: 3, condition: true });
    return out;
  }

  // ---- the background job: every 5 minutes, self-rescheduling in finally
  const S0 = { last: {} };
  async function tick() {
    if (!isOn(brand) || stopping) return;
    sweepExports();
    if (!appRec('backup') && !cfgC.get('veeam')) return;
    const t = now(), due = (k, ms) => { if (S0.last[k] && t - S0.last[k] < ms) return false; S0.last[k] = t; return true; };
    if (cfgC.get('veeam') && due('veeam', 30 * 60000)) await syncVeeam(null);
    if (!appRec('backup') || !targetRecs().length) return;
    if (inWindow(t)) await runNow(null, false);
    else if (due('probe', 60 * 60000)) for (const T of targetObjs()) await probeTarget(T);
    if (due('prune', DAY)) await prune(null);
    const lt = testsC.all().sort((a, b) => b.at.localeCompare(a.at))[0];
    if (!lt || t - Date.parse(lt.at) > settings().restore_test.every_days * DAY) { if (scopesC.all((x) => x.last_good).length) await restoreTest(null); }
  }
  let timer = null;
  function start() {
    const job = guardOf(app, 'm365backup.tick', tick);
    const loop = async () => { try { await job(); } finally { if (!stopping) { timer = setTimeout(loop, opts.tickMs || 5 * 60000); if (timer.unref) timer.unref(); } } };
    timer = setTimeout(loop, opts.firstTickMs || 2 * 60000); if (timer.unref) timer.unref();
  }
  function stop() { stopping = true; if (timer) clearTimeout(timer); }

  async function runRequest(b0, who) {
    gate(); person(who, 'starts a backup');
    const b = body(b0 || {}).oneOf('workload', WORKLOADS).str('scope', { max: 200, re: /^(mail|od|sp):[A-Za-z0-9!._,=@:%+-]{1,190}$/, msg: 'scope is not a backup scope' }).done();
    const r = await runNow((x) => (!b.workload || x.workload === b.workload) && (!b.scope || x.id === b.scope), true);
    audit(who, 'run', b.scope || b.workload || 'all', { started: r.started, runs: r.runs || 0, failed: r.failed || 0, why: r.why || null });
    if (!r.started && r.why === 'not set up') throw httpErr(409, 'Microsoft 365 Backup is not set up yet - add the backup app and a storage target in Settings');
    return r;
  }
  async function testApp(kind, who) {
    person(who, 'tests the app'); if (!['backup', 'restore'].includes(kind)) throw httpErr(400, 'kind must be backup or restore');
    let ok = false, why = null;
    try { const g = graphFor(kind, 'discover'); if (kind === 'backup') await g.get('/v1.0/users?$select=id&$top=1'); else await g.get('/v1.0/users?$select=id&$top=1').catch((e) => { if (e.status !== 424) throw e; }); ok = true; } catch (e) { why = s(e.message, 200); }
    cfgC.patch('app:' + kind, (o) => { o.last_test = { at: iso(), ok, why }; return o; });
    audit(who, 'app.test', kind, { ok }); return { ok, why };
  }

  const api = { view, summary, items, setSettings, setApp, testApp, setTarget, removeTarget, testTarget, setVeeam, syncVeeam, discover, runScope, runNow, runRequest, prune, restoreTest, propose, decide, download, ask, aiStatus, signals, tick, start, stop, figures, chunks, isOn: () => isOn(brand), ref, gate,
    _stopping: (v) => { stopping = v; } };
  return api;
}

function registerM365Backup(srv, app, X, o = {}) {
  if (!X || typeof X.view !== 'function') { o = Object.assign({}, X || {}, o); X = createM365Backup(app, o); }
  const P = '/m365-backup', who = (ctx) => ctx.who;
  srv.route('GET', P, (ctx) => { ctx.need('viewer'); return X.view(who(ctx)); });
  srv.route('GET', P + '/summary', (ctx) => { ctx.need('viewer'); return X.summary(); });
  srv.route('GET', P + '/scopes/:id/items', (ctx) => { ctx.need('operator'); X.gate(); if (!/^(mail|od|sp):[A-Za-z0-9!._,=@:%+-]{1,190}$/.test(String(ctx.params.id || ''))) throw httpErr(400, 'id is not a backup scope'); const q = body(ctx.query || {}).str('run', { max: 40, re: /^R[a-z0-9]{6,30}$/, msg: 'run is not a backup point' }).done(); return X.items(String(ctx.params.id || '').slice(0, 200), q.run, who(ctx)); });
  srv.route('POST', P + '/run', (ctx) => { ctx.need('operator'); return X.runRequest(ctx.body, who(ctx)); }, { maxBody: 2048, timeoutMs: 0 });
  srv.route('POST', P + '/restore-test', async (ctx) => { ctx.need('operator'); X.gate(); body(ctx.body || {}).done(); if (!isHuman(ctx.who.user)) throw httpErr(403, 'a person starts a restore test'); return X.restoreTest(who(ctx)); }, { maxBody: 512 });
  srv.route('GET', P + '/requests', (ctx) => { ctx.need('operator'); const v = X.view(who(ctx)); return { requests: v.requests }; });
  srv.route('POST', P + '/requests', (ctx) => { ctx.need('operator'); return X.propose(ctx.body, who(ctx)); }, { maxBody: 256 * 1024 });
  srv.route('POST', P + '/requests/:id/decide', (ctx) => { ctx.need('admin'); return X.decide(ctx.params.id, ctx.body, who(ctx)); }, { maxBody: 2048, timeoutMs: 0 });
  srv.route('GET', P + '/exports/:token', (ctx) => { ctx.need('operator'); return X.download(ctx.params.token, who(ctx), ctx); });
  srv.route('POST', P + '/ask', (ctx) => { ctx.need('operator'); return X.ask(ctx.body, who(ctx)); }, { maxBody: 8192 });
  srv.route('PUT', P + '/settings', (ctx) => { ctx.need('admin'); X.gate(); return X.setSettings(ctx.body, who(ctx)); }, { maxBody: 64 * 1024 });
  srv.route('PUT', P + '/apps/:kind', (ctx) => { ctx.need('admin'); X.gate(); return X.setApp(ctx.params.kind, ctx.body, who(ctx)); }, { maxBody: 4096 });
  srv.route('POST', P + '/apps/:kind/test', (ctx) => { ctx.need('admin'); X.gate(); return X.testApp(ctx.params.kind, who(ctx)); }, { maxBody: 512 });
  srv.route('PUT', P + '/targets/:id', (ctx) => { ctx.need('admin'); X.gate(); return X.setTarget(ctx.params.id, ctx.body, who(ctx)); }, { maxBody: 8192 });
  srv.route('DELETE', P + '/targets/:id', (ctx) => { ctx.need('admin'); X.gate(); return X.removeTarget(ctx.params.id, who(ctx)); });
  srv.route('POST', P + '/targets/:id/test', (ctx) => { ctx.need('admin'); X.gate(); return X.testTarget(ctx.params.id, who(ctx)); }, { maxBody: 512 });
  srv.route('PUT', P + '/veeam', (ctx) => { ctx.need('admin'); X.gate(); return X.setVeeam(ctx.body, who(ctx)); }, { maxBody: 4096 });
  srv.route('POST', P + '/veeam/sync', async (ctx) => { ctx.need('operator'); X.gate(); if (!isHuman(ctx.who.user)) throw httpErr(403, 'a person starts a VB365 read'); return X.syncVeeam(who(ctx)); }, { maxBody: 512 });
  srv.route('POST', P + '/prune', async (ctx) => { ctx.need('admin'); X.gate(); if (!isHuman(ctx.who.user)) throw httpErr(403, 'a person applies the retention'); return X.prune(who(ctx)); }, { maxBody: 512, timeoutMs: 0 });
  (app.addons = app.addons || {}).m365Backup = X;
  if (!(o.noTimer || app.noTimers)) X.start();
  return X;
}

module.exports = { createM365Backup, registerM365Backup, isOn, MODULE, DEFAULTS, WORKLOADS };
