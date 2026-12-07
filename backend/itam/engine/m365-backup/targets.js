// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * m365-backup/targets.js - where the encrypted chunks and manifests are kept. One interface for every kind:
 *   put(key, buf, {lockUntil}) -> {size}    get(key) -> Buffer | null    head(key) -> {size} | null
 *   list(prefix) -> [key]                    del(key) -> true | false     info() -> {total_bytes, free_bytes, immutability{on, mode, days}}
 * Keys are relative: chunks/ab/<id>, manifests/<scope>/<run>.m3m. Everything written is already encrypted (store.js).
 *
 *   local   a path on the platform server - a local disk or a NAS share an ADMINISTRATOR mounted (SMB / NFS); the platform checks it
 *           is an absolute existing directory, writable, and how much is free (statfs). It never mounts anything. Writes are atomic
 *           (a temp file, fsync, rename). No immutability (say so: use a hardened repository or object lock for that).
 *   s3      any S3-compatible store (MinIO, NetApp StorageGRID, Dell ECS, a Saudi cloud region): endpoint, region, bucket, path-style
 *           or virtual-host, access key + secret (sealed). AWS Signature V4 with node:crypto (discovery/sigv4.js, the documented
 *           algorithm, checked against the AWS S3 GET example). Object Lock: when the bucket has it enabled (GET ?object-lock) every
 *           object is written with x-amz-object-lock-mode (COMPLIANCE or GOVERNANCE) and x-amz-object-lock-retain-until-date, plus
 *           Content-MD5 (S3 requires it with object lock). A locked object is not deleted before its date (the store refuses it).
 *   azure   Azure Blob Storage: account, container, a SAS token or the shared key (sealed), Block Blob uploads (Put Blob, x-ms-blob-type
 *           BlockBlob - chunks are at most a few MB). Immutability: the container properties say whether a time-based policy or
 *           version-level immutability is on (x-ms-has-immutability-policy / x-ms-immutable-storage-with-versioning-enabled); with
 *           version-level immutability each blob is written with x-ms-immutability-policy-until-date. Shared Key signing is the
 *           documented StringToSign of the Blob service (x-ms-version 2021-12-02).
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const net = require('./net');
const sigv4 = require('../discovery/sigv4');

const KEY = /^[a-z0-9][a-z0-9/._=-]{0,400}$/i;
const bad = (msg, status = 400) => Object.assign(new Error(msg), { status });
function checkKey(k) { if (!KEY.test(k) || k.includes('..') || k.includes('//')) throw bad('invalid object key'); return k; }

// ---------------------------------------------------------------- local / NAS
function localTarget(cfg) {
  const root = String(cfg.path || '');
  if (!path.isAbsolute(root) || /[\0\r\n]/.test(root)) throw bad('path must be an absolute path on the platform server (a disk or a mounted NAS share)');
  const full = (k) => path.join(root, checkKey(k));
  return {
    kind: 'local',
    async put(k, buf) {
      const f = full(k), tmp = f + '.tmp-' + process.pid + '-' + crypto.randomBytes(4).toString('hex');
      fs.mkdirSync(path.dirname(f), { recursive: true, mode: 0o700 });
      const fd = fs.openSync(tmp, 'w', 0o600);
      try { fs.writeSync(fd, buf); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
      fs.renameSync(tmp, f);
      return { size: buf.length };
    },
    async get(k) { try { return fs.readFileSync(full(k)); } catch (e) { if (e.code === 'ENOENT') return null; throw e; } },
    async head(k) { try { const s = fs.statSync(full(k)); return { size: s.size }; } catch (e) { if (e.code === 'ENOENT') return null; throw e; } },
    async list(prefix) {
      const out = [], base = full(prefix.replace(/\/+$/, '') || '.');
      (function walk(d) { let L; try { L = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { if (e.code === 'ENOENT') return; throw e; }
        for (const x of L) { const p = path.join(d, x.name); if (x.isDirectory()) walk(p); else if (!/\.tmp-/.test(x.name)) out.push(path.relative(root, p).split(path.sep).join('/')); } })(base);
      return out;
    },
    async del(k) { try { fs.unlinkSync(full(k)); return true; } catch (e) { if (e.code === 'ENOENT') return false; throw e; } },
    async info() {
      let st; try { st = fs.statSync(root); } catch (e) { throw Object.assign(bad('the path ' + root + ' does not exist - mount the NAS share there first (the platform never mounts it)', 424), { cls: 'path' }); }
      if (!st.isDirectory()) throw Object.assign(bad('the path is not a directory', 424), { cls: 'path' });
      try { fs.accessSync(root, fs.constants.W_OK); } catch (e) { throw Object.assign(bad('the platform service cannot write to ' + root + ' (permissions)', 424), { cls: 'path' }); }
      const s = fs.statfsSync(root);
      return { total_bytes: s.blocks * s.bsize, free_bytes: s.bavail * s.bsize, immutability: { on: false, mode: null, days: 0, note: 'a plain disk or NAS share has no object lock' } };
    },
  };
}

// ---------------------------------------------------------------- S3-compatible
const sha256hex = (b) => crypto.createHash('sha256').update(b).digest('hex');
/* the signed headers of one S3 request (exported for the test against the AWS example) */
function s3Sign({ method, url, headers, body, region, accessKeyId, secretAccessKey, amzDate }) {
  const payload = body == null ? '' : body;
  const h = Object.assign({}, headers || {}, { 'x-amz-content-sha256': sha256hex(payload) });
  return sigv4.sign({ method, url, headers: h, body: payload, region, service: 's3', accessKeyId, secretAccessKey, amzDate }).headers;
}
function s3Target(cfg, secret, o = {}) {
  const ep = String(cfg.endpoint || '').replace(/\/+$/, ''), bucket = String(cfg.bucket || ''), region = String(cfg.region || 'us-east-1');
  if (!/^https:\/\/[A-Za-z0-9.-]+(:\d{1,5})?$/.test(ep) && !/^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?$/.test(ep)) throw bad('endpoint must be https://<host>[:port]');
  if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket)) throw bad('bucket is not a valid bucket name');
  const req = o.request || net.request, now = o.now || Date.now, pathStyle = cfg.path_style !== false;
  const base = () => { const u = new URL(ep); return pathStyle ? ep + '/' + bucket : u.protocol + '//' + bucket + '.' + u.host; };
  const enc = (k) => checkKey(k).split('/').map(encodeURIComponent).join('/');
  let lock = null;   // the bucket's object-lock answer, read once per process
  async function call(method, key, query, body, extra) {
    const url = base() + (key ? '/' + enc(key) : '/') + (query ? '?' + query : ''), sec = secret();
    const headers = s3Sign({ method, url, headers: Object.assign({}, extra || {}), body: body || '', region, accessKeyId: sec.access_key, secretAccessKey: sec.secret_key, amzDate: new Date(now()).toISOString().replace(/[:-]|\.\d{3}/g, '') });
    return req(url, { method, headers, body: body || null, timeoutMs: 120000, pin: cfg.tls_fingerprint || undefined, caFile: cfg.ca_file || undefined });
  }
  const t = {
    kind: 's3',
    async lockInfo() {
      if (lock) return lock;
      const r = await call('GET', '', 'object-lock=');
      const x = r.status === 200 ? r.body.toString('utf8') : '';
      const on = /<ObjectLockEnabled>\s*Enabled\s*<\/ObjectLockEnabled>/i.test(x);
      lock = { on, mode: on ? (cfg.lock_mode === 'GOVERNANCE' ? 'GOVERNANCE' : 'COMPLIANCE') : null, days: on ? Math.max(1, Number(cfg.lock_days) || 30) : 0, note: on ? 'bucket object lock' : r.status === 404 || /ObjectLockConfigurationNotFound/.test(x) ? 'object lock is not enabled on the bucket' : 'object lock not readable (HTTP ' + r.status + ')' };
      return lock;
    },
    async put(k, buf, opt = {}) {
      const L = await t.lockInfo(), extra = { 'content-type': 'application/octet-stream' };
      if (L.on) { const until = opt.lockUntil || now() + L.days * 864e5; extra['x-amz-object-lock-mode'] = L.mode; extra['x-amz-object-lock-retain-until-date'] = new Date(until).toISOString().replace(/\.\d{3}Z$/, 'Z'); extra['content-md5'] = crypto.createHash('md5').update(buf).digest('base64'); }
      const r = await call('PUT', k, '', buf, extra);
      if (r.status !== 200) throw Object.assign(bad('S3 refused the write (HTTP ' + r.status + ')', 502), { cls: r.status === 403 ? 'auth' : 'storage' });
      return { size: buf.length, locked_until: extra['x-amz-object-lock-retain-until-date'] || null };
    },
    async get(k) { const r = await call('GET', k, ''); if (r.status === 404) return null; if (r.status !== 200) throw bad('S3 read failed (HTTP ' + r.status + ')', 502); return r.body; },
    async head(k) { const r = await call('HEAD', k, ''); if (r.status === 404) return null; if (r.status !== 200) throw bad('S3 HEAD failed (HTTP ' + r.status + ')', 502); return { size: Number(r.headers['content-length']) || 0, locked_until: r.headers['x-amz-object-lock-retain-until-date'] || null }; },
    async list(prefix) {
      const out = []; let tok = '';
      for (let i = 0; i < 100000; i++) {
        const q = 'list-type=2&prefix=' + encodeURIComponent(prefix) + (tok ? '&continuation-token=' + encodeURIComponent(tok) : '');
        const r = await call('GET', '', q); if (r.status !== 200) throw bad('S3 list failed (HTTP ' + r.status + ')', 502);
        const x = r.body.toString('utf8'); for (const m of x.matchAll(/<Key>([^<]+)<\/Key>/g)) out.push(m[1].replace(/&amp;/g, '&'));
        const n = /<NextContinuationToken>([^<]+)<\/NextContinuationToken>/.exec(x); if (!n || !/<IsTruncated>true<\/IsTruncated>/.test(x)) break; tok = n[1];
      }
      return out;
    },
    async del(k) { const r = await call('DELETE', k, ''); if (r.status === 403) throw Object.assign(bad('S3 refused the delete (object lock?)', 409), { locked: true }); return r.status === 204 || r.status === 200; },
    async info() {
      const L = await t.lockInfo(), q = Number(cfg.quota_gb) > 0 ? Number(cfg.quota_gb) * 1073741824 : null;
      return { total_bytes: q, free_bytes: null, immutability: L };
    },
  };
  return t;
}

// ---------------------------------------------------------------- Azure Blob
function azureSign({ method, url, headers, account, key }) {
  const u = new URL(url), h = {}; for (const [k, v] of Object.entries(headers)) h[k.toLowerCase()] = String(v);
  const len = h['content-length'] && h['content-length'] !== '0' ? h['content-length'] : '';
  const canonH = Object.keys(h).filter((k) => k.startsWith('x-ms-')).sort().map((k) => k + ':' + h[k].trim()).join('\n');
  const params = [...u.searchParams.entries()].map(([k, v]) => [k.toLowerCase(), v]).sort((a, b) => (a[0] < b[0] ? -1 : 1));
  const canonR = '/' + account + decodeURIComponent(u.pathname) + params.map(([k, v]) => '\n' + k + ':' + v).join('');
  const sts = [method, h['content-encoding'] || '', h['content-language'] || '', len, h['content-md5'] || '', h['content-type'] || '', '', h['if-modified-since'] || '', h['if-match'] || '', h['if-none-match'] || '', h['if-unmodified-since'] || '', h.range || '', canonH, canonR].join('\n');
  return 'SharedKey ' + account + ':' + crypto.createHmac('sha256', Buffer.from(key, 'base64')).update(sts, 'utf8').digest('base64');
}
function azureTarget(cfg, secret, o = {}) {
  const account = String(cfg.account || ''), container = String(cfg.container || '');
  if (!/^[a-z0-9]{3,24}$/.test(account)) throw bad('account must be the storage account name (3-24 lower-case letters and digits)');
  if (!/^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$/.test(container)) throw bad('container is not a valid container name');
  const ep = String(cfg.endpoint || 'https://' + account + '.blob.core.windows.net').replace(/\/+$/, '');
  if (!/^https:\/\/[A-Za-z0-9.-]+(:\d{1,5})?$/.test(ep) && !/^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?(\/[a-z0-9]+)?$/.test(ep)) throw bad('endpoint must be https://<host>');
  const req = o.request || net.request, now = o.now || Date.now, VER = '2021-12-02';
  const enc = (k) => checkKey(k).split('/').map(encodeURIComponent).join('/');
  let props = null;
  async function call(method, key, query, body, extra) {
    const sec = secret(), sas = sec.sas ? String(sec.sas).replace(/^\?/, '') : '';
    const qs = [query, sas].filter(Boolean).join('&');
    const url = ep + '/' + container + (key ? '/' + enc(key) : '') + (qs ? '?' + qs : '');
    const headers = Object.assign({ 'x-ms-date': new Date(now()).toUTCString(), 'x-ms-version': VER }, extra || {});
    if (body) headers['Content-Length'] = String(body.length);
    if (!sas) headers.Authorization = azureSign({ method, url: ep + '/' + container + (key ? '/' + enc(key) : '') + (query ? '?' + query : ''), headers, account, key: sec.account_key || '' });
    return req(url, { method, headers, body: body || null, timeoutMs: 120000 });
  }
  const t = {
    kind: 'azure',
    async lockInfo() {
      if (props) return props;
      const r = await call('GET', '', 'restype=container');
      if (r.status !== 200) throw Object.assign(bad('Azure did not answer the container properties (HTTP ' + r.status + ')', 424), { cls: r.status === 403 ? 'auth' : 'storage' });
      const pol = r.headers['x-ms-has-immutability-policy'] === 'true', ver = r.headers['x-ms-immutable-storage-with-versioning-enabled'] === 'true', hold = r.headers['x-ms-has-legal-hold'] === 'true';
      props = { on: pol || ver || hold, mode: ver ? 'version-level' : pol ? 'container policy' : hold ? 'legal hold' : null, days: ver ? Math.max(1, Number(cfg.lock_days) || 30) : null, version_level: ver, note: pol || ver || hold ? 'container immutability' : 'no immutability policy on the container' };
      return props;
    },
    async put(k, buf, opt = {}) {
      const L = await t.lockInfo(), extra = { 'x-ms-blob-type': 'BlockBlob', 'Content-Type': 'application/octet-stream' };
      if (L.version_level) { extra['x-ms-immutability-policy-until-date'] = new Date(opt.lockUntil || now() + L.days * 864e5).toUTCString(); extra['x-ms-immutability-policy-mode'] = cfg.lock_mode === 'Locked' ? 'Locked' : 'Unlocked'; }
      const r = await call('PUT', k, '', buf, extra);
      if (r.status !== 201) throw Object.assign(bad('Azure refused the write (HTTP ' + r.status + ')', 502), { cls: r.status === 403 ? 'auth' : 'storage' });
      return { size: buf.length };
    },
    async get(k) { const r = await call('GET', k, ''); if (r.status === 404) return null; if (r.status !== 200) throw bad('Azure read failed (HTTP ' + r.status + ')', 502); return r.body; },
    async head(k) { const r = await call('HEAD', k, ''); if (r.status === 404) return null; if (r.status !== 200) throw bad('Azure HEAD failed (HTTP ' + r.status + ')', 502); return { size: Number(r.headers['content-length']) || 0 }; },
    async list(prefix) {
      const out = []; let marker = '';
      for (let i = 0; i < 100000; i++) {
        const r = await call('GET', '', 'restype=container&comp=list&prefix=' + encodeURIComponent(prefix) + (marker ? '&marker=' + encodeURIComponent(marker) : ''));
        if (r.status !== 200) throw bad('Azure list failed (HTTP ' + r.status + ')', 502);
        const x = r.body.toString('utf8'); for (const m of x.matchAll(/<Name>([^<]+)<\/Name>/g)) out.push(m[1].replace(/&amp;/g, '&'));
        const n = /<NextMarker>([^<]+)<\/NextMarker>/.exec(x); if (!n) break; marker = n[1];
      }
      return out;
    },
    async del(k) { const r = await call('DELETE', k, ''); if (r.status === 409 || r.status === 403) throw Object.assign(bad('Azure refused the delete (immutability?)', 409), { locked: true }); return r.status === 202; },
    async info() { const L = await t.lockInfo(), q = Number(cfg.quota_gb) > 0 ? Number(cfg.quota_gb) * 1073741824 : null; return { total_bytes: q, free_bytes: null, immutability: L }; },
  };
  return t;
}

function makeTarget(rec, secret, o) {
  if (rec.kind === 'local') return localTarget(rec);
  if (rec.kind === 's3') return s3Target(rec, secret, o);
  if (rec.kind === 'azure') return azureTarget(rec, secret, o);
  throw bad('kind must be local, s3 or azure');
}

module.exports = { makeTarget, localTarget, s3Target, azureTarget, s3Sign, azureSign, checkKey };
