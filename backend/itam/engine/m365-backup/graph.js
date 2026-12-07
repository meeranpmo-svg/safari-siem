// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * m365-backup/graph.js - the Microsoft Graph client of Microsoft 365 Backup (the pattern of the SIEM's collect/m365-graph.js:
 * application token, strict allow-list of paths, nothing outside it is ever called).
 *   createGraph({ tenant, clientId, secret: () => string, mode: 'read' | 'write', graphBase?, loginBase?, request?, sleep?, now?,
 *                 maxInFlight?, onEvent? })
 *     .get(pathOrUrl, {headers})        JSON GET on the READ list (delta pages: the nextLink / deltaLink Graph returns is checked too)
 *     .getBytes(pathOrUrl, {range})     content ($value MIME, file /content) - the pre-authenticated download URL Graph redirects
 *                                       to is fetched WITHOUT the token, only on *.sharepoint.com (or the test base)
 *     .send(method, path, body, headers) the WRITE list only (restore app): create a Restored-<date> folder, add a message, move it
 *                                       there, upload a file into that folder (never overwrite: conflictBehavior=fail)
 * Throttling: 429 / 503 / 504 honour Retry-After (seconds), else exponential back-off (2, 4, 8 ... s, at most 6 tries); a 429
 * pauses EVERY call of this tenant until the time Graph asked for. Each request and each throttle is reported to onEvent
 * ({kind: 'request' | 'throttle', status, ms, bytes, at}) - the learning of the quiet hours (analytics.js) uses it.
 * Errors carry cls: 'graph' (Graph answered an error), or the network class of net.js (dns / timeout / tls / refused ...).
 */
const net = require('./net');

const GUIDISH = '[A-Za-z0-9!._,=@:%+-]{1,300}';   // Graph ids: base64-ish message ids, GUIDs, drive ids (b!...), site ids (host,guid,guid)
const Q = '(?:\\?[^#\\s]*)?';
const READ = [
  new RegExp('^/v1\\.0/users' + Q + '$'),
  new RegExp('^/v1\\.0/users/' + GUIDISH + '/mailFolders/delta' + Q + '$'),
  new RegExp('^/v1\\.0/users/' + GUIDISH + '/mailFolders/' + GUIDISH + '/messages/delta' + Q + '$'),
  new RegExp('^/v1\\.0/users/' + GUIDISH + '/messages/' + GUIDISH + '/\\$value$'),
  new RegExp('^/v1\\.0/users/' + GUIDISH + '/drive' + Q + '$'),
  new RegExp('^/v1\\.0/drives/' + GUIDISH + '/root/delta' + Q + '$'),
  new RegExp('^/v1\\.0/drives/' + GUIDISH + '/items/' + GUIDISH + '/content$'),
  new RegExp('^/v1\\.0/sites' + Q + '$'),
  new RegExp('^/v1\\.0/sites/getAllSites' + Q + '$'),
  new RegExp('^/v1\\.0/sites/' + GUIDISH + '/drives' + Q + '$'),
  new RegExp('^/v1\\.0/groups' + Q + '$'),
];
const RESTORED = /^Restored-\d{4}-\d{2}-\d{2}(?:-[A-Za-z0-9]{1,20})?$/;
const WRITE = [
  ['POST', new RegExp('^/v1\\.0/users/' + GUIDISH + '/mailFolders$')],                                  // the Restored-<date> folder (name checked below)
  ['POST', new RegExp('^/v1\\.0/users/' + GUIDISH + '/messages$')],                                     // a message from its MIME (created as a draft)
  ['POST', new RegExp('^/v1\\.0/users/' + GUIDISH + '/messages/' + GUIDISH + '/move$')],                // ... moved into the Restored folder
  ['POST', new RegExp('^/v1\\.0/drives/' + GUIDISH + '/root/children$')],                               // the Restored-<date> folder in a drive
  ['POST', new RegExp('^/v1\\.0/drives/' + GUIDISH + '/items/' + GUIDISH + '/children$')],              // a sub-folder inside it
  ['PUT', new RegExp('^/v1\\.0/drives/' + GUIDISH + '/items/' + GUIDISH + ':/[^/:?#]{1,255}:/content\\?@microsoft\\.graph\\.conflictBehavior=fail$')],
  ['POST', new RegExp('^/v1\\.0/drives/' + GUIDISH + '/items/' + GUIDISH + ':/[^/:?#]{1,255}:/createUploadSession$')],
];
const allowedRead = (p) => READ.some((re) => re.test(p));
const allowedWrite = (m, p) => WRITE.some(([mm, re]) => mm === m && re.test(p));

function httpErr(status, msg, cls) { return Object.assign(new Error(msg), { status, cls: cls || 'graph' }); }

function createGraph(o) {
  const graphBase = String(o.graphBase || 'https://graph.microsoft.com').replace(/\/+$/, '');
  const loginBase = String(o.loginBase || 'https://login.microsoftonline.com').replace(/\/+$/, '');
  const req = o.request || net.request, now = o.now || Date.now;
  const sleep = o.sleep || ((ms) => new Promise((r) => { const t = setTimeout(r, ms); if (t.unref) t.unref(); }));
  const ev = typeof o.onEvent === 'function' ? o.onEvent : () => {};
  const mode = o.mode === 'write' ? 'write' : 'read';
  if (!/^[0-9a-f-]{36}$/i.test(String(o.tenant || '')) || !/^[0-9a-f-]{36}$/i.test(String(o.clientId || ''))) throw httpErr(400, 'the tenant id and client id must be GUIDs', 'config');
  let token = null, tokenUntil = 0, pausedUntil = 0, inFlight = 0; const waiters = [];
  const maxInFlight = Math.max(1, Math.min(32, Number(o.maxInFlight) || 8));
  async function slot() { if (inFlight < maxInFlight) { inFlight++; return; } await new Promise((r) => waiters.push(r)); inFlight++; }
  function release() { inFlight--; const w = waiters.shift(); if (w) w(); }

  async function getToken() {
    if (token && now() < tokenUntil) return token;
    const form = new URLSearchParams({ client_id: o.clientId, client_secret: o.secret(), scope: 'https://graph.microsoft.com/.default', grant_type: 'client_credentials' }).toString();
    let r;
    try { r = await req(loginBase + '/' + encodeURIComponent(o.tenant) + '/oauth2/v2.0/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' }, body: form, timeoutMs: 30000 }); }
    catch (e) { ev({ kind: 'login', status: 0, cls: e.cls || 'unreachable', at: now() }); throw Object.assign(e, { cls: e.cls || 'unreachable', status: 502, egress: 'login' }); }
    ev({ kind: 'login', status: r.status, at: now() });
    const j = net.json(r);
    if (r.status !== 200 || !j || !j.access_token) throw httpErr(424, 'Microsoft sign-in refused the ' + mode + ' app (HTTP ' + r.status + (j && j.error ? ': ' + String(j.error).slice(0, 60) : '') + ') - check the tenant, client id, secret and admin consent', 'auth');
    token = j.access_token; tokenUntil = now() + Math.max(60, (Number(j.expires_in) || 3600) - 120) * 1000;
    return token;
  }
  // a path or a full URL Graph returned (nextLink / deltaLink): only on this Graph host, and only an allowed path
  function pathOf(p) {
    const s = String(p || '');
    if (/^https?:\/\//i.test(s)) { if (!s.startsWith(graphBase + '/')) throw httpErr(400, 'refusing a Graph link outside ' + graphBase, 'config'); return s.slice(graphBase.length); }
    return s;
  }
  async function call(method, path, { headers, body, auth = true, base = graphBase, raw = false, maxBytes } = {}) {
    for (let attempt = 0; ; attempt++) {
      const wait = pausedUntil - now(); if (wait > 0) await sleep(wait);
      await slot(); const t0 = now(); let r;
      try {
        const h = Object.assign({ Accept: raw ? '*/*' : 'application/json' }, headers || {});
        if (auth) h.Authorization = 'Bearer ' + await getToken();
        r = await req(base + path, { method, headers: h, body, timeoutMs: 120000, maxBytes });
      } catch (e) { release(); ev({ kind: 'request', status: 0, ms: now() - t0, bytes: 0, at: t0, cls: e.cls || 'unreachable' }); throw Object.assign(e, { cls: e.cls || 'unreachable', status: e.status || 502 }); }
      release();
      ev({ kind: 'request', status: r.status, ms: now() - t0, bytes: r.body ? r.body.length : 0, at: t0 });
      if ((r.status === 429 || r.status === 503 || r.status === 504) && attempt < 6) {
        const ra = Number(r.headers && r.headers['retry-after']), ms = Number.isFinite(ra) && ra >= 0 ? Math.min(ra, 600) * 1000 : Math.min(2 ** (attempt + 1), 120) * 1000;
        if (r.status === 429) pausedUntil = Math.max(pausedUntil, now() + ms);
        ev({ kind: 'throttle', status: r.status, ms, bytes: 0, at: now() });
        if (r.status !== 429) await sleep(ms);
        continue;
      }
      if (r.status === 401 && auth && attempt === 0) { token = null; continue; }
      return r;
    }
  }
  function fail(r, what) {
    const j = net.json(r), code = j && j.error && j.error.code ? String(j.error.code).slice(0, 60) : '';
    return httpErr(r.status === 403 ? 424 : r.status === 404 ? 404 : 502, 'Graph answered HTTP ' + r.status + (code ? ' (' + code + ')' : '') + ' for ' + what, 'graph');
  }
  return {
    mode,
    async get(p, opt = {}) {
      const path = pathOf(p); if (!allowedRead(path)) throw httpErr(400, 'refusing GET ' + path.split('?')[0] + ' - not on the backup list', 'config');
      const r = await call('GET', path, { headers: opt.headers });
      if (r.status === 410) return { _gone: true };   // a delta token Graph no longer accepts: the scope starts a full sync again
      if (r.status !== 200) throw fail(r, path.split('?')[0].replace(/\/[^/]{20,}/g, '/…'));
      return net.json(r) || {};
    },
    // content: Graph either answers it, or redirects (302) to a pre-authenticated URL that is fetched without the token
    async getBytes(p, opt = {}) {
      const path = pathOf(p); if (!allowedRead(path)) throw httpErr(400, 'refusing GET ' + path.split('?')[0] + ' - not on the backup list', 'config');
      const range = opt.range ? { Range: 'bytes=' + opt.range[0] + '-' + opt.range[1] } : {};
      let r = await call('GET', path, { headers: range, raw: true });
      if ((r.status === 302 || r.status === 301) && r.headers.location) r = await this.download(r.headers.location, opt);
      if (r.status !== 200 && r.status !== 206) throw fail(r, 'content');
      return { body: r.body, status: r.status, total: totalOf(r) };
    },
    async download(url, opt = {}) {
      let u; try { u = new URL(url); } catch (e) { throw httpErr(400, 'invalid download URL', 'config'); }
      const okHost = /\.sharepoint\.com$/i.test(u.hostname) || url.startsWith(graphBase + '/');
      if (!okHost) throw httpErr(400, 'refusing a download outside SharePoint / OneDrive (' + u.hostname + ')', 'config');
      const range = opt.range ? { Range: 'bytes=' + opt.range[0] + '-' + opt.range[1] } : {};
      return call('GET', u.pathname + u.search, { headers: range, auth: false, raw: true, base: u.origin });
    },
    async send(method, p, body, headers) {
      if (mode !== 'write') throw httpErr(403, 'the backup (read) app never writes - a restore uses the separate restore app', 'config');
      const path = pathOf(p); if (!allowedWrite(method, path)) throw httpErr(400, 'refusing ' + method + ' ' + path.split('?')[0] + ' - not on the restore list', 'config');
      if (/\/mailFolders$|\/root\/children$/.test(path)) { const j = typeof body === 'string' ? JSON.parse(body) : body; const nm = j && (j.displayName || j.name); if (!RESTORED.test(String(nm || ''))) throw httpErr(400, 'a restore creates only a "Restored-<date>" folder', 'config'); }
      const isBuf = Buffer.isBuffer(body), r = await call(method, path, { body: isBuf || typeof body === 'string' ? body : JSON.stringify(body), headers: Object.assign({ 'Content-Type': isBuf ? 'application/octet-stream' : 'application/json' }, headers || {}) });
      if (r.status >= 300) throw fail(r, method + ' (restore)');
      return net.json(r) || {};
    },
    // an upload session URL Graph handed out (large file restore): PUT ranges to it, no token, only on SharePoint / the test base
    async putRange(url, buf, from, total) {
      if (mode !== 'write') throw httpErr(403, 'the backup app never writes', 'config');
      let u; try { u = new URL(url); } catch (e) { throw httpErr(400, 'invalid upload URL', 'config'); }
      if (!(/\.sharepoint\.com$/i.test(u.hostname) || url.startsWith(graphBase + '/'))) throw httpErr(400, 'refusing an upload outside SharePoint / OneDrive', 'config');
      const r = await call('PUT', u.pathname + u.search, { auth: false, base: u.origin, body: buf, headers: { 'Content-Range': 'bytes ' + from + '-' + (from + buf.length - 1) + '/' + total } });
      if (r.status >= 300) throw fail(r, 'upload range');
      return net.json(r) || {};
    },
    pausedUntil: () => pausedUntil,
  };
}
function totalOf(r) { const m = /\/(\d+)$/.exec(String((r.headers && r.headers['content-range']) || '')); return m ? Number(m[1]) : r.body.length; }

module.exports = { createGraph, allowedRead, allowedWrite, RESTORED };
