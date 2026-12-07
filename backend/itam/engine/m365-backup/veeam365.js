// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * m365-backup/veeam365.js - Veeam Backup for Microsoft 365 (VB365), READ ONLY, through its REST API (v7 / v8, port 4443):
 * token login with a user name and password (sealed in the vault), HTTPS with the system CAs or an administrator-approved
 * certificate pin (like the Veeam B&R servers on the Backup page). A fixed allow-list of GET calls; nothing is ever changed.
 *   read(cfg, secret, {request}) -> { at, version, orgs[], jobs[], sessions[], repos[], licence, users[], sites[], errors[] }
 *   normalise(snap)              -> the page / summary view (tolerant field names - see ASSUMED)
 * ASSUMED field names (VB365 v7 / v8 REST reference; read tolerantly, each with fallbacks, a missing endpoint is "not available"):
 *   /Token                 access_token
 *   /Organizations         id, name, type
 *   /Jobs                  id, name, lastStatus | lastRun.status, lastRun | lastRunTime, nextRun, isEnabled, repositoryId
 *   /JobSessions           id, jobId, status | result, creationTime, endTime, statistics.transferredData
 *   /BackupRepositories    id, name, capacityBytes | capacity, freeSpaceBytes | freeSpace, isOutdated, objectStorageRepository
 *   /LicensedUsers         id, name, email | userPrincipalName, isBackedUp, lastBackupDate        (the users VB365 protects)
 *   /License               status, expirationDate, totalNumber | licensedUsers, usedNumber | usedLicenses
 *   /Organizations/{id}/Sites (when present) url, isBackedUp | backedUp
 */
const net = require('./net');

const httpErr = (status, msg, cls) => Object.assign(new Error(msg), { status, cls });
const ALLOW = (m, p) => (m === 'POST' && /^\/v[78]\/Token$/.test(p)) || (m === 'GET' && /^\/v[78]\/(Organizations|Jobs|JobSessions|BackupRepositories|LicensedUsers|License|Organizations\/[0-9a-fA-F-]{8,64}\/Sites)(\?[^#\s]*)?$/.test(p));
const pick = (o, ...ks) => { for (const k of ks) { const v = k.split('.').reduce((x, y) => (x && typeof x === 'object' ? x[y] : undefined), o); if (v !== undefined && v !== null && v !== '') return v; } return null; };
const s = (v, m = 200) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, m);
const list = (j) => (Array.isArray(j) ? j : j && Array.isArray(j.results) ? j.results : j && Array.isArray(j.data) ? j.data : j && Array.isArray(j.items) ? j.items : []);

async function read(cfg, secret, o = {}) {
  const base = String(cfg.base_url || '').replace(/\/+$/, ''), ver = cfg.api_version === 'v8' ? 'v8' : 'v7', req = o.request || net.request;
  if (!/^https:\/\/[A-Za-z0-9.-]+(:\d{1,5})?$/.test(base) && !/^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?$/.test(base)) throw httpErr(400, 'base_url must be https://<VB365 server>:4443', 'config');
  let token = null;
  async function call(method, p, body, headers) {
    if (!ALLOW(method, p)) throw httpErr(400, 'VB365: refusing ' + method + ' ' + p.split('?')[0] + ' - not on the read list', 'config');
    const r = await req(base + p, { method, body, headers: Object.assign({ Accept: 'application/json' }, token ? { Authorization: 'Bearer ' + token } : {}, headers || {}), pin: cfg.tls_fingerprint || undefined, caFile: cfg.ca_file || undefined, timeoutMs: 60000 });
    if (r.status === 401) throw httpErr(424, 'VB365 rejected the login (HTTP 401)', 'auth');
    if (r.status === 404 || r.status === 400 || r.status === 405) return { _missing: true };
    if (r.status >= 300) throw httpErr(502, 'VB365 answered HTTP ' + r.status + ' for ' + p.split('?')[0], 'veeam');
    return net.json(r);
  }
  const sec = secret();
  const j = await call('POST', '/' + ver + '/Token', new URLSearchParams({ grant_type: 'password', username: sec.username, password: sec.password }).toString(), { 'Content-Type': 'application/x-www-form-urlencoded' });
  token = j && j.access_token; if (!token) throw httpErr(424, 'VB365 returned no access token', 'auth');
  const errors = [], get = async (p) => { try { const x = await call('GET', '/' + ver + p); return x && x._missing ? null : x; } catch (e) { errors.push(s(e.message, 160)); return null; } };
  const orgs = list(await get('/Organizations')), jobs = list(await get('/Jobs')), sessions = list(await get('/JobSessions?limit=300')), repos = list(await get('/BackupRepositories'));
  const users = list(await get('/LicensedUsers?limit=10000')), licence = await get('/License');
  const sites = []; for (const org of orgs.slice(0, 5)) { const id = s(pick(org, 'id'), 64); if (/^[0-9a-fA-F-]{8,64}$/.test(id)) sites.push(...list(await get('/Organizations/' + id + '/Sites?limit=5000'))); }
  token = null;
  return { at: new Date((o.now || Date.now)()).toISOString(), version: ver, orgs, jobs, sessions, repos, users, sites, licence, errors };
}

function normalise(snap) {
  if (!snap) return null;
  const jobs = (snap.jobs || []).map((x) => { const st = s(pick(x, 'lastStatus', 'lastRun.status', 'lastResult', 'status'), 30).toLowerCase();
    return { id: s(pick(x, 'id'), 64), name: s(pick(x, 'name'), 160), enabled: pick(x, 'isEnabled') !== false, last_status: /fail|error/.test(st) ? 'failed' : /warn/.test(st) ? 'warning' : /success|ok/.test(st) ? 'ok' : /run/.test(st) ? 'running' : st || 'unknown', last_run: pick(x, 'lastRun', 'lastRunTime', 'lastRun.endTime') ? s(pick(x, 'lastRunTime', 'lastRun.endTime', 'lastRun'), 40) : null }; });
  const repos = (snap.repos || []).map((x) => { const cap = Number(pick(x, 'capacityBytes', 'capacity')) || null, free = Number(pick(x, 'freeSpaceBytes', 'freeSpace')); return { id: s(pick(x, 'id'), 64), name: s(pick(x, 'name'), 120), capacity_bytes: cap, free_bytes: Number.isFinite(free) ? free : null, object_storage: !!pick(x, 'objectStorageRepository', 'objectStorage') }; });
  const users = (snap.users || []).map((x) => ({ upn: s(pick(x, 'email', 'userPrincipalName', 'name'), 200).toLowerCase(), backed_up: pick(x, 'isBackedUp') !== false, last: s(pick(x, 'lastBackupDate'), 40) || null })).filter((u) => u.upn);
  const sites = (snap.sites || []).map((x) => ({ url: s(pick(x, 'url'), 300).toLowerCase(), backed_up: pick(x, 'isBackedUp', 'backedUp') === true })).filter((x) => x.url && x.backed_up);
  const L = snap.licence || {};
  return { at: snap.at, version: snap.version, orgs: (snap.orgs || []).length, jobs, repos, users, sites, failed_jobs: jobs.filter((j) => j.last_status === 'failed').length,
    licence: snap.licence ? { status: s(pick(L, 'status'), 40), expires: s(pick(L, 'expirationDate'), 40) || null, total: Number(pick(L, 'totalNumber', 'licensedUsers')) || null, used: Number(pick(L, 'usedNumber', 'usedLicenses')) || null } : null, errors: snap.errors || [] };
}

module.exports = { read, normalise, ALLOW };
