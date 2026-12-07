// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * m365-backup/net.js - the one HTTP(S) client of Microsoft 365 Backup. Binary-safe (mail MIME, file content, encrypted chunks),
 * unlike discovery/httpc.js which answers text.
 *   request(url, {method, headers, body (Buffer | string), timeoutMs, pin, caFile, maxBytes}) -> {status, headers, body: Buffer}
 * - https only; plain http ONLY for a loopback host (the in-process fakes of the tests)
 * - TLS is never switched off: the system CAs, a CA file, or an administrator-approved SHA-256 certificate pin (VB365 with a
 *   self-signed certificate) - with a pin nothing (no header, no password) is written before the presented certificate matched
 * - errors carry a class the page can act on: dns | refused | timeout | tls | unreachable | protocol (egress state, Network Estate)
 */
const http = require('node:http');
const https = require('node:https');
const fs = require('node:fs');

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '::1']);
const fail = (cls, msg, extra) => Object.assign(new Error(msg), { cls }, extra || {});

function classOf(e) {
  const c = String((e && e.code) || '');
  if (e && e.cls) return e.cls;
  if (c === 'ENOTFOUND' || c === 'EAI_AGAIN') return 'dns';
  if (c === 'ECONNREFUSED') return 'refused';
  if (c === 'ETIMEDOUT' || c === 'ESOCKETTIMEDOUT') return 'timeout';
  if (/CERT|SELF_SIGNED|UNABLE_TO|ERR_TLS|HOSTNAME|ALTNAME/.test(c)) return 'tls';
  return 'unreachable';
}

function request(url, o = {}) {
  return new Promise((resolve, reject) => {
    let u; try { u = new URL(url); } catch (e) { return reject(fail('protocol', 'invalid URL')); }
    const isHttps = u.protocol === 'https:';
    if (!isHttps && !(u.protocol === 'http:' && LOOPBACK.has(u.hostname.replace(/^\[|\]$/g, '')))) return reject(fail('protocol', 'only https:// endpoints are allowed'));
    const body = o.body == null ? null : Buffer.isBuffer(o.body) ? o.body : Buffer.from(String(o.body));
    const headers = Object.assign({}, o.headers || {}); if (body) headers['Content-Length'] = body.length;
    const opts = { protocol: u.protocol, hostname: u.hostname.replace(/^\[|\]$/g, ''), port: u.port || (isHttps ? 443 : 80), path: u.pathname + u.search, method: o.method || 'GET', headers, agent: false, timeout: o.timeoutMs || 60000 };
    const pin = o.pin ? String(o.pin).replace(/:/g, '').toLowerCase() : '';
    if (isHttps) {
      opts.minVersion = 'TLSv1.2';
      if (pin) opts.rejectUnauthorized = false;   // replaced by the fingerprint check below: nothing is sent before it matched
      else { opts.rejectUnauthorized = true; if (o.caFile) { try { opts.ca = fs.readFileSync(o.caFile); } catch (e) { return reject(fail('tls', 'CA file not readable (' + (e.code || 'error') + ')')); } } }
    }
    const max = o.maxBytes || 64 * 1024 * 1024;
    const req = (isHttps ? https : http).request(opts, (res) => {
      const chunks = []; let size = 0;
      res.on('data', (c) => { size += c.length; if (size > max) { req.destroy(fail('protocol', 'response too large')); return; } chunks.push(c); });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
      res.on('error', (e) => reject(fail(classOf(e), 'the answer was cut off (' + (e.code || 'error') + ')')));
    });
    req.on('timeout', () => req.destroy(fail('timeout', 'no answer within ' + Math.round((o.timeoutMs || 60000) / 1000) + ' s')));
    req.on('error', (e) => reject(e && e.cls ? e : fail(classOf(e), 'connection failed (' + (e.code || 'error') + ')', { sys: e.code || null })));
    const send = () => { if (body) req.write(body); req.end(); };
    if (isHttps && pin) req.on('socket', (sock) => sock.once('secureConnect', () => {
      const cert = sock.getPeerCertificate(), fp = cert && cert.fingerprint256 ? cert.fingerprint256.replace(/:/g, '').toLowerCase() : '';
      if (fp !== pin) { req.destroy(fail('tls', 'the certificate does not match the approved pin', { pinMismatch: true })); return; }
      send();
    }));
    else send();
  });
}

const json = (r) => { try { return JSON.parse(r.body.toString('utf8')); } catch (e) { return null; /* not JSON: the caller reads the status */ } };

module.exports = { request, json, classOf, LOOPBACK };
