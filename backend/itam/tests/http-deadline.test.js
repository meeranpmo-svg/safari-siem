// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// engine/http.js deadlines and files (from the field: a slow page waited until nginx cut it off at 120 s with a bare 504; a
// download of a file that was gone answered 500 "internal error"): a handler past its deadline gets 503 with a reason, and its
// late result is not sent; a route may set a longer deadline or none; a streamed answer is never cut; a missing file is 404.
// Synthetic data only.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createServer } = require('../engine/http');

const SECRET = 'synthetic-secret-0123456789';
const quiet = { info() {}, warn() {}, error() {}, every() {} };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
async function call(port, method, p) {
  const r = await fetch('http://127.0.0.1:' + port + '/api/itam' + p, { method, headers: { 'x-sentra-proxy-secret': SECRET, 'x-auth-user': 'synthetic.viewer', 'x-auth-role': 'viewer' } });
  return { status: r.status, body: await r.text() };
}

test('a handler past its deadline answers 503 with a reason; a longer route deadline, no deadline and a stream are not cut', async () => {
  const warns = [];
  const srv = createServer({ host: '127.0.0.1', port: 0, proxySecret: SECRET, log: Object.assign({}, quiet, { every: (k, ms, lvl, m) => warns.push(m) }), handlerTimeoutMs: 300 });
  let lateDone = false;
  srv.route('GET', '/slow', async () => { await wait(800); lateDone = true; return { late: true }; });
  srv.route('GET', '/slow-ok', async () => { await wait(600); return { done: 1 }; }, { timeoutMs: 5000 });
  srv.route('GET', '/no-limit', async () => { await wait(600); return { done: 2 }; }, { timeoutMs: 0 });
  srv.route('GET', '/stream', async (ctx) => { ctx.res.writeHead(200, { 'Content-Type': 'text/plain' }); ctx.sent = true; ctx.res.write('a'); await wait(600); ctx.res.end('b'); });
  const { port } = await srv.start();
  try {
    const t0 = Date.now(), r = await call(port, 'GET', '/slow');
    assert.equal(r.status, 503); assert.ok(Date.now() - t0 < 750, 'answered at the deadline, not when the handler finished');
    assert.match(JSON.parse(r.body).error, /still working on this/); assert.equal(JSON.parse(r.body).code, 'deadline');
    assert.ok(warns.some((m) => /passed its deadline/.test(m)), 'logged (log.every)');
    await wait(700); assert.ok(lateDone, 'the work carried on');
    assert.deepEqual(JSON.parse((await call(port, 'GET', '/slow-ok')).body), { done: 1 });
    assert.deepEqual(JSON.parse((await call(port, 'GET', '/no-limit')).body), { done: 2 });
    const s = await call(port, 'GET', '/stream'); assert.equal(s.status, 200); assert.equal(s.body, 'ab');
  } finally { await srv.stop(); }
});

test('ctx.file: a missing file is 404 with a reason (not 500); a present one is sent', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'itam-http-')), f = path.join(dir, 'export.csv');
  fs.writeFileSync(f, 'a,b\n1,2\n');
  const srv = createServer({ host: '127.0.0.1', port: 0, proxySecret: SECRET, log: quiet });
  srv.route('GET', '/file/:n', (ctx) => ctx.file(path.join(dir, ctx.params.n), { 'Content-Type': 'text/csv' }));
  const { port } = await srv.start();
  try {
    const ok = await call(port, 'GET', '/file/export.csv'); assert.equal(ok.status, 200); assert.equal(ok.body, 'a,b\n1,2\n');
    const gone = await call(port, 'GET', '/file/gone.csv'); assert.equal(gone.status, 404); assert.match(JSON.parse(gone.body).error, /no longer there/);
  } finally { await srv.stop(); }
});
