// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// engine/discovery/httpc.js overall deadline (from the audit: timeoutMs only limits SILENCE on the socket, so a device that
// trickles a byte now and then held a discovery call open for ever): the whole call ends at deadlineMs; a normal answer is
// unaffected; maxBytes still applies. Synthetic loopback server only.
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { request } = require('../engine/discovery/httpc');

test('a server that trickles bytes is cut at the overall deadline; a normal answer and maxBytes still work', async () => {
  const timers = new Set();
  const srv = http.createServer((req, res) => {
    if (req.url === '/ok') { res.end('{"a":1}'); return; }
    if (req.url === '/big') { res.end('x'.repeat(5000)); return; }
    res.writeHead(200); const t = setInterval(() => res.write('.'), 100); timers.add(t); res.on('close', () => clearInterval(t));
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port;
  try {
    const t0 = Date.now();
    const e = await request(base + '/trickle', { timeoutMs: 400, deadlineMs: 800 }).then(() => null, (x) => x);
    assert.ok(e, 'the call ended with an error'); assert.equal(e.code, 'timeout'); assert.match(e.message, /no complete answer/);
    assert.ok(Date.now() - t0 < 2500, 'ended at the deadline');
    assert.deepEqual((await request(base + '/ok', { timeoutMs: 400, deadlineMs: 800 })).json, { a: 1 });
    await assert.rejects(request(base + '/big', { maxBytes: 1000 }), /response too large/);
  } finally { for (const t of timers) clearInterval(t); srv.closeAllConnections(); await new Promise((r) => srv.close(r)); }
});
