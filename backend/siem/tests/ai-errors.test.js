// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// A failed model call in words a person can act on (util/ai-backend.js explain()): seen on the server as "Could not answer:
// internal error" in the AI SOC Analyst. The SIEM cannot reach api.anthropic.com, the key is refused, the account has no credit,
// the model is not available, rate-limited / busy - each says what to do; never 401 / 403 (a page would take that for an expired
// sign-in); the key never appears in the message; the platform's own setup errors pass unchanged; through a route the message
// reaches the page (not "internal error"). Synthetic errors only.
const test = require('node:test');
const assert = require('node:assert/strict');
const B = require('../engine/util/ai-backend');
const { wrap } = require('../engine/soc/routeutil');

class APIConnectionError extends Error { constructor(m, cause) { super(m || 'Connection error.'); this.cause = cause; } }
const apiErr = (status, message) => Object.assign(new Error(status + ' ' + JSON.stringify({ error: { message } })), { status, error: { error: { message } } });

function client(fail) {
  class Fake { constructor() { this.messages = { create: async () => { throw fail; } }; } }
  B.configure({ get: () => ({ mode: 'anthropic', routes: [] }), externalAllowed: () => true, onCall: null });
  const C = B.wrap(Fake); return new C({ apiKey: 'sk-ant-synthetic-key-0000' });
}
const call = (fail) => client(fail).messages.create({ model: 'claude-synthetic', max_tokens: 10, messages: [{ role: 'user', content: 'hi' }] }).then(() => null, (e) => e);
test.afterEach(() => B.configure({ get: () => null, externalAllowed: () => true }));

test('the SIEM cannot reach api.anthropic.com: 502, says to allow HTTPS 443 or set the proxy', async () => {
  for (const f of [new APIConnectionError('Connection error.', Object.assign(new Error('connect ETIMEDOUT 160.79.104.10:443'), { code: 'ETIMEDOUT' })),
    Object.assign(new Error('getaddrinfo ENOTFOUND api.anthropic.com'), { code: 'ENOTFOUND' })]) {
    const e = await call(f);
    assert.equal(e.status, 502); assert.equal(e.ai_reason, 'unreachable');
    assert.match(e.message, /could not be reached from the SIEM server/); assert.match(e.message, /TCP 443.*api\.anthropic\.com/); assert.match(e.message, /--proxy/);
    assert.equal(e.cause, f, 'the original kept for the log');
  }
});

test('the key refused, no credit, model not available, rate limit, busy, other rejection - each with what to do, never 401 / 403', async () => {
  let e = await call(apiErr(401, 'invalid x-api-key'));
  assert.equal(e.status, 502); assert.equal(e.ai_reason, 'key'); assert.match(e.message, /refused the API key \(HTTP 401: invalid x-api-key\)/); assert.match(e.message, /netops-setup\.sh --set-key --restart/);
  e = await call(apiErr(403, 'permission denied')); assert.equal(e.status, 502, 'a 403 from Anthropic is not the user\'s permission');
  e = await call(apiErr(400, 'Your credit balance is too low to access the Anthropic API.')); assert.equal(e.ai_reason, 'credit'); assert.match(e.message, /no credit left/); assert.match(e.message, /Plans & Billing/);
  e = await call(apiErr(404, 'model: claude-synthetic')); assert.equal(e.ai_reason, 'model'); assert.match(e.message, /"claude-synthetic" is not available to this API key/);
  e = await call(apiErr(429, 'rate limited')); assert.equal(e.status, 503); assert.match(e.message, /try again in a minute/);
  e = await call(apiErr(529, 'Overloaded')); assert.equal(e.status, 503); assert.equal(e.ai_reason, 'busy');
  e = await call(apiErr(400, 'messages: too long')); assert.equal(e.status, 502); assert.match(e.message, /rejected the request \(HTTP 400: messages: too long\)/);
});

test('the key never appears in the message; a bug in the platform (no status) stays an internal error', async () => {
  const e = await call(apiErr(401, 'invalid key sk-ant-api03-SYNTHETICSECRET'));
  assert.ok(!/SYNTHETICSECRET/.test(e.message), e.message); assert.match(e.message, /\[key\]/);
  const bug = new TypeError("Cannot read properties of undefined (reading 'x')");
  assert.equal(await call(bug), bug, 'not an AI-service error: unchanged (500, detail in the log)');
});

test('the platform\'s own setup errors pass unchanged (no key: 424)', async () => {
  class Fake { constructor() { this.messages = { create: async () => ({}) }; } }
  B.configure({ get: () => ({ mode: 'anthropic', routes: [] }), externalAllowed: () => true, onCall: null });
  const C = B.wrap(Fake);
  const e = await new C({ apiKey: '' }).messages.create({ model: 'x', max_tokens: 1, messages: [] }).then(() => null, (x) => x);
  assert.equal(e.status, 424); assert.match(e.message, /no Anthropic API key/);
});

test('through a SOC route the page gets the reason, not "internal error"', async () => {
  const h = wrap({ log: { error() {} } }, null, async () => { await call(new APIConnectionError('Connection error.', Object.assign(new Error('x'), { code: 'ECONNREFUSED' }))).then((e) => { throw e; }); });
  const o = {}; await h({ need: () => true, ok: () => {}, fail: (c, m) => { o.c = c; o.m = m; } });
  assert.equal(o.c, 502); assert.match(o.m, /could not be reached from the SIEM server \(ECONNREFUSED\)/);
});
