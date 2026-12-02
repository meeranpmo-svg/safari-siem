// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// The sources list (GET /onboard/sources and liveRows for the Use Case Library and the network pages) shares its per-source event
// counts - three ClickHouse reads, one over the last 24 h of raw events - for 30 s: several callers at once wait on ONE read, a
// later caller within 30 s gets the same answer, after 30 s it is read again, and a failed read is never kept (the next caller
// asks again). From the field: the Integration Hub was slow - every card's read ran all three queries. Synthetic data only.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const T0 = Date.UTC(2026, 11, 2, 9);
function setup({ fail = false } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentra-obcache-'));
  const paths = { config: path.join(dir, 'config.json'), secrets: path.join(dir, 'secrets.json') };
  const src = { id: 'fw-syn', kind: 'fortigate', type: 'syslog', match: { ip: '10.0.100.2' }, match_ip: '10.0.100.2', label: 'FW-SYN', site: 'hq' };
  fs.writeFileSync(paths.config, JSON.stringify({ sources: [src], onboard: { sites: [{ id: 'hq', name: 'HQ (synthetic)', kind: 'main' }] } })); fs.writeFileSync(paths.secrets, JSON.stringify({ ingest_tokens: {} }));
  const env = { now: T0, queries: 0, fail };
  const ch = { query: async (sql) => {
    env.queries++; await new Promise((r) => setTimeout(r, 20));   // a read takes a moment: callers in the same moment overlap
    if (env.fail) throw new Error('clickhouse down (synthetic)');
    if (/stats_minute WHERE minute >= /.test(sql)) return [{ src_id: 'fw-syn', events: 1200, last_minute: '2026-12-02 08:59:00' }];
    return [];
  } };
  const config = { sources: [src], onboard: { sites: [{ id: 'hq', name: 'HQ (synthetic)', kind: 'main' }], siem_ip: '10.0.0.50' }, syslog: { host: '10.0.0.50', tcp: { port: 5514 } }, clickhouse: { database: 'siem' } };
  const deps = { config, ch, tracker: { summary: () => [] }, now: () => env.now, onboardPaths: paths, log: { info() {}, warn() {}, error() {}, every() {} } };
  const R = {};
  require('../engine/onboard/routes').register({ route: (m, p, h) => { R[m + ' ' + p] = h; } }, deps);
  const key = Object.keys(R).find((k) => /^GET .*\/onboard\/sources$/.test(k));
  env.get = async () => { const o = {}; await R[key]({ body: undefined, params: {}, query: {}, user: 'vera.syn', role: 'viewer', ip: '10.0.0.9', need: () => true, audit() {},
    ok(x) { o.s = 200; o.b = x; }, fail(c, m) { o.s = c; o.e = m; } }).catch((e) => { o.s = e.status || 500; o.e = e.message; }); return o; };
  env.deps = deps; env.done = () => fs.rmSync(dir, { recursive: true, force: true });
  return env;
}

test('sources list: callers at once share one read; within 30 s the same answer; after 30 s read again', async () => {
  const e = setup();
  try {
    const R3 = await Promise.all([e.get(), e.get(), e.get()]);
    assert.ok(R3.every((r) => r.s === 200 && r.b.stats_available === true), JSON.stringify(R3[0]).slice(0, 200));
    assert.equal(R3[0].b.sources[0].id, 'fw-syn');
    const one = e.queries; assert.ok(one >= 1 && one <= 3, 'one read (its 2-3 queries) for three callers at once: ' + one);
    e.now += 20000; await e.get(); assert.equal(e.queries, one, 'within 30 s: no new query');
    await e.deps.onboard.liveRows(); assert.equal(e.queries, one, 'the Use Case Library (liveRows) shares the same answer');
    e.now += 31000; await e.get(); assert.ok(e.queries > one, 'after 30 s: read again');
  } finally { e.done(); }
});

test('sources list: a failed read is not kept - the next caller asks again, and the list still answers', async () => {
  const e = setup({ fail: true });
  try {
    const a = await e.get(); assert.equal(a.s, 200); assert.equal(a.b.stats_available, false, 'the store not readable: said, the list still answers');
    const n = e.queries; await e.get(); assert.ok(e.queries > n, 'not kept: asked again');
    e.fail = false; e.now += 1000; const b = await e.get(); assert.equal(b.b.stats_available, true, 'the store back: counts again');
  } finally { e.done(); }
});
