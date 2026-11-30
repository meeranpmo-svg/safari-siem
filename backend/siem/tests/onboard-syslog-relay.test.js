// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// A syslog relay (a NewEvol log collector forwarding a copy of its devices' logs, kind newevol-collector, type syslog-relay):
// every relayed event is credited to the ORIGINAL device's source when that device is registered, so the relay's own source
// gets no event of its own. Its state comes from what the syslog listener received from it ("relay:<id>" peers): receiving,
// with the devices behind it - not "waiting for the first forwarded event" while it forwards (seen on the server: 10.0.1.120).
// Also: registering needs admin and a configured site (400 naming it), Test needs operator, both audited. Synthetic data only.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const T0 = Date.UTC(2026, 10, 29, 9);

function setup({ peers = [], statsThrow = false } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentra-relay-'));
  const paths = { config: path.join(dir, 'config.json'), secrets: path.join(dir, 'secrets.json') };
  const sites = [{ id: 'hq', name: 'HQ (synthetic)', kind: 'main' }];
  fs.writeFileSync(paths.config, JSON.stringify({ sources: [], onboard: { sites } })); fs.writeFileSync(paths.secrets, JSON.stringify({ ingest_tokens: {} }));
  const env = { now: T0, peers, audit: [], warns: [] };
  const config = { sources: [], onboard: { sites, siem_ip: '10.0.0.50' }, syslog: { host: '10.0.0.50', tcp: { port: 5514 } }, clickhouse: { database: 'siem' } };
  const syslog = { stats: () => { if (statsThrow) throw new Error('listener not started'); return { listeners: {}, peers: env.peers }; }, reloadSources() {} };
  const deps = { config, ch: { query: async () => [] }, tracker: { summary: () => [] }, syslog, now: () => env.now, onboardPaths: paths,
    log: { info() {}, warn: (m) => env.warns.push(m), error() {} } };
  const R = {};
  require('../engine/onboard/routes').register({ route: (m, p, h) => { R[m + ' ' + p] = h; } }, deps);
  env.call = async (key, { body, params, role = 'admin', user = 'admin.syn' } = {}) => {
    const o = {}; const rank = { viewer: 0, analyst: 1, operator: 2, admin: 3 };
    await R[key]({ body, params: params || {}, query: {}, user, role, ip: '10.0.0.9',
      need: (r) => { if (rank[role] < rank[r]) { o.s = 403; return false; } return true; }, audit: (a, t, d) => env.audit.push([a, t, d]),
      ok(x) { o.s = 200; o.b = x; }, fail(c, m) { o.s = c; o.e = m; } }).catch((e) => { o.s = e.status || e.code || 500; o.e = e.message; });
    return o;
  };
  return env;
}

const NEV = { id: 'nev-coll-syn', kind: 'newevol-collector', match_ip: '10.70.0.9', label: 'NEV-COLL-SYN', site: 'hq' };

test('a NewEvol collector: registered by an admin with a configured site; the refused cases name what is wrong', async () => {
  const e = setup();
  assert.equal((await e.call('POST /api/soc/onboard/sources', { body: NEV, role: 'operator' })).s, 403, 'an operator cannot register');
  const ns = await e.call('POST /api/soc/onboard/sources', { body: Object.assign({}, NEV, { site: '' }) });
  assert.equal(ns.s, 400); assert.match(ns.e, /site required/);
  const bad = await e.call('POST /api/soc/onboard/sources', { body: Object.assign({}, NEV, { site: 'Riyadh HQ' }) });
  assert.equal(bad.s, 400); assert.match(bad.e, /unknown site/, 'free text is not a site');
  const r = await e.call('POST /api/soc/onboard/sources', { body: NEV });
  assert.equal(r.s, 200, r.e); assert.equal(r.b.source.type, 'syslog-relay'); assert.equal(r.b.siem.syslog_port, 5514);
  assert.deepEqual(e.audit.at(-1).slice(0, 2), ['onboard.source.create', 'nev-coll-syn']);
  const l = await e.call('GET /api/soc/onboard/sources');
  const row = l.b.sources.find((x) => x.id === 'nev-coll-syn'); assert.equal(row.state, 'waiting', 'nothing forwarded yet: waiting');
  assert.deepEqual(row.relay, { forwarded_since_start: 0, devices: 0, last_forwarded: null });
});

test('a NewEvol collector forwarding for registered devices: receiving, with the devices behind it (events credited to the devices)', async () => {
  const e = setup();
  await e.call('POST /api/soc/onboard/sources', { body: NEV });
  // what collect/syslog.js records for relayed frames: the original sender, under "relay:<relay id>", credited to the device's own source
  e.peers = [{ peer: 'FGT-SYN-01', collector: 'relay:nev-coll-syn', src_id: 'fw-fgt-syn-01', messages: 900, last_seen: T0 - 60000 },
    { peer: '10.71.0.5', collector: 'relay:nev-coll-syn', src_id: 'nev-coll-syn', messages: 40, last_seen: T0 - 120000 },
    { peer: '10.80.0.1', collector: 'main', src_id: 'other', messages: 5, last_seen: T0 }];
  const row = (await e.call('GET /api/soc/onboard/sources')).b.sources.find((x) => x.id === 'nev-coll-syn');
  assert.equal(row.state, 'receiving', 'receiving although its own source got no event');
  assert.deepEqual(row.hosts.sort(), ['10.71.0.5', 'FGT-SYN-01'], 'the devices behind the collector; not another sender');
  assert.deepEqual(row.relay, { forwarded_since_start: 940, devices: 2, last_forwarded: T0 - 60000 });
  assert.equal((await e.call('POST /api/soc/onboard/sources/:id/test', { params: { id: 'nev-coll-syn' }, role: 'viewer' })).s, 403, 'a viewer cannot test');
  const t = await e.call('POST /api/soc/onboard/sources/:id/test', { params: { id: 'nev-coll-syn' }, role: 'operator' });
  assert.equal(t.s, 200, t.e); assert.equal(t.b.state, 'receiving'); assert.equal(t.b.relay.devices, 2);
  assert.deepEqual(e.audit.at(-1), ['onboard.source.test', 'nev-coll-syn', { state: 'receiving' }]);
  e.now = T0 + 3600000;
  assert.equal((await e.call('GET /api/soc/onboard/sources')).b.sources.find((x) => x.id === 'nev-coll-syn').state, 'silent', 'an hour with nothing: silent, not waiting');
});

test('the syslog listener stats unreadable: the list still answers (waiting), the failure is logged', async () => {
  const e = setup({ statsThrow: true });
  await e.call('POST /api/soc/onboard/sources', { body: NEV });
  const l = await e.call('GET /api/soc/onboard/sources');
  assert.equal(l.s, 200); assert.equal(l.b.sources.find((x) => x.id === 'nev-coll-syn').state, 'waiting');
  assert.ok(e.warns.some((m) => /syslog listener stats not readable/.test(m)), 'logged');
});

test('the on / off switch: an administrator switches a collector off (reason, audited) and on; refused cases name what is wrong', async () => {
  const e = setup();
  await e.call('POST /api/soc/onboard/sources', { body: NEV });
  const K = 'POST /api/soc/onboard/sources/:id/receive';
  assert.equal((await e.call(K, { params: { id: 'nev-coll-syn' }, body: { on: false }, role: 'operator' })).s, 403, 'an operator cannot switch it');
  const nb = await e.call(K, { params: { id: 'nev-coll-syn' }, body: {} }); assert.equal(nb.s, 400); assert.match(nb.e, /on is required/);
  const bt = await e.call(K, { params: { id: 'nev-coll-syn' }, body: { on: 'no' } }); assert.equal(bt.s, 400); assert.match(bt.e, /on must be true or false/);
  assert.equal((await e.call(K, { params: { id: 'nev-missing' }, body: { on: false } })).s, 404);
  const off = await e.call(K, { params: { id: 'nev-coll-syn' }, body: { on: false, reason: 'load test' } });
  assert.equal(off.s, 200, off.e); assert.equal(off.b.receiving_on, false); assert.equal(off.b.receive_off_by, 'admin.syn');
  assert.deepEqual(e.audit.at(-1), ['onboard.source.receive_off', 'nev-coll-syn', { was_on: true, reason: 'load test' }]);
  const row = (await e.call('GET /api/soc/onboard/sources')).b.sources.find((x) => x.id === 'nev-coll-syn');
  assert.equal(row.receive_off.by, 'admin.syn'); assert.equal(row.receive_off.reason, 'load test');
  const on = await e.call(K, { params: { id: 'nev-coll-syn' }, body: { on: true } });
  assert.equal(on.b.receiving_on, true); assert.equal(e.audit.at(-1)[0], 'onboard.source.receive_on');
  assert.equal((await e.call('GET /api/soc/onboard/sources')).b.sources.find((x) => x.id === 'nev-coll-syn').receive_off, undefined);
});

test('switched off: the syslog listener drops the sender before parsing (counted, nothing stored); switched on: received again', async () => {
  const net = require('node:net');
  const { createSyslog } = require('../engine/collect/syslog');
  const { createParser } = require('../engine/parse');
  const { createPipeline } = require('../engine/pipeline');
  const src = { id: 'nev-lo', type: 'syslog-relay', match: { ip: '127.0.0.1' }, receive_off: true };
  const cfg = { syslog: { host: '127.0.0.1', udp: { enabled: false }, tcp: { enabled: true, port: 0 }, tls: { enabled: false }, tz_offset_min: 0 }, sources: [src] };
  const events = []; const pipeline = createPipeline(); pipeline.use((ev) => events.push(ev));
  let parsed = 0; const parser = createParser(); const realParse = parser.parse; parser.parse = (...a) => { parsed++; return realParse(...a); };
  const sys = createSyslog({ config: cfg, parser, pipeline });
  await sys.start();
  const send = async (txt) => { const s = net.connect(sys.stats().listeners.tcp.port, '127.0.0.1'); await new Promise((r) => s.on('connect', r)); s.end(txt + '\n'); await new Promise((r) => s.on('close', r)); };
  const until = async (f) => { for (let i = 0; i < 100 && !f(); i++) await new Promise((r) => setTimeout(r, 20)); };
  try {
    await send('<38>May  1 10:00:00 fw-syn-01 sshd[1]: Accepted password for alice from 192.0.2.1 port 1 ssh2');
    await until(() => sys.stats().dropped_off === 1);
    assert.equal(sys.stats().dropped_off, 1, 'counted as dropped'); assert.equal(parsed, 0, 'never parsed'); assert.equal(events.length, 0, 'nothing stored');
    delete src.receive_off; sys.reloadSources();
    await send('<38>May  1 10:00:01 fw-syn-01 sshd[1]: Accepted password for bob from 192.0.2.2 port 2 ssh2');
    await until(() => events.length === 1);
    assert.equal(events.length, 1, 'switched on: received again'); assert.equal(parsed, 1);
  } finally { await sys.stop(); }
});
