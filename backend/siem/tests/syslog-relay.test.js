// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Trusted syslog relays (engine/collect/relay.js + collect/syslog.js), e.g. a NewEvol log collector forwarding a copy during the
// parallel run - SYNTHETIC devices and messages: the original device from the header, from an inner header when the collector
// wraps the original, from the message's own name (FortiGate devname, CEF dvc); events credited to the device's registered source
// by IP or by name, else kept on the relay with the device's name / IP; the original message parsed (not the wrapper); a header
// host from a sender that is NOT a relay never re-attributes events; per-device statistics behind the relay; the catalogue entry.
const test = require('node:test');
const assert = require('node:assert/strict');
const dgram = require('node:dgram');
const { unwrap } = require('../engine/collect/relay');
const { createSyslog } = require('../engine/collect/syslog');
const { createSourceMap } = require('../engine/collect/sources');
const { createParser } = require('../engine/parse');
const { createPipeline } = require('../engine/pipeline');
const { DEFAULTS } = require('../engine/config');
const waitFor = async (fn, ms = 3000) => { const t = Date.now(); while (!fn()) { if (Date.now() - t > ms) throw new Error('timeout'); await new Promise((r) => setTimeout(r, 20)); } };

test('unwrap: the original device from the header, an inner header, the message\'s own name; the original message for the parsers', () => {
  let u = unwrap('<134>Nov 29 10:00:01 HQ-FGT-SYN date=2026-11-29 time=10:00:01 devname="HQ-FGT-SYN" type=traffic');
  assert.deepEqual([u.host, u.via], ['HQ-FGT-SYN', 'header']);
  u = unwrap('<13>Nov 29 10:00:02 nevcol-syn <189>date=2026-11-29 devname="JED-FGT-SYN" type=event');
  assert.deepEqual([u.host, u.via, u.line], ['JED-FGT-SYN', 'devname', '<189>date=2026-11-29 devname="JED-FGT-SYN" type=event'], 'wrapped: the original\'s own name, the original parsed');
  u = unwrap('<14>1 2026-11-29T10:00:03Z nevcol-syn fwd - - - <30>Nov 29 10:00:03 10.20.0.11 sshd[123]: Accepted password for x.syn');
  assert.deepEqual([u.host, u.ip, u.via], ['10.20.0.11', '10.20.0.11', 'inner'], 'RFC 5424 wrapper, inner RFC 3164');
  assert.equal(unwrap('<13>Nov 29 10:00:05 sshd[44]: Failed password').host, '', 'an app tag is not a host');
  assert.equal(unwrap('CEF:0|Vendor|Prod|1|100|x|5|dvc=10.1.2.3 src=1.1.1.1').ip, '10.1.2.3');
  assert.equal(unwrap('<190>Nov 29 10:00:06 2026 10.30.1.2 %%10SHELL/5/SHELL_LOGIN: admin.syn logged in').ip, '10.30.1.2', 'Comware: the year after the time');
  assert.equal(unwrap('').host, ''); assert.equal(unwrap(null).via, 'none');
  const m = createSourceMap([{ id: 'fw-hq', type: 'fortigate', label: 'HQ-FGT-SYN', match: { ip: '10.20.0.1' } }, { id: 'sw-core', type: 'h3c', hostnames: ['core-sw-syn.safari.example'], match: { ip: '10.20.0.2' } }, { id: 'nev', type: 'syslog-relay', label: 'NEVCOL', match: { ip: '10.9.9.9' } }]);
  assert.equal(m.byName('hq-fgt-syn').id, 'fw-hq'); assert.equal(m.byName('CORE-SW-SYN').id, 'sw-core', 'with or without the domain'); assert.equal(m.byName('nevcol'), null, 'a relay is never a device');
});

test('a NewEvol collector as a trusted relay: events credited to the original devices, the original parsed; a non-relay cannot re-attribute', async () => {
  const cfg = { syslog: { ...DEFAULTS.syslog, host: '127.0.0.1', udp: { enabled: true, port: 0 }, tcp: { enabled: false }, tls: { enabled: false }, tz_offset_min: 0 },
    sources: [{ id: 'nevcol-syn', type: 'syslog-relay', label: 'NewEvol collector (synthetic)', match: { ip: '127.0.0.1' } },
      { id: 'fw-hq-syn', type: 'fortigate', label: 'HQ-FGT-SYN', match: { ip: '10.20.0.1' } }, { id: 'sw-core-syn', type: 'h3c', label: 'CORE-SW-SYN', match: { ip: '10.30.1.2' } }] };
  const events = [], pipeline = createPipeline(); pipeline.use((ev) => events.push(ev));
  const sys = createSyslog({ config: cfg, parser: createParser(), pipeline }); await sys.start();
  try {
    const port = sys.stats().listeners.udp.port, u = dgram.createSocket('udp4'), send = (m) => new Promise((r) => u.send(m, port, '127.0.0.1', r));
    await send('<13>Nov 29 10:00:02 nevcol-syn <189>date=2026-11-29 time=10:00:02 devname="HQ-FGT-SYN" devid=FGSYN01 logid=0100032001 type=event subtype=system level=information user="admin.syn" action=login status=success msg="login ok"');
    await send('<190>Nov 29 10:00:06 2026 10.30.1.2 %%10SHELL/5/SHELL_LOGIN: admin.syn logged in from 10.0.0.5.');
    await send('<38>Nov 29 10:00:07 unknown-srv-syn sshd[1]: Failed password for bob.syn from 192.0.2.9 port 22 ssh2');
    await send('<38>Nov 29 10:00:08 sshd[1]: Accepted password for carol.syn from 192.0.2.8 port 22 ssh2');
    u.close(); await waitFor(() => events.length === 4);
    const [fg, cw, unk, none] = events;
    assert.equal(fg.src_id, 'fw-hq-syn'); assert.equal(fg.src_type, 'fortigate'); assert.equal(fg.host_ip, '10.20.0.1'); assert.ok(fg.tags.includes('via-relay')); assert.equal(fg.fields.relay, 'nevcol-syn');
    assert.ok(!/nevcol-syn <189>/.test(fg.raw), 'the wrapper is not what was parsed');
    assert.equal(cw.src_id, 'sw-core-syn'); assert.equal(cw.host_ip, '10.30.1.2'); assert.equal(cw.src_type, 'h3c');
    assert.equal(unk.src_id, 'nevcol-syn', 'an unregistered device stays on the relay'); assert.equal(unk.fields.relay_host, 'unknown-srv-syn'); assert.ok(unk.tags.includes('via-relay-unmatched')); assert.equal(unk.host, 'unknown-srv-syn');
    assert.equal(none.src_id, 'nevcol-syn'); assert.equal(sys.stats().relay_unknown || sys.stats().counters && sys.stats().counters.relay_unknown, 1);
    const peers = JSON.stringify(sys.stats()); assert.ok(peers.includes('HQ-FGT-SYN') && peers.includes('relay:nevcol-syn'), 'per-device statistics behind the relay');
  } finally { await sys.stop(); }
  // the same header from a sender that is NOT a relay: never re-attributed
  const cfg2 = { syslog: cfg.syslog, sources: [{ id: 'plain-syn', type: 'linux', match: { ip: '127.0.0.1' } }, { id: 'fw-hq-syn', type: 'fortigate', label: 'HQ-FGT-SYN', match: { ip: '10.20.0.1' } }] };
  const ev2 = [], p2 = createPipeline(); p2.use((ev) => ev2.push(ev));
  const s2 = createSyslog({ config: cfg2, parser: createParser(), pipeline: p2 }); await s2.start();
  try { const port = s2.stats().listeners.udp.port, u = dgram.createSocket('udp4'); await new Promise((r) => u.send('<134>Nov 29 10:00:01 HQ-FGT-SYN date=2026-11-29 devname="HQ-FGT-SYN" type=traffic', port, '127.0.0.1', r)); u.close();
    await waitFor(() => ev2.length === 1); assert.equal(ev2[0].src_id, 'plain-syn'); assert.equal(ev2[0].host_ip, '127.0.0.1'); assert.ok(!ev2[0].tags.includes('via-relay')); } finally { await s2.stop(); }
});

test('the catalogue: a NewEvol collector is registered as a trusted relay by its IP', () => {
  const cat = require('../engine/onboard/catalog.json'), c = cat.connectors.find((x) => x.kind === 'newevol-collector');
  assert.ok(c, 'the connector'); assert.equal(c.type, 'syslog-relay'); assert.equal(c.mode, 'syslog');
  assert.match(c.gives.en, /original device/); assert.ok(c.instructions.length >= 1 && c.steps.length >= 2);
});
