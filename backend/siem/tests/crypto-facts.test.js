// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Crypto facts of the network fleet (engine/netops/crypto-facts.js) for IT Asset Management's TLS checks and Post-Quantum
// Readiness: the FortiGate read keeps an allow-list of crypto fields only (no pre-shared key, no certificate, no secret), a
// section the API profile may not read is "not read" with the reason, SSH host keys with their RSA size and the key exchange
// recorded (null = not read, said why), roles (analyst reads, operator refreshes, viewer refused), validation, audit, and no
// secret in a log line. Devices and keys are SYNTHETIC (192.0.2.x).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { createState } = require('../engine/soc/state');
const CF = require('../engine/netops/crypto-facts');

const NOW = Date.parse('2026-12-01T08:00:00Z');
const PSK = 'Synthetic-PSK-Do-Not-Keep-77';
const READ = [{ dev: { id: 'FGT-SYN-1', name: 'fgt-hq-syn', ip: '192.0.2.10', model: 'FGT-100F', firmware: 'v7.4.0' },
  sections: { global: { 'admin-https-ssl-versions': 'tlsv1-2 tlsv1-3', 'strong-crypto': 'enable', 'admin-password': PSK, hostname: 'x' },
    sslvpn: { status: 'enable', 'ssl-min-proto-ver': 'tls1-2', 'ssl-max-proto-ver': 'tls1-3', servercert: 'Fortinet_Factory', 'source-interface': [{ name: 'wan1' }] },
    phase1: [{ name: 'to-dr-syn', interface: [{ name: 'wan1' }], 'ike-version': '2', mode: 'main', proposal: 'aes256-sha256', dhgrp: '14 20', addke1: '36', addke2: '', authmethod: 'psk', psksecret: PSK, 'remote-gw': '192.0.2.20', certificate: [{ name: 'c' }] }],
    phase2: [{ name: 'p2-dr', phase1name: 'to-dr-syn', proposal: 'aes256-sha256', dhgrp: '14', pfs: 'enable', 'src-subnet': '10.0.0.0 255.0.0.0' }] }, unread: {} },
{ dev: { id: 'FGT-SYN-2', name: 'fgt-br-syn', ip: '192.0.2.11' }, sections: { global: { 'strong-crypto': 'disable' } }, unread: { phase1: 'HTTP 403 (the API profile may not read vpn.ipsec)', phase2: 'HTTP 403' } }];

function rsaBlob(bits) {
  const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: bits });
  const j = publicKey.export({ format: 'jwk' }), n = Buffer.from(j.n, 'base64url'), e = Buffer.from(j.e, 'base64url');
  const part = (b) => { const l = Buffer.alloc(4); l.writeUInt32BE(b.length); return Buffer.concat([l, b]); };
  return Buffer.concat([part(Buffer.from('ssh-rsa')), part(e), part(Buffer.concat([Buffer.from([0]), n]))]).toString('base64');
}

function setup(o = {}) {
  const state = createState({ dir: fs.mkdtempSync(path.join(os.tmpdir(), 'cf-')) });
  const logs = [], R = {}, audits = [], RANK = { viewer: 1, analyst: 2, operator: 3, admin: 4 };
  const log = { every: (...a) => logs.push(JSON.stringify(a)), warn: (...a) => logs.push(JSON.stringify(a)), error: (...a) => logs.push(JSON.stringify(a)), info() {} };
  const inv = [{ id: 'NET-1', name: 'core-sw-syn', ip: '192.0.2.50', vendor: 'h3c-comware', role: 'core', site: 'HQ' }, { id: 'NET-2', name: 'edge-syn', ip: '192.0.2.51', vendor: 'cisco-ios' }, { id: 'SRV-1', name: 'linux-syn', ip: '192.0.2.60', vendor: 'linux' }];
  const deps = { config: {}, state, log, now: () => NOW, noTimers: true, netopsInstance: { inventory: { list: () => inv } } };
  if (o.fmg !== false) deps.fmgApi = { readAudit: o.readAudit || (async (only) => { deps.asked = only; return READ; }) };
  CF.register({ route: (m, p, h) => { R[m + ' ' + p] = h; } }, deps);
  const call = async (m, p, b, role = 'analyst', user) => {
    const o2 = {}, u = user || role + '.syn';
    const ctx = { role, user: u, body: b, params: {}, audit: (a, t, d) => audits.push({ a, t, d, by: u }), ok(x) { o2.s = 200; o2.b = x; }, fail(c, msg) { o2.s = c; o2.e = msg; },
      need(r) { if ((RANK[role] || 0) >= (RANK[r] || 0)) return true; this.fail(403, 'needs ' + r); return false; } };
    const rv = await R[m + ' /api/soc' + p](ctx); if (o2.s === undefined) { o2.s = 200; o2.b = rv; } return o2;
  };
  return { state, call, audits, logs, deps };
}

test('the FortiGate read keeps only the crypto fields: no pre-shared key, no certificate, no password - and says what was not read', async () => {
  const { call, audits, logs, deps } = setup();
  const r = await call('POST', '/netops/crypto-facts/refresh', {}, 'operator', 'nora.syn');
  assert.equal(r.s, 200, r.e);
  assert.deepEqual(deps.asked, ['global', 'sslvpn', 'phase1', 'phase2'], 'only the four sections are asked for');
  const fg = r.b.fortigate, d1 = fg.devices[0], d2 = fg.devices[1];
  assert.equal(fg.read, true);
  assert.deepEqual(Object.keys(d1.global).sort(), ['admin-https-ssl-ciphersuites', 'admin-https-ssl-versions', 'ssl-min-proto-version', 'strong-crypto']);
  assert.equal(d1.phase1[0].dhgrp, '14 20'); assert.deepEqual(d1.phase1[0].addke, ['36']); assert.equal(d1.phase1[0].interface, 'wan1');
  assert.equal(d1.phase1[0].psksecret, undefined); assert.equal(d1.phase1[0].certificate, undefined); assert.equal(d1.sslvpn.servercert, undefined);
  assert.equal(d1.phase2[0].pfs, 'enable'); assert.equal(d1.phase2[0]['src-subnet'], undefined);
  assert.equal(d2.phase1, null, 'not read is null, not an empty list'); assert.match(d2.unread.phase1, /vpn.ipsec/);
  const all = JSON.stringify(r.b) + JSON.stringify(audits) + logs.join('');
  assert.ok(!all.includes(PSK), 'the pre-shared key / password is in no answer, audit or log');
  assert.equal(audits.length, 1); assert.equal(audits[0].a, 'netops.crypto_facts.refresh'); assert.equal(audits[0].by, 'nora.syn'); assert.equal(audits[0].d.devices, 2);
});

test('roles, validation and the refused case; a FortiManager that is not connected is 409 with the reason', async () => {
  const { call } = setup();
  assert.equal((await call('GET', '/netops/crypto-facts', undefined, 'viewer')).s, 403);
  assert.equal((await call('POST', '/netops/crypto-facts/refresh', {}, 'analyst')).s, 403, 'an analyst reads, does not refresh');
  const g = await call('GET', '/netops/crypto-facts', undefined, 'analyst');
  assert.equal(g.s, 200); assert.equal(g.b.fortigate.read, false); assert.match(g.b.fortigate.why, /not read yet/);
  const bad = await call('POST', '/netops/crypto-facts/refresh', 'not an object', 'operator');
  assert.equal(bad.s, 400);
  const n = setup({ fmg: false });
  const r = await n.call('POST', '/netops/crypto-facts/refresh', {}, 'operator');
  assert.equal(r.s, 409); assert.match(r.e, /not connected/);
});

test('a failed read keeps the last good facts and logs once without a secret', async () => {
  let fail = false;
  const { call, logs } = setup({ readAudit: async () => { if (fail) throw new Error('connect ETIMEDOUT 192.0.2.10:443 token=' + PSK.slice(0, 4) + '…'); return READ; } });
  await call('POST', '/netops/crypto-facts/refresh', {}, 'operator');
  fail = true;
  const r = await call('POST', '/netops/crypto-facts/refresh', {}, 'operator');
  assert.equal(r.s, 200); assert.equal(r.b.fortigate.read, true, 'the last good read is kept'); assert.match(r.b.fortigate.why, /the last read failed/);
  assert.equal(r.b.fortigate.devices.length, 2);
  assert.ok(logs.some((l) => /crypto-facts:read/.test(l)));
  assert.ok(!logs.join('').includes(PSK));
});

test('SSH facts: host key type and RSA size from the key, key exchange recorded or "not read" with the reason; servers are not listed', async () => {
  const { call, state } = setup();
  state.collection('netops_ssh_hostkeys').put({ id: 'NET-1', type: 'ssh-rsa', key: rsaBlob(2048), kex: 'curve25519-sha256', cipher: 'aes128-ctr', at: NOW });
  state.collection('netops_ssh_hostkeys').put({ id: 'NET-2', type: 'ecdsa-sha2-nistp256', key: 'AAAA', at: NOW });
  const v = (await call('GET', '/netops/crypto-facts')).b.ssh.devices, by = Object.fromEntries(v.map((d) => [d.id, d]));
  assert.equal(v.length, 2, 'only network devices');
  assert.equal(by['NET-1'].host_key_bits, 2048); assert.equal(by['NET-1'].kex, 'curve25519-sha256'); assert.equal(by['NET-1'].why, '');
  assert.equal(by['NET-2'].host_key_bits, null); assert.equal(by['NET-2'].kex, null); assert.match(by['NET-2'].why, /trust the host key again/);
  assert.ok(v.every((d) => d.key === undefined), 'the public key blob itself is not passed on');
  assert.equal(CF.rsaBits('ssh-rsa', rsaBlob(3072)), 3072);
  assert.equal(CF.rsaBits('ssh-ed25519', 'AAAA'), null); assert.equal(CF.rsaBits('ssh-rsa', '%%%'), null);
});
