// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Post-Quantum Readiness (engine/pqc.js, pyengine/pqc_rules.py): the CBOM built from what the platform READS - TLS endpoints
// (TLS checks), certificates and CAs (certificate estate), SSH host keys / key exchange and FortiGate IPsec phase 1 / 2 (the
// SIEM's crypto facts), Azure data stores and backup vaults, Microsoft 365 (managed, no score); the classification of each
// kind, "not read" never counted as safe, the priority with named points, the roadmap, the operator inputs (lifetime, vendor
// support, milestones) with roles, validation and audit. SYNTHETIC data only (example.com, 192.0.2.x).
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp } = require('./helpers');
const { registerDuty } = require('../engine/duty');

const PY = process.env.PYTHON || 'python3';
const OP = { user: 'nora.syn', role: 'operator' }, ADM = { user: 'syed', role: 'admin' }, VIEW = { user: 'vera.syn', role: 'viewer' };
const stubRead = async (h) => ({ ok: true, subject: h, issuer: 'Synthetic CA', names: [h], name_ok: true, trusted: true, self_signed: false, not_after: Date.now() + 90 * 86400000, not_after_iso: '2027-03-01', key_type: 'rsa', key_bits: 2048, serial: 'S' + h.length + h.charCodeAt(0), fingerprint256: 'FP' });
const G = (pq) => ({ x25519: { state: 'accepted' }, p256: { state: 'accepted' }, p384: { state: 'refused' }, x25519mlkem768: { state: pq ? 'accepted' : 'refused' }, p256mlkem768: { state: 'refused' } });
const scan = (pq) => ({ ok: true, at: Date.now(), protocols: { ssl3: { state: 'not-testable', why: 'x' }, tls10: { state: 'refused' }, tls11: { state: 'refused' }, tls12: { state: 'accepted', cipher: 'ECDHE-RSA-AES128-GCM-SHA256' }, tls13: { state: 'accepted', cipher: 'TLS_AES_256_GCM_SHA384' } },
  suites: { ecdhe_aead: { state: 'accepted', cipher: 'ECDHE-RSA-AES128-GCM-SHA256' }, ecdhe_cbc: { state: 'refused' }, dhe: { state: 'refused' }, static_rsa: { state: 'refused' }, '3des': { state: 'not-testable' }, rc4: { state: 'not-testable' }, null: { state: 'refused' }, export: { state: 'not-testable' } },
  groups: G(pq), hybrid_pq: pq ? 'yes' : 'no', order: { state: 'server' }, ocsp_stapled: false, negotiated: { protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384' },
  cert: { key_alg: 'rsa', key_bits: 2048, sig_alg: 'sha256WithRSAEncryption' }, hsts: { state: 'present', max_age: 31536000 } });
const FACTS = {
  fortigate: { read: true, at: '2026-12-01T00:00:00Z', devices: [
    { id: 'FGT-SYN-1', name: 'fgt-hq-syn', ip: '192.0.2.10', global: {}, sslvpn: null, unread: {},
      phase1: [{ name: 'to-dr-syn', interface: 'wan1', 'ike-version': '2', proposal: 'aes256-sha256', dhgrp: '14', addke: [], authmethod: 'psk', 'remote-gw': '192.0.2.20', psksecret: 'Synthetic-PSK-Never-1' },
        { name: 'to-branch-syn', interface: 'wan1', 'ike-version': '2', proposal: 'aes256gcm-prfsha384', dhgrp: '20', addke: ['36'], authmethod: 'signature', 'remote-gw': '192.0.2.30' },
        { name: 'legacy-syn', interface: 'wan2', 'ike-version': '1', proposal: '3des-sha1 aes128-sha1', dhgrp: '2', addke: [], authmethod: 'psk', 'remote-gw': '192.0.2.40' }],
      phase2: [{ name: 'p2-dr', phase1name: 'to-dr-syn', proposal: 'aes256-sha256', dhgrp: '14', pfs: 'enable' }] },
    { id: 'FGT-SYN-2', name: 'fgt-branch-syn', ip: '192.0.2.11', global: {}, sslvpn: null, phase1: null, phase2: null, unread: { phase1: 'HTTP 403 (the API profile may not read vpn.ipsec)' } }] },
  ssh: { read: true, devices: [
    { id: 'NET-1', name: 'core-sw-syn', ip: '192.0.2.50', vendor: 'h3c-comware', host_key_type: 'ssh-rsa', host_key_bits: 2048, kex: 'curve25519-sha256', cipher: 'aes128-ctr', trusted_at: '2026-11-01T00:00:00Z', why: '' },
    { id: 'NET-2', name: 'edge-rtr-syn', ip: '192.0.2.51', vendor: 'cisco-ios', host_key_type: 'ecdsa-sha2-nistp256', host_key_bits: null, kex: 'mlkem768x25519-sha256', cipher: 'aes256-gcm@openssh.com', trusted_at: '2026-11-01T00:00:00Z', why: '' },
    { id: 'NET-3', name: 'old-sw-syn', ip: '192.0.2.52', vendor: 'cisco-ios', host_key_type: null, host_key_bits: null, kex: null, cipher: null, trusted_at: null, why: 'the SSH host key is not trusted yet' }] },
};
const ESTATE = () => ({ available: true, hosts: [
  { host: 'web01.example.com', at: new Date().toISOString(), settings: { certs: [
    { store: 'My', subject: 'intranet.example.com', issuer: 'Synthetic Issuing CA', serial: '0A1B', thumbprint: 'T1', not_before: '2026-01-01T00:00:00Z', not_after: '2027-06-01T00:00:00Z', has_key: true, key_alg: 'RSA', key_bits: 2048, sig_alg: 'sha256RSA', self_signed: false, sans: ['intranet.example.com'], eku: ['Server Authentication'] },
    { store: 'Root', subject: 'Synthetic Root CA', issuer: 'Synthetic Root CA', serial: '0C0D', thumbprint: 'T2', not_before: '2020-01-01T00:00:00Z', not_after: '2035-01-01T00:00:00Z', has_key: false, key_alg: 'RSA', key_bits: 4096, sig_alg: 'sha256RSA', self_signed: true, sans: [], eku: [] }] } },
  { host: 'ca01.example.com', at: new Date().toISOString(), settings: { certs: [], ca_issued: [{ request_id: '17', cn: 'app.example.com', not_after: '2027-03-01T00:00:00Z', template: 'WebServer', serial: '1111' }] } }] });
const AZ = { read: true, at: '2026-12-01T00:00:00Z', kind_labels: { storage: 'Storage account', backup_vault: 'Backup vault' }, rows: [
  { id: '/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/rg-syn/providers/microsoft.storage/storageaccounts/stsyn', name: 'stsyn', kind: 'storage', tls_min: 'TLS1_2', encryption: { cmk: false }, public: true, location: 'uaenorth' },
  { id: '/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/rg-syn/providers/microsoft.recoveryservices/vaults/bvsyn', name: 'bvsyn', kind: 'backup_vault', tls_min: null, encryption: { cmk: null }, public: false, location: 'uaenorth' }] };

async function setup(t, o = {}) {
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  registerDuty(e.app.srv, e.app, Object.assign({ noTimer: true, python: PY, readCert: stubRead, certSiem: async () => (o.estate === false ? { _down: 'down' } : ESTATE()), tlsProbe: async (h) => scan(h.startsWith('pq')),
    tlsSiem: async (p) => (o.facts === false ? { _down: 'the SIEM link is not configured' } : p === '/netops/crypto-facts' ? FACTS : { _down: 'x' }) }, o.extra || {}));
  if (o.azure !== false) e.app.addons.azureCloud = { dataStores: () => AZ };
  if (o.m365 !== false) e.app.store.collection('exo_cfg').put({ id: 'cfg', organization: 'example.onmicrosoft.com' });
  const call = (m, p, b, who) => e.req(m, p, Object.assign(b !== undefined ? { body: b } : {}, who));
  const post = (p, b, who = OP) => call('POST', p, b, who), get = (p, who = OP) => call('GET', p, undefined, who);
  if (o.endpoints !== false) {
    await post('/certs/endpoints', { host: 'pq.example.com', port: 443, owner: 'web@example.com', deploy_target: 'linux-nginx' });
    await post('/certs/endpoints', { host: 'portal.example.com', port: 443, deploy_target: 'fortigate', critical: true });
    await post('/certs/endpoints', { host: 'never.example.com', port: 8443 });
    await e.app.addons.certTls.startScan('CE-0001', OP); await e.app.addons.certTls.startScan('CE-0002', OP);
  }
  return { e, post, get, X: e.app.addons.pqc };
}
const audits = (e, action) => e.app.store.auditTail(2000).filter((a) => a.action === action);

test('CBOM: every kind read and classified - hybrid / vulnerable / not read / managed; nothing unread counted as safe', async (t) => {
  const { get } = await setup(t);
  const r = await get('/pqc'); assert.equal(r.status, 200, JSON.stringify(r.json));
  const v = r.json, by = (k) => v.rows.find((x) => x.name === k || x.key === k);
  const kinds = new Set(v.rows.map((x) => x.kind));
  for (const k of ['tls-endpoint', 'certificate', 'ca', 'ssh', 'ipsec', 'azure-store', 'backup', 'saas']) assert.ok(kinds.has(k), k + ' in the CBOM');
  const tl = (h) => v.rows.find((x) => x.kind === 'tls-endpoint' && x.where.startsWith(h));
  assert.equal(tl('pq.example.com').status, 'hybrid', 'X25519MLKEM768 accepted');
  assert.ok(tl('pq.example.com').algorithms.some((a) => a.alg === 'X25519MLKEM768' && a.class === 'hybrid-pq'));
  assert.ok(tl('pq.example.com').algorithms.some((a) => a.use === 'signature' && a.class === 'quantum-vulnerable'), 'the classical signature stays named');
  assert.equal(tl('portal.example.com').status, 'vulnerable');
  assert.equal(tl('never.example.com').status, 'not-read', 'not scanned is not read');
  assert.equal(v.rows.find((x) => x.kind === 'ssh' && x.name === 'core-sw-syn').status, 'vulnerable');
  assert.equal(v.rows.find((x) => x.kind === 'ssh' && x.name === 'edge-rtr-syn').status, 'hybrid', 'mlkem768x25519 SSH kex');
  assert.equal(v.rows.find((x) => x.kind === 'ssh' && x.name === 'old-sw-syn').status, 'not-read');
  const ip = (n) => v.rows.find((x) => x.kind === 'ipsec' && x.name.startsWith(n));
  assert.equal(ip('to-dr-syn').status, 'vulnerable'); assert.ok(ip('to-dr-syn').algorithms.some((a) => /MODP-2048/.test(a.alg)));
  assert.ok(ip('to-dr-syn').algorithms.some((a) => a.use === 'key exchange (phase 2 PFS)'), 'phase 2 PFS read');
  assert.equal(ip('to-branch-syn').status, 'hybrid', 'IKEv2 additional key exchange ML-KEM-768');
  assert.ok(ip('legacy-syn').symmetric_flags.some((a) => a.class === 'symmetric-bad' && /3des/.test(a.alg)), '3DES flagged bad');
  assert.ok(ip('legacy-syn').symmetric_flags.some((a) => a.class === 'symmetric-info' && /aes128/.test(a.alg)), 'AES-128 flagged for information');
  assert.equal(ip('fgt-branch-syn').status, 'not-read'); assert.match(JSON.stringify(ip('fgt-branch-syn').algorithms), /vpn.ipsec|not read/);
  assert.ok(!JSON.stringify(v).includes('Synthetic-PSK-Never-1'), 'no pre-shared key reaches the page');
  assert.equal(v.rows.find((x) => x.kind === 'azure-store').status, 'vulnerable');
  assert.ok(v.rows.find((x) => x.kind === 'azure-store').algorithms.some((a) => a.class === 'symmetric-ok'));
  assert.equal(v.rows.find((x) => x.kind === 'backup').status, 'not-read', 'a vault with no TLS reported is not read');
  assert.equal(v.rows.find((x) => x.kind === 'backup').lifetime, 'very_long');
  const m = v.rows.find((x) => x.kind === 'saas'); assert.equal(m.status, 'managed'); assert.equal(m.priority, null);
  const ca = v.rows.filter((x) => x.kind === 'ca');
  assert.ok(ca.some((x) => x.name === 'Synthetic Root CA' && x.status === 'vulnerable'), 'a self-signed root in the Root store is a CA');
  assert.ok(ca.some((x) => /AD CS on ca01/.test(x.name) && x.status === 'not-read'), 'the AD CS CA key is not read - said, not assumed');
  assert.ok(v.rows.some((x) => x.kind === 'certificate' && x.name === 'intranet.example.com' && x.status === 'vulnerable'));
  // summary
  const S = v.summary; assert.equal(S.managed, 1); assert.equal(S.scored, v.rows.length - 1);
  assert.equal(S.counts.vulnerable + S.counts.hybrid + S.counts.pq + S.counts['not-read'], S.scored);
  assert.ok(S.pct.vulnerable > 0 && S.pct.hybrid > 0);
  assert.ok(S.by_kind.find((k) => k.kind === 'ssh').hybrid === 1);
  assert.ok(S.symmetric_bad >= 1);
  assert.ok(v.standards.some((s) => /FIPS 203/.test(s.title)) && v.standards.some((s) => /IR 8547/.test(s.title) && /2030/.test(s.text) && /2035/.test(s.text)) && v.standards.some((s) => /NCA/.test(s.title)));
  assert.match(v.vendor_note, /release notes/);
});

test('priority 0-100 with named points: lifetime, exposure, algorithm, vendor support, sensitivity', async (t) => {
  const { get } = await setup(t);
  const v = (await get('/pqc')).json;
  const r = v.rows.find((x) => x.kind === 'ipsec' && x.name.startsWith('to-dr-syn'));
  const pts = Object.fromEntries(r.points.map((p) => [p.name.split(':')[0].split(' (')[0], p.points]));
  assert.equal(pts['data lifetime'], 28, 'IPsec default lifetime long');
  assert.equal(pts['internet-facing'], 25);
  assert.equal(pts.algorithm, 25, 'vulnerable key exchange: harvest now, decrypt later');
  assert.equal(pts['vendor PQC support'], 8, 'not recorded');
  assert.equal(r.priority, 86);
  const ssh = v.rows.find((x) => x.name === 'core-sw-syn');
  assert.equal(ssh.priority, 8 + 15 + 25 + 8, 'SSH short lifetime, exposure not known');
  assert.ok(v.priority.length > 0 && v.priority[0].priority >= v.priority[v.priority.length - 1].priority, 'worst first');
  assert.ok(!v.priority.some((x) => x.status === 'managed'));
});

test('operator inputs: lifetime / sensitivity, vendor support, milestones - roles, validation naming the field, persons only, audited', async (t) => {
  const { e, post, get, X } = await setup(t);
  const key = (await get('/pqc')).json.rows.find((x) => x.kind === 'ipsec' && x.name.startsWith('to-dr-syn')).key;
  assert.equal((await post('/pqc/lifetime', { key, lifetime: 'very_long' }, VIEW)).status, 403);
  let r = await post('/pqc/lifetime', { key, lifetime: 'forever' }); assert.equal(r.status, 400); assert.match(r.json.error, /lifetime must be one of/);
  r = await post('/pqc/lifetime', { key: 'nonsense key' , lifetime: 'long' }); assert.equal(r.status, 400); assert.match(r.json.error, /key must be an inventory key/);
  r = await post('/pqc/lifetime', { key: 'tls:CE-9999', lifetime: 'long' }); assert.equal(r.status, 404);
  r = await post('/pqc/lifetime', { key, lifetime: 'very_long', sensitivity: 'high', note: 'treasury traffic (synthetic)', by: 'someone.else' });
  assert.equal(r.status, 200);
  r = await post('/pqc/vendors', { product: 'FortiGate', status: 'maybe' }); assert.equal(r.status, 400); assert.match(r.json.error, /status must be one of/);
  r = await post('/pqc/vendors', { product: '<script>', status: 'supported' }); assert.equal(r.status, 400); assert.match(r.json.error, /product must be a product name/);
  r = await post('/pqc/vendors', { product: 'FortiGate', status: 'supported', reference: 'javascript:alert(1)"' }); assert.equal(r.status, 400); assert.match(r.json.error, /reference must be/);
  r = await post('/pqc/vendors', { product: 'FortiGate', status: 'supported', reference: 'https://docs.example.com/release-notes', note: 'checked the release notes (synthetic)' });
  assert.equal(r.status, 200);
  let v = (await get('/pqc')).json, row = v.rows.find((x) => x.key === key);
  assert.equal(row.lifetime, 'very_long'); assert.equal(row.sensitivity, 'high'); assert.equal(row.vendor_status, 'supported');
  assert.equal(row.priority, Math.min(100, 35 + 25 + 25 + 15 + 10));
  assert.ok(row.points.some((p) => p.name === 'sensitivity: high' && p.points === 10));
  r = await post('/pqc/milestones', { id: 'm9z', done: true }); assert.equal(r.status, 400); assert.match(r.json.error, /id must be one of/);
  r = await post('/pqc/milestones', { id: 'm1a', done: 'yes' }); assert.equal(r.status, 400); assert.match(r.json.error, /done must be true or false/);
  r = await post('/pqc/milestones', { id: 'm1a', done: true, note: 'owner: the PKI lead (synthetic)' }); assert.equal(r.status, 200);
  v = (await get('/pqc')).json;
  assert.equal(v.roadmap[0].milestones_done, 1); assert.equal(v.roadmap[0].milestones[0].by, 'nora.syn');
  const vv = (await get('/pqc', VIEW)).json;
  assert.equal(vv.roadmap[0].milestones[0].by, undefined, 'viewers see no names'); assert.equal(vv.vendors[0].note, undefined);
  assert.throws(() => X.setMilestone({ id: 'm1b', done: true }, { user: 'ai:pqc', role: 'operator' }), /a person/);
  assert.throws(() => X.setVendor({ product: 'FortiGate', status: 'planned' }, { user: 'svc:itam', role: 'operator' }), /a person/);
  assert.equal(audits(e, 'pqc.lifetime').length, 1); assert.equal(audits(e, 'pqc.lifetime')[0].detail.lifetime, 'very_long');
  assert.equal(audits(e, 'pqc.vendor')[0].detail.status, 'supported');
  assert.equal(audits(e, 'pqc.milestone')[0].by, 'nora.syn');
});

test('roadmap: five phases with computed progress and how it was measured', async (t) => {
  const { get } = await setup(t);
  const R = (await get('/pqc')).json.roadmap;
  assert.deepEqual(R.map((p) => p.name), ['Inventory', 'Prioritise', 'Crypto-agility', 'Hybrid deployment', 'PQC certificates and PKI']);
  assert.ok(R[0].progress > 0 && R[0].progress <= 100); assert.match(R[0].how, /asset kinds read/);
  assert.equal(R[1].progress, 0, 'no lifetime reviewed yet');
  assert.match(R[2].how, /TLS 1\.3 on 2 of 2 endpoints read/);
  assert.match(R[3].how, /priority assets/);
  assert.equal(R[4].progress, 0, 'no ML-DSA certificate');
  assert.ok(R.every((p) => p.milestones.length === 2));
});

test('nothing connected: an empty state that says what to connect; sources not read say why', async (t) => {
  const { get } = await setup(t, { endpoints: false, facts: false, azure: false, m365: false, estate: false });
  const v = (await get('/pqc')).json;
  assert.equal(v.rows.length, 0); assert.match(v.empty, /Nothing read yet/);
  assert.equal(v.sources.find((s) => s.kind === 'ssh').read, false); assert.match(v.sources.find((s) => s.kind === 'ssh').why, /SIEM/);
  assert.equal(v.summary.pct.vulnerable, null, 'no percentage from nothing');
});

test('summary for Operations Command / Network Estate: counts only (no host, subject or owner), null when not read, viewer allowed', async (t) => {
  const { get } = await setup(t);
  const r = await get('/certs/pqc/summary', VIEW); assert.equal(r.status, 200, JSON.stringify(r.json));
  const s = r.json;
  assert.equal(s.read, true); assert.ok(s.assets.read > 0 && s.assets.not_read > 0); assert.equal(s.assets.managed, 1);
  assert.ok(s.pct.vulnerable > 0 && s.pct.hybrid > 0); assert.equal(typeof s.high_priority_vulnerable, 'number'); assert.ok(s.long_lifetime_vulnerable >= 1, 'IPsec (long) on classical DH');
  assert.equal(s.tls.graded, 2); assert.equal(s.tls.F, 0); assert.equal(s.tls.legacy_tls, 0);
  assert.equal(s.network.ipsec.classical_only, 2); assert.equal(s.network.ipsec.hybrid, 1);
  assert.deepEqual(s.network.ssh.by_host_key, { rsa: 1, 'ecdsa-nistp256': 1 }); assert.equal(s.network.ssh.hybrid_kex, 1);
  assert.equal(s.roadmap.of, 5); assert.ok(s.roadmap.name);
  // the CISO Dashboard's counts: internet-facing vulnerable assets (exposure not known is not counted), vendor support not recorded
  const full = (await get('/pqc', VIEW)).json, iv = full.rows.filter((x) => x.status === 'vulnerable' && x.internet === true).length;
  assert.ok(iv >= 1, 'the FortiGate IPsec gateway is internet-facing'); assert.equal(s.internet_vulnerable, iv);
  assert.equal(s.vendor_support.products, full.products.length); assert.equal(s.vendor_support.recorded + s.vendor_support.missing, full.products.length);
  const all = JSON.stringify(s);
  for (const name of ['example.com', 'core-sw-syn', 'to-dr-syn', 'web@example.com', 'Synthetic Root CA', '192.0.2']) assert.ok(!all.includes(name), name + ' is not in the summary');
  const e2 = await setup(t, { endpoints: false, facts: false, azure: false, m365: false, estate: false });
  const n = (await e2.get('/certs/pqc/summary', VIEW)).json;
  assert.equal(n.read, false); assert.equal(n.pct, null); assert.equal(n.high_priority_vulnerable, null); assert.match(n.guidance, /Nothing read yet/);
  assert.equal(n.network.ipsec, null); assert.equal(n.internet_vulnerable, null, 'not read: null, never 0');
});
