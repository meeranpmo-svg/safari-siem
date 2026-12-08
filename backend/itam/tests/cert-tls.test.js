// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// TLS checks (engine/cert-tls.js, engine/tls-probe.js, pyengine/tls_rules.py): real handshakes against local node:tls servers with
// a self-signed SYNTHETIC certificate made in the test (explicit min / max versions and ciphers), what this OpenSSL cannot test
// reported as "not testable" (never "refused"), an unreachable endpoint "not read", HSTS, the A-F grade rules with named reasons
// and fix text per device kind, the fleet settings labelled by source, roles (and the refused case), validation errors naming
// the field, the manual four-eyes fix plan verified by the next scan, and the audit records. SYNTHETIC data only.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const tls = require('node:tls');
const https = require('node:https');
const net = require('node:net');
const { execFileSync } = require('node:child_process');
const { startApp } = require('./helpers');
const { registerDuty } = require('../engine/duty');
const { probeEndpoint, capabilities } = require('../engine/tls-probe');

const PY = process.env.PYTHON || 'python3';
const OP = { user: 'nora.syn', role: 'operator' }, OP2 = { user: 'omar.syn', role: 'operator' }, ADM = { user: 'syed', role: 'admin' }, VIEW = { user: 'vera.syn', role: 'viewer' };
const stubRead = async (h) => ({ ok: true, subject: h, issuer: 'Synthetic CA', names: [h], name_ok: true, trusted: false, self_signed: true, not_after: Date.now() + 90 * 86400000, not_after_iso: '2027-03-01', key_type: 'rsa', key_bits: 2048, serial: 'AB' + h.length, fingerprint256: 'FP' });

let CERT = null;
function cert() {
  if (CERT) return CERT;
  try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); } catch (e) { return null; /* no openssl CLI: the handshake tests skip */ }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tls-syn-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-nodes', '-days', '2', '-subj', '/CN=tls-test.example.com', '-keyout', path.join(dir, 'k.pem'), '-out', path.join(dir, 'c.pem')], { stdio: 'ignore' });
  CERT = { key: fs.readFileSync(path.join(dir, 'k.pem')), cert: fs.readFileSync(path.join(dir, 'c.pem')) };
  fs.rmSync(dir, { recursive: true, force: true });
  return CERT;
}
function listen(srv) { return new Promise((ok) => srv.listen(0, '127.0.0.1', () => ok(srv.address().port))); }
async function modernServer(t, hsts) {   // TLS 1.2 + 1.3, ECDHE + AEAD only, its own cipher order, HTTPS with HSTS
  const c = cert();
  const s = https.createServer({ key: c.key, cert: c.cert, minVersion: 'TLSv1.2', maxVersion: 'TLSv1.3', ciphers: 'ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305', honorCipherOrder: true },
    (req, res) => { if (hsts) res.setHeader('Strict-Transport-Security', hsts); res.end('synthetic'); });
  s.on('tlsClientError', () => { /* the probe's refused offers end here on purpose */ });
  const port = await listen(s); t.after(() => s.close()); return port;
}
async function legacyServer(t) {   // TLS 1.0 - 1.2, CBC and static RSA allowed, no TLS 1.3, plain TLS (no HTTP)
  const c = cert();
  const s = tls.createServer({ key: c.key, cert: c.cert, minVersion: 'TLSv1', maxVersion: 'TLSv1.2', ciphers: 'ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA:AES128-SHA:AES256-GCM-SHA384:@SECLEVEL=0' }, (sock) => sock.end());
  s.on('tlsClientError', () => { /* refused offers */ });
  const port = await listen(s); t.after(() => s.close()); return port;
}
async function closedPort() { const s = net.createServer(); const p = await listen(s); await new Promise((ok) => s.close(ok)); return p; }

async function setup(t, o = {}) {
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  registerDuty(e.app.srv, e.app, Object.assign({ noTimer: true, python: PY, readCert: stubRead, tlsSiem: o.siem || (async () => ({ _down: 'the SIEM link is not configured' })) }, o.probe ? { tlsProbe: o.probe } : {}));
  const call = (m, p, b, who) => e.req(m, p, Object.assign(b !== undefined ? { body: b } : {}, who));
  const post = (p, b, who = OP) => call('POST', p, b, who), get = (p, who = OP) => call('GET', p, undefined, who);
  return { e, post, get, T: e.app.addons.certTls };
}
const auditOf = (e, action) => e.app.store.auditTail(2000).filter((a) => a.action === action);

test('real handshakes: a modern server grades A with its matrix; what this OpenSSL cannot offer is "not testable", never refused', async (t) => {
  if (!cert()) { t.skip('openssl CLI not available'); return; }
  const port = await modernServer(t, 'max-age=31536000; includeSubDomains');
  const s = await probeEndpoint('127.0.0.1', port, 'tls-test.example.com', { timeoutMs: 3000, deadlineMs: 60000, budget: { left: 200 }, http: true });
  assert.equal(s.ok, true);
  assert.equal(s.protocols.tls12.state, 'accepted'); assert.equal(s.protocols.tls13.state, 'accepted');
  assert.equal(s.protocols.tls10.state, 'refused'); assert.equal(s.protocols.tls11.state, 'refused');
  assert.equal(s.suites.ecdhe_aead.state, 'accepted'); assert.equal(s.suites.ecdhe_cbc.state, 'refused'); assert.equal(s.suites.static_rsa.state, 'refused');
  const caps = capabilities();
  for (const [k, ok] of Object.entries(caps.protocols)) if (!ok) { assert.equal(s.protocols[k].state, 'not-testable', k + ' cannot be offered here'); assert.match(s.protocols[k].why, /not testable here/); }
  for (const [k, ok] of Object.entries(caps.suites)) if (!ok) assert.equal(s.suites[k].state, 'not-testable', k);
  assert.equal(s.order.state, 'server', 'honorCipherOrder is seen');
  assert.equal(s.hsts.state, 'present'); assert.equal(s.hsts.max_age, 31536000); assert.equal(s.hsts.include_subdomains, true);
  assert.equal(s.cert.key_alg, 'rsa'); assert.equal(s.cert.key_bits, 2048); assert.match(s.cert.sig_alg, /sha256/i);
  assert.ok(['yes', 'no', 'not-testable'].includes(s.hybrid_pq));
  if (!caps.groups.x25519mlkem768) assert.equal(s.groups.x25519mlkem768.state, 'not-testable');
  // graded through the engine (Python): A, the untestable items listed, never a "refused" for them
  const { e, post, get } = await setup(t, { probe: (h, p, sni, o) => probeEndpoint(h, p, sni, Object.assign({}, o, { http: true })) });
  const ep = (await post('/certs/endpoints', { host: '127.0.0.1', port, sni: 'tls-test.example.com', owner: 'web-team@example.com', deploy_target: 'linux-nginx' })).json;
  const sc = await post('/certs/tls/scan', { id: ep.id || ep.endpoint.id });
  assert.equal(sc.status, 200, JSON.stringify(sc.json)); assert.equal(sc.json.status, 'done'); assert.equal(sc.json.read, 1);
  const v = (await get('/certs/tls')).json, row = v.endpoints[0];
  assert.equal(row.state, 'graded'); assert.equal(row.grade, 'A', JSON.stringify(row.reasons));
  assert.equal(row.owner, 'web-team@example.com', 'operators see the owner');
  if (!caps.protocols.ssl3) assert.ok(row.not_tested.some((x) => x.item === 'SSL 3.0'), 'SSL 3.0 listed as not tested');
  assert.ok(row.matrix.protocols.find((x) => x.id === 'tls13').state === 'accepted');
  assert.equal(v.counts.A, 1); assert.equal(v.local.openssl, process.versions.openssl);
  const vv = (await get('/certs/tls', VIEW)).json;
  assert.equal(vv.endpoints[0].owner, undefined, 'viewers see no owner'); assert.equal(vv.counts.A, 1);
  assert.equal(auditOf(e, 'certs.tls.scan').length, 1);
});

test('real handshakes: a legacy server (TLS 1.0, CBC, static RSA, no TLS 1.3) grades C with named reasons and IIS / FortiGate fix text', async (t) => {
  if (!cert()) { t.skip('openssl CLI not available'); return; }
  const port = await legacyServer(t);
  const { post, get } = await setup(t);
  const ep = (await post('/certs/endpoints', { host: '127.0.0.1', port, deploy_target: 'iis' })).json;
  await post('/certs/tls/scan', { id: ep.id || ep.endpoint.id });
  const row = (await get('/certs/tls')).json.endpoints[0], codes = row.reasons.map((r) => r.code);
  assert.equal(row.grade, 'C');
  for (const c of ['tls10', 'tls11', 'static_rsa', 'cbc', 'no_tls13']) assert.ok(codes.includes(c), c + ' named');
  assert.deepEqual(row.capped_by.sort(), ['tls10', 'tls11']);
  assert.match(row.reasons.find((r) => r.code === 'tls10').fix, /SCHANNEL/, 'IIS fix names SCHANNEL');
  assert.equal(row.hsts.state === 'present', false);
  assert.ok(!codes.includes('hsts_missing'), 'HSTS not required on an internal endpoint without the policy');
});

test('an unreachable endpoint is "not read" - never graded, never refused', async (t) => {
  const port = await closedPort();
  const { post, get } = await setup(t);
  await post('/certs/endpoints', { host: '127.0.0.1', port });
  const r = (await post('/certs/tls/scan', {})).json;
  assert.equal(r.failed, 1);
  const row = (await get('/certs/tls')).json.endpoints[0];
  assert.equal(row.state, 'unreachable'); assert.equal(row.grade, null); assert.equal(row.matrix, null); assert.match(row.why, /not read/);
  const s = await probeEndpoint('127.0.0.1', port, '', { timeoutMs: 1000, deadlineMs: 5000, budget: { left: 50 } });
  assert.equal(s.ok, false);
  for (const p of Object.values(s.protocols || {})) assert.notEqual(p.state, 'refused');
});

// ---- the grade rules in Python on synthetic scans
const P = (o) => Object.assign({ ssl3: { state: 'not-testable', why: 'not testable here' }, tls10: { state: 'refused' }, tls11: { state: 'refused' }, tls12: { state: 'accepted', cipher: 'ECDHE-RSA-AES256-GCM-SHA384' }, tls13: { state: 'accepted', cipher: 'TLS_AES_256_GCM_SHA384' } }, o);
const S = (o) => Object.assign({ ecdhe_aead: { state: 'accepted', cipher: 'ECDHE-RSA-AES256-GCM-SHA384' }, ecdhe_cbc: { state: 'refused' }, dhe: { state: 'refused' }, static_rsa: { state: 'refused' }, '3des': { state: 'not-testable', why: 'x' }, rc4: { state: 'not-testable', why: 'x' }, null: { state: 'refused' }, export: { state: 'not-testable', why: 'x' } }, o);
const scan = (o = {}) => Object.assign({ ok: true, at: Date.now(), protocols: P(o.protocols), suites: S(o.suites), groups: { x25519: { state: 'accepted' }, p256: { state: 'accepted' }, p384: { state: 'refused' }, x25519mlkem768: { state: 'accepted' }, p256mlkem768: { state: 'refused' } },
  order: { state: 'server' }, hybrid_pq: 'yes', ocsp_stapled: true, cert: Object.assign({ key_alg: 'rsa', key_bits: 2048, sig_alg: 'sha256WithRSAEncryption' }, o.cert || {}), hsts: o.hsts || { state: 'present', max_age: 31536000 } }, o.top || {});

test('grade rules (Python): F / C / B caps with named reasons, HSTS on public endpoints, exclusions shown not counted, fix per device kind', async (t) => {
  const { e } = await setup(t);
  const py = e.app.addons.certs.py;
  const eps = [['CE-0001', 'fortigate', true], ['CE-0002', 'linux-nginx', false], ['CE-0003', 'linux-apache', true], ['CE-0004', 'h3c', false], ['CE-0005', 'iis', true], ['CE-0006', 'paloalto', false], ['CE-0007', 'linux-nginx', true]]
    .map(([id, dt, pub]) => ({ id, label: id.toLowerCase() + '.example.com:443', host: id.toLowerCase() + '.example.com', port: 443, deploy_target: dt, public: pub }));
  const scans = {
    'CE-0001': scan({ suites: { rc4: { state: 'accepted', cipher: 'RC4-SHA' } } }),
    'CE-0002': scan({ cert: { sig_alg: 'sha1WithRSAEncryption' } }),
    'CE-0003': scan({ hsts: { state: 'absent', status: 200 } }),
    'CE-0004': scan({ protocols: { tls13: { state: 'refused' } }, suites: { dhe: { state: 'accepted', cipher: 'DHE-RSA-AES128-GCM-SHA256' } } }),
    'CE-0005': scan({ cert: { key_bits: 1024 } }),
    'CE-0006': scan({ protocols: { tls12: { state: 'refused' }, tls13: { state: 'refused' }, tls10: { state: 'accepted', cipher: 'AES128-SHA' } } }),
    'CE-0007': scan({ hsts: { state: 'present', max_age: 600 }, order: { state: 'client' }, top: { ocsp_stapled: false, order: { state: 'client', why: 'client order' } } }),
  };
  const r = await py.call('tls.grade', { endpoints: eps, scans, policy: { exclusions: [{ endpoint_id: 'CE-0005', checks: ['weak_rsa'], reason: 'appliance replaced next month (synthetic)', by: 'syed', at: '2026-12-01' }] }, fleet: {} });
  const g = Object.fromEntries(r.endpoints.map((x) => [x.id, x]));
  assert.equal(g['CE-0001'].grade, 'F'); assert.match(g['CE-0001'].reasons[0].fix, /strong-crypto|ssl-min/i, 'FortiGate fix text');
  assert.equal(g['CE-0002'].grade, 'C'); assert.ok(g['CE-0002'].capped_by.includes('sha1_sig'));
  assert.equal(g['CE-0003'].grade, 'B'); assert.ok(g['CE-0003'].capped_by.includes('hsts_missing')); assert.match(g['CE-0003'].reasons.find((x) => x.code === 'hsts_missing').fix, /Header always set Strict-Transport-Security/i, 'Apache fix');
  assert.equal(g['CE-0004'].grade, 'B'); assert.deepEqual(g['CE-0004'].capped_by.sort(), ['dhe', 'no_tls13']);
  assert.equal(g['CE-0005'].grade, 'A', 'the excluded check does not cap the grade'); assert.equal(g['CE-0005'].reasons.find((x) => x.code === 'weak_rsa').excluded, true);
  assert.equal(g['CE-0006'].grade, 'F'); assert.ok(g['CE-0006'].capped_by.includes('no_modern'));
  assert.equal(g['CE-0007'].grade, 'B'); assert.ok(g['CE-0007'].capped_by.includes('hsts_short'));
  assert.ok(g['CE-0007'].reasons.some((x) => x.code === 'client_order' && x.cap === null), 'client order is information, not a cap');
  assert.ok(g['CE-0007'].reasons.some((x) => x.code === 'no_stapling'));
  for (const x of Object.values(g)) assert.ok(x.not_tested.some((n) => n.item === 'SSL 3.0'), 'not testable listed on ' + x.id);
  // HSTS not required on internal endpoints unless the policy says so
  const r2 = await py.call('tls.grade', { endpoints: [Object.assign({}, eps[2], { public: false })], scans: { 'CE-0003': scans['CE-0003'] }, policy: {}, fleet: {} });
  assert.equal(r2.endpoints[0].grade, 'A');
  const r3 = await py.call('tls.grade', { endpoints: [Object.assign({}, eps[2], { public: false })], scans: { 'CE-0003': scans['CE-0003'] }, policy: { hsts_internal: true }, fleet: {} });
  assert.equal(r3.endpoints[0].grade, 'B');
});

test('fleet settings are labelled by source; a SIEM that does not answer is "not read" with the reason', async (t) => {
  const facts = { fortigate: { read: true, at: '2026-12-01T00:00:00Z', devices: [{ id: 'FGT-SYN-1', name: 'fgt-edge-syn', ip: '192.0.2.10', global: { 'admin-https-ssl-versions': 'tlsv1-1 tlsv1-2 tlsv1-3', 'strong-crypto': 'disable' }, sslvpn: { status: 'enable', 'ssl-min-proto-ver': 'tls1-1' }, phase1: [], phase2: [], unread: {} }] }, ssh: { read: true, devices: [] } };
  const { get } = await setup(t, { siem: async (p) => (p === '/netops/crypto-facts' ? facts : { _down: 'x' }) });
  const v = (await get('/certs/tls')).json;
  const fr = v.fleet.filter((x) => x.device === 'fgt-edge-syn');
  assert.ok(fr.length >= 3);
  assert.ok(fr.every((x) => /FortiGate configuration \(SIEM/.test(x.source)));
  assert.equal(fr.find((x) => x.setting === 'strong-crypto').ok, false);
  assert.equal(fr.find((x) => x.setting === 'admin-https-ssl-versions').ok, false);
  assert.ok(v.sources.find((s) => s.id === 'fortigate').read);
  const w = await setup(t);
  const v2 = (await w.get('/certs/tls')).json;
  const s = v2.sources.find((x) => x.id === 'fortigate');
  assert.equal(s.read, false); assert.match(s.why, /SIEM link is not configured/);
  assert.match(v2.empty, /No certificate endpoint yet/);
});

test('roles and validation: viewers read, operators scan and propose, admins set the policy; 400s name the field; audited', async (t) => {
  const { e, post, get } = await setup(t, { probe: async () => scan() });
  await post('/certs/endpoints', { host: 'web1.example.com', port: 443 });
  assert.equal((await get('/certs/tls', VIEW)).status, 200);
  assert.equal((await post('/certs/tls/scan', {}, VIEW)).status, 403);
  assert.equal((await post('/certs/tls/policy', { hsts_internal: true }, OP)).status, 403, 'operators may not set the policy');
  let r = await post('/certs/tls/scan', { id: 'bogus' });
  assert.equal(r.status, 400); assert.match(r.json.error, /id must be a certificate endpoint id/);
  r = await post('/certs/tls/policy', { every_hours: 2 }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /every_hours must be at least 6/);
  r = await post('/certs/tls/policy', { hsts_internal: 'yes' }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /hsts_internal must be true or false/);
  r = await post('/certs/tls/policy', { exclusions: [{ endpoint_id: 'CE-0001' }] }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /exclusions\[0\]\.reason is required/);
  r = await post('/certs/tls/policy', { exclusions: [{ endpoint_id: 'CE-0001', checks: ['made_up'], reason: 'synthetic reason' }] }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /exclusions\[0\]\.checks\[0\] must be one of/);
  r = await post('/certs/tls/policy', { exclusions: [{ endpoint_id: 'CE-0999', reason: 'synthetic reason' }] }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /exclusions\[0\]\.endpoint_id: no certificate endpoint/);
  r = await post('/certs/tls/policy', { hsts_internal: true, every_hours: 12, exclusions: [{ endpoint_id: 'CE-0001', checks: ['no_stapling'], reason: 'no OCSP responder internally (synthetic)' }], role: 'admin' }, ADM);
  assert.equal(r.status, 200); assert.equal(r.json.hsts_internal, true); assert.equal(r.json.role, undefined, 'undeclared fields are dropped');
  const a = auditOf(e, 'certs.tls.policy');
  assert.equal(a.length, 1); assert.equal(a[0].by, 'syed'); assert.equal(a[0].detail.exclusions[0].reason, 'no OCSP responder internally (synthetic)');
  assert.equal((await post('/certs/tls/scan', {})).json.status, 'done');
  assert.equal(auditOf(e, 'certs.tls.scan')[0].by, 'nora.syn');
});

test('manual four-eyes fix plan: proposed for a failed check only, approved by another person (never the proposer or an AI), done, verified by the next scan', async (t) => {
  let current = scan({ protocols: { tls10: { state: 'accepted', cipher: 'ECDHE-RSA-AES128-SHA' } } });
  const { e, post, get, T } = await setup(t, { probe: async () => current });
  await post('/certs/endpoints', { host: 'fw1.example.com', port: 443, deploy_target: 'fortigate', owner: 'net@example.com' });
  await post('/certs/tls/scan', {});
  assert.equal((await get('/certs/tls')).json.endpoints[0].grade, 'C');
  let r = await post('/certs/tls/plans', { endpoint_id: 'CE-0001', code: 'rc4', reason: 'synthetic: remove legacy suites' });
  assert.equal(r.status, 409); assert.match(r.json.error, /does not fail "rc4"/);
  r = await post('/certs/tls/plans', { endpoint_id: 'CE-0001', code: 'nope', reason: 'synthetic reason here' });
  assert.equal(r.status, 400); assert.match(r.json.error, /code must be one of/);
  r = await post('/certs/tls/plans', { endpoint_id: 'CE-0001', code: 'tls10', reason: 'synthetic: disable TLS 1.0 on the admin GUI' }, VIEW);
  assert.equal(r.status, 403);
  r = await post('/certs/tls/plans', { endpoint_id: 'CE-0001', code: 'tls10', reason: 'synthetic: disable TLS 1.0 on the admin GUI', window: 'Sat 22:00' });
  assert.equal(r.status, 200); const id = r.json.id; assert.match(id, /^TP-\d{4}$/);
  assert.match(r.json.steps[0], /admin-https-ssl-versions|ssl-min/, 'FortiGate steps');
  assert.equal((await post('/certs/tls/plans', { endpoint_id: 'CE-0001', code: 'tls10', reason: 'synthetic: again and again' }, OP2)).status, 409, 'one open plan per check');
  await assert.rejects(T.proposePlan({ endpoint_id: 'CE-0001', code: 'no_tls13', reason: 'an AI proposing on its own' }, { user: 'ai:pqc', role: 'operator' }), /a person proposes/);
  r = await post('/certs/tls/plans/' + id + '/decide', { decision: 'approved' }); assert.equal(r.status, 403); assert.match(r.json.error, /four-eyes/);
  assert.throws(() => T.decidePlan(id, { decision: 'approved' }, { user: 'svc:itam', role: 'admin' }), /service \/ AI identity/);
  r = await post('/certs/tls/plans/' + id + '/decide', { decision: 'rejected' }, OP2); assert.equal(r.status, 400); assert.match(r.json.error, /comment/);
  r = await post('/certs/tls/plans/bad/decide', { decision: 'approved' }, OP2); assert.equal(r.status, 400); assert.match(r.json.error, /id must be a TLS fix plan id/);
  r = await post('/certs/tls/plans/' + id + '/done', { note: 'done early' }); assert.equal(r.status, 409, 'not approved yet');
  r = await post('/certs/tls/plans/' + id + '/decide', { decision: 'approved', comment: 'ok in the window' }, OP2); assert.equal(r.status, 200); assert.equal(r.json.status, 'approved');
  r = await post('/certs/tls/plans/' + id + '/done', { note: 'set admin-https-ssl-versions tlsv1-2 tlsv1-3 (synthetic)' }); assert.equal(r.json.status, 'done');
  // the next scan still sees TLS 1.0: not verified
  await post('/certs/tls/scan', {});
  let p = e.app.store.collection('cert_tls_plans').get(id); assert.equal(p.status, 'done'); assert.equal(p.last_check.ok, false);
  // the device is fixed, but the scan could not read TLS 1.0: still not verified (unread is not refused)
  current = scan({ protocols: { tls10: { state: 'not-read', why: 'timeout' } } });
  await post('/certs/tls/scan', {});
  p = e.app.store.collection('cert_tls_plans').get(id); assert.equal(p.status, 'done'); assert.match(p.last_check.why, /not-read/);
  current = scan();
  await post('/certs/tls/scan', {});
  p = e.app.store.collection('cert_tls_plans').get(id); assert.equal(p.status, 'verified');
  const acts = e.app.store.auditTail(2000).slice().reverse().filter((a) => /^certs\.tls\.plan\./.test(a.action)).map((a) => a.action);
  assert.deepEqual(acts, ['certs.tls.plan.propose', 'certs.tls.plan.approve', 'certs.tls.plan.done', 'certs.tls.plan.verified']);
  const vv = (await get('/certs/tls', VIEW)).json.plans[0];
  assert.equal(vv.proposed_by, undefined, 'viewers do not see who proposed'); assert.equal(vv.status, 'verified');
});

test('bounds: the handshake budget and per-endpoint deadline reach the probe; a scan while one runs is refused; the loop is off with noTimer', async (t) => {
  const seen = []; let release; const gate = new Promise((ok) => { release = ok; });
  const { post, T } = await setup(t, { probe: async (h, p, sni, o) => { seen.push(o); await gate; return scan(); } });
  await post('/certs/endpoints', { host: 'a.example.com', port: 443 }); await post('/certs/endpoints', { host: 'b.example.com', port: 443 });
  const first = T.startScan('', OP);
  await assert.rejects(Promise.resolve().then(() => T.startScan('', OP)), /a TLS scan is running/);
  release(); await first;
  assert.equal(seen.length, 2); assert.equal(seen[0].budget, seen[1].budget, 'one shared budget for the run');
  assert.equal(seen[0].timeoutMs, 5000); assert.equal(seen[0].deadlineMs, 90000); assert.equal(seen[0].budget.left, 6000);
  T.start(); T.stop();   // noTimer: start() schedules nothing
});
