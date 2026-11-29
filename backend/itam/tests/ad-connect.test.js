// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Connect Active Directory (engine/ad-connect.js) against an in-process fake AD over LDAPS with SYNTHETIC people and a throw-away CA:
// domain controllers found in DNS (stubbed resolver), the DNS failure explained; the certificate presented and the root CA in its chain
// with fingerprints, a chain without its root explained, LDAPS off explained; sign-in with user@domain, wrong password / wrong CA /
// a privileged account refused with the reason; save -> the directory connection holds the CA, the account's DN, the base DN, and the
// user import (Directory users) reads through it; the automatic re-read; roles (operator / AI refused), validation, audit (no password).
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp } = require('./helpers');
const { registerDuty } = require('../engine/duty');
const { makeCA, makeServerCert, makeSelfSigned } = require('./helpers/x509');
const { startFakeLdap, makeDirectory, deadPort } = require('./helpers/fake-ldap');

const BASE = 'DC=corp-hq,DC=com', SVC = 'CN=svc-read-syn,OU=Service,' + BASE, PW = 'Synthetic-Read-Pass-3', ADMPW = 'Synthetic-Admin-Pass-9';
const ADM = { user: 'syed', role: 'admin' }, OP = { user: 'nora.syn', role: 'operator' }, BOT = { user: 'ai:desk', role: 'admin' };
let T = Date.parse('2026-11-12T08:00:00Z');

async function setup(t, { chain = true, dns, ipSan = true, dnsAt, probe, peer, tlsProbe, selfSigned } = {}) {
  const ca = makeCA('Synthetic Corp Root CA'), leaf = selfSigned ? makeSelfSigned({ cn: selfSigned, dns: [selfSigned] }) : makeServerCert(ca, { cn: ('dc01.' + 'corp-hq.com'), dns: [('dc01.' + 'corp-hq.com')], ip: ipSan ? ['127.0.0.1'] : [] });
  const dir = makeDirectory();
  dir.add(BASE, { objectClass: ['domain'] }); dir.add('OU=Service,' + BASE, { objectClass: ['organizationalUnit'] }); dir.add('OU=Staff,' + BASE, { objectClass: ['organizationalUnit'] });
  dir.add('CN=Domain Admins,OU=Service,' + BASE, { objectClass: ['top', 'group'], cn: 'Domain Admins', sAMAccountName: 'Domain Admins' });
  dir.add(SVC, { objectClass: ['top', 'person', 'organizationalPerson', 'user'], cn: 'svc-read-syn', sAMAccountName: 'svc-read-syn', userPrincipalName: ('svc-read-syn@' + 'corp-hq.com'), userAccountControl: '512' });
  dir.add('CN=Admin Syn,OU=Service,' + BASE, { objectClass: ['top', 'person', 'organizationalPerson', 'user'], cn: 'Admin Syn', sAMAccountName: 'admin.syn', userPrincipalName: ('admin.syn@' + 'corp-hq.com'), userAccountControl: '512' });
  dir.addMember('CN=Domain Admins,OU=Service,' + BASE, 'CN=Admin Syn,OU=Service,' + BASE);
  const P = (cn, sam, uac) => dir.add('CN=' + cn + ',OU=Staff,' + BASE, { objectClass: ['top', 'person', 'organizationalPerson', 'user'], objectCategory: 'person', cn, sAMAccountName: sam, userPrincipalName: sam + ('@' + 'corp-hq.com'), displayName: cn, userAccountControl: uac || '512' });
  P('Alia Synthetic', 'alia.syn'); P('Badr Synthetic', 'badr.syn'); P('Coral Synthetic', 'coral.syn', '514');
  const ldap = await startFakeLdap({ key: leaf.key, cert: chain && !selfSigned ? leaf.cert + ca.cert : leaf.cert, dir, passwords: { [SVC]: PW, ['CN=Admin Syn,OU=Service,' + BASE]: ADMPW } });
  t.after(() => ldap.close());
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  registerDuty(e.app.srv, e.app, { noTimer: true, now: () => T, python: process.env.PYTHON || 'python3', adConnectProbe: probe || (async () => 'open'), adConnectDnsAt: dnsAt || (() => ({ resolveSrv: async () => { throw Object.assign(new Error('nf'), { code: 'ENOTFOUND' }); }, reverse: async () => [], resolve4: async () => [] })), adConnectPeer: peer || (async () => []), adConnectTlsProbe: tlsProbe, adConnectDns: dns || { resolveSrv: async () => [{ name: ('dc02.' + 'corp-hq.com' + '.'), port: 389, priority: 10, weight: 50 }, { name: ('dc01.' + 'corp-hq.com' + '.'), port: 389, priority: 0, weight: 100 }] } });
  const call = (m, p, b, who) => e.req(m, p, Object.assign(b !== undefined ? { body: b } : {}, who || ADM));
  const server = '127.0.0.1:' + ldap.port, dc = { name: ('dc01.' + 'corp-hq.com'), ip: '127.0.0.1', port: ldap.port };
  return { e, ca, leaf, dir, ldap, call, server, dc, audits: (a) => e.app.store.auditTail(300).filter((x) => x.action === a) };
}

test('discover: domain controllers from DNS in priority order; a DNS failure says what to fix; roles and validation', async (t) => {
  const s = await setup(t, { tlsProbe: async () => 'ok' });
  assert.equal((await s.call('POST', '/ad-connect/discover', { domain: 'corp-hq.com' }, OP)).status, 403);
  assert.equal((await s.call('POST', '/ad-connect/discover', { domain: 'corp-hq.com' }, BOT)).status, 403, 'an AI identity does not connect the directory');
  let r = await s.call('POST', '/ad-connect/discover', { domain: 'not a domain' }); assert.equal(r.status, 400); assert.match(r.json.error, /not a domain name, a domain controller name or an IP address/);
  r = await s.call('POST', '/ad-connect/discover', {}); assert.equal(r.status, 400); assert.match(r.json.error, /^domain: type the domain name/);
  r = await s.call('POST', '/ad-connect/discover', { domain: 'corp-hq.com', hints: 'dc01' }); assert.equal(r.status, 400); assert.match(r.json.error, /hints must be a list/);
  r = await s.call('POST', '/ad-connect/discover', { domain: 'CORP-HQ.com' }); assert.equal(r.status, 200, r.raw);
  assert.deepEqual(r.json.servers.map((x) => x.url), [('ldaps://dc01.' + 'corp-hq.com' + ':636'), ('ldaps://dc02.' + 'corp-hq.com' + ':636')]); assert.equal(r.json.base_dn, BASE);
  assert.equal(s.audits('ad_connect.discover').pop().detail.found, 2);
  const f = await setup(t, { tlsProbe: async () => 'ok', dns: { resolveSrv: async () => { throw Object.assign(new Error('queryA EAI_AGAIN'), { code: 'EAI_AGAIN' }); } } });
  r = await f.call('POST', '/ad-connect/discover', { domain: 'corp-hq.com' }); assert.equal(r.json.servers.length, 0); assert.match(r.json.why, /no domain controller records for corp-hq\.com.*type a domain controller's IP address too/);
});

test('discover from what the administrator knows: an IP address (named by its LDAPS certificate), the DC asked as the DNS server; LDAPS state; /etc/hosts lines; a DC name', async (t) => {
  // the platform's DNS knows nothing of corp-hq.com; the domain controller 10.0.1.10 is a DNS server that does (SYNTHETIC zone)
  const nf = () => Object.assign(new Error('queryA ENOTFOUND'), { code: 'ENOTFOUND' }), asked = [];
  const platform = { resolveSrv: async () => { throw nf(); }, reverse: async () => { throw nf(); }, resolve4: async () => { throw nf(); } };
  const dcDns = (ip) => ({ resolveSrv: async (q) => { asked.push(ip + ' ' + q); if (ip === '10.0.1.10' && q === '_ldap._tcp.dc._msdcs.corp-hq.com') return [{ name: 'dc01.corp-hq.com.', port: 389, priority: 0, weight: 100 }, { name: 'dc02.corp-hq.com.', port: 389, priority: 0, weight: 50 }]; throw nf(); },
    reverse: async () => { throw nf(); }, resolve4: async (h) => ({ 'dc01.corp-hq.com': ['10.0.1.10'], 'dc02.corp-hq.com': ['10.0.1.11'] })[h] || [] });
  const s = await setup(t, { tlsProbe: async () => 'ok', dns: platform, dnsAt: dcDns, peer: async (ip) => (ip === '10.0.1.10' ? ['dc01.corp-hq.com'] : []), probe: async (h) => (h === '10.0.1.11' ? 'refused' : 'open') });
  let r = await s.call('POST', '/ad-connect/discover', { domain: '10.0.1.10' }); assert.equal(r.status, 200, r.raw);
  assert.equal(r.json.domain, 'corp-hq.com'); assert.equal(r.json.base_dn, BASE); assert.equal(r.json.via_dc, '10.0.1.10');
  assert.deepEqual(r.json.servers.map((x) => [x.host, x.ip, x.ldaps]), [['dc01.corp-hq.com', '10.0.1.10', 'open'], ['dc02.corp-hq.com', '10.0.1.11', 'refused']], 'LDAPS answering first; each with the IP to dial');
  assert.ok(r.json.servers.every((x) => x.resolvable === false));
  assert.ok(r.json.steps.some((x) => x.ok && /certificate/.test(x.text)) && r.json.steps.some((x) => !x.ok && /platform's DNS/.test(x.text)));
  assert.deepEqual(r.json.fix.hosts, ['10.0.1.10 dc01.corp-hq.com dc01', '10.0.1.11 dc02.corp-hq.com dc02']); assert.match(r.json.fix.text, /DNS server/);
  assert.equal(s.audits('ad_connect.discover').pop().detail.via, 'dc-dns');
  // the user's screen: the domain field holds one DC's IP, the other DC's IP typed below
  r = await s.call('POST', '/ad-connect/discover', { domain: '10.0.1.11', hints: ['10.0.1.10'] }); assert.equal(r.json.domain, 'corp-hq.com'); assert.equal(r.json.servers.length, 2);
  // a domain controller's name: its parent is the domain
  r = await s.call('POST', '/ad-connect/discover', { domain: 'dc01.corp-hq.com', hints: ['10.0.1.10'] }); assert.equal(r.json.domain, 'corp-hq.com');
  // nothing answers: the typed address is offered, named from its certificate, with the reason
  const n = await setup(t, { tlsProbe: async () => 'ok', dns: platform, dnsAt: () => ({ resolveSrv: async () => { throw nf(); }, reverse: async () => { throw nf(); } }), peer: async () => ['dc09.corp-hq.com'], probe: async () => 'timeout' });
  r = await n.call('POST', '/ad-connect/discover', { domain: '10.0.1.99' }); assert.equal(r.json.domain, '');
  assert.deepEqual(r.json.servers.map((x) => [x.host, x.ip, x.ldaps, x.typed]), [['dc09.corp-hq.com', '10.0.1.99', 'timeout', true]]); assert.match(r.json.why, /only the address/);
  r = await n.call('POST', '/ad-connect/discover', { domain: '10.0.1.10' }, OP); assert.equal(r.status, 403);
});

test('a domain controller that does not answer on LDAPS: LDAP, Kerberos and DNS are tried too, to say why and what to do', async (t) => {
  const nf = () => Object.assign(new Error('nf'), { code: 'ENOTFOUND' });
  // SYNTHETIC: each address behaves differently - port -> state
  const NET = { '10.9.0.1': { 636: 'open' }, '10.9.0.2': { 636: 'timeout', 389: 'open', 88: 'open', 53: 'open' }, '10.9.0.3': { 636: 'timeout', 389: 'timeout', 88: 'timeout', 53: 'open' },
    '10.9.0.4': { 636: 'refused', 389: 'refused', 88: 'refused', 53: 'refused' }, '10.9.0.5': { 636: 'timeout', 389: 'refused', 88: 'refused', 53: 'timeout' }, '10.9.0.6': { 636: 'timeout', 389: 'timeout', 88: 'timeout', 53: 'timeout' },
    '10.9.0.7': { 636: 'unreachable', 389: 'unreachable', 88: 'unreachable', 53: 'unreachable' } };
  const tried = [];
  const s = await setup(t, { tlsProbe: async () => 'ok', dns: { resolveSrv: async () => { throw nf(); }, reverse: async () => { throw nf(); } }, dnsAt: () => ({ resolveSrv: async () => { throw nf(); }, reverse: async () => { throw nf(); } }),
    peer: async () => [], probe: async (h, p) => { tried.push(h + ':' + p); return (NET[h] || {})[p] || 'timeout'; } });
  const r = await s.call('POST', '/ad-connect/discover', { domain: '10.9.0.1', hints: ['10.9.0.2', '10.9.0.3', '10.9.0.4', '10.9.0.5', '10.9.0.6', '10.9.0.7'] }); assert.equal(r.status, 200, r.raw);
  const by = Object.fromEntries(r.json.servers.map((x) => [x.address, x]));
  assert.equal(r.json.servers.length, 4, 'four typed addresses at most'); assert.equal(r.json.servers[0].address, '10.9.0.1', 'the one answering first');
  assert.equal(by['10.9.0.1'].diag, undefined, 'LDAPS answers: nothing to diagnose'); assert.ok(!tried.includes('10.9.0.1:389'), 'and no other port tried');
  assert.equal(by['10.9.0.2'].diag.code, 'only_636_blocked'); assert.match(by['10.9.0.2'].diag.fix, /Enable-NetFirewallRule -DisplayName "Active Directory Domain Controller - Secure LDAP \(TCP-In\)"/);
  assert.deepEqual(by['10.9.0.2'].ports, { 636: 'timeout', 389: 'open', 88: 'open', 53: 'open' });
  assert.equal(by['10.9.0.3'].diag.code, 'ldap_blocked'); assert.match(by['10.9.0.3'].diag.text, /DNS \(53\).*not a domain controller/);
  assert.equal(by['10.9.0.4'].diag.code, 'ldaps_off'); assert.match(by['10.9.0.4'].diag.fix, /certificate/);
  assert.ok(r.json.steps.some((x) => !x.ok && /10\.9\.0\.2: answers on LDAP \(389\)/.test(x.text)), 'the reason in the steps');
  const r2 = await s.call('POST', '/ad-connect/discover', { domain: '10.9.0.5', hints: ['10.9.0.6', '10.9.0.7'] }), b2 = Object.fromEntries(r2.json.servers.map((x) => [x.address, x.diag.code]));
  assert.deepEqual(b2, { '10.9.0.5': 'not_dc', '10.9.0.6': 'silent', '10.9.0.7': 'no_route' });
  assert.match(r2.json.servers.find((x) => x.address === '10.9.0.6').diag.fix, /allow TCP 53, 88, 389 and 636/);
});

test('port 636 open but the TLS handshake cut (ECONNRESET): no certificate LDAPS can use, or only TLS 1.0 / 1.1 - said, with the fix', async (t) => {
  // a real local listener that accepts on the port and cuts the connection at the client hello, as a DC without an LDAPS certificate does
  const net = require('node:net'), cut = net.createServer((k) => { k.once('data', () => k.resetAndDestroy ? k.resetAndDestroy() : k.destroy()); });
  await new Promise((r) => cut.listen(0, '127.0.0.1', r)); t.after(() => cut.close());
  const s = await setup(t);
  let r = await s.call('POST', '/ad-connect/certificate', { server: 'dc01.corp-hq.com:' + cut.address().port, ip: '127.0.0.1' }); assert.equal(r.status, 424, r.raw);
  assert.match(r.json.error, /closes it at the TLS handshake, whatever TLS version or crypto is offered - the domain controller has no certificate LDAPS can use/); assert.match(r.json.error, /certlm\.msc.*issued to dc01\.corp-hq\.com.*Schannel event 36886/);
  assert.doesNotMatch(r.json.error, /ECONNRESET/, 'not the raw error');
  // discovery: the handshake decides - one DC without a certificate, one with only old TLS, one fine
  const nf = () => Object.assign(new Error('nf'), { code: 'ENOTFOUND' });
  const d = await setup(t, { probe: async () => 'open', peer: async () => [], dns: { resolveSrv: async () => { throw nf(); }, reverse: async () => { throw nf(); } }, dnsAt: () => ({ resolveSrv: async () => { throw nf(); }, reverse: async () => { throw nf(); } }),
    tlsProbe: async (h) => ({ '10.8.0.1': 'reset', '10.8.0.2': 'legacy' })[h] || 'ok' });
  r = await d.call('POST', '/ad-connect/discover', { domain: '10.8.0.1', hints: ['10.8.0.2', '10.8.0.3'] }); assert.equal(r.status, 200, r.raw);
  const by = Object.fromEntries(r.json.servers.map((x) => [x.address, x]));
  assert.equal(r.json.servers[0].address, '10.8.0.3', 'the one with working LDAPS first'); assert.equal(by['10.8.0.3'].diag, undefined);
  assert.equal(by['10.8.0.1'].ldaps, 'tls_reset'); assert.equal(by['10.8.0.1'].diag.code, 'no_cert');
  assert.equal(by['10.8.0.2'].ldaps, 'old_tls'); assert.equal(by['10.8.0.2'].diag.code, 'old_tls'); assert.match(by['10.8.0.2'].diag.fix, /SCHANNEL\\Protocols\\TLS 1\.2\\Server/);
  assert.match(r.json.why, /^$|.*/); assert.ok(r.json.steps.some((x) => !x.ok && /10\.8\.0\.1: accepts the connection/.test(x.text)));
});

test('a handshake refused at TLS 1.2: one thing changed at a time says which - SHA-1 handshake signature only, TLS 1.1 only; a good DC reads normally', async (t) => {
  // real local TLS servers behaving like old domain controllers (SYNTHETIC certificates)
  const tlsM = require('node:tls'), ca = makeCA('Synthetic Old Root CA'), leaf = makeServerCert(ca, { cn: 'dc01.corp-hq.com', dns: ['dc01.corp-hq.com'] });
  const serve = async (o) => { const v = tlsM.createServer(Object.assign({ key: leaf.key, cert: leaf.cert + ca.cert }, o), (k) => k.end()); v.on('tlsClientError', () => { /* the refused handshakes are the point */ });
    await new Promise((r) => v.listen(0, '127.0.0.1', r)); t.after(() => v.close()); return v.address().port; };
  const s = await setup(t), cert = (port) => s.call('POST', '/ad-connect/certificate', { server: 'dc01.corp-hq.com:' + port, ip: '127.0.0.1' });
  let r = await cert(await serve({ sigalgs: 'RSA+SHA1', ciphers: 'ALL:@SECLEVEL=0' })); assert.equal(r.status, 424, r.raw);
  assert.match(r.json.error, /TLS 1\.2 works, but .*signs the TLS handshake with SHA-1 only/); assert.match(r.json.error, /Key Storage Provider/); assert.match(r.json.error, /TLSv1\.2/);
  assert.doesNotMatch(r.json.error, /speaks only/, 'not mistaken for old TLS');
  r = await cert(await serve({ minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'ALL:@SECLEVEL=0' })); assert.equal(r.status, 424, r.raw);
  assert.match(r.json.error, /speaks only TLSv1\.1 on LDAPS/); assert.match(r.json.error, /SCHANNEL\\Protocols\\TLS 1\.2\\Server/);
  r = await cert(await serve({})); assert.equal(r.status, 200, r.raw); assert.equal(r.json.root.fingerprint256, new (require('node:crypto').X509Certificate)(ca.cert).fingerprint256);
  assert.ok(s.audits('ad_connect.certificate').length >= 1);
});

test('a DC that prefers DHE with a 1024-bit group ("dh key too small"): the platform does not offer DHE, so ECDHE is used; a DHE-only DC is explained with the fix', async (t) => {
  // real local TLS servers (SYNTHETIC certificates) with the 1024-bit Oakley group 2 (RFC 2409) as the DH parameters
  const tlsM = require('node:tls'), crypto = require('node:crypto'), ca = makeCA('Synthetic DHE Root CA'), leaf = makeServerCert(ca, { cn: 'dc01.corp-hq.com', dns: ['dc01.corp-hq.com'] });
  const len = (n) => (n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 255]));
  const int = (b) => { if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]); return Buffer.concat([Buffer.from([2]), len(b.length), b]); };
  const g2 = crypto.getDiffieHellman('modp2'), body = Buffer.concat([int(g2.getPrime()), int(Buffer.from([2]))]);
  const dhparam = '-----BEGIN DH PARAMETERS-----\n' + Buffer.concat([Buffer.from([0x30]), len(body.length), body]).toString('base64').replace(/(.{64})/g, '$1\n').trim() + '\n-----END DH PARAMETERS-----\n';
  const serve = async (ciphers) => { const v = tlsM.createServer({ key: leaf.key, cert: leaf.cert + ca.cert, dhparam, ciphers: ciphers + ':@SECLEVEL=0', honorCipherOrder: true, maxVersion: 'TLSv1.2' }, (k) => k.end());
    v.on('tlsClientError', () => { /* the refused handshakes are the point */ }); await new Promise((r) => v.listen(0, '127.0.0.1', r)); t.after(() => v.close()); return v.address().port; };
  const s = await setup(t), cert = (port) => s.call('POST', '/ad-connect/certificate', { server: 'dc01.corp-hq.com:' + port, ip: '127.0.0.1' });
  // the DCs on the screenshot: DHE first (1024-bit group), ECDHE also on - read normally, over ECDHE
  let r = await cert(await serve('DHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384')); assert.equal(r.status, 200, r.raw);
  assert.equal(r.json.root.fingerprint256, new crypto.X509Certificate(ca.cert).fingerprint256);
  // the LDAP client offers no DHE either (sign-in and import go through it)
  assert.ok(/:!kDHE$/.test(require('../engine/discovery/ldap-client').CIPHERS));
  // a DC offering only DHE: named, with the size of its group and the fix - not the raw OpenSSL text
  r = await cert(await serve('DHE-RSA-AES256-GCM-SHA384')); assert.equal(r.status, 424, r.raw);
  assert.match(r.json.error, /only with a Diffie-Hellman \(DHE\) key exchange using a 1024-bit group/); assert.match(r.json.error, /Enable-TlsCipherSuite -Name TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384/);
  assert.match(r.json.error, /KeyExchangeAlgorithms\\Diffie-Hellman: ServerMinKeyBitLength = 0x800/); assert.doesNotMatch(r.json.error, /routines|statem/, 'no raw OpenSSL text');
});

test('a domain controller certificate with no subject (only a DNS name in the SAN): read, named from the SAN - not a 500 (seen on hqpadcmsfp1)', async (t) => {
  // some Node versions give undefined, others '', for an empty subject / issuer: the undefined case is made here so it is tested everywhere
  const crypto = require('node:crypto'), P = crypto.X509Certificate.prototype, dS = Object.getOwnPropertyDescriptor(P, 'subject'), dI = Object.getOwnPropertyDescriptor(P, 'issuer');
  Object.defineProperty(P, 'subject', { configurable: true, get() { const v = dS.get.call(this); return v === '' ? undefined : v; } });
  Object.defineProperty(P, 'issuer', { configurable: true, get() { const v = dI.get.call(this); return v === '' ? undefined : v; } });
  t.after(() => { Object.defineProperty(P, 'subject', dS); Object.defineProperty(P, 'issuer', dI); });
  const tlsM = require('node:tls'), leaf = makeSelfSigned({ cn: '', dns: ['dc01.corp-hq.com'] });
  const v = tlsM.createServer({ key: leaf.key, cert: leaf.cert }, (k) => k.end()); v.on('tlsClientError', () => { /* not the point here */ });
  await new Promise((r) => v.listen(0, '127.0.0.1', r)); t.after(() => v.close());
  const s = await setup(t), r = await s.call('POST', '/ad-connect/certificate', { server: 'dc01.corp-hq.com:' + v.address().port, ip: '127.0.0.1' });
  assert.equal(r.status, 200, r.raw); assert.equal(r.json.presented.subject, ''); assert.ok(r.json.presented.names.includes('dc01.corp-hq.com'), 'named from the SAN');
  assert.equal(r.json.name_matches, true);
});

test('a SHA-1 certificate means a SHA-1 CA: the fix starts at the CA (or the pin), not with a template on that CA; a SHA-256 certificate on a SHA-1-only key gets the template fix', async (t) => {
  const nf = () => Object.assign(new Error('nf'), { code: 'ENOTFOUND' });
  const W = (sig, bits, s1) => ({ state: 'weak', detail: { protocol: 'TLSv1.2', cipher: 'TLS_DHE_RSA_WITH_AES_256_GCM_SHA384', bits, sig, sha1_handshake: s1 } });
  const d = await setup(t, { probe: async () => 'open', peer: async () => [], dns: { resolveSrv: async () => { throw nf(); }, reverse: async () => { throw nf(); } }, dnsAt: () => ({ resolveSrv: async () => { throw nf(); }, reverse: async () => { throw nf(); } }),
    tlsProbe: async (h) => ({ '10.8.0.1': W('sha1', 1024, true), '10.8.0.2': W('sha256', 2048, true), '10.8.0.3': W('sha256', 1024, false) })[h] || 'ok' });
  const r = await d.call('POST', '/ad-connect/discover', { domain: '10.8.0.1', hints: ['10.8.0.2', '10.8.0.3'] }); assert.equal(r.status, 200, r.raw);
  const by = Object.fromEntries(r.json.servers.map((x) => [x.address, x]));
  const a = by['10.8.0.1'].diag; assert.equal(a.code, 'weak_tls'); assert.match(a.text, /SHA-1 only.*1024-bit key and a SHA1 signature/);
  assert.match(a.fix, /signed by your CA with SHA1, so the CA itself signs with SHA1/); assert.match(a.fix, /1\) The CA: a new Enterprise CA/); assert.match(a.fix, /pin a self-signed certificate/);
  assert.ok(a.fix.indexOf('1) The CA') < a.fix.indexOf('Kerberos Authentication'), 'the CA before the template'); assert.match(a.fix, /SChannel Cryptographic Provider/);
  const b = by['10.8.0.2'].diag; assert.doesNotMatch(b.fix, /CA itself signs/); assert.match(b.fix, /^The certificate LDAPS uses .*Key Storage Provider/);
  const c = by['10.8.0.3'].diag; assert.doesNotMatch(c.fix, /CA itself signs/); assert.match(c.fix, /^Issue .* RSA 2048-bit/);
});

test('STOPGAP pin: a DC\'s own self-signed certificate read, pinned by its fingerprint, tested, saved with an end date; the import reads through the pin; a wrong pin sends nothing', async (t) => {
  const { X509Certificate } = require('node:crypto'), DC = 'dc01.corp-hq.com', UPN = 'svc-read-syn@corp-hq.com';
  const s = await setup(t, { selfSigned: DC }), fp = new X509Certificate(s.leaf.cert).fingerprint256;
  let r = await s.call('POST', '/ad-connect/certificate', { server: DC + ':' + s.ldap.port, ip: '127.0.0.1' }); assert.equal(r.status, 200, r.raw);
  assert.equal(r.json.root, null); assert.equal(r.json.self_signed.fingerprint256, fp); assert.equal(r.json.self_signed.pinnable, true); assert.equal(r.json.self_signed.bits, 2048); assert.equal(r.json.self_signed.sig, 'sha256');
  assert.match(r.json.why, /self-signed certificate - no CA.*pin it/); assert.match(r.json.self_signed.how_to_check, /certutil -hashfile/); assert.equal(s.audits('ad_connect.certificate').pop().detail.self_signed, true);
  // validation: one trust or the other, every DC pinned, real fingerprints
  const T0 = { servers: [s.dc], user: UPN, password: PW };
  r = await s.call('POST', '/ad-connect/test', T0); assert.equal(r.status, 400); assert.match(r.json.error, /ca_pem is required.*or pin/);
  r = await s.call('POST', '/ad-connect/test', Object.assign({ ca_pem: s.ca.cert, pins: { [DC]: fp } }, T0)); assert.equal(r.status, 400); assert.match(r.json.error, /not both/);
  r = await s.call('POST', '/ad-connect/test', Object.assign({ pins: { [DC]: 'AB:CD' } }, T0)); assert.equal(r.status, 400); assert.match(r.json.error, /SHA-256 fingerprint/);
  r = await s.call('POST', '/ad-connect/test', Object.assign({ servers: [s.dc, { name: 'dc02.corp-hq.com', ip: '127.0.0.1', port: s.ldap.port }], pins: { [DC]: fp } }, { user: UPN, password: PW })); assert.equal(r.status, 400); assert.match(r.json.error, /no fingerprint for dc02/);
  // a wrong pin: refused after the handshake, BEFORE the password is sent
  const binds = s.ldap.binds.length, wrong = fp.replace(/^../, fp.startsWith('00') ? '11' : '00');
  r = await s.call('POST', '/ad-connect/test', Object.assign({ pins: { [DC]: wrong } }, T0)); assert.equal(r.status, 424, r.raw); assert.match(r.json.error, /not the one you pinned/);
  assert.equal(s.ldap.binds.length, binds, 'nothing was sent to a server that is not the pinned one');
  // the right pin
  r = await s.call('POST', '/ad-connect/test', Object.assign({ pins: { [DC.toUpperCase()]: fp.toLowerCase() } }, T0)); assert.equal(r.status, 200, r.raw); assert.equal(r.json.people, 3);
  // save: an end date is required, at most three months
  r = await s.call('POST', '/ad-connect/save', Object.assign({ pins: { [DC]: fp } }, T0)); assert.equal(r.status, 400); assert.match(r.json.error, /pin_until/);
  r = await s.call('POST', '/ad-connect/save', Object.assign({ pins: { [DC]: fp }, pin_until: '2027-06-30' }, T0)); assert.equal(r.status, 400); assert.match(r.json.error, /at most three months/);
  r = await s.call('POST', '/ad-connect/save', Object.assign({ pins: { [DC]: fp }, pin_until: '2027-01-31' }, T0)); assert.equal(r.status, 200, r.raw);
  const v = (await s.call('GET', '/onboarding/ad', undefined, OP)).json;
  assert.equal(v.ca.source, 'pinned'); assert.equal(v.ca.stopgap, true); assert.deepEqual(v.ca.pins, { [DC]: fp }); assert.equal(v.ca.pin_until, '2027-01-31');
  const sa = s.audits('ad_connect.save').pop(); assert.match(sa.detail.trust, /pinned \(stopgap\) until 2027-01-31/); assert.deepEqual(sa.detail.pins, { [DC]: fp });
  assert.match(s.audits('onboarding.ad.settings').pop().detail.ca, /^pinned until 2027-01-31: dc01\.corp-hq\.com /);
  assert.ok(!JSON.stringify(s.e.app.store.auditTail(300)).includes(PW), 'no password in the audit');
  r = await s.call('POST', '/ad-directory/refresh', {}, OP); assert.equal(r.status, 200, r.raw); assert.equal(r.json.users.length, 3, 'the import reads through the pinned connection');
  // the end date: a warning in the last two weeks, and after it
  const T1 = T; T = Date.parse('2027-01-20T08:00:00Z'); let w = (await s.call('GET', '/onboarding/ad', undefined, OP)).json.ca; assert.equal(w.days_left, 12); assert.match(w.warning, /ends in 12 day\(s\) \(2027-01-31\)/);
  T = Date.parse('2027-02-02T08:00:00Z'); w = (await s.call('GET', '/onboarding/ad', undefined, OP)).json.ca; assert.equal(w.expired, true); assert.match(w.warning, /ended on 2027-01-31 - finish the CA change, or pin again/); T = T1;
  // a CA saved later replaces the pins
  r = await s.call('POST', '/onboarding/ad', { ca_pem: s.ca.cert, bind_password: PW }); assert.equal(r.status, 200, r.raw); assert.equal(r.json.ca.source, 'settings');
  assert.equal(s.e.app.store.collection('onboarding_ad').all()[0].server_pins, undefined);
  // roles: an operator and an AI identity cannot pin
  assert.equal((await s.call('POST', '/ad-connect/save', Object.assign({ pins: { [DC]: fp }, pin_until: '2027-01-31' }, T0), OP)).status, 403);
  assert.equal((await s.call('POST', '/ad-connect/save', Object.assign({ pins: { [DC]: fp }, pin_until: '2027-01-31' }, T0), BOT)).status, 403);
});

test('STOPGAP pin: a self-signed certificate for another name cannot be pinned, and the LDAP client refuses a pinned certificate for the wrong name', async (t) => {
  const s = await setup(t, { selfSigned: 'dc09.corp-hq.com' });
  const r = await s.call('POST', '/ad-connect/certificate', { server: 'dc01.corp-hq.com:' + s.ldap.port, ip: '127.0.0.1' }); assert.equal(r.status, 200, r.raw);
  assert.equal(r.json.self_signed.pinnable, false); assert.match(r.json.self_signed.why_not, /not issued to dc01\.corp-hq\.com/);
  const fp = new (require('node:crypto').X509Certificate)(s.leaf.cert).fingerprint256, L = require('../engine/discovery/ldap-client');
  const c = L.createClient({ servers: [{ url: 'ldaps://dc01.corp-hq.com:' + s.ldap.port, ip: '127.0.0.1', pin: fp }], timeoutMs: 3000 });
  await assert.rejects(c.run(async (conn) => conn.bind(SVC, PW)), /not issued to dc01\.corp-hq\.com/);
  assert.equal(s.ldap.binds.length, 0, 'no bind sent');
  assert.throws(() => L.createClient({ servers: [{ url: 'ldaps://dc01.corp-hq.com:636', pin: 'nope' }] }), /invalid pin/);
  assert.throws(() => L.createClient({ servers: ['ldaps://dc01.corp-hq.com:636'] }), /PEM/, 'without a pin the CA is still required');
});

test('certificate: the presented certificate and the root CA with fingerprints; no root sent and LDAPS off are explained', async (t) => {
  const s = await setup(t);
  let r = await s.call('POST', '/ad-connect/certificate', { server: s.server }); assert.equal(r.status, 200, r.raw);
  const { X509Certificate } = require('node:crypto');
  assert.equal(r.json.presented.fingerprint256, new X509Certificate(s.leaf.cert).fingerprint256);
  assert.equal(r.json.root.fingerprint256, new X509Certificate(s.ca.cert).fingerprint256); assert.match(r.json.root.subject, /Synthetic Corp Root CA/);
  assert.match(r.json.root.pem, /BEGIN CERTIFICATE/); assert.equal(r.json.name_matches, true); assert.match(r.json.how_to_check, /certlm\.msc/);
  assert.ok(s.ldap.requests.every((q) => q.op !== 'bind'), 'nothing sent over the untrusted handshake');
  const n = await setup(t, { chain: false });
  r = await n.call('POST', '/ad-connect/certificate', { server: n.server }); assert.equal(r.json.root, null); assert.match(r.json.why, /did not send its root CA - export it/);
  r = await s.call('POST', '/ad-connect/certificate', { server: '127.0.0.1:' + await deadPort() }); assert.equal(r.status, 424); assert.match(r.json.error, /LDAPS \(636\) is off/);
  r = await s.call('POST', '/ad-connect/certificate', { server: 'https://x' }); assert.equal(r.status, 400);
});

test('test: sign in with user@domain over verified LDAPS; wrong password, wrong CA, a leaf instead of a CA and a privileged account refused', async (t) => {
  const s = await setup(t);
  const B = (o) => Object.assign({ servers: [s.dc], ca_pem: s.ca.cert, user: ('svc-read-syn@' + 'corp-hq.com'), password: PW }, o);
  let r = await s.call('POST', '/ad-connect/test', B({ password: 'wrong-synthetic' })); assert.equal(r.status, 401); assert.match(r.json.error, /user name or password is wrong \(AD code 52e\)/);
  r = await s.call('POST', '/ad-connect/test', B({ ca_pem: s.leaf.cert })); assert.equal(r.status, 400); assert.match(r.json.error, /not a CA certificate/);
  r = await s.call('POST', '/ad-connect/test', B({ ca_pem: makeCA('Some Other CA').cert })); assert.equal(r.status, 424); assert.match(r.json.error, /not issued by the CA you confirmed/);
  r = await s.call('POST', '/ad-connect/test', B({ user: ('admin.syn@' + 'corp-hq.com'), password: ADMPW })); assert.equal(r.status, 403); assert.match(r.json.error, /privileged account \(Domain Admins\)/);
  r = await s.call('POST', '/ad-connect/test', B({ user: 'no at sign' })); assert.equal(r.status, 400); assert.match(r.json.error, /user must be/);
  r = await s.call('POST', '/ad-connect/test', B()); assert.equal(r.status, 200, r.raw);
  assert.equal(r.json.base_dn, BASE); assert.equal(r.json.bind_dn, SVC); assert.equal(r.json.people, 3); assert.equal(r.json.enabled, 2); assert.equal(r.json.domain, 'corp-hq.com');
  assert.equal((await s.call('GET', '/onboarding/ad', undefined, OP)).json.bind_dn, '', 'a test saves nothing');
  assert.ok(!JSON.stringify(s.e.app.store.auditTail(300)).includes(PW), 'the password is in no audit record');
});

test('save: the connection is set (CA, account DN, base DN) and the user import reads through it; the automatic re-read', async (t) => {
  const s = await setup(t);
  let r = await s.call('POST', '/ad-connect/save', { servers: [s.dc], ca_pem: s.ca.cert, user: ('svc-read-syn@' + 'corp-hq.com'), password: PW }); assert.equal(r.status, 200, r.raw); assert.equal(r.json.saved, true);
  const v = (await s.call('GET', '/onboarding/ad', undefined, OP)).json;
  assert.equal(v.bind_dn, SVC); assert.equal(v.base_dn, BASE); assert.equal(v.upn_suffix, 'corp-hq.com'); assert.equal(v.bind_password_set, true); assert.deepEqual(v.servers, [('ldaps://dc01.' + 'corp-hq.com' + ':') + s.ldap.port]); assert.deepEqual(v.server_ips, { ['dc01.' + 'corp-hq.com']: '127.0.0.1' });
  assert.equal(v.ca.source, 'settings'); assert.match(v.ca.subject, /Synthetic Corp Root CA/);
  assert.ok(s.audits('ad_connect.save').length && s.audits('onboarding.ad.settings').pop().detail.ca.startsWith('certificate '));
  assert.ok(!JSON.stringify(s.e.app.store.collection('onboarding_ad').all()).includes(PW), 'the password is sealed, not stored in plain');
  r = await s.call('POST', '/ad-directory/refresh', {}, OP); assert.equal(r.status, 200, r.raw); assert.equal(r.json.users.length, 3, 'the user import reads through the new connection');
  // the automatic re-read
  r = await s.call('POST', '/ad-directory/settings', { group: '', auto_hours: 7 }); assert.equal(r.status, 400); assert.match(r.json.error, /auto_hours/);
  r = await s.call('POST', '/ad-directory/settings', { group: '', auto_hours: 24 }); assert.equal(r.status, 200); assert.equal(r.json.settings.auto_hours, 24);
  const D = s.e.app.addons.adDirectory;
  assert.equal(await D.tick(), false, 'read an hour ago: not due');
  T += 25 * 3600000; assert.equal(await D.tick(), true, 'due after 24 h');
  const a = s.audits('ad_directory.auto_refresh').pop(); assert.equal(a.by, 'system:ad-directory'); assert.equal(a.detail.users, 3);
  assert.equal((await s.call('POST', '/ad-directory/refresh', {}, { user: 'system:ad-directory', role: 'operator' })).status, 403, 'the system identity cannot use the person\'s button');
});

test('a domain controller typed as an IP address: the certificate names it, the IP is dialled and the certificate verified under that name', async (t) => {
  const s = await setup(t, { ipSan: false });   // like a real DC: the certificate carries its DNS name, not its address
  let r = await s.call('POST', '/ad-connect/certificate', { server: s.server }); assert.equal(r.status, 200, r.raw);
  assert.equal(r.json.ip, '127.0.0.1'); assert.equal(r.json.verify_as, ('dc01.' + 'corp-hq.com')); assert.equal(r.json.name_matches, true);
  assert.match(r.json.by_ip, new RegExp('You typed an IP address\\. The certificate is for dc01\\.' + 'corp-hq\\.com'));
  const B = (servers) => ({ servers, ca_pem: s.ca.cert, user: ('svc-read-syn@' + 'corp-hq.com'), password: PW });
  r = await s.call('POST', '/ad-connect/test', B(['127.0.0.1:' + s.ldap.port])); assert.equal(r.status, 400); assert.match(r.json.error, /is an IP address - give \{name, ip\}/);
  r = await s.call('POST', '/ad-connect/test', B([{ name: ('wrong.' + 'corp-hq.com' + ':') + s.ldap.port, ip: '127.0.0.1' }])); assert.equal(r.status, 400, 'the name must be a plain DC name');
  r = await s.call('POST', '/ad-connect/test', B([{ name: ('other.' + 'corp-hq.com'), ip: 'not-an-ip' }])); assert.equal(r.status, 400); assert.match(r.json.error, /is not an IP address/);
  const port = s.ldap.port;
  r = await s.call('POST', '/ad-connect/test', B([{ name: ('other.' + 'corp-hq.com'), ip: '127.0.0.1', port }])); assert.equal(r.status, 424); assert.match(r.json.error, /certificate is not for the name|not issued by the CA/, 'a name the certificate is not for is still refused');
  r = await s.call('POST', '/ad-connect/test', B([{ name: ('dc01.' + 'corp-hq.com'), ip: '127.0.0.1', port }])); assert.equal(r.status, 200, r.raw); assert.equal(r.json.base_dn, BASE);
  r = await s.call('POST', '/ad-connect/save', B([{ name: ('dc01.' + 'corp-hq.com'), ip: '127.0.0.1', port }])); assert.equal(r.status, 200, r.raw);
  const v = (await s.call('GET', '/onboarding/ad', undefined, OP)).json;
  assert.deepEqual(v.servers, [('ldaps://dc01.' + 'corp-hq.com' + ':') + port]); assert.deepEqual(v.server_ips, { ['dc01.' + 'corp-hq.com']: '127.0.0.1' });
  r = await s.call('POST', '/ad-directory/refresh', {}, OP); assert.equal(r.status, 200, r.raw); assert.equal(r.json.users.length, 3, ('the import dials the IP and verifies the certificate as dc01.' + 'corp-hq.com'));
  r = await s.call('POST', '/onboarding/ad', { server_ips: { ['dc01.' + 'corp-hq.com']: 'nope' } }); assert.equal(r.status, 400); assert.match(r.json.error, /server_ips/);
});

test('a domain controller NAME the platform cannot resolve: the failure asks for its IP; with it, the IP is dialled and the certificate verified as the name', async (t) => {
  const s = await setup(t, { ipSan: false });
  const name = ('dc01.' + 'corp-hq.com' + ':') + s.ldap.port;   // not in the test machine's DNS
  let r = await s.call('POST', '/ad-connect/certificate', { server: name }); assert.equal(r.status, 424);
  assert.match(r.json.error, new RegExp('cannot resolve dc01\\.' + 'corp-hq\\.com' + ' .* - or give its IP address: the platform connects to the IP and still verifies the certificate as dc01\\.' + 'corp-hq\\.com'));
  r = await s.call('POST', '/ad-connect/certificate', { server: name, ip: '127.0.0.1' }); assert.equal(r.status, 200, r.raw);
  assert.equal(r.json.host, ('dc01.' + 'corp-hq.com')); assert.equal(r.json.ip, '127.0.0.1'); assert.equal(r.json.verify_as, ('dc01.' + 'corp-hq.com')); assert.equal(r.json.name_matches, true); assert.equal(r.json.by_ip, '', 'a name was given: nothing to explain');
  r = await s.call('POST', '/ad-connect/certificate', { server: name, ip: 'x' }); assert.equal(r.status, 400); assert.match(r.json.error, /ip must be an IP address/);
  r = await s.call('POST', '/ad-connect/certificate', { server: '127.0.0.1:' + s.ldap.port, ip: '127.0.0.1' }); assert.equal(r.status, 400); assert.match(r.json.error, /already an address/);
  r = await s.call('POST', '/ad-connect/certificate', { server: ('other.' + 'corp-hq.com' + ':') + s.ldap.port, ip: '127.0.0.1' }); assert.equal(r.status, 200); assert.equal(r.json.name_matches, false, 'the certificate is not for that name - shown, and the sign-in test refuses it');
});
