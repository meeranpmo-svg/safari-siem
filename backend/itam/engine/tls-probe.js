// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * TLS checks - the probe (engine/cert-tls.js runs it; pyengine/tls_rules.py grades what it read). For one certificate endpoint it
 * reads what the server ACCEPTS, with TLS handshakes only (node:tls, an explicit minVersion / maxVersion / ciphers / groups per
 * probe; the connection is closed as soon as the handshake ends - nothing is sent to the application). The one exception is
 * HSTS: one HEAD / on an HTTPS port, of which only the Strict-Transport-Security header is read.
 *   protocols   SSL 3.0, TLS 1.0, 1.1, 1.2, 1.3 - each offered alone
 *   suites      TLS 1.2 by category: ECDHE + AEAD, ECDHE + CBC, DHE, static RSA key exchange, 3DES, RC4, NULL, EXPORT
 *   order       whether the server enforces its own cipher order (two accepted suites offered in both orders)
 *   groups      TLS 1.3 key exchange groups offered one at a time: X25519, P-256, P-384, and the hybrid post-quantum groups
 *               X25519MLKEM768 / SecP256r1MLKEM768 - accepted = the server completed a handshake when that was the only group
 *   stapling    whether an OCSP response is stapled on the first handshake
 *   cert        the certificate's key (algorithm, size / curve) and signature algorithm, read from its DER (OIDs)
 * What THIS server's Node / OpenSSL cannot offer (SSL 3.0 is gone from OpenSSL 3; 3DES, RC4 and EXPORT suites; a group the
 * library does not know) is detected at run time (capabilities()) and reported per item as "not testable here" - never as
 * "disabled". A probe that could not reach the server (refused, timed out, no route) is "not read", never "refused".
 * Bounds: the caller gives a per-probe timeout, a per-endpoint deadline and a shared handshake budget for the run.
 */
const tls = require('node:tls');
const https = require('node:https');
const net = require('node:net');
const crypto = require('node:crypto');

const PROTOCOLS = [
  { id: 'ssl3', label: 'SSL 3.0', v: 'SSLv3' }, { id: 'tls10', label: 'TLS 1.0', v: 'TLSv1' }, { id: 'tls11', label: 'TLS 1.1', v: 'TLSv1.1' },
  { id: 'tls12', label: 'TLS 1.2', v: 'TLSv1.2' }, { id: 'tls13', label: 'TLS 1.3', v: 'TLSv1.3' },
];
// TLS 1.2 cipher suites by category (OpenSSL names); a category is accepted when the server picks any suite of it
const SUITES = {
  ecdhe_aead: { label: 'ECDHE + AEAD (GCM / ChaCha20)', list: 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256' },
  ecdhe_cbc: { label: 'ECDHE + CBC', list: 'ECDHE-ECDSA-AES256-SHA384:ECDHE-RSA-AES256-SHA384:ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA' },
  dhe: { label: 'DHE (finite-field Diffie-Hellman)', list: 'DHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-SHA256:DHE-RSA-AES128-SHA256:DHE-RSA-AES256-SHA:DHE-RSA-AES128-SHA' },
  static_rsa: { label: 'Static RSA key exchange (no forward secrecy)', list: 'AES256-GCM-SHA384:AES128-GCM-SHA256:AES256-SHA256:AES128-SHA256:AES256-SHA:AES128-SHA' },
  '3des': { label: '3DES', list: 'ECDHE-RSA-DES-CBC3-SHA:EDH-RSA-DES-CBC3-SHA:DES-CBC3-SHA' },
  rc4: { label: 'RC4', list: 'ECDHE-RSA-RC4-SHA:RC4-SHA:RC4-MD5' },
  null: { label: 'NULL (no encryption)', list: 'ECDHE-RSA-NULL-SHA:ECDHE-ECDSA-NULL-SHA:NULL-SHA256:NULL-SHA:NULL-MD5' },
  export: { label: 'EXPORT', list: 'EXP-RC4-MD5:EXP-DES-CBC-SHA:EXP-RC2-CBC-MD5:EXP-EDH-RSA-DES-CBC-SHA' },
};
// TLS 1.3 groups; pq: a hybrid post-quantum group (ML-KEM-768 with X25519 / P-256)
const GROUPS = {
  x25519: { label: 'X25519', name: 'X25519', pq: false }, p256: { label: 'P-256 (secp256r1)', name: 'prime256v1', pq: false }, p384: { label: 'P-384 (secp384r1)', name: 'secp384r1', pq: false },
  x25519mlkem768: { label: 'X25519MLKEM768 (hybrid post-quantum)', name: 'X25519MLKEM768', pq: true }, p256mlkem768: { label: 'SecP256r1MLKEM768 (hybrid post-quantum)', name: 'SecP256r1MLKEM768', pq: true },
};
const NON_HTTP = new Set([25, 389, 465, 587, 636, 993, 995, 1433, 3268, 3269, 3389, 5061, 5986, 8883]);

// ---- what this server's Node / OpenSSL can offer (detected, cached)
let CAPS = null;
function capabilities() {
  if (CAPS) return CAPS;
  const can = (o) => { try { tls.createSecureContext(o); return true; } catch (e) { return false; /* this OpenSSL cannot build that offer: reported as not testable */ } };
  const protocols = {}, suites = {}, groups = {};
  for (const p of PROTOCOLS) protocols[p.id] = can({ minVersion: p.v, maxVersion: p.v, ciphers: 'ALL:@SECLEVEL=0' });
  for (const [k, s] of Object.entries(SUITES)) suites[k] = can({ minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', ciphers: s.list + ':@SECLEVEL=0' });
  for (const [k, g] of Object.entries(GROUPS)) groups[k] = can({ minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: g.name });
  CAPS = { node: process.versions.node, openssl: process.versions.openssl, protocols, suites, groups, stapling: true };
  return CAPS;
}
const notTestable = (what) => ({ state: 'not-testable', why: what + ' cannot be offered by this server\'s OpenSSL ' + capabilities().openssl + ' - not testable here (not the same as disabled)' });

// ---- the certificate's algorithms, from its DER (no dependency: a minimal reader for the fields needed)
const OIDS = {
  '1.2.840.113549.1.1.1': 'rsa', '1.2.840.113549.1.1.10': 'rsa-pss', '1.2.840.10045.2.1': 'ec', '1.3.101.112': 'ed25519', '1.3.101.113': 'ed448', '1.2.840.10040.4.1': 'dsa',
  '2.16.840.1.101.3.4.3.17': 'ml-dsa-44', '2.16.840.1.101.3.4.3.18': 'ml-dsa-65', '2.16.840.1.101.3.4.3.19': 'ml-dsa-87',
  '2.16.840.1.101.3.4.4.1': 'ml-kem-512', '2.16.840.1.101.3.4.4.2': 'ml-kem-768', '2.16.840.1.101.3.4.4.3': 'ml-kem-1024',
};
for (let i = 20; i <= 31; i++) OIDS['2.16.840.1.101.3.4.3.' + i] = 'slh-dsa';
const SIG = {
  '1.2.840.113549.1.1.4': 'md5WithRSAEncryption', '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption', '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption', '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption', '1.2.840.113549.1.1.10': 'rsassaPss', '1.2.840.10045.4.1': 'ecdsa-with-SHA1', '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384', '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512', '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448',
  '2.16.840.1.101.3.4.3.17': 'ML-DSA-44', '2.16.840.1.101.3.4.3.18': 'ML-DSA-65', '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
};
for (let i = 20; i <= 31; i++) SIG['2.16.840.1.101.3.4.3.' + i] = 'SLH-DSA';
const CURVES = { '1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521', '1.3.132.0.10': 'secp256k1' };
function der(buf, at) {
  const tag = buf[at]; let len = buf[at + 1], off = at + 2;
  if (len & 0x80) { const n = len & 0x7f; if (n > 4) throw new Error('DER length'); len = 0; for (let i = 0; i < n; i++) len = (len * 256) + buf[off + i]; off += n; }
  if (off + len > buf.length) throw new Error('DER overrun');
  return { tag, off, len, end: off + len };
}
const kids = (buf, n) => { const out = []; for (let p = n.off; p < n.end;) { const k = der(buf, p); out.push(k); p = k.end; } return out; };
function oid(buf, n) {
  const b = buf.slice(n.off, n.end), out = [Math.floor(b[0] / 40), b[0] % 40]; let v = 0;
  for (let i = 1; i < b.length; i++) { v = v * 128 + (b[i] & 0x7f); if (!(b[i] & 0x80)) { out.push(v); v = 0; } }
  return out.join('.');
}
function certAlgs(raw) {
  const out = { key_alg: null, key_bits: null, curve: null, sig_alg: null, sig_oid: null, spki_oid: null };
  try {
    const top = der(raw, 0), c = kids(raw, top), tbs = kids(raw, c[0]);
    const sa = kids(raw, c[1]); out.sig_oid = oid(raw, sa[0]); out.sig_alg = SIG[out.sig_oid] || out.sig_oid;
    const i = tbs[0].tag === 0xa0 ? 1 : 0, spki = kids(raw, tbs[i + 5]), alg = kids(raw, spki[0]);
    out.spki_oid = oid(raw, alg[0]); out.key_alg = OIDS[out.spki_oid] || out.spki_oid;
    if (out.key_alg === 'ec' && alg[1] && alg[1].tag === 0x06) out.curve = CURVES[oid(raw, alg[1])] || oid(raw, alg[1]);
  } catch (e) { out.parse_error = String(e.message).slice(0, 80); }
  try {
    const k = new crypto.X509Certificate(raw).publicKey, d = k.asymmetricKeyDetails || {};
    if (d.modulusLength) out.key_bits = d.modulusLength;
    else if (out.curve) out.key_bits = { 'P-256': 256, 'P-384': 384, 'P-521': 521, secp256k1: 256 }[out.curve] || null;
    else if (k.asymmetricKeyType === 'ed25519') out.key_bits = 256;
  } catch (e) { /* a key type this Node does not load (e.g. ML-DSA): the algorithm from the OID above still stands */ }
  return out;
}

// ---- one handshake. state: accepted | refused (the server answered and declined) | error (not read: no answer / no route)
function hello(host, port, sni, o, timeoutMs, extra) {
  return new Promise((resolve) => {
    let done = false, tcp = false, ocsp = null;
    const fin = (v) => { if (done) return; done = true; clearTimeout(t); try { s.destroy(); } catch (e) { /* the socket is already closed */ } resolve(v); };
    const opt = Object.assign({ host, port, servername: sni || undefined, rejectUnauthorized: false, ALPNProtocols: undefined }, o, extra && extra.ocsp ? { requestOCSP: true } : {});
    let s;
    try { s = tls.connect(opt, () => {
      const r = { state: 'accepted', protocol: s.getProtocol(), cipher: (s.getCipher() || {}).name || null, standard: (s.getCipher() || {}).standardName || null };
      const ek = s.getEphemeralKeyInfo && s.getEphemeralKeyInfo(); if (ek && ek.name) r.group = ek.name;
      if (extra && extra.cert) { const pc = s.getPeerCertificate(false) || {}; if (pc.raw) r.raw = pc.raw; r.subject = (pc.subject && pc.subject.CN) || ''; r.not_after = Date.parse(pc.valid_to) || null; }
      if (extra && extra.ocsp) r.ocsp_stapled = !!ocsp;
      fin(r);
    }); } catch (e) { return resolve({ state: 'error', why: 'could not start the handshake: ' + String(e.message).slice(0, 120) }); }
    const t = setTimeout(() => fin(tcp ? { state: 'error', why: 'no TLS answer within ' + Math.round(timeoutMs / 1000) + ' s (the port is open)' } : { state: 'error', why: 'no answer within ' + Math.round(timeoutMs / 1000) + ' s' }), timeoutMs);
    s.on('connect', () => { tcp = true; });
    s.on('OCSPResponse', (b) => { ocsp = b && b.length ? b : null; });
    s.on('error', (e) => {
      const c = String(e.code || ''), m = String(e.message || '');
      if (!tcp || /^(ECONNREFUSED|EHOSTUNREACH|ENETUNREACH|ENOTFOUND|EAI_AGAIN|ETIMEDOUT)$/.test(c)) return fin({ state: 'error', why: (c || m).slice(0, 120) });
      // after the TCP connection: an alert or a reset is the server declining this offer
      fin({ state: 'refused', why: (c || m).replace(/^ERR_SSL_/, '').toLowerCase().slice(0, 120) });
    });
  });
}

// ---- HSTS: one HEAD / (HTTPS ports only), only the header is read
function hsts(host, port, sni, timeoutMs) {
  return new Promise((resolve) => {
    let done = false; const fin = (v) => { if (!done) { done = true; resolve(v); } };
    let r;
    try {
      r = https.request({ host, port, servername: sni || undefined, method: 'HEAD', path: '/', rejectUnauthorized: false, timeout: timeoutMs, headers: { 'User-Agent': 'tls-check', Connection: 'close' } }, (res) => {
        const h = res.headers['strict-transport-security'];
        res.resume(); res.destroy();
        if (!h) return fin({ state: 'absent', status: res.statusCode });
        const v = String(h).slice(0, 300), ma = /max-age\s*=\s*"?(\d+)/i.exec(v);
        fin({ state: 'present', header: v, max_age: ma ? Number(ma[1]) : null, include_subdomains: /includesubdomains/i.test(v), preload: /preload/i.test(v), status: res.statusCode });
      });
    } catch (e) { return fin({ state: 'error', why: String(e.message).slice(0, 120) }); }
    r.on('timeout', () => { r.destroy(); fin({ state: 'error', why: 'no HTTP answer within ' + Math.round(timeoutMs / 1000) + ' s' }); });
    r.on('error', (e) => fin({ state: /HPE_|parse/i.test(String(e.code) + e.message) ? 'not-http' : 'error', why: String(e.code || e.message).slice(0, 120) }));
    r.end();
  });
}

/* probeEndpoint(host, port, sni, opts) -> the facts for one endpoint
 *   opts.timeoutMs      per handshake (default 5000)
 *   opts.deadlineMs     for the whole endpoint (default 90000): what is left after it is "not read: endpoint time limit"
 *   opts.budget         shared { left: n } handshakes for the run: at 0 the rest is "not read: run budget reached"
 *   opts.http           true / false / undefined (decided by the port)
 */
async function probeEndpoint(host, port, sni, opts = {}) {
  const caps = capabilities(), T = opts.timeoutMs || 5000, start = Date.now(), deadline = start + (opts.deadlineMs || 90000), budget = opts.budget || { left: Infinity };
  const name = sni || (net.isIP(host) ? undefined : host);
  let n = 0;
  const go = async (o, extra) => {
    if (Date.now() > deadline) return { state: 'error', why: 'not read: endpoint time limit' };
    if (budget.left <= 0) return { state: 'error', why: 'not read: run budget reached' };
    budget.left--; n++;
    return hello(host, port, name, o, T, extra);
  };
  const out = { at: start, host, port, sni: name || '', local: { node: caps.node, openssl: caps.openssl }, protocols: {}, suites: {}, groups: {}, order: null, ocsp_stapled: null, cert: null, hsts: null };
  // 1. the default handshake: the certificate, OCSP stapling; it also proves the endpoint answers TLS at all
  let first = await go({ minVersion: 'TLSv1.2', maxVersion: 'TLSv1.3' }, { cert: true, ocsp: true });
  if (first.state !== 'accepted') { const old = await go({ minVersion: 'TLSv1', maxVersion: 'TLSv1.3', ciphers: 'ALL:@SECLEVEL=0' }, { cert: true, ocsp: true }); if (old.state === 'accepted') first = old; }
  if (first.state !== 'accepted') {
    out.ok = false; out.error = first.state === 'refused' ? 'the server refused every TLS offer (' + first.why + ')' : first.why; out.handshakes = n; out.ms = Date.now() - start; return out;
  }
  out.ok = true; out.negotiated = { protocol: first.protocol, cipher: first.cipher, group: first.group || null }; out.ocsp_stapled = first.ocsp_stapled;
  if (first.raw) out.cert = Object.assign({ subject: first.subject, not_after: first.not_after }, certAlgs(first.raw));
  // 2. protocols, each offered alone
  for (const p of PROTOCOLS) {
    if (!caps.protocols[p.id]) { out.protocols[p.id] = notTestable(p.label); continue; }
    const r = await go({ minVersion: p.v, maxVersion: p.v, ciphers: p.id === 'tls13' ? undefined : 'ALL:@SECLEVEL=0' });
    out.protocols[p.id] = r.state === 'accepted' ? { state: 'accepted', cipher: r.cipher } : r.state === 'refused' ? { state: 'refused' } : { state: 'not-read', why: r.why };
  }
  // 3. TLS 1.2 suites by category (only when TLS 1.2 is accepted; otherwise they cannot be offered to this server)
  const t12 = out.protocols.tls12 && out.protocols.tls12.state;
  for (const [k, s] of Object.entries(SUITES)) {
    if (!caps.suites[k]) { out.suites[k] = notTestable(s.label + ' suites'); continue; }
    if (t12 !== 'accepted') { out.suites[k] = t12 === 'refused' ? { state: 'refused', why: 'TLS 1.2 is not accepted' } : { state: 'not-read', why: 'TLS 1.2 was not read' }; continue; }
    const r = await go({ minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', ciphers: s.list + ':@SECLEVEL=0' });
    out.suites[k] = r.state === 'accepted' ? { state: 'accepted', cipher: r.cipher } : r.state === 'refused' ? { state: 'refused' } : { state: 'not-read', why: r.why };
  }
  // 4. cipher order: two accepted TLS 1.2 suites offered in both orders - the same pick both times = the server's order
  out.order = { state: 'not-determinable', why: 'fewer than two TLS 1.2 suites accepted' };
  if (t12 === 'accepted') {
    const picked = Object.values(out.suites).filter((x) => x.state === 'accepted' && x.cipher).map((x) => x.cipher);
    let a = picked[0], b = picked.find((x) => x !== a);
    if (a && !b && caps.suites.ecdhe_aead) {   // a second suite: the same category without the one picked
      const rest = SUITES.ecdhe_aead.list.split(':').concat(SUITES.ecdhe_cbc.list.split(':')).filter((x) => x !== a).join(':');
      const r = await go({ minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', ciphers: rest }); if (r.state === 'accepted' && r.cipher !== a) b = r.cipher;
    }
    if (a && b) {
      const x = await go({ minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', ciphers: a + ':' + b + ':@SECLEVEL=0' }), y = await go({ minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', ciphers: b + ':' + a + ':@SECLEVEL=0' });
      if (x.state === 'accepted' && y.state === 'accepted') out.order = x.cipher === y.cipher ? { state: 'server', why: 'the server chose ' + x.cipher + ' whatever the client\'s order' } : { state: 'client', why: 'the server followed the client\'s order (' + x.cipher + ' / ' + y.cipher + ')' };
      else out.order = { state: 'not-determinable', why: 'the order probes were not read' };
    }
  }
  // 5. TLS 1.3 groups, one at a time
  const t13 = out.protocols.tls13 && out.protocols.tls13.state;
  for (const [k, g] of Object.entries(GROUPS)) {
    if (!caps.groups[k]) { out.groups[k] = notTestable(g.label); continue; }
    if (t13 !== 'accepted') { out.groups[k] = t13 === 'refused' ? { state: 'refused', why: 'TLS 1.3 is not accepted' } : { state: 'not-read', why: 'TLS 1.3 was not read' }; continue; }
    const r = await go({ minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: g.name });
    out.groups[k] = r.state === 'accepted' ? { state: 'accepted' } : r.state === 'refused' ? { state: 'refused' } : { state: 'not-read', why: r.why };
  }
  // hybrid PQ: yes when a hybrid group was accepted; no when every testable hybrid group was refused; otherwise not testable / not read
  const pq = Object.keys(GROUPS).filter((k) => GROUPS[k].pq).map((k) => out.groups[k].state);
  out.hybrid_pq = pq.includes('accepted') ? 'yes' : pq.includes('refused') && pq.every((s) => s === 'refused' || s === 'not-testable') ? 'no' : pq.every((s) => s === 'not-testable') ? 'not-testable' : 'not-read';
  // 6. HSTS on HTTPS ports
  const httpPort = opts.http !== undefined ? !!opts.http : !NON_HTTP.has(Number(port));
  if (!httpPort) out.hsts = { state: 'not-applicable', why: 'port ' + port + ' is not an HTTPS service' };
  else if (Date.now() > deadline) out.hsts = { state: 'error', why: 'not read: endpoint time limit' };
  else if (budget.left <= 0) out.hsts = { state: 'error', why: 'not read: run budget reached' };
  else { budget.left--; n++; out.hsts = await hsts(host, port, name, T); }
  out.handshakes = n; out.ms = Date.now() - start;
  return out;
}

module.exports = { probeEndpoint, capabilities, certAlgs, PROTOCOLS, SUITES, GROUPS, NON_HTTP };
