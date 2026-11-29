// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// The HTTPS certificate a device presents, to show a person before it is pinned with the device's API key (FortiGate / Palo Alto):
//   peek(host, port) → Node's peer certificate; a TLS handshake only - no request is sent, nothing is trusted here
//   describe(cert, host, port) → { fingerprint256 'AA:BB:…', subject, issuer, valid_to, self_signed, host, port }  (throws when none)
// Callers restrict who may ask (administrators) and where (an inventory device, or a FortiGate an administrator is adding).
const tls = require('node:tls');
const net = require('node:net');

function peek(host, port) {
  return new Promise((ok, bad) => { let done = false;
    const s = tls.connect({ host, port, rejectUnauthorized: false, servername: net.isIP(host) ? undefined : host, timeout: 6000 }, () => { if (done) return; done = true; const c = s.getPeerCertificate() || {}; s.end(); ok(c); });
    s.on('timeout', () => { if (done) return; done = true; s.destroy(); bad(Object.assign(new Error('no answer from ' + host + ':' + port + ' within 6 s - check that HTTPS is open from the SIEM'), { status: 504 })); });
    s.on('error', (e) => { if (done) return; done = true; bad(Object.assign(new Error(host + ':' + port + ': ' + String(e.code || e.message).slice(0, 80)), { status: 502 })); });
  });
}
function describe(c, host, port) {
  const fp = String((c && c.fingerprint256) || '').toUpperCase(), dn = (o) => (o && (o.CN || o.O)) || '';
  if (!/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(fp)) throw Object.assign(new Error(host + ' presented no certificate'), { status: 502 });
  return { fingerprint256: fp, subject: String(dn(c.subject)).slice(0, 120), issuer: String(dn(c.issuer)).slice(0, 120), valid_to: c.valid_to || null, self_signed: !!(c.subject && c.issuer && dn(c.subject) === dn(c.issuer)), host, port };
}
module.exports = { peek, describe };
