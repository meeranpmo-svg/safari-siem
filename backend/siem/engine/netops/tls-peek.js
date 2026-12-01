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
    let tcp = false; s.on('connect', () => { tcp = true; });   // the TCP connection is up; the TLS handshake comes after
    s.on('timeout', () => { if (done) return; done = true; s.destroy();
      if (tcp) return bad(Object.assign(new Error(host + ':' + port + ' accepted the connection but sent no HTTPS (TLS) handshake within 6 s - this port is open but it is not the FortiGate\'s HTTPS admin answering the SIEM: a virtual IP / port forward on ' + port + ' sends it to another server, or the FortiGate drops the handshake from this address (the API admin\'s trusted hosts, a local-in policy, an IPS / DoS policy). Check on the FortiGate: show firewall vip | grep -A6 ' + port + ', and diagnose sniffer packet any \'host <SIEM address> and port ' + port + '\' 4 20'), { status: 504, code: 'TLS_SILENT' }));
      bad(Object.assign(new Error('no answer from ' + host + ':' + port + ' within 6 s - the packets are dropped, not refused: the address is not the FortiGate interface that faces the SIEM, or HTTPS admin access is not enabled on that interface, or the HTTPS admin port is not ' + port + ' (with SSL VPN on 443 it is often 4443 / 8443 / 10443), or a local-in policy / trusted hosts drop the SIEM\'s address'), { status: 504 })); });
    s.on('error', (e) => { if (done) return; done = true; bad(Object.assign(new Error(why(host, port, e)), { status: 502, code: e.code || null })); });
  });
}
// what a failed handshake means and what to check - the code alone ("ECONNRESET") tells a person nothing
function why(host, port, e) {
  const c = String((e && e.code) || ''), hp = host + ':' + port;
  if (c === 'ECONNREFUSED') return hp + ' refused the connection: nothing listens on that port. A FortiGate with SSL VPN on 443 has its HTTPS admin on another port (System → Settings → HTTPS port, often 4443 / 8443 / 10443) - put that port in the form';
  if (c === 'ECONNRESET' || c === 'EPIPE') return hp + ' closed the connection during the handshake: HTTPS admin access is not allowed from the SIEM - enable HTTPS on the interface the SIEM reaches (Network → Interfaces → Administrative access) and check a local-in policy or trusted hosts do not drop it';
  if (c === 'EHOSTUNREACH' || c === 'ENETUNREACH') return 'no route from the SIEM to ' + host + ' - check the routing / VPN between the SIEM and that site';
  if (c === 'ENOTFOUND' || c === 'EAI_AGAIN') return host + ' does not resolve from the SIEM - check the DDNS name, or use the address';
  if (/EPROTO|WRONG_VERSION|SSL|TLS/i.test(c + ' ' + ((e && e.message) || ''))) return hp + ' answered, but not with HTTPS (TLS) - check the port is the FortiGate\'s HTTPS admin port, not HTTP or another service';
  return hp + ': ' + String(c || (e && e.message) || 'connection failed').slice(0, 80);
}
function describe(c, host, port) {
  const fp = String((c && c.fingerprint256) || '').toUpperCase(), dn = (o) => (o && (o.CN || o.O)) || '';
  if (!/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(fp)) throw Object.assign(new Error(host + ' presented no certificate'), { status: 502 });
  return { fingerprint256: fp, subject: String(dn(c.subject)).slice(0, 120), issuer: String(dn(c.issuer)).slice(0, 120), valid_to: c.valid_to || null, self_signed: !!(c.subject && c.issuer && dn(c.subject) === dn(c.issuer)), host, port };
}
module.exports = { peek, describe, why };
