// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Trusted syslog relays - another collector (e.g. a NewEvol log collector during the parallel run) that forwards what its devices
 * send. The sender IP is the collector's, so the ORIGINAL device is read from the message itself (pure, no I/O):
 *   unwrap(line) → { host, ip, line, via }
 *     host / ip  the original device: the syslog header's host (RFC 3164 or RFC 5424); when the collector wrapped the original
 *                message in its own header (its header, then "<pri>..." again) the INNER header wins and the inner message is
 *                what is parsed; without a usable header, the device name the message itself carries (FortiGate devname=,
 *                CEF dvchost= / dvc=)
 *     line       what the parsers get: the innermost original message
 *     via        'header' | 'inner' | 'devname' | 'none' - how the device was found (shown on the source)
 * Only sources registered as type "syslog-relay" are unwrapped: from any other sender the host in a header is never trusted
 * to re-attribute events (a device could otherwise claim to be another).
 */
const net = require('node:net');

const R5424 = /^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|\[(?:[^\]\\]|\\.)*\](?:\[(?:[^\]\\]|\\.)*\])*) ?([\s\S]*)$/;
const R3164 = /^<(\d{1,3})>(?:[A-Z][a-z]{2} {1,2}\d{1,2} \d{2}:\d{2}:\d{2}(?:\.\d+)?|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)(?: \d{4})? (\S+) ([\s\S]*)$/;
const HOST_OK = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$/;
// a token in the host position that is really the start of the message: an app tag ("sshd[12]:"), key=value, JSON, CEF
const NOT_HOST = (t) => /[:=\]{|]$|=|^\{|^CEF:|^LEEF:|\[\d+\]/.test(t) || !HOST_OK.test(t) || /^-$/.test(t);

function header(line) {
  let m = R5424.exec(line); if (m) return { host: m[3] === '-' ? '' : m[3], rest: m[8] };
  m = R3164.exec(line); if (m) return NOT_HOST(m[2]) ? { host: '', rest: m[2] + ' ' + m[3] } : { host: m[2], rest: m[3] };
  return null;
}
function fromBody(s) {   // the device a message names itself
  let m = /\bdevname="?([A-Za-z0-9._-]{1,64})"?/.exec(s); if (m) return { host: m[1], via: 'devname' };
  m = /\bdvchost=([A-Za-z0-9._-]{1,128})/.exec(s); if (m) return { host: m[1], via: 'devname' };
  m = /\bdvc=(\d{1,3}(?:\.\d{1,3}){3})\b/.exec(s); if (m) return { host: m[1], via: 'devname' };
  return null;
}
function unwrap(line) {
  let cur = String(line == null ? '' : line), host = '', via = 'none', wrapped = false, innerHost = '';
  for (let depth = 0; depth < 3; depth++) {
    const h = header(cur);
    if (!h) break;
    const inner = /^<\d{1,3}>/.test(h.rest);
    if (h.host) { host = h.host; via = depth ? 'inner' : 'header'; if (depth) innerHost = h.host; }
    if (!inner) break;
    wrapped = true; cur = h.rest;   // the collector's own header around the original: parse the original
  }
  // inside a wrapper the original's own name beats the collector's header; without a header at all it is the only name
  if ((wrapped && !innerHost) || !host) { const b = fromBody(cur); if (b) { host = b.host; via = b.via; } }
  const ip = net.isIP(host) ? host.toLowerCase() : '';
  return { host: host.slice(0, 253), ip, line: cur, via };
}

module.exports = { unwrap };
