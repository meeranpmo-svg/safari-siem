// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Cryptographic facts of the network fleet, READ-ONLY, for IT Asset Management's TLS checks and Post-Quantum Readiness
 * (sentra-itam engine/cert-tls.js and engine/pqc.js read GET {P}/netops/crypto-facts through the SIEM link).
 *   FortiGate   through the same FortiManager / standalone read as the Firewall & Security Device Audit (fmg.readAudit, GET paths
 *               only, secrets removed there): system global (admin-https-ssl-versions, strong-crypto, ssl-min-proto-version),
 *               SSL-VPN settings (ssl-min-proto-ver / ssl-max-proto-ver) and the IPsec tunnels - phase 1 (proposal, dhgrp, the
 *               IKEv2 additional key exchanges addke1..7, ike-version, mode, authmethod) and phase 2 (proposal, dhgrp, pfs).
 *               Only those fields are kept: no pre-shared key, no certificate, no peer secret ever reaches this snapshot. A
 *               section the API profile may not read is "not read" with the reason, never "none".
 *   SSH         the host key an administrator trusted for each network device (netops/cli.js, netops_ssh_hostkeys): its type,
 *               the RSA size from the public key, and the key exchange / cipher the platform's SSH hello agreed when the key
 *               was read (cli-helper.py hostkey; null = not read - the key was trusted before this was recorded)
 *   GET  {P}/netops/crypto-facts            analyst   the last FortiGate read + the SSH facts (read now)
 *   POST {P}/netops/crypto-facts/refresh    operator  read the FortiGates again now                                   audited
 * The FortiGate read runs 5 min after start and every 6 h through guard() (rescheduled in finally). Nothing here changes a device.
 */
const { body } = require('../util/check');
const { HttpError, wrap, audit, prefixOf } = require('../soc/routeutil');
const { guard } = require('../util/errors');

const SECTIONS = ['global', 'sslvpn', 'phase1', 'phase2'];
const s = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, n || 120);
const arr = (v) => (Array.isArray(v) ? v : []);
const nm = (v) => (v && typeof v === 'object' ? s(v.name || v.q_origin_key, 80) : s(v, 80));

// only the crypto fields of each section (an allow-list: nothing else from the device is kept)
function pick(sections, unread) {
  const g = sections.global || null, v = sections.sslvpn || null;
  const out = { global: null, sslvpn: null, phase1: null, phase2: null, unread: {} };
  if (g && typeof g === 'object') out.global = { 'admin-https-ssl-versions': s(g['admin-https-ssl-versions'], 60), 'strong-crypto': s(g['strong-crypto'], 10), 'ssl-min-proto-version': s(g['ssl-min-proto-version'], 20), 'admin-https-ssl-ciphersuites': s(g['admin-https-ssl-ciphersuites'], 400) };
  if (v && typeof v === 'object') out.sslvpn = { status: s(v.status, 10), 'ssl-min-proto-ver': s(v['ssl-min-proto-ver'], 20), 'ssl-max-proto-ver': s(v['ssl-max-proto-ver'], 20), algorithm: s(v.algorithm, 20), 'source-interface': arr(v['source-interface']).map(nm).slice(0, 10) };
  if (sections.phase1 !== undefined) {
    out.phase1 = arr(sections.phase1).slice(0, 200).map((p) => {
      const ake = []; for (let i = 1; i <= 7; i++) { const x = s(p['addke' + i], 80); if (x) ake.push(x); }
      return { name: s(p.name, 80), interface: nm(arr(p.interface)[0] || p.interface), 'ike-version': s(p['ike-version'], 4), mode: s(p.mode, 20), proposal: s(p.proposal, 300), dhgrp: s(p.dhgrp, 80), addke: ake, authmethod: s(p.authmethod, 20), 'remote-gw': s(p['remote-gw'], 45) };
    });
  }
  if (sections.phase2 !== undefined) out.phase2 = arr(sections.phase2).slice(0, 400).map((p) => ({ name: s(p.name, 80), phase1name: s(p.phase1name, 80), proposal: s(p.proposal, 300), dhgrp: s(p.dhgrp, 80), pfs: s(p.pfs, 10) }));
  for (const k of SECTIONS) if (unread && unread[k] !== undefined) out.unread[k] = s(unread[k], 160);
  return out;
}

// the RSA modulus size from an SSH public key blob (string type, then e, then n - RFC 4253); null when not RSA or unreadable
function rsaBits(type, b64) {
  if (!/^ssh-rsa$|^rsa-sha2-/.test(String(type || ''))) return null;
  try {
    const b = Buffer.from(String(b64 || ''), 'base64'); let p = 0;
    const next = () => { const n = b.readUInt32BE(p); p += 4; const v = b.slice(p, p + n); p += n; return v; };
    next(); next(); const n = next(); let i = 0; while (i < n.length && n[i] === 0) i++;
    return (n.length - i) * 8 - Math.clz32(n[i]) + 24;
  } catch (e) { return null; /* a malformed key blob: the size is not read */ }
}

function createCryptoFacts({ fmg, inventory, state, log, now }) {
  const NOW = now || Date.now, snap = state.collection('netops_crypto_facts'), L = log || { every() {}, warn() {} };
  const iso = () => new Date(NOW()).toISOString();
  async function refresh(by) {
    const F = typeof fmg === 'function' ? fmg() : fmg;
    if (!F || typeof F.readAudit !== 'function') { const r = { id: 'fortigate', at: iso(), by, read: false, why: 'FortiManager (or a standalone FortiGate) is not connected - connect it in FortiGate Fleet settings', devices: [] }; snap.put(r); return r; }
    let R;
    try { R = await F.readAudit(SECTIONS); }
    catch (e) {
      if (L.every) L.every('crypto-facts:read', 3600000, 'warn', 'crypto facts: the FortiGates could not be read', { err: s(e.message, 200) });
      const prev = snap.get('fortigate'); const r = Object.assign({}, prev || { devices: [] }, { id: 'fortigate', at: prev ? prev.at : null, tried_at: iso(), read: !!(prev && prev.read), why: 'the last read failed: ' + s(e.message, 160) }); snap.put(r); return r;
    }
    const devices = R.map((d) => Object.assign({ id: s(d.dev && (d.dev.id || d.dev.name), 80), name: s(d.dev && d.dev.name, 80), ip: s(d.dev && d.dev.ip, 45), model: s(d.dev && d.dev.model, 60), firmware: s(d.dev && d.dev.firmware, 30) }, pick(d.sections || {}, d.unread || {})));
    const r = { id: 'fortigate', at: iso(), by, read: true, why: devices.length ? '' : 'no FortiGate is up in the fleet', devices };
    snap.put(r); return r;
  }
  function ssh() {
    const keys = state.collection('netops_ssh_hostkeys');
    const devs = (inventory && typeof inventory.list === 'function' ? inventory.list() : []) || [];
    return devs.filter((d) => ['cisco-ios', 'cisco-asa', 'h3c-comware', 'fortigate', 'paloalto', 'other'].includes(d.vendor)).map((d) => {
      const k = keys.get(d.id);
      return { id: d.id, name: s(d.name, 80), ip: s(d.ip, 45), vendor: d.vendor, role: d.role || '', site: s(d.site, 80),
        host_key_type: k ? s(k.type, 40) : null, host_key_bits: k ? rsaBits(k.type, k.key) : null, kex: k && k.kex ? s(k.kex, 80) : null, cipher: k && k.cipher ? s(k.cipher, 60) : null,
        trusted_at: k && k.at ? new Date(k.at).toISOString() : null, why: k ? (k.kex ? '' : 'key exchange not recorded (the host key was trusted before it was) - read and trust the host key again to record it') : 'the SSH host key is not trusted yet (Network Engineer -> SSH host key)' };
    });
  }
  function view() {
    const fg = snap.get('fortigate');
    return { at: iso(), fortigate: fg || { read: false, why: 'not read yet - the first read runs 5 minutes after the SIEM starts (or Refresh)', devices: [] }, ssh: { read: true, devices: ssh() } };
  }
  return { refresh, view, ssh, pick, rsaBits };
}

function register(api, deps) {
  if (!deps.state) return null;
  const P = prefixOf(deps), N = deps.netopsInstance || {};
  const X = createCryptoFacts({ fmg: () => deps.fmgApi || null, inventory: N.inventory || null, state: deps.state, log: deps.log, now: deps.now });
  deps.cryptoFacts = X;
  api.route('GET', `${P}/netops/crypto-facts`, wrap(deps, 'analyst', () => X.view()));
  api.route('POST', `${P}/netops/crypto-facts/refresh`, wrap(deps, 'operator', async (ctx) => {
    body(ctx.body || {}).done();
    const r = await X.refresh(ctx.user);
    if (!r.read && !r.devices.length && /not connected/.test(r.why)) throw new HttpError(409, r.why);
    audit(ctx, 'netops.crypto_facts.refresh', 'fortigate', { devices: r.devices.length, read: r.read });
    return X.view();
  }));
  if (!deps.noTimers && !deps.noTimer) {
    let stopped = false;
    const job = guard('netops.crypto_facts', () => X.refresh('system:crypto-facts'));
    const loop = async (delay) => { const t = setTimeout(async () => { try { await job(); } finally { if (!stopped) loop(6 * 3600000); } }, delay); if (t.unref) t.unref(); };
    loop(5 * 60000);
    X.stop = () => { stopped = true; };
  }
  return X;
}

module.exports = { register, createCryptoFacts, pick, rsaBits, SECTIONS };
