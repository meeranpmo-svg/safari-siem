// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Patch feed - the network firmware the SIEM already reads, in one compact read for IT Asset Management's Unified Patch
 * Management (backend/itam/engine/patch-hub.js). It reads what the other modules hold and polls nothing of its own:
 *   switches    H3C Switch Manager (netops/h3c.js firmware()): model, Comware version / release, the target per model, behind,
 *               when it was read, whether the switch can be read (read-only SSH + trusted host key), its open upgrade plan
 *   fortigates  the FortiGate fleet (netops/fmg.js fleet(): FortiManager and standalone) and the LAN FortiGates (fgt-admin.js
 *               lanFortigates): model, FortiOS, the target per model (set in FortiGate Administration, with or without FortiManager), what FortiGuard offers for the branch
 *               (monitor/system/firmware - read by fmg.js every 6 h), licence / FortiGuard expiry dates, the connection and the
 *               last read error with cert_error when it is the pinned certificate (Re-pin), the open firmware-upgrade plan
 *   wireless    H3C Wireless (netops/h3c-wlan.js): each controller's version from "display version" and each AP's model and
 *               software version from "display wlan ap all verbose" - parsed by key names and NOT YET VERIFIED against a real
 *               WX2880X: a section the parser did not recognise comes back as "not parsed" with its note, never a guessed version
 * Nothing here changes a device: upgrades stay in each area's four-eyes plans. No personal data (device facts only).
 *   GET {P}/netops/patch-feed     viewer (read)
 */
const { wrap, prefixOf } = require('../soc/routeutil');

const CERT = /does not match the pinned fingerprint|certificate|self[- ]signed|unable to verify|unable to get (local )?issuer|CERT_|UNABLE_TO_VERIFY/i;
const clip = (s, n) => String(s == null ? '' : s).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n || 200);

function createPatchFeed(deps) {
  const now = deps.now || Date.now, L = deps.log || { warn() {} };
  // each part read on its own: one that is not installed or fails is said, the others still come back
  function part(name, fn) {
    try { return fn(); } catch (e) { if (L.every) L.every('patch-feed.' + name, 600000, 'warn', 'patch feed: ' + name + ' not read', { err: clip(e.message, 160) }); else L.warn('patch feed: ' + name + ' not read', { err: clip(e.message, 160) }); return { state: 'error', why: name + ' could not be read: ' + clip(e.message, 160) }; }
  }
  function switches() {
    const H = deps.h3cInstance;
    if (!H || typeof H.firmware !== 'function') return { state: 'not_installed', why: 'H3C Switch Manager is not on this SIEM' };
    const f = H.firmware(), open = (f.plans || []).filter((p) => ['proposed', 'approved', 'verifying', 'failed'].includes(p.status));
    const planOf = (id) => { const p = open.find((x) => (x.switches || []).includes(id)); return p ? { id: p.id, status: p.status, target: p.target, window: p.window || null } : null; };
    return { state: 'live', targets: f.targets || {}, items: (f.switches || []).map((s) => ({ id: s.id, name: s.name, ip: s.ip, site: s.site, model: s.model, version: s.version, release: s.release, comware: s.comware,
      target: s.target, behind: !!s.behind, read_at: s.read_at, can_read: !!s.can_read, plan: planOf(s.id) })) };
  }
  function fortigates() {
    const F = deps.fmgApi, N = deps.netopsInstance, out = { state: 'live', items: [], status: null, targets: {} };
    let fl = null;
    if (F && F.status && F.status().configured) { fl = F.fleet(); out.status = { configured: true, last_poll_at: fl.status.last_poll_at || null, last_error: clip(fl.status.last_error, 600) }; }
    let lan = [];
    if (N && N.inventory && N.poller) { const A = require('./fgt-admin'); lan = A.dedupLan(fl ? fl.devices : [], A.lanFortigates(N.inventory.list(), (id) => N.poller.snapshot(id), now())); }
    if (!fl && !lan.length) return { state: 'not_connected', why: 'no FortiGate is connected to the SIEM (Integration Hub → Fortinet FortiGate: FortiManager, standalone or on the LAN)' };
    const models = new Map(((fl && fl.models) || []).map((m) => [m.model, m]));
    // the FortiOS target per model an administrator set (FortiGate Administration -> Firmware targets): it applies to every
    // FortiGate - through FortiManager, standalone or on the LAN - with or without FortiManager
    const T = F && typeof F.targets === 'function' ? F.targets() : {};
    const plans = F && F.changes ? F.changes().filter((c) => c.type === 'firmware-upgrade' && ['proposed', 'approved', 'running', 'verifying', 'failed'].includes(c.status)) : [];
    // the poll's error line is "<device>: <why> · <device>: <why>" for standalone FortiGates; FortiManager-wide errors have no name
    const errs = String((fl && fl.status.last_error) || '').split(' · ').map((x) => { const m = /^([^:]{1,64}):\s*(.+)$/.exec(x); return m ? { name: m[1], why: m[2] } : null; }).filter(Boolean);
    const one = (d) => {
      const m = models.get(d.model) || {}, own = errs.find((x) => x.name === d.name), pe = d.poll && d.poll.errors && d.poll.errors[0];
      const err = d.conn === 'up' && d.firmware ? '' : clip((own && own.why) || pe || (d.findings || []).filter((x) => /offline|not-answering|no-api-key|not-read/.test(x.code)).map((x) => x.title)[0] || '', 300);
      const p = plans.find((c) => (c.devices || []).includes(d.name));
      return { id: d.id, name: d.name, serial: d.serial || '', model: d.model || '', firmware: d.firmware || '', via: d.via || 'fortimanager', conn: d.conn || 'unknown', site: d.site || '', ip: d.ip || d.host || '',
        target: require('./fgt-admin').targetFor(d.model, T) || m.target || null, offered_branch: (d.fw && d.fw.latest_branch) || null, offered_latest: (d.fw && d.fw.latest) || null, offer_read_at: (d.fw && d.fw.at) || null,
        licences: (d.licences || []).map((l) => ({ name: clip(l.name || l.type, 60), expires: l.expires ? String(l.expires).slice(0, 10) : null, status: clip(l.status, 30) })).slice(0, 40),
        error: err, cert_error: !!err && CERT.test(err), plan: p ? { id: p.id, status: p.status, target: p.version || null, window: p.window || null } : null };
    };
    out.items = ((fl && fl.devices) || []).concat(lan).map(one);
    for (const m of (fl && fl.models) || []) if (m.target) out.targets[m.model] = m.target;
    Object.assign(out.targets, T);
    out.advisories = { connected: false, why: 'FortiGuard PSIRT advisory feed not connected - the target per model and the administrator\'s baseline / minimum per FortiOS train stand in' };
    return out;
  }
  function wireless() {
    const W = deps.h3cWlan;
    if (!W || typeof W.view !== 'function') return { state: 'not_installed', why: 'H3C Wireless is not on this SIEM' };
    const v = W.view('viewer');
    if (!v.configured) return { state: 'not_connected', why: 'no H3C wireless controller yet (Integration Hub → H3C wireless controllers: its IP and a read-only SSH login)' };
    return { state: 'live', verified: false, note: 'Versions are parsed from "display version" and "display wlan ap all verbose" by key names - the parser is not yet verified against a real WX2880X; a section it did not recognise is "not parsed".',
      controllers: (v.controllers || []).map((c) => ({ id: c.id, name: c.name, ip: c.ip, site: c.site, at: c.at, error: clip(c.error, 300), ssh: !!c.ssh, hostkey: !!c.hostkey,
        model: (c.system && c.system.model) || '', version: (c.system && (c.system.release || c.system.version)) || '', version_raw: (c.system && c.system.version) || '', parsed: !!(c.system && c.system.parsed), note: (c.system && c.system.note) || '' })),
      aps: (v.aps || []).map((a) => ({ name: a.name, controller: a.controller || '', model: a.model || '', state: a.state, ip: a.ip || '', group: a.group || '', version: a.version || '', version_raw: a.version_raw || '' })),
      ap_versions: (v.sections && v.sections.apver) || null };
  }
  function feed() {
    return { at: new Date(now()).toISOString(), switches: part('switches', switches), fortigates: part('fortigates', fortigates), wireless: part('wireless', wireless),
      note: 'Read from what the SIEM already holds; nothing is polled for it and nothing is changed. Upgrades are four-eyes plans on each area\'s page.' };
  }
  return { feed, CERT };
}

function register(api, deps) {
  const P = prefixOf(deps), X = createPatchFeed(deps);
  deps.patchFeed = X;
  api.route('GET', `${P}/netops/patch-feed`, wrap(deps, 'viewer', () => X.feed()));
}

module.exports = { register, createPatchFeed, CERT };
