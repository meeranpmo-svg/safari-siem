// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Network device onboarding assistant (Integration Hub → "Add network device") and where each device syncs.
 * From the field: "having issues with network devices I wanted to on board them - build a help to easily in the integration hub as
 * well as it has to sync concerning area". One assistant per device type walks the person through the steps; each step is CHECKED by
 * the platform (pass / fail / not checked) with a plain-language fix, and the progress per device is stored and audited, so the
 * assistant resumes where it stopped. Registered after netops/routes.js, h3c.js, h3c-wlan.js and patch-feed.js (reads their
 * instances at request time).
 *   types   H3C switch, H3C wireless controller (WX), FortiGate, and the other onboard.js vendors (Palo Alto, Genian NAC, Cisco UCS,
 *           Cisco IOS switch / router, Cisco ASA)
 *   steps   1 identity  name, management IP, site, role: no duplicate IP or name; a public IP only when the admin confirms it
 *           2 reach     a TCP connect from the platform server to the SSH port (API port for the API vendors) - read-only, no login;
 *                       timed out / refused / unreachable each with its own fix (naming the platform server's address)
 *           3 account   the exact commands the PERSON pastes on the device to create the read-only account (never sent from here)
 *           4 credentials  the existing flow: PUT /netops/devices/:id/credentials → inventory.setCredentials (sealed, never returned)
 *           5 hostkey   the SSH host key read, compared and trusted by an administrator (cli.js routes) - or the FortiGate's
 *                       certificate pinned (tls/peek + the credential pin)
 *           6 login     ONE short read-only command (display version / show version; the FortiGate status API through the poller);
 *                       each failure mapped to its fix (auth, host key, timeout, interrupted, helper missing, privilege 15)
 *           7 logs      optional: syslog (Log Sources & Agents) and sFlow (NetFlow Analytics) - the device lines and whether logs arrive
 *           8 sync      the first read of every concerned area, then the checklist of where the device appears with each state
 *   areas   H3C switch: Switch Manager, Switch Port Map, Rogue Detection, Patch Management, Network Map, syslog, sFlow
 *           WX: H3C Wireless, Patch Management, Operations Command (wireless status), syslog
 *           FortiGate: the poller (DHCP / ARP, interfaces), FortiGate Administration, Rogue Detection, Patch Management, certificate pin, syslog
 *   sync    "Sync now" runs the area reads in the background, one after another (one SSH session at a time per device; cli.js busy locks
 *           and each area's single-flight are respected); the result per area is kept
 *   why     the troubleshooter: rules in code (no AI) from the last error, its kind and the per-command timings - cause and next step
 *   catch-up  about 2 minutes after the engine starts, a device whose last read was interrupted by the stop / restart, or that has no
 *           read since the start, is read again (staggered), instead of waiting a full poll interval
 * Collectors are READ-ONLY: nothing here sends a configuration command to a device. No password is logged or returned.
 *   GET  {P}/netops/net-onboard                          any signed-in user  types, devices with steps + where they sync (counts, names)
 *   GET  {P}/netops/onboarding/summary                   any signed-in user  counts-only summary for Operations Command
 *   GET  {P}/netops/net-onboard/devices/:id              any signed-in user  one device: steps, areas, sync progress
 *   GET  {P}/netops/net-onboard/devices/:id/commands     operator  the device-side commands (account, syslog, sFlow) - no secret
 *   GET  {P}/netops/net-onboard/devices/:id/why          analyst   the troubleshooter
 *   POST {P}/netops/net-onboard/start                    admin     {type, name, ip, site, role, confirm_public}       audited
 *   POST {P}/netops/net-onboard/bulk                     admin     {type, devices[{name, ip, site?, role?}], site?, role?, confirm_public?}
 *                                                                  several of one type, all checked first, no credential    audited
 *   POST {P}/netops/net-onboard/devices/:id/reach        operator  TCP reachability                                   audited
 *   POST {P}/netops/net-onboard/devices/:id/step         admin     {step: account|logs, state: done|skipped|reset}     audited
 *   POST {P}/netops/net-onboard/devices/:id/login-test   operator  one short read-only command                        audited
 *   POST {P}/netops/net-onboard/devices/:id/sync         operator  first sync / Sync now, in the background           audited
 */
const net = require('node:net');
const { HttpError, wrap, audit, prefixOf } = require('../soc/routeutil');
const { body, param } = require('../util/check');
const { guard } = require('../util/errors');
const CLIM = require('./cli');
const OB = require('./onboard');

const G = OB.GUIDES;
const TYPES = {
  'h3c-switch': { label: 'H3C switch (Comware)', vendor: 'h3c-comware', roles: ['core', 'distribution', 'access', 'router', 'branch-router'], role: 'access', access: 'ssh', port: 22, cmd: 'display version' },
  'h3c-wlc': { label: 'H3C wireless controller (WX)', vendor: 'h3c-comware', roles: ['wlc'], role: 'wlc', access: 'ssh', port: 22, cmd: 'display version' },
  fortigate: { label: 'FortiGate', vendor: 'fortigate', roles: G.fortigate.roles, role: 'firewall', access: 'api', port: 443 },
  paloalto: { label: G.paloalto.label, vendor: 'paloalto', roles: G.paloalto.roles, role: G.paloalto.role, access: 'api', port: 443 },
  genian: { label: G.genian.label, vendor: 'genian', roles: G.genian.roles, role: G.genian.role, access: 'api', port: 8443 },
  'cisco-ucs': { label: G['cisco-ucs'].label, vendor: 'cisco-ucs', roles: G['cisco-ucs'].roles, role: G['cisco-ucs'].role, access: 'api', port: 443 },
  'cisco-ios': { label: G['cisco-ios'].label, vendor: 'cisco-ios', roles: G['cisco-ios'].roles, role: G['cisco-ios'].role, access: 'ssh', port: 22, cmd: 'show version' },
  'cisco-asa': { label: G['cisco-asa'].label, vendor: 'cisco-asa', roles: G['cisco-asa'].roles, role: G['cisco-asa'].role, access: 'ssh', port: 22, cmd: 'show version' },
};
const STEPS = [['identity', 'Name, IP, site and role'], ['reach', 'Reachable from the platform server'], ['account', 'Read-only account on the device'], ['credentials', 'Credentials saved (sealed)'],
  ['hostkey', 'Host key / certificate trusted'], ['login', 'Login test'], ['logs', 'Logs to the SIEM (optional)'], ['sync', 'First sync into every area']];
const STEP_KEYS = STEPS.map((s) => s[0]);
const REQUIRED = ['identity', 'reach', 'account', 'credentials', 'hostkey', 'login'];
const AREA_LABEL = { switch_manager: 'Switch Manager', port_map: 'Port Map', rogue: 'Rogue', patch: 'Patch', netmap: 'Network Map', syslog: 'Syslog', sflow: 'sFlow', wireless: 'Wireless', ops: 'Operations Command',
  poller: 'Poller', fgt_admin: 'FortiGate Admin', cert: 'Certificate' };
const AREA_PAGE = { switch_manager: 'h3c-switches.html', port_map: 'switch-port-map.html', rogue: 'rogue-detection.html', patch: 'patch-management.html', netmap: 'network-map.html', syslog: 'connections.html#cn-onboard',
  sflow: 'flow-analytics.html', wireless: 'h3c-wireless.html', ops: 'ops-command.html', poller: 'network-dashboard.html', fgt_admin: 'fortigate-admin.html', cert: 'connections.html#cn-net' };
const OPTIONAL_AREAS = new Set(['syslog', 'sflow']);
const CERT = /does not match the pinned fingerprint|certificate|self[- ]signed|unable to verify|unable to get (local )?issuer|CERT_|UNABLE_TO_VERIFY/i;
const clip = (s, n) => String(s == null ? '' : s).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n || 300);
const bad = (msg, code = 400) => new HttpError(code, msg);
const H = 3600000, MIN = 60000;

function isPrivate(ip) {
  const p = String(ip).split('.').map(Number); if (p.length !== 4 || p.some((x) => !(x >= 0 && x <= 255))) return false;
  return p[0] === 10 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168);
}
function typeOf(d) {
  if (!d) return null;
  if (d.vendor === 'h3c-comware') return d.role === 'wlc' ? 'h3c-wlc' : 'h3c-switch';
  return TYPES[d.vendor] ? d.vendor : null;
}
const groupOf = (t) => (t === 'h3c-switch' || t === 'h3c-wlc' || t === 'fortigate' ? t : 'other');

/* ---------------------------------------------------------------- reachability (pure mapping + a TCP connect) */
// a TCP connect to the device's management port: nothing is sent, no login. code: open | timeout | refused | unreachable | error
function tcpProbe(host, port, timeoutMs = 4000) {
  return new Promise((ok) => {
    let done = false; const s = new net.Socket();
    const fin = (code, detail) => { if (done) return; done = true; try { s.destroy(); } catch (e) { /* already closed */ } ok({ code, detail: detail || '' }); };
    s.setTimeout(timeoutMs); s.once('connect', () => fin('open')); s.once('timeout', () => fin('timeout'));
    s.once('error', (e) => fin(e.code === 'ECONNREFUSED' ? 'refused' : /EHOSTUNREACH|ENETUNREACH|EHOSTDOWN/.test(e.code || '') ? 'unreachable' : e.code === 'ETIMEDOUT' ? 'timeout' : 'error', e.code || e.message));
    try { s.connect(port, host); } catch (e) { fin('error', e.message); }
  });
}
function reachText({ code, detail }, { ip, port, access, platformIp, ms }) {
  const pip = platformIp || 'the platform server', what = access === 'ssh' ? 'SSH' : 'HTTPS (API)';
  if (code === 'open') return { state: 'pass', detail: `${what} answers on ${ip}:${port} from the platform server${platformIp ? ' (' + platformIp + ')' : ''}${ms != null ? ' in ' + ms + ' ms' : ''}`, fix: null };
  if (code === 'timeout') return { state: 'fail', kind: 'timeout', detail: `No answer from ${ip}:${port} - the connection timed out: packets are dropped on the way.`,
    fix: `A firewall or the route between the platform server (${pip}) and the device's management IP ${ip} drops TCP ${port}. Allow ${pip} → ${ip} TCP ${port} in the firewall / ACL between them${access === 'ssh' ? ' and in the device\'s own SSH ACL (ssh server acl)' : ' and in the FortiGate\'s trusted hosts'}, and check the route to the management network.` };
  if (code === 'refused') return { state: 'fail', kind: 'refused', detail: `${ip} answered, but nothing listens on TCP ${port} (connection refused).`,
    fix: access === 'ssh' ? `${what} is not enabled on the device or runs on another port: on H3C "ssh server enable" (Comware), on Cisco "ip ssh version 2" with "transport input ssh" on the vty lines; or set the right SSH port with the login.`
      : `HTTPS administration is not enabled on that interface / port: on a FortiGate "set allowaccess https" on the management interface and check System → Settings → HTTPS port (often 443, 8443 or 10443).` };
  if (code === 'unreachable') return { state: 'fail', kind: 'unreachable', detail: `The network reports ${ip} as unreachable from the platform server (${detail || 'no route'}).`,
    fix: `The platform server (${pip}) has no route to ${ip}: check its gateway / static routes and that ${ip} is the device's management address.` };
  return { state: 'fail', kind: 'error', detail: `The connection to ${ip}:${port} failed: ${clip(detail, 120) || 'unknown error'}.`, fix: 'Check the management IP and port, then check again.' };
}

/* ---------------------------------------------------------------- failures → fixes (pure; the login test and the troubleshooter) */
function slowest(timings) { const t = (timings || []).filter((x) => Number.isFinite(x.ms)).sort((a, b) => b.ms - a.ms)[0]; return t ? t : null; }
// one failure (error text, kind, timings) → { rule, cause, next, step }
function diagnose({ error, kind, timings, type, platformIp } = {}) {
  const e = String(error || ''), k = String(kind || ''), pip = platformIp || 'the platform server', fgt = type === 'fortigate';
  const skipped = (timings || []).filter((x) => x.state === 'skipped'), slow = slowest(timings);
  if (k === 'interrupted' || CLIM.isInterrupted(e)) return { rule: 'interrupted', step: 'sync', cause: 'The read was interrupted: the SIEM service was stopped or restarted (an update, or a service restart) while it ran - not a fault of the device.',
    next: 'Nothing to do: the device is read again about 2 minutes after the service starts. If it repeats outside updates, check why the service restarts (Platform Health).' };
  if (k === 'hostkey-changed' || /DIFFERENT SSH host key/i.test(e)) return { rule: 'hostkey-changed', step: 'hostkey', cause: 'The device presented a different SSH host key than the trusted one, so the platform did not log in (device replaced or re-keyed, or someone in the middle).',
    next: 'Check on the device that it was replaced or re-keyed; then an administrator reads the new key, compares it and trusts it (step 5).' };
  if (k === 'hostkey-unknown' || /host key .*not trusted|not trusted yet/i.test(e)) return { rule: 'hostkey-unknown', step: 'hostkey', cause: 'The device\'s SSH host key is not trusted yet - the platform never sends a password before that.', next: 'An administrator reads the host key, compares it with the device and trusts it (step 5).' };
  if (k === 'no-login' || /no SSH login stored|credentials are not set/i.test(e)) return { rule: 'no-login', step: 'credentials', cause: 'No read-only login is saved for this device.', next: 'Save the read-only login (step 4) - it is stored sealed and never shown again.' };
  if (k === 'auth' || /login refused|authentication failed|wrong username|permission denied/i.test(e)) return { rule: 'auth', step: 'account', cause: 'The device refused the login: the password is wrong, or the user may not log in over SSH.',
    next: 'Check the password; on H3C the user needs "service-type ssh" and "authorization-attribute user-role network-operator" (step 3), on Cisco a privilege-1 user with SSH on the vty lines. Then save the login again (step 4).' };
  if (k === 'missing' || /netmiko|paramiko|python 3 is not installed|cannot start python/i.test(e)) return { rule: 'helper-missing', step: 'login', cause: 'The SSH helper on the platform server (Python with Netmiko) is not installed or not working.',
    next: 'Run the platform update (its step 2 sets up the helper); Platform Health shows the setup result. Nothing on the device needs to change.' };
  if (/took longer than \d+ s/i.test(e) || (skipped.length && slow)) return { rule: 'session-too-long', step: 'sync', cause: 'The SSH session ran past its time limit' + (slow ? '; the slowest command was "' + slow.command + '" (' + Math.round(slow.ms / 1000) + ' s)' : '') + (skipped.length ? ', and ' + skipped.length + ' command(s) were not run in time' : '') + '.',
    next: 'What was read is kept (the essentials are read first, the rest keeps its last good read, marked stale). If it repeats, check the device\'s CPU (display cpu-usage) and the link to it; a large MAC / ARP table on a core switch is the usual cause - reading again is safe.' };
  if (fgt && CERT.test(e)) return { rule: 'cert', step: 'hostkey', cause: 'The SIEM does not trust the FortiGate\'s certificate' + (/pinned/i.test(e) ? ' - it presents a different certificate than the pinned one (renewed?)' : '') + '.',
    next: 'Integration Hub → the FortiGate → Re-pin certificate: compare the certificate shown with the FortiGate and pin it (step 5).' };
  if (fgt && /\b401\b|\b403\b|unauthori|forbidden|api key|token/i.test(e)) return { rule: 'api-key', step: 'credentials', cause: 'The FortiGate refused the API key.',
    next: 'Check the REST API admin on the FortiGate: its trusted host must be the platform server (' + pip + '), its profile read-only; generate a new key if needed and save it again (step 4).' };
  if (/refused|ECONNREFUSED/i.test(e)) return { rule: 'refused', step: 'reach', cause: 'The device refused the connection: ' + (fgt ? 'HTTPS administration' : 'SSH') + ' is not enabled on that port.', next: 'Enable it on the device (step 2 says how) and check again.' };
  if (/no SSH answer|no answer|timed? ?out|ETIMEDOUT|EHOSTUNREACH|unreachable/i.test(e) || k === 'timeout') return { rule: 'timeout', step: 'reach', cause: 'The device did not answer on its management port from the platform server.',
    next: 'Allow the platform server (' + pip + ') to the device on TCP ' + (fgt ? 'the HTTPS admin port' : '22') + ' in the firewall / ACL between them, then check reachability again (step 2).' };
  if (/another SSH session|busy|429/i.test(e)) return { rule: 'busy', step: 'sync', cause: 'Another read of this device was running at the same time.', next: 'Nothing is wrong: sync again in a minute.' };
  if (/privilege 15|over-privileged/i.test(e)) return { rule: 'privilege', step: 'account', cause: 'The login has full configuration rights.', next: 'Use a read-only account (step 3) - the platform refuses an over-privileged one.' };
  return { rule: 'unknown', step: 'login', cause: e ? 'The last read failed: ' + clip(e, 200) : 'No reason was recorded.', next: 'Run the login test (step 6): it names the cause of a failing login.' };
}

function createNetOnboard(deps) {
  const N = deps.netopsInstance, state = deps.state, now = deps.now || Date.now, L = deps.log || { info() {}, warn() {} };
  if (!N || !state) throw new Error('net-onboard needs netops and state');
  const { inventory, poller, cli, portmap, rogue, netmap } = N;
  const PR = state.collection('netops_net_onboard');
  const probe = deps.netProbe || tcpProbe;
  const startedAt = now();
  const syncing = new Map();
  const h3c = () => deps.h3cInstance || null, wlan = () => deps.h3cWlan || null, pfeed = () => deps.patchFeed || null;
  const cfgPip = ((deps.config || {}).netops || {}).platform_ip || null;
  // the platform server's own address towards the device: a UDP "connect" picks the route and sends nothing
  const srcIp = deps.localIp || ((ip) => new Promise((ok) => { let s; const done = (v) => { try { s.close(); } catch (e) { /* never opened: nothing to free */ } ok(v); };
    try { s = require('node:dgram').createSocket('udp4'); s.on('error', () => done(null)); s.connect(9, ip, () => { let a = null; try { a = s.address().address; } catch (e) { a = null; /* not connected: no route */ } done(a); }); } catch (e) { ok(null); /* no route from here */ } }));
  async function platformIp(ip) { if (cfgPip) return cfgPip; if (!net.isIPv4(String(ip || ''))) return null; return Promise.race([srcIp(ip), new Promise((r) => { const t = setTimeout(() => r(null), 1500); if (t.unref) t.unref(); })]); }

  const dev = (id) => { const d = inventory.get(id); if (!d || !typeOf(d)) throw bad('network device not found', 404); return d; };
  const progress = (id) => PR.get(id) || { id, steps: {} };
  function saveStep(id, step, r, by) {
    const p = progress(id), cur = Object.assign({ at: now(), by: by || '' }, r);
    p.steps = Object.assign({}, p.steps, { [step]: cur }); p.updated = now(); p.by = by || p.by || ''; PR.put(p); return cur;
  }

  /* ---- step 1: identity (validated: no duplicate IP / name, a private IP or the admin confirms) */
  function validateIdentity(input) {
    const b = body(input || {}).oneOf('type', Object.keys(TYPES), { required: true }).str('name', { required: true, max: 64 }).str('ip', { required: true, max: 15 }).str('site', { max: 60 })
      .str('role', { max: 40 }).bool('confirm_public').done();
    const T = TYPES[b.type], name = b.name.trim();
    if (!/^[A-Za-z0-9][A-Za-z0-9 ._()-]{1,63}$/.test(name)) throw bad('name: 2-64 letters, digits, space . _ ( ) -');
    const id = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40);
    if (id.length < 2) throw bad('name: at least 2 letters or digits');
    if (!net.isIPv4(b.ip)) throw bad('ip: a management IPv4 address, like 10.0.1.2');
    const role = b.role || T.role; if (!T.roles.includes(role)) throw bad('role: a ' + T.label + ' is one of ' + T.roles.join(', '));
    const all = inventory.list(), sameIp = all.find((d) => d.ip === b.ip), sameName = all.find((d) => d.id === id || String(d.name || '').toLowerCase() === name.toLowerCase());
    if (sameIp) throw bad('ip: ' + b.ip + ' is already used by ' + sameIp.name + ' - open that device in the assistant instead');
    if (sameName) throw bad('name: "' + name + '" is already used (' + sameName.ip + ') - give this device another name');
    if (!isPrivate(b.ip) && !b.confirm_public) throw bad('confirm_public: ' + b.ip + ' is not a private (RFC 1918) address - a management IP on the internet is unusual; confirm it is right');
    return { type: b.type, T, id, name, ip: b.ip, site: (b.site || '').trim(), role, public_ip: !isPrivate(b.ip) };
  }
  /* ---- bulk add (FortiGate Administration, H3C Switch Manager): several devices of ONE type by name, management IP, site and role.
   * Every line is checked (the same identity checks as one device, no name or IP twice in the list) before anything is added; a
   * credential is never accepted here - each device's login / API key is entered on its own in the assistant (step 4, sealed). */
  const CRED = /key|token|pass|secret|cred|community|psk|user/i;
  async function bulk(input, who) {
    const b = body(input || {}).oneOf('type', Object.keys(TYPES), { required: true }).list('devices', { required: true, max: 50 }).str('site', { max: 60 }).str('role', { max: 40 }).bool('confirm_public', { def: false }).done();
    const rows = b.devices.map((x, i) => {
      if (!x || typeof x !== 'object' || Array.isArray(x)) throw bad(`devices[${i}] must be an object {name, ip, site?, role?}`);
      for (const k of Object.keys(x)) {
        if (CRED.test(k)) throw bad(`devices[${i}].${String(k).slice(0, 30)}: no credentials in a bulk add - each device's login is entered on its own in the assistant`);
        if (!['name', 'ip', 'site', 'role'].includes(k)) throw bad(`devices[${i}].${String(k).slice(0, 30)} is not a field (name, ip, site, role)`);
      }
      for (const k of ['name', 'ip', 'site', 'role']) if (x[k] != null && typeof x[k] !== 'string') throw bad(`devices[${i}].${k} must be text`);
      return { type: b.type, name: String(x.name || '').trim(), ip: String(x.ip || '').trim(), site: String(x.site || b.site || '').trim() || undefined, role: String(x.role || b.role || '').trim() || undefined, confirm_public: b.confirm_public };
    });
    const ips = new Set(), names = new Set();
    rows.forEach((r, i) => {
      try { validateIdentity(r); } catch (e) { throw bad(`devices[${i}].` + String(e.message || 'invalid'), typeof e.code === 'number' ? e.code : 400); }
      if (ips.has(r.ip)) throw bad(`devices[${i}].ip: ${r.ip} is listed twice`); ips.add(r.ip);
      const n = r.name.toLowerCase(); if (names.has(n)) throw bad(`devices[${i}].name: ${r.name} is listed twice`); names.add(n);
    });
    const added = [];
    for (const r of rows) { const d = await start(r, who); added.push({ id: d.id, name: d.name, ip: d.ip, site: d.site, role: d.role, link: 'connections.html?onboard=' + encodeURIComponent(d.id) + '&step=reach#netonboard' }); }
    return { type: b.type, added, note: 'Each device is in the inventory with its assistant started. Next, per device: reachability, the read-only account on the device, its login (entered there, sealed), the host key / certificate, the first read.' };
  }
  async function start(input, who) {
    const v = validateIdentity(input);
    const d = inventory.put({ id: v.id, name: v.name, vendor: v.T.vendor, ip: v.ip, site: v.site || 'Unassigned', role: v.role, poll: { ping: true, snmp: false, api: false } }, who.user);
    PR.put({ id: d.id, type: v.type, steps: {}, created: now(), by: who.user, updated: now() });
    saveStep(d.id, 'identity', { state: 'pass', detail: d.name + ' · ' + d.ip + ' · ' + d.site + ' · ' + d.role + (v.public_ip ? ' (public IP, confirmed)' : '') }, who.user);
    return device(d.id);
  }

  /* ---- step 2: reachability */
  function portOf(d) { const T = TYPES[typeOf(d)], c = inventory.credentials(d.id) || {}; return T.access === 'ssh' ? (c.ssh && c.ssh.port) || 22 : (c.api && c.api.port) || T.port; }
  async function reach(id, who) {
    const d = dev(id), T = TYPES[typeOf(d)], port = portOf(d), pip = await platformIp(d.ip), t0 = now();
    const r = await probe(d.api_host && T.access === 'api' ? d.api_host : d.ip, port, 4000);
    const x = reachText(r, { ip: d.ip, port, access: T.access, platformIp: pip, ms: now() - t0 });
    return saveStep(d.id, 'reach', Object.assign({ port, platform_ip: pip || '' }, x), who.user);
  }

  /* ---- step 3 / 7: the device-side commands (a person pastes them; never sent from here) */
  async function commands(id) {
    const d = dev(id), t = typeOf(d), pip = await platformIp(d.ip), P = pip || '<PLATFORM_IP>', blocks = [];
    const HS = require('./h3c');
    if (t === 'h3c-switch' || t === 'h3c-wlc') {
      let set = null, comware = 7;
      if (t === 'h3c-switch' && h3c()) { try { const s = await h3c().setup(d.id); comware = s.detected || 7; set = (s.sets && (s.sets[comware] || s.sets[7])) || null; } catch (e) { L.warn('net-onboard: H3C set-up not read', { device: d.id, err: clip(e.message, 160) }); } }
      if (!set) set = HS.setupCommands({ comware, platformIp: pip, siemIp: pip, agentIp: d.ip });
      blocks.push({ id: 'account', step: 'account', title: 'Create the read-only SSH user (Comware ' + comware + ', system view)', lines: set.ssh,
        note: 'Replace <SSH_PASS> with a password of your own - type it on the device and in step 4 only. user-role network-operator is read-only; never network-admin.' });
      if (comware === 7) blocks.push({ id: 'ssh-user', step: 'account', title: 'Only if the login is still refused: the SSH user\'s service and the vty lines', lines: ['system-view', 'ssh user zyb-ro service-type stelnet authentication-type password', 'line vty 0 63', ' authentication-mode scheme', ' protocol inbound ssh', ' quit', 'quit', 'save force'],
        note: '"line vty 0 63 / authentication-mode scheme" changes how EVERY login is checked - only when "display current-configuration | include authentication-mode" shows the vty lines do not use scheme yet.' });
      blocks.push({ id: 'syslog', step: 'logs', title: 'Syslog to the SIEM (optional)', lines: set.syslog, note: 'The device clock must be right (NTP) for the events to line up.' });
      if (t === 'h3c-switch' && set.sflow) blocks.push({ id: 'sflow', step: 'logs', title: 'sFlow to the SIEM\'s flow collector (optional, on the uplinks)', lines: set.sflow, note: '1 in 4096 packets - no load worth noting on the switch.' });
      blocks.push({ id: 'hostkey', step: 'hostkey', title: 'Compare the host key (on the platform server)', lines: ['ssh -o UserKnownHostsFile=/dev/null zyb-ro@' + d.ip], note: 'It prints "key fingerprint is SHA256:..." before asking anything - answer no, and compare it with the fingerprint shown in step 5.' });
    } else if (t === 'fortigate') {
      blocks.push({ id: 'account', step: 'account', title: 'A read-only REST API admin trusted from the platform server only (FortiOS CLI)', lines: ['config system accprofile', '    edit "zyb-read"', '        set secfabgrp read', '        set ftviewgrp read', '        set authgrp read', '        set sysgrp read',
        '        set netgrp read', '        set loggrp read', '        set fwgrp read', '        set vpngrp read', '        set utmgrp read', '        set wanoptgrp read', '        set wifi read', '    next', 'end',
        'config system api-user', '    edit "zyb-ro"', '        set accprofile "zyb-read"', '        set vdom "root"', '        config trusthost', '            edit 1', '                set ipv4-trusthost ' + P + ' 255.255.255.255', '            next', '        end', '    next', 'end', 'execute api-user generate-key zyb-ro'],
        note: 'The key is printed once: paste it in step 4. Trusted host = the platform server only; every permission read, none read-write.' });
      blocks.push({ id: 'syslog', step: 'logs', title: 'Syslog to the SIEM (optional, through syslogd2 so an existing destination stays)', lines: ['config log syslogd2 setting', '    set status enable', '    set server "' + P + '"', '    set port 5514', '    set mode udp', 'end'], note: 'Check with "diagnose log test".' });
    } else {
      const g = G[d.vendor];
      blocks.push({ id: 'account', step: 'account', title: 'The read-only account (' + g.label + ')', lines: g.account, note: 'Read-only only: onboarding refuses an over-privileged account.' });
      blocks.push({ id: 'syslog', step: 'logs', title: 'Logs to the SIEM (optional)', lines: g.logs(deps.config), note: '' });
    }
    return { device: d.id, type: t, platform_ip: pip || null, blocks };
  }

  /* ---- step 6: the login test - one short read-only command */
  async function loginTest(id, who) {
    const d = dev(id), t = typeOf(d), T = TYPES[t], pip = await platformIp(d.ip);
    if (T.access === 'ssh') {
      const sum = inventory.credentialSummary(d.id) || {};
      if (!sum.ssh) return saveStep(d.id, 'login', Object.assign({ state: 'fail' }, fixOf(diagnose({ kind: 'no-login', type: t }))), who.user);
      if (!cli.hostKey(d.id)) return saveStep(d.id, 'login', Object.assign({ state: 'fail' }, fixOf(diagnose({ kind: 'hostkey-unknown', type: t }))), who.user);
      try {
        const cmds = d.vendor === 'cisco-ios' ? ['show version', 'show privilege'] : [T.cmd];
        const r = await cli.run(d.id, cmds, { by: who.user, via: 'onboard-test' }), x = r.results[0] || {};
        if (x.error || x.skipped) return saveStep(d.id, 'login', Object.assign({ state: 'fail', ms: r.ms }, fixOf(diagnose({ error: x.error || x.skipped, type: t, platformIp: pip }))), who.user);
        const out = String(x.output || '');
        if (!out.trim() || /unrecognized|invalid input|denied|not authorized/i.test(out)) return saveStep(d.id, 'login', { state: 'fail', ms: r.ms, rule: 'no-read', detail: 'The login works, but "' + cmds[0] + '" returned: ' + clip(out, 160), fix: 'Give the user read rights (H3C: user-role network-operator; Cisco: privilege 1), then test again.' }, who.user);
        const ver = d.vendor === 'h3c-comware' ? require('./h3c').parseVersion(out) : { model: ((/^[Cc]isco (\S+)/m.exec(out) || [])[1] || ''), version: ((/Version ([^,\s]+)/.exec(out) || [])[1] || '') };
        const what = [ver.model, ver.version].filter(Boolean).join(' · ') || 'answered';
        if (d.vendor === 'cisco-ios') {
          const lvl = +((/privilege level is (\d+)/i.exec((r.results[1] || {}).output || '') || [])[1]);
          if (lvl >= 15) return saveStep(d.id, 'login', { state: 'warn', ms: r.ms, rule: 'privilege', detail: cmds[0] + ': ' + what + ' - but the login has privilege 15 (full configuration rights)', fix: 'Use "username zyb-ro privilege 1 secret …" (least privilege - onboarding.js refuses privilege 15), then test again.' }, who.user);
        }
        return saveStep(d.id, 'login', { state: 'pass', ms: r.ms, detail: cmds[0] + ': ' + what + (d.vendor === 'h3c-comware' ? '. The platform cannot read the user\'s role back - check it is network-operator (step 3); every command it sends is a "display" from a fixed list.' : '') }, who.user);
      } catch (e) {
        return saveStep(d.id, 'login', Object.assign({ state: CLIM.isInterrupted(e) ? 'warn' : 'fail', kind: e.kind || '' }, fixOf(diagnose({ error: e.message, kind: e.kind, type: t, platformIp: pip }))), who.user);
      }
    }
    // API vendors: the poller reads the status API (FortiGate: monitor/system/status first) with the saved key and pinned certificate
    const sum = inventory.credentialSummary(d.id) || {};
    if (!sum.api) return saveStep(d.id, 'login', Object.assign({ state: 'fail' }, fixOf(diagnose({ kind: 'no-login', type: t }))), who.user);
    try {
      const sn = await poller.pollDevice(d.id), errs = ((sn && sn.errors) || []).filter((x) => !/^ping|security checks|licences/.test(x)), api = sn && (sn.sources || []).includes('api'), sys = (sn && sn.system) || {};
      const statusErr = errs.find((x) => /status|api:/.test(x)) || (!api ? errs[0] : null);
      if (!api || statusErr) return saveStep(d.id, 'login', Object.assign({ state: 'fail' }, fixOf(diagnose({ error: statusErr || 'the API was not read', type: t, platformIp: pip }))), who.user);
      return saveStep(d.id, 'login', { state: 'pass', detail: 'status API: ' + ([sys.model, sys.version].filter(Boolean).join(' · ') || 'answered') + (errs.length ? ' (other parts: ' + clip(errs[0], 120) + ')' : '') }, who.user);
    } catch (e) { return saveStep(d.id, 'login', Object.assign({ state: 'fail' }, fixOf(diagnose({ error: e.message, type: t, platformIp: pip }))), who.user); }
  }
  const fixOf = (x) => ({ rule: x.rule, detail: x.cause, fix: x.next, fix_step: x.step });

  /* ---- what the other areas hold (read at request time; one fetch of each per call) */
  function views() {
    const memo = {}, once = (k, fn) => { if (!(k in memo)) { try { memo[k] = fn(); } catch (e) { memo[k] = null; L.warn('net-onboard: ' + k + ' not read', { err: clip(e.message, 160) }); } } return memo[k]; };
    return {
      fleet: () => once('fleet', () => (h3c() ? h3c().fleet() : null)),
      wlan: () => once('wlan', () => (wlan() ? wlan().view('viewer') : null)),
      rogue: () => once('rogue', () => (rogue ? rogue.health() : null)),
      patch: () => once('patch', () => (pfeed() ? pfeed().feed() : null)),
      netmap: () => once('netmap', () => (netmap ? netmap.view('viewer') : null)),
      reads: () => once('reads', () => { const m = new Map(); for (const r of state.collection('portmap_reads').all()) m.set(r.id, r); return m; }),
      lan: () => once('lan', () => { const A = require('./fgt-admin'); return A.lanFortigates(inventory.list(), (x) => poller.snapshot(x), now()); }),
    };
  }
  async function sideState() {
    let rows = null, flow = null;
    try { rows = deps.onboard && typeof deps.onboard.liveRows === 'function' ? (await deps.onboard.liveRows()).rows : null; } catch (e) { rows = null; L.warn('net-onboard: log sources not read', { err: clip(e.message, 160) }); }
    try { if (deps.netflow && deps.netflow.analytics) { const st = deps.netflow.collector && deps.netflow.collector.stats ? deps.netflow.collector.stats() : { exporters: [] }; flow = { on: !!deps.netflow.analytics.settings().enabled, exporters: deps.netflow.analytics.exporters(), stats: new Map((st.exporters || []).map((x) => [x.ip, x])) }; } }
    catch (e) { flow = null; L.warn('net-onboard: flow exporters not read', { err: clip(e.message, 160) }); }
    return { rows, flow };
  }
  const area = (key, st, extra) => Object.assign({ key, label: AREA_LABEL[key], page: AREA_PAGE[key], state: st, at: null, detail: '', fix_step: null, optional: OPTIONAL_AREAS.has(key) }, extra || {});
  function ageState(at, maxMs) { return !at ? 'not read' : now() - at > maxMs ? 'stale' : 'ok'; }
  function syslogArea(d, side) {
    if (!side.rows) return area('syslog', 'unknown', { detail: 'Log Sources & Agents did not answer' });
    const s = side.rows.find((x) => x.match_ip === d.ip);
    if (!s) return area('syslog', 'off', { detail: 'not set up', fix_step: 'logs' });
    const at = s.last_seen ? Date.parse(s.last_seen) || Number(s.last_seen) || null : null;
    return area('syslog', s.state === 'receiving' ? 'ok' : 'stale', { at, detail: s.state === 'receiving' ? 'receiving' + (s.events_24h != null ? ' (' + s.events_24h + ' events in 24 h)' : '') : s.state === 'silent' ? 'registered, silent' : 'registered, waiting for the first event', fix_step: s.state === 'receiving' ? null : 'logs' });
  }
  function sflowArea(d, side) {
    if (!side.flow) return area('sflow', 'unknown', { detail: 'NetFlow Analytics did not answer' });
    const ex = side.flow.exporters.find((x) => x.ip === d.ip), st = side.flow.stats.get(d.ip) || {};
    if (!side.flow.on) return area('sflow', 'off', { detail: 'flow collection is off', fix_step: 'logs' });
    if (!ex) return area('sflow', 'off', { detail: 'not set up', fix_step: 'logs' });
    const recv = st.last_seen && now() - st.last_seen < 600000;
    return area('sflow', recv ? 'ok' : 'stale', { at: st.last_seen || null, detail: recv ? 'receiving' : 'allowed, nothing yet', fix_step: recv ? null : 'logs' });
  }
  function errArea(key, error, kind, extra, t) { const x = diagnose({ error, kind, type: t }); return area(key, x.rule === 'interrupted' ? 'interrupted' : 'failing', Object.assign({ detail: clip(error, 200), fix_step: x.step, rule: x.rule }, extra || {})); }

  function areasOf(d, V, side) {
    const t = typeOf(d), out = [], sum = inventory.credentialSummary(d.id) || {}, intr = cli.interrupted ? cli.interrupted(d.id) : null;
    if (t === 'h3c-switch') {
      const fl = V.fleet(), row = fl && (fl.switches || fl.rows || []).find((x) => x.id === d.id);
      if (!h3c()) out.push(area('switch_manager', 'unknown', { detail: 'H3C Switch Manager is not on this SIEM' }));
      else if (!row || !row.can_read) out.push(area('switch_manager', 'failing', { detail: !sum.ssh ? 'no SSH login saved' : 'SSH host key not trusted yet', fix_step: !sum.ssh ? 'credentials' : 'hostkey' }));
      else if (row.read_error) out.push(errArea('switch_manager', row.read_error, row.read_kind, { at: row.read_at, timings: row.timings }, t));
      else if (row.interrupted_at) out.push(area('switch_manager', 'interrupted', { at: row.read_at, detail: CLIM.INTERRUPTED, fix_step: 'sync' }));
      else { const s = ageState(row.read_at, 2 * H); out.push(area('switch_manager', s === 'ok' && (row.stale || []).length ? 'stale' : s, { at: row.read_at, detail: row.warning ? 'partly read: ' + clip(row.warning, 200) : row.read_at ? [row.model, row.version].filter(Boolean).join(' · ') : 'not read yet', fix_step: s === 'ok' && !(row.stale || []).length ? null : 'sync', timings: row.timings || null })); }
      const rd = V.reads().get(d.id);
      if (!portmap) out.push(area('port_map', 'unknown', { detail: 'the Switch Port Map is not on this SIEM' }));
      else if (intr && intr.via === 'portmap' && (!rd || intr.at > rd.at)) out.push(area('port_map', 'interrupted', { at: rd ? rd.at : null, detail: CLIM.INTERRUPTED, fix_step: 'sync' }));
      else { const s = ageState(rd && rd.at, 26 * H); out.push(area('port_map', s, { at: rd ? rd.at : null, detail: rd ? (rd.macs || []).length + ' MAC addresses on ' + (rd.ports || []).length + ' ports' + ((rd.errors || []).length ? ' · ' + clip(rd.errors[0], 120) : '') : 'not read yet', fix_step: s === 'ok' ? null : 'sync' })); }
      const rh = V.rogue(), rs = rh && (rh.switches || []).find((x) => x.id === d.id);
      if (!rs) out.push(area('rogue', rh ? 'not read' : 'unknown', { detail: rh ? 'not a source yet - it is once the Port Map can read it' : 'Advanced Rogue Detection is not on this SIEM', fix_step: rh ? 'sync' : null }));
      else if (rs.interrupted) out.push(area('rogue', 'interrupted', { at: rs.at ? Date.parse(rs.at) : null, detail: rs.interrupted, fix_step: 'sync' }));
      else if (rs.error) out.push(errArea('rogue', rs.error, '', { at: rs.at ? Date.parse(rs.at) : null }, t));
      else out.push(area('rogue', rs.ok ? 'ok' : 'not read', { at: rs.at ? Date.parse(rs.at) : null, detail: rs.ok ? 'MAC table feeds rogue detection' : 'not read yet', fix_step: rs.ok ? null : 'sync' }));
      const pf = V.patch(), ps = pf && pf.switches && (pf.switches.items || []).find((x) => x.id === d.id);
      out.push(area('patch', ps && ps.version ? 'ok' : pf ? 'not read' : 'unknown', { at: ps ? ps.read_at || null : null, detail: ps && ps.version ? 'firmware ' + ps.version + (ps.behind ? ' (behind the target ' + ps.target + ')' : '') : 'firmware not read yet', fix_step: ps && ps.version ? null : 'sync' }));
      const nm = V.netmap(), node = nm && (nm.nodes || []).find((x) => x.id === d.id), np = nm && (nm.not_placed || []).find((x) => x.id === d.id);
      out.push(area('netmap', !nm ? 'unknown' : node && node.links > 0 ? 'ok' : 'not read', { detail: !nm ? 'Network Map is not on this SIEM' : node && node.links > 0 ? 'on the map with ' + node.links + ' link(s)' : 'not placed yet' + (np ? ': ' + np.why : ''), fix_step: node && node.links > 0 ? null : 'sync' }));
      out.push(syslogArea(d, side)); out.push(sflowArea(d, side));
    } else if (t === 'h3c-wlc') {
      const v = V.wlan(), c = v && v.configured && (v.controllers || []).find((x) => x.id === d.id);
      if (!wlan()) out.push(area('wireless', 'unknown', { detail: 'H3C Wireless is not on this SIEM' }));
      else if (!c || !c.ssh || !c.hostkey) out.push(area('wireless', 'failing', { detail: !sum.ssh ? 'no SSH login saved' : 'SSH host key not trusted yet', fix_step: !sum.ssh ? 'credentials' : 'hostkey' }));
      else if (c.error) out.push(errArea('wireless', c.error, '', { at: c.at, timings: c.timings }, t));
      else if (c.interrupted_at) out.push(area('wireless', 'interrupted', { at: c.at, detail: CLIM.INTERRUPTED, fix_step: 'sync' }));
      else { const s = ageState(c.at, 40 * MIN); out.push(area('wireless', s === 'ok' && c.warning ? 'stale' : s, { at: c.at, detail: c.warning ? 'partly read: ' + clip(c.warning, 200) : c.at ? ((v.kpis || {}).aps || 0) + ' APs, ' + ((v.kpis || {}).clients || 0) + ' clients' : 'not read yet', fix_step: s === 'ok' && !c.warning ? null : 'sync', timings: c.timings || null })); }
      const pf = V.patch(), pc = pf && pf.wireless && (pf.wireless.controllers || []).find((x) => x.id === d.id);
      out.push(area('patch', pc && pc.version ? 'ok' : pf ? 'not read' : 'unknown', { at: pc ? pc.at || null : null, detail: pc && pc.version ? 'controller ' + pc.version + ', ' + ((pf.wireless.aps || []).filter((a) => a.version).length) + ' AP version(s)' : 'versions not read yet (read with the controller, every 6 h)', fix_step: pc && pc.version ? null : 'sync' }));
      const k = v && v.kpis;
      out.push(area('ops', c && c.at ? 'ok' : 'not read', { at: c ? c.at : null, detail: c && c.at && k ? k.aps_up + ' of ' + k.aps + ' APs up on the wireless status' : 'appears once the controller is read', fix_step: c && c.at ? null : 'sync' }));
      out.push(syslogArea(d, side));
    } else {
      const sn = poller.snapshot(d.id), errs = (sn && sn.errors) || [], apiOn = sn && (sn.sources || []).includes('api');
      const T = TYPES[t];
      if (!sn) out.push(area('poller', 'not read', { detail: 'not polled yet since the engine started', fix_step: 'sync' }));
      else if (T.access === 'api' && !apiOn) out.push(errArea('poller', errs.find((x) => !/^ping/.test(x)) || 'the API was not read', '', { at: sn.at }, t));
      else out.push(area('poller', errs.filter((x) => !/^ping|security checks|licences/.test(x)).length ? 'stale' : 'ok', { at: sn.at, detail: t === 'fortigate' ? 'DHCP ' + (Array.isArray(sn.dhcp) ? sn.dhcp.length : '-') + ' · ARP ' + (Array.isArray(sn.arp) ? sn.arp.length : '-') + ' · interfaces ' + (sn.interfaces || []).length : (sn.sources || []).join(' + ') }));
      if (t === 'fortigate') {
        const lf = (V.lan() || []).find((x) => x.id === d.id || x.name === d.name);
        out.push(area('fgt_admin', !lf ? 'not read' : lf.health === 'ok' ? 'ok' : lf.health === 'down' ? 'failing' : 'stale', { detail: lf ? (lf.findings || [])[0] ? lf.findings[0].title : 'healthy' : 'appears once polled', fix_step: lf && lf.health === 'ok' ? null : 'login' }));
        const rh = V.rogue(), rf = rh && (rh.firewalls || []).find((x) => x.id === d.id);
        out.push(!rf ? area('rogue', 'unknown', { detail: 'Advanced Rogue Detection is not on this SIEM' }) : rf.ok ? area('rogue', 'ok', { at: rf.at ? Date.parse(rf.at) : null, detail: 'DHCP ' + (rf.dhcp == null ? '-' : rf.dhcp) + ' · ARP ' + (rf.arp == null ? '-' : rf.arp) }) : errArea('rogue', rf.error || 'no DHCP / ARP table', '', { at: rf.at ? Date.parse(rf.at) : null }, t));
        const pf = V.patch(), pi = pf && pf.fortigates && (pf.fortigates.items || []).find((x) => x.id === d.id || x.name === d.name);
        out.push(area('patch', pi && pi.firmware ? 'ok' : pf ? 'not read' : 'unknown', { detail: pi && pi.firmware ? 'FortiOS ' + pi.firmware : 'FortiOS version not read yet', fix_step: pi && pi.firmware ? null : 'sync' }));
        const pinned = /certificate pinned/.test(sum.api || ''), certErr = errs.find((x) => CERT.test(x));
        out.push(certErr ? area('cert', 'failing', { detail: clip(certErr, 200), fix_step: 'hostkey', rule: 'cert' }) : area('cert', pinned ? 'ok' : sum.api ? 'failing' : 'not read', { detail: pinned ? 'certificate pinned' : sum.api ? 'API key saved, certificate not pinned' : 'no API key yet', fix_step: pinned ? null : sum.api ? 'hostkey' : 'credentials' }));
      }
      out.push(syslogArea(d, side));
    }
    return out;
  }

  /* ---- the steps of one device (stored results + what the platform can see now) */
  function stepsOf(d, areas) {
    const t = typeOf(d), T = TYPES[t], p = progress(d.id), S = p.steps || {}, sum = inventory.credentialSummary(d.id) || {};
    const login = S.login || null, readOk = areas.some((a) => !a.optional && a.state === 'ok');
    const st = {};
    st.identity = { state: 'pass', detail: d.name + ' · ' + d.ip + ' · ' + (d.site || '') + ' · ' + d.role };
    st.reach = S.reach || (readOk ? { state: 'pass', detail: 'the device was read - it is reachable' } : { state: 'not checked', detail: 'press Check' });
    st.account = S.account && S.account.state === 'done' ? { state: 'pass', detail: 'confirmed by ' + S.account.by, at: S.account.at } : (login && login.state === 'pass') || readOk ? { state: 'pass', detail: 'the login works - the account exists' } : { state: 'manual', detail: 'paste the commands on the device, then press "Done"' };
    const credOk = T.access === 'ssh' ? !!sum.ssh : !!sum.api;
    st.credentials = credOk ? { state: 'pass', detail: T.access === 'ssh' ? 'SSH login saved (sealed): ' + sum.ssh : 'API key saved (sealed)' } : { state: 'not checked', detail: 'not saved yet' };
    if (T.access === 'ssh') { const k = cli.hostKey(d.id); st.hostkey = k ? { state: 'pass', detail: 'SSH host key trusted: ' + k.fingerprint + ' (by ' + (k.by || '?') + ')' } : { state: 'not checked', detail: credOk ? 'read the host key, compare it, trust it (administrator)' : 'after the credentials' }; }
    else { const pinned = /certificate pinned/.test(sum.api || ''); st.hostkey = pinned ? { state: 'pass', detail: 'certificate pinned' } : { state: 'not checked', detail: credOk ? 'read the certificate, compare it, pin it (administrator)' : 'after the API key' }; }
    st.login = login ? Object.assign({}, login) : readOk ? { state: 'pass', detail: 'a read succeeded' } : { state: 'not checked', detail: 'press Run the login test' };
    const logAreas = areas.filter((a) => a.optional), logOk = logAreas.length && logAreas.every((a) => a.state === 'ok');
    st.logs = S.logs && S.logs.state === 'skipped' && !logOk ? { state: 'skipped', detail: 'skipped by ' + S.logs.by } : logOk ? { state: 'pass', detail: logAreas.map((a) => a.label + ': ' + a.detail).join(' · ') } : { state: 'optional', detail: logAreas.map((a) => a.label + ': ' + a.detail).join(' · ') || 'not set up' };
    const req = areas.filter((a) => !a.optional && a.state !== 'unknown'), failing = req.filter((a) => a.state === 'failing'), notOk = req.filter((a) => !['ok', 'interrupted'].includes(a.state));
    const run = syncing.get(d.id);
    st.sync = run ? { state: 'running', detail: 'syncing: ' + run.results.length + ' of ' + run.total + ' area(s) read' } : !req.length ? { state: 'not checked', detail: 'no area to sync' } : failing.length ? { state: 'fail', detail: failing.map((a) => a.label).join(', ') + ' failing' }
      : notOk.length ? { state: 'not checked', detail: notOk.map((a) => a.label + ' ' + a.state).join(', ') } : { state: 'pass', detail: 'every area syncing' };
    if (S.sync && S.sync.results) st.sync.last = S.sync;
    const current = REQUIRED.find((k) => st[k].state !== 'pass') || (['pass', 'skipped'].includes(st.logs.state) || S.logs ? (st.sync.state === 'pass' ? null : 'sync') : 'logs');
    return { steps: STEPS.map(([k, label]) => Object.assign({ key: k, label: k === 'hostkey' && T.access === 'api' ? 'Certificate pinned' : label }, st[k])), current };
  }
  function statusOf(steps, areas) {
    const s = Object.fromEntries(steps.steps.map((x) => [x.key, x])), req = areas.filter((a) => !a.optional && a.state !== 'unknown');
    if (['reach', 'login', 'credentials', 'hostkey'].some((k) => s[k].state === 'fail') || req.some((a) => a.state === 'failing')) return 'failing';
    if (REQUIRED.every((k) => s[k].state === 'pass') && req.every((a) => ['ok', 'interrupted'].includes(a.state))) return 'onboarded';
    return 'in_progress';
  }
  function deviceRow(d, V, side) {
    const t = typeOf(d), areas = areasOf(d, V, side), steps = stepsOf(d, areas), status = statusOf(steps, areas);
    return { id: d.id, name: d.name, ip: d.ip, site: d.site || '', role: d.role, type: t, type_label: TYPES[t].label, status, current: steps.current, steps: steps.steps, areas,
      interrupted: areas.filter((a) => a.state === 'interrupted').map((a) => a.label), sync: syncing.get(d.id) ? Object.assign({}, syncing.get(d.id), { job: undefined }) : null };
  }
  async function list() {
    const V = views(), side = await sideState(), devices = inventory.list().filter((d) => typeOf(d)).map((d) => deviceRow(d, V, side));
    return { types: Object.entries(TYPES).map(([k, T]) => ({ type: k, label: T.label, roles: T.roles, role: T.role, access: T.access, port: T.port })), steps: STEPS.map(([key, label]) => ({ key, label })), devices,
      note: 'Read-only: the platform never sends a configuration command from the assistant; the device-side commands are pasted by a person.' };
  }
  async function device(id) { const d = dev(id), V = views(), side = await sideState(); return deviceRow(d, V, side); }

  /* ---- the troubleshooter: "Why is this failing?" */
  async function why(id) {
    const r = await device(id), pip = await platformIp(r.ip), found = [];
    for (const a of r.areas) if (['failing', 'interrupted', 'stale'].includes(a.state) && !a.optional) {
      const x = a.state === 'stale' && !(a.timings || []).some((t) => t.state !== 'ok') ? { rule: 'stale', step: 'sync', cause: a.label + ': the last read is old or partial (' + (a.detail || 'stale') + ').', next: 'Sync now reads it again.' } : diagnose({ error: a.detail, kind: a.state === 'interrupted' ? 'interrupted' : '', timings: a.timings, type: r.type, platformIp: pip });
      found.push(Object.assign({ area: a.label, calm: x.rule === 'interrupted' }, x));
    }
    for (const s of r.steps) if (s.state === 'fail' && !found.some((f) => f.step === s.key)) { const x = s.rule ? { rule: s.rule, step: s.fix_step || s.key, cause: s.detail, next: s.fix } : diagnose({ error: s.detail, type: r.type, platformIp: pip }); found.push(Object.assign({ area: s.label, calm: false }, x)); }
    const opt = r.areas.filter((a) => a.optional && a.state === 'off').map((a) => ({ area: a.label, rule: 'not-set-up', step: 'logs', calm: true, cause: a.label + ' is not set up (optional).', next: 'Step 7 shows the device lines and registers the SIEM side.' }));
    return { device: r.id, name: r.name, status: r.status, findings: found.concat(opt), ok: !found.some((f) => !f.calm), note: 'Rules in code from the last error, its kind and the per-command timings - no AI.' };
  }

  /* ---- Sync now: every concerned area read in the background, one after another (one SSH session at a time per device) */
  function readers(d, by) {
    const t = typeOf(d), X = [];
    if (t === 'h3c-switch') { if (h3c()) X.push(['switch_manager', () => h3c().read(d.id, by)]); if (portmap) X.push(['port_map', () => portmap.read(d.id, by)]); }
    else if (t === 'h3c-wlc') { if (wlan()) X.push(['wireless', () => wlan().read(d.id, by)]); }
    else X.push(['poller', () => poller.pollDevice(d.id)]);
    return X;
  }
  async function runReads(d, by, list, rec) {
    for (const [k, fn] of list) {
      const t0 = now(); let r;
      try { const x = await fn(); r = { area: k, label: AREA_LABEL[k], state: x && x.warning ? 'partial' : x && x.ok === false && Array.isArray(x.errors) ? 'failing' : 'ok', ms: now() - t0, detail: x && x.warning ? 'partly read: ' + clip(x.warning, 200) : x && x.ok === false && x.errors ? clip(x.errors[0], 200) : '' }; }
      catch (e) { const intr = CLIM.isInterrupted(e); r = { area: k, label: AREA_LABEL[k], state: intr ? 'interrupted' : e.status === 429 || e.code === 429 ? 'busy' : 'failing', ms: now() - t0, kind: e.kind || '', detail: intr ? CLIM.INTERRUPTED : clip(e.message, 200) }; }
      if (rec) rec.results.push(r);
    }
  }
  function sync(id, who) {
    const d = dev(id), cur = syncing.get(d.id);
    if (cur) return { started: false, running: Object.assign({}, cur, { job: undefined }), note: 'A sync of this device is already running - its progress is shown.' };
    const list = readers(d, who.user), rec = { started_at: now(), by: who.user, total: list.length, results: [] };
    syncing.set(d.id, rec);
    rec.job = runReads(d, who.user, list, rec).then(() => {
      // the areas that only read what the reads above stored (rogue, patch, map, FortiGate administration) are recorded as derived
      saveStep(d.id, 'sync', { state: rec.results.some((x) => x.state === 'failing') ? 'fail' : rec.results.every((x) => x.state === 'ok') ? 'pass' : 'warn', results: rec.results, started_at: rec.started_at, finished_at: now() }, who.user);
      L.info('net-onboard: sync done', { device: d.id, by: who.user, results: rec.results.map((x) => x.area + ':' + x.state) });
    }, (e) => L.warn('net-onboard: sync failed', { device: d.id, err: clip(e.message, 200) })).finally(() => syncing.delete(d.id));
    return { started: true, running: Object.assign({}, rec, { job: undefined }), note: 'Reading ' + list.map((x) => AREA_LABEL[x[0]]).join(', ') + ' now - one at a time (up to a few minutes on a large switch).' };
  }
  function markStep(id, step, st, who) {
    const d = dev(id);
    if (st === 'reset') { const p = progress(d.id); p.steps = Object.assign({}, p.steps); delete p.steps[step]; p.updated = now(); PR.put(p); return { step, state: 'reset' }; }
    return saveStep(d.id, step, { state: st }, who.user);
  }

  /* ---- catch-up after the start: interrupted reads and devices with no read since the start, read again soon, staggered */
  async function catchUp({ gapMs } = {}) {
    const gap = gapMs == null ? 15000 : gapMs, done = [];
    const wl = wlan(), hs = h3c(), reads = state.collection('portmap_reads'), snapW = state.collection('h3cwlan_snap'), snapH = state.collection('h3c_reads');
    for (const d of inventory.list()) {
      const t = typeOf(d); if (t !== 'h3c-switch' && t !== 'h3c-wlc') continue;
      if (!(inventory.credentialSummary(d.id) || {}).ssh || !cli.hostKey(d.id)) continue;
      const intr = cli.interrupted ? cli.interrupted(d.id) : null, list = [];
      if (t === 'h3c-wlc' && wl) { const s = snapW.get(d.id); if (intr || !s || !s.at || s.at < startedAt || s.interrupted_at || (s.error && CLIM.isInterrupted(s.error))) list.push(['wireless', () => wl.read(d.id, 'system:catch-up')]); }
      if (t === 'h3c-switch' && hs) { const s = snapH.get(d.id); if ((intr && intr.via !== 'portmap') || !s || s.at < startedAt) list.push(['switch_manager', () => hs.read(d.id, 'system:catch-up')]); }
      if (t === 'h3c-switch' && portmap) { const s = reads.get(d.id); if ((intr && intr.via === 'portmap') || !s || s.at < startedAt) list.push(['port_map', () => portmap.read(d.id, 'system:catch-up')]); }
      if (!list.length) continue;
      if (done.length && gap) await new Promise((r) => { const tm = setTimeout(r, gap); if (tm.unref) tm.unref(); });   // staggered: one device after another
      const rec = { results: [] }; await runReads(d, 'system:catch-up', list, rec);
      done.push({ device: d.id, results: rec.results.map((x) => ({ area: x.area, state: x.state })) });
    }
    if (done.length) L.info('net-onboard: catch-up after the start', { devices: done.map((x) => x.device) });
    return { read: done };
  }

  /* ---- counts-only summary (Operations Command) */
  async function summary() {
    const L0 = await list(), devs = L0.devices, by = (s) => devs.filter((d) => d.status === s).length;
    const byType = {}; for (const g of ['h3c-switch', 'h3c-wlc', 'fortigate', 'other']) byType[g] = { total: 0, onboarded: 0, in_progress: 0, failing: 0 };
    const byArea = {};
    for (const d of devs) {
      const g = byType[groupOf(d.type)]; g.total++; g[d.status]++;
      for (const a of d.areas) { if (a.state === 'unknown') continue; const k = a.key === 'ops' ? null : a.key; if (!k) continue; const b = byArea[k] || (byArea[k] = { label: AREA_LABEL[k], ok: 0, stale: 0, failing: 0, off: 0, interrupted: 0 });
        if (a.state === 'ok') b.ok++; else if (a.state === 'failing') b.failing++; else if (a.state === 'off') b.off++; else { b.stale++; if (a.state === 'interrupted') b.interrupted++; } }
    }
    const reasonOf = (d) => { const a = d.areas.find((x) => x.state === 'failing' && !x.optional), s = d.steps.find((x) => x.state === 'fail');
      const x = s && s.rule ? { rule: s.rule, step: s.fix_step || s.key, cause: s.detail, next: s.fix } : a ? diagnose({ error: a.detail, type: d.type }) : s ? diagnose({ error: s.detail, type: d.type }) : { step: d.current || 'sync', cause: 'failing', next: '' };
      const step = a && a.fix_step ? a.fix_step : x.step;
      return { id: d.id, name: d.name, type: d.type, step, area: a ? a.label : s ? s.label : '', reason: x.cause, next: x.next, link: 'connections.html?onboard=' + encodeURIComponent(d.id) + '&step=' + encodeURIComponent(step || 'sync') + '#netonboard' }; };
    return { at: new Date(now()).toISOString(), total: devs.length, onboarded: by('onboarded'), in_progress: by('in_progress'), failing: by('failing'), interrupted: devs.filter((d) => d.interrupted.length).length,
      by_type: byType, by_area: byArea,
      failing_devices: devs.filter((d) => d.status === 'failing').map(reasonOf).slice(0, 50),
      in_progress_devices: devs.filter((d) => d.status === 'in_progress').map((d) => ({ id: d.id, name: d.name, type: d.type, step: d.current, step_label: (STEPS.find((s) => s[0] === d.current) || [])[1] || '', link: 'connections.html?onboard=' + encodeURIComponent(d.id) + '&step=' + encodeURIComponent(d.current || 'sync') + '#netonboard' })).slice(0, 50),
      calm: devs.filter((d) => d.interrupted.length).map((d) => ({ id: d.id, name: d.name, areas: d.interrupted, note: CLIM.INTERRUPTED })).slice(0, 50) };
  }

  return { list, device, start, bulk, validateIdentity, reach, commands, loginTest, sync, markStep, why, catchUp, summary, startedAt, _sync: (id) => (syncing.get(id) || {}).job || null };
}

function register(api, deps) {
  const P = prefixOf(deps), N = deps.netopsInstance;
  if (!N || !deps.state) return;
  const X = createNetOnboard(deps); deps.netOnboard = X;
  const id = (ctx) => { const v = param(ctx.params.id, 'device id'); if (!/^[a-z0-9][a-z0-9-]{1,39}$/.test(v)) throw new HttpError(400, 'id: a network device id (letters, digits and -)'); return v; };
  const B = `${P}/netops/net-onboard`;
  api.route('GET', B, wrap(deps, null, () => X.list()));
  api.route('GET', `${P}/netops/onboarding/summary`, wrap(deps, null, () => X.summary()));
  api.route('GET', `${B}/devices/:id`, wrap(deps, null, (ctx) => X.device(id(ctx))));
  api.route('GET', `${B}/devices/:id/commands`, wrap(deps, 'operator', (ctx) => X.commands(id(ctx))));
  api.route('GET', `${B}/devices/:id/why`, wrap(deps, 'analyst', (ctx) => X.why(id(ctx))));
  api.route('POST', `${B}/start`, wrap(deps, 'admin', async (ctx) => {
    const r = await X.start(ctx.body, { user: ctx.user });
    audit(ctx, 'netops.onboard.start', r.id, { type: r.type, ip: r.ip, site: r.site, role: r.role }); return r;
  }));
  api.route('POST', `${B}/bulk`, wrap(deps, 'admin', async (ctx) => {
    const r = await X.bulk(ctx.body, { user: ctx.user });
    audit(ctx, 'netops.onboard.bulk', r.type, { count: r.added.length, devices: r.added.map((d) => d.name + ' ' + d.ip) }); return r;
  }));
  api.route('POST', `${B}/devices/:id/reach`, wrap(deps, 'operator', async (ctx) => {
    body(ctx.body).done(); const did = id(ctx), r = await X.reach(did, { user: ctx.user });
    audit(ctx, 'netops.onboard.reach', did, { state: r.state, kind: r.kind || '', port: r.port }); return r;
  }));
  api.route('POST', `${B}/devices/:id/step`, wrap(deps, 'admin', (ctx) => {
    const b = body(ctx.body).oneOf('step', ['account', 'logs'], { required: true }).oneOf('state', ['done', 'skipped', 'reset'], { required: true }).done(), did = id(ctx);
    if (b.step === 'account' && b.state === 'skipped') throw new HttpError(400, 'state: the read-only account cannot be skipped - mark it done once it exists');
    const r = X.markStep(did, b.step, b.state, { user: ctx.user }); audit(ctx, 'netops.onboard.step', did, { step: b.step, state: b.state }); return r;
  }));
  api.route('POST', `${B}/devices/:id/login-test`, wrap(deps, 'operator', async (ctx) => {
    body(ctx.body).done(); const did = id(ctx), r = await X.loginTest(did, { user: ctx.user });
    audit(ctx, 'netops.onboard.login_test', did, { state: r.state, rule: r.rule || '' }); return r;
  }));
  api.route('POST', `${B}/devices/:id/sync`, wrap(deps, 'operator', (ctx) => {
    body(ctx.body).done(); const did = id(ctx), r = X.sync(did, { user: ctx.user });
    audit(ctx, 'netops.onboard.sync', did, { started: r.started, areas: r.running ? r.running.total : 0 }); return r;
  }));
  // the catch-up: about 2 minutes after the start (staggered device by device), guarded; tests inject deps.schedule
  const cfg = (deps.config || {}).netops || {};
  if (!deps.noTimers && (deps.schedule || (cfg.enabled !== false && !deps.netops))) {
    const job = guard('netops.netonboard.catchup', () => X.catchUp());
    const t = (deps.schedule || setTimeout)(job, 120000); if (t && t.unref) t.unref();
  }
}

module.exports = { register, createNetOnboard, diagnose, reachText, tcpProbe, isPrivate, typeOf, TYPES, STEPS, AREA_LABEL };
