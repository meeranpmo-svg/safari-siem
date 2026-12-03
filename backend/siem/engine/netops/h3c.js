// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * H3C Switch Manager (prefix {P} = /api/soc), registered after netops/routes.js (uses deps.netopsInstance).
 * Every H3C / HPE Comware switch in the network inventory (vendor h3c-comware): the fleet, each switch's front panel, guided
 * troubleshooting and port changes. Reads are read-only "display" commands from the CLI allow-list (cli.js) with the
 * switch's read-only SSH login; changes are cw-* task templates (tasks.js): an operator proposes, a different named person
 * approves (four-eyes, /netops/changes/:id/decide), an operator presses Run; prechecks, backup, verification and rollback
 * are done by the platform. Uplinks (trunk / hybrid / aggregation members) are refused for anything that can cut traffic.
 *   GET  {P}/netops/h3c                              viewer   fleet: health, ports, CPU / memory / temperature, firmware,
 *                                                             backup age, findings with how to fix, insights, by site
 *   GET  {P}/netops/h3c/switches/:id                 viewer   one switch: ports (front panel), VLANs, neighbours, IRF,
 *                                                             power / fans / temperature, findings, change plans
 *                                                             (MAC and ARP entries for analyst and above)
 *   GET  {P}/netops/h3c/switches/:id/setup           operator the commands for this switch's Comware version - read-only SSH, syslog and sFlow
 *                                                             to the SIEM, SNMPv3 read only (optional) - the addresses filled in; checks, rollback
 *   POST {P}/netops/h3c/switches/:id/read            operator read the switch now (fixed display commands)       audited
 *   POST {P}/netops/h3c/switches/:id/port            operator {port} one port's counters + optical levels         audited
 *   POST {P}/netops/h3c/switches/:id/troubleshoot    analyst  {kind: port-down|slow|errors|loop, port?}
 *   POST {P}/netops/h3c/find                         analyst  {q: MAC or IP} where a device is connected
 *   POST {P}/netops/h3c/switches/:id/changes         operator {action, port|ports, vlan?, name?, description?, reason}
 *                                                             → a cw-* change plan for four-eyes approval            audited
 *   GET  {P}/netops/h3c/firmware                     viewer   firmware per switch and model against the target per model, the
 *                                                             upgrade plans, the Comware upgrade steps
 *   PUT  {P}/netops/h3c/firmware/targets             admin    {targets: ["S5130S-28S-EI=R6343P05", ...]}                  audited
 *   POST {P}/netops/h3c/firmware/plans               operator {switches[], target, window, image?, rollback?, reason}       audited
 *   POST {P}/netops/h3c/firmware/plans/:id/decide    approve:eng:network  a different PERSON (four-eyes)                audited
 *   POST {P}/netops/h3c/firmware/plans/:id/done      operator {note} the engineer upgraded in the window: the switches are
 *                                                             read again and the plan waits in "verifying"               audited
 *   POST {P}/netops/h3c/firmware/plans/:id/verify    operator read the switches now and check the release              audited
 * FIRMWARE (plan and verify): an upgrade reboots the switch, so it is never run from here. The plan names the switches (one
 * model), the target release, the maintenance window and how to go back; a second person approves; the engineer follows the
 * Comware steps in the window; the platform then reads "display version" and closes the plan when every switch runs the
 * target release (or newer), or fails it 48 h after it was marked, naming the switches still behind.
 * FORTIGATES (fortigateLinks, pure): the FortiGate fleet's last poll (fmg.js) joined to the switches by LLDP - a FortiGate a
 * switch names as its LLDP neighbour (system name = the FortiGate's name or host name, domain removed; never a similar name)
 * is that switch's firewall on that port. Each switch row carries the FortiGates it connects to with their health; the fleet
 * view lists every FortiGate with the switch ports it hangs off (or none seen: LLDP off on the FortiGate or the switch).
 * Background: switches with an SSH login and a trusted host key are read every 30 min (at most 10 per run), guarded; the
 * firmware plans waiting for verification are checked after each run.
 */
const { HttpError, wrap, audit, prefixOf } = require('../soc/routeutil');
const { body, param } = require('../util/check');
const { guard } = require('../util/errors');
const CLIM = require('./cli');

const VENDOR = 'h3c-comware';
const LONG = { Eth: 'Ethernet', GE: 'GigabitEthernet', XGE: 'Ten-GigabitEthernet', WGE: 'Twenty-FiveGigE', FGE: 'FortyGigE', HGE: 'HundredGigE', BAGG: 'Bridge-Aggregation', MGE: 'M-GigabitEthernet', 'M-GE': 'M-GigabitEthernet' };
const SHORT = Object.fromEntries(Object.entries(LONG).filter(([k]) => k !== 'MGE').map(([k, v]) => [v.toLowerCase(), k]));
// Ethernet / Eth: the 100 Mbit/s ports of older Comware 5 switches (S3100, S5120-SI ...)
const PORT_RE = /^(GigabitEthernet|Ten-GigabitEthernet|Twenty-FiveGigE|FortyGigE|HundredGigE|Bridge-Aggregation|Ethernet|GE|XGE|WGE|FGE|HGE|BAGG|Eth)(\d+(?:\/\d+){0,3})$/i;   // up to 4 numbers: member/slot/subslot/port on an IRF of chassis (S7500X)
const MAC_RE = /^[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}$/;
// The switch read (from the field: dc-sw-core, a core switch - "the SSH session took longer than 150 s": its MAC and ARP tables are
// thousands of lines, and the old first session held them with six other commands under the default 150 s). Two FIXED sessions,
// what matters most first: the essentials (version, ports, VLANs, neighbours, IRF, CPU, memory, STP) - then the detail, the heaviest
// tables last. Each session has a time budget for its command count (at most 600 s, like the wireless controller); the helper stops
// starting commands before its deadline and answers with what it read. A view that failed, was not run in time or whose session
// failed keeps its last good read, marked stale; each command's time is kept and shown ("partly read: ...").
const READ_ESSENTIAL = ['display version', 'display interface brief', 'display vlan brief', 'display lldp neighbor-information list', 'display irf', 'display cpu-usage', 'display memory', 'display stp brief'];
const READ_DETAIL = ['display link-aggregation summary', 'display power', 'display fan', 'display environment', 'display stp tc', 'display arp', 'display mac-address'];
const sessionFor = (n) => Math.min(600, 60 + 30 * n);   // 8 commands → 300 s, 7 → 270 s
// which stored fields each command fills (a stale view keeps these from the last good read)
const VIEW_FIELDS = { 'display interface brief': ['ports', 'diag'], 'display vlan brief': ['vlans'], 'display lldp neighbor-information list': ['lldp'], 'display mac-address': ['macs', 'mac_ports'],
  'display stp brief': ['stp'], 'display link-aggregation summary': ['agg', 'agg_members'], 'display arp': ['arp'], 'display irf': ['irf'], 'display stp tc': ['tc'], 'display power': ['power'], 'display fan': ['fans'],
  'display environment': ['temps'], 'display version': ['version'], 'display cpu-usage': ['cpu'], 'display memory': ['mem'] };
const ACTIONS = { enable: 'cw-port-enable', disable: 'cw-port-shutdown', bounce: 'cw-port-bounce', description: 'cw-port-description', vlan: 'cw-port-access-vlan', 'vlan-create': 'cw-vlan-create' };
const KINDS = ['port-down', 'slow', 'errors', 'loop'];
const VERIFY_MS = 48 * 3600000;
const SEVR = { critical: 4, high: 3, medium: 2, low: 1 };
const hostOf = (n) => String(n == null ? '' : n).toLowerCase().split('.')[0].trim();
// the FortiGates the switches see over LLDP, with their status; reads = [{ id, name, lldp: [{ port, system, chassis }] }]
function fortigateLinks(reads, fleet, now = Date.now()) {
  if (!fleet || !Array.isArray(fleet.devices)) return null;
  const st = fleet.status || {}, at = st.last_poll_at ? Date.parse(st.last_poll_at) : 0, keys = new Map();
  const items = fleet.devices.map((d) => { const m = d.metrics || {}, tun = d.tunnels || [], top = (d.findings || []).slice().sort((a, b) => (SEVR[b.severity] || 0) - (SEVR[a.severity] || 0))[0] || null;
    const o = { name: d.name, site: d.site || '', health: d.health || 'unknown', reached: d.via === 'direct' ? 'standalone' : 'FortiManager', cpu: m.cpu == null ? null : m.cpu, mem: m.mem == null ? null : m.mem,
      tunnels_down: tun.filter((x) => !x.up).length, sdwan_down: (d.links || []).filter((l) => l.state === 'down').length, finding: top ? top.title : null, links: [] };
    for (const k of [hostOf(d.name), hostOf(d.hostname), String(d.serial || '').toLowerCase()].filter(Boolean)) if (!keys.has(k)) keys.set(k, o);
    return o; });
  const bySwitch = {};
  for (const r of reads || []) for (const nb of r.lldp || []) {
    const o = keys.get(hostOf(nb.system)) || keys.get(String(nb.chassis || '').toLowerCase()); if (!o) continue;
    o.links.push({ switch: r.id, switch_name: r.name, port: nb.port, short: shortName(nb.port), remote_port: nb.remote_port || '' });
    (bySwitch[r.id] = bySwitch[r.id] || []).push({ name: o.name, health: o.health, port: nb.port, short: shortName(nb.port) });
  }
  const by = (h) => items.filter((x) => x.health === h).length;
  return { poll: { at: st.last_poll_at || null, error: st.last_error || '', stale: !!(at && now - at > 30 * 60000) }, items: items.sort((a, b) => ({ down: 0, attention: 1, watch: 2, ok: 3 }[a.health] ?? 4) - ({ down: 0, attention: 1, watch: 2, ok: 3 }[b.health] ?? 4) || a.name.localeCompare(b.name)),
    by_switch: bySwitch, summary: { devices: items.length, ok: by('ok'), attention: by('attention'), down: by('down'), linked: items.filter((x) => x.links.length).length } };
}
// the wireless access points on the switches' ports: an AP's LLDP system name is its name on the wireless controller (H3C
// Wireless, h3c-wlan.js - read at request time); exact name match only (domain removed), never a similar name. With each AP its
// state and clients from the controller, and the switch port it hangs off with its state - so an AP that is down next to a port
// that is down, taking errors or flapping points at the port / cable; a down AP on a healthy port points at the AP or the controller.
// rows = the fleet rows with their ports; reads = [{ id, name, lldp }]; wlan = the H3C Wireless view (counts only - no client identity)
function apLinks(rows, reads, wlan) {
  if (!wlan || !wlan.configured || !Array.isArray(wlan.aps) || !wlan.aps.length) return null;
  const cl = {}, util = {}; for (const r of wlan.radios || []) { cl[r.ap] = (cl[r.ap] || 0) + (r.clients || 0); if (r.util_pct != null) util[r.ap] = Math.max(util[r.ap] || 0, r.util_pct); }
  const keys = new Map(), items = wlan.aps.map((a) => { const o = { name: a.name, state: a.state || 'unknown', group: a.group || '', model: a.model || '', clients: cl[a.name] || 0, util_max: util[a.name] == null ? null : util[a.name], links: [], advice: '' }; if (!keys.has(hostOf(a.name))) keys.set(hostOf(a.name), o); return o; });
  const ports = new Map(); for (const r of rows || []) ports.set(r.id, new Map((r.ports || []).map((x) => [x.name, x])));
  const bySwitch = {};
  for (const r of reads || []) for (const nb of r.lldp || []) {
    const o = keys.get(hostOf(nb.system)); if (!o) continue;
    const pt = (ports.get(r.id) || new Map()).get(nb.port) || null;
    const l = { switch: r.id, switch_name: r.name, port: nb.port, short: shortName(nb.port), port_state: pt ? pt.state : 'unknown', err_per_min: pt && pt.err_per_min != null ? pt.err_per_min : null, flaps: pt ? pt.tc || 0 : 0 };
    o.links.push(l); (bySwitch[r.id] = bySwitch[r.id] || []).push({ name: o.name, state: o.state, clients: o.clients, util_max: o.util_max, port: l.port, short: l.short, port_state: l.port_state });
  }
  for (const o of items) {
    if (o.state === 'up') continue;
    const l = o.links[0];
    o.advice = !l ? 'Not seen on any switch port over LLDP - check where it is plugged in, then the AP and the controller'
      : l.port_state === 'down' || l.port_state === 'adm' ? 'Its switch port ' + l.switch_name + ' ' + l.short + ' is ' + (l.port_state === 'adm' ? 'shut down' : 'down') + ' - check the cable / patch and the port (and PoE power)'
        : l.port_state === 'err' || (l.err_per_min || 0) > 0 || l.flaps > 0 ? 'Its switch port ' + l.switch_name + ' ' + l.short + ' is taking errors or flapping - check the cable and the port'
          : 'Its switch port ' + l.switch_name + ' ' + l.short + ' is up and clean - the AP or the controller (power, firmware, its join to the controller)';
    for (const b of bySwitch[l ? l.switch : ''] || []) if (b.name === o.name) b.advice = o.advice;
  }
  return { at: wlan.at || null, items, by_switch: bySwitch, summary: { aps: items.length, up: items.filter((x) => x.state === 'up').length, on_ports: items.filter((x) => x.links.length).length, clients: wlan.kpis && wlan.kpis.clients != null ? wlan.kpis.clients : items.reduce((n, x) => n + x.clients, 0) } };   // the controller's client count; per AP, its radios' own counters
}
const WINDOW = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/;
const IMAGE = /^[A-Za-z0-9][A-Za-z0-9._-]{1,118}\.(ipe|bin)$/i;
const TARGET = /^([A-Za-z0-9][A-Za-z0-9._-]{1,39})=(R?\d{3,5}(?:P\d{1,3})?)$/i;
// a Comware release: "7.1.070, Release 6343P05" / "5.20.99, Release 1117P07" / "R6343P05" / "6343P05" → { rel, p, label }
function cwRel(v) {
  const s = String(v || '').trim(), m = /Release\s+(\d{3,5})(?:P(\d{1,3}))?/i.exec(s) || /^R?(\d{3,5})(?:P(\d{1,3}))?$/i.exec(s);
  if (!m) return null;
  const rel = Number(m[1]), p = m[2] ? Number(m[2]) : 0;
  return { rel, p, label: 'R' + m[1] + (m[2] ? 'P' + m[2] : '') };
}
// compare two releases: < 0 older, 0 same, > 0 newer; null when either is not a release
function cwCmp(a, b) { const x = typeof a === 'object' ? a : cwRel(a), y = typeof b === 'object' ? b : cwRel(b); if (!x || !y) return null; return x.rel - y.rel || x.p - y.p; }
// the Comware upgrade steps for this plan: before, in the window, after, and how to go back
function fwSteps({ comware, image, previous }) {
  const img = image || '<image>.' + (comware === 5 ? 'bin' : 'ipe'), boot = (f) => comware === 5 ? 'boot-loader file flash:/' + f + ' slot all main' : 'boot-loader file flash:/' + f + ' all main';
  return {
    before: ['display version', 'display boot-loader', 'dir   (free flash space larger than ' + img + ')', 'display irf   (every member listed - the image goes to all of them)', 'save force',
      'check the platform shows a configuration backup from today for this switch'],
    copy: ['tftp <file-server> get ' + img + '   (or: sftp <file-server>, then get ' + img + ')', 'dir   (' + img + ' is on flash, the size as published by H3C)'],
    window: [boot(img), 'display boot-loader   (the next main image is ' + img + ')', 'reboot   (answer Y; the switch is back in 5 - 10 minutes)'],
    after: ['display version   (the target release)', 'display irf', 'display interface brief   (the uplinks are UP)', 'in the platform: Done - the switch is read again and the release checked'],
    rollback: [boot(previous || '<previous image>'), 'reboot', 'keep the previous image on flash until the plan is verified'],
  };
}
const DAY = 86400000;

/* ---------- names ---------- */
function longName(n) {   // GE1/0/3 → GigabitEthernet1/0/3 (any case); anything else unchanged
  const m = PORT_RE.exec(String(n || '').trim()); if (!m) return String(n || '').trim();
  const k = Object.keys(LONG).find((x) => x.toLowerCase() === m[1].toLowerCase());
  return (k ? LONG[k] : Object.values(LONG).find((x) => x.toLowerCase() === m[1].toLowerCase()) || m[1]) + m[2];
}
function shortName(n) { const l = longName(n), m = /^([A-Za-z-]+)(.*)$/.exec(l); return m && SHORT[m[1].toLowerCase()] ? SHORT[m[1].toLowerCase()] + m[2] : l; }
const isPort = (n) => PORT_RE.test(String(n || '').trim()) && !/^(Bridge-Aggregation|BAGG)/i.test(String(n).trim());
function macNorm(v) {   // aabb.ccdd.eeff, aa:bb:cc:dd:ee:ff, aabb-ccdd-eeff → aabb-ccdd-eeff
  const h = String(v || '').toLowerCase().replace(/[^0-9a-f]/g, '');
  return h.length === 12 ? h.slice(0, 4) + '-' + h.slice(4, 8) + '-' + h.slice(8) : null;
}

/* ---------- Comware output parsers (pure) ---------- */
const REFUSED = /unrecognized command|incomplete command|too many parameters|wrong parameter|% ?invalid input/i;
const DENIED = /permission denied|command authorization failed|not authorized|insufficient (privilege|right)/i;
function briefDiag(t) {   // a read that found no port: what the switch answered instead
  const x = String(t || ''), head = lines(x).map((l) => l.trim()).filter((l) => /^interface\s+link/i.test(l)).slice(0, 2);
  if (!x.trim()) return { code: 'empty', text: 'the switch returned nothing for the port list', fix: 'Check that the SSH user can run display commands (user-role network-operator) and that the session is not cut by an idle timeout.' };
  if (DENIED.test(x)) return { code: 'denied', text: 'the switch refused the port list for this SSH user', fix: 'Give the read-only user the role network-operator: local-user <name> class manage, then authorization-attribute user-role network-operator (Comware 7) or level 1 (Comware 5).' };
  if (REFUSED.test(x)) return { code: 'refused', text: 'the switch does not know "display interface brief" or "display brief interface"', fix: 'Check the Comware version (display version); send the output of display brief interface to support.' };
  if (/----\s*more\s*----/i.test(x)) return { code: 'paged', text: 'the output stopped at "---- More ----": paging is on for this session', fix: 'Allow screen-length disable for the user (Comware 7: user-role network-operator has it); or on Comware 5: user-interface vty 0 15, screen-length 0.' };
  return { code: 'format', text: 'the switch answered, but in a layout the platform does not read' + (head.length ? ' (header: "' + head[0].replace(/\s+/g, ' ').slice(0, 100) + '")' : ''), fix: 'Send the first lines of display interface brief to support so the layout is added.' };
}
const lines = (t) => String(t || '').split('\n').map((l) => l.replace(/\r$/, ''));
function parseBrief(t) {   // display interface brief (Comware 7) / display brief interface (Comware 5): the bridge-mode section
  const out = [];
  for (const l of lines(t)) {
    const m = /^(\S+)\s+(UP|\*?DOWN|ADM(?:\s+DOWN)?|Stby)\s+(\S+)\s+(\S+)\s+(A|T|H|access|trunk|hybrid)\s+(\d+)\s*(.*)$/i.exec(l);
    if (!m || !PORT_RE.test(m[1])) continue;
    const lk = m[2].toUpperCase();
    out.push({ name: longName(m[1]), link: lk === 'STBY' ? 'standby' : /^ADM/.test(lk) || lk === '*DOWN' ? 'adm' : lk.toLowerCase(), speed: m[3], duplex: m[4], type: { A: 'access', T: 'trunk', H: 'hybrid' }[m[5][0].toUpperCase()], pvid: Number(m[6]), description: m[7].trim().slice(0, 80) });
  }
  return out;
}
function parseVlans(t) {   // display vlan brief
  const out = [];
  for (const l of lines(t)) {
    const m = /^\s*(\d{1,4})\s+(.+)$/.exec(l); if (!m || +m[1] < 1 || +m[1] > 4094) continue;
    const tok = m[2].trim().split(/\s+/), ports = [];
    while (tok.length && PORT_RE.test(tok[tok.length - 1])) ports.unshift(longName(tok.pop()));
    out.push({ id: +m[1], name: tok.join(' ').slice(0, 40), ports });
  }
  return out;
}
function parseLldp(t) {   // display lldp neighbor-information list
  const out = [];
  for (const l of lines(t)) {
    const m = /^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*$/.exec(l); if (!m || !PORT_RE.test(m[2])) continue;
    out.push({ port: longName(m[2]), system: m[1].slice(0, 80), chassis: m[3].slice(0, 40), remote_port: m[4].slice(0, 60) });
  }
  return out;
}
function parseMacs(t) {   // display mac-address
  const out = [];
  for (const l of lines(t)) { const m = /^\s*([0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4})\s+(\d+)\s+(\S+)\s+(\S+)/i.exec(l); if (m && PORT_RE.test(m[4])) out.push({ mac: m[1].toLowerCase(), vlan: +m[2], state: m[3], port: longName(m[4]) }); }
  return out;
}
function parseArp(t) {   // display arp
  const out = [];
  for (const l of lines(t)) { const m = /^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4})\s+(\S+)\s+(\S+)/i.exec(l); if (m) out.push({ ip: m[1], mac: m[2].toLowerCase(), vlan: m[3], port: PORT_RE.test(m[4]) ? longName(m[4]) : m[4] }); }
  return out;
}
function parseStp(t) {   // display stp brief
  const out = [];
  for (const l of lines(t)) { const m = /^\s*(\d+)\s+(\S+)\s+([A-Z]{3,6})\s+([A-Z]{5,12})\s*(\S*)/.exec(l); if (m && PORT_RE.test(m[2])) out.push({ instance: +m[1], port: longName(m[2]), role: m[3], state: m[4], protection: m[5] || '' }); }
  return out;
}
function parseTc(t) {   // display stp tc
  const m = {};
  for (const l of lines(t)) { const x = /^\s*(\d+)\s+(\S+)\s+(\d+)\s+(\d+)\s*$/.exec(l); if (x && PORT_RE.test(x[2])) { const p = longName(x[2]); m[p] = (m[p] || 0) + Number(x[3]) + Number(x[4]); } }
  return m;
}
function parseAgg(t) {   // display link-aggregation summary
  const out = [];
  for (const l of lines(t)) { const m = /^(BAGG\d+|Bridge-Aggregation\d+)\s+([SD])\s+(.+?)\s+(\d+)\s+(\d+)\s+(\d+)\b/i.exec(l); if (m) out.push({ name: longName(m[1]), mode: m[2].toUpperCase() === 'D' ? 'dynamic (LACP)' : 'static', selected: +m[4], unselected: +m[5], individual: +m[6] }); }
  return out;
}
function parseIrf(t) {   // display irf
  const out = [];
  for (const l of lines(t)) { const m = /^\s*([*+]*)\s*(\d+)\s+(Master|Standby|Loading)\s+(\d+)\s+([0-9a-f-]{14})/i.exec(l); if (m) out.push({ member: +m[2], role: m[3].toLowerCase(), priority: +m[4], self: m[1].includes('*') }); }
  return out;
}
const BAD_STATE = /^(?:Fault|Failed|Fail|Abnormal|Off|Error)/i;
function parseUnits(t, word) {   // display power / display fan
  const out = []; let slot = null;
  for (const l of lines(t)) {
    const s = /^\s*Slot\s+(\d+)/i.exec(l); if (s) { slot = +s[1]; continue; }
    const m = new RegExp('^\\s*(?:' + word + '\\s*)?(\\d+)\\s*:?\\s+(?:State\\s*:\\s*|Status\\s*:\\s*)?(Normal|Absent|Fault\\w*|Fail\\w*|Abnormal|Off|Error)\\b', 'i').exec(l);
    if (m) out.push({ slot, id: +m[1], state: m[2].toLowerCase(), ok: !BAD_STATE.test(m[2]) });
  }
  return out;
}
function parseTemps(t) {   // display environment
  const out = [];
  for (const l of lines(t)) {
    const m = /^\s*(\d+)\s+([A-Za-z][\w-]*(?:\s+\d+)?)\s+(-?\d+)\s+(-?\d+|NA)\s+(-?\d+|NA)\s+(-?\d+|NA)/.exec(l);
    if (m) out.push({ slot: +m[1], sensor: m[2], temp: +m[3], warning: m[5] === 'NA' ? null : +m[5], alarm: m[6] === 'NA' ? null : +m[6] });
  }
  return out;
}
function parseCpu(t) {   // display cpu-usage: "N% in last 1 minute" per slot / CPU (Comware 5 and 7); the busiest one counts
  const slots = []; let slot = null;
  for (const l of lines(t)) { const h = /^\s*(?:Slot\s+(\d+)(?:\s+CPU\s+(\d+))?|Unit)\s+CPU usage/i.exec(l) || /^\s*Slot\s+(\d+)/i.exec(l); if (h) { slot = h[1] ? 'slot ' + h[1] + (h[2] ? ' CPU ' + h[2] : '') : 'unit'; continue; }
    const m = /^\s*(\d{1,3})%\s+in last 1 minute/i.exec(l); if (m) slots.push({ slot: slot || 'unit', pct: Math.min(100, +m[1]) }); }
  return slots.length ? { pct: Math.max(...slots.map((x) => x.pct)), slots } : null;
}
function parseMem(t) {   // display memory: Comware 7 "Mem: total used free ... FreeRatio" per slot; Comware 5 "Used Rate: N%"
  const slots = []; let slot = null;
  for (const l of lines(t)) { const h = /^\s*Slot\s+(\d+)/i.exec(l); if (h) { slot = 'slot ' + h[1]; continue; }
    let m = /^\s*Mem:\s+(\d+)\s+(\d+)\s+(\d+).*?(\d+(?:\.\d+)?)%\s*$/.exec(l);
    if (m) { slots.push({ slot: slot || 'unit', pct: Math.round((100 - +m[4]) * 10) / 10 }); continue; }
    m = /^\s*Mem:\s+(\d+)\s+(\d+)\s+(\d+)/.exec(l); if (m && +m[1] > 0) { slots.push({ slot: slot || 'unit', pct: Math.round(1000 * +m[2] / +m[1]) / 10 }); continue; }
    m = /Used Rate:\s*(\d{1,3})%/i.exec(l); if (m) slots.push({ slot: slot || 'unit', pct: +m[1] }); }
  return slots.length ? { pct: Math.max(...slots.map((x) => x.pct)), slots } : null;
}
// CPU / memory / temperature / uptime: SNMP when it answers, otherwise the last SSH read (at most 2 hours old) - SNMP is optional
function sysOf(snap, rd, now) {
  const sys = Object.assign({}, (snap && snap.system) || {}), fresh = rd && rd.at && (now || Date.now()) - rd.at < 2 * 3600000;
  sys.source = sys.cpu_pct != null || sys.mem_pct != null ? 'snmp' : null;
  if (fresh && sys.cpu_pct == null && rd.cpu) { sys.cpu_pct = rd.cpu.pct; sys.source = 'ssh'; }
  if (fresh && sys.mem_pct == null && rd.mem) { sys.mem_pct = rd.mem.pct; sys.source = sys.source || 'ssh'; }
  return sys;
}
function parseVersion(t) {
  const s = String(t || '');
  return { version: ((/Comware Software, Version ([^\r\n]+)/.exec(s) || [])[1] || '').trim(), model: ((/^(?:H3C|HPE|HP)\s+(\S+)\s+uptime is/m.exec(s) || [])[1] || ''), uptime: ((/uptime is ([^\r\n]+)/.exec(s) || [])[1] || '').trim() };
}
function parsePortDetail(iface, diag) {   // display interface X + display transceiver diagnosis interface X
  const s = String(iface || ''), num = (re) => { const m = re.exec(s); return m ? Number(m[1]) : null; };
  const rate = (dir) => { const m = new RegExp('Last \\d+ seconds? ' + dir + '(?: rate)?:\\s*(\\d+) packets/sec\\s+(\\d+) bytes/sec(?:\\s+(\\d+)%)?', 'i').exec(s); return m ? { pps: +m[1], bps: +m[2] * 8, pct: m[3] != null ? +m[3] : null } : null; };
  const d = String(diag || ''), dl = lines(d), hi = dl.findIndex((l) => /RX power/i.test(l));
  let optics = null;
  if (hi >= 0) {
    const head = dl[hi].trim().split(/\s{2,}|\t/).map((x) => x.toLowerCase()), vals = (dl.slice(hi + 1).find((l) => /-?\d/.test(l)) || '').trim().split(/\s+/).map(Number);
    const at = (re) => { const i = head.findIndex((h) => re.test(h)); return i >= 0 && Number.isFinite(vals[i]) ? vals[i] : null; };
    optics = { rx_dbm: at(/rx power/), tx_dbm: at(/tx power/), temp_c: at(/temp/), bias_ma: at(/bias/) };
  }
  return {
    state: ((/Current state:\s*([^\r\n]+)/i.exec(s) || [])[1] || '').trim(), protocol: ((/Line protocol state:\s*([^\r\n]+)/i.exec(s) || [])[1] || '').trim(),
    description: ((/^\s*Description:\s*([^\r\n]*)/im.exec(s) || [])[1] || '').trim().slice(0, 80),
    speed_duplex: ((/(\S+-speed mode, \S+-duplex mode)/i.exec(s) || /(Unknown-speed mode, unknown-duplex mode)/i.exec(s) || [])[1] || ''),
    last_flap: ((/Last link flapping:\s*([^\r\n]+)/i.exec(s) || [])[1] || '').trim(),
    pvid: num(/PVID:\s*(\d+)/i), link_type: ((/Port link-type:\s*(\S+)/i.exec(s) || [])[1] || '').toLowerCase(),
    input: rate('input'), output: rate('output'),
    in_errors: num(/(\d+) input errors/i), crc: num(/(\d+) CRC/i), out_errors: num(/(\d+) output errors/i), collisions: num(/(\d+) collisions/i),
    in_drops: num(/Input[^\n]*?(\d+) drops/i), out_drops: num(/Output[^\n]*?(\d+) drops/i), optics,
  };
}

/* ---------- views (pure) ---------- */
function speedMbps(s) { const m = /^(\d+(?:\.\d+)?)([MG])/i.exec(String(s || '')); return m ? Number(m[1]) * (m[2].toUpperCase() === 'G' ? 1000 : 1) : null; }
// a modular chassis (S7500X / S7600 / S10500 / S12500 / S9800): GE3/0/1 is slot 3, not IRF member 3; an IRF of chassis adds the member first
const CHASSIS = /^(?:LS-)?S(?:7[56]|10[05]|12[5-9]|98)\d{2}/i;
function placeOf(name, chassis) {
  const n = (/(\d+(?:\/\d+){0,3})$/.exec(name) || [, ''])[1].split('/').map(Number);
  if (n.length === 4) return { member: n[0], slot: n[1], index: n[3], card: 'IRF member ' + n[0] + ' · slot ' + n[1] };
  if (n.length === 3) return chassis ? { member: 1, slot: n[0], index: n[2], card: 'slot ' + n[0] } : { member: n[0], slot: n[1], index: n[2], card: 'IRF member ' + n[0] };
  return { member: 1, slot: 0, index: n[n.length - 1] || 0, card: '' };
}
function portsOf(d, snap, rd) {
  const byName = new Map(), model = String((rd && rd.version && rd.version.model) || (d.cli_facts && d.cli_facts.model) || d.model || (snap && snap.system && snap.system.descr) || '');
  const chassis = CHASSIS.test(model) || /\bS(?:7[56]|10[05]|12[5-9]|98)\d{2}/i.test(model);
  for (const i of (snap && snap.interfaces) || []) if (isPort(i.name)) byName.set(longName(i.name), { name: longName(i.name), oper: i.oper, admin: i.admin, speed_mbps: i.speed_mbps || null, description: i.alias || '', util: i.util_in == null && i.util_out == null ? null : Math.max(i.util_in || 0, i.util_out || 0), in_bps: i.in_bps, out_bps: i.out_bps, err_per_min: i.err_per_min == null ? null : i.err_per_min, disc_per_min: i.disc_per_min == null ? null : i.disc_per_min, errors: (i.in_errors || 0) + (i.out_errors || 0), changed: i.changed || '' });
  const r = rd || {};
  for (const b of r.ports || []) {
    if (!isPort(b.name)) continue;
    const p = byName.get(b.name) || { name: b.name, util: null, err_per_min: null, disc_per_min: null, errors: 0 };
    Object.assign(p, { link: b.link, type: b.type, pvid: b.pvid, duplex: b.duplex, speed: b.speed, description: b.description || p.description || '' });
    if (p.speed_mbps == null) p.speed_mbps = speedMbps(b.speed);
    if (!p.oper) { p.oper = b.link === 'up' ? 'up' : 'down'; p.admin = b.link === 'adm' ? 'down' : 'up'; }
    byName.set(b.name, p);
  }
  const lldp = new Map((r.lldp || []).map((x) => [x.port, x])), stp = new Map((r.stp || []).map((x) => [x.port, x])), tc = r.tc || {};
  const macCount = {}; for (const m of r.macs || []) macCount[m.port] = (macCount[m.port] || 0) + 1;
  const aggMember = new Set(); for (const v of r.agg_members || []) aggMember.add(v);
  const out = [...byName.values()].map((p) => {
    const pl = placeOf(p.name, chassis), nb = lldp.get(p.name), st = stp.get(p.name);
    const state = p.admin === 'down' || p.link === 'adm' ? 'adm' : p.oper === 'up' ? ((p.err_per_min || 0) > 0 ? 'err' : (p.util || 0) >= 80 ? 'hot' : 'up') : 'down';
    const fibre = /^(Ten|Twenty|Forty|Hundred)/i.test(p.name);   // before the first read (no link type yet) a 10G+ port on a switch is taken as its uplink
    const uplink = (p.type && p.type !== 'access') || aggMember.has(p.name) || !!(nb && !/^SEP|phone|cam|ap\b/i.test(nb.system) && st && st.role === 'ROOT') || (!p.type && fibre);
    return { name: p.name, short: shortName(p.name), member: pl.member, slot: pl.slot, index: pl.index, card: pl.card, fibre,
      state, oper: p.oper || 'unknown', admin: p.admin || 'unknown', speed_mbps: p.speed_mbps, speed: p.speed || '', duplex: p.duplex || '', type: p.type || '', pvid: p.pvid == null ? null : p.pvid,
      description: p.description || '', util: p.util, in_bps: p.in_bps == null ? null : p.in_bps, out_bps: p.out_bps == null ? null : p.out_bps, err_per_min: p.err_per_min, disc_per_min: p.disc_per_min, errors: p.errors || 0,
      changed: p.changed || '', uplink, neighbour: nb ? { system: nb.system, port: nb.remote_port } : null, macs: macCount[p.name] || 0, stp: st ? { role: st.role, state: st.state } : null, tc: tc[p.name] || 0 };
  });
  out.sort((a, b) => a.member - b.member || a.slot - b.slot || Number(a.fibre) - Number(b.fibre) || a.index - b.index);
  return out;
}
function fix(sev, title, detail, next, action) { return Object.assign({ severity: sev, title, detail, next: next || [] }, action ? { action } : {}); }
function findingsOf(d, snap, rd, ports, ctx) {
  const F = [], sys = sysOf(snap, rd, ctx.now), r = rd || {}, t = ctx.now;
  if (!snap) F.push(fix('medium', 'Not polled yet', 'No SNMP / ping poll of this switch since the engine started.', [], null));
  else if (snap.ok === false) F.push(fix('critical', 'Switch not reachable', String((snap.errors || [])[0] || 'no reply to ping or SNMP').slice(0, 200), ['ping ' + d.ip + ' from the SIEM server', 'check the uplink of the switch on its upstream switch']));
  if (sys.cpu_pct != null && sys.cpu_pct >= 80) F.push(fix('high', `CPU ${Math.round(sys.cpu_pct)}%`, 'A busy CPU on a switch is usually a loop, a broadcast storm or many STP topology changes.', ['display cpu-usage', 'display stp tc', 'display logbuffer']));
  if (sys.mem_pct != null && sys.mem_pct >= 85) F.push(fix('medium', `Memory ${Math.round(sys.mem_pct)}%`, 'Memory is nearly full; check for a memory leak in this Comware release.', ['display memory', 'display version']));
  const hot = (r.temps || []).filter((x) => x.warning != null && x.temp >= x.warning);
  const temp = sys.temp_c != null ? sys.temp_c : (r.temps || []).reduce((m, x) => Math.max(m, x.temp), -Infinity);
  if (hot.length) F.push(fix('high', `Temperature ${hot[0].temp}°C on slot ${hot[0].slot} (warning ${hot[0].warning}°C)`, 'Check the room cooling and the fans.', ['display environment', 'display fan']));
  else if (Number.isFinite(temp) && temp >= 65) F.push(fix('medium', `Temperature ${temp}°C`, 'Hotter than usual for a switch; check cooling and airflow.', ['display environment']));
  for (const p of (r.power || []).filter((x) => !x.ok)) F.push(fix('high', `Power supply ${p.id}${p.slot != null ? ' (slot ' + p.slot + ')' : ''} ${p.state}`, 'The switch runs on one power supply: a second failure takes it down. Replace the unit.', ['display power', 'display device manuinfo']));
  for (const f of (r.fans || []).filter((x) => !x.ok)) F.push(fix('high', `Fan ${f.id}${f.slot != null ? ' (slot ' + f.slot + ')' : ''} ${f.state}`, 'Replace the fan tray before the switch overheats.', ['display fan', 'display environment']));
  if (r.irf_prev && r.irf && r.irf.length < r.irf_prev.length) F.push(fix('critical', `IRF stack lost a member (${r.irf_prev.length} → ${r.irf.length})`, 'A member of the IRF stack left: check its power and the IRF cables.', ['display irf', 'display irf topology', 'display irf link']));
  for (const p of ports.filter((x) => x.state === 'err').slice(0, 5)) F.push(fix('medium', `${p.short}: ${p.err_per_min} errors / min`, p.uplink ? 'Errors on an uplink slow everything behind it: check the SFP and fibre.' : 'Usually a bad cable, a bad patch lead or a duplex mismatch.', [`display interface ${p.name}`].concat(p.fibre ? [`display transceiver diagnosis interface ${p.name}`] : []), { type: 'troubleshoot', kind: 'errors', port: p.name }));
  for (const p of ports.filter((x) => x.uplink && (x.util || 0) >= 80).slice(0, 3)) F.push(fix('medium', `Uplink ${p.short} at ${p.util}%`, 'The uplink is near capacity: users behind it will see slowness. Add a link to the aggregation or move traffic.', [`display interface ${p.name}`, 'display link-aggregation summary'], { type: 'troubleshoot', kind: 'slow', port: p.name }));
  for (const p of ports.filter((x) => x.oper === 'up' && x.speed_mbps && x.speed_mbps < 1000 && !x.uplink && /^GigabitEthernet/.test(x.name)).slice(0, 3)) F.push(fix('low', `${p.short} linked at ${p.speed_mbps} Mbit/s`, 'A gigabit port that comes up at 100 Mbit/s usually has a damaged cable (a broken pair).', [`display interface ${p.name}`], { type: 'troubleshoot', kind: 'slow', port: p.name }));
  for (const p of ports.filter((x) => /^H/i.test(x.duplex || '')).slice(0, 3)) F.push(fix('medium', `${p.short} is half duplex`, 'Half duplex means a duplex mismatch or an old device: errors and slowness follow.', [`display interface ${p.name}`]));
  for (const p of ports.filter((x) => !x.uplink && x.macs >= 8 && !x.neighbour).slice(0, 3)) F.push(fix('low', `${p.short}: ${p.macs} devices on one access port`, 'Several devices behind one wall port: an unmanaged switch or hub - a common source of loops.', [`display mac-address interface ${p.name}`], { type: 'troubleshoot', kind: 'loop', port: p.name }));
  for (const p of ports.filter((x) => x.tc >= 50).slice(0, 3)) F.push(fix('high', `${p.short}: ${p.tc} spanning-tree topology changes`, 'Many topology changes flush MAC tables and cause short outages: a flapping link or a loop behind this port.', ['display stp tc', `display interface ${p.name}`], { type: 'troubleshoot', kind: 'loop', port: p.name }));
  if ((r.moves || []).length) F.push(fix('high', `${r.moves.length} MAC address(es) moving between ports`, 'The same device seen on two ports between reads: a loop or a device moved. ' + r.moves.slice(0, 3).map((m) => m.mac + ' ' + shortName(m.from) + '→' + shortName(m.to)).join(', '), ['display mac-address', 'display stp brief'], { type: 'troubleshoot', kind: 'loop' }));
  const backup = ctx.backup;
  if (backup && backup !== 'ok') F.push(fix(backup === 'failing' ? 'high' : 'medium', `Configuration backup ${backup}`, 'The daily configuration read (read only) has not succeeded recently: check the SSH login and host key.', ['display current-configuration']));
  const cmpT = ctx.target ? cwCmp(ctx.version, ctx.target) : null;
  if (cmpT != null && cmpT < 0) F.push(fix('medium', `Firmware ${cwRel(ctx.version).label}, the target for ${ctx.model || 'this model'} is ${cwRel(ctx.target).label}`, 'Plan the upgrade in the Firmware view: a second person approves, the engineer upgrades in the maintenance window, the platform checks the release after the reboot.', ['display version', 'display boot-loader']));
  else if (ctx.majority && ctx.version && ctx.version !== ctx.majority) F.push(fix('low', `Firmware ${ctx.version} (most ${ctx.model || 'switches'}: ${ctx.majority})`, 'Different releases on the same model make behaviour inconsistent; plan an upgrade window.', ['display version']));
  if (!r.at) F.push(fix('low', 'Ports, VLANs and neighbours not read yet', ctx.canRead ? 'Press "Read now" (operator), or wait for the next 30-minute read.' : 'An administrator adds the read-only SSH login and trusts the host key (AI Network Engineer → Devices → this switch).', []));
  else if (t - r.at > DAY) F.push(fix('low', 'Last read over a day ago', 'The port details are older than a day.', []));
  return F;
}
const SEV = { critical: 40, high: 15, medium: 7, low: 2 };
function score(F) { return Math.max(0, 100 - F.reduce((s, f) => s + (SEV[f.severity] || 0), 0)); }

/* ---------- troubleshooting (deterministic) ---------- */
function troubleshoot(view, kind, portName) {
  const P = view.ports, p = portName ? P.find((x) => x.name === longName(portName)) : null, r = view.read || {};
  if (portName && !p) throw Object.assign(new Error(`port ${String(portName).slice(0, 40)} is not on ${view.name}`), { status: 404 });
  const ev = [], next = [], actions = []; let verdict = '', sev = 'info';
  const say = (ok, text) => ev.push({ ok, text });
  if (kind === 'port-down') {
    if (!p) throw Object.assign(new Error('port is required'), { status: 400 });
    next.push(`display interface ${p.name}`, `display current-configuration interface ${p.name}`);
    if (p.state === 'adm') { verdict = `${p.short} is shut down in the configuration (administratively down).`; sev = 'medium'; say(false, 'admin state: down (shutdown)'); actions.push({ action: 'enable', port: p.name, label: 'Enable the port (undo shutdown)' }); }
    else if (p.oper === 'up') { verdict = `${p.short} is up. If the user still has no network, check the VLAN (PVID ${p.pvid == null ? '?' : p.pvid}) and the device's IP settings.`; say(true, 'link up' + (p.speed_mbps ? ' at ' + p.speed_mbps + ' Mbit/s' : '')); }
    else {
      verdict = `${p.short} has no link: the cable, the patch panel or the device at the far end.`; sev = 'medium'; say(false, 'admin up, link down');
      if (p.changed) say(false, 'it changed state at the last poll: ' + p.changed + ' (flapping link or device restarted)');
      if (p.fibre) next.push(`display transceiver diagnosis interface ${p.name}`);
      if (!p.uplink) actions.push({ action: 'bounce', port: p.name, label: 'Bounce the port (shutdown + undo shutdown) - for a stuck PoE phone / camera' });
    }
    const vlan = (r.vlans || []).find((v) => v.id === p.pvid);
    if (p.pvid != null && r.vlans && r.vlans.length && !vlan) { say(false, `PVID ${p.pvid} is not a VLAN on this switch`); verdict += ` The port's VLAN ${p.pvid} does not exist on the switch.`; sev = 'high'; actions.push({ action: 'vlan-create', vlan: p.pvid, label: `Create VLAN ${p.pvid}` }); }
    else if (vlan) say(true, `VLAN ${vlan.id} (${vlan.name}) exists`);
    if (p.stp && /DISCARD|BLOCK/i.test(p.stp.state)) say(false, `spanning tree is ${p.stp.state} on this port (role ${p.stp.role})`);
  } else if (kind === 'slow') {
    const list = p ? [p] : P.filter((x) => x.oper === 'up');
    for (const x of list) {
      if ((x.util || 0) >= 80) say(false, `${x.short} at ${x.util}% of ${x.speed_mbps} Mbit/s`);
      if ((x.err_per_min || 0) > 0) say(false, `${x.short}: ${x.err_per_min} errors / min`);
      if (/^H/i.test(x.duplex)) say(false, `${x.short} half duplex - duplex mismatch`);
      if (x.speed_mbps && x.speed_mbps < 1000 && /^GigabitEthernet/.test(x.name)) say(false, `${x.short} linked at only ${x.speed_mbps} Mbit/s - cable fault`);
    }
    const up = P.filter((x) => x.uplink && (x.util || 0) >= 80);
    for (const u of up) if (!p || u.name !== p.name) say(false, `uplink ${u.short} at ${u.util}%: everything behind this switch shares it`);
    const cpu = view.system && view.system.cpu_pct; if (cpu != null && cpu >= 80) say(false, `switch CPU ${Math.round(cpu)}%`);
    sev = ev.some((e) => !e.ok) ? 'medium' : 'info';
    verdict = ev.some((e) => !e.ok) ? 'Found what slows traffic: ' + ev.filter((e) => !e.ok).map((e) => e.text).slice(0, 3).join('; ') + '.' : 'No congestion, errors, duplex or speed problem on the switch: look at the server, the Wi-Fi or the WAN.';
    if (!ev.length) say(true, 'utilisation, errors, duplex and speed are normal');
    next.push(...(p ? [`display interface ${p.name}`] : []), 'display interface brief', 'display cpu-usage');
  } else if (kind === 'errors') {
    const list = (p ? [p] : P.filter((x) => (x.err_per_min || 0) > 0)).sort((a, b) => (b.err_per_min || 0) - (a.err_per_min || 0));
    for (const x of list.slice(0, 10)) { say(!(x.err_per_min > 0), `${x.short}: ${x.err_per_min == null ? 'no rate yet' : x.err_per_min + ' errors / min'}${x.uplink ? ' (uplink)' : ''}`); next.push(`display interface ${x.name}`); if (x.fibre) next.push(`display transceiver diagnosis interface ${x.name}`); }
    const bad = list.filter((x) => x.err_per_min > 0);
    sev = bad.length ? (bad.some((x) => x.uplink) ? 'high' : 'medium') : 'info';
    verdict = bad.length ? `${bad.length} port(s) taking errors. CRC errors: replace the patch lead or cable first; on fibre check the RX power (below -14 dBm is too weak) and clean or replace the SFP.` : 'No port is taking errors now.';
  } else if (kind === 'loop') {
    next.push('display stp brief', 'display stp tc', 'display mac-address', 'display cpu-usage');
    for (const m of (r.moves || []).slice(0, 8)) say(false, `${m.mac} moved ${shortName(m.from)} → ${shortName(m.to)} (VLAN ${m.vlan})`);
    const tcs = P.filter((x) => x.tc >= 50).sort((a, b) => b.tc - a.tc);
    for (const x of tcs.slice(0, 5)) say(false, `${x.short}: ${x.tc} topology changes`);
    const hubs = P.filter((x) => !x.uplink && x.macs >= 8 && !x.neighbour);
    for (const x of hubs.slice(0, 5)) say(false, `${x.short}: ${x.macs} MAC addresses on one access port (unmanaged switch?)`);
    const cpu = view.system && view.system.cpu_pct; if (cpu != null && cpu >= 80) say(false, `switch CPU ${Math.round(cpu)}% (loops load the CPU)`);
    if (!(r.stp || []).length) say(false, 'spanning tree reports no ports: is STP enabled? (display stp)');
    const suspect = (p && !p.uplink ? p : null) || hubs[0] || tcs.find((x) => !x.uplink) || null;
    sev = ev.length ? 'high' : 'info';
    verdict = ev.length ? (suspect ? `Loop signs point at ${suspect.short}. Shutting that access port stops a loop at once; then find the cable plugged back into the network.` : 'Loop signs found - follow the MAC moves to the edge port.') : 'No loop signs: no MAC moves, no burst of topology changes, normal CPU.';
    if (suspect) actions.push({ action: 'disable', port: suspect.name, label: `Shut down ${suspect.short} (stops the loop; a person approves)` });
    if (!ev.length) say(true, 'no MAC moves, no topology-change burst, CPU normal');
  } else throw Object.assign(new Error('kind must be one of: ' + KINDS.join(', ')), { status: 400 });
  return { switch: view.id, name: view.name, kind, port: p ? p.name : null, verdict, severity: sev, evidence: ev, next: [...new Set(next)].slice(0, 10), actions, read_at: r.at || null };
}

/* ---------- the manager ---------- */
/* ---------- set-up commands (pure): SNMPv3 read-only and a read-only SSH user for one switch ----------
   Only placeholders for the passwords - they are typed on the switch and in the Integration Hub, never shown or stored here. */
const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
function setupCommands({ comware, release, chassis, platformIp, acl = 2090, siemIp, syslogPort = 5514, sflowPort = 6343, agentIp, uplinks } = {}) {
  const v = comware === 5 ? 5 : 7, ip = IPV4.test(String(platformIp || '')) ? platformIp : '<PLATFORM_IP>', siem = IPV4.test(String(siemIp || '')) ? siemIp : ip === '<PLATFORM_IP>' ? '<SIEM_IP>' : ip;
  const agent = IPV4.test(String(agentIp || '')) ? agentIp : '<SWITCH_IP>', ups = (uplinks || []).filter((x) => PORT_RE.test(x)).slice(0, 8), upl = ups.length ? ups : ['<UPLINK_PORT>'];
  const sp = Number.isInteger(+syslogPort) && +syslogPort > 0 && +syslogPort < 65536 ? +syslogPort : 5514, fp = Number.isInteger(+sflowPort) && +sflowPort > 0 && +sflowPort < 65536 ? +sflowPort : 6343;
  const basic = v === 7 && (chassis || (release || 0) >= 6000), aclLine = (basic ? 'acl basic ' : 'acl number ') + acl;
  const snmp = ['system-view', aclLine, ' description ZYBERON-SNMP-READ', ' rule 5 permit source ' + ip + ' 0', ' rule 100 deny', ' quit', 'snmp-agent', 'snmp-agent sys-info version v3', 'undo snmp-agent sys-info version v1 v2c',
    'snmp-agent mib-view included ZYB-RO iso', 'snmp-agent mib-view excluded ZYB-RO 1.3.6.1.6.3.15', 'snmp-agent mib-view excluded ZYB-RO 1.3.6.1.6.3.16', 'snmp-agent group v3 ZYB-RO privacy read-view ZYB-RO acl ' + acl,
    'snmp-agent usm-user v3 zyb-snmp ZYB-RO ' + (v === 7 ? 'simple ' : '') + 'authentication-mode sha <AUTH_PASS> privacy-mode aes128 <PRIV_PASS> acl ' + acl, 'quit', 'save force'];
  const ssh = v === 7
    ? ['system-view', 'public-key local create rsa', 'ssh server enable', 'local-user zyb-ro class manage', ' password simple <SSH_PASS>', ' service-type ssh', ' authorization-attribute user-role network-operator', ' undo authorization-attribute user-role network-admin', ' quit', 'quit', 'save force']
    : ['system-view', 'public-key local create rsa', 'ssh server enable', 'local-user zyb-ro', ' password cipher <SSH_PASS>', ' service-type ssh', ' authorization-attribute level 1', ' quit', 'quit', 'save force'];
  const rollback = ['system-view', 'undo snmp-agent usm-user v3 zyb-snmp ZYB-RO', 'undo snmp-agent group v3 ZYB-RO privacy', 'undo snmp-agent mib-view ZYB-RO', 'undo ' + aclLine, v === 7 ? 'undo local-user zyb-ro class manage' : 'undo local-user zyb-ro', 'quit', 'save force'];
  // syslog to the SIEM (the information center); the time stamp the SIEM's H3C parser reads; the switch clock must be right (NTP)
  const syslog = ['system-view', 'info-center enable', 'info-center loghost ' + siem + ' port ' + sp + ' facility local7', v === 7 ? 'info-center source default loghost level informational' : 'info-center source default channel loghost log level informational',
    'info-center timestamp loghost date', 'quit', 'save force'];
  // sFlow to the SIEM's flow collector, on the uplinks (traffic in and out of the switch); 1 in 4096 packets, counters every 60 s
  const sflow = ['system-view', 'sflow agent ip ' + agent, 'sflow collector 1 ip ' + siem + ' port ' + fp + ' description ZYBERON-FLOWS'];
  for (const u of upl) sflow.push('interface ' + u, ' sflow sampling-rate 4096', ' sflow flow collector 1', ' sflow counter interval 60', ' sflow counter collector 1', ' quit');
  sflow.push('quit', 'save force');
  const rollback_syslog = ['system-view', 'undo info-center loghost ' + siem, 'quit', 'save force'];
  const rollback_sflow = ['system-view'];
  for (const u of upl) rollback_sflow.push('interface ' + u, ' undo sflow flow collector', ' undo sflow sampling-rate', ' undo sflow counter collector', ' undo sflow counter interval', ' quit');
  rollback_sflow.push('undo sflow collector 1', 'undo sflow agent ip', 'quit', 'save force');
  const before = ['display version', 'display ntp-service status', 'display snmp-agent community', 'display acl ' + acl, 'display current-configuration | include authentication-mode', 'display info-center', 'display sflow'];
  const check = ['display local-user user-name zyb-ro', 'display info-center', 'display sflow', 'display snmp-agent usm-user', 'display snmp-agent group', 'display acl ' + acl];
  const notes = [
    'Replace <AUTH_PASS>, <PRIV_PASS> and <SSH_PASS> with your own passwords (8+ characters, all different). Type them on the switch and in the Integration Hub only - never in chat or e-mail.',
    'Before: "display snmp-agent community" - the set-up switches SNMP v1 / v2c off, so anything still polling with a community stops. "display acl ' + acl + '" must be empty; otherwise use a free number from 2000 to 2999 (all four places).',
    basic ? 'This switch takes "acl basic"; if it refuses it, use "acl number ' + acl + '".' : (v === 7 ? 'If the switch refuses "acl number", use "acl basic ' + acl + '".' : ''),
    'public-key local create rsa: answer 2048. If a key exists already, answer N - a new key changes the host key the platform trusts.',
    'The SSH login works only if the vty lines use "authentication-mode scheme" (check with the last "Before" command); changing that affects every login, so make it a separate change.',
    v === 5 ? 'Some Comware 5 releases refuse "display current-configuration" at level 1: the configuration backup then fails, ports and VLANs still work.' : '',
    chassis ? 'Chassis: if the platform reaches the switch through M-GigabitEthernet0/0/0 bound to a VPN instance ("display ip vpn-instance"), SNMP and SSH need that instance - tell your platform administrator before you apply this.' : '',
    'Rollback switches SNMP v1 / v2c back on only if you add "snmp-agent sys-info version v2c" - do it if something still needs a community.',
    ip === '<PLATFORM_IP>' ? 'Replace <PLATFORM_IP> with the platform server\'s address as the switch sees it.' : 'The ACL allows ' + ip + ' - the platform server\'s address towards this switch.',
  ].filter(Boolean);
  const hub = ['Integration Hub → H3C switches: the SSH read-only user zyb-ro with its password, then confirm the SSH host key it shows (compare: display public-key local rsa public).', 'If you set up SNMP: the SNMPv3 user zyb-snmp (SHA authentication, AES privacy) with its two passwords, on the same device.', 'Log Sources & Agents: add the switch as H3C / HPE Comware with its IP (needed on Comware 5, recommended on Comware 7).', 'If you set up sFlow: NetFlow Analytics → Settings - flow collection on, the switch added as an exporter.'];
  const syslog_notes = ['The switch sends its log to ' + siem + ' UDP ' + sp + ': logins and failed logins, every command typed, configuration saves, link up / down, spanning-tree changes, power supply and fan alarms - as they happen.',
    'The switch clock must be right (display ntp-service status shows "synchronized"); otherwise events land at the wrong time.',
    v === 5 ? 'Comware 5 logs are recognised only from a registered source: add this switch in Log Sources & Agents (H3C / HPE Comware, its IP ' + agent + ').' : 'Comware 7 logs are recognised on their own; register the switch in Log Sources & Agents (H3C / HPE Comware) to see it by name and get an alarm when it goes silent.'];
  const sflow_notes = ['sFlow sends 1 in 4096 packets and the port counters every 60 s from ' + (ups.length ? ups.join(', ') : 'the uplinks') + ' to ' + siem + ' UDP ' + fp + ' - who talks to whom, applications, traffic per port. It adds no load worth noting on the switch.',
    ups.length ? 'The ports are this switch\'s uplinks from its last read; add or remove interface blocks as you need.' : 'Replace <UPLINK_PORT> with the uplink ports (one interface block each) - read the switch once and they are filled in.',
    agent === '<SWITCH_IP>' ? 'Replace <SWITCH_IP> with the switch\'s management address.' : 'sflow agent ip is the switch\'s own address ' + agent + ' - the address its flows are known by.',
    'In NetFlow Analytics → Settings: flow collection on, and ' + agent + ' added as an exporter (only listed exporters are read).'];
  return { comware: v, acl: aclLine, platform_ip: ip, siem_ip: siem, syslog_port: sp, sflow_port: fp, uplinks: ups, before, snmp, ssh, syslog, sflow, check, rollback, rollback_syslog, rollback_sflow, notes, syslog_notes, sflow_notes, hub };
}

/* pure: the switch fleet overview - one row per H3C switch, worst first (the order a person should look in), with what each one
 * needs: up / down, the read (ok, partly read, failed, or interrupted by a restart - calm, the next read comes by itself), CPU,
 * memory, temperature, a failed power supply / fan, the IRF stack (and a member lost), ports up / with errors, the release against
 * the target for its model, STP topology changes, the last configuration backup, open plans. Nothing is guessed: a value the
 * reads did not return stays null. rows: fleetRows().rows; plans: { <switch id>: [{id, kind, status, title}] } */
function switchOverview(rows, { targets = {}, plans = {}, now = Date.now() } = {}) {
  const out = (rows || []).map((r) => {
    const s = r.system || {}, read = r.interrupted_at ? 'interrupted' : r.read_error ? 'failed' : !r.read_at ? (r.can_read ? 'not read' : 'no login') : r.warning ? 'partly' : 'ok';
    const tg = targets[r.model] || null, rv = cwRel(r.version), c = tg && rv ? cwCmp(rv, tg) : null;
    const fw = { release: rv ? rv.label : r.version || null, target: tg, state: !r.version ? 'unknown' : !tg ? 'no target' : c == null ? 'unknown' : c < 0 ? 'behind' : 'on target' };
    const open = plans[r.id] || [];
    let score = 0; const why = [], w = (n, t) => { score += n; why.push(t); };
    if (r.reach === 'down') w(1000, 'not reachable');
    if (r.irf_lost) w(500, 'IRF stack lost a member');
    if (r.psu_bad || r.fan_bad) w(300, 'power supply / fan failed');
    if (read === 'failed') w(200, 'the read fails');
    if (s.temp_c != null && s.temp_c >= 60) w(150, 'temperature ' + s.temp_c + ' °C');
    if ((s.cpu_pct != null && s.cpu_pct >= 85) || (s.mem_pct != null && s.mem_pct >= 90)) w(100, 'CPU / memory high');
    if (r.counts && r.counts.err) w(80, r.counts.err + ' port(s) with errors');
    if (r.stp_tc != null && r.stp_tc >= 50) w(70, r.stp_tc + ' STP topology changes');
    if (fw.state === 'behind') w(60, 'release behind the target');
    if (r.backup !== 'ok') w(r.backup === 'failing' ? 50 : 30, 'configuration backup ' + r.backup);
    if (read === 'no login' || read === 'not read') w(40, read === 'no login' ? 'no read-only SSH login / host key' : 'not read yet');
    if (read === 'partly') w(20, 'partly read');
    if (open.length) w(5, open.length + ' plan(s) open');
    return { id: r.id, name: r.name, ip: r.ip, site: r.site, role: r.role, model: r.model, state: r.reach, read, read_at: r.read_at, read_note: read === 'interrupted' ? 'interrupted by a restart of the platform - read again shortly' : read === 'failed' ? String(r.read_error || '').slice(0, 200) : read === 'partly' ? String(r.warning || '').slice(0, 200) : '',
      cpu: s.cpu_pct == null ? null : s.cpu_pct, mem: s.mem_pct == null ? null : s.mem_pct, temp: s.temp_c == null ? null : s.temp_c, psu_bad: r.psu_bad || 0, fan_bad: r.fan_bad || 0,
      irf: r.irf_members == null ? null : { members: r.irf_members, lost: !!r.irf_lost }, ports: r.counts ? { total: r.counts.ports, up: r.counts.up, err: r.counts.err } : null, firmware: fw, stp_tc: r.stp_tc == null ? null : r.stp_tc,
      backup: { state: r.backup, at: r.backup_at || null }, plans_open: open.slice(0, 10), can_read: !!r.can_read, score, why };
  });
  out.sort((a, b) => b.score - a.score || String(a.name).localeCompare(String(b.name)));
  const k = (f) => out.filter(f).length;
  return { rows: out, kpis: { switches: out.length, up: k((x) => x.state === 'up'), down: k((x) => x.state === 'down'), read_failing: k((x) => x.read === 'failed'), interrupted: k((x) => x.read === 'interrupted'), partly: k((x) => x.read === 'partly'),
    behind: k((x) => x.firmware.state === 'behind'), no_backup: k((x) => x.backup.state !== 'ok'), hardware: k((x) => x.psu_bad || x.fan_bad), plans_open: out.reduce((n, x) => n + x.plans_open.length, 0) },
    sites: [...new Set(out.map((x) => x.site))].sort(), roles: [...new Set(out.map((x) => x.role).filter(Boolean))].sort() };
}

function createH3c({ N, state, log, now, localIp, platformIp, siemIp, config: cfg, fleet: fgtFleet, wlan: wlanView }) {   // wlanView: () => the H3C Wireless view or null   // fgtFleet: () => the FortiGate fleet (fmg.js) or null
  const L = log || { info() {}, warn() {} }, clock = now || Date.now, col = state.collection('h3c_reads'), errs = state.collection('h3c_read_errors');
  const { inventory, poller, cli, tasks, changes } = N;
  // H3C wireless controllers (role wlc) are Comware too, but they are managed on H3C Wireless (h3c-wlan.js), not as switches
  const switches = () => inventory.list().filter((d) => d.vendor === VENDOR && d.role !== 'wlc');
  const sw = (id) => { const d = inventory.get(id); if (!d || d.vendor !== VENDOR || d.role === 'wlc') throw Object.assign(new Error('H3C switch not found'), { status: 404 }); return d; };
  const canRead = (d) => !!(cli && inventory.credentialSummary(d.id).ssh && cli.hostKey(d.id));
  const backupAt = () => { try { const v = N.ncm ? N.ncm.view() : null; return new Map(((v && v.devices) || []).map((x) => [x.id, x.last_read || null])); } catch (e) { L.warn('h3c: ncm view failed', { err: String(e.message).slice(0, 200) }); return new Map(); } };
  const backups = () => { try { const v = N.ncm ? N.ncm.view() : null; return new Map(((v && v.devices) || []).map((x) => [x.id, x.backup])); } catch (e) { L.warn('h3c: ncm view failed', { err: String(e.message).slice(0, 200) }); return new Map(); } };

  // reads of one switch share ONE run: a read asked for while another runs (the 30-minute read, Read now, Sync now, the catch-up after
  // a restart) waits for it and gets its result instead of being refused with "another SSH session is running"
  const reading = new Map();
  function read(id, by) {
    const d = sw(id), cur = reading.get(d.id); if (cur) return cur;
    const p = readOnce(d, by).finally(() => { if (reading.get(d.id) === p) reading.delete(d.id); });
    reading.set(d.id, p); return p;
  }
  async function readOnce(d, by) {
    if (!canRead(d)) throw Object.assign(new Error(`${d.name}: no read-only SSH login or trusted host key - an administrator adds them (Integration Hub → H3C switches, or AI Network Engineer → Devices → ${d.name})`), { status: 409 });
    const prev = col.get(d.id) || {}, outputs = {}, timings = [], stale = [];
    const failMark = (cmds, why) => cmds.forEach((c) => timings.push({ command: c, ms: null, state: 'failed', why: String(why).slice(0, 200) }));
    let a;
    try { a = await cli.run(d.id, READ_ESSENTIAL, { by, via: 'h3c', session_s: sessionFor(READ_ESSENTIAL.length) }); }
    catch (e) {
      // the service stopping is not the switch's error: the last read stays, the time is kept (a calm note), the catch-up reads it again
      if (CLIM.isInterrupted(e)) errs.put({ id: d.id, at: clock(), interrupted: true, error: '' });
      else errs.put({ id: d.id, at: clock(), error: String(e.message || e).slice(0, 300), kind: e.kind || '' });
      throw e;
    }
    let b = null, bErr = null;
    try { b = await cli.run(d.id, READ_DETAIL, { by, via: 'h3c', session_s: sessionFor(READ_DETAIL.length) }); } catch (e) { bErr = e; /* the essentials are kept; the detail views stay at their last good read (stale) */ }
    const take = (list, r) => list.forEach((c, i) => { const x = (r.results || [])[i] || {}; const bad = !!(x.error || x.skipped);
      timings.push({ command: c, ms: Number.isFinite(x.ms) ? x.ms : null, state: x.skipped ? 'skipped' : x.error ? 'failed' : 'ok', why: String(x.skipped || x.error || '').slice(0, 200) });
      if (!bad) outputs[c] = String(x.output || ''); });
    take(READ_ESSENTIAL, a); if (b) take(READ_DETAIL, b); else failMark(READ_DETAIL, CLIM.isInterrupted(bErr) ? 'interrupted by a restart of the SIEM service' : bErr ? bErr.message : 'not read');
    const o = (c) => outputs[c] || '';
    let briefOut = o('display interface brief'), ports = parseBrief(briefOut);
    if (!ports.length && REFUSED.test(briefOut)) { const v5 = await cli.run(d.id, ['display brief interface'], { by, via: 'h3c' }); briefOut = ((v5.results[0] || {}).output || ''); ports = parseBrief(briefOut); }   // Comware 5
    const macs = parseMacs(o('display mac-address')), agg = parseAgg(o('display link-aggregation summary'));
    // MAC moves since the last read: the same MAC on another access port in the same VLAN (uplinks excluded: MACs travel over them)
    const up = new Set(ports.filter((x) => x.type && x.type !== 'access').map((x) => x.name)), was = new Map((prev.mac_ports || []).map((x) => [x.mac + '|' + x.vlan, x.port]));
    const moves = [];
    if (outputs['display mac-address'] !== undefined) for (const m of macs) { const p0 = was.get(m.mac + '|' + m.vlan); if (p0 && p0 !== m.port && !up.has(p0) && !up.has(m.port)) moves.push({ mac: m.mac, vlan: m.vlan, from: p0, to: m.port }); }
    const rec = { id: d.id, at: clock(), by: by || '', ports, vlans: parseVlans(o('display vlan brief')), lldp: parseLldp(o('display lldp neighbor-information list')), macs: macs.slice(0, 8000), stp: parseStp(o('display stp brief')), agg,
      agg_members: (o('display link-aggregation summary').match(/\b(?:GE|XGE|WGE|FGE|HGE)\d+(?:\/\d+){2,3}/g) || []).map(longName), arp: parseArp(o('display arp')).slice(0, 8000), irf: parseIrf(o('display irf')), irf_prev: prev.irf && prev.irf.length ? prev.irf : null,
      tc: parseTc(o('display stp tc')), power: parseUnits(o('display power'), 'PSU|Power(?:ID)?'), fans: parseUnits(o('display fan'), 'Fan(?:ID)?'), temps: parseTemps(o('display environment')), version: parseVersion(o('display version')), cpu: parseCpu(o('display cpu-usage')), mem: parseMem(o('display memory')),
      moves: moves.slice(0, 50), mac_ports: macs.map((m) => ({ mac: m.mac, vlan: m.vlan, port: m.port })).slice(0, 8000), diag: ports.length ? null : briefDiag(briefOut) };
    // a view not read this time keeps its last good read (stale), never an empty table
    for (const t of timings) if (t.state !== 'ok' && prev.at) { const f = VIEW_FIELDS[t.command] || []; if (f.some((k) => prev[k] !== undefined && prev[k] !== null)) { for (const k of f) if (prev[k] !== undefined) rec[k] = prev[k]; stale.push(t.command); } }
    if (stale.includes('display interface brief') && rec.ports && rec.ports.length) rec.diag = null;
    const slow = timings.filter((x) => x.state !== 'ok');
    rec.timings = timings; rec.stale = stale;
    rec.warning = slow.length ? slow.map((x) => x.command + ': ' + (x.state === 'skipped' ? 'not run in time' : x.why.slice(0, 120))).filter((v, i, A) => A.indexOf(v) === i).slice(0, 4).join(' · ') + (slow.length > 4 ? ' (+' + (slow.length - 4) + ' more)' : '') + (stale.length ? ' - kept the last good read of ' + stale.length + ' view(s)' : '') : '';
    col.put(rec); errs.remove(d.id);
    if (rec.diag) L.warn('h3c read: no port in the answer', { device: d.id, code: rec.diag.code });
    L.info('h3c read', { device: d.id, by, ports: ports.length, macs: macs.length, moves: moves.length, partly: slow.length });
    return rec;
  }
  // the Integration Hub's Test: ONE short read-only command in its own short session - never the full read
  async function test(id, by) {
    const d = sw(id);
    if (!canRead(d)) throw Object.assign(new Error(`${d.name}: no read-only SSH login or trusted host key yet - add the login and confirm the host key first`), { status: 409 });
    const r = await cli.run(d.id, ['display version'], { by, via: 'h3c-test' }), x = r.results[0] || {}, v = parseVersion(x.output || '');
    if (x.error || x.skipped) throw Object.assign(new Error('display version: ' + (x.error || x.skipped)), { status: 502 });
    return { ok: true, model: v.model || '', version: v.version || '', ms: r.ms };
  }
  async function portDetail(id, port, by) {
    const d = sw(id), name = longName(port);
    if (!PORT_RE.test(name)) throw Object.assign(new Error('port must be an H3C port name, e.g. GigabitEthernet1/0/12'), { status: 400 });
    if (!canRead(d)) throw Object.assign(new Error(`${d.name}: no read-only SSH login or trusted host key`), { status: 409 });
    const fibre = /^(Ten|Twenty|Forty|Hundred)/i.test(name), r = await cli.run(d.id, [`display interface ${name}`].concat(fibre ? [`display transceiver diagnosis interface ${name}`] : []), { by, via: 'h3c' });
    const x = parsePortDetail((r.results[0] || {}).output, fibre ? (r.results[1] || {}).output : '');
    const hints = [];
    if (x.crc > 0) hints.push(`${x.crc} CRC errors: replace the patch lead / cable${fibre ? ', clean or replace the SFP' : ''}`);
    if (x.optics && x.optics.rx_dbm != null && x.optics.rx_dbm < -14) hints.push(`RX power ${x.optics.rx_dbm} dBm is too weak (below -14 dBm): dirty connector, bent fibre or a failing SFP at the far end`);
    if (/half-duplex/i.test(x.speed_duplex)) hints.push('half duplex: set both ends to auto-negotiate');
    if (/^100Mbps/i.test(x.speed_duplex) && /^GigabitEthernet/i.test(name)) hints.push('a gigabit port at 100 Mbit/s: usually a broken pair in the cable');
    return Object.assign({ switch: d.id, port: name, at: clock(), hints }, x);
  }

  function view(id, role) {
    const d = sw(id), all = fleetRows(), row = all.rows.find((x) => x.id === d.id), rd = col.get(d.id) || null, analyst = ['analyst', 'operator', 'admin'].includes(role);
    const plans = changes.list({}).filter((c) => c.device === d.id).slice(0, 30).map((c) => ({ id: c.id, title: c.title, status: c.status, risk: c.risk, proposed_by: c.proposed_by, decided_by: c.decided_by || '', task: c.task ? c.task.type : null, at: c.proposed_at }));
    const read = rd ? { at: rd.at, by: rd.by, vlans: rd.vlans, lldp: rd.lldp, stp: rd.stp, agg: rd.agg, irf: rd.irf, power: rd.power, fans: rd.fans, temps: rd.temps, version: rd.version, moves: analyst ? rd.moves : (rd.moves || []).map((m) => ({ vlan: m.vlan, from: m.from, to: m.to })),
      macs: analyst ? rd.macs.slice(0, 2000) : undefined, arp: analyst ? rd.arp.slice(0, 2000) : undefined, mac_count: (rd.macs || []).length, arp_count: (rd.arp || []).length } : null;
    return Object.assign({}, row, { read, ports: row.ports, no_ports: row.ports.length ? null : noPorts(d, rd), plans, task_status: tasks ? tasks.status(d.id) : { enabled: false, reason: 'approved tasks are not available' }, actions: Object.keys(ACTIONS) });
  }
  // why a switch shows no port, the first cause that applies, with the next step
  function noPorts(d, rd) {
    const c = inventory.credentialSummary(d.id) || {}, snap = poller.snapshot(d.id), e = errs.get(d.id);
    if (!c.ssh) return { code: 'no_ssh', text: 'no read-only SSH login' + (c.snmp ? '' : ' and no SNMP login'), fix: 'An administrator adds a read-only SSH user (user-role network-operator) in Integration Hub → H3C switches.' };
    if (!cli || !cli.hostKey(d.id)) return { code: 'no_hostkey', text: 'the SSH host key is not trusted yet, so the switch is not read', fix: 'An administrator reads the host key and confirms it (AI Network Engineer → Devices → ' + d.name + ' → SSH host key).' };
    if (e && (!rd || e.at > rd.at)) return { code: 'read_failed', text: 'the last read failed: ' + e.error, fix: /auth|password|denied|login/i.test(e.error) ? 'Check the SSH user and password on the switch (local-user ... service-type ssh).' : /timed out|timeout|refused|unreachable|EHOSTUNREACH|ECONNREFUSED/i.test(e.error) ? 'Check that TCP 22 is open from the platform to ' + d.ip + ' (ACL on the vty lines, firewall).' : /host key/i.test(e.error) ? 'The switch presents a different SSH host key: check why, then trust the new one.' : 'Press Read now again; if it repeats, check the switch log for the SSH session.', at: e.at };
    if (!rd) return { code: 'not_read', text: 'not read yet', fix: 'Press Read now (operator), or wait for the next 30-minute read.' };
    if (rd.diag) return Object.assign({ at: rd.at }, rd.diag);
    return { code: 'none', text: 'the switch reported no Ethernet port' + (snap && snap.ok === false ? '; SNMP is not answering either' : ''), fix: 'Check display interface brief on the switch.' };
  }
  function fleetRows() {
    const t = clock(), list = switches(), bk = backups(), bkAt = backupAt();
    const facts = (d) => { const rd = col.get(d.id) || {}; return { version: (rd.version && rd.version.version) || (d.cli_facts && d.cli_facts.version) || '', model: (rd.version && rd.version.model) || (d.cli_facts && d.cli_facts.model) || '' }; };
    const byModel = {}; for (const d of list) { const f = facts(d); if (f.model && f.version) ((byModel[f.model] = byModel[f.model] || {})[f.version] = (byModel[f.model][f.version] || 0) + 1); }
    const majority = (m) => { const v = byModel[m]; if (!v) return ''; const e = Object.entries(v).sort((a, b) => b[1] - a[1]); return e.length > 1 && e[0][1] > e[1][1] ? e[0][0] : ''; };
    const rows = list.map((d) => {
      const snap = poller.snapshot(d.id), rd = col.get(d.id) || null, ports = portsOf(d, snap, rd), f = facts(d), sys = sysOf(snap, rd, t);
      const F = findingsOf(d, snap, rd, ports, { now: t, backup: bk.get(d.id) || null, version: f.version, model: f.model, majority: majority(f.model), canRead: canRead(d), target: fwTargets()[f.model] || null });
      const reach = !snap ? 'unknown' : snap.ok === false ? 'down' : 'up', c = (s) => ports.filter((p) => p.state === s).length;
      const uplinkUtil = ports.filter((p) => p.uplink && p.util != null).reduce((m, p) => Math.max(m, p.util), null);
      const temp = sys.temp_c != null ? sys.temp_c : rd && rd.temps && rd.temps.length ? Math.max(...rd.temps.map((x) => x.temp)) : null;
      return { id: d.id, name: d.name, ip: d.ip, site: d.site || 'Unassigned', role: d.role || '', criticality: d.criticality || 2, model: f.model, version: f.version, serials: (d.cli_facts && d.cli_facts.serials) || [],
        reach, polled_at: snap ? snap.at : null, read_at: rd ? rd.at : null, can_read: canRead(d), backup: bk.get(d.id) || 'never', read_error: ((e) => (e && !e.interrupted && !CLIM.isInterrupted(e.error) && (!rd || e.at > rd.at) ? e.error : null))(errs.get(d.id)),
        read_kind: ((e) => (e && !e.interrupted && (!rd || e.at > rd.at) ? e.kind || '' : ''))(errs.get(d.id)),
        interrupted_at: ((e) => (e && (e.interrupted || CLIM.isInterrupted(e.error)) && (!rd || e.at > rd.at) ? e.at : null))(errs.get(d.id)),
        warning: rd && rd.warning || '', timings: rd && rd.timings || null, stale: rd && rd.stale || [],
        ssh: !!(inventory.credentialSummary(d.id) || {}).ssh, snmp: !!(inventory.credentialSummary(d.id) || {}).snmp, hostkey: !!(cli && cli.hostKey(d.id)),
        system: { cpu_pct: sys.cpu_pct == null ? null : Math.round(sys.cpu_pct), mem_pct: sys.mem_pct == null ? null : Math.round(sys.mem_pct), temp_c: temp, uptime_s: sys.uptime_s == null ? null : sys.uptime_s, source: sys.source },
        counts: { ports: ports.length, up: c('up') + c('err') + c('hot'), down: c('down'), adm: c('adm'), err: c('err'), hot: c('hot'), uplinks: ports.filter((p) => p.uplink).length },
        uplink_util: uplinkUtil, irf_members: rd && rd.irf ? rd.irf.length : null, irf_lost: !!(rd && rd.irf_prev && rd.irf && rd.irf.length < rd.irf_prev.length), vlans: rd && rd.vlans ? rd.vlans.length : null,
        stp_tc: rd && rd.tc ? Object.values(rd.tc).reduce((a, b) => a + b, 0) : null, backup_at: bkAt.get(d.id) || null,
        psu_bad: rd ? (rd.power || []).filter((x) => !x.ok).length : 0, fan_bad: rd ? (rd.fans || []).filter((x) => !x.ok).length : 0,
        findings: F, score: reach === 'down' ? 0 : score(F), ports };
    });
    // the FortiGates each switch connects to (LLDP), with their health - read from the fleet as it is (nothing polled for it)
    let FG = null; if (fgtFleet) { try { const fl = fgtFleet(); FG = fl ? fortigateLinks(list.map((d) => ({ id: d.id, name: d.name, lldp: (col.get(d.id) || {}).lldp || [] })), fl, t) : null; } catch (e) { L.warn('h3c: FortiGate status not read', { err: String(e.message).slice(0, 200) }); } }
    if (FG) for (const r of rows) r.fortigates = FG.by_switch[r.id] || [];
    // the wireless access points on each switch's ports (LLDP) - read from the H3C Wireless view as it is
    let WL = null; if (wlanView) { try { const v = wlanView(); WL = v ? apLinks(rows, list.map((d) => ({ id: d.id, name: d.name, lldp: (col.get(d.id) || {}).lldp || [] })), v) : null; } catch (e) { L.warn('h3c: wireless status not read', { err: String(e.message).slice(0, 200) }); } }
    if (WL) for (const r of rows) r.aps = WL.by_switch[r.id] || [];
    return { rows, byModel, FG, WL };
  }
  // the open plans per switch: port / VLAN changes (cw-* tasks, four-eyes) and firmware plans
  function openPlans() {
    const by = {}, add = (id, x) => { (by[id] = by[id] || []).push(x); };
    try { for (const c of changes.list({}).filter((x) => ['proposed', 'approved', 'executing'].includes(x.status))) add(c.device, { id: c.id, kind: c.task ? c.task.type : 'change', status: c.status, title: c.title }); } catch (e) { L.warn('h3c: change plans not read', { err: String(e.message).slice(0, 160) }); }
    for (const p of plans.all((x) => ['proposed', 'approved', 'verifying'].includes(x.status))) for (const sid of p.switches || []) add(sid, { id: p.id, kind: 'firmware', status: p.status, title: 'Upgrade to ' + p.target });
    return by;
  }
  function fleet() {
    const { rows, byModel, FG, WL } = fleetRows(), t = clock();
    const sites = {}; for (const r of rows) { const s = sites[r.site] || (sites[r.site] = { site: r.site, switches: 0, down: 0, issues: 0, score: 0 }); s.switches++; if (r.reach === 'down') s.down++; s.issues += r.findings.filter((f) => f.severity !== 'low').length; s.score += r.score; }
    const siteList = Object.values(sites).map((s) => Object.assign(s, { score: Math.round(s.score / s.switches) })).sort((a, b) => a.score - b.score || a.site.localeCompare(b.site));
    const sum = (k) => rows.reduce((s, r) => s + (r.counts[k] || 0), 0);
    const insights = [];
    const down = rows.filter((r) => r.reach === 'down'); if (down.length) insights.push({ severity: 'critical', text: `${down.length} switch(es) not reachable: ${down.slice(0, 4).map((r) => r.name).join(', ')}`, filter: 'down' });
    const hw = rows.filter((r) => r.psu_bad || r.fan_bad); if (hw.length) insights.push({ severity: 'high', text: `${hw.length} switch(es) with a failed power supply or fan`, filter: 'hardware' });
    const er = rows.filter((r) => r.counts.err); if (er.length) insights.push({ severity: 'medium', text: `${sum('err')} port(s) taking errors on ${er.length} switch(es)`, filter: 'errors' });
    const hot = rows.filter((r) => r.uplink_util != null && r.uplink_util >= 80); if (hot.length) insights.push({ severity: 'medium', text: `${hot.length} switch(es) with an uplink above 80%`, filter: 'hot' });
    const bk = rows.filter((r) => r.backup !== 'ok'); if (bk.length) insights.push({ severity: 'medium', text: `${bk.length} switch(es) without a recent configuration backup`, filter: 'backup' });
    const drift = Object.entries(byModel).filter(([, v]) => Object.keys(v).length > 1); for (const [m, v] of drift) insights.push({ severity: 'low', text: `${m}: ${Object.keys(v).length} firmware releases in use (${Object.entries(v).map(([k, n]) => k + ' ×' + n).join(', ')})`, filter: 'firmware' });
    if (FG) { const bad = FG.items.filter((x) => x.links.length && (x.health === 'down' || x.health === 'attention'));
      if (bad.length) insights.push({ severity: bad.some((x) => x.health === 'down') ? 'high' : 'medium', text: `${bad.length} FortiGate(s) these switches connect to need attention: ${bad.slice(0, 3).map((x) => x.name + ' (' + x.health + (x.finding ? ' - ' + x.finding : '') + ')').join(', ')}`, filter: 'fortigate' }); }
    const unread = rows.filter((r) => !r.can_read); if (unread.length) insights.push({ severity: 'low', text: `${unread.length} switch(es) without a read-only SSH login or trusted host key: ports and VLANs cannot be read`, filter: 'unread' });
    const free = sum('down'); if (rows.length) insights.push({ severity: 'info', text: `${free} free (down) port(s) across the fleet - spare capacity before buying a switch`, filter: '' });
    return { generated_at: new Date(t).toISOString(), kpis: { switches: rows.length, up: rows.filter((r) => r.reach === 'up').length, down: down.length, ports: sum('ports'), ports_up: sum('up'), ports_down: sum('down'), ports_err: sum('err'),
      findings: rows.reduce((s, r) => s + r.findings.filter((f) => f.severity !== 'low').length, 0), score: rows.length ? Math.round(rows.reduce((s, r) => s + r.score, 0) / rows.length) : null, sites: siteList.length },
      sites: siteList, switches: rows.map((r) => Object.assign({}, r, { ports: undefined })), insights, overview: switchOverview(rows, { targets: fwTargets(), plans: openPlans(), now: t }), firmware: byModel, fortigates: FG ? { poll: FG.poll, items: FG.items, summary: FG.summary } : null, wireless: WL ? { at: WL.at, items: WL.items, summary: WL.summary } : null, kinds: KINDS, actions: Object.keys(ACTIONS),
      note: 'Read only: SNMP polls and fixed "display" commands over the read-only SSH login. Port changes are change plans a second person approves; uplinks are refused.' };
  }
  function find(q) {
    const s = String(q || '').trim(), mac = macNorm(s), ip = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(s) ? s : null;
    if (!mac && !ip) throw Object.assign(new Error('q must be a MAC address (any format) or an IPv4 address'), { status: 400 });
    const reads = switches().map((d) => ({ d, r: col.get(d.id) })).filter((x) => x.r);
    let macs = mac ? [mac] : [], arpHits = [];
    if (ip) { for (const { d, r } of reads) for (const a of r.arp || []) if (a.ip === ip) arpHits.push({ switch: d.name, mac: a.mac, vlan: a.vlan }); macs = [...new Set(arpHits.map((a) => a.mac))]; }
    const hits = [];
    for (const { d, r } of reads) {
      const up = new Set((r.ports || []).filter((p) => p.type && p.type !== 'access').map((p) => p.name).concat(r.agg_members || [])), lldp = new Map((r.lldp || []).map((x) => [x.port, x]));
      for (const m of r.macs || []) if (macs.includes(m.mac)) hits.push({ switch: d.id, name: d.name, site: d.site || '', port: m.port, short: shortName(m.port), vlan: m.vlan, edge: !up.has(m.port) && !lldp.get(m.port), neighbour: lldp.get(m.port) ? lldp.get(m.port).system : null, read_at: r.at });
    }
    hits.sort((a, b) => Number(b.edge) - Number(a.edge) || b.read_at - a.read_at);
    const at = hits.find((h) => h.edge) || null;
    return { q: s, mac: macs[0] || null, ip, arp: arpHits.slice(0, 10), connected_at: at, seen: hits.slice(0, 30), switches_read: reads.length,
      verdict: at ? `${macs[0]} is connected to ${at.name} port ${at.short} (VLAN ${at.vlan}).` : hits.length ? 'Seen only on uplinks: the device is behind a switch that is not read (or not H3C).' : ip && !macs.length ? `No switch has ${ip} in its ARP table: the gateway may be a firewall or another router.` : 'Not found in any read switch\'s MAC table: the device is off, or on a switch that has not been read.' };
  }
  function propose(id, b, by) {
    const d = sw(id), type = ACTIONS[b.action]; if (!type) throw Object.assign(new Error('action must be one of: ' + Object.keys(ACTIONS).join(', ')), { status: 400 });
    if (!tasks) throw Object.assign(new Error('approved tasks are not available'), { status: 503 });
    const params = b.action === 'vlan-create' ? { vlan: b.vlan, name: b.name } : b.action === 'vlan' ? { vlan: b.vlan, interfaces: b.ports && b.ports.length ? b.ports : [b.port], description: b.description } : b.action === 'description' ? { interface: b.port, description: b.description } : { interface: b.port };
    return tasks.propose({ device: d.id, type, params, reason: b.reason, source: 'user' }, by);
  }
  async function autoRead() {
    let n = 0; const t = clock();
    for (const d of switches()) {
      if (n >= 10) break; const r = col.get(d.id);
      if (!canRead(d) || (r && t - r.at < 25 * 60000)) continue;
      n++; try { await read(d.id, 'system:h3c-auto'); } catch (e) { if (CLIM.isInterrupted(e)) continue; /* the service is stopping: kept as interrupted, read again after the start */ log && log.every ? log.every('h3c.auto.' + d.id, 3600000, 'warn', 'h3c auto read failed', { device: d.id, err: String(e.message).slice(0, 200) }) : L.warn('h3c auto read failed', { device: d.id, err: String(e.message).slice(0, 200) }); }
    }
    try { verifyFw(); } catch (e) { L.warn('h3c: firmware verification failed', { err: String(e.message).slice(0, 200) }); }
    return { read: n };
  }
  // the platform's source address towards an IP: a UDP "connect" picks the route and sends nothing
  const srcIp = localIp || ((ip) => new Promise((ok) => { let s; const done = (v) => { try { s.close(); } catch (e) { /* closing a socket that never opened: nothing to free */ } ok(v); };
    try { s = require('node:dgram').createSocket('udp4'); s.on('error', () => done(null)); s.connect(9, ip, () => { let a = null; try { a = s.address().address; } catch (e) { a = null; /* not connected: no route */ } done(a); }); } catch (e) { ok(null); /* no route to the switch from here */ } }));
  async function setup(id) {
    const d = sw(id), rd = col.get(d.id) || null, ver = (rd && rd.version) || {}, model = String(ver.model || (d.cli_facts && d.cli_facts.model) || ''), vs = String(ver.version || (d.cli_facts && d.cli_facts.version) || '');
    const comware = /^7\./.test(vs) ? 7 : /^5\./.test(vs) ? 5 : null, rel = +((/Release\s+(\d{4})/i.exec(vs) || [])[1] || 0), chassis = CHASSIS.test(model);
    let pip = platformIp || null; if (!pip && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(String(d.ip || ''))) pip = await Promise.race([srcIp(d.ip), new Promise((r) => setTimeout(() => r(null), 1500))]);
    const c = inventory.credentialSummary(d.id) || {}, snap = poller.snapshot(d.id);
    const status = { snmp: c.snmp ? (snap && snap.ok !== false && (snap.sources || []).includes('snmp') ? 'answering' : 'set, not answering yet') : 'not set', ssh: c.ssh ? (cli && cli.hostKey(d.id) ? (rd && rd.at ? 'reading' : 'set, host key trusted') : 'set, host key not trusted') : 'not set' };
    const sl = (cfg && cfg.syslog) || {}, nf = (cfg && cfg.netflow) || {}, fs = (state.collection('netflow_cfg').get('settings') || {});
    const flowOn = fs.enabled !== undefined ? !!fs.enabled : !!nf.enabled, sflowPort = ((fs.ports || {}).sflow) || ((nf.ports || {}).sflow) || 6343;
    const exp = state.collection('netflow_exporters').all().map((x) => String(x.ip)).concat((nf.exporters || []).map((x) => String(x && x.ip))).includes(String(d.ip).toLowerCase());
    status.syslog = sl.udp && sl.udp.enabled === false ? 'the SIEM does not listen on UDP syslog' : 'SIEM listening on UDP ' + ((sl.udp && sl.udp.port) || 5514);
    status.flows = !flowOn ? 'flow collection is off in NetFlow Analytics' : exp ? 'exporter allowed' : 'not on the exporter list yet';
    const uplinks = portsOf(d, snap, rd).filter((p) => p.uplink && !/^Bridge/i.test(p.name)).map((p) => p.name);
    const one = (v) => setupCommands({ comware: v, release: rel, chassis, platformIp: pip, siemIp: siemIp || pip, syslogPort: (sl.udp && sl.udp.port) || 5514, sflowPort, agentIp: d.ip, uplinks });
    return { switch: d.id, name: d.name, ip: d.ip, model: model || null, version: vs || null, detected: comware, chassis, status, sets: comware ? { [comware]: one(comware) } : { 7: one(7), 5: one(5) } };
  }
  /* ---------- firmware: plan and verify (never run from here: an upgrade reboots the switch) ---------- */
  const fwc = state.collection('h3c_fw'), plans = state.collection('h3c_fw_plans');
  function fwTargets() { return Object.assign({}, (fwc.get('targets') || {}).targets || {}); }
  function setTargets(list) {
    const t = {}, bad = [];
    for (const x of list || []) { const m = TARGET.exec(String(x).trim()); if (!m) { bad.push(String(x).slice(0, 40)); continue; } t[m[1]] = cwRel(m[2]).label; }
    if (bad.length) throw Object.assign(new Error('targets: MODEL=RELEASE, such as S5130S-28S-EI=R6343P05 (' + bad.slice(0, 3).join(', ') + ')'), { status: 400 });
    fwc.put({ id: 'targets', targets: t, at: clock() }); return t;
  }
  const factsOf = (d) => { const rd = col.get(d.id) || {}; return { version: (rd.version && rd.version.version) || (d.cli_facts && d.cli_facts.version) || '', model: (rd.version && rd.version.model) || (d.cli_facts && d.cli_facts.model) || '', at: rd.at || null }; };
  function firmware() {
    const T = fwTargets(), bk = backups(), models = {};
    const list = switches().map((d) => { const f = factsOf(d), r = cwRel(f.version), tg = T[f.model] || null, c = tg ? cwCmp(r, tg) : null;
      const m = models[f.model || 'unknown'] = models[f.model || 'unknown'] || { model: f.model || 'unknown', switches: 0, releases: {}, target: tg, behind: 0 };
      m.switches++; m.releases[r ? r.label : f.version || '?'] = (m.releases[r ? r.label : f.version || '?'] || 0) + 1; if (c != null && c < 0) m.behind++;
      return { id: d.id, name: d.name, ip: d.ip, site: d.site || 'Unassigned', model: f.model || '', version: f.version || '', release: r ? r.label : null, comware: /^5\./.test(f.version) ? 5 : /^7\./.test(f.version) ? 7 : null,
        target: tg, behind: c != null && c < 0, read_at: f.at, can_read: canRead(d), backup: bk.get(d.id) || 'never' }; });
    const P = plans.all().sort((a, b) => String(b.id).localeCompare(String(a.id)));
    return { targets: T, models: Object.values(models).sort((a, b) => b.behind - a.behind || a.model.localeCompare(b.model)), switches: list.sort((a, b) => Number(b.behind) - Number(a.behind) || a.name.localeCompare(b.name)),
      plans: P, kpis: { switches: list.length, behind: list.filter((x) => x.behind).length, no_target: list.filter((x) => !x.target).length, open_plans: P.filter((x) => ['proposed', 'approved', 'verifying'].includes(x.status)).length },
      note: 'Plan and verify: the platform never upgrades or reboots a switch. A second person approves the plan; the engineer upgrades in the window; the platform reads the release afterwards and closes the plan.' };
  }
  const planErr = (msg, status) => Object.assign(new Error(msg), { status: status || 400 });
  function mustPlan(id) { const p = plans.get(id); if (!p) throw planErr('firmware plan not found', 404); return p; }
  function nextPlanId() { let max = 0; for (const p of plans.all()) { const n = Number(String(p.id).slice(5)); if (n > max) max = n; } return 'H3FW-' + String(max + 1).padStart(6, '0'); }
  const iso = () => new Date(clock()).toISOString();
  function proposeFw(b, by) {
    const ids = [...new Set(b.switches || [])]; if (!ids.length || ids.length > 50) throw planErr('switches: 1 - 50 H3C switches');
    const ds = ids.map((x) => sw(x)), facts = ds.map(factsOf);
    const models = [...new Set(facts.map((f) => f.model || ''))]; if (models.length > 1 || !models[0]) throw planErr('switches: one model per plan - the image is per model (' + (models.filter(Boolean).join(', ') || 'model not read yet: press Read now') + ')');
    const tg = cwRel(b.target); if (!tg) throw planErr('target: the Comware release, such as R6343P05');
    const from = facts.map((f) => cwRel(f.version)); if (from.every((r) => r && cwCmp(r, tg) >= 0)) throw planErr('target: every switch already runs ' + tg.label + ' or newer');
    if (!WINDOW.test(String(b.window || ''))) throw planErr('window: the maintenance window (YYYY-MM-DDTHH:MM) - the upgrade reboots the switch');
    if (b.image && !IMAGE.test(b.image)) throw planErr('image: the file name of the H3C image, such as S5130S_EI-CMW710-R6343P05.ipe');
    if (!b.reason || String(b.reason).trim().length < 10) throw planErr('reason: say why, in at least 10 characters');
    const noRead = ds.filter((d) => !canRead(d)); if (noRead.length) throw planErr('switches: ' + noRead.map((d) => d.name).join(', ') + ' cannot be read (read-only SSH login and trusted host key) - the platform could not check the release after the upgrade', 409);
    const bk = backups(), comware = /^5\./.test(facts[0].version) ? 5 : 7;
    const prechecks = ds.map((d) => { const snap = poller.snapshot(d.id), rd = col.get(d.id) || {}; return { switch: d.name, reach: !snap ? 'unknown' : snap.ok === false ? 'down' : 'up', backup: bk.get(d.id) || 'never', irf_members: rd.irf ? rd.irf.length : null }; });
    const warnings = prechecks.filter((x) => x.reach === 'down').map((x) => x.switch + ' is not reachable now').concat(prechecks.filter((x) => x.backup !== 'ok').map((x) => x.switch + ': no recent configuration backup (' + x.backup + ') - take one before the window'));
    const plan = { id: nextPlanId(), switches: ds.map((d) => d.id), names: ds.map((d) => d.name), model: models[0], target: tg.label, from: [...new Set(from.map((r, i) => (r ? r.label : facts[i].version || '?')))], window: b.window, image: b.image || null,
      rollback: String(b.rollback || '').trim().slice(0, 400) || 'Set the previous image as the main boot image on every member (boot-loader file ... all main) and reboot; the previous image stays on flash until the plan is verified.',
      reason: String(b.reason).trim().slice(0, 600), prechecks, warnings, steps: fwSteps({ comware, image: b.image }), status: 'proposed', proposed_by: by, requested_by: b.requested_by ? String(b.requested_by).slice(0, 120) : null, proposed_at: iso(), history: [{ at: iso(), by, what: 'proposed' }] };
    return plans.put(plan);
  }
  const SERVICE = /^(ai:|system:|svc:|service:)/i;
  function decideFw(id, decision, by, comment) {
    const p = mustPlan(id);
    if (p.status !== 'proposed') throw planErr('only a proposed plan is decided (this one is ' + p.status + ')', 409);
    if (!['approved', 'rejected'].includes(decision)) throw planErr('decision: approved or rejected');
    if (SERVICE.test(String(by))) throw planErr('four-eyes: a person approves, never a service or AI identity', 403);
    const lo = (x) => String(x || '').toLowerCase();
    if (lo(by) === lo(p.proposed_by)) throw planErr('four-eyes: the person who proposed a plan does not approve it', 403);
    if (p.requested_by && lo(by) === lo(p.requested_by)) throw planErr('four-eyes: this was proposed by the AI at your request - another person approves it', 403);
    if (decision === 'rejected' && !(comment && String(comment).trim().length >= 5)) throw planErr('comment: say why it is rejected');
    return plans.patch(id, (x) => Object.assign(x, { status: decision, decided_by: by, decided_at: iso(), comment: String(comment || '').slice(0, 400), history: x.history.concat([{ at: iso(), by, what: decision }]) }));
  }
  function markFw(id, by, note) {
    const p = mustPlan(id);
    if (p.status !== 'approved') throw planErr('only an approved plan is marked done (this one is ' + p.status + ')', 409);
    return plans.patch(id, (x) => Object.assign(x, { status: 'verifying', done_by: by, marked_at: clock(), note: String(note || '').slice(0, 400), history: x.history.concat([{ at: iso(), by, what: 'upgraded by a person - waiting for the release to be read' }]) }));
  }
  // every plan waiting: each switch read AFTER it was marked, on the target release or newer → done; 48 h without → failed
  function verifyFw() {
    const out = [];
    for (const p of plans.all((x) => x.status === 'verifying')) {
      const got = p.switches.map((sid, i) => { const rd = col.get(sid) || {}, r = rd.version && rd.at > p.marked_at ? cwRel(rd.version.version) : null; return { name: p.names[i], release: r ? r.label : null, ok: !!r && cwCmp(r, p.target) >= 0 }; });
      const left = got.filter((g) => !g.ok);
      if (!left.length) out.push(plans.patch(p.id, (x) => Object.assign(x, { status: 'done', done_at: iso(), verified: got.map((g) => g.name + ' ' + g.release), pending: [], history: x.history.concat([{ at: iso(), by: 'platform', what: 'verified: ' + got.map((g) => g.name + ' ' + g.release).join(', ') }]) })));
      else if (clock() - p.marked_at > VERIFY_MS) out.push(plans.patch(p.id, (x) => Object.assign(x, { status: 'failed', done_at: iso(), error: 'not on ' + p.target + ' 48 h after the upgrade: ' + left.map((g) => g.name).join(', '), history: x.history.concat([{ at: iso(), by: 'platform', what: 'not verified: ' + left.map((g) => g.name + ' ' + (g.release || 'not read')).join(', ') }]) })));
      else if (JSON.stringify(p.pending || []) !== JSON.stringify(left.map((g) => g.name))) plans.patch(p.id, (x) => Object.assign(x, { pending: left.map((g) => g.name) }));
    }
    for (const p of out) L[p.status === 'failed' ? 'warn' : 'info']('h3c: firmware plan ' + p.status, { id: p.id, target: p.target, switches: p.switches.length });
    return out;
  }
  // read the plan's switches now (fixed display commands, read-only SSH), then check
  async function checkFw(id, by) {
    const p = mustPlan(id); if (p.status !== 'verifying') throw planErr('only a plan waiting for verification is checked (this one is ' + p.status + ')', 409);
    const errors = [];
    for (const sid of p.switches) { try { await read(sid, by); } catch (e) { errors.push(sid + ': ' + String(e.message).slice(0, 160)); } }
    verifyFw();
    return Object.assign({}, plans.get(id), { read_errors: errors });
  }
  return { fleet, view, read, test, portDetail, setup, troubleshoot: (id, kind, port, role) => troubleshoot(view(id, role), kind, port), find, propose, autoRead, firmware, setTargets, proposeFw, decideFw, markFw, verifyFw, checkFw };
}

function register(api, deps) {
  const P = prefixOf(deps), N = deps.netopsInstance || null;
  if (!N || !deps.state) return;
  // the FortiGate fleet (fmg-routes registers later: read at request time)
  const H = deps.h3c || createH3c({ N, state: deps.state, log: deps.log, now: deps.now, localIp: deps.h3cLocalIp, platformIp: ((deps.config || {}).netops || {}).platform_ip, siemIp: ((deps.config || {}).onboard || {}).siem_ip, config: deps.config,
    fleet: () => { const F = deps.fmgApi; return F && F.status && F.status().configured ? F.fleet() : null; },
    // H3C Wireless (h3c-wlan.js registers later: read at request time) - counts only
    wlan: () => (deps.h3cWlan && deps.h3cWlan.view ? deps.h3cWlan.view('viewer') : null) });
  deps.h3cInstance = H;
  if (deps.config && deps.config.netops && deps.config.netops.enabled !== false && !deps.netops && !deps.h3c) {
    const run = guard('netops.h3c.autoRead', () => H.autoRead());
    const loop = () => { const t = setTimeout(async () => { try { await run(); } finally { loop(); } }, 30 * 60000); if (t.unref) t.unref(); };
    loop();
  }
  const id = (ctx) => param(ctx.params.id, 'switch id');
  api.route('GET', `${P}/netops/h3c`, wrap(deps, null, (ctx) => Object.assign(H.fleet(), { role: ctx.role || 'viewer' })));
  api.route('GET', `${P}/netops/h3c/switches/:id`, wrap(deps, null, (ctx) => Object.assign(H.view(id(ctx), ctx.role), { role: ctx.role || 'viewer' })));
  api.route('GET', `${P}/netops/h3c/switches/:id/setup`, wrap(deps, 'operator', (ctx) => H.setup(id(ctx))));
  api.route('POST', `${P}/netops/h3c/switches/:id/read`, wrap(deps, 'operator', async (ctx) => {
    const sid = id(ctx); audit(ctx, 'netops.h3c.read', sid, {});
    const r = await H.read(sid, ctx.user);
    return { ok: true, at: r.at, ports: r.ports.length, vlans: r.vlans.length, macs: r.macs.length, moves: r.moves.length, warning: r.warning, timings: r.timings, stale: r.stale };
  }));
  // Test (Integration Hub): display version only, in a short session
  api.route('POST', `${P}/netops/h3c/switches/:id/test`, wrap(deps, 'operator', async (ctx) => {
    body(ctx.body).done(); const sid = id(ctx);
    try { const r = await H.test(sid, ctx.user); audit(ctx, 'netops.h3c.test', sid, { ok: true, ms: r.ms }); return r; }
    catch (e) { audit(ctx, 'netops.h3c.test', sid, { ok: false, kind: e.kind || '', error: String(e.message).slice(0, 200) }); throw e; }
  }));
  api.route('POST', `${P}/netops/h3c/switches/:id/port`, wrap(deps, 'operator', async (ctx) => {
    const sid = id(ctx), b = body(ctx.body).str('port', { max: 40, required: true }).done();
    audit(ctx, 'netops.h3c.port.read', sid, { port: b.port });
    return H.portDetail(sid, b.port, ctx.user);
  }));
  api.route('POST', `${P}/netops/h3c/switches/:id/troubleshoot`, wrap(deps, 'analyst', (ctx) => {
    const b = body(ctx.body).oneOf('kind', KINDS, { required: true }).str('port', { max: 40 }).done();
    return H.troubleshoot(id(ctx), b.kind, b.port || null, ctx.role);
  }));
  api.route('POST', `${P}/netops/h3c/find`, wrap(deps, 'analyst', (ctx) => {
    const b = body(ctx.body).str('q', { max: 40, required: true }).done();
    return H.find(b.q);
  }));
  // firmware: plan and verify (the platform never upgrades or reboots a switch)
  // Maintain → Back up now: the read-only configuration capture (display current-configuration through the allow-listed CLI, secrets
  // removed - config-audit.js / ncm.js) of THIS switch now; nothing is written to the switch
  api.route('POST', `${P}/netops/h3c/switches/:id/backup`, wrap(deps, 'operator', async (ctx) => {
    body(ctx.body).done(); const sid = id(ctx); H.view(sid, 'viewer');   // 404 for anything not an H3C switch
    if (!N.configAudit) throw new HttpError(503, 'configuration backups are not on this SIEM');
    const r = await N.configAudit.run({ force: true, only: sid }); audit(ctx, 'netops.h3c.backup', sid, r);
    if (r.failed) throw new HttpError(502, 'the configuration was not read - see the switch\'s backup state (Network Configuration Management)');
    if (!r.read) throw new HttpError(409, 'no read-only SSH login or trusted host key - the configuration cannot be read yet');
    return r;
  }));
  api.route('GET', `${P}/netops/h3c/firmware`, wrap(deps, null, (ctx) => Object.assign(H.firmware(), { role: ctx.role || 'viewer' })));
  api.route('PUT', `${P}/netops/h3c/firmware/targets`, wrap(deps, 'admin', (ctx) => {
    const b = body(ctx.body).list('targets', { required: true, max: 80, item: 'str', itemMax: 60 }).done(), t = H.setTargets(b.targets);
    audit(ctx, 'netops.h3c.firmware.targets', '', { targets: t }); return { targets: t };
  }));
  const pid = (ctx) => { const v = param(ctx.params.id, 'plan id'); if (!/^H3FW-\d{6}$/.test(v)) throw new HttpError(400, 'id: a firmware plan id (H3FW-000001)'); return v; };
  api.route('POST', `${P}/netops/h3c/firmware/plans`, wrap(deps, 'operator', (ctx) => {
    const b = body(ctx.body).list('switches', { required: true, max: 50, item: 'str', itemMax: 80 }).str('target', { required: true, max: 20 }).str('window', { required: true, max: 16 })
      .str('image', { max: 120 }).str('rollback', { max: 400 }).str('reason', { required: true, max: 600 }).done();
    const p = H.proposeFw(b, ctx.user);
    audit(ctx, 'netops.h3c.firmware.propose', p.id, { switches: p.names, model: p.model, target: p.target, from: p.from, window: p.window });
    return p;
  }));
  api.route('POST', `${P}/netops/h3c/firmware/plans/:id/decide`, wrap(deps, 'approve:eng:network', (ctx) => {
    const b = body(ctx.body).oneOf('decision', ['approved', 'rejected'], { required: true }).str('comment', { max: 400 }).done();
    const p = H.decideFw(pid(ctx), b.decision, ctx.user, b.comment);
    audit(ctx, 'netops.h3c.firmware.' + (b.decision === 'approved' ? 'approve' : 'reject'), p.id, { proposed_by: p.proposed_by, target: p.target, switches: p.switches.length });
    return p;
  }));
  api.route('POST', `${P}/netops/h3c/firmware/plans/:id/done`, wrap(deps, 'operator', async (ctx) => {
    const b = body(ctx.body).str('note', { required: true, max: 400 }).done(), id2 = pid(ctx);
    const p = H.markFw(id2, ctx.user, b.note);
    audit(ctx, 'netops.h3c.firmware.done', p.id, { target: p.target, switches: p.switches.length });
    return H.checkFw(id2, ctx.user);
  }));
  api.route('POST', `${P}/netops/h3c/firmware/plans/:id/verify`, wrap(deps, 'operator', async (ctx) => {
    body(ctx.body).done(); const id2 = pid(ctx), r = await H.checkFw(id2, ctx.user);
    audit(ctx, 'netops.h3c.firmware.verify', id2, { status: r.status, read_errors: r.read_errors.length });
    return r;
  }));
  api.route('POST', `${P}/netops/h3c/switches/:id/changes`, wrap(deps, 'operator', (ctx) => {
    const b = body(ctx.body).oneOf('action', Object.keys(ACTIONS), { required: true }).str('port', { max: 40 }).list('ports', { max: 48, item: 'str', itemMax: 40 })
      .int('vlan', { min: 2, max: 4094 }).str('name', { max: 32 }).str('description', { max: 80 }).str('reason', { max: 500, required: true }).done();
    if (b.action !== 'vlan-create' && !b.port && !(b.ports && b.ports.length)) throw new HttpError(400, 'port is required');
    if ((b.action === 'vlan' || b.action === 'vlan-create') && !b.vlan) throw new HttpError(400, 'vlan is required');
    if (b.action === 'description' && !b.description) throw new HttpError(400, 'description is required');
    const sid = id(ctx), p = H.propose(sid, b, ctx.user);
    audit(ctx, 'netops.h3c.change.propose', p.id, { device: sid, action: b.action, type: p.task && p.task.type, ports: b.ports && b.ports.length ? b.ports : b.port ? [b.port] : [], vlan: b.vlan || null });
    return p;
  }));
}

module.exports = { switchOverview, READ_ESSENTIAL, READ_DETAIL, sessionFor, apLinks, fortigateLinks, cwRel, cwCmp, fwSteps, register, createH3c, setupCommands, longName, shortName, macNorm, parseBrief, briefDiag, parseCpu, parseMem, sysOf, parseVlans, parseLldp, parseMacs, parseArp, parseStp, parseTc, parseAgg, parseIrf, parseUnits, parseTemps, parseVersion, parsePortDetail, portsOf, findingsOf, troubleshoot, ACTIONS, KINDS };
