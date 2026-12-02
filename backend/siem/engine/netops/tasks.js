// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Approved network tasks for the AI Network Engineer — Cisco IOS / IOS-XE switches and routers, and H3C / HPE Comware
 * switches (cw-* templates: VLAN, access VLAN, description, shutdown / undo shutdown, bounce).
 * The engineer (or a person) proposes a TASK from a fixed template; the exact commands are built HERE from validated
 * parameters (never from free text, never from the AI's own wording); an administrator who did not ask for it approves
 * the change plan; then an operator presses Run and the SIEM carries it out with the device's WRITE login:
 *   1 prechecks (read-only show commands) — the task is refused when the device is not in the state it expects
 *   2 backup: the running configuration (secrets removed) is kept on the plan
 *   3 the configuration lines are pushed (cli-helper.py op "config", which checks every line against its own allowlist)
 *   4 verification with show commands: the result must be what the task promised
 *   5 verification failed or the push failed → the computed rollback is pushed at once (op "config") and the plan says so
 *   6 verified → write memory; the plan is marked applied by "<operator> via the SIEM" and validated
 * Templates: vlan-create · port-access-vlan · trunk-vlan-add · port-description · port-shutdown · port-enable ·
 *            ios-stage (copy image, verify MD5 against the approved value, set boot, save — never reloads) · ios-reload
 *            (scheduled "reload in N", cancelled by rollback). Anything else stays a manual change plan.
 * The write account is separate from the read-only one. With PAM configured (pam.js) it is CHECKED OUT from the PAM for
 * each run (the device stores only the PAM account reference, netops.devices.<id>.ssh_write.pam) and checked in afterwards;
 * with PAM required (the default once PAM is on) a stored write password is never used. Without either, no task runs. The SSH host key must be pinned (cli.js) — no trust-on-first-use. config netops.tasks.enabled=false
 * switches execution off everywhere.
 *   createTasks({ inventory, cli, changes, config, log, runner })
 *     .catalogue()  .build(deviceId, type, params) → preview   .propose({device,type,params,reason,…}, by) → plan
 *     .execute(planId, who) → plan (with .execution)          .status(deviceId?) → {enabled, reason}
 */
const { redact, DEVICE_TYPE } = require('./cli');

class TaskError extends Error { constructor(code, msg) { super(msg); this.code = code; this.errors = [msg]; } }
const bad = (m) => new TaskError(400, m);

/* ---------- validated parameters ---------- */
const IFNAME = /^(?:GigabitEthernet|TenGigabitEthernet|TwentyFiveGigE|FortyGigabitEthernet|HundredGigE|FastEthernet|Ethernet|Gi|Te|Tw|Fo|Hu|Fa|Eth)\d{1,2}(?:\/\d{1,3}){1,3}$/i;
const PORTCH = /^(?:Port-channel|Po)\d{1,3}$/i;
function vlanId(v, what = 'VLAN') {
  const n = Number(v);
  if (!Number.isInteger(n) || n < 2 || n > 4094 || (n >= 1002 && n <= 1005)) throw bad(`${what} must be 2-4094 (not 1, not 1002-1005)`);
  return n;
}
function ifList(a, { trunk } = {}) {
  const list = (Array.isArray(a) ? a : String(a || '').split(/[\s,;]+/)).map((x) => String(x).trim()).filter(Boolean);
  if (!list.length) throw bad('at least one interface is required');
  if (list.length > 48) throw bad('at most 48 interfaces per task');
  for (const i of list) if (!IFNAME.test(i) && !(trunk && PORTCH.test(i))) throw bad(`"${i.slice(0, 40)}" is not a physical interface name (e.g. GigabitEthernet1/0/12)`);
  return [...new Set(list)];
}
function vlanList(a) {
  const list = (Array.isArray(a) ? a : String(a || '').split(/[\s,;]+/)).map((x) => String(x).trim()).filter(Boolean).map((x) => vlanId(x));
  if (!list.length) throw bad('at least one VLAN is required'); if (list.length > 32) throw bad('at most 32 VLANs per task');
  return [...new Set(list)].sort((x, y) => x - y);
}
const text = (v, re, what, max) => { const s = String(v == null ? '' : v).trim(); if (!s) return ''; if (s.length > max || !re.test(s)) throw bad(`${what}: letters, digits and ${re === DESC ? 'space _ . : / ( ) # -' : '_ . -'} only, max ${max}`); return s; };
const DESC = /^[A-Za-z0-9 _.:/()#-]+$/, VNAME = /^[A-Za-z0-9_.-]+$/;

/* ---------- parsing IOS output ---------- */
function ifConfig(out) {   // show running-config interface X
  const L = String(out || '').split('\n').map((l) => l.replace(/\r$/, ''));
  const has = (re) => L.some((l) => re.test(l)), get = (re) => { for (const l of L) { const m = re.exec(l); if (m) return m[1]; } return null; };
  return { exists: has(/^interface /i), trunk: has(/^\s*switchport mode trunk/i), access: has(/^\s*switchport mode access/i), anyMode: has(/^\s*switchport mode /i),
    accessVlan: get(/^\s*switchport access vlan (\d+)/i), description: get(/^\s*description (.+)$/i), shutdown: has(/^\s*shutdown\s*$/i),
    allowed: get(/^\s*switchport trunk allowed vlan (.+)$/i) };
}
const vlanAbsent = (out) => /not found in current VLAN database|VLAN id \d+ not found/i.test(String(out || ''));
const vlanBriefHas = (out, n, name) => String(out || '').split('\n').some((l) => new RegExp('^' + n + '\\s+' + (name ? name.replace(/[.]/g, '\\.') : '\\S+') + '\\s+').test(l));
const swAccess = (out) => { const m = /Access Mode VLAN:\s*(\d+)/i.exec(String(out || '')), a = /Administrative Mode:\s*(.+)/i.exec(String(out || '')); return { vlan: m ? Number(m[1]) : null, mode: a ? a[1].trim().toLowerCase() : '' }; };
function vtyBlocks(text) {   // "line vty 0 4" blocks with their transport input
  const out = []; let cur = null;
  for (const l of String(text || '').split(/\r?\n/)) {
    if (/^line vty \d+( \d+)?\s*$/i.test(l)) { cur = { head: l.trim(), transport: '' }; out.push(cur); continue; }
    if (/^\S/.test(l)) { cur = null; continue; }
    const m = cur && /^\s+transport input (.+?)\s*$/i.exec(l); if (m) cur.transport = m[1].toLowerCase().trim();
  }
  return out;
}
function expand(spec) {   // "1,10-12,20" → Set
  const s = new Set(); if (!spec || /^all$/i.test(spec.trim())) return null;
  for (const p of String(spec).split(',')) { const m = /^(\d+)(?:-(\d+))?$/.exec(p.trim()); if (!m) continue; const a = +m[1], b = m[2] ? +m[2] : a; for (let i = a; i <= b && i - a < 4095; i++) s.add(i); }
  return s;
}

/* ---------- templates ----------
   pre(p)               show commands read before anything changes
   plan(p, pre)         → {commands, rollback}  (throws when the device is not in the expected state)
   verify(p)            show commands read after the push      check(p, out) → {ok, detail} */
const TEMPLATES = {
  'vlan-create': {
    title: (p) => `Create VLAN ${p.vlan}${p.name ? ' (' + p.name + ')' : ''}`, risk: 'low',
    norm: (b) => ({ vlan: vlanId(b.vlan), name: text(b.name, VNAME, 'VLAN name', 32) }),
    pre: (p) => [`show vlan id ${p.vlan}`],
    plan: (p, pre) => { if (!vlanAbsent(pre[0])) throw new TaskError(409, `VLAN ${p.vlan} already exists on the device - nothing to create`); return { commands: [`vlan ${p.vlan}`].concat(p.name ? [` name ${p.name}`] : []), rollback: [`no vlan ${p.vlan}`] }; },
    verify: () => ['show vlan brief'],
    check: (p, out) => (vlanBriefHas(out[0], p.vlan, p.name || null) ? { ok: true, detail: `VLAN ${p.vlan} is in the VLAN database` } : { ok: false, detail: `VLAN ${p.vlan} is not shown by show vlan brief` }),
  },
  'port-access-vlan': {
    title: (p) => `Put ${p.interfaces.length} port(s) in VLAN ${p.vlan}`, risk: 'medium',
    norm: (b) => ({ vlan: vlanId(b.vlan), interfaces: ifList(b.interfaces), description: text(b.description, DESC, 'description', 80) }),
    pre: (p) => [`show vlan id ${p.vlan}`].concat(p.interfaces.map((i) => `show running-config interface ${i}`)),
    plan: (p, pre) => {
      if (vlanAbsent(pre[0])) throw new TaskError(409, `VLAN ${p.vlan} does not exist on the device - create it first (task vlan-create)`);
      const commands = [], rollback = [];
      p.interfaces.forEach((i, k) => {
        const c = ifConfig(pre[k + 1]);
        if (!c.exists) throw new TaskError(409, `${i} does not exist on the device`);
        if (c.trunk) throw new TaskError(409, `${i} is a trunk (an uplink) - making it an access port would cut traffic; it is refused`);
        commands.push(`interface ${i}`, ' switchport mode access', ` switchport access vlan ${p.vlan}`);
        if (p.description) commands.push(` description ${p.description}`);
        rollback.push(`interface ${i}`, c.accessVlan ? ` switchport access vlan ${c.accessVlan}` : ' no switchport access vlan');
        if (!c.access) rollback.push(' no switchport mode');
        if (p.description) rollback.push(c.description && DESC.test(c.description) && c.description.length <= 80 ? ` description ${c.description}` : ' no description');
      });
      return { commands, rollback };
    },
    verify: (p) => p.interfaces.map((i) => `show interfaces ${i} switchport`),
    check: (p, out) => { const badIf = p.interfaces.filter((i, k) => { const s = swAccess(out[k]); return s.vlan !== p.vlan || !/access/.test(s.mode); }); return badIf.length ? { ok: false, detail: `not in access VLAN ${p.vlan}: ${badIf.join(', ')}` } : { ok: true, detail: `${p.interfaces.length} port(s) in access VLAN ${p.vlan}` }; },
  },
  'trunk-vlan-add': {
    title: (p) => `Allow VLAN ${p.vlans.join(',')} on ${p.interfaces.length} trunk(s)`, risk: 'medium',
    norm: (b) => ({ vlans: vlanList(b.vlans || b.vlan), interfaces: ifList(b.interfaces, { trunk: true }) }),
    pre: (p) => p.interfaces.map((i) => `show running-config interface ${i}`),
    plan: (p, pre) => {
      const commands = [], rollback = [], v = p.vlans.join(',');
      p.interfaces.forEach((i, k) => {
        const c = ifConfig(pre[k]);
        if (!c.exists) throw new TaskError(409, `${i} does not exist on the device`);
        if (!c.trunk) throw new TaskError(409, `${i} is not a trunk - nothing to add the VLAN to`);
        const now = expand(c.allowed); if (now === null) throw new TaskError(409, `${i} already allows all VLANs`);
        const add = p.vlans.filter((x) => !now.has(x)); if (!add.length) return;
        commands.push(`interface ${i}`, ` switchport trunk allowed vlan add ${add.join(',')}`);
        rollback.push(`interface ${i}`, ` switchport trunk allowed vlan remove ${add.join(',')}`);
      });
      if (!commands.length) throw new TaskError(409, `VLAN ${v} is already allowed on every trunk listed`);
      return { commands, rollback };
    },
    verify: (p) => p.interfaces.map((i) => `show running-config interface ${i}`),
    check: (p, out) => { const miss = p.interfaces.filter((i, k) => { const a = expand(ifConfig(out[k]).allowed); return a !== null && p.vlans.some((x) => !a.has(x)); }); return miss.length ? { ok: false, detail: `VLAN not allowed yet on ${miss.join(', ')}` } : { ok: true, detail: `VLAN ${p.vlans.join(',')} allowed on the trunk(s)` }; },
  },
  'port-description': {
    title: (p) => `Describe ${p.interface} as "${p.description}"`, risk: 'low',
    norm: (b) => { const d = text(b.description, DESC, 'description', 80); if (!d) throw bad('description is required'); return { interface: ifList([b.interface], { trunk: true })[0], description: d }; },
    pre: (p) => [`show running-config interface ${p.interface}`],
    plan: (p, pre) => { const c = ifConfig(pre[0]); if (!c.exists) throw new TaskError(409, `${p.interface} does not exist on the device`); return { commands: [`interface ${p.interface}`, ` description ${p.description}`], rollback: [`interface ${p.interface}`, c.description && DESC.test(c.description) && c.description.length <= 80 ? ` description ${c.description}` : ' no description'] }; },
    verify: (p) => [`show running-config interface ${p.interface}`],
    check: (p, out) => (ifConfig(out[0]).description === p.description ? { ok: true, detail: 'description set' } : { ok: false, detail: 'description not shown in the running configuration' }),
  },
  'port-shutdown': {
    title: (p) => `Shut down ${p.interface}`, risk: 'high',
    norm: (b) => ({ interface: ifList([b.interface])[0] }),
    pre: (p) => [`show running-config interface ${p.interface}`],
    plan: (p, pre) => { const c = ifConfig(pre[0]); if (!c.exists) throw new TaskError(409, `${p.interface} does not exist`); if (c.trunk) throw new TaskError(409, `${p.interface} is a trunk (an uplink) - shutting it down from here is refused`); if (c.shutdown) throw new TaskError(409, `${p.interface} is already shut down`); return { commands: [`interface ${p.interface}`, ' shutdown'], rollback: [`interface ${p.interface}`, ' no shutdown'] }; },
    verify: (p) => [`show running-config interface ${p.interface}`],
    check: (p, out) => (ifConfig(out[0]).shutdown ? { ok: true, detail: 'port administratively down' } : { ok: false, detail: 'port is not shut down' }),
  },
  'port-enable': {
    title: (p) => `Enable ${p.interface} (no shutdown)`, risk: 'medium',
    norm: (b) => ({ interface: ifList([b.interface], { trunk: true })[0] }),
    pre: (p) => [`show running-config interface ${p.interface}`],
    plan: (p, pre) => { const c = ifConfig(pre[0]); if (!c.exists) throw new TaskError(409, `${p.interface} does not exist`); if (!c.shutdown) throw new TaskError(409, `${p.interface} is not shut down`); return { commands: [`interface ${p.interface}`, ' no shutdown'], rollback: [`interface ${p.interface}`, ' shutdown'] }; },
    verify: (p) => [`show running-config interface ${p.interface}`],
    check: (p, out) => (!ifConfig(out[0]).shutdown ? { ok: true, detail: 'port enabled' } : { ok: false, detail: 'port is still shut down' }),
  },
  // management hardening (CIS Cisco IOS 1.x / NCA ECC 2-5): proposed from the configuration architecture, run after approval
  'vty-ssh-only': {
    title: () => 'Allow only SSH on the VTY lines (no Telnet)', risk: 'medium',
    norm: () => ({}),
    pre: () => ['show ip ssh', 'show running-config | section line vty'],
    plan: (p, pre) => {
      // never cut the way in: SSH has to be running before Telnet is taken away
      if (!/SSH Enabled/i.test(pre[0])) throw new TaskError(409, 'SSH is not enabled on the device (no RSA keys / ip ssh): enabling SSH is done by a person first, then this task');
      const blocks = vtyBlocks(pre[1]); if (!blocks.length) throw new TaskError(409, 'no "line vty" section in the running configuration');
      const todo = blocks.filter((b) => b.transport !== 'ssh'); if (!todo.length) throw new TaskError(409, 'every VTY line already allows SSH only - nothing to change');
      const commands = [], rollback = [];
      for (const b of todo) { commands.push(b.head, ' transport input ssh'); rollback.push(b.head, b.transport ? ' transport input ' + b.transport : ' default transport input'); }
      return { commands, rollback };
    },
    verify: () => ['show running-config | section line vty'],
    check: (p, out) => { const b = vtyBlocks(out[0]); return b.length && b.every((x) => x.transport === 'ssh') ? { ok: true, detail: 'every VTY line: transport input ssh' } : { ok: false, detail: 'a VTY line still allows another transport: ' + b.filter((x) => x.transport !== 'ssh').map((x) => x.head.trim() + ' (' + (x.transport || 'default') + ')').join(', ') }; },
  },
  'http-server-off': {
    title: () => 'Turn off the clear-text HTTP server (keep HTTPS)', risk: 'low',
    norm: () => ({}),
    pre: () => ['show running-config | include ip http'],
    plan: (p, pre) => { if (!/^ip http server\s*$/m.test(pre[0])) throw new TaskError(409, 'the HTTP server is already off - nothing to change'); return { commands: ['no ip http server'], rollback: ['ip http server'] }; },
    verify: () => ['show running-config | include ip http'],
    check: (p, out) => (/^ip http server\s*$/m.test(out[0]) ? { ok: false, detail: 'ip http server is still configured' } : { ok: true, detail: 'ip http server removed' + (/^ip http secure-server/m.test(out[0]) ? ' (HTTPS kept)' : '') }),
  },
  'ios-stage': {
    title: (p) => `Stage IOS image ${p.image} (copy, verify MD5, set boot) - no reload`, risk: 'high', special: 'stage',
    norm: (b) => {
      const image = String(b.image || '').trim(), url = String(b.url || '').trim(), md5 = String(b.md5 || '').trim().toLowerCase();
      if (!/^[A-Za-z0-9._-]{1,120}\.bin$/.test(image)) throw bad('image must be the .bin file name, e.g. cat9k_iosxe.17.09.05.SPA.bin');
      if (!/^(?:tftp|ftp|http|https):\/\/[A-Za-z0-9.-]{1,253}(?::\d{1,5})?\/[A-Za-z0-9._/-]{1,200}$/.test(url) || !url.endsWith('/' + image)) throw bad('url must be tftp:// ftp:// http:// or https://<server>/<path>/' + (image || '<image>') + ' (no user or password in it)');
      if (!/^[0-9a-f]{32}$/.test(md5)) throw bad('md5 must be the 32-character MD5 from Cisco Software Download');
      return { image, url, md5 };
    },
    pre: () => ['show version', 'show boot'],
  },
  'ios-reload': {
    title: (p) => `Reload the device in ${p.minutes} minute(s) (scheduled)`, risk: 'high', special: 'reload',
    norm: (b) => { const m = Number(b.minutes); if (!Number.isInteger(m) || m < 5 || m > 1440) throw bad('minutes must be 5-1440 (the reload is scheduled, and cancelled by rollback)'); return { minutes: m }; },
    pre: () => ['show reload'],
  },
};

/* ---------- H3C / HPE Comware templates (h3c-comware) ----------
   Comware's verbs: "display" reads, "undo" removes; Netmiko (hp_comware) enters system-view for the lines and saves with
   "save force". Same rules as IOS: exact lines built here from validated parameters, uplinks (trunk / hybrid / aggregation)
   refused for anything that could cut traffic, prechecks, backup, verification, automatic rollback. */
const CW_LONG = { GE: 'GigabitEthernet', XGE: 'Ten-GigabitEthernet', WGE: 'Twenty-FiveGigE', FGE: 'FortyGigE', HGE: 'HundredGigE', BAGG: 'Bridge-Aggregation' };
// 3 numbers (member or slot / subslot / port) or 4 (an IRF of chassis: member / slot / subslot / port)
const CW_IF = /^(GigabitEthernet|Ten-GigabitEthernet|Twenty-FiveGigE|FortyGigE|HundredGigE|GE|XGE|WGE|FGE|HGE)(\d{1,2}(?:\/\d{1,2}){1,2}\/\d{1,3})$/i;
const CW_AGG = /^(Bridge-Aggregation|BAGG)(\d{1,4})$/i;
function cwIf(v, { agg } = {}) {   // → the full Comware name (GE1/0/3 → GigabitEthernet1/0/3)
  const s = String(v == null ? '' : v).trim();
  let m = CW_IF.exec(s);
  if (m) { const k = Object.keys(CW_LONG).find((x) => x.toLowerCase() === m[1].toLowerCase()); const full = k ? CW_LONG[k] : Object.values(CW_LONG).find((x) => x.toLowerCase() === m[1].toLowerCase()); return full + m[2]; }
  m = agg ? CW_AGG.exec(s) : null; if (m) return 'Bridge-Aggregation' + m[2];
  throw bad(`"${s.slice(0, 40)}" is not an H3C port name (e.g. GigabitEthernet1/0/12, GE1/0/12, Ten-GigabitEthernet1/0/49)`);
}
function cwList(a) {
  const list = (Array.isArray(a) ? a : String(a || '').split(/[\s,;]+/)).map((x) => String(x).trim()).filter(Boolean);
  if (!list.length) throw bad('at least one interface is required'); if (list.length > 48) throw bad('at most 48 interfaces per task');
  return [...new Set(list.map((x) => cwIf(x)))];
}
function cwConfig(out) {   // display current-configuration interface X
  const L = String(out || '').split('\n').map((l) => l.replace(/\r$/, ''));
  const has = (re) => L.some((l) => re.test(l)), get = (re) => { for (const l of L) { const m = re.exec(l); if (m) return m[1]; } return null; };
  const type = (get(/^\s*port link-type (access|trunk|hybrid)\b/i) || 'access').toLowerCase();
  return { exists: has(/^interface /i), type, uplink: type !== 'access' || has(/^\s*port link-aggregation group /i),
    accessVlan: get(/^\s*port access vlan (\d+)/i), description: get(/^\s*description (.+?)\s*$/i), shutdown: has(/^\s*shutdown\s*$/i) };
}
const cwVlanAbsent = (out) => /does not exist|not exist|Wrong parameter/i.test(String(out || ''));
const cwVlanHas = (out, n) => String(out || '').split('\n').some((l) => new RegExp('^\\s*' + n + '\\s+').test(l));
const CW_TEMPLATES = {
  'cw-vlan-create': {
    title: (p) => `Create VLAN ${p.vlan}${p.name ? ' (' + p.name + ')' : ''} (H3C)`, risk: 'low',
    norm: (b) => ({ vlan: vlanId(b.vlan), name: text(b.name, VNAME, 'VLAN name', 32) }),
    pre: (p) => [`display vlan ${p.vlan}`],
    plan: (p, pre) => { if (!cwVlanAbsent(pre[0])) throw new TaskError(409, `VLAN ${p.vlan} already exists on the switch - nothing to create`); return { commands: [`vlan ${p.vlan}`].concat(p.name ? [` name ${p.name}`] : []), rollback: [`undo vlan ${p.vlan}`] }; },
    verify: () => ['display vlan brief'],
    check: (p, out) => (cwVlanHas(out[0], p.vlan) ? { ok: true, detail: `VLAN ${p.vlan} is configured` } : { ok: false, detail: `VLAN ${p.vlan} is not shown by display vlan brief` }),
  },
  'cw-port-access-vlan': {
    title: (p) => `Put ${p.interfaces.length} H3C port(s) in VLAN ${p.vlan}`, risk: 'medium',
    norm: (b) => ({ vlan: vlanId(b.vlan), interfaces: cwList(b.interfaces || b.interface), description: text(b.description, DESC, 'description', 80) }),
    pre: (p) => [`display vlan ${p.vlan}`].concat(p.interfaces.map((i) => `display current-configuration interface ${i}`)),
    plan: (p, pre) => {
      if (cwVlanAbsent(pre[0])) throw new TaskError(409, `VLAN ${p.vlan} does not exist on the switch - create it first`);
      const commands = [], rollback = [];
      p.interfaces.forEach((i, k) => {
        const c = cwConfig(pre[k + 1]);
        if (!c.exists) throw new TaskError(409, `${i} does not exist on the switch`);
        if (c.uplink) throw new TaskError(409, `${i} is a ${c.type === 'access' ? 'link-aggregation member' : c.type + ' port'} (an uplink) - changing its VLAN from here is refused`);
        commands.push(`interface ${i}`, ` port access vlan ${p.vlan}`); if (p.description) commands.push(` description ${p.description}`);
        rollback.push(`interface ${i}`, c.accessVlan ? ` port access vlan ${c.accessVlan}` : ' undo port access vlan');
        if (p.description) rollback.push(c.description && DESC.test(c.description) && c.description.length <= 80 ? ` description ${c.description}` : ' undo description');
      });
      return { commands, rollback };
    },
    verify: (p) => p.interfaces.map((i) => `display current-configuration interface ${i}`),
    check: (p, out) => { const badIf = p.interfaces.filter((i, k) => Number(cwConfig(out[k]).accessVlan) !== p.vlan); return badIf.length ? { ok: false, detail: `not in access VLAN ${p.vlan}: ${badIf.join(', ')}` } : { ok: true, detail: `${p.interfaces.length} port(s) in VLAN ${p.vlan}` }; },
  },
  'cw-port-description': {
    title: (p) => `Describe ${p.interface} as "${p.description}" (H3C)`, risk: 'low',
    norm: (b) => { const d = text(b.description, DESC, 'description', 80); if (!d) throw bad('description is required'); return { interface: cwIf(b.interface, { agg: true }), description: d }; },
    pre: (p) => [`display current-configuration interface ${p.interface}`],
    plan: (p, pre) => { const c = cwConfig(pre[0]); if (!c.exists) throw new TaskError(409, `${p.interface} does not exist on the switch`); return { commands: [`interface ${p.interface}`, ` description ${p.description}`], rollback: [`interface ${p.interface}`, c.description && DESC.test(c.description) && c.description.length <= 80 ? ` description ${c.description}` : ' undo description'] }; },
    verify: (p) => [`display current-configuration interface ${p.interface}`],
    check: (p, out) => (cwConfig(out[0]).description === p.description ? { ok: true, detail: 'description set' } : { ok: false, detail: 'description not shown in the configuration' }),
  },
  'cw-port-shutdown': {
    title: (p) => `Shut down ${p.interface} (H3C)`, risk: 'high',
    norm: (b) => ({ interface: cwIf(b.interface) }),
    pre: (p) => [`display current-configuration interface ${p.interface}`],
    plan: (p, pre) => { const c = cwConfig(pre[0]); if (!c.exists) throw new TaskError(409, `${p.interface} does not exist`); if (c.uplink) throw new TaskError(409, `${p.interface} is an uplink (${c.type}) - shutting it down from here is refused`); if (c.shutdown) throw new TaskError(409, `${p.interface} is already shut down`); return { commands: [`interface ${p.interface}`, ' shutdown'], rollback: [`interface ${p.interface}`, ' undo shutdown'] }; },
    verify: (p) => [`display current-configuration interface ${p.interface}`],
    check: (p, out) => (cwConfig(out[0]).shutdown ? { ok: true, detail: 'port administratively down' } : { ok: false, detail: 'port is not shut down' }),
  },
  'cw-port-enable': {
    title: (p) => `Enable ${p.interface} (undo shutdown, H3C)`, risk: 'medium',
    norm: (b) => ({ interface: cwIf(b.interface, { agg: true }) }),
    pre: (p) => [`display current-configuration interface ${p.interface}`],
    plan: (p, pre) => { const c = cwConfig(pre[0]); if (!c.exists) throw new TaskError(409, `${p.interface} does not exist`); if (!c.shutdown) throw new TaskError(409, `${p.interface} is not shut down`); return { commands: [`interface ${p.interface}`, ' undo shutdown'], rollback: [`interface ${p.interface}`, ' shutdown'] }; },
    verify: (p) => [`display current-configuration interface ${p.interface}`],
    check: (p, out) => (!cwConfig(out[0]).shutdown ? { ok: true, detail: 'port enabled' } : { ok: false, detail: 'port is still shut down' }),
  },
  'cw-port-bounce': {   // shut / undo shut: the usual cure for a stuck access port (PoE phone, camera); never an uplink
    title: (p) => `Bounce ${p.interface} (shutdown, undo shutdown - H3C)`, risk: 'medium',
    norm: (b) => ({ interface: cwIf(b.interface) }),
    pre: (p) => [`display current-configuration interface ${p.interface}`],
    plan: (p, pre) => { const c = cwConfig(pre[0]); if (!c.exists) throw new TaskError(409, `${p.interface} does not exist`); if (c.uplink) throw new TaskError(409, `${p.interface} is an uplink (${c.type}) - bouncing it from here is refused`); if (c.shutdown) throw new TaskError(409, `${p.interface} is shut down - enable it instead`); return { commands: [`interface ${p.interface}`, ' shutdown', ' undo shutdown'], rollback: [`interface ${p.interface}`, ' undo shutdown'] }; },
    verify: (p) => [`display current-configuration interface ${p.interface}`],
    check: (p, out) => (!cwConfig(out[0]).shutdown ? { ok: true, detail: 'port bounced and enabled' } : { ok: false, detail: 'port is still shut down' }),
  },
};
/* ---------- H3C wireless controllers (WX series, Comware 7 WLAN; h3c-wlan.js) ----------
 * Radio tuning (channel, transmit power, channel width, radio on / off), the AP's description (its location) and AP group,
 * and service templates (SSID, VLAN, enable / disable, band steering, pre-shared key). Prechecks and verification read
 * "display wlan ap all radio" / "display wlan ap all" / "display wlan service-template verbose" through h3c-wlan-parse.js;
 * the rollback restores the values read in the precheck. A service template is disabled while its SSID / VLAN / key changes
 * (H3C refuses those on an enabled template) and enabled again when it was enabled before.
 * The command syntax follows H3C's Comware 7 WLAN command reference; it is NOT yet verified on a real WX2880X - the push
 * stops on any line the controller refuses (cli-helper.py) and the rollback runs. These run only when an administrator has
 * switched wireless changes on (the gate h3c-wlan.js adds) - otherwise the plan is stored and waits.
 * The pre-shared key is never a task parameter: an administrator stores it (sealed, secrets.json) for the template, the plan
 * names only the template, and the key is read at run time through the secret resolver; the plan and its steps show
 * "<key removed>". */
const WP = require('./h3c-wlan-parse');
const APN = /^[A-Za-z0-9_.-]{1,64}$/, TPL = /^[A-Za-z0-9_.-]{1,63}$/, GRP = /^[A-Za-z0-9_.-]{1,31}$/, SSID = /^[A-Za-z0-9 _.-]{1,32}$/;
const CH24 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13], CH5 = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 149, 153, 157, 161, 165];
const pat = (v, re, what, max) => { const x = String(v == null ? '' : v).trim(); if (!x || x.length > max || !re.test(x)) throw bad(`${what}: letters, digits${re === SSID ? ', space' : ''} _ . - only, 1-${max} characters`); return x; };
const rid = (v) => { const n = Number(v); if (!Number.isInteger(n) || n < 1 || n > 3) throw bad('radio must be 1, 2 or 3'); return n; };
function radioOf(out, ap, r) { const x = WP.radios(out); if (!x.parsed) throw new TaskError(409, 'the controller\'s radio list could not be read (' + x.note + ') - nothing changed'); return x.rows.find((y) => y.ap === ap && y.rid === r) || null; }
function tplOf(out, name) { const x = WP.templates(out); if (!x.parsed) throw new TaskError(409, 'the service templates could not be read (' + x.note + ') - nothing changed'); return x.rows.find((y) => y.name === name) || null; }
const radioTpl = (what, norm, apply, current) => ({
  title: (p) => `${p.ap} radio ${p.radio}: ${what(p)} (H3C wireless)`, risk: 'medium',
  norm: (b) => Object.assign({ ap: pat(b.ap, APN, 'AP name', 64), radio: rid(b.radio) }, norm(b)),
  pre: () => ['display wlan ap all radio'],
  plan: (p, pre) => { const r = radioOf(pre[0], p.ap, p.radio); if (!r) throw new TaskError(409, `${p.ap} radio ${p.radio} is not on the controller's radio list`); const a = apply(p, r);
    return { commands: [`wlan ap ${p.ap}`, ` radio ${p.radio}`].concat(a.set.map((l) => '  ' + l), [' quit', 'quit']), rollback: [`wlan ap ${p.ap}`, ` radio ${p.radio}`].concat(a.back.map((l) => '  ' + l), [' quit', 'quit']) }; },
  verify: () => ['display wlan ap all radio'],
  check: (p, out) => { const r = radioOf(out[0], p.ap, p.radio); const ok = !!r && current(p, r); return ok ? { ok: true, detail: `${p.ap} radio ${p.radio}: ${what(p)}` } : { ok: false, detail: `${p.ap} radio ${p.radio} does not show ${what(p)}` }; },
});
const WLAN_TEMPLATES = {
  'cw-wlan-radio-channel': radioTpl((p) => `channel ${p.channel}`, (b) => { const c = Number(b.channel); if (!CH24.includes(c) && !CH5.includes(c)) throw bad('channel must be a 2.4 GHz channel 1-13 or a 5 GHz channel (36-64, 100-140, 149-165)'); return { channel: c }; },
    (p, r) => { if (r.band === '2.4 GHz' && !CH24.includes(p.channel)) throw new TaskError(409, `${p.ap} radio ${p.radio} is 2.4 GHz: channel ${p.channel} is not a 2.4 GHz channel`); if (r.band === '5 GHz' && !CH5.includes(p.channel)) throw new TaskError(409, `${p.ap} radio ${p.radio} is 5 GHz: channel ${p.channel} is not a 5 GHz channel`);
      return { set: [`channel ${p.channel}`], back: [r.auto_channel || r.channel == null ? 'undo channel' : `channel ${r.channel}`] }; }, (p, r) => r.channel === p.channel),
  'cw-wlan-radio-power': radioTpl((p) => `transmit power ${p.power} dBm`, (b) => { const n = Number(b.power); if (!Number.isInteger(n) || n < 1 || n > 30) throw bad('power must be 1-30 dBm'); return { power: n }; },
    (p, r) => ({ set: [`max-power ${p.power}`], back: [r.power == null ? 'undo max-power' : `max-power ${r.power}`] }), (p, r) => r.power === p.power),
  'cw-wlan-radio-width': radioTpl((p) => `channel width ${p.width} MHz`, (b) => { const n = Number(b.width); if (![20, 40, 80, 160].includes(n)) throw bad('width must be 20, 40, 80 or 160 MHz'); return { width: n }; },
    (p, r) => { if (r.band === '2.4 GHz' && p.width > 40) throw new TaskError(409, '2.4 GHz radios use 20 or 40 MHz'); return { set: [`channel band-width ${p.width}`], back: [r.width == null ? 'undo channel band-width' : `channel band-width ${r.width}`] }; }, (p, r) => r.width === p.width),
  'cw-wlan-radio-state': radioTpl((p) => (p.enabled ? 'radio on' : 'radio off'), (b) => { if (typeof b.enabled !== 'boolean') throw bad('enabled must be true or false'); return { enabled: b.enabled }; },
    (p, r) => { if (p.enabled === (r.state === 'up')) throw new TaskError(409, `${p.ap} radio ${p.radio} is already ${p.enabled ? 'on' : 'off'}`); return { set: [p.enabled ? 'radio enable' : 'undo radio enable'], back: [p.enabled ? 'undo radio enable' : 'radio enable'] }; }, (p, r) => (r.state === 'up') === p.enabled),
  'cw-wlan-ap-description': {
    title: (p) => `${p.ap}: location "${p.description}" (H3C wireless)`, risk: 'low',
    norm: (b) => { const d = text(b.description, DESC, 'description', 80); if (!d) throw bad('description is required'); return { ap: pat(b.ap, APN, 'AP name', 64), description: d }; },
    pre: () => ['display wlan ap all'],
    plan: (p, pre) => { const x = WP.aps(pre[0]); if (!x.parsed || !x.rows.some((a) => a.name === p.ap)) throw new TaskError(409, `${p.ap} is not on the controller's AP list`); return { commands: [`wlan ap ${p.ap}`, ` description ${p.description}`, 'quit'], rollback: [`wlan ap ${p.ap}`, ' undo description', 'quit'] }; },
    verify: () => ['display wlan ap all'], check: (p, out) => (WP.aps(out[0]).rows.some((a) => a.name === p.ap) ? { ok: true, detail: 'description set (the AP is still listed)' } : { ok: false, detail: `${p.ap} is no longer listed` }),
  },
  'cw-wlan-ap-group': {
    title: (p) => `${p.ap}: move to AP group ${p.group} (H3C wireless)`, risk: 'medium',
    norm: (b) => ({ ap: pat(b.ap, APN, 'AP name', 64), group: pat(b.group, GRP, 'AP group', 31) }),
    pre: () => ['display wlan ap all'],
    plan: (p, pre) => { const x = WP.aps(pre[0]), a = x.rows.find((y) => y.name === p.ap); if (!a) throw new TaskError(409, `${p.ap} is not on the controller's AP list`);
      if (!a.group) throw new TaskError(409, `the current AP group of ${p.ap} is not shown by display wlan ap all on this release - it could not be rolled back, so the move is refused (do it on the controller)`);
      if (a.group === p.group) throw new TaskError(409, `${p.ap} is already in ${p.group}`);
      return { commands: [`wlan ap-group ${p.group}`, ` ap ${p.ap}`, 'quit'], rollback: [`wlan ap-group ${a.group}`, ` ap ${p.ap}`, 'quit'] }; },
    verify: () => ['display wlan ap all'], check: (p, out) => { const a = WP.aps(out[0]).rows.find((y) => y.name === p.ap); return a && a.group === p.group ? { ok: true, detail: `${p.ap} in ${p.group}` } : { ok: false, detail: `${p.ap} is not shown in ${p.group}` }; },
  },
  'cw-wlan-template': {
    title: (p) => `Service template ${p.template}: ${[p.ssid != null ? 'SSID "' + p.ssid + '"' : '', p.vlan != null ? 'VLAN ' + p.vlan : '', p.enabled != null ? (p.enabled ? 'enable' : 'disable') : '', p.band_steering != null ? 'band steering ' + (p.band_steering ? 'on' : 'off') : ''].filter(Boolean).join(', ')} (H3C wireless)`, risk: 'high',
    norm: (b) => { const p = { template: pat(b.template, TPL, 'service template', 63) };
      if (b.ssid != null && b.ssid !== '') p.ssid = pat(b.ssid, SSID, 'SSID', 32);
      if (b.vlan != null && b.vlan !== '') p.vlan = vlanId(b.vlan);
      if (b.enabled != null) { if (typeof b.enabled !== 'boolean') throw bad('enabled must be true or false'); p.enabled = b.enabled; }
      if (b.band_steering != null) { if (typeof b.band_steering !== 'boolean') throw bad('band_steering must be true or false'); p.band_steering = b.band_steering; }
      if (Object.keys(p).length < 2) throw bad('nothing to change: give ssid, vlan, enabled or band_steering'); return p; },
    pre: () => ['display wlan service-template verbose'],
    plan: (p, pre) => { const t = tplOf(pre[0], p.template); if (!t) throw new TaskError(409, `service template ${p.template} does not exist on the controller (creating one is done on the controller)`);
      const body = [], back = [], wasOn = t.enabled === true, willOn = p.enabled != null ? p.enabled : wasOn, needOff = (p.ssid != null || p.vlan != null) && wasOn;
      if (needOff) body.push(' undo service-template enable');
      if (p.ssid != null) { if (!t.ssid) throw new TaskError(409, 'the current SSID could not be read - it could not be rolled back'); body.push(` ssid ${p.ssid}`); back.push(` ssid ${t.ssid}`); }
      if (p.vlan != null) { if (t.vlan == null) throw new TaskError(409, 'the current VLAN could not be read - it could not be rolled back'); body.push(` vlan ${p.vlan}`); back.push(` vlan ${t.vlan}`); }
      if (p.band_steering != null) { body.push(p.band_steering ? ' band-navigation enable' : ' undo band-navigation enable'); back.push(t.band_steering ? ' band-navigation enable' : ' undo band-navigation enable'); }
      if (willOn && (needOff || !wasOn)) body.push(' service-template enable'); else if (!willOn && wasOn && !needOff) body.push(' undo service-template enable');
      const rb = [`wlan service-template ${p.template}`].concat(wasOn ? [' undo service-template enable'] : [], back, wasOn ? [' service-template enable'] : [], ['quit']);
      return { commands: [`wlan service-template ${p.template}`].concat(body, ['quit']), rollback: rb }; },
    verify: () => ['display wlan service-template verbose'],
    check: (p, out) => { const t = tplOf(out[0], p.template); if (!t) return { ok: false, detail: 'template no longer listed' }; const bad2 = [];
      if (p.ssid != null && t.ssid !== p.ssid) bad2.push('SSID'); if (p.vlan != null && t.vlan !== p.vlan) bad2.push('VLAN'); if (p.enabled != null && t.enabled !== p.enabled) bad2.push('state');
      return bad2.length ? { ok: false, detail: 'not as planned: ' + bad2.join(', ') } : { ok: true, detail: `service template ${p.template} as planned` }; },
  },
  'cw-wlan-template-psk': {
    title: (p) => `Service template ${p.template}: new pre-shared key (H3C wireless)`, risk: 'high',
    norm: (b) => ({ template: pat(b.template, TPL, 'service template', 63) }),
    pre: () => ['display wlan service-template verbose'],
    plan: (p, pre, aux) => { const t = tplOf(pre[0], p.template); if (!t) throw new TaskError(409, `service template ${p.template} does not exist on the controller`);
      const key = aux && aux.secret ? aux.secret('wlan_psk:' + p.template) : null;
      if (!key || !/^[\x21-\x7e]{8,63}$/.test(key)) throw new TaskError(409, `no new key is stored for ${p.template} - an administrator enters it on H3C Wireless → service templates (8-63 characters, no spaces)`);
      const wasOn = t.enabled === true, line = ` preshared-key pass-phrase simple ${key}`;
      const cmds = [`wlan service-template ${p.template}`].concat(wasOn ? [' undo service-template enable'] : [], [line], wasOn ? [' service-template enable'] : [], ['quit']);
      return { commands: cmds, shown: cmds.map((l) => (l === line ? ' preshared-key pass-phrase simple <key removed>' : l)), rollback: [] }; },
    verify: () => ['display wlan service-template verbose'],
    check: (p, out) => { const t = tplOf(out[0], p.template); return t ? { ok: true, detail: `key replaced on ${p.template} (the previous key cannot be restored automatically - it is never read)` } : { ok: false, detail: 'template no longer listed' }; },
  },
};
Object.assign(CW_TEMPLATES, WLAN_TEMPLATES);

// which templates run on which platform
const VENDOR_TEMPLATES = { 'cisco-ios': TEMPLATES, 'h3c-comware': CW_TEMPLATES };
const templateOf = (type) => TEMPLATES[type] || CW_TEMPLATES[type] || null;
const BACKUP = { 'cisco-ios': 'show running-config', 'h3c-comware': 'display current-configuration' };

// wireless templates run on a wireless controller (role wlc) only, switch-port / VLAN templates never on one
function roleFits(d, type) {
  const wl = /^cw-wlan-/.test(type), isWlc = String(d.role || '') === 'wlc';
  if (wl && !isWlc) throw bad(`${d.name} is not a wireless controller - ${type} runs on an H3C wireless controller (role wlc)`);
  if (!wl && isWlc && /^cw-/.test(type)) throw bad(`${d.name} is a wireless controller - switch port / VLAN tasks do not run on it`);
}
function createTasks({ inventory, cli, changes, config, log, runner, pam } = {}) {
  const L = log || { info() {}, warn() {} };
  const cfg = () => (config && config.netops && config.netops.tasks) || {};
  const exec = runner;
  const running = new Set();
  // gates another module adds (h3c-wlan.js: wireless changes switched off by an administrator) - (type, device) → reason | null
  const gates = []; let secretOf = null;
  const gated = (type, d) => { for (const g of gates) { const r = g(type, d); if (r) return r; } return null; };

  function device(id) { const d = inventory.get(id); if (!d) throw new TaskError(404, 'device not found'); return d; }
  // where the write account comes from: {pam: ref} (checked out at run time) or a stored login (only when PAM is not required)
  function writeLogin(d) {
    const w = (inventory.credentials(d.id) || {}).ssh_write, ps = pam ? pam.status() : { enabled: false };
    if (w && w.pam) return ps.enabled ? { pam: w.pam, port: w.port || 22 } : null;
    if (ps.enabled && ps.required) return null;
    return w && w.username && w.password ? Object.assign({}, w) : null;   // a copy: execute() wipes its own password after the run
  }
  function status(id) {
    if (cfg().enabled === false) return { enabled: false, reason: 'approved tasks are switched off (config netops.tasks.enabled)' };
    if (!exec) return { enabled: false, reason: 'the device CLI helper is not available' };
    if (id) {
      const d = device(id);
      if (!VENDOR_TEMPLATES[d.vendor]) return { enabled: false, reason: `${d.name}: approved tasks run on Cisco IOS / IOS-XE and H3C Comware only` };
      const ps = pam ? pam.status() : { enabled: false };
      if (ps.enabled && !ps.ready) return { enabled: false, reason: 'PAM: ' + ps.reason };
      if (!writeLogin(d)) return { enabled: false, reason: ps.enabled ? `${d.name}: no PAM account set - an administrator enters the PAM account reference under the device's credentials (SSH write login → from PAM)` : `${d.name}: no write login - an administrator sets one under the device's credentials (SSH write login: a PAM account reference, or a stored login)` };
      if (!cli.hostKey(d.id)) return { enabled: false, reason: `${d.name}: the SSH host key is not trusted yet` };
    }
    return { enabled: true };
  }
  function build(id, type, params) {
    const d = device(id), VT = VENDOR_TEMPLATES[d.vendor];
    if (!VT) throw bad(`${d.name} is ${d.vendor}: approved tasks are for Cisco IOS / IOS-XE and H3C Comware`);
    const T = VT[type];
    if (!T) throw bad(`unknown task type for ${d.vendor} - one of: ` + Object.keys(VT).join(', '));
    roleFits(d, type);
    const p = T.norm(params || {});
    const preview = T.special === 'stage'
      ? [`copy ${p.url} flash:${p.image}`, `verify /md5 flash:${p.image}   (must equal ${p.md5})`, `boot system flash:${p.image}`, 'write memory   (no reload - schedule it with an ios-reload task)']
      : T.special === 'reload' ? [`reload in ${p.minutes}`] : ['(exact lines are computed from the device\'s state at run time, after the prechecks)'];
    return { device: d.id, type, params: p, title: T.title(p), risk: T.risk, prechecks: (T.pre ? T.pre(p) : []).map((c) => 'read: ' + c), preview };
  }
  function propose(b, by) {
    const x = build(b.device, b.type, b.params);
    const plan = changes.propose({ device: x.device, title: x.title, reason: b.reason || '', risk: x.risk, source: b.source, requested_by: b.requested_by, ticket: b.ticket,
      prechecks: x.prechecks, commands: x.preview, rollback: ['computed at run time from the prechecks, applied automatically if verification fails'],
      task: { type: x.type, params: x.params } }, by);
    return plan;
  }

  async function call(d, w, k, req, ms) {
    return exec(Object.assign({ host: d.ip, port: w.port || 22, device_type: DEVICE_TYPE[d.vendor], username: w.username, password: w.password, secret: w.secret || '', known_host: { type: k.type, key: k.key }, timeout: 20 }, req), ms || 180000);
  }
  async function show(d, w, k, cmds) {
    const r = await call(d, w, k, { op: 'run', commands: cmds, read_timeout: 90 });
    if (!r.ok) throw new TaskError(502, 'read failed: ' + (r.error || r.kind));
    return (r.results || []).map((x) => (x.error ? '' : String(x.output || '')));
  }

  async function execute(planId, who) {
    const plan = changes.get(planId); if (!plan) throw new TaskError(404, 'change plan not found');
    if (!plan.task || !templateOf(plan.task.type)) throw new TaskError(400, 'this plan is not an approved task - it is applied by a person');
    if (plan.status !== 'approved') throw new TaskError(409, plan.status === 'proposed' ? 'the plan is not approved yet' : 'the plan is ' + plan.status);
    const st = status(plan.device); if (!st.enabled) throw new TaskError(409, st.reason);
    { const gr = gated(plan.task.type, device(plan.device)); if (gr) throw new TaskError(409, gr); }
    if (running.has(plan.device)) throw new TaskError(429, 'another task is running on this device');
    const d = device(plan.device), k = cli.hostKeyFull(d.id), T = (VENDOR_TEMPLATES[d.vendor] || {})[plan.task.type];
    if (!T) throw new TaskError(409, `${d.name} is ${d.vendor}: task ${plan.task.type} is not for this platform`);   // a plan never runs on another platform's syntax
    roleFits(d, plan.task.type);
    let w = writeLogin(d);
    const p = T.norm(plan.task.params);   // re-validated: the stored plan is never trusted blindly
    const by = (who && who.user) || '', steps = [], step = (name, ok, detail, output) => steps.push({ at: Date.now(), name, ok, detail: String(detail || '').slice(0, 600), output: output ? redact(String(output)).slice(0, 4000) : undefined });
    running.add(d.id);
    changes.recordExecution(plan.id, { status: 'executing', by, steps });
    let outcome = 'failed', rollback = null, lease = null;
    try {
      if (w.pam) {   // the write password exists only for this run: checked out now, checked in in finally
        const co = await pam.checkout({ account: w.pam, device: d.id, ip: d.ip, name: d.name, reason: plan.title, plan: plan.id, requested_by: plan.requested_by || plan.proposed_by || '', approved_by: plan.decided_by || '', run_by: by });
        lease = { account: w.pam, lease: co.lease };
        w = { username: co.username, password: co.password, secret: co.secret, port: w.port };
        step('PAM checkout', true, `checked out "${lease.account}"` + (co.lease ? ` (lease ${co.lease})` : '') + ' for this run only');
      }
      const pre = await show(d, w, k, T.pre(p)); step('prechecks', true, T.pre(p).join(' · '));
      const backup = await show(d, w, k, [BACKUP[d.vendor]]); step('backup', true, 'running configuration saved on the plan (secrets removed)', backup[0]);
      if (T.special === 'stage') {
        if (/Installation mode is INSTALL|INSTALL mode/i.test(pre[0])) throw new TaskError(409, 'the switch boots in INSTALL mode: upgrades use "install add file … activate commit" - a person does this one');
        const oldBoot = (/BOOT variable = ([^\r\n;]+)/i.exec(pre[1]) || [])[1] || '';
        const c = await call(d, w, k, { op: 'copy', src: p.url, image: p.image, md5: p.md5 }, 3600000);
        if (!c.ok) { step('copy + verify MD5', false, c.error || c.kind); throw new TaskError(502, 'image copy / MD5 check failed: ' + (c.error || c.kind)); }
        step('copy + verify MD5', true, `flash:${p.image} MD5 ${c.md5} matches the approved value`);
        const lines = ['no boot system', `boot system flash:${p.image}`];
        rollback = oldBoot ? ['no boot system'].concat(oldBoot.split(',').map((x) => x.trim()).filter((x) => /^flash:[A-Za-z0-9._/-]+$/.test(x)).map((x) => 'boot system ' + x)) : ['no boot system'];
        const r = await call(d, w, k, { op: 'config', lines });
        if (!r.ok) { step('set boot', false, r.error); throw new TaskError(502, 'setting the boot image failed: ' + r.error); }
        step('set boot', true, lines.join(' · '));
        const v = await show(d, w, k, ['show boot']);
        if (!new RegExp('flash:' + p.image.replace(/\./g, '\\.')).test(v[0])) { step('verify', false, 'boot variable does not point at the new image', v[0]); throw Object.assign(new TaskError(502, 'verification failed'), { rollback: true }); }
        step('verify', true, 'boot variable points at the new image (the device still runs the old one until a reload)', v[0]);
      } else if (T.special === 'reload') {
        if (/Reload scheduled/i.test(pre[0])) throw new TaskError(409, 'a reload is already scheduled on the device');
        const s = await call(d, w, k, { op: 'save' }); if (!s.ok) throw new TaskError(502, 'write memory failed before the reload: ' + s.error);
        const r = await call(d, w, k, { op: 'reload', minutes: p.minutes });
        if (!r.ok) { step('schedule reload', false, r.error); throw new TaskError(502, 'scheduling the reload failed: ' + r.error); }
        const v = await show(d, w, k, ['show reload']);
        if (!/Reload scheduled/i.test(v[0])) { step('verify', false, 'no reload scheduled', v[0]); throw new TaskError(502, 'the reload is not scheduled'); }
        step('schedule reload', true, `reload in ${p.minutes} min - cancel with "reload cancel" if needed`, v[0]);
      } else {
        const x = T.plan(p, pre, { secret: (n) => (secretOf ? secretOf(n) : null) }); rollback = x.rollback; step('plan', true, (x.shown || x.commands).join(' · '));
        const r = await call(d, w, k, { op: 'config', lines: x.commands });
        if (!r.ok) { step('push', false, r.error || r.kind); throw Object.assign(new TaskError(502, 'push failed: ' + (r.error || r.kind)), { rollback: true }); }
        step('push', true, `${x.commands.length} line(s) applied`, x.shown ? undefined : r.output);   // a line with a key: the echo is not kept
        const v = await show(d, w, k, T.verify(p)), ck = T.check(p, v);
        step('verify', ck.ok, ck.detail, v.join('\n'));
        if (!ck.ok) throw Object.assign(new TaskError(502, 'verification failed: ' + ck.detail), { rollback: true });
      }
      if (T.special !== 'reload') { const s = await call(d, w, k, { op: 'save' }); step('write memory', !!s.ok, s.ok ? 'startup configuration saved' : s.error); }
      outcome = 'done';
    } catch (e) {
      step('stopped', false, e.message);
      if (e.rollback && rollback && rollback.length) {
        const r = await call(d, w, k, { op: 'config', lines: rollback }).catch((x) => ({ ok: false, error: x.message }));
        step('rollback', !!r.ok, r.ok ? rollback.join(' · ') : 'ROLLBACK FAILED - a person must check the device now: ' + r.error);
        outcome = r.ok ? 'rolled-back' : 'rollback-failed';
      }
    } finally {
      running.delete(d.id);
      if (lease) { const ci = await pam.checkin({ account: lease.account, lease: lease.lease, device: d.id, plan: plan.id, outcome }).catch(() => ({ ok: false })); step('PAM check-in', !!ci.ok, ci.ok ? `"${lease.account}" checked in` : `check-in of "${lease.account}" failed - check it in the PAM`); }
      if (w) { w.password = null; w.secret = null; }
    }
    L.info('netops task', { plan: plan.id, device: d.id, type: plan.task.type, by, outcome });
    return changes.recordExecution(plan.id, { status: outcome, by, steps, finished: Date.now() });
  }

  return { addGate: (fn) => { if (typeof fn === 'function') gates.push(fn); }, setSecret: (fn) => { secretOf = typeof fn === 'function' ? fn : null; }, gated,
    pamStatus: () => (pam ? pam.status() : { enabled: false }), catalogue: (vendor) => Object.entries(vendor ? { [vendor]: VENDOR_TEMPLATES[vendor] || {} } : VENDOR_TEMPLATES).flatMap(([v, M]) => Object.keys(M).map((k) => ({ type: k, risk: M[k].risk, vendor: v }))), build, propose, execute, status, TEMPLATES };
}

module.exports = { createTasks, TEMPLATES, CW_TEMPLATES, WLAN_TEMPLATES, TaskError, ifConfig, cwConfig, cwIf, expand, vtyBlocks };
