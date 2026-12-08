// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * FortiGate fleet through FortiManager (JSON-RPC, https://<fmg>/jsonrpc, API admin key as "Authorization: Bearer").
 * READ: the managed devices of each ADOM (/dvmdb/adom/<adom>/device: model, serial, FortiOS build, connection, config
 * sync, HA) and, through FortiManager's proxy to each FortiGate (/sys/proxy/json, many devices per call), CPU / memory /
 * sessions, IPsec tunnels, SD-WAN health checks (link state: latency, jitter, loss, SLA) and licences / contracts.
 * Nothing is written by the poll. The read key needs a FortiManager admin profile with read-only Device Manager and
 * Policy & Objects, and JSON API access "Read".
 * ASSESS (pure, tested): offline, configuration changed outside FortiManager, conserve-mode memory, CPU, HA out of sync,
 * tunnels down, SD-WAN members out of SLA, licences / support expiring, firmware behind the target for the model (the
 * administrator's target, else the newest build the fleet already runs for that model), and an unusual reading against
 * the device's OWN history (robust z-score on the median / MAD of its last polls - a baseline per device, no fixed number).
 * CHANGE (four-eyes): a fixed list of operations, proposed by an operator, approved by a different PERSON with the firewall
 * scope (approve:eng:security), then run by an operator:
 *   install-package   FortiManager installs an approved policy package on named devices (exec /securityconsole/install/package
 *                     with the separate WRITE key, only when write_enabled is on); the task is followed to the end
 *   retrieve-config   a person runs "Retrieve Config" in FortiManager and marks it done (recorded plan, not run from here)
 *   firmware-upgrade  a person schedules the upgrade in FortiManager (or on the standalone FortiGate) inside the maintenance window
 *                     the plan names and marks it done; the plan then waits in "verifying" until the poll reads the new FortiOS
 *                     on every named FortiGate (done), or 48 h pass without it (failed, naming the FortiGates still behind).
 *                     Never run from here: a FortiOS upgrade reboots the firewall. The versions FortiGuard offers each FortiGate
 *                     (monitor/system/firmware, read every 6 h) are shown beside the target: the newest on its branch and overall.
 *   policy-edit       one rule of the device's policy package: disable it, or log all its traffic (a fixed field and value); the
 *                     rule's present value is read first, the change is written to the package with the WRITE key, read back,
 *                     and put back as it was when the read-back does not show it; the FortiGate gets it with an install-package
 *   access-list       add or remove ONE entry of a list an administrator named for this (fortimanager.access_lists): a web filter
 *                     URL list (website allow / block / exempt), an address group (IP / subnet / FQDN allow or block list used
 *                     by existing rules) or a firewall user group (an LDAP / Active Directory group DN). Read first, written with
 *                     the WRITE key, read back and put back as it was when the read-back does not show it; then the policy
 *                     package is installed on the named FortiGates (a FortiManager task followed to the end). Never a new rule,
 *                     never another object; a subnet wider than /16 and "*" are refused; an address group is never emptied.
 *                     On STANDALONE FortiGates (no FortiManager; reached by address or DDNS, list ADOM "standalone") the same
 *                     entry is written on each named FortiGate through its own FortiOS REST API with that device's separate
 *                     WRITE key (fortimanager.secrets direct_write[name]), read back, put back when not shown - live at once,
 *                     no package; a FortiGate that fails is reported, the others keep their change (each is listed).
 * A change the AI proposed on a person's behalf records that person (requested_by): they do not approve it either.
 * Nothing the model or a page sends becomes an API call: the call is built here from validated names that exist in the poll.
 *   createFmg({ config, secrets, state, log, transport?, now? })
 *     .poll() .status() .fleet() .device(sn) .testConnection()
 *     .propose(p, by) .decide(id, decision, by, comment) .run(id, by) .markDone(id, by, note) .refreshTask(id) .changes()
 */
const H = require('./http');
const FHA = require('./fgt-ha');

const NAME = /^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,62}$/;          // FortiManager device / ADOM / package names
const SERIAL = /^[A-Z0-9]{6,20}$/;
const VER = /^\d{1,2}\.\d{1,2}\.\d{1,3}$/;
const TYPES = { 'access-list': 'Allow / block list entry (website, IP or LDAP group)', 'install-package': 'Install a policy package', 'retrieve-config': 'Retrieve the configuration into FortiManager', 'firmware-upgrade': 'Upgrade FortiOS', 'policy-edit': 'Fix a firewall rule in the policy package' };
const EXECUTED = new Set(['install-package', 'policy-edit', 'access-list']);
// the lists an administrator named (fortimanager.access_lists[]): kind url | address | usergroup, in one ADOM
const LIST_KINDS = { url: 'Web filter URL list', address: 'Address group', usergroup: 'Firewall user group (LDAP)' };
const URL_ACTIONS = ['block', 'allow', 'exempt', 'monitor'];
const IP4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const FQDN = /^(?=.{1,253}$)(\*\.)?[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
const LDAP_DN = /^(CN|OU|UID)=[^,=\u0000-\u001f]{1,64}(,(CN|OU|DC|O)=[^,=\u0000-\u001f]{1,64}){1,12}$/i;
const maskOf = (n) => [24, 16, 8, 0].map((sh) => ((n >= 32 ? 0xffffffff : ((0xffffffff << (32 - n)) >>> 0)) >>> sh) & 255).join('.');
// a value as the list stores it, or a message naming what is wrong
function listValue(kind, v) {
  v = String(v == null ? '' : v).trim();
  if (kind === 'url') {
    v = v.replace(/^https?:\/\//i, '');
    if (!v || v === '*' || /^\*\.?\*?$/.test(v)) return { error: 'value: a website such as www.example.com, *.example.com or example.com/path - never "*"' };
    if (!/^[A-Za-z0-9*][A-Za-z0-9*._~:/?#@!$&'()+,;=%-]{0,250}$/.test(v)) return { error: 'value: a website without spaces, such as www.example.com or *.example.com' };
    return { value: v, type: v.includes('*') ? 'wildcard' : 'simple' };
  }
  if (kind === 'address') {
    const m = /^([0-9.]+)(?:\/(\d{1,2}))?$/.exec(v);
    if (m && IP4.test(m[1])) { const bits = m[2] == null ? 32 : Number(m[2]); if (bits < 16 || bits > 32) return { error: 'value: a subnet of /16 or narrower (a wider one is a network decision, made in FortiManager)' };
      return { value: m[1] + (bits === 32 ? '' : '/' + bits), ip: m[1], mask: maskOf(bits), bits }; }
    if (FQDN.test(v) && !/^\*\./.test(v)) return { value: v.toLowerCase(), fqdn: v.toLowerCase() };
    return { error: 'value: an IPv4 address, a subnet (/16 to /32) or a host name such as files.example.com' };
  }
  if (kind === 'usergroup') { if (!LDAP_DN.test(v)) return { error: 'value: the LDAP distinguished name of the group or user, such as CN=Internet-Blocked,OU=Groups,DC=safari,DC=local' }; return { value: v }; }
  return { error: 'list: unknown kind' };
}
const addrName = (v) => ('zyb-' + v.replace(/\//g, '_').replace(/[^A-Za-z0-9._-]/g, '-')).slice(0, 79);
// a rule fix is one of these, on one rule of one package - never a free edit: the field and value are fixed here
const POLICY_OPS = { disable: { title: 'Disable the rule', field: 'status', value: 'disable' }, 'log-all': { title: 'Log all traffic of the rule', field: 'logtraffic', value: 'all' } };
const SYSTEM_ADOMS = /^(?:Fortinet|FortiAnalyzer|FortiAuthenticator|FortiCache|FortiCarrier|FortiClient|FortiDDoS|FortiDeceptor|FortiFirewall|FortiFirewallCarrier|FortiMail|FortiManager|FortiProxy|FortiSandbox|FortiWeb|Syslog|Unmanaged_Devices|others|rootp)$/i;
const MON = {
  res: '/api/v2/monitor/system/resource/usage?interval=1-min',
  ipsec: '/api/v2/monitor/vpn/ipsec',
  sdwan: '/api/v2/monitor/virtual-wan/health-check',
  lic: '/api/v2/monitor/license/status',
  dev: '/api/v2/monitor/user/device/query',
  // SSL VPN and MFA (read only): the tunnels connected now, the FortiTokens, the local users and their second factor
  ssl: '/api/v2/monitor/vpn/ssl',
  tok: '/api/v2/cmdb/user/fortitoken',
  usr: '/api/v2/cmdb/user/local',
  // the FortiOS images FortiGuard offers this FortiGate (read only, every 6 h: it asks FortiGuard)
  fw: '/api/v2/monitor/system/firmware',
};
const FW_EVERY = 6 * 3600000, VERIFY_MS = 48 * 3600000;
// the configuration the audit reads (GET only), and what is removed from it before it is kept
const AUDIT_PATHS = {
  global: '/api/v2/cmdb/system/global', admins: '/api/v2/cmdb/system/admin', password_policy: '/api/v2/cmdb/system/password-policy',
  interfaces: '/api/v2/cmdb/system/interface', policies: '/api/v2/cmdb/firewall/policy', hits: '/api/v2/monitor/firewall/policy',
  ntp: '/api/v2/cmdb/system/ntp', log_setting: '/api/v2/cmdb/log/setting', syslog: '/api/v2/cmdb/log.syslogd/setting', faz: '/api/v2/cmdb/log.fortianalyzer/setting',
  snmp_community: '/api/v2/cmdb/system.snmp/community', snmp_user: '/api/v2/cmdb/system.snmp/user', ha: '/api/v2/cmdb/system/ha',
  autoupdate: '/api/v2/cmdb/system.autoupdate/schedule', phase1: '/api/v2/cmdb/vpn.ipsec/phase1-interface', phase2: '/api/v2/cmdb/vpn.ipsec/phase2-interface', sslvpn: '/api/v2/cmdb/vpn.ssl/settings',
  // address and service objects: which rules carry traffic to given hosts and ports (FortiGate Traffic Logging)
  // SSL / SSH inspection profiles: which outbound rules deep-inspect HTTPS and what they exempt (Dynamics 365 slowness diagnosis)
  ssl_profiles: '/api/v2/cmdb/firewall/ssl-ssh-profile',
  address: '/api/v2/cmdb/firewall/address', addrgrp: '/api/v2/cmdb/firewall/addrgrp', service: '/api/v2/cmdb/firewall.service/custom', service_group: '/api/v2/cmdb/firewall.service/group',
};
const SECRET_KEY = /^(password\d?|passwd|.*-pwd|psksecret.*|ppk-secret|authpasswd|.*private-key.*|key|.*-key\d?|token|.*secret|community)$/i;
function scrubAudit(section, v) {
  const walk = (x) => Array.isArray(x) ? x.map(walk) : x && typeof x === 'object' ? Object.fromEntries(Object.entries(x).filter(([k]) => !SECRET_KEY.test(k)).map(([k, y]) => [k, walk(y)])) : x;
  let r = walk(v);
  // an SNMP community's NAME is the community string itself: keep only whether it is on and how many hosts may use it
  if (section === 'snmp_community') r = (Array.isArray(r) ? r : []).map((c) => ({ id: c.id, status: c.status, 'query-v1-status': c['query-v1-status'], 'query-v2c-status': c['query-v2c-status'], hosts: Array.isArray(c.hosts) ? c.hosts.length : 0 }));
  return r;
}
class FmgError extends Error { constructor(code, msg) { super(msg); this.code = code; this.errors = [msg]; } }
const bad = (m) => new FmgError(400, m);

/* ---------- numbers ---------- */
function median(a) { const s = a.slice().sort((x, y) => x - y), n = s.length; return n ? (n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2) : null; }
// robust z of `v` against the device's own history: (v - median) / (1.4826 * MAD); null until there is enough history
function robustZ(hist, v, min = 24) {
  const h = (hist || []).filter((x) => Number.isFinite(x)); if (h.length < min || !Number.isFinite(v)) return null;
  const m = median(h), mad = median(h.map((x) => Math.abs(x - m))) || 0, s = 1.4826 * mad;
  if (!s) return v === m ? 0 : (Math.abs(v - m) > Math.max(1, Math.abs(m) * 0.25) ? (v > m ? 10 : -10) : 0);
  return (v - m) / s;
}
function verCmp(a, b) { const x = String(a || '').split('.').map(Number), y = String(b || '').split('.').map(Number); for (let i = 0; i < 3; i++) { const d = (x[i] || 0) - (y[i] || 0); if (d) return d; } return 0; }
const num = (v) => (v === null || v === undefined || v === '' || !Number.isFinite(Number(v)) ? null : Number(v));
const first = (r) => (Array.isArray(r) ? r[0] : r);

/* ---------- normalising FortiManager / FortiOS answers (tolerant: fields differ between versions) ---------- */
// a configured geographic position (FortiManager device latitude / longitude, FortiOS gui-device-latitude / -longitude): kept
// only when it is a real point inside Saudi Arabia's bounds (an unset 0,0 is not a position)
function gps(lat, lng) { const a = Number(lat), o = Number(lng); return Number.isFinite(a) && Number.isFinite(o) && a >= 16 && a <= 33 && o >= 34 && o <= 56 ? { lat: a, lng: o } : null; }
function normDevice(d, adom) {
  const ver = d.os_ver != null && d.mr != null ? `${String(d.os_ver).replace(/\D.*$/, '')}.${d.mr}.${d.patch != null ? d.patch : 0}` : (String(d.version || '').match(/\d+\.\d+\.\d+/) || [''])[0];
  const conn = d.conn_status === 1 || /^(?:up|1|connected)$/i.test(String(d.conn_status)) ? 'up' : d.conn_status === 2 || /^(?:down|2)$/i.test(String(d.conn_status)) ? 'down' : 'unknown';
  const confStr = String(d.conf_status == null ? '' : d.conf_status).toLowerCase();
  const conf = confStr === '1' || confStr === 'insync' ? 'in-sync' : confStr === '2' || /modified|outofsync|out-of-sync/.test(confStr) ? 'modified' : confStr === '0' || confStr === 'unknown' || !confStr ? 'unknown' : confStr;
  const members = Array.isArray(d.ha_slave) ? d.ha_slave.map((m) => ({ name: String(m.name || ''), serial: String(m.sn || ''), role: Number(m.role) === 1 || /primary|master/i.test(String(m.role)) ? 'primary' : 'secondary', status: Number(m.status) === 1 || /up|ok/i.test(String(m.status)) ? 'up' : 'down' })) : [];
  return { id: String(d.sn || d.name), serial: String(d.sn || ''), name: String(d.name || d.hostname || d.sn), adom, hostname: String(d.hostname || ''),
    model: String(d.platform_str || d.platform || ''), ip: String(d.ip || ''), firmware: ver, build: num(d.build),
    conn, conf, ha_mode: Number(d.ha_mode) ? (String(d.ha_mode) === '1' ? 'a-p' : String(d.ha_mode) === '2' ? 'a-a' : String(d.ha_mode)) : (typeof d.ha_mode === 'string' && d.ha_mode !== '0' ? d.ha_mode : 'standalone'), ha_members: members,
    site: String(d.desc || d.location || '').slice(0, 80), geo: gps(d.latitude, d.longitude) };
}
function normRes(r) {
  const res = (r && r.results) || r || {}, at = (k) => { const x = res[k]; const v = Array.isArray(x) ? (x[0] && (x[0].current != null ? x[0].current : x[0].historical && x[0].historical['1-min'] && x[0].historical['1-min'].avg)) : x; return num(v); };
  return { cpu: at('cpu'), mem: at('mem'), sessions: at('session'), setup_rate: at('setuprate') };
}
function normIpsec(r) {
  const list = (r && r.results) || (Array.isArray(r) ? r : []);
  const out = [];
  for (const t of list) {
    const props = Array.isArray(t.proxyid) && t.proxyid.length ? t.proxyid : [t];
    const up = props.some((p) => /^up$/i.test(String(p.status || '')));
    out.push({ name: String(t.name || ''), peer: String(t.rgwy || t.tun_id || ''), up, in_bytes: num(t.incoming_bytes), out_bytes: num(t.outgoing_bytes) });
  }
  return out;
}
function normSdwan(r) {
  const res = (r && r.results) || r || {}, out = [];
  for (const [hc, members] of Object.entries(res)) {
    if (!members || typeof members !== 'object') continue;
    for (const [m, v] of Object.entries(members)) {
      if (!v || typeof v !== 'object') continue;
      const sla = v.sla_targets_met; const slaOk = Array.isArray(sla) ? sla.length > 0 : sla == null ? null : !!sla;
      out.push({ check: hc, member: m, state: String(v.status || '').toLowerCase() === 'up' ? 'up' : String(v.status || '').toLowerCase() === 'down' ? 'down' : 'unknown',
        latency: num(v.latency), jitter: num(v.jitter), loss: num(v.packet_loss), sla_ok: slaOk });
    }
  }
  return out;
}
// FortiGate device detection: every endpoint the FortiGate sees on its LAN (MAC, IP, host name, OS, hardware, interface)
function normEndpoints(r) {
  const list = (r && r.results) || (Array.isArray(r) ? r : []), out = [];
  for (const e of list) {
    const mac = String(e.mac || e.master_mac || '').toLowerCase(); if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac)) continue;
    out.push({ mac, ip: String(e.ipv4_address || e.ip || ''), host: String(e.hostname || e.host_name || '').slice(0, 80), os: String(e.os_name || e.os || '').slice(0, 60),
      os_version: String(e.os_version || '').slice(0, 30), hw: String(e.hardware_vendor || e.hardware_family || '').slice(0, 60), type: String(e.hardware_type || e.type || '').slice(0, 40),
      iface: String(e.detected_interface || e.interface || '').slice(0, 40), user: String(e.user_name || e.user || '').slice(0, 80), online: e.is_online !== false });
  }
  return out;
}
function normLic(r) {
  const res = (r && r.results) || r || {}, out = [];
  for (const [k, v] of Object.entries(res)) {
    if (!v || typeof v !== 'object') continue;
    const exp = num(v.expires) || (v.expiry_date ? Date.parse(v.expiry_date) / 1000 : null);
    if (exp || v.status) out.push({ name: k, status: String(v.status || ''), expires: exp ? new Date(exp * 1000).toISOString().slice(0, 10) : null });
  }
  return out;
}

// SSL VPN sessions (monitor/vpn/ssl): user, source address, since, tunnel address - tolerant of the FortiOS versions' shapes
const tsOf = (v) => { if (v == null || v === '') return null; const n = Number(v); if (Number.isFinite(n) && n > 1e9) return new Date((n > 1e12 ? n : n * 1000)).toISOString(); const t = Date.parse(v); return Number.isFinite(t) ? new Date(t).toISOString() : null; };
function normSsl(r) {
  const L = Array.isArray(r && r.results) ? r.results : Array.isArray(r) ? r : [];
  return L.slice(0, 2000).map((x) => ({ user: String(x.user_name || x.username || x.user || '').slice(0, 120), remote_ip: String(x.remote_host || x.remote_ip || '').slice(0, 45),
    since: tsOf(x.last_login_time || x.login_time), tunnel_ip: String(((x.subsessions || [])[0] || {}).aip || x.tunnel_ip || '').slice(0, 45), groups: [].concat(x.user_group || x.groups || []).map(String).slice(0, 5) })).filter((x) => x.user);
}
// FortiTokens (cmdb/user/fortitoken): serial and state; the users with their second factor (cmdb/user/local)
function normTokens(r) {
  const L = Array.isArray(r && r.results) ? r.results : [];
  return L.slice(0, 5000).map((t) => ({ serial: String(t['serial-number'] || t.serial || '').slice(0, 40), status: String(t.status || '').toLowerCase().slice(0, 20), expires: tsOf(t['activation-expire'] || t.expire) }));
}
function normUsers(r) {
  const L = Array.isArray(r && r.results) ? r.results : [];
  return L.slice(0, 5000).map((u) => ({ name: String(u.name || '').slice(0, 120), type: String(u.type || '').slice(0, 20), enabled: String(u.status || 'enable') !== 'disable',
    mfa: String(u['two-factor'] || 'disable').toLowerCase().slice(0, 30), token: String(u.fortitoken || '').slice(0, 40) })).filter((u) => u.name);
}
// the SSL VPN / MFA picture of one FortiGate: counts for the device record (everyone), names kept apart (operators, audited)
function vpnPicture(sessions, tokens, users, now = Date.now()) {
  const low = (x) => String(x || '').toLowerCase(), byName = new Map(users.map((u) => [low(u.name), u]));
  const mfaOf = (name) => { const u = byName.get(low(name)); return u && u.mfa !== 'disable' ? u.mfa : null; };
  const sess = sessions.map((x) => Object.assign({}, x, { mfa: mfaOf(x.user) }));
  const noMfa = [...new Set(sess.filter((x) => !x.mfa).map((x) => x.user))];
  const localNo2fa = users.filter((u) => u.enabled && u.mfa === 'disable').map((u) => u.name);
  const used = new Set(users.filter((u) => u.token).map((u) => u.token));
  const tk = { total: tokens.length, assigned: tokens.filter((t) => used.has(t.serial) || /active|assigned/.test(t.status)).length, available: tokens.filter((t) => !used.has(t.serial) && /available|^$/.test(t.status)).length,
    locked: tokens.filter((t) => /lock|error|expired/.test(t.status)).length, expiring: tokens.filter((t) => t.expires && Date.parse(t.expires) - now < 14 * 86400000 && Date.parse(t.expires) > now && !used.has(t.serial)).length };
  return { counts: { sessions: sess.length, users: new Set(sess.map((x) => low(x.user))).size, without_mfa: noMfa.length, local_users: users.length, local_no_2fa: localNo2fa.length, tokens: tk },
    detail: { sessions: sess, without_mfa: noMfa, local_no_2fa: localNo2fa, tokens: tokens.map((t) => ({ serial: t.serial, status: t.status, expires: t.expires, user: (users.find((u) => u.token === t.serial) || {}).name || null })) } };
}

// the FortiOS versions FortiGuard offers (monitor/system/firmware): the newest on the running branch (a patch) and overall
function normFirmware(r, current) {
  const res = (r && r.results) || {}, cur = (String(current || ((res.current || {}).version) || '').match(/\d+\.\d+\.\d+/) || [''])[0];
  const vs = [...new Set((Array.isArray(res.available) ? res.available : []).map((x) => (String(x.version || [x.major, x.minor, x.patch].join('.')).match(/\d+\.\d+\.\d+/) || [''])[0]).filter((v) => VER.test(v)))].sort((a, b) => verCmp(b, a));
  const br = (v) => v.split('.').slice(0, 2).join('.'), newer = cur ? vs.filter((v) => verCmp(v, cur) > 0) : vs;
  return { current: cur || null, latest: vs[0] || null, latest_branch: (cur && vs.find((v) => br(v) === br(cur))) || null, newer: newer.slice(0, 12), offered: vs.length };
}
// FortiOS goes up one branch at a time (7.0 → 7.2 → 7.4): a plan that skips one says so (Fortinet's upgrade path tool has the builds)
function upgradePath(from, to) {
  const b = (v) => String(v || '').split('.').map(Number), f = b(from), t = b(to);
  if (f.length < 2 || t.length < 2 || f[0] !== t[0]) return f[0] !== t[0] && f.length > 1 ? 'a major version change (' + f[0] + ' → ' + t[0] + '): follow Fortinet\'s upgrade path tool step by step' : null;
  const steps = (t[1] - f[1]) / 2;
  return steps > 1 ? 'skips ' + Math.round(steps - 1) + ' branch(es) (' + f[0] + '.' + f[1] + ' → ' + t[0] + '.' + t[1] + '): upgrade through each branch in between - Fortinet\'s upgrade path tool lists the builds' : null;
}

/* ---------- assessment ---------- */
const SEV = { critical: 4, high: 3, medium: 2, low: 1 };
function assess(dev, { targets = {}, newest = {}, now = Date.now(), staleMin = 45 } = {}) {
  const f = [], add = (sev, code, title, fix) => f.push({ severity: sev, code, title, fix });
  if (dev.conn === 'down') add('critical', 'offline', dev.via === 'direct' ? 'The platform cannot reach the FortiGate' : 'FortiManager cannot reach the FortiGate', dev.via === 'direct' ? 'Check its address / DDNS name, the HTTPS admin port, the API admin\'s trusted host (the SIEM) and the WAN link at the site' : 'Check the FGFM tunnel (TCP 541) and the WAN link at the site');
  if (dev.last_seen && now - Date.parse(dev.last_seen) > staleMin * 60000 && dev.conn !== 'down') add('medium', 'stale', 'No reading for ' + Math.round((now - Date.parse(dev.last_seen)) / 60000) + ' min', dev.via === 'direct' ? 'The read of this FortiGate fails - see the poll error' : 'The FortiManager proxy call to this device fails - see the poll error');
  if (dev.conf === 'modified') add('high', 'drift', 'Configuration changed on the device, outside FortiManager', 'Review the change, then Retrieve Config (keep it) or install the package (undo it) - a four-eyes plan here');
  const m = dev.metrics || {};
  if (m.mem != null && m.mem >= 88) add('critical', 'conserve', `Memory ${m.mem} % - conserve mode starts at about 88 %`, 'Find the process or session growth; in conserve mode new sessions and inspection fail');
  else if (m.mem != null && m.mem >= 80) add('medium', 'mem', `Memory ${m.mem} %`, 'Watch the trend; plan an upgrade or reduce inspection load');
  if (m.cpu != null && m.cpu >= 90) add('high', 'cpu', `CPU ${m.cpu} %`, 'Check top sessions and the inspection profiles on the busiest policies');
  if (dev.ha_mode !== 'standalone' && dev.ha_members && dev.ha_members.some((x) => x.status === 'down')) add('high', 'ha', 'An HA member is down', 'Check the heartbeat links and the member\'s power');
  const tun = dev.tunnels || [], down = tun.filter((t) => !t.up);
  if (down.length) add(down.length === tun.length ? 'high' : 'medium', 'vpn', `${down.length} of ${tun.length} IPsec tunnel(s) down: ${down.slice(0, 4).map((t) => t.name).join(', ')}`, 'Check the peer and phase-1 / phase-2 settings, and the WAN link');
  const links = dev.links || [], lDown = links.filter((l) => l.state === 'down'), lSla = links.filter((l) => l.state === 'up' && l.sla_ok === false);
  if (lDown.length) add('high', 'link-down', `SD-WAN member down: ${lDown.slice(0, 4).map((l) => l.member).join(', ')}`, 'Call the carrier for that circuit; traffic runs on the other members');
  if (lSla.length) add('medium', 'link-sla', `SD-WAN member out of SLA: ${lSla.slice(0, 4).map((l) => `${l.member} (${l.loss != null ? l.loss + ' % loss, ' : ''}${l.latency != null ? Math.round(l.latency) + ' ms' : ''})`).join(', ')}`, 'Quality is below the health-check SLA - raise it with the carrier');
  const V = dev.sslvpn;
  if (V && V.without_mfa) add('high', 'vpn-no-mfa', `${V.without_mfa} SSL VPN user(s) connected without FortiToken`, 'They signed in with a password only: give each a FortiToken (User & Authentication → User definition → Two-factor authentication), or require it on the SSL VPN group');
  if (V && V.local_no_2fa) add('medium', 'local-no-2fa', `${V.local_no_2fa} local user(s) without a second factor`, 'Assign a FortiToken to each, or disable the accounts that are not used');
  if (V && V.tokens && V.tokens.locked) add('medium', 'token-locked', `${V.tokens.locked} FortiToken(s) locked or in error`, 'Unlock or re-provision them (User & Authentication → FortiTokens)');
  if (V && V.tokens && V.tokens.expiring) add('low', 'token-expiring', `${V.tokens.expiring} unassigned FortiToken(s) expire within 14 days`, 'Assign them before the activation window closes, or they are lost');
  for (const l of dev.licences || []) {
    if (!l.expires) continue; const days = Math.floor((Date.parse(l.expires) - now) / 86400000);
    if (days < 0) add('high', 'licence', `${l.name} expired ${-days} day(s) ago`, 'Renew the FortiCare / FortiGuard contract for this serial');
    else if (days <= 30) add('medium', 'licence', `${l.name} expires in ${days} day(s)`, 'Renew before it lapses');
  }
  const target = targets[dev.model] || newest[dev.model];
  if (dev.firmware && target && verCmp(dev.firmware, target) < 0) add(targets[dev.model] ? 'medium' : 'low', 'firmware', `FortiOS ${dev.firmware}, ${targets[dev.model] ? 'the target' : 'the newest in the fleet'} for ${dev.model} is ${target}`, dev.via === 'direct' ? 'Plan the upgrade (a four-eyes plan here; a person upgrades the FortiGate in the window, the poll checks the new FortiOS)' : 'Plan the upgrade (a four-eyes plan here, scheduled in FortiManager)');
  else if (dev.firmware && dev.fw && dev.fw.latest_branch && verCmp(dev.firmware, dev.fw.latest_branch) < 0) add('low', 'firmware-patch', `FortiOS ${dev.fw.latest_branch} is offered for this branch (runs ${dev.firmware})`, 'Read its release notes (resolved issues, PSIRT advisories); set it as the model\'s target, then plan the upgrade');
  const z = dev.z || {};
  for (const [k, lbl] of [['cpu', 'CPU'], ['sessions', 'sessions'], ['mem', 'memory']]) if (z[k] != null && z[k] >= 4 && m[k] != null) add('low', 'unusual-' + k, `Unusual ${lbl} for this device: ${m[k]} (its own baseline: ${dev.baseline && dev.baseline[k] != null ? dev.baseline[k] : '?'})`, 'Compare with what changed: traffic, a new policy, an attack');
  f.sort((a, b) => SEV[b.severity] - SEV[a.severity]);
  const worst = f[0] ? f[0].severity : null;
  return { findings: f, health: dev.conn === 'down' ? 'down' : worst === 'critical' || worst === 'high' ? 'attention' : worst ? 'watch' : 'ok' };
}

// a call that got no answer: one TCP connect to FortiManager's HTTPS port says why (dropped, refused, no route, or the port answers
// but the API does not) - the message names what to check, instead of a bare "timeout"
const NET_ERR = /^(?:timeout|socket hang up)$|ETIMEDOUT|ECONNREFUSED|EHOSTUNREACH|ENETUNREACH|ECONNRESET|EAI_AGAIN|ENOTFOUND/i;
function tcpProbeDefault(host, port, ms = 5000) {
  return new Promise((ok) => { const sock = require('node:net').connect({ host, port }); let done = false;
    const end = (r) => { if (done) return; done = true; sock.destroy(); ok(r); };
    sock.setTimeout(ms, () => end('timeout')); sock.on('connect', () => end('open')); sock.on('error', (e) => end(e.code === 'ECONNREFUSED' ? 'refused' : /EHOSTUNREACH|ENETUNREACH/.test(e.code || '') ? 'unreachable' : /ENOTFOUND|EAI_AGAIN/.test(e.code || '') ? 'unresolved' : 'error:' + (e.code || e.message))); });
}
function netExplain(r, host, port) {
  const hp = host + ':' + port;
  if (r === 'timeout') return 'no answer from ' + hp + ' - the connection is dropped on the way or by FortiManager. Check: (1) a firewall policy allows the SIEM server to ' + host + ' TCP ' + port + '; (2) on FortiManager, the interface the SIEM reaches has HTTPS in its administrative access (System Settings → Network → the port → Administrative Access); (3) FortiManager\'s HTTPS port is ' + port + ' (System Settings → Admin → Admin Settings)';
  if (r === 'refused') return hp + ' refused the connection - FortiManager\'s HTTPS is on another port (System Settings → Admin → Admin Settings → HTTPS port: put it in the address as https://' + host + ':<port>), or HTTPS administrative access is off on that interface';
  if (r === 'unreachable') return 'no route from the SIEM server to ' + host + ' - check the server\'s default gateway and the routing to the FortiManager network';
  if (r === 'unresolved') return host + ' does not resolve from the SIEM server - use its IP address, or add it to DNS';
  if (r === 'open') return 'TCP ' + port + ' on ' + host + ' answers, but the JSON API did not reply in time - check the API admin: JSON API access Read (admin profile), its Trusted Hosts include the SIEM server, and that FortiManager is not overloaded; then Test again';
  return 'could not reach ' + hp + ' (' + r + ')';
}

// the connection check, layer by layer from the SIEM server: address → name → TCP → TLS certificate (against the pin) → key → API sign-in →
// ADOMs and FortiGates; it stops at the first layer that fails (the later ones are 'not tried') and the message names what to fix
async function resolveDefault(host) { const r = await require('node:dns').promises.lookup(host); return r.address; }
async function tlsPeekDefault(host, port) { const T = require('./tls-peek'); return T.describe(await T.peek(host, port), host, port); }
const fpNorm = (x) => String(x || '').toUpperCase().replace(/[^0-9A-F]/g, '');

function createFmg({ config, secrets, state, log, transport, directTransport, now, tcpProbe, tlsPeek, resolve, extraDevices } = {}) {
  const opts = { directTransport };
  // FortiGates read on the LAN by their management IP (FortiGate Administration sets this: name, model, FortiOS, connection) - they
  // take part in FIRMWARE plans only (planned here, done by a person, verified by the read); every other change type stays refused
  let extraFn = typeof extraDevices === 'function' ? extraDevices : null;
  function extras() { if (!extraFn) return []; try { return (extraFn() || []).filter((d) => d && NAME.test(String(d.name || ''))).map((d) => Object.assign({}, d, { via: 'lan', adom: 'lan' })); } catch (e) { (log || { warn() {} }).warn('fortigate: LAN FortiGates not read for the plans', { err: String(e.message).slice(0, 160) }); return []; } }
  function knownAll() { const k = new Map(devs.all((d) => !d.removed_at).map((d) => [d.name, d])); for (const d of extras()) if (!k.has(d.name)) k.set(d.name, d); return k; }
  const NOW = now || Date.now, L = log || { info() {}, warn() {}, error() {} };
  const C = () => (config && config.fortimanager) || {};
  const S = () => (secrets && secrets.fortimanager) || (config && config.secrets && config.secrets.fortimanager) || {};
  const devs = state.collection('fmg_devices'), chg = state.collection('fmg_changes');
  const st = { polls: 0, last_poll_at: null, last_error: '', devices: 0, calls: 0 };
  let seq = 1;

  async function why(e) {   // a network error explained; any other error as it is
    if (!NET_ERR.test(String(e && (e.code || '')) + ' ' + String(e && e.message || '')) && !NET_ERR.test(String(e && e.message || ''))) return e.message;
    let host, port; try { const u = new URL(baseUrl()); host = u.hostname; port = Number(u.port) || 443; } catch (x) { return e.message; /* no address: the message says so */ }
    let r = 'error'; try { r = await (tcpProbe || tcpProbeDefault)(host, port); } catch (x) { r = 'error:' + x.message; /* the probe itself failed: said below */ }
    return netExplain(r, host, port);
  }
  function baseUrl() { const b = String(C().base_url || '').replace(/\/+$/, ''); if (!/^https:\/\/[A-Za-z0-9.-]+(?::\d{2,5})?$/.test(b)) throw new FmgError(409, 'FortiManager address not set (https://<fortimanager>)'); return b; }
  async function rpc(method, url, extra, { write } = {}) {
    const key = write ? S().write_key : S().api_key;
    if (!key) throw new FmgError(409, write ? 'no FortiManager write key is stored - an administrator adds it in the Integration Hub' : 'no FortiManager API key is stored');
    const body = { id: seq++, method, params: [Object.assign({ url }, extra || {})] };
    st.calls++;
    let j;
    if (transport) j = await transport(body, { write: !!write, base: baseUrl() });
    else {
      const c = C(), r = await H.getRaw(baseUrl() + '/jsonrpc', { method: 'POST', body: JSON.stringify(body), timeoutMs: 30000,
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + key }, tls: { fingerprint256: c.tls_fingerprint || undefined, ca: c.ca_pem || undefined } });
      if (r.status === 401 || r.status === 403) throw new FmgError(502, 'FortiManager refused the API key (HTTP ' + r.status + ')');
      if (r.status !== 200 || !r.json) throw new FmgError(502, 'FortiManager answered HTTP ' + r.status);
      j = r.json;
    }
    const res = first(j && j.result) || {}, code = res.status ? Number(res.status.code) : 0;
    if (code === -11) throw new FmgError(502, 'FortiManager: no permission for ' + url + ' (the API admin profile)');
    if (code !== 0) throw new FmgError(502, 'FortiManager ' + url + ': ' + ((res.status && res.status.message) || 'error ' + code));
    return res.data;
  }
  // which policy package each device is in (/pm/pkg/adom/<adom>, scope members, folders walked); optional - a failure leaves it unknown
  async function packagesOf(adom) {
    const m = new Map();
    try {
      const walk = (L, path) => { for (const p of Array.isArray(L) ? L : []) { const nm = String(p.name || ''); if (!NAME.test(nm)) continue; const full = path ? path + '/' + nm : nm;
        if (Array.isArray(p.subobj) && String(p.type || '') === 'folder') walk(p.subobj, full); else for (const sm of p['scope member'] || []) if (sm && sm.name && !m.has(String(sm.name))) m.set(String(sm.name), full); } };
      walk(await rpc('get', `/pm/pkg/adom/${adom}`), '');
    } catch (e) { L.warn('fortimanager: policy packages not read', { adom, err: String(e.message).slice(0, 200) }); }
    return m;
  }
  async function adoms() {
    const want = Array.isArray(C().adoms) && C().adoms.length ? C().adoms : null;
    if (want) return want;
    const list = (await rpc('get', '/dvmdb/adom', { fields: ['name', 'state'] })) || [];
    return list.map((a) => String(a.name)).filter((n) => n && !SYSTEM_ADOMS.test(n));
  }
  async function proxy(resource, targets) {
    const out = new Map();
    for (let i = 0; i < targets.length; i += 25) {
      const part = targets.slice(i, i + 25);
      let data;
      try { data = await rpc('exec', '/sys/proxy/json', { data: { action: 'get', resource, target: part } }); }
      catch (e) { for (const t of part) out.set(t, { error: e.message }); continue; }
      for (const r of Array.isArray(data) ? data : []) {
        const t = String(r.target || ''), ok = r.status && Number(r.status.code) === 0;
        out.set(t, ok ? { response: r.response } : { error: (r.status && r.status.message) || 'no answer' });
      }
    }
    return out;
  }

  async function poll() {
    const at = new Date(NOW()).toISOString(), errors = [];
    try {
      const list = [], fmgOn = !!(C().base_url && S().api_key);
      for (const adom of fmgOn ? await adoms() : []) {
        if (!NAME.test(adom)) continue;
        const d = await rpc('get', `/dvmdb/adom/${adom}/device`, { fields: ['name', 'sn', 'ip', 'platform_str', 'os_ver', 'mr', 'patch', 'build', 'conn_status', 'conf_status', 'ha_mode', 'ha_slave', 'hostname', 'desc', 'latitude', 'longitude'] });
        const pk = await packagesOf(adom);
        for (const x of Array.isArray(d) ? d : []) { const nd = normDevice(x, adom); if (pk.has(nd.name)) nd.package = pk.get(nd.name); list.push(nd); }
      }
      // standalone FortiGates (not in FortiManager): read directly, each with its own key and pinned certificate
      const direct = await directPoll(errors);
      for (const x of direct) list.push(x.dev);
      const up = list.filter((d) => d.conn === 'up' && d.via !== 'direct'), tgt = (d) => (d.via === 'direct' ? 'direct/' + d.name : `adom/${d.adom}/device/${d.name}`);
      const [res, ips, sdw, lic, edv, ssl, tok, usr] = fmgOn ? await Promise.all([proxy(MON.res, up.map(tgt)), proxy(MON.ipsec, up.map(tgt)), proxy(MON.sdwan, up.map(tgt)), proxy(MON.lic, up.map(tgt)), C().endpoints === false ? new Map() : proxy(MON.dev, up.map(tgt)),
        C().sslvpn === false ? new Map() : proxy(MON.ssl, up.map(tgt)), C().sslvpn === false ? new Map() : proxy(MON.tok, up.map(tgt)), C().sslvpn === false ? new Map() : proxy(MON.usr, up.map(tgt))]) : [new Map(), new Map(), new Map(), new Map(), new Map(), new Map(), new Map(), new Map()];
      const fwDue = up.filter((d) => { const o = devs.get(d.id); return !(o && o.fw && NOW() - Date.parse(o.fw.at) < FW_EVERY); });
      const fwr = fmgOn && fwDue.length ? await proxy(MON.fw, fwDue.map(tgt)) : new Map();
      for (const x of direct) { const k = 'direct/' + x.dev.name; if (x.R.fw) fwr.set(k, x.R.fw); res.set(k, x.R.res); ips.set(k, x.R.ips); sdw.set(k, x.R.sdwan); lic.set(k, x.R.lic); edv.set(k, x.R.dev); ssl.set(k, x.R.ssl); tok.set(k, x.R.tok); usr.set(k, x.R.usr); }
      for (const d of list) {
        const prev = devs.get(d.id) || {}, t = tgt(d), hist = prev.history || { cpu: [], mem: [], sessions: [] };
        const rr = res.get(t), ir = ips.get(t), sr = sdw.get(t), lr = lic.get(t);
        const metrics = rr && rr.response ? normRes(rr.response) : null;
        const next = Object.assign({}, d, {
          metrics: metrics || (d.conn === 'up' ? prev.metrics || null : null),
          tunnels: ir && ir.response ? normIpsec(ir.response) : prev.tunnels || [],
          links: sr && sr.response ? normSdwan(sr.response) : prev.links || [],
          licences: lr && lr.response ? normLic(lr.response) : prev.licences || [],
          last_seen: metrics ? at : prev.last_seen || null, first_seen: prev.first_seen || at,
          read_errors: [rr, ir, sr, lr].filter((x) => x && x.error).map((x) => x.error).slice(0, 4) });
        const z = {}, baseline = {};
        for (const k of ['cpu', 'mem', 'sessions']) {
          const v = metrics ? metrics[k] : null;
          z[k] = robustZ(hist[k], v); baseline[k] = hist[k] && hist[k].length >= 24 ? median(hist[k]) : null;
          if (v != null) hist[k] = (hist[k] || []).concat(v).slice(-288);
        }
        next.history = hist; next.z = z; next.baseline = baseline;
        // SSL VPN and FortiToken: counts on the device, names in their own store (operators read them, audited - PDPL)
        const sR = ssl.get(t), tR = tok.get(t), uR = usr.get(t);
        if (sR && sR.response) {
          const pic = vpnPicture(normSsl(sR.response), tR && tR.response ? normTokens(tR.response) : [], uR && uR.response ? normUsers(uR.response) : [], NOW());
          next.sslvpn = Object.assign({ at, tokens_read: !!(tR && tR.response), users_read: !!(uR && uR.response) }, pic.counts);
          vpn.put(Object.assign({ id: d.id, device: d.name, site: d.site || d.adom || '', at }, pic.detail));
        } else if (prev.sslvpn) next.sslvpn = Object.assign({}, prev.sslvpn, { stale: true });
        const fR = fwr.get(t);
        if (fR && fR.response) next.fw = Object.assign({ at }, normFirmware(fR.response, d.firmware));
        else if (prev.fw) next.fw = Object.assign({}, prev.fw, { current: d.firmware || prev.fw.current, error: fR && fR.error ? String(fR.error).slice(0, 160) : prev.fw.error || null });
        devs.put(next);
        const er = edv.get(t); if (er && er.response) endpointsSeen(d, normEndpoints(er.response), at);
      }
      // a device FortiManager no longer manages is kept 7 days, marked removed, then dropped
      const seen = new Set(list.map((d) => d.id));
      for (const o of devs.all((x) => !seen.has(x.id))) { if (!o.removed_at) devs.patch(o.id, (c) => { c.removed_at = at; return c; }); else if (NOW() - Date.parse(o.removed_at) > 7 * 86400000) devs.remove(o.id); }
      st.devices = list.length;
      verifyFirmware();
    } catch (e) { const m = await why(e); errors.push(m); L.warn('fortimanager: poll failed', { err: e.message, why: m.slice(0, 120) }); }
    st.polls++; st.last_poll_at = at; st.last_error = errors.join(' · ');
    return status();
  }
  // endpoints: one record per MAC across the fleet, with where and as what it was seen (the NAC view reads these)
  const eps = state.collection('fmg_endpoints');
  const vpn = state.collection('fmg_sslvpn');   // SSL VPN sessions, users without MFA, token holders per FortiGate (personal data: operators)
  // the SSL VPN / FortiToken detail of every FortiGate - names and addresses, for operators (the route audits each read)
  function sslvpn() { const known = new Map(devs.all((d) => !d.removed_at).map((d) => [d.id, d])); return vpn.all((x) => known.has(x.id)).map((x) => Object.assign({}, x, { counts: (known.get(x.id) || {}).sslvpn || null })); }
  function endpointsSeen(d, list, at) {
    for (const e of list.slice(0, 5000)) {
      const cur = eps.get(e.mac) || { id: e.mac, mac: e.mac, first_seen: at, sightings: [], idents: [] };
      const ident = [e.os, e.host].join('|');
      if (!cur.idents.includes(ident)) cur.idents = cur.idents.concat(ident).slice(-6);
      cur.sightings = cur.sightings.filter((x) => x.fortigate !== d.name).concat({ fortigate: d.name, site: d.site || d.adom, at, iface: e.iface }).slice(-8);
      Object.assign(cur, { ip: e.ip, host: e.host, os: e.os, os_version: e.os_version, hw: e.hw, type: e.type, user: e.user, last_seen: at, fortigate: d.name, site: d.site || d.adom });
      eps.put(cur);
    }
  }
  // ---- standalone FortiGates: FortiOS REST API, https://<host>[:port]/api/v2/monitor/..., an API key per device (Bearer), the
  // device's own certificate pinned (SHA-256) - required, because a DDNS name can be re-pointed: without the pin nothing is sent
  const DHOST = /^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
  async function dget(d, p, first) {
    const key = ((S().direct || {})[d.name]) || '';
    if (opts.directTransport) return opts.directTransport(d, p, key);
    // the first call of a poll answers quickly or the FortiGate is not reachable: 8 s, then the poll moves on (a save that polls at once
    // stays inside the portal's 30 s instead of ending in "HTTP 504")
    const r = await H.getRaw(`https://${d.host}:${d.port || 443}${p}`, { timeoutMs: first ? 8000 : 20000, headers: { Authorization: 'Bearer ' + key }, tls: { fingerprint256: d.tls_fingerprint } });
    if (r.status === 401 || r.status === 403) throw new Error('the FortiGate refused the API key (HTTP ' + r.status + ')');
    if (r.status !== 200 || !r.json) throw new Error('HTTP ' + r.status);
    return r.json;
  }
  async function directPoll(errors) {
    const out = [];
    for (const d of (C().direct || []).filter((x) => x && x.enabled !== false)) {
      if (!DHOST.test(String(d.host || '')) || !d.tls_fingerprint || !((S().direct || {})[d.name])) { errors.push(d.name + ': host, certificate fingerprint and API key are all needed'); continue; }
      const dev = { id: 'direct:' + d.name, serial: '', name: d.name, adom: 'standalone', via: 'direct', host: d.host, hostname: '', model: '', ip: d.host, firmware: '', build: null, conn: 'down', conf: 'not managed', ha_mode: 'standalone', ha_members: [], site: d.site || '' };
      const R = {};
      try {
        const st = await dget(d, '/api/v2/monitor/system/status', true).catch((e) => { throw e && e.code === 'ETIMEDOUT' ? new Error('no answer from ' + d.host + ':' + (d.port || 443) + ' within 8 s - check the FortiGate\'s HTTPS admin port (with SSL VPN on 443 it is often 4443 / 8443 / 10443), admin access HTTPS on the interface the SIEM reaches, and the trusted hosts of the API admin') : e; }), r = st.results || {};
        Object.assign(dev, { serial: String(st.serial || ''), hostname: String(r.hostname || ''), model: String(r.model_name ? 'FortiGate-' + String(r.model_number || '').replace(/^FGT|^FG/, '') : r.model || '').replace(/-$/, ''), firmware: (String(st.version || '').match(/\d+\.\d+\.\d+/) || [''])[0], build: num(st.build), conn: 'up' });
        if (r.model_name && r.model_number) dev.model = r.model_name + '-' + r.model_number;
        try { const g = await dget(d, '/api/v2/cmdb/system/global'), gr = (g && g.results) || {}; dev.geo = gps(gr['gui-device-latitude'], gr['gui-device-longitude']); } catch (e) { dev.geo = null; /* the position is optional: the map places this FortiGate by its names instead */ }
        // every reading at once (the firmware offer only when due): a save that polls at once stays inside the portal's time limit
        const o = devs.get(dev.id), fwDue = !(o && o.fw && NOW() - Date.parse(o.fw.at) < FW_EVERY);
        // + the HA read (fgt-ha.js): members, sync, settings and the interface links - GETs only, each answer or error on its own
        const paths = [MON.res, MON.ipsec, MON.sdwan, MON.lic, MON.dev, C().sslvpn === false ? null : MON.ssl, C().sslvpn === false ? null : MON.tok, C().sslvpn === false ? null : MON.usr, fwDue ? MON.fw : null, FHA.PATHS.peer, FHA.PATHS.checksums, FHA.PATHS.config, FHA.PATHS.interfaces];
        const [a, b, c, e, f, g1, g2, g3, g4, h1, h2, h3, h4] = await Promise.all(paths.map((pp) => (pp ? dget(d, pp).then((x) => ({ response: x }), (er) => ({ error: er.message })) : Promise.resolve(undefined))));
        Object.assign(R, { res: a, ips: b, sdwan: c, lic: e, dev: C().endpoints === false ? undefined : f, ssl: g1, tok: g2, usr: g3, fw: g4 });
        const hr = (x) => (x && x.response ? { results: x.response.results } : { error: x ? x.error : 'no answer' });
        dev.ha = FHA.parseHa({ peer: hr(h1), checksums: hr(h2), config: hr(h3), interfaces: h4 && h4.response ? h4.response.results : [], self: { serial: dev.serial, hostname: dev.hostname, firmware: dev.firmware } }, NOW());
        if (dev.ha.enabled) { dev.ha_mode = dev.ha.mode; dev.ha_members = dev.ha.members.map((m) => ({ name: m.hostname || m.serial, serial: m.serial, role: m.role === 'primary' ? 'primary' : 'secondary', status: 'up' })); }
      } catch (e) { errors.push(d.name + ': ' + e.message); L.warn('fortigate (direct): poll failed', { device: d.name, err: e.message }); }
      out.push({ dev, R });
    }
    return out;
  }
  // AUDIT (read-only): each FortiGate's configuration for the Firewall & Security Device Audit (netops/fw-audit.js), a FIXED list of
  // FortiOS GET paths through FortiManager's proxy (or directly for a standalone FortiGate). Secrets are removed here, before
  // anything is kept: passwords, pre-shared keys, private keys, tokens and SNMP community strings never leave this function.
  // only: a list of section names to read (the crypto facts read global / sslvpn / phase1 / phase2 only); default every section
  async function readAudit(only) {
    const AP = Array.isArray(only) && only.length ? Object.fromEntries(Object.entries(AUDIT_PATHS).filter(([k]) => only.includes(k))) : AUDIT_PATHS;
    const up = devs.all().filter((d) => d.conn === 'up'), out = [];
    const fmgOn = !!(C().base_url && S().api_key), tgt = (d) => `adom/${d.adom}/device/${d.name}`;
    const viaFmg = fmgOn ? up.filter((d) => d.via !== 'direct' && NAME.test(String(d.adom || '')) && NAME.test(String(d.name || ''))) : [];
    const got = {};
    for (const [k, p] of Object.entries(AP)) got[k] = viaFmg.length ? await proxy(p, viaFmg.map(tgt)) : new Map();
    for (const d of viaFmg) { const r = { dev: d, sections: {}, unread: {} }; for (const k of Object.keys(AP)) { const x = got[k].get(tgt(d)); if (x && x.response && x.response.results !== undefined) r.sections[k] = scrubAudit(k, x.response.results); else r.unread[k] = (x && x.error) || 'no answer'; } out.push(r); }
    for (const d of up.filter((x) => x.via === 'direct')) {
      const cfg = (C().direct || []).find((x) => x && x.name === d.name), r = { dev: d, sections: {}, unread: {} };
      for (const [k, p] of Object.entries(AP)) { if (!cfg) { r.unread[k] = 'not configured'; continue; } try { const j = await dget(cfg, p); r.sections[k] = scrubAudit(k, j.results); } catch (e) { r.unread[k] = e.message; } }
      out.push(r);
    }
    return out;
  }
  function status() { const c = C(); return Object.assign({ enabled: !!c.enabled, configured: !!((c.base_url && S().api_key) || (c.direct || []).length), fortimanager: !!(c.base_url && S().api_key), standalone: (c.direct || []).length, write_enabled: !!(c.write_enabled && S().write_key) }, st); }

  function targets() {
    const t = {}; for (const s of C().firmware_targets || []) { const m = String(s).match(/^(.+?)=(\d+\.\d+\.\d+)$/); if (m) t[m[1].trim()] = m[2]; } return t;
  }
  function assessed() {
    const all = devs.all((d) => !d.removed_at), newest = {};
    for (const d of all) if (d.model && d.firmware && (!newest[d.model] || verCmp(d.firmware, newest[d.model]) > 0)) newest[d.model] = d.firmware;
    const T = targets(), n = NOW();
    return { all: all.map((d) => Object.assign({}, d, assess(d, { targets: T, newest, now: n }))), newest, T };
  }
  function slim(d) { const o = Object.assign({}, d); delete o.history; return o; }
  function fleet() {
    const { all, newest, T } = assessed(), by = (k) => all.filter((d) => d.health === k).length;
    const models = {};
    for (const d of all) { const m = models[d.model || 'unknown'] = models[d.model || 'unknown'] || { model: d.model || 'unknown', devices: 0, versions: {}, target: T[d.model] || null, newest: newest[d.model] || null, offered_branch: null, offered_latest: null, fw_read_at: null }; m.devices++; m.versions[d.firmware || '?'] = (m.versions[d.firmware || '?'] || 0) + 1;
      // what FortiGuard offers this model: the newest patch on a branch the fleet runs, and the newest overall
      if (d.fw) { if (d.fw.latest_branch && (!m.offered_branch || verCmp(d.fw.latest_branch, m.offered_branch) > 0)) m.offered_branch = d.fw.latest_branch; if (d.fw.latest && (!m.offered_latest || verCmp(d.fw.latest, m.offered_latest) > 0)) m.offered_latest = d.fw.latest; if (!m.fw_read_at || d.fw.at > m.fw_read_at) m.fw_read_at = d.fw.at; } }
    const links = []; for (const d of all) for (const l of d.links || []) links.push(Object.assign({ device: d.name, serial: d.serial, site: d.site }, l));
    const tunnels = { up: 0, down: 0 }; for (const d of all) for (const t of d.tunnels || []) tunnels[t.up ? 'up' : 'down']++;
    const findings = []; for (const d of all) for (const f of d.findings) findings.push(Object.assign({ device: d.name, serial: d.serial, adom: d.adom }, f));
    findings.sort((a, b) => SEV[b.severity] - SEV[a.severity]);
    return { status: status(), kpis: { devices: all.length, ok: by('ok'), watch: by('watch'), attention: by('attention'), down: by('down'), out_of_sync: all.filter((d) => d.conf === 'modified').length,
      firmware_behind: all.filter((d) => d.findings.some((f) => f.code === 'firmware')).length, tunnels, links_down: links.filter((l) => l.state === 'down').length, links_out_of_sla: links.filter((l) => l.state === 'up' && l.sla_ok === false).length,
      licences_due: all.filter((d) => d.findings.some((f) => f.code === 'licence')).length },
      devices: all.map(slim).sort((a, b) => ({ down: 0, attention: 1, watch: 2, ok: 3 }[a.health] - { down: 0, attention: 1, watch: 2, ok: 3 }[b.health]) || a.name.localeCompare(b.name)),
      models: Object.values(models).sort((a, b) => b.devices - a.devices), links, findings: findings.slice(0, 500), changes_open: chg.all((c) => ['proposed', 'approved', 'running'].includes(c.status)).length };
  }
  function device(id) { const d = assessed().all.find((x) => x.id === id || x.name === id); if (!d) throw new FmgError(404, 'device not found in the FortiManager poll'); return slim(d); }

  async function testConnection() {
    const steps = [];
    try { baseUrl(); } catch (e) { return { ok: false, steps: [{ ok: false, text: e.message }] }; }
    try { const v = await rpc('get', '/sys/status'); steps.push({ ok: true, text: 'signed in - FortiManager ' + ((v && (v.Version || v.version)) || '') + (v && v.Hostname ? ' (' + v.Hostname + ')' : '') }); }
    catch (e) { steps.push({ ok: false, text: await why(e) }); return { ok: false, steps }; }
    try { const a = await adoms(); steps.push({ ok: true, text: a.length + ' ADOM(s): ' + a.slice(0, 6).join(', ') }); let n = 0; for (const x of a.slice(0, 10)) { const d = await rpc('get', `/dvmdb/adom/${x}/device`, { fields: ['name'] }); n += Array.isArray(d) ? d.length : 0; } steps.push({ ok: n > 0, text: n + ' managed FortiGate(s) readable' + (n ? '' : ' - the admin profile may not see Device Manager') }); }
    catch (e) { steps.push({ ok: false, text: e.message }); }
    return { ok: steps.every((s) => s.ok), steps };
  }

  async function check() {
    const steps = [], t0 = NOW(); let stop = false, host, port;
    const step = async (key, label, fn) => { if (stop) { steps.push({ key, label, ok: null, text: 'not tried - an earlier step failed' }); return null; }
      const s0 = Date.now(); let r; try { r = await fn(); } catch (e) { r = { ok: false, text: String((e && e.message) || e).slice(0, 600) }; }
      steps.push({ key, label, ok: r.ok, text: r.text, ms: Date.now() - s0 }); if (!r.ok) stop = true; return r; };
    await step('address', 'FortiManager address', () => { const u = new URL(baseUrl()); host = u.hostname; port = Number(u.port) || 443; return { ok: true, text: host + ':' + port + ' - the SIEM calls https://' + host + (port !== 443 ? ':' + port : '') + '/jsonrpc' }; });
    await step('dns', 'Name resolves', async () => { if (require('node:net').isIP(host)) return { ok: true, text: 'an IP address - no DNS needed' };
      let ip; try { ip = await (resolve || resolveDefault)(host); } catch (e) { return { ok: false, text: netExplain('unresolved', host, port) }; } return { ok: true, text: host + ' → ' + ip }; });
    await step('tcp', 'HTTPS port answers', async () => { const r = await (tcpProbe || tcpProbeDefault)(host, port); return r === 'open' ? { ok: true, text: 'TCP ' + port + ' on ' + host + ' accepts the connection' } : { ok: false, text: netExplain(r, host, port) }; });
    await step('tls', 'Certificate', async () => { const c = await (tlsPeek || tlsPeekDefault)(host, port), pin = fpNorm(C().tls_fingerprint), fp = fpNorm(c.fingerprint256);
      const who = (c.subject || 'a certificate') + (c.self_signed ? ' (self-signed)' : c.issuer ? ' issued by ' + c.issuer : '') + (c.valid_to ? ', valid to ' + c.valid_to : '');
      if (pin && pin !== fp) return { ok: false, text: 'FortiManager presented ' + who + ', SHA-256 ' + c.fingerprint256 + ' - NOT the pinned certificate. The address may point at another device, or FortiManager\'s certificate was renewed: compare it with FortiManager (the padlock on its admin page) and, if it is FortiManager\'s, put it in Edit → Certificate fingerprint' };
      const expired = c.valid_to && Date.parse(c.valid_to) < NOW();
      return { ok: true, text: who + (pin ? ' - matches the pinned fingerprint' : ' - not pinned (recommended: Edit → Certificate fingerprint ' + c.fingerprint256 + ')') + (expired ? ' - EXPIRED: renew it on FortiManager' : '') }; });
    await step('key', 'Read API key', () => (S().api_key ? { ok: true, text: 'stored, sealed on the SIEM' } : { ok: false, text: 'no read API key is stored - press Edit and paste the REST API admin\'s key' }));
    let t = null;
    await step('api', 'API sign-in', async () => { t = await testConnection(); const a = t.steps[0] || { ok: false, text: 'no answer' }; return { ok: a.ok, text: a.text }; });
    await step('fleet', 'ADOMs and FortiGates', () => { const r = (t && t.steps.slice(1)) || []; return { ok: r.length > 0 && r.every((x) => x.ok), text: r.map((x) => x.text).join(' · ') || 'not read' }; });
    const res = { ok: steps.every((x) => x.ok), at: new Date(t0).toISOString(), steps };
    const bad = steps.find((x) => x.ok === false);
    st.last_check = { ok: res.ok, at: res.at, failed: bad ? bad.key : null, steps };
    if (bad) L.warn('fortimanager: connection check stopped', { step: bad.key, host });
    return res;
  }

  /* ---------- four-eyes changes ---------- */
  function nextId() { let max = 0; for (const c of chg.all()) { const n = Number(String(c.id).slice(5)); if (n > max) max = n; } return 'FGCH-' + String(max + 1).padStart(6, '0'); }
  function must(id) { const c = chg.get(id); if (!c) throw new FmgError(404, 'change not found'); return c; }
  function propose(p, by) {
    if (!TYPES[p.type]) throw bad('type: one of ' + Object.keys(TYPES).join(', '));
    const known = knownAll();
    const names = [...new Set(p.devices || [])];
    if (!names.length || names.length > 100) throw bad('devices: name 1 - 100 FortiGates');
    const miss = names.filter((n) => !NAME.test(n) || !known.has(n)); if (miss.length) throw bad('devices: not a FortiGate the platform reads (FortiManager, standalone or on the LAN - from the last read): ' + miss.slice(0, 5).join(', '));
    const lanN = names.filter((n) => known.get(n).via === 'lan');
    if (lanN.length && p.type !== 'firmware-upgrade') throw bad('devices: ' + lanN.slice(0, 5).join(', ') + ' are read on the LAN by their management IP - only a firmware plan is planned here; rule and object changes are Policy & Objects plans (FortiGate Administration → the FortiGate → Policy & Objects)');
    const adomSet = [...new Set(names.map((n) => known.get(n).adom))];
    const plan = { id: nextId(), type: p.type, title: TYPES[p.type], devices: names, adom: adomSet.length === 1 ? adomSet[0] : null, reason: String(p.reason || '').slice(0, 600),
      status: 'proposed', proposed_by: by, requested_by: p.requested_by ? String(p.requested_by).slice(0, 120) : null, proposed_at: new Date(NOW()).toISOString(), history: [{ at: new Date(NOW()).toISOString(), by, what: 'proposed' }], executed_here: EXECUTED.has(p.type) };
    if (!plan.reason || plan.reason.length < 10) throw bad('reason: say why, in at least 10 characters');
    const stand = names.filter((n) => known.get(n).via === 'direct');
    if (stand.length && p.type === 'access-list' && stand.length !== names.length) throw bad('devices: standalone FortiGates and FortiManager devices are changed separately - one change for each');
    if (stand.length && p.type !== 'firmware-upgrade' && p.type !== 'access-list') throw bad('devices: ' + stand.slice(0, 5).join(', ') + ' are standalone FortiGates (not in FortiManager) - plan that change on the device itself');
    if (p.type === 'install-package') {
      if (!p.package || !NAME.test(p.package)) throw bad('package: the policy package name as FortiManager shows it');
      if (!plan.adom) throw bad('devices: an install covers devices of one ADOM');
      plan.package = p.package;
    }
    if (p.type === 'policy-edit') {
      if (names.length !== 1) throw bad('devices: a rule fix is for one FortiGate');
      const d = known.get(names[0]), op = POLICY_OPS[p.op], pid = Number(p.policyid);
      if (!op) throw bad('op: one of ' + Object.keys(POLICY_OPS).join(', '));
      if (!Number.isInteger(pid) || pid < 1 || pid > 1000000) throw bad('policyid: the rule id (a whole number)');
      const pkg = p.package || d.package; if (!pkg || !/^[A-Za-z0-9][A-Za-z0-9 ._()/-]{0,126}$/.test(pkg) || pkg.split('/').some((x) => !NAME.test(x))) throw bad('package: the device\'s policy package (not read from FortiManager yet - give its name)');
      Object.assign(plan, { package: pkg, policyid: pid, op: p.op, title: op.title + ' ' + pid + ' on ' + d.name });
    }
    if (p.type === 'access-list') {
      const L = (C().access_lists || []).find((x) => x.id === p.list);
      if (!L) throw bad('list: not one of the lists an administrator named (' + ((C().access_lists || []).map((x) => x.id).join(', ') || 'none yet') + ')');
      if (!['add', 'remove'].includes(p.op)) throw bad('op: add or remove');
      if (!plan.adom || plan.adom !== L.adom) throw bad('devices: FortiGates of ADOM ' + L.adom + ' (the list is in that ADOM), to install the change on');
      const v = listValue(L.kind, p.value); if (v.error) throw bad(v.error);
      let action = null; if (L.kind === 'url') { action = p.action || L.default_action || 'block'; if (!URL_ACTIONS.includes(action)) throw bad('action: ' + URL_ACTIONS.join(', ')); }
      const direct = names.every((n) => known.get(n).via === 'direct');
      const pkgs = [...new Set(names.map((n) => known.get(n).package).filter(Boolean))], pkg = direct ? null : p.package || (pkgs.length === 1 ? pkgs[0] : null);
      if (direct && !names.every((n) => (S().direct_write || {})[n])) throw bad('devices: ' + names.filter((n) => !(S().direct_write || {})[n]).join(', ') + ' has no write key - an administrator adds one on the FortiGate (Integration Hub → FortiGate → Edit)');
      if (!direct && (!pkg || pkg.split('/').some((x) => !NAME.test(x)))) throw bad('package: the policy package to install after the change (the devices use ' + (pkgs.join(', ') || 'unknown packages') + ')');
      Object.assign(plan, { list: L.id, list_kind: L.kind, list_label: L.label || L.target, op: p.op, value: v.value, action, package: pkg, direct,
        title: (p.op === 'add' ? 'Add ' : 'Remove ') + v.value + (action ? ' (' + action + ')' : '') + (p.op === 'add' ? ' to ' : ' from ') + (L.label || L.target) });
    }
    if (p.type === 'firmware-upgrade') {
      if (!VER.test(String(p.version || ''))) throw bad('version: FortiOS version such as 7.2.10');
      const models = [...new Set(names.map((n) => known.get(n).model))]; if (models.length > 1) throw bad('devices: one model per upgrade plan (' + models.join(', ') + ')');
      plan.version = p.version; plan.model = models[0];
      plan.from = [...new Set(names.map((n) => known.get(n).firmware))];
      if (plan.from.every((v) => v && verCmp(v, p.version) >= 0)) throw bad('version: every device already runs ' + p.version + ' or newer');
      // a FortiOS upgrade reboots the firewall: it is planned inside a maintenance window, with how to go back
      if (!p.window) throw bad('window: the maintenance window (YYYY-MM-DDTHH:MM) - the upgrade reboots the FortiGate');
      plan.rollback = String(p.rollback || '').trim().slice(0, 400) || 'Keep the configuration backup taken before the upgrade; to go back, load the previous FortiOS image (System → Firmware → upload) and restore that backup.';
      plan.path_note = plan.from.map((v) => upgradePath(v, p.version)).find(Boolean) || null;
      const off = names.map((n) => known.get(n).fw).filter((x) => x && x.offered);
      plan.offered = off.length ? off.some((x) => [x.latest, x.latest_branch].concat(x.newer || []).includes(p.version)) : null;
    }
    if (p.window && !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(p.window)) throw bad('window: YYYY-MM-DDTHH:MM');
    plan.window = p.window || null;
    return chg.put(plan);
  }
  function decide(id, decision, by, comment) {
    const c = must(id);
    if (c.status !== 'proposed') throw new FmgError(409, 'only a proposed change is decided (this one is ' + c.status + ')');
    if (!['approved', 'rejected'].includes(decision)) throw bad('decision: approved or rejected');
    if (String(by).toLowerCase() === String(c.proposed_by).toLowerCase()) throw new FmgError(403, 'four-eyes: the person who proposed a change does not approve it');
    if (c.requested_by && String(by).toLowerCase() === String(c.requested_by).toLowerCase()) throw new FmgError(403, 'four-eyes: this was proposed by the AI at your request - another person approves it');
    if (decision === 'rejected' && !(comment && String(comment).trim().length >= 5)) throw bad('comment: say why it is rejected');
    return chg.patch(id, (x) => { x.status = decision; x.decided_by = by; x.decided_at = new Date(NOW()).toISOString(); x.comment = String(comment || '').slice(0, 400); x.history.push({ at: x.decided_at, by, what: decision }); return x; });
  }
  async function run(id, by) {
    const c = must(id);
    if (c.status !== 'approved') throw new FmgError(409, 'a change runs only once approved (this one is ' + c.status + ')');
    if (!c.executed_here) throw new FmgError(409, c.title + ' is carried out in FortiManager by a person - mark it done when it is');
    if (c.type === 'access-list' && c.direct) { chg.patch(id, (x) => { x.status = 'running'; x.run_by = by; x.run_at = new Date(NOW()).toISOString(); x.history.push({ at: x.run_at, by, what: 'run' }); return x; }); return runAccessDirect(c, by); }
    if (!(C().write_enabled && S().write_key)) throw new FmgError(409, 'running changes is switched off - an administrator stores a FortiManager write key and switches it on');
    const known = new Map(devs.all((d) => !d.removed_at).map((d) => [d.name, d]));
    const miss = c.devices.filter((n) => !known.has(n) || known.get(n).adom !== c.adom); if (miss.length) throw new FmgError(409, 'no longer managed in ADOM ' + c.adom + ': ' + miss.join(', '));
    chg.patch(id, (x) => { x.status = 'running'; x.run_by = by; x.run_at = new Date(NOW()).toISOString(); x.history.push({ at: x.run_at, by, what: 'run' }); return x; });
    if (c.type === 'policy-edit') return runPolicyEdit(c, by);
    if (c.type === 'access-list') { const w = await runAccess(c, by); if (w.status !== 'running') return w; }
    try {
      const data = await rpc('exec', '/securityconsole/install/package', { data: { adom: c.adom, pkg: c.package, scope: c.devices.map((n) => ({ name: n, vdom: 'root' })), flags: ['none'] } }, { write: true });
      const task = data && (data.task != null ? data.task : data.taskid);
      return chg.patch(id, (x) => { x.task = task != null ? Number(task) : null; x.history.push({ at: new Date(NOW()).toISOString(), by, what: 'FortiManager task ' + (task != null ? task : '?') + ' started' }); return x; });
    } catch (e) {
      return chg.patch(id, (x) => { x.status = 'failed'; x.error = e.message; x.history.push({ at: new Date(NOW()).toISOString(), by, what: 'failed: ' + e.message }); return x; });
    }
  }
  async function runPolicyEdit(c, by) {
    const op = POLICY_OPS[c.op], url = `/pm/config/adom/${c.adom}/pkg/${c.package}/firewall/policy/${Number(c.policyid)}`, at = () => new Date(NOW()).toISOString();
    const val = (r) => String(r && r[op.field] != null ? r[op.field] : '').toLowerCase();
    const end = (status, what, extra) => chg.patch(c.id, (x) => Object.assign(x, extra || {}, { status, done_at: at(), history: x.history.concat([{ at: at(), by, what }]) }));
    let before;
    try { before = await rpc('get', url, { fields: ['policyid', 'name', op.field], option: ['no loadsub'], verbose: 1 }); }
    catch (e) { return end('failed', 'rule ' + c.policyid + ' not read: ' + e.message, { error: e.message }); }
    if (!before || Number(before.policyid) !== Number(c.policyid)) return end('failed', 'rule ' + c.policyid + ' is not in package ' + c.package, { error: 'rule not found' });
    const prev = val(before);
    if (prev === op.value) return end('done', 'nothing to change: rule ' + c.policyid + ' already has ' + op.field + ' ' + op.value, { previous: prev });
    try {
      await rpc('update', url, { data: { [op.field]: op.value } }, { write: true });
      const after = await rpc('get', url, { fields: ['policyid', op.field], verbose: 1 });
      if (val(after) !== op.value) {
        await rpc('update', url, { data: { [op.field]: prev } }, { write: true }).catch((e) => { L.error('fortimanager: rule fix not put back', { id: c.id, err: e.message }); });
        return end('failed', 'the read-back did not show ' + op.field + ' ' + op.value + ' - put back to ' + prev, { error: 'verification failed', previous: prev, rolled_back: true });
      }
      return end('done', op.field + ' ' + prev + ' → ' + op.value + ' in package ' + c.package + ' - install the package to send it to the FortiGate', { previous: prev, needs_install: true });
    } catch (e) { return end('failed', 'FortiManager refused: ' + e.message, { error: e.message, previous: prev }); }
  }
  // one entry of a named list: read, write with the WRITE key, read back (put back as it was when it does not show), then the install
  async function runAccess(c, by) {
    const LS = (C().access_lists || []).find((x) => x.id === c.list), at = () => new Date(NOW()).toISOString();
    const end = (status, what, extra) => chg.patch(c.id, (x) => Object.assign(x, extra || {}, { status, done_at: at(), history: x.history.concat([{ at: at(), by, what }]) }));
    const note = (what, extra) => chg.patch(c.id, (x) => Object.assign(x, extra || {}, { history: x.history.concat([{ at: at(), by, what }]) }));
    if (!LS || LS.adom !== c.adom || LS.kind !== c.list_kind) return end('failed', 'the list ' + c.list + ' is no longer configured as it was approved', { error: 'list changed' });
    const v = listValue(LS.kind, c.value); if (v.error) return end('failed', v.error, { error: v.error });
    const base = `/pm/config/adom/${c.adom}/obj`;
    try {
      if (LS.kind === 'url') {
        const path = `${base}/webfilter/urlfilter/${Number(LS.target)}/entries`;
        const has = async () => ((await rpc('get', path, { fields: ['id', 'url', 'action'] })) || []).filter((e) => String(e.url || '').toLowerCase() === v.value.toLowerCase());
        const before = await has();
        if (c.op === 'add') {
          if (before.some((e) => String(e.action) === c.action)) return note(v.value + ' is already in ' + (LS.label || LS.target) + ' as ' + c.action + ' - nothing to write');
          if (before.length) return end('failed', v.value + ' is already in the list as ' + before.map((e) => e.action).join('/') + ' - remove that entry first', { error: 'already listed with another action' });
          await rpc('add', path, { data: { url: v.value, type: v.type, action: c.action, status: 'enable' } }, { write: true });
          const after = await has(); if (!after.some((e) => String(e.action) === c.action)) { for (const e of after) await rpc('delete', path + '/' + Number(e.id), {}, { write: true }).catch((x) => L.error('fortimanager: url entry not put back', { id: c.id, err: x.message })); return end('failed', 'the read-back did not show ' + v.value + ' - removed again', { error: 'verification failed', rolled_back: true }); }
        } else {
          if (!before.length) return note(v.value + ' is not in ' + (LS.label || LS.target) + ' - nothing to remove');
          for (const e of before) await rpc('delete', path + '/' + Number(e.id), {}, { write: true });
          if ((await has()).length) return end('failed', 'the read-back still shows ' + v.value, { error: 'verification failed' });
        }
      } else if (LS.kind === 'address') {
        const gp = `${base}/firewall/addrgrp/${LS.target}`, nm = addrName(v.value);
        const members = async () => { const g = await rpc('get', gp, { fields: ['name', 'member'] }); return [].concat((g && g.member) || []).map(String); };
        const prev = await members();
        if (c.op === 'add') {
          if (prev.includes(nm)) return note(v.value + ' is already in ' + LS.target + ' - nothing to write');
          let exists = true; try { await rpc('get', `${base}/firewall/address/${nm}`, { fields: ['name'] }); } catch (e) { exists = false; }
          if (!exists) await rpc('add', `${base}/firewall/address`, { data: v.fqdn ? { name: nm, type: 'fqdn', fqdn: v.fqdn, comment: 'added by ' + c.id } : { name: nm, type: 'ipmask', subnet: [v.ip, v.mask], comment: 'added by ' + c.id } }, { write: true });
          await rpc('update', gp, { data: { member: prev.concat([nm]) } }, { write: true });
        } else {
          if (!prev.includes(nm)) return note(v.value + ' is not in ' + LS.target + ' - nothing to remove');
          if (prev.length === 1) return end('failed', LS.target + ' would be empty - FortiOS does not allow an empty group; remove the rule or add another entry first', { error: 'group would be empty' });
          await rpc('update', gp, { data: { member: prev.filter((m) => m !== nm) } }, { write: true });
        }
        const now = await members();
        if (now.includes(nm) !== (c.op === 'add')) { await rpc('update', gp, { data: { member: prev } }, { write: true }).catch((x) => L.error('fortimanager: group not put back', { id: c.id, err: x.message })); return end('failed', 'the read-back of ' + LS.target + ' did not show the change - put back as it was', { error: 'verification failed', rolled_back: true }); }
      } else {
        const gp = `${base}/user/group/${LS.target}`, low = (x) => String(x || '').toLowerCase();
        const matches = async () => { const g = await rpc('get', gp, { fields: ['name', 'match'] }); return [].concat((g && g.match) || []); };
        const prev = await matches(), mine = (m) => low(m['group-name']) === low(v.value) && (!LS.ldap_server || low(m['server-name']) === low(LS.ldap_server));
        if (c.op === 'add') {
          if (prev.some(mine)) return note(v.value + ' is already in ' + LS.target + ' - nothing to write');
          const next = prev.concat([{ id: prev.reduce((n, m) => Math.max(n, Number(m.id) || 0), 0) + 1, 'server-name': LS.ldap_server, 'group-name': v.value }]);
          await rpc('update', gp, { data: { match: next } }, { write: true });
        } else {
          if (!prev.some(mine)) return note(v.value + ' is not in ' + LS.target + ' - nothing to remove');
          await rpc('update', gp, { data: { match: prev.filter((m) => !mine(m)) } }, { write: true });
        }
        const now = await matches();
        if (now.some(mine) !== (c.op === 'add')) { await rpc('update', gp, { data: { match: prev } }, { write: true }).catch((x) => L.error('fortimanager: user group not put back', { id: c.id, err: x.message })); return end('failed', 'the read-back of ' + LS.target + ' did not show the change - put back as it was', { error: 'verification failed', rolled_back: true }); }
      }
    } catch (e) { return end('failed', 'FortiManager refused: ' + e.message, { error: e.message }); }
    return note('written and read back in FortiManager - installing package ' + c.package + ' on ' + c.devices.join(', '), { written: true });
  }
  // ---- standalone FortiGates: the entry written on each through FortiOS REST (cmdb), that device's WRITE key, its pinned certificate
  async function dreq(d, method, p, b) {
    const key = ((S().direct_write || {})[d.name]) || '';
    if (!key) throw new FmgError(409, 'no write key for ' + d.name);
    if (opts.directTransport) return opts.directTransport(d, p, key, { method, body: b, write: true });
    const r = await H.getRaw(`https://${d.host}:${d.port || 443}${p}`, { method, timeoutMs: 20000, body: b == null ? undefined : JSON.stringify(b), headers: Object.assign({ Authorization: 'Bearer ' + key }, b == null ? {} : { 'Content-Type': 'application/json' }), tls: { fingerprint256: d.tls_fingerprint } });
    if (r.status === 401 || r.status === 403) throw new FmgError(502, d.name + ' refused the write key (HTTP ' + r.status + ') - a REST API admin with read-write Firewall / Security Profiles / User access, trusted host the SIEM');
    if (r.status === 404 && method === 'GET') return null;
    if (r.status >= 300) throw new FmgError(502, d.name + ' answered HTTP ' + r.status + ' for ' + method + ' ' + p.split('?')[0] + ((r.json && r.json.cli_error) ? ': ' + String(r.json.cli_error).slice(0, 160) : ''));
    return r.json || {};
  }
  const res0 = (j) => (j && Array.isArray(j.results) ? j.results[0] : j && j.results) || null;
  async function directOne(c, LS, v, d) {
    const E = encodeURIComponent, low = (x) => String(x || '').toLowerCase();
    if (LS.kind === 'url') {
      const base = '/api/v2/cmdb/webfilter/urlfilter/' + Number(LS.target);
      const has = async () => ((res0(await dreq(d, 'GET', base)) || {}).entries || []).filter((e) => low(e.url) === low(v.value));
      const before = await has();
      if (c.op === 'add') {
        if (before.some((e) => e.action === c.action)) return 'already there';
        if (before.length) throw new FmgError(409, 'listed as ' + before.map((e) => e.action).join('/') + ' - remove that entry first');
        await dreq(d, 'POST', base + '/entries', { url: v.value, type: v.type, action: c.action, status: 'enable' });
        const after = await has(); if (!after.some((e) => e.action === c.action)) { for (const e of after) await dreq(d, 'DELETE', base + '/entries/' + Number(e.id)).catch((x) => L.error('fortigate (direct): url entry not put back', { id: c.id, device: d.name, err: x.message })); throw new FmgError(502, 'the read-back did not show it - removed again'); }
      } else {
        if (!before.length) return 'not there';
        for (const e of before) await dreq(d, 'DELETE', base + '/entries/' + Number(e.id));
        if ((await has()).length) throw new FmgError(502, 'the read-back still shows it');
      }
    } else if (LS.kind === 'address') {
      const gp = '/api/v2/cmdb/firewall/addrgrp/' + E(LS.target), nm = addrName(v.value);
      const members = async () => { const g = res0(await dreq(d, 'GET', gp)); if (!g) throw new FmgError(409, 'address group ' + LS.target + ' is not on ' + d.name); return (g.member || []).map((m) => String(m.name)); };
      const prev = await members();
      if (c.op === 'add') {
        if (prev.includes(nm)) return 'already there';
        if (!res0(await dreq(d, 'GET', '/api/v2/cmdb/firewall/address/' + E(nm)))) await dreq(d, 'POST', '/api/v2/cmdb/firewall/address', v.fqdn ? { name: nm, type: 'fqdn', fqdn: v.fqdn, comment: 'added by ' + c.id } : { name: nm, type: 'ipmask', subnet: v.ip + ' ' + v.mask, comment: 'added by ' + c.id });
        await dreq(d, 'POST', gp + '/member', { name: nm });
      } else {
        if (!prev.includes(nm)) return 'not there';
        if (prev.length === 1) throw new FmgError(409, LS.target + ' would be empty - FortiOS does not allow an empty group');
        await dreq(d, 'DELETE', gp + '/member/' + E(nm));
      }
      const now = await members();
      if (now.includes(nm) !== (c.op === 'add')) { if (c.op === 'add') await dreq(d, 'DELETE', gp + '/member/' + E(nm)).catch((x) => L.error('fortigate (direct): member not put back', { id: c.id, device: d.name, err: x.message })); else await dreq(d, 'POST', gp + '/member', { name: nm }).catch((x) => L.error('fortigate (direct): member not put back', { id: c.id, device: d.name, err: x.message })); throw new FmgError(502, 'the read-back did not show the change - put back as it was'); }
    } else {
      const gp = '/api/v2/cmdb/user/group/' + E(LS.target);
      const matches = async () => { const g = res0(await dreq(d, 'GET', gp)); if (!g) throw new FmgError(409, 'user group ' + LS.target + ' is not on ' + d.name); return g.match || []; };
      const mine = (m) => low(m['group-name']) === low(v.value) && (!LS.ldap_server || low(m['server-name']) === low(LS.ldap_server));
      const prev = await matches();
      if (c.op === 'add') { if (prev.some(mine)) return 'already there'; await dreq(d, 'POST', gp + '/match', { id: prev.reduce((n, m) => Math.max(n, Number(m.id) || 0), 0) + 1, 'server-name': LS.ldap_server, 'group-name': v.value }); }
      else { if (!prev.some(mine)) return 'not there'; for (const m of prev.filter(mine)) await dreq(d, 'DELETE', gp + '/match/' + Number(m.id)); }
      const now = await matches();
      if (now.some(mine) !== (c.op === 'add')) throw new FmgError(502, 'the read-back of ' + LS.target + ' did not show the change');
    }
    return 'done';
  }
  async function runAccessDirect(c, by) {
    const LS = (C().access_lists || []).find((x) => x.id === c.list), at = () => new Date(NOW()).toISOString();
    const end = (status, what, extra) => chg.patch(c.id, (x) => Object.assign(x, extra || {}, { status, done_at: at(), history: x.history.concat([{ at: at(), by, what }]) }));
    if (!LS || LS.adom !== 'standalone' || LS.kind !== c.list_kind) return end('failed', 'the list ' + c.list + ' is no longer configured as it was approved', { error: 'list changed' });
    const v = listValue(LS.kind, c.value); if (v.error) return end('failed', v.error, { error: v.error });
    const per = [];
    for (const n of c.devices) {
      const d = (C().direct || []).find((x) => x && x.name === n && x.enabled !== false);
      if (!d) { per.push({ device: n, ok: false, what: 'no longer a standalone FortiGate here' }); continue; }
      try { const w = await directOne(c, LS, v, d); per.push({ device: n, ok: true, what: w }); }
      catch (e) { per.push({ device: n, ok: false, what: e.message }); L.warn('fortigate (direct): access change failed', { id: c.id, device: n, err: e.message }); }
    }
    const bad = per.filter((x) => !x.ok);
    return end(bad.length ? 'failed' : 'done', per.map((x) => x.device + ': ' + x.what).join(' · '), { devices_result: per, error: bad.length ? bad.length + ' of ' + per.length + ' FortiGate(s) failed' : undefined });
  }
  async function refreshTask(id) {
    const c = must(id); if (c.status !== 'running' || c.task == null) return c;
    const t = await rpc('get', '/task/task/' + Number(c.task));
    const pct = num(t && t.percent), errs = num(t && t.num_err) || 0, done = pct === 100 || (t && /done|finish/i.test(String(t.state)));
    return chg.patch(id, (x) => { x.task_percent = pct; if (done) { x.status = errs ? 'failed' : 'done'; x.done_at = new Date(NOW()).toISOString(); x.history.push({ at: x.done_at, by: 'FortiManager', what: errs ? errs + ' device(s) failed in task ' + x.task : 'installed on every device' }); } return x; });
  }
  function markDone(id, by, note) {
    const c = must(id);
    if (c.status !== 'approved') throw new FmgError(409, 'only an approved change is marked done (this one is ' + c.status + ')');
    if (c.executed_here) throw new FmgError(409, 'this change is run from here - press Run');
    if (c.type === 'firmware-upgrade') {
      // the upgrade is done when the poll reads the new FortiOS on every named FortiGate - not when someone says so
      chg.patch(id, (x) => { x.status = 'verifying'; x.done_by = by; x.marked_at = new Date(NOW()).toISOString(); x.note = String(note || '').slice(0, 400); x.history.push({ at: x.marked_at, by, what: 'upgraded by a person - waiting for the poll to read FortiOS ' + x.version }); return x; });
      verifyFirmware();
      return chg.get(id);
    }
    return chg.patch(id, (x) => { x.status = 'done'; x.done_by = by; x.done_at = new Date(NOW()).toISOString(); x.note = String(note || '').slice(0, 400); x.history.push({ at: x.done_at, by, what: 'done in FortiManager' }); return x; });
  }
  // firmware plans waiting for the poll: every named FortiGate on the planned FortiOS (or newer) and reachable → done;
  // 48 h after it was marked without that → failed, naming the FortiGates still behind
  function verifyFirmware() {
    const known = knownAll(), out = [];
    for (const c of chg.all((x) => x.type === 'firmware-upgrade' && x.status === 'verifying')) {
      const left = c.devices.filter((n) => { const d = known.get(n); return !d || d.conn !== 'up' || !d.firmware || verCmp(d.firmware, c.version) < 0; });
      const at = new Date(NOW()).toISOString(), got = c.devices.map((n) => n + ' ' + ((known.get(n) || {}).firmware || '?'));
      if (!left.length) out.push(chg.patch(c.id, (x) => Object.assign(x, { status: 'done', done_at: at, verified: got, history: x.history.concat([{ at, by: 'poll', what: 'verified: ' + got.join(', ') }]) })));
      else if (NOW() - Date.parse(c.marked_at) > VERIFY_MS) out.push(chg.patch(c.id, (x) => Object.assign(x, { status: 'failed', done_at: at, error: 'not on FortiOS ' + c.version + ' 48 h after the upgrade: ' + left.join(', '), history: x.history.concat([{ at, by: 'poll', what: 'not verified: ' + left.map((n) => n + ' ' + ((known.get(n) || {}).firmware || 'not reachable')).join(', ') }]) })));
      else if (JSON.stringify(c.pending || []) !== JSON.stringify(left)) chg.patch(c.id, (x) => Object.assign(x, { pending: left }));
    }
    for (const c of out) L[c.status === 'failed' ? 'warn' : 'info']('fortigate: firmware plan ' + c.status, { id: c.id, version: c.version, devices: c.devices.length });
    return out;
  }
  const changes = () => chg.all().sort((a, b) => String(b.id).localeCompare(String(a.id)));
  // ---- for FortiGate Administration's Policy & Objects (fgt-manage.js): narrow, allow-listed access - never the raw clients.
  // read one FortiOS cmdb / monitor path of a FortiGate: through FortiManager's proxy (the device's live configuration), or a
  // standalone FortiGate with its READ key
  const FOS_READ = /^\/api\/v2\/(cmdb|monitor)\/[a-z0-9._\/-]+(\?[A-Za-z0-9=&_.-]*)?$/;
  async function deviceGet(name, resource) {
    if (!FOS_READ.test(String(resource))) throw new FmgError(400, 'not an allowed FortiOS read path');
    const d = devs.all((x) => !x.removed_at).find((x) => x.name === name); if (!d) throw new FmgError(404, 'FortiGate ' + name + ' is not in the FortiManager / standalone list');
    if (d.via === 'direct') { const cfg = (C().direct || []).find((x) => x && x.name === name); if (!cfg) throw new FmgError(409, 'standalone FortiGate ' + name + ' is not configured'); return dget(cfg, resource); }
    if (!NAME.test(String(d.adom || '')) || !NAME.test(String(d.name || ''))) throw new FmgError(409, 'FortiGate name or ADOM not usable');
    const t = `adom/${d.adom}/device/${d.name}`, r = (await proxy(resource, [t])).get(t);
    if (!r || r.error) throw new FmgError(502, 'FortiManager proxy to ' + name + ': ' + ((r && r.error) || 'no answer')); return r.response;
  }
  // write on a STANDALONE FortiGate through FortiOS REST with that device's WRITE key - firewall objects and policies, and the SD-WAN
  // service rules / health-check SLA targets / member cost-priority (SD-WAN steering plans, fgt-sdwan.js) only
  const FOS_WRITE = /^\/api\/v2\/cmdb\/(firewall(\.service)?\/(address|addrgrp|custom|group|policy)|system\/(sdwan|virtual-wan-link)\/(service|health-check|members))(\/[^?#]*)?(\?[A-Za-z0-9=&_.%-]*)?$/;
  async function directWrite(name, method, p, b) {
    if (!['GET', 'POST', 'PUT', 'DELETE'].includes(method) || !FOS_WRITE.test(String(p))) throw new FmgError(400, 'not an allowed FortiOS write');
    const cfg = (C().direct || []).find((x) => x && x.name === name); if (!cfg) throw new FmgError(404, 'standalone FortiGate ' + name + ' not found');
    return dreq(cfg, method, p, b);
  }
  // FortiManager: ADOM firewall objects and policy-package policies only; a write uses the WRITE key and needs writes switched on
  // ... and a FortiGate's SD-WAN service rules / health checks / members in its device database (SD-WAN steering, then installed)
  const FMG_W = /^\/pm\/config\/(adom\/[A-Za-z0-9_-]{1,64}\/(obj\/firewall\/(address|addrgrp|service\/custom|service\/group)|pkg\/[A-Za-z0-9 ._()\/-]{1,127}\/firewall\/policy)|device\/[A-Za-z0-9_.-]{1,64}\/vdom\/[A-Za-z0-9_-]{1,31}\/system\/(sdwan|virtual-wan-link)\/(service|health-check|members))(\/[^?#]*)?$/;
  async function fmgObjects(method, url, extra) {
    if (!['get', 'add', 'set', 'update', 'delete', 'move'].includes(method) || !FMG_W.test(String(url))) throw new FmgError(400, 'not an allowed FortiManager object call');
    if (method !== 'get' && !(C().write_enabled && S().write_key)) throw new FmgError(409, 'FortiManager writes are switched off - an administrator stores a FortiManager write key and switches it on (Integration Hub → FortiManager)');
    return rpc(method, url, extra, { write: method !== 'get' });
  }
  // the configuration backup as text (/api/v2/monitor/system/config/backup only): a standalone FortiGate with its READ key, or through
  // FortiManager's proxy - a proxy answer that is not text is said, not guessed
  const BACKUP = /^\/api\/v2\/monitor\/system\/config\/backup\?scope=(global|vdom)(&vdom=[A-Za-z0-9_-]{1,31})?$/;
  async function deviceText(name, resource) {
    if (!BACKUP.test(String(resource))) throw new FmgError(400, 'not an allowed FortiOS text read');
    const d = devs.all((x) => !x.removed_at).find((x) => x.name === name); if (!d) throw new FmgError(404, 'FortiGate ' + name + ' is not in the FortiManager / standalone list');
    if (d.via === 'direct') {
      const cfg = (C().direct || []).find((x) => x && x.name === name), key = ((S().direct || {})[name]) || '';
      if (!cfg || !key) throw new FmgError(409, name + ': host, certificate fingerprint and read key are all needed');
      if (opts.directTransport) { const t = await opts.directTransport(cfg, resource, key, { text: true }); return String(t || ''); }
      const r = await H.getRaw(`https://${cfg.host}:${cfg.port || 443}${resource}`, { timeoutMs: 30000, headers: { Authorization: 'Bearer ' + key }, tls: { fingerprint256: cfg.tls_fingerprint }, maxBytes: 16 * 1024 * 1024 });
      if (r.status === 401 || r.status === 403) throw new FmgError(502, name + ' refused the read key for the configuration backup (HTTP ' + r.status + ') - the REST API admin profile needs read access to System');
      if (r.status !== 200) throw new FmgError(502, name + ' answered HTTP ' + r.status + ' for the configuration backup');
      return r.text || '';
    }
    const t = `adom/${d.adom}/device/${d.name}`, r = (await proxy(resource, [t])).get(t);
    if (!r || r.error) throw new FmgError(502, 'FortiManager proxy to ' + name + ': ' + ((r && r.error) || 'no answer'));
    if (typeof r.response !== 'string') throw new FmgError(502, 'FortiManager did not return the configuration as text - use FortiManager\'s revision history for ' + name);
    return r.response;
  }
  const directHasWriteKey = (name) => !!((S().direct_write || {})[name]);
  const fmgWriteOn = () => !!(C().write_enabled && S().write_key);
  return { setExtraDevices: (fn) => { extraFn = typeof fn === 'function' ? fn : null; }, targets, deviceGet, deviceText, directWrite, fmgObjects, directHasWriteKey, fmgWriteOn, verifyFirmware, sslvpn, poll, readAudit, status, fleet, device, testConnection, check, propose, decide, run, refreshTask, markDone, changes, get: (id) => chg.get(id), TYPES, POLICY_OPS, LIST_KINDS, URL_ACTIONS };
}

module.exports = { normFirmware, upgradePath, normSsl, normTokens, normUsers, vpnPicture, listValue, LIST_KINDS, URL_ACTIONS, POLICY_OPS, createFmg, netExplain, AUDIT_PATHS, scrubAudit, assess, robustZ, normDevice, normRes, normIpsec, normSdwan, normLic, normEndpoints, verCmp, NAME, TYPES, FmgError };
