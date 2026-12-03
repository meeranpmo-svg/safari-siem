// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Integration Hub (connections.html): what needs attention first (a failing connection, a stale one, one never read), each
// connection's last sync (hosts, VMs) and what it feeds, and the guided vCenter / ESXi / Nutanix set-up - choose the platform,
// the read-only account steps (Next only once the account exists), connect and test, an untrusted certificate shown with its
// fingerprint and trusted with one click (no browser pop-up), the first sync with hosts / VMs / clusters, a refused password
// explained with the fix. Stub IT Asset Management; platforms, addresses and passwords are SYNTHETIC.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node integration-hub.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const iso = (ms) => new Date(Date.now() - ms).toISOString(), H = 3600000;
const P = [
  { id: 'vp_ok', kind: 'vcenter', label: 'VC-HQ (synthetic)', base_url: 'https://vc-hq.synthetic.test', credentials_set: true, interval_min: 60, tls_fingerprint: 'aa', last_test: { at: iso(2 * H), ok: true }, last_sync: { at: iso(20 * 60000), ok: true, hosts: 6, vms: 140 } },
  { id: 'vp_stale', kind: 'nutanix', label: 'Prism-DR (synthetic)', base_url: 'https://prism-dr.synthetic.test:9440', credentials_set: true, interval_min: 60, last_test: { at: iso(30 * H), ok: true }, last_sync: { at: iso(10 * H), ok: true, hosts: 4, vms: 60 } },
  { id: 'vp_bad', kind: 'esxi', label: 'ESXi-LAB (synthetic)', base_url: 'https://10.0.0.9', credentials_set: true, interval_min: 60, last_test: { at: iso(H), ok: false, error_class: 'auth', message: 'login refused' } },
];
const aiAsked = [], aiDuty = [];
let FMGERR = null, FMGCHK = null, chkN = 0, NEW = null, pinned = false, wrongPass = true, KSC = [], ZS = [], kscTries = 0, ssoTries = 0, SG = { connection: { ok: true, base_dn: 'DC=synthetic,DC=test' }, settings: { claim: 'sam' }, groups: null, open: null, applied: null }, ADM = { enabled: false, delete_enabled: false, create_ou: '', protected: [] }, adTries = 0;
const ROOTPEM = '-----BEGIN CERTIFICATE-----\nU1lOVEhFVElDLVJPT1Q=\n-----END CERTIFICATE-----\n';
let SSO = { provider: 'Microsoft Entra ID', issuer: 'https://login.microsoftonline.com/synthetic/v2.0', clientId: 'cid', hasSecret: true, enabled: false, requireMfa: true, roleMap: { 'SENTRA-SOC-Operators': 'operator' } };
let NEVTEST = { id: 'x', state: 'waiting', events_24h: 0, hosts: [], relay: { forwarded_since_start: 0, devices: 0 } };
const calls = [], GETS = {}; let NET = [], HW = [], OB = [], NF = { enabled: false, exporters: [] }, FGD = [{ name: 'FGT-BR-SYN', host: 'br.fortiddns.example', port: 443, site: 'BR', api_key_set: true, tls_fingerprint: 'AB:'.repeat(31) + 'AB' }, { name: 'FGT-NOKEY-SYN', host: 'nokey.fortiddns.example', port: 8443, api_key_set: false, tls_fingerprint: 'AB:'.repeat(31) + 'AB' }];

// the network device onboarding assistant (netops/net-onboard.js), SYNTHETIC: types, devices with their steps and where they sync
const NOBT = [{ type: 'h3c-switch', label: 'H3C switch (Comware)', roles: ['core', 'distribution', 'access'], role: 'access', access: 'ssh', port: 22 }, { type: 'h3c-wlc', label: 'H3C wireless controller (WX)', roles: ['wlc'], role: 'wlc', access: 'ssh', port: 22 }, { type: 'fortigate', label: 'FortiGate', roles: ['firewall'], role: 'firewall', access: 'api', port: 443 }];
const NOBSTEPS = [['identity', 'Name, IP, site and role'], ['reach', 'Reachable from the platform server'], ['account', 'Read-only account on the device'], ['credentials', 'Credentials saved (sealed)'], ['hostkey', 'Host key / certificate trusted'], ['login', 'Login test'], ['logs', 'Logs to the SIEM (optional)'], ['sync', 'First sync into every area']];
const NOBD = {}, NOBA = { reachTries: 0, syncPolls: 0 };
const XSSNAME = 'DC-SW-<img src=x onerror="window.PWN=1">';
function nobRow(x) {
  const steps = NOBSTEPS.map(([k, l]) => Object.assign({ key: k, label: l, state: 'not checked', detail: '' }, x.st[k] || {}));
  const req = ['identity', 'reach', 'account', 'credentials', 'hostkey', 'login'], cur = (steps.find((s) => req.includes(s.key) && s.state !== 'pass') || steps.find((s) => s.key === 'logs' && !['pass', 'skipped'].includes(s.state)) || steps.find((s) => s.key === 'sync' && s.state !== 'pass') || {}).key || null;
  return { id: x.id, name: x.name, ip: x.ip, site: 'DC (synthetic)', role: 'core', type: x.type, type_label: NOBT.find((t) => t.type === x.type).label, status: x.status || (cur ? 'in_progress' : 'onboarded'), current: cur, steps, areas: x.areas || [], interrupted: [], sync: x.sync || null };
}
function nobStub(req, u, json, body) {
  if (u === '/api/soc/netops/net-onboard' && req.method === 'GET') return json(200, { types: NOBT, steps: NOBSTEPS.map(([key, label]) => ({ key, label })), devices: Object.values(NOBD).map(nobRow) }), true;
  if (u === '/api/soc/netops/net-onboard/start') return body((b) => { if (b.ip === '10.99.0.2') return json(400, { error: 'ip: 10.99.0.2 is already used by SW-SYN-CORE-01 - open that device in the assistant instead' });
    const id = b.name.toLowerCase().replace(/[^a-z0-9]+/g, '-'); NET.push({ id, name: b.name, vendor: 'h3c-comware', ip: b.ip, role: b.role, credentials: {} });
    NOBD[id] = { id, name: b.name, ip: b.ip, type: b.type, st: { identity: { state: 'pass', detail: b.name + ' · ' + b.ip } } }; json(200, nobRow(NOBD[id])); }), true;
  let m = /^\/api\/soc\/netops\/net-onboard\/devices\/([^/]+)(?:\/([a-z-]+))?$/.exec(u); if (!m) return false;
  const x = NOBD[decodeURIComponent(m[1])]; if (!x) return json(404, { error: 'network device not found' }), true;
  const act = m[2] || '';
  if (!act) { if (x.sync && ++NOBA.syncPolls >= 2) { x.sync = null; x.st.sync = { state: 'pass', detail: 'every area syncing' }; x.areas = [{ key: 'switch_manager', label: 'Switch Manager', page: 'h3c-switches.html', state: 'ok', at: Date.now() - 60000, detail: 'S6520X · 7.1.070' }, { key: 'port_map', label: 'Port Map', page: 'switch-port-map.html', state: 'ok', at: Date.now(), detail: '1 MAC' }, { key: 'syslog', label: 'Syslog', page: 'connections.html#cn-onboard', state: 'off', detail: 'not set up', fix_step: 'logs', optional: true }]; }
    return json(200, nobRow(x)), true; }
  if (act === 'commands') return json(200, { device: x.id, type: x.type, platform_ip: '10.0.0.50', blocks: [{ id: 'account', step: 'account', title: 'Create the read-only SSH user (Comware 7, system view)', lines: ['system-view', 'local-user zyb-ro class manage', ' password simple <SSH_PASS>', ' service-type ssh', ' authorization-attribute user-role network-operator', ' quit', 'save force'], note: 'synthetic' },
    { id: 'ssh-user', step: 'account', title: 'Only if the login is still refused', lines: ['ssh user zyb-ro service-type stelnet authentication-type password', 'line vty 0 63', ' authentication-mode scheme'] }, { id: 'syslog', step: 'logs', title: 'Syslog to the SIEM (optional)', lines: ['system-view', 'info-center loghost 10.0.0.50 port 5514 facility local7', 'quit'] }, { id: 'hostkey', step: 'hostkey', title: 'Compare the host key', lines: ['ssh -o UserKnownHostsFile=/dev/null zyb-ro@' + x.ip] }] }), true;
  if (act === 'why') return json(200, { device: x.id, name: x.name, status: 'failing', ok: false, note: 'Rules in code - no AI.', findings: [{ area: 'Switch Manager', rule: 'timeout', step: 'reach', calm: false, cause: 'The device did not answer on its management port from the platform server <b>x</b>.', next: 'Allow the platform server (10.0.0.50) to the device on TCP 22.' }] }), true;
  return body((b) => {
    if (act === 'reach') { const r = ++NOBA.reachTries === 1 ? { state: 'fail', kind: 'timeout', detail: 'No answer from ' + x.ip + ':22 - the connection timed out.', fix: 'A firewall or the route between the platform server (10.0.0.50) and the device\'s management IP ' + x.ip + ' drops TCP 22.' } : { state: 'pass', detail: 'SSH answers on ' + x.ip + ':22' }; x.st.reach = r; return json(200, r); }
    if (act === 'step') { x.st[b.step] = b.step === 'account' ? { state: 'pass', detail: 'confirmed' } : { state: 'skipped', detail: 'skipped' }; return json(200, x.st[b.step]); }
    if (act === 'login-test') { x.st.login = { state: 'pass', detail: 'display version: S6520X-30QC-EI · 7.1.070' }; return json(200, x.st.login); }
    if (act === 'sync') { x.sync = { started_at: Date.now(), total: 2, results: [{ area: 'switch_manager', label: 'Switch Manager', state: 'ok' }] }; NOBA.syncPolls = 0; return json(200, { started: true, running: x.sync, note: 'Reading Switch Manager, Port Map now' }); }
    json(404, { error: 'no route' });
  }), true;
}
(async () => {
  const srv = http.createServer((req, res) => {
    const u = req.url.split('?')[0], json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (req.method === 'GET' && u.startsWith('/api/')) GETS[u] = (GETS[u] || 0) + 1;
    // like the SIEM's server: a write that is not marked JSON is refused (a POST without a body included)
    if (req.method !== 'GET' && u.startsWith('/api/') && !/^application\/json/.test(req.headers['content-type'] || '')) { res.writeHead(415, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify({ error: 'Content-Type must be application/json' })); }
    const body = (fn) => { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const j = b ? JSON.parse(b) : {}; calls.push([req.method, u, j]); fn(j); }); };
    if (u.startsWith('/api/soc/netops/net-onboard') && nobStub(req, u, json, body) !== false) return;
    if (/^\/api\/soc\/netops\/h3c\/switches\/[^/]+\/test$/.test(u)) return body(() => json(200, { ok: true, model: 'S6520X-30QC-EI', version: '7.1.070, Release 6616P01', ms: 1800 }));
    if (u === '/dashboards/whoami.json') return json(200, { user: 'syed', role: 'admin' });
    if (u === '/api/itam/virt' && req.method === 'GET') return json(200, { platforms: P.concat(NEW ? [NEW] : []), kinds: {}, sites: [] });
    if (u === '/api/itam/virt' && req.method === 'POST') return body((b) => { NEW = Object.assign(NEW || { id: 'vp_new', credentials_set: true }, { kind: b.kind, label: b.label, base_url: b.base_url, interval_min: b.interval_min, site: b.site }); json(200, { platform: NEW }); });
    if (u === '/api/itam/virt/vp_new/test') return body(() => {
      if (wrongPass) { wrongPass = false; return json(200, { result: { ok: false, error_class: 'auth', message: 'Cannot complete login' }, platform: NEW }); }
      if (!pinned) { NEW.presented = { fingerprint256: 'AB:CD:EF:12:34:56:78:90' }; return json(200, { result: { ok: false, error_class: 'tls', message: 'self-signed certificate' }, platform: NEW }); }
      NEW.presented = null; NEW.last_test = { at: new Date().toISOString(), ok: true }; json(200, { result: { ok: true, version: 'vCenter 8.0.2' }, platform: NEW }); });
    if (u === '/api/itam/virt/vp_new/pin') return body((b) => { pinned = b.fingerprint === 'AB:CD:EF:12:34:56:78:90'; json(pinned ? 200 : 409, pinned ? { platform: NEW } : { error: 'pin only the certificate shown by the last test' }); });
    if (u === '/api/itam/virt/vp_new/sync') return body(() => { NEW.last_sync = { at: new Date().toISOString(), ok: true, hosts: 3, vms: 42, clusters: 1, approved: 45, ms: 2400 }; json(200, { sync: NEW.last_sync }); });
    if (u === '/api/soc/m365/config') return json(200, { m365: { tenant: 'synthetic-tenant-id', client_id: 'cid', client_secret_set: true, enabled: true }, graph: { enabled: true, ready: true, missing: [], updated: iso(30 * 60000), blocks: { users: { ok: true }, signins: { ok: true }, risky: { ok: false, error: 'Forbidden: IdentityRiskyUser.Read.All not granted' } } } });
    if (u === '/auth/admin/config') return json(200, { sso: SSO });
    if (u === '/auth/admin/sso' && req.method === 'POST') return body((b) => { const k = Object.assign({}, b); delete k.clientSecret; SSO = Object.assign({}, SSO, k, b.clientSecret ? { hasSecret: true } : {}); json(200, { ok: true }); });
    if (u === '/auth/admin/sso/test') return body(() => { ssoTries++; json(200, ssoTries === 1 ? { error: 'unable to verify the first certificate (UNABLE_TO_VERIFY_LEAF_SIGNATURE)' } : { ok: true, issuer: SSO.issuer, keys: 2, amrSupported: false }); });
    if (u === '/api/itam/ad-directory') return json(200, { connection: { ok: true, servers: ['dc1.synthetic.test'], base_dn: 'DC=synthetic,DC=test' }, last: { at: iso(30 * 24 * H), by: 'syed', count: 412 } });
    if (u === '/api/itam/ad-manage' && req.method === 'GET') return json(200, { connection: { ok: true, servers: ['ldaps://dc1.synthetic.test'], base_dn: 'DC=synthetic,DC=test' }, settings: ADM, delete_days: 30, pending: 0, reviews: 0, requests: [] });
    if (u === '/api/itam/onboarding/ad/test') return body(() => json(200, { ok: true, server: 'ldaps://dc1.synthetic.test:636', ou_found: true }));
    if (u === '/api/itam/ad-manage/settings') return body((b) => { ADM = b; json(200, { connection: { ok: true, base_dn: 'DC=synthetic,DC=test' }, settings: b, delete_days: 30, pending: 0, reviews: 0, requests: [] }); });
    if (u === '/api/itam/ad-connect/discover') return body((b) => /^\d/.test(b.domain) ? json(200, { domain: 'synthetic.test', base_dn: 'DC=synthetic,DC=test', via_dc: '10.20.0.10',
      servers: [{ host: 'dc01.synthetic.test', url: 'ldaps://dc01.synthetic.test:636', ip: '10.20.0.10', address: '10.20.0.10', resolvable: false, ldaps: 'open' }, { host: 'dc02.synthetic.test', url: 'ldaps://dc02.synthetic.test:636', ip: '10.20.0.11', address: '10.20.0.11', resolvable: false, ldaps: 'timeout', ports: { 636: 'timeout', 389: 'open', 88: 'open', 53: 'open' },
        diag: { code: 'only_636_blocked', text: 'answers on LDAP (389) but port 636 is dropped - a firewall blocks only Secure LDAP', fix: 'On 10.20.0.11 (PowerShell as administrator): Enable-NetFirewallRule -DisplayName "Active Directory Domain Controller - Secure LDAP (TCP-In)".' } }, { host: 'dc04.synthetic.test', url: 'ldaps://dc04.synthetic.test:636', ip: '10.20.0.13', address: '10.20.0.13', resolvable: false, ldaps: 'dhe_only', ports: { 636: 'dhe_only' }, diag: { code: 'dhe_only', text: 'TLS 1.2 works only with a Diffie-Hellman (DHE) key exchange using a 1024-bit group (synthetic)', fix: 'turn on the ECDHE cipher suites on dc04 (synthetic)' } }, { host: 'dc03.synthetic.test', url: 'ldaps://dc03.synthetic.test:636', ip: '10.20.0.12', address: '10.20.0.12', resolvable: false, ldaps: 'tls_reset', ports: { 636: 'tls_reset' },
        diag: { code: 'no_cert', text: 'accepts the connection on 636 but closes it at the TLS handshake - the domain controller has no certificate LDAPS can use', fix: 'On dc03.synthetic.test: certlm.msc -> Personal -> Certificates needs a certificate issued to dc03.synthetic.test with Server Authentication.' } }],
      steps: [{ ok: true, text: '10.20.0.10 is dc01.synthetic.test (the name in its LDAPS certificate)' }, { ok: false, text: 'the platform\'s DNS has no domain controller records for synthetic.test (ENOTFOUND)' }, { ok: true, text: '10.20.0.10 (as DNS server) lists 2 domain controller(s) for synthetic.test' }],
      fix: { text: 'The platform server\'s DNS does not know your domain. Best: point it at a domain controller (10.20.0.10) as its DNS server. Or add these lines to /etc/hosts:', hosts: ['10.20.0.10 dc01.synthetic.test dc01', '10.20.0.11 dc02.synthetic.test dc02'] }, why: '' }) : json(200, { domain: b.domain, base_dn: 'DC=synthetic,DC=test', servers: [{ host: 'dc01.synthetic.test', url: 'ldaps://dc01.synthetic.test:636' }, { host: 'dc02.synthetic.test', url: 'ldaps://dc02.synthetic.test:636' }, { host: 'dc03.synthetic.test', url: 'ldaps://dc03.synthetic.test:636' }], why: '' }));
    if (u === '/api/itam/ad-connect/certificate') return body((b) => /^dc09\./.test(b.server) && !b.ip ? json(424, { error: 'the platform server cannot resolve dc09.synthetic.test - its DNS server must be one of your domain controllers (or add the name to /etc/hosts) - or give its IP address: the platform connects to the IP and still verifies the certificate as dc09.synthetic.test' })
      : /^ss\d\./.test(b.server) ? json(200, { server: 'ldaps://' + b.server + ':636', host: b.server, name_matches: true, ip: '', verify_as: b.server, by_ip: '', root: null, chain: ['CN=' + b.server],
        presented: { subject: 'CN=' + b.server, issuer: 'CN=' + b.server, valid_to: '2027-11-28T00:00:00.000Z', names: [b.server], fingerprint256: (b.server.startsWith('ss1') ? 'A1' : 'B2') + ':00'.repeat(31) },
        self_signed: { fingerprint256: (b.server.startsWith('ss1') ? 'A1' : 'B2') + ':00'.repeat(31), plain: 'a1' + '00'.repeat(31), valid_to: '2027-11-28T00:00:00.000Z', bits: b.server.startsWith('ss9') ? 1024 : 2048, sig: 'sha256',
          pinnable: !b.server.startsWith('ss9'), why_not: b.server.startsWith('ss9') ? 'cannot be pinned: a 1024-bit key (2048 or more needed)' : '', how_to_check: 'certutil -hashfile C:\\Temp\\ldaps.cer SHA256 (synthetic)' },
        why: 'the domain controller presents its own self-signed certificate - no CA (synthetic)', how_to_check: '' })
      : /^dc66\./.test(b.server) ? json(424, { error: 'dc66.synthetic.test refused the connection on that port - LDAPS (636) is off' }) : json(200, { server: 'ldaps://' + b.server + ':636', host: b.server, name_matches: true,
      ip: /^\d+\./.test(b.server) ? b.server : '', verify_as: /^\d+\./.test(b.server) ? 'dc01.synthetic.test' : b.server, by_ip: /^\d+\./.test(b.server) ? 'You typed an IP address. The certificate is for dc01.synthetic.test: the platform connects to ' + b.server + ' and verifies the certificate under that name.' : '', presented: { subject: 'CN=dc01.synthetic.test', issuer: 'CN=Synthetic Root CA', valid_to: '2027-11-12T00:00:00.000Z', names: ['dc01.synthetic.test'], fingerprint256: 'AA:BB' }, chain: [], root: { subject: 'CN=Synthetic Root CA', fingerprint256: '11:22:33:44:SYN', valid_to: '2036-01-01T00:00:00.000Z', pem: ROOTPEM }, why: '', how_to_check: 'On the domain controller: certlm.msc -> Trusted Root (synthetic)' }));
    if (u === '/api/itam/ad-connect/test') return body(() => { adTries++; adTries === 1 ? json(401, { error: 'the domain controller refused the sign-in: the user name or password is wrong (AD code 52e)' }) : json(200, { ok: true, server: 'ldaps://dc01.synthetic.test:636', dc: 'dc01.synthetic.test', base_dn: 'DC=synthetic,DC=test', bind_dn: 'CN=svc-read,OU=Service,DC=synthetic,DC=test', people: 420, enabled: 401, domain: 'synthetic.test' }); });
    if (u === '/api/itam/ad-connect/save') return body(() => json(200, { ok: true, saved: true, base_dn: 'DC=synthetic,DC=test', people: 420 }));
    if (u === '/api/itam/ad-directory/settings') return body((b) => json(200, { settings: b }));
    if (u === '/api/itam/ad-directory/refresh') return body(() => json(200, { users: [{ sam: 'a.syn', enabled: true }, { sam: 'b.syn', enabled: true, admin_count: true }, { sam: 'c.syn', enabled: false }] }));
    if (u === '/api/itam/sso-groups' && req.method === 'GET') return json(200, SG);
    if (u === '/api/itam/sso-groups/refresh') return body((b) => { SG.groups = { at: new Date().toISOString(), by: 'syed', q: b.q, items: [{ dn: 'CN=SENTRA-Platform-Admins,OU=Groups,DC=synthetic,DC=test', sam: 'SENTRA-Platform-Admins', description: 'platform admins <b>x</b>' }, { dn: 'CN=SENTRA-SOC-Operators,OU=Groups,DC=synthetic,DC=test', sam: 'SENTRA-SOC-Operators' }, { dn: 'CN=Domain Users,CN=Users,DC=synthetic,DC=test', sam: 'Domain Users', broad: true }] }; json(200, SG); });
    if (u === '/api/itam/sso-groups/settings') return body((b) => { SG.settings = b; json(200, SG); });
    if (u === '/api/itam/sso-groups/propose') return body((b) => { SG.open = { id: 'SSO-SYN1-AAAA', status: 'proposed', by: 'syed', mappings: b.mappings.map((m) => ({ group: m.group.replace(/^CN=([^,]+).*$/, '$1'), role: m.role })) }; json(200, SG.open); });
    if (u === '/api/itam/me/status') return json(200, { ec: { base_url: 'https://ec.synthetic.test:8383', key_set: true, last_sync: { at: iso(H), ok: true } }, sdp: {}, computers: 380 });
    if (u === '/api/itam/backup') return json(200, { platforms: [{ id: 'bk1', label: 'Veeam-HQ (synthetic)', kind: 'veeam', base_url: 'https://veeam.synthetic.test:9419', credentials_set: true, interval_min: 60, last_sync: { at: iso(H), ok: false, error: 'HTTP 401: token expired' } }] });
    if (u === '/api/itam/storage') return json(200, { platforms: [] });
    if (u === '/api/soc/ksc/overview') return json(200, { servers: KSC });
    if (u === '/api/soc/ksc/servers' && req.method === 'POST') return body((b) => { KSC = KSC.filter((x) => x.id !== b.id).concat([Object.assign({ credentials: {} }, b)]); json(200, b); });
    if (/^\/api\/soc\/ksc\/servers\/[^/]+\/credentials$/.test(u)) return body((b) => json(200, { ok: true }));
    if (/^\/api\/soc\/ksc\/servers\/[^/]+\/test$/.test(u)) return body(() => { kscTries++; json(200, kscTries === 1 ? { ok: false, error: 'getaddrinfo EAI_AGAIN ksc.synthetic.test' } : { ok: true, hostsInKsc: 120, fieldsReturned: ['a', 'b', 'c'], fieldsMissing: [] }); });
    if (/^\/api\/soc\/ksc\/servers\/[^/]+\/sync$/.test(u)) return body(() => { KSC[0].last = { at: Date.now(), errors: [] }; json(200, { ok: true }); });
    if (u === '/api/soc/zscaler/overview') return json(200, { tenants: ZS });
    if (u === '/api/soc/zscaler/tenants' && req.method === 'POST') return body((b) => { ZS = [Object.assign({ credentials: {} }, b)]; json(200, b); });
    if (/^\/api\/soc\/zscaler\/tenants\/[^/]+\/credentials$/.test(u)) return body(() => json(200, { ok: true }));
    if (/^\/api\/soc\/zscaler\/tenants\/[^/]+\/test$/.test(u)) return body(() => json(200, { zia: { ok: true, counts: { users: 900, url_categories: 41 } }, zpa: { ok: false, error: 'HTTP 401 invalid client secret' } }));
    if (/^\/api\/soc\/zscaler\/tenants\/[^/]+\/sync$/.test(u)) return body(() => { ZS[0].last = { at: Date.now(), errors: [] }; json(200, { synced: true, errors: [] }); });
    if (u === '/api/soc/netops/devices' && req.method === 'GET') return json(200, { items: NET });
    if (u === '/api/soc/fortimanager/settings' && req.method === 'GET') return json(200, { enabled: true, api_key_set: true, base_url: 'https://10.0.100.2', status: Object.assign(FMGERR ? { devices: 0, last_error: FMGERR } : { devices: 2, last_poll_at: FMGCHK ? new Date(Date.now() - 3600e3).toISOString() : new Date().toISOString() }, FMGCHK ? { last_check: FMGCHK } : {}) });
    if (u === '/api/soc/fortimanager/check' && req.method === 'POST') return body(() => { chkN++; const T = '10.0.100.2', at = new Date().toISOString(), nt = { ok: null, text: 'not tried - an earlier step failed' };
      const steps = chkN === 1 ? [{ key: 'address', label: 'FortiManager address', ok: true, text: T + ':443' }, { key: 'dns', label: 'Name resolves', ok: true, text: 'an IP address - no DNS needed' }, { key: 'tcp', label: 'HTTPS port answers', ok: false, text: 'no answer from ' + T + ':443 - the connection is dropped (synthetic) <b>x</b>' }, Object.assign({ key: 'tls', label: 'Certificate' }, nt), Object.assign({ key: 'key', label: 'Read API key' }, nt), Object.assign({ key: 'api', label: 'API sign-in' }, nt), Object.assign({ key: 'fleet', label: 'ADOMs and FortiGates' }, nt)]
        : ['address', 'dns', 'tcp', 'tls', 'key', 'api', 'fleet'].map((k) => ({ key: k, label: k, ok: true, text: k + ' fine (synthetic)' }));
      FMGCHK = { ok: chkN > 1, at, failed: chkN > 1 ? null : 'tcp', steps }; json(200, { ok: chkN > 1, at, steps }); });
    if (u === '/api/soc/fortimanager/fleet') return json(200, { devices: [{ name: 'FGT-HQ-SYN', ip: '10.20.0.1', site: 'HQ', via: 'fmg' }, { name: 'FGT-JED-SYN', ip: '10.30.0.1', site: 'JED', via: 'fmg' }, { name: 'FGT-BR-SYN', ip: 'br.fortiddns.example', via: 'direct' }] });
    if (u === '/api/soc/fortimanager/direct') return json(200, { devices: FGD });
    if (u === '/api/soc/fortimanager/direct/peek') return body((b) => { if (b.host === 'down.fortiddns.example') { res.writeHead(502, { 'Content-Type': 'text/html' }); return res.end('<html><body>502 Bad Gateway</body></html>'); } const d = b.name ? FGD.find((x) => x.name === b.name) : null, fp = b.name === 'FGT-BR-SYN' ? 'CD:'.repeat(31) + 'CD' : 'AB:'.repeat(31) + 'AB';
      json(200, { fingerprint256: fp, subject: 'FGT', issuer: 'FGT', self_signed: true, host: d ? d.host : b.host, port: d ? d.port : b.port, pinned: d ? d.tls_fingerprint : null, matches_pinned: d ? d.tls_fingerprint === fp : null }); });
    if (/^\/api\/soc\/fortimanager\/direct\/[^/]+$/.test(u) && req.method === 'PUT') return body((b) => { const nm = decodeURIComponent(u.split('/').pop()), o = FGD.find((x) => x.name === nm); const n = Object.assign(o || { name: nm }, { host: b.host, port: b.port, tls_fingerprint: b.tls_fingerprint }, b.api_key ? { api_key_set: true } : {}); if (!o) FGD.push(n); json(200, { devices: FGD }); });
    if (u === '/api/soc/fortimanager/poll') return body(() => json(200, { devices: FGD.length }));
    if (u === '/api/soc/fortimanager/setup') { const q = new URL(req.url, 'http://x').searchParams; calls.push(['GET', u, { ip: q.get('ip'), fleet: q.get('fleet') }]);
      return json(200, { siem_ip: '10.0.0.50', netflow_port: 2055, sflow_port: 6343, syslog: ['config log syslogd2 setting', '    set server "10.0.0.50"', '    set mode reliable', '    set port 5514', 'end'], netflow: ['config system netflow', '    config collectors', '        edit 1', '            set collector-ip 10.0.0.50', '        next', '    end', 'end'], netflow_old: ['config system netflow', '    set collector-ip 10.0.0.50', 'end'],
        sflow: ['config system sflow', 'end'], interfaces: { netflow: ['config system interface', '    edit "<WAN_PORT>"', '        set netflow-sampler both', '    next', 'end'], sflow: ['config system interface', 'end'] }, rollback_syslog: ['config log syslogd2 setting', '    set status disable', 'end'], rollback_netflow: ['config system netflow', 'end'], notes: [q.get('fleet') ? 'Through FortiManager: a CLI template (synthetic).' : 'syslogd2 (synthetic).'] }); }
    if (/^\/api\/soc\/netops\/devices\/[^/]+\/tls\/peek$/.test(u)) return body((b) => json(200, { fingerprint256: 'EF:'.repeat(31) + 'EF', subject: 'FGT-SYN', issuer: 'FGT-SYN', self_signed: true, host: '10.50.0.1', port: b.port || 443 }));
    if (u === '/api/itam/falcon') return json(200, { connection: { cloud: 'us-2', label: 'Safari <b>x</b>', at: new Date().toISOString() }, at: new Date().toISOString(), kpis: { hosts: 412, open_alerts: 3 }, coverage: { pct: 91.5 } });
    if (u === '/api/soc/onboard/sources' && req.method === 'GET') return json(200, { sources: OB, sites: [{ id: 'hq', name: 'HQ (synthetic)' }, { id: 'dc', name: 'DC (synthetic)' }] });
    if (u === '/api/soc/onboard/sources' && req.method === 'POST') return body((b) => { if (!['hq', 'dc'].includes(b.site)) return json(400, { error: 'site required — pick the site this device or server belongs to' }); OB.push({ id: b.id, kind: b.kind, match_ip: b.match_ip, site: b.site, label: b.label, state: 'waiting' }); json(200, { source: b, siem: { host: 'siem.synthetic.test', ip: '10.0.0.50', syslog_port: 5514 } }); });
    if (/^\/api\/soc\/onboard\/sources\/[^/]+\/test$/.test(u)) return body(() => json(200, NEVTEST));
    if (/^\/api\/soc\/onboard\/sources\/[^/]+\/receive$/.test(u)) return body((b) => { const id = decodeURIComponent(u.split('/')[5]), o = OB.find((x) => x.id === id); calls.push(['POST', u, b]); if (o) { if (b.on) delete o.receive_off; else o.receive_off = { by: 'admin.syn', at: new Date().toISOString(), reason: b.reason || '' }; } json(200, { id, receiving_on: !!b.on }); });
    if (u === '/api/soc/onboard/firewall-check') return body((b) => { calls.push(['POST', u, b]); json(200, { ip: b.ip, ports: [{ port: 5514, proto: 'tcp', service: 'syslog', bind: '10.0.0.50', listener_enabled: true, reachable_by_config: true }] }); });
    if (/^\/api\/soc\/onboard\/sources\/[^/]+$/.test(u) && req.method === 'DELETE') { const id = decodeURIComponent(u.split('/').pop()); calls.push(['DELETE', u]); OB = OB.filter((x) => x.id !== id); return json(200, { removed: id }); }
    if (u === '/api/soc/netflow/status') return json(200, { settings: { enabled: NF.enabled, ports: { sflow: 6343 } }, exporters: NF.exporters, unknown_senders: [] });
    if (u === '/api/soc/netflow/exporters' && req.method === 'POST') return body((b) => { NF.exporters.push({ id: 'e' + NF.exporters.length, ip: b.ip, name: b.name, last_seen: 0 }); json(200, { exporter: b }); });
    if (u === '/api/soc/netflow/settings' && req.method === 'POST') return body((b) => { NF.enabled = !!b.enabled; json(200, { settings: { enabled: NF.enabled } }); });
    if (/^\/api\/soc\/netops\/h3c\/switches\/[^/]+\/setup$/.test(u)) return json(200, { detected: 7, sets: { 7: { syslog: ['system-view', 'info-center enable', 'info-center loghost 10.0.0.50 port 5514 facility local7', 'quit', 'save force'], syslog_notes: ['The switch sends its log to 10.0.0.50 UDP 5514 (synthetic).'], rollback_syslog: ['system-view', 'undo info-center loghost 10.0.0.50', 'quit', 'save force'],
      sflow: ['system-view', 'sflow agent ip 10.99.0.2', 'sflow collector 1 ip 10.0.0.50 port 6343 description ZYBERON-FLOWS', 'interface Ten-GigabitEthernet1/0/49', ' sflow sampling-rate 4096', ' quit', 'quit', 'save force'], sflow_notes: ['1 in 4096 packets (synthetic).'], rollback_sflow: ['system-view', 'undo sflow collector 1', 'quit', 'save force'] } } });
    // H3C Wireless (synthetic): one controller, read-only login, host key trusted
    if (/^\/api\/soc\/netops\/h3c-wlan\/controllers\/[^/]+\/read$/.test(u) && req.method === 'POST') return body(() => json(200, { aps: 6, radios: 12, clients: 16 }));
    if (u === '/api/soc/netops/h3c-wlan' && req.method === 'GET') return json(200, { configured: true, kpis: { aps: 6, clients: 16 }, controllers: [{ id: 'wx-syn', name: 'WX2880X-SYN', ip: '10.20.30.2', site: 'HQ', ssh: true, hostkey: true, write_login: false, at: Date.now() - 600000, error: '', interrupted_at: NOBA.wxi ? Date.now() : null }] });
    if (u === '/api/soc/netops/h3c' && req.method === 'GET') return json(200, { switches: NET.filter((d) => d.vendor === 'h3c-comware').map((d) => ({ id: d.id, name: d.name, ip: d.ip, site: d.site, role: d.role, reach: 'up', ssh: !!(d.credentials && d.credentials.ssh), snmp: !!(d.credentials && d.credentials.snmp), hostkey: !!d.ssh_hostkey, read_at: d.read_at || null, counts: { ports: d.read_at ? 96 : 0 }, vlans: d.read_at ? 14 : null })) });
    if (/^\/api\/soc\/netops\/h3c\/switches\/[^/]+\/read$/.test(u)) return body(() => { const d = NET.find((x) => u.includes('/' + x.id + '/')); if (d) d.read_at = Date.now(); json(200, { ports: 96, vlans: 14, macs: 1210 }); });
    if (/^\/api\/soc\/netops\/devices\/[^/]+$/.test(u) && req.method === 'GET') { const d = NET.find((x) => u.endsWith('/' + x.id)); return d ? json(200, { device: d }) : json(404, { error: 'device not found' }); }
    if (u === '/api/soc/netops/devices' && req.method === 'POST') return body((b) => { const o = NET.find((x) => x.id === b.id); NET = NET.filter((x) => x.id !== b.id).concat([Object.assign({ credentials: {} }, o || {}, b)]); json(200, b); });
    if (/^\/api\/soc\/netops\/devices\/[^/]+\/credentials$/.test(u)) return body((b) => { const d = NET.find((x) => u.includes('/' + x.id + '/')); d.credentials = Object.assign({}, d.credentials, b.snmp ? { snmp: 'v3' } : {}, b.ssh ? { ssh: 'user ' + b.ssh.username } : {}, b.api ? { api: 'token' } : {}); json(200, { credentials: d.credentials }); });
    if (/^\/api\/soc\/netops\/devices\/wx-dropped\/ssh\/hostkey$/.test(u)) return body(() => json(502, { error: 'connect ETIMEDOUT 10.0.10.10:2222' }));
    if (/^\/api\/soc\/netops\/devices\/[^/]+\/ssh\/hostkey$/.test(u)) return body(() => json(200, { fingerprint: 'SHA256:SyntheticH3cHostKey0123456789abcdefABCDEF', matches: null }));
    if (/^\/api\/soc\/netops\/devices\/[^/]+\/ssh\/trust$/.test(u)) return body((b) => { const d = NET.find((x) => u.includes('/' + x.id + '/')); d.ssh_hostkey = true; json(200, { fingerprint: b.fingerprint }); });
    if (/^\/api\/soc\/netops\/devices\/[^/]+$/.test(u) && req.method === 'GET') { const d = NET.find((x) => u.endsWith('/' + x.id)); return d ? json(200, { device: Object.assign({}, d, { credentials: undefined }), credentials: d.credentials || {} }) : json(404, { error: 'device not found' }); }
    if (/^\/api\/soc\/netops\/devices\/[^/]+\/poll$/.test(u)) return body(() => { NET[0].last = { at: Date.now(), errors: [] }; json(200, { ok: true }); });
    if (u === '/api/itam/hw' && req.method === 'GET') return json(200, { sources: HW });
    if (u === '/api/itam/hw/sources' && req.method === 'POST') return body((b) => { HW = [{ id: 'hw-001', kind: b.kind, label: b.label, host: b.host, location: b.location, pinned: false }]; json(200, HW[0]); });
    if (/^\/api\/itam\/hw\/sources\/hw-001\/test$/.test(u)) return body(() => json(200, HW[0].pinned ? { ok: true, message: 'Connected: PowerEdge R740 SYN0001.' } : { ok: false, message: 'certificate not trusted', presented: { fingerprint256: 'cd'.repeat(32), subject: 'CN=idrac-syn', issuer: 'CN=idrac-syn' } }));
    if (/^\/api\/itam\/hw\/sources\/hw-001\/pin$/.test(u)) return body(() => { HW[0].pinned = true; json(200, HW[0]); });
    // the AI Security Administrator (stubbed; its engine and adversarial tests are in the SIEM suite)
    if (u === '/api/soc/netops/avail') return json(200, { items: [{ id: 'a', name: 'SRV-SYN-01', ip: '10.0.1.12', siem: { state: 'receiving', last_log: Date.now() - 60000, events_24h: 900 } },
      { id: 'b', name: 'SRV-SYN-02', ip: '10.0.1.13', siem: { state: 'none', why: 'no log from this server in 30 days <b>x</b>' } }, { id: 'c', name: 'SRV-SYN-03', ip: '10.0.1.14', critical: true, siem: { state: 'silent', why: 'no log for 30 h' } }] });
    if (u === '/api/soc/netops/fortigate-admin') return json(503, { error: 'FortiManager is not set up in the SIEM' });
    if (u === '/api/soc/duty/items') { aiDuty.push(new URL(req.url, 'http://x').searchParams.get('engineer')); return json(200, { total: 1, items: [{ id: 'DI-1', severity: 'high', title: 'FortiManager not polled <img src=x onerror=window.PWN=1>', status: 'open' }] }); }
    if (u === '/api/soc/netops/fortigate-admin/ask') return body((b) => { aiAsked.push(b); json(200, { answer: 'The check stops at HTTPS port answers: allow TCP 443 <img src=x onerror=window.PWN=1>', proposed: [] }); });
    if (u.startsWith('/api/')) return json(404, { error: 'not in this test' });
    fs.readFile(path.join(DASH, u.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.endsWith('.js') ? 'application/javascript' : u.endsWith('.css') ? 'text/css' : 'text/html' });
      // the hub is tested with every card: the customer's brand (pages_off / connections_off) hides some - e.g. Safari has no VMware / Nutanix (pages_off / connections_off / platforms_off)
      res.end(/vendor\/zyb-org\.js$/.test(u) ? d.toString().replace(/"pages_off":\[[^\]]*\]/, '"pages_off":[]').replace(/"connections_off":\[[^\]]*\]/, '"connections_off":[]').replace(/"platforms_off":\[[^\]]*\]/, '"platforms_off":[]') : d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = []; let dialogs = 0;
  const page = await browser.newPage({ viewport: { width: 1400, height: 900 } }); page.on('pageerror', (x) => errs.push(x.message)); page.on('dialog', (d) => { dialogs++; d.dismiss(); });
  const wait = (fn, a) => page.waitForFunction(fn, a, { timeout: 15000 }).then(() => true, () => false);
  const txt = (sel) => page.$eval(sel, (x) => x.innerText.replace(/\s+/g, ' '));
  try {
    // every request the cards make is marked quiet: each card shows its own error, so the generic message on top would be a duplicate
    await page.addInitScript(() => { window.__loud = []; const o = XMLHttpRequest.prototype.open, sd = XMLHttpRequest.prototype.send;
      XMLHttpRequest.prototype.open = function (m, u) { this.__u = u; return o.apply(this, arguments); };
      XMLHttpRequest.prototype.send = function () { if (/^\/api\//.test(this.__u || '') && !this.zybQuiet && !/\/api\/soc\/ai\//.test(this.__u)) window.__loud.push(this.__u); return sd.apply(this, arguments); }; });
    await page.goto('http://127.0.0.1:' + srv.address().port + '/connections.html?standalone=1');
    // one load asks for each shared list once (from the field: ~40 calls with onboard/sources 9 times and netflow/status 5 times
    // queued behind the browser's connection limit and timed out together)
    await page.waitForTimeout(2500);
    { const g = Object.assign({}, GETS); ok(g['/api/soc/onboard/sources'] === 1 && g['/api/soc/netflow/status'] === 1 && (g['/api/soc/netops/devices'] || 0) <= 1, 'one load: each shared list fetched once: ' + JSON.stringify({ sources: g['/api/soc/onboard/sources'], netflow: g['/api/soc/netflow/status'], devices: g['/api/soc/netops/devices'] })); }
    ok(await wait(() => document.getElementById('cn-virt') && /VC-HQ/.test(document.getElementById('cn-virt').innerText)), 'virtualization card with its connections');
    { const loud = await page.evaluate(() => window.__loud); ok(loud.length === 0, 'the cards\' reads are quiet (the card shows the error): ' + JSON.stringify(loud.slice(0, 5))); }
    // Refresh pressed twice quickly: one round only (the second press finds a round running), each shared list read once more
    { const n0 = GETS['/api/soc/onboard/sources'], f0 = GETS['/api/soc/netflow/status'];
      await page.evaluate(() => { document.getElementById('refresh').click(); document.getElementById('refresh').click(); });
      await page.waitForTimeout(2000);
      ok(GETS['/api/soc/onboard/sources'] - n0 === 1 && GETS['/api/soc/netflow/status'] - f0 === 1, 'no overlapping rounds: two quick Refresh presses read each shared list once: ' + (GETS['/api/soc/onboard/sources'] - n0) + '/' + (GETS['/api/soc/netflow/status'] - f0)); }
    ok(/Integration Hub/.test(await page.title()) && /Integration Hub/.test(await txt('.page-title')), 'the page is the Integration Hub');
    const att = await txt('#needs');
    ok(/Needs attention \(\d+\)/.test(att) && att.indexOf('ESXi-LAB') < att.indexOf('Prism-DR'), 'needs attention: a failing connection before a stale one');
    ok(/login refused/.test(att) && /stale - last read 10 h ago/.test(att), 'each with the reason');
    const card = await txt('#cn-virt');
    ok(/6 hosts, 140 VMs/.test(card) && /certificate pinned/.test(card), 'last sync and the pinned certificate shown');
    ok(/stale/.test(card) && /1\/3 connected/.test(card), 'a stale connection is not counted as connected');
    ok(await page.$('#cn-virt a[href="capacity.html"]') && /Feeds:.*Virtualization.*Asset Discovery/.test(card), 'what the connection feeds');
    // the integrations set up on their own pages
    ok(/2 of 3 data sets read/.test(await txt('#cn-m365')) && /IdentityRiskyUser\.Read\.All/.test(await txt('#cn-m365')) && await page.$('#cn-m365 a[href="m365.html"].btn'), 'Microsoft 365: data sets read, the missing permission named, set up on its own page');
    ok(/configured, not enabled/.test(await txt('#cn-sso')) && /1 group\(s\) mapped/.test(await txt('#cn-sso')) && /MFA required/.test(await txt('#cn-sso')), 'single sign-on: configured but not enabled, groups mapped, MFA');
    ok(/412 users/.test(await txt('#cn-ad')) && /stale/.test(await txt('#cn-ad')) && /Read directory on User Management/.test(await txt('#cn-ad')), 'Active Directory: users read a month ago is stale, with what to press');
    ok(/380 computers/.test(await txt('#cn-ec')) && /1\/1 connected/.test(await txt('#cn-ec')), 'Endpoint Central connected');
    ok(/token expired/.test(await txt('#cn-backup')) && /No connection yet/.test(await txt('#cn-storage')) && await page.$('#cn-storage a[href="storage.html"].btn'), 'backup failing, storage not set up with its set-up link');
    const att2 = await txt('#needs'); ok(/Veeam-HQ/.test(att2) && /configured, not enabled/.test(att2) && /Microsoft 365|Tenant/.test(att2), 'needs attention includes the new integrations');
    ok(!(await page.$('#cn-m365 [data-act=test]')) && !(await page.$('#cn-m365 [data-act=del]')), 'no Test or Remove where the set-up lives on another page');
    ok(/Feeds:.*User Management.*Access Reviews/.test(await txt('#cn-ad')), 'what AD feeds');
    // the wizard
    await page.click('#cn-virt [data-act=add]'); await page.waitForSelector('[data-wz=next]');
    ok(/Platform/.test(await txt('.steps')) && (await page.$$('input[name=wz-kind]')).length === 3, 'step 1: three platforms');
    await page.click('label:has(input[name=wz-kind][value=vcenter])'); await page.click('[data-wz=next]');
    ok(/Global Permissions/.test(await txt('#modal')) && /Read-only/.test(await txt('#modal')) && /svc-zyberon-ro@vsphere.local/.test(await txt('#wz-sug')), 'step 2: the read-only account, step by step');
    ok(await page.$eval('#wz-n2', (b) => b.disabled), 'Next waits until the account exists');
    await page.check('#wz-done'); ok(!(await page.$eval('#wz-n2', (b) => b.disabled)), 'Next enabled'); await page.click('#wz-n2');
    await page.fill('#wz-url', 'http://vc-new.synthetic.test'); await page.fill('#wz-user', 'svc-zyberon-ro@vsphere.local'); await page.fill('#wz-pass', 'Synthetic-Pass-1'); await page.click('[data-wz=connect]');
    ok(await wait(() => /https:\/\/name-or-IP/.test([...document.querySelectorAll('.toast-zyb')].map((t) => t.textContent).join(' '))), 'plain http refused before anything is sent');
    ok(!calls.some((c) => c[1] === '/api/itam/virt' && c[0] === 'POST'), 'nothing posted');
    await page.fill('#wz-url', 'https://vc-new.synthetic.test'); await page.click('[data-wz=connect]');
    ok(await wait(() => /password was refused/.test(document.getElementById('modal').innerText)), 'a refused login explained with the fix');
    ok(calls.find((c) => c[1] === '/api/itam/virt' && c[0] === 'POST')[2].label === 'vc-new.synthetic.test', 'name taken from the address');
    await page.fill('#wz-pass', 'Synthetic-Pass-2'); await page.click('[data-wz=connect]');
    ok(await wait(() => document.getElementById('wz-cert') && /AB:CD:EF:12:34:56:78:90/.test(document.getElementById('wz-cert').innerText)), 'untrusted certificate shown with its fingerprint');
    ok(calls.filter((c) => c[1] === '/api/itam/virt' && c[0] === 'POST').every((c) => c[2].id === undefined || c[2].id === 'vp_new'), 'the second try updates the same connection');
    await page.click('[data-wz=pin]');
    ok(await wait(() => /Read 3 host\(s\) and 42 VM\(s\)/.test(document.getElementById('modal').innerText)), 'pinned, tested and first sync read');
    const m = await txt('#modal'); ok(/Certificate pinned/.test(m) && /Signed in with the read-only account · vCenter 8.0.2/.test(m) && /42 VMs/.test(m) && /45 Added to IT Asset Management/.test(m), 'step 4: the result');
    ok(calls.find((c) => /\/pin$/.test(c[1]))[2].fingerprint === 'AB:CD:EF:12:34:56:78:90', 'the fingerprint shown is the one pinned');
    ok(!calls.some((c) => JSON.stringify(c[2]).includes('Synthetic-Pass') && !(c[1] === '/api/itam/virt')), 'the password goes only to the save call');
    ok(!dialogs, 'no browser pop-ups');
    await page.click('[data-wz=close]'); ok(await wait(() => /vc-new\.synthetic\.test/.test(document.getElementById('cn-virt').innerText) && /3 hosts, 42 VMs/.test(document.getElementById('cn-virt').innerText)), 'the new connection on the card');
    // Kaspersky Security Center
    const toastIs = (re) => wait((r) => new RegExp(r).test([...document.querySelectorAll('.toast-zyb')].map((t) => t.textContent).join(' ')), re.source);
    await page.click('#cn-ksc [data-act=add]'); await page.waitForSelector('#gz-n');
    ok(/Auditor/.test(await txt('#modal')) && /13299/.test(await txt('#modal')) && /openssl s_client/.test(await txt('#modal')), 'KSC: read-only Auditor role, the port and the fingerprint command');
    ok(await page.$eval('#gz-n', (b) => b.disabled), 'KSC: Next waits for the account'); await page.check('#gz-done'); await page.click('#gz-n');
    await page.fill('#gz-host', 'https://ksc.synthetic.test'); await page.fill('#gz-user', 'svc-zyberon-ro'); await page.fill('#gz-password', 'Synthetic-KSC-1'); await page.click('#gz-go');
    ok(await toastIs(/without https/), 'KSC: a URL instead of a host refused');
    await page.fill('#gz-host', 'ksc.synthetic.test'); await page.fill('#gz-fingerprint256', 'AB:CD'); await page.click('#gz-go');
    ok(await toastIs(/64 hex characters/), 'KSC: a short fingerprint refused');
    const FP = Array.from({ length: 32 }, (_, i) => (i + 16).toString(16).toUpperCase().padStart(2, '0')).join(':');
    await page.fill('#gz-fingerprint256', FP); await page.click('#gz-go');
    ok(await wait(() => /does not resolve on the platform server \(DNS\)/.test(document.getElementById('modal').innerText)), 'KSC: a DNS failure explained with the fix');
    await page.fill('#gz-password', 'Synthetic-KSC-1'); await page.click('#gz-go');
    ok(await wait(() => /Signed in - 120 hosts in KSC/.test(document.getElementById('modal').innerText) && /First read done/.test(document.getElementById('modal').innerText)), 'KSC: signed in, first read');
    const kc = calls.filter((c) => /\/ksc\/servers\/ksc-ksc-synthetic-test\/credentials$/.test(c[1])).pop();
    ok(kc && kc[2].fingerprint256 === FP && kc[2].password === 'Synthetic-KSC-1', 'KSC: the fingerprint pinned with the sealed password');
    ok(!calls.some((c) => /\/ksc\/servers$/.test(c[1]) && JSON.stringify(c[2]).includes('Synthetic-KSC')), 'KSC: the password is not in the connection record');
    ok(/120/.test(await txt('#modal')) && await page.$('#modal a[href="ai-ksc-engineer.html"]'), 'KSC: result and where to look');
    await page.click('[data-gz=close]'); ok(await wait(() => /ksc\.synthetic\.test/.test(document.getElementById('cn-ksc').innerText)), 'KSC: the connection on its card');
    // Zscaler
    await page.click('#cn-zscaler [data-act=add]'); await page.waitForSelector('#gz-n');
    ok(/View Only/.test(await txt('#modal')) && /API Key Management/.test(await txt('#modal')) && /cannot use SAML/.test(await txt('#modal')), 'Zscaler: the read-only role, the API key and no SAML');
    await page.check('#gz-done'); await page.click('#gz-n');
    await page.fill('#gz-label', 'Synthetic Tenant'); await page.fill('#gz-username', 'svc-ro@synthetic.test'); await page.fill('#gz-apiKey', 'synthetic-key'); await page.fill('#gz-password', 'Synthetic-ZS-1'); await page.fill('#gz-customerId', '1234');
    await page.click('#gz-go'); ok(await toastIs(/client ID and secret/), 'Zscaler: ZPA needs all three fields');
    await page.fill('#gz-clientId', 'cid'); await page.fill('#gz-clientSecret', 'bad'); await page.click('#gz-go');
    ok(await wait(() => /ZIA: signed in/.test(document.getElementById('modal').innerText) && /First read done/.test(document.getElementById('modal').innerText)), 'Zscaler: ZIA signed in and first read');
    const zm = await txt('#modal'); ok(/ZPA: HTTP 401 invalid client secret/.test(zm) && /The account was refused/.test(zm), 'Zscaler: the ZPA failure explained');
    ok(/900/.test(zm) && /url categories/.test(zm), 'Zscaler: what was read');
    ok(calls.find((c) => c[1] === '/api/soc/zscaler/tenants')[2].id === 'synthetic-tenant', 'Zscaler: tenant id from the name');
    await page.click('[data-gz=close]');
    ok(!dialogs, 'still no browser pop-ups');
    // the summary strip: every connection readable on one line, never squeezed into a narrow column
    await wait(() => [...document.querySelectorAll('#summary .cn-sum')].filter((e) => e.getBoundingClientRect().width > 0).length >= 15);
    const sw = await page.$$eval('#summary .cn-sum', (els) => els.map((e) => [e.getBoundingClientRect().width, e.querySelector('.small').getBoundingClientRect().height]));
    ok(sw.length >= 15 && sw.every((x) => x[0] >= 200 && x[1] < 30), 'summary: ' + sw.length + ' tiles, each at least 200 px wide with its status on one line: ' + JSON.stringify(sw.slice(0, 3)));
    // Connect Active Directory: domain -> domain controllers -> certificate by fingerprint -> account tested -> import
    await page.click('#cn-ad [data-act=add]'); await page.waitForSelector('#ad-q');
    await page.click('[data-ad=find]'); ok(await toastIs(/Type the domain name/), 'AD: nothing typed - what to type');
    // what the administrator knows is a domain controller's IP address: the domain and every DC are found through it
    await page.fill('#ad-q', '10.20.0.11'); await page.fill('#ad-manual', '10.20.0.10'); await page.click('[data-ad=find]'); await page.waitForSelector('[data-adsrv]');
    const dsc = calls.filter((c) => c[1] === '/api/itam/ad-connect/discover').pop()[2]; ok(dsc.domain === '10.20.0.11' && dsc.hints.join() === '10.20.0.10', 'AD by IP: both addresses sent: ' + JSON.stringify(dsc));
    let am = await txt('#modal'); ok(/Domain: synthetic\.test/.test(am) && /LDAPS answers/.test(am) && /firewall blocks only 636/.test(am) && /Enable-NetFirewallRule/.test(am) && /636 timeout · 389 open · 88 open · 53 open/.test(am) && !!(await page.$('[data-addiag="only_636_blocked"]')) && /no LDAPS certificate/.test(am) && /closes it at the TLS handshake/.test(am) && /by address/.test(am) && /10\.20\.0\.10 dc01\.synthetic\.test dc01/.test(am), 'AD by IP: the domain, each DC with its address and LDAPS state, the /etc/hosts lines: ' + am.slice(0, 300));
    ok(/TLS 1\.2 with DHE only/.test(am) && /1024-bit group/.test(am) && /ECDHE cipher suites/.test(am), 'AD: a DC offering only DHE - said, with the fix');
    ok((await page.$$('[data-adsrv]:checked')).length === 1 && await page.$eval('[data-adsrv="dc01.synthetic.test"]', (x) => x.checked) && await page.$eval('#ad-manual', (x) => x.value) === '', 'AD by IP: only the DC answering on LDAPS chosen; the typed address folded into the list');
    await page.click('#modal details summary'); ok(/as DNS server\) lists 2/.test(await txt('#modal details')), 'AD by IP: how the platform looked');
    await page.click('[data-ad=next1]'); await wait(() => !!document.querySelector('[data-ad=next2]'));
    const cb = calls.filter((c) => c[1] === '/api/itam/ad-connect/certificate').pop()[2]; ok(cb.server === 'dc01.synthetic.test' && cb.ip === '10.20.0.10', 'AD by IP: the certificate read at the address, as the name: ' + JSON.stringify(cb));
    await page.click('[data-ad=close]'); await page.click('#cn-ad [data-act=add]'); await page.waitForSelector('#ad-q');
    await page.fill('#ad-q', 'synthetic.test'); await page.click('[data-ad=find]'); await page.waitForSelector('[data-adsrv]');
    ok((await page.$$('[data-adsrv]')).length === 3 && (await page.$$('[data-adsrv]:checked')).length === 2, 'AD: domain controllers found in DNS, the first two chosen');
    await page.click('[data-ad=next1]'); ok(await wait(() => /11:22:33:44:SYN/.test(document.getElementById('modal').innerText)), 'AD: the root CA with its SHA-256 fingerprint');
    ok(/certlm\.msc/.test(await txt('#modal')) && /name matches/.test(await txt('#modal')) && await page.$eval('[data-ad=next2]', (b) => b.disabled), 'AD: how to compare it; Next waits for the confirmation');
    await page.check('#ad-trust'); await page.click('[data-ad=next2]'); await page.waitForSelector('#ad-user');
    ok(/New-ADUser svc-zyberon-read/.test(await txt('#modal')) && /refuses privileged accounts/.test(await txt('#modal')), 'AD: how to create a normal read-only account');
    await page.fill('#ad-user', 'svc-read@synthetic.test'); await page.fill('#ad-pw', 'Synthetic-AD-Pass'); await page.click('[data-ad=test]');
    ok(await wait(() => /user name or password is wrong \(AD code 52e\)/.test(document.getElementById('modal').innerText)), 'AD: a wrong password explained');
    ok(await page.$eval('[data-ad=next3]', (b) => b.disabled), 'AD: Next waits for a successful test');
    await page.click('[data-ad=test]'); ok(await wait(() => /Signed in/.test(document.getElementById('modal').innerText) && /420 people, 401 enabled/.test(document.getElementById('modal').innerText)), 'AD: the retry keeps the password; signed in, people counted');
    const tc = calls.filter((c) => c[1] === '/api/itam/ad-connect/test').pop()[2];
    ok(tc.ca_pem === ROOTPEM && tc.servers.join('|') === 'dc01.synthetic.test|dc02.synthetic.test' && tc.user === 'svc-read@synthetic.test', 'AD: tested with the confirmed CA and the chosen domain controllers');
    await page.click('[data-ad=next3]'); await page.fill('#ad-group', 'SENTRA-Platform-Users'); await page.selectOption('#ad-auto', '12'); await page.click('[data-ad=save]');
    ok(await wait(() => /Active Directory connected/.test(document.getElementById('modal').innerText)), 'AD: connected and imported');
    const dm = await txt('#modal'); ok(/3 People imported/.test(dm) && /1 Privileged/.test(dm) && /every 12 h/.test(dm) && await page.$('#modal a[href="sso-access.html"]'), 'AD: what was imported and what to do next');
    ok(calls.find((c) => c[1] === '/api/itam/ad-directory/settings')[2].group === 'SENTRA-Platform-Users' && calls.find((c) => c[1] === '/api/itam/ad-directory/settings')[2].auto_hours === 12, 'AD: the import group and the re-read saved');
    ok(!calls.some((c) => !/ad-connect\/(test|save)$/.test(c[1]) && JSON.stringify(c[2]).includes('Synthetic-AD-Pass')), 'AD: the password goes only to test and save');
    await page.click('[data-ad=close]');
    // a domain controller typed as an IP address (the certificate is for its name)
    await page.click('#cn-ad [data-act=add]'); await page.waitForSelector('#ad-manual');
    await page.fill('#ad-q', 'synthetic.test'); await page.fill('#ad-manual', '192.168.12.51'); await page.click('[data-ad=next1]');
    ok(await wait(() => /You typed an IP address\. The certificate is for dc01\.synthetic\.test/.test(document.getElementById('modal').innerText)), 'AD by IP: the name from the certificate is shown');
    await page.check('#ad-trust'); await page.click('[data-ad=next2]'); await page.waitForSelector('#ad-user');
    await page.fill('#ad-user', 'SYNTHETIC\\svc-read'); await page.fill('#ad-pw', 'Synthetic-AD-Pass'); await page.click('[data-ad=test]');
    ok(await wait(() => /Signed in/.test(document.getElementById('modal').innerText)), 'AD by IP: signed in');
    const ipt = calls.filter((c) => c[1] === '/api/itam/ad-connect/test').pop()[2];
    ok(ipt.servers.length === 1 && ipt.servers[0].name === 'dc01.synthetic.test' && ipt.servers[0].ip === '192.168.12.51' && ipt.user === 'SYNTHETIC\\svc-read', 'AD by IP: the IP dialled, the certificate verified as its name: ' + JSON.stringify(ipt.servers));
    await page.click('[data-ad=close]');
    // names, IP addresses or both; a name the platform cannot resolve gets its IP; a dead one is removed
    await page.click('#cn-ad [data-act=add]'); await page.waitForSelector('#ad-manual');
    await page.fill('#ad-q', 'synthetic.test'); await page.fill('#ad-manual', '192.168.12.51, dc09.synthetic.test dc66.synthetic.test'); await page.click('[data-ad=next1]');
    ok(await wait(() => /dc09\.synthetic\.test - the platform server's DNS cannot resolve this name/.test(document.getElementById('modal').innerText)), 'mixed list: a name that does not resolve asks for its IP');
    ok(/dc66\.synthetic\.test - dc66\.synthetic\.test refused the connection/.test(await txt('#modal')) && await page.$eval('[data-ad=next2]', (b) => b.disabled), 'mixed list: a dead server named, and Next waits');
    await page.click('[data-adrm="dc66.synthetic.test"]'); await page.waitForSelector('[data-ipfor]');
    await page.fill('[data-ipfor="dc09.synthetic.test"]', 'not-an-ip'); await page.click('[data-ad=useip]'); ok(await toastIs(/Enter an IP address/), 'mixed list: a bad IP refused');
    await page.fill('[data-ipfor="dc09.synthetic.test"]', '10.0.0.9'); await page.click('[data-ad=useip]');
    ok(await wait(() => /You typed an IP address/.test(document.getElementById('modal').innerText) && !document.querySelector('[data-ipfor]')), 'mixed list: every server answered');
    await page.check('#ad-trust'); await page.click('[data-ad=next2]'); await page.waitForSelector('#ad-user');
    await page.fill('#ad-user', 'svc-read@synthetic.test'); await page.fill('#ad-pw', 'Synthetic-AD-Pass'); await page.click('[data-ad=test]');
    await wait(() => /Signed in/.test(document.getElementById('modal').innerText));
    const mx = calls.filter((c) => c[1] === '/api/itam/ad-connect/test').pop()[2].servers;
    ok(JSON.stringify(mx) === JSON.stringify([{ name: 'dc01.synthetic.test', ip: '192.168.12.51' }, { name: 'dc09.synthetic.test', ip: '10.0.0.9' }]), 'mixed list: an IP verified as its certificate name, a name dialled at its IP, the dead one gone: ' + JSON.stringify(mx));
    await page.click('[data-ad=close]');
    // STOPGAP: domain controllers with their own self-signed certificates - pinned by fingerprint with an end date, never a CA asked for
    await page.click('#cn-ad [data-act=add]'); await page.waitForSelector('#ad-manual');
    await page.fill('#ad-q', 'synthetic.test'); await page.fill('#ad-manual', 'ss1.synthetic.test, ss9.synthetic.test'); await page.click('[data-ad=next1]');
    await page.waitForSelector('[data-pincard="ss9.synthetic.test"]');
    let pm = await txt('#modal'); ok(/Stopgap - pin each certificate/.test(pm) && /A1:00:00/.test(pm) && /2048-bit RSA, SHA256/.test(pm) && /cannot be pinned: a 1024-bit key/.test(pm) && !(await page.$('#ad-pem')), 'pin: each DC\'s fingerprint, strength, the weak one refused, no CA asked for');
    ok(await page.$eval('[data-ad=next2]', (b) => b.disabled) && !(await page.$('[data-pin="ss9.synthetic.test"]')), 'pin: Next waits; the weak certificate has no pin box');
    ok(/New-SelfSignedCertificate .*-KeyLength 2048 -HashAlgorithm SHA256 -Provider "Microsoft Software Key Storage Provider"/.test(await page.$eval('#modal details', (d) => d.textContent)), 'pin: how to make the certificate on a DC');
    await page.click('[data-pin="ss1.synthetic.test"]');
    ok(await page.$eval('[data-ad=next2]', (b) => b.disabled), 'pin: one DC still unpinnable - Next stays off');
    await page.click('[data-ad=close]'); await page.click('#cn-ad [data-act=add]'); await page.waitForSelector('#ad-manual');
    await page.fill('#ad-q', 'synthetic.test'); await page.fill('#ad-manual', 'ss1.synthetic.test'); await page.click('[data-ad=next1]'); await page.waitForSelector('[data-pin="ss1.synthetic.test"]');
    const pu = await page.$eval('#ad-pinuntil', (e) => [e.value, e.max]); ok(/^\d{4}-\d{2}-\d{2}$/.test(pu[0]) && pu[0] < pu[1], 'pin: an end date proposed, at most three months: ' + pu.join(' / '));
    await page.check('[data-pin="ss1.synthetic.test"]'); ok(!(await page.$eval('[data-ad=next2]', (b) => b.disabled)), 'pin: confirmed - Next');
    await page.fill('#ad-pinuntil', '2030-01-01'); await page.click('[data-ad=next2]'); ok(await toastIs(/end date within three months/), 'pin: an end date too far refused');
    await page.fill('#ad-pinuntil', pu[0]); await page.click('[data-ad=next2]'); await page.waitForSelector('#ad-user');
    await page.fill('#ad-user', 'svc-read@synthetic.test'); await page.fill('#ad-pw', 'Synthetic-AD-Pass'); await page.click('[data-ad=test]');
    await wait(() => /Signed in/.test(document.getElementById('modal').innerText));
    const pt = calls.filter((c) => c[1] === '/api/itam/ad-connect/test').pop()[2];
    ok(pt.pins && pt.pins['ss1.synthetic.test'] === 'A1' + ':00'.repeat(31) && pt.pin_until === pu[0] && pt.ca_pem === undefined, 'pin: the test is sent with the pin and its end date, no CA: ' + JSON.stringify({ pins: pt.pins, pin_until: pt.pin_until, ca: pt.ca_pem }));
    await page.click('[data-ad=close]');
    // AD Management: switched off, then switched on through the wizard
    ok(/switched off - press Switch on/.test(await txt('#cn-admanage')), 'AD Management card: switched off, says what to press');
    await page.click('#cn-admanage [data-act=add]'); await page.waitForSelector('#gz-n');
    ok(/Delegate Control/.test(await txt('#modal')) && /Never make it a Domain Admin/.test(await txt('#modal')) && /DC=synthetic,DC=test/.test(await txt('#modal')), 'AD Management wizard: the delegated rights, not Domain Admin, the connection it uses');
    await page.check('#gz-done'); await page.click('#gz-n');
    await page.fill('#gz-protected', 'breakglass1, bad name!'); await page.click('#gz-go'); ok(await toastIs(/is not an AD user name/), 'AD Management: a bad protected name refused');
    await page.fill('#gz-protected', 'breakglass1, svc-backup'); await page.selectOption('#gz-delete', 'true'); await page.click('#gz-go');
    ok(await wait(() => /On - every change is approved by a second administrator/.test(document.getElementById('modal').innerText)), 'AD Management: directory tested, switched on');
    ok(ADM.enabled === true && ADM.delete_enabled === true && ADM.protected.join('|') === 'breakglass1|svc-backup', 'AD Management: settings saved as entered');
    ok(calls.some((c) => c[1] === '/api/itam/onboarding/ad/test'), 'AD Management: the directory connection tested first');
    await page.click('[data-gz=close]'); ok(await wait(() => /every change approved by a second administrator/.test(document.getElementById('cn-admanage').innerText)), 'AD Management card: on');
    // Set up single sign-on: provider -> connect and test -> AD groups to roles (proposed) -> switch on -> how to test
    await page.click('#cn-sso [data-act=add]'); await page.waitForSelector('input[name=sw-prov]');
    const s1 = await txt('#modal'); ok(/Set up single sign-on/.test(s1) && /Nobody gets a separate platform user name/.test(s1) && /Microsoft Entra ID · https:\/\/login\.microsoftonline\.com/.test(s1) && /1 group\(s\) mapped/.test(s1), 'SSO step 1: what it does, and what is set now');
    ok(await page.$eval('input[name=sw-prov][value=entra]', (r) => r.checked), 'SSO: the current provider is preselected');
    await page.check('input[name=sw-prov][value=adfs]'); await page.click('[data-sw=next]'); await page.waitForSelector('#sw-host');
    const s2 = await txt('#modal'); ok(/Server application accessing a web API/.test(s2) && /Token-Groups - Unqualified Names/.test(s2) && /\/auth\/sso\/callback/.test(s2), 'SSO step 2 (AD FS): what to prepare, with the redirect URI');
    ok(await page.$eval('[data-sw=next]', (b) => b.disabled), 'SSO: Next waits for a successful test');
    await page.fill('#sw-host', 'sts'); await page.fill('#sw-cid', '11111111-2222-3333-4444-555555555555'); await page.click('[data-sw=test]'); ok(await toastIs(/full name such as sts/), 'SSO: a short AD FS name refused');
    await page.fill('#sw-host', 'https://sts.synthetic.test/adfs'); await page.fill('#sw-cid', 'abc'); await page.click('[data-sw=test]'); ok(await toastIs(/Client ID: the GUID/), 'SSO: a client ID that is not a GUID refused');
    await page.fill('#sw-cid', '11111111-2222-3333-4444-555555555555'); await page.click('[data-sw=test]'); ok(await toastIs(/The secret is required/), 'SSO: the secret asked for (the stored one belongs to Entra ID)');
    await page.fill('#sw-sec', 'Synthetic-ADFS-Secret'); await page.click('[data-sw=test]'); ok(await toastIs(/the https address registered/), 'SSO: a plain-http redirect URI refused');
    ok(!calls.some((c) => c[1] === '/auth/admin/sso'), 'SSO: nothing saved before the fields are right');
    await page.fill('#sw-red', 'https://soc.synthetic.test/auth/sso/callback'); await page.click('[data-sw=test]');
    ok(await wait(() => /does not trust the provider's certificate/.test(document.getElementById('modal').innerText)), 'SSO: an untrusted internal certificate explained with the fix');
    await page.fill('#sw-sec', 'Synthetic-ADFS-Secret'); await page.click('[data-sw=test]');
    ok(await wait(() => /Connected/.test(document.getElementById('modal').innerText) && /2 signing key/.test(document.getElementById('modal').innerText)), 'SSO: discovery and signing keys read');
    const sv = calls.filter((c) => c[1] === '/auth/admin/sso').pop()[2];
    ok(sv.provider === 'ADFS' && sv.issuer === 'https://sts.synthetic.test/adfs' && sv.roleClaim === 'groups' && /allatclaims/.test(sv.scopes) && sv.defaultRole === 'none' && sv.enabled === undefined, 'SSO: issuer, groups claim, unmapped denied, not switched on by saving');
    ok(sv.roleMap['SENTRA-SOC-Operators'] === 'operator' && SSO.hasSecret && !JSON.stringify(SSO).includes('Synthetic-ADFS'), 'SSO: existing mappings kept; the secret sealed, not echoed back');
    await page.click('[data-sw=next]'); await page.waitForSelector('#sw-q');
    await page.click('[data-sw=read]'); await page.waitForSelector('[data-swrole]');
    ok((await page.$$('[data-swrole]')).length === 2 && /means everyone - not allowed/.test(await txt('#modal')), 'SSO step 3: AD groups read; the broad group cannot get a role');
    await page.click('[data-sw=propose]'); ok(await toastIs(/Choose a role for at least one group/), 'SSO: proposing nothing refused');
    await page.selectOption('[data-swrole="CN=SENTRA-Platform-Admins,OU=Groups,DC=synthetic,DC=test"]', 'admin'); await page.fill('#sw-note', 'platform admins (synthetic)'); await page.click('[data-sw=propose]');
    ok(await wait(() => /proposed - proposed by syed/.test(document.getElementById('modal').innerText) && /A different administrator approves and applies it/.test(document.getElementById('modal').innerText)), 'SSO: proposed; a different administrator approves');
    const pp = calls.find((c) => c[1] === '/api/itam/sso-groups/propose')[2];
    ok(pp.mappings.length === 1 && pp.mappings[0].role === 'admin' && /SENTRA-Platform-Admins/.test(pp.mappings[0].group) && pp.note === 'platform admins (synthetic)', 'SSO: the proposal sent');
    ok(!calls.some((c) => c[1] === '/api/itam/sso-groups/settings'), 'SSO: the AD FS claim format (sAMAccountName) already set - not changed');
    await page.click('[data-sw=next]'); await page.waitForSelector('#sw-mfa');
    const s4 = await txt('#modal'); ok(/Identity provider connected: https:\/\/sts\.synthetic\.test\/adfs/.test(s4) && /1 AD group\(s\) mapped/.test(s4), 'SSO step 4: the checklist');
    await page.click('[data-sw=enable]'); ok(await wait(() => /Test with one person from each group/.test(document.getElementById('modal').innerText)), 'SSO: switched on, how to test');
    const on = calls.filter((c) => c[1] === '/auth/admin/sso').pop()[2]; ok(on.enabled === true && on.defaultRole === 'none' && !('clientSecret' in on) && on.roleMap['SENTRA-SOC-Operators'] === 'operator', 'SSO: switched on with the mapping and deny-unmapped, no secret resent');
    ok(await page.$('#modal a[href="identity-signin.html"]'), 'SSO: break-glass advice links Identity & Sign-in');
    await page.click('[data-sw=close]'); ok(await wait(() => /ADFS/.test(document.getElementById('cn-sso').innerText) && !/not enabled/.test(document.getElementById('cn-sso').innerText)), 'SSO: the card shows AD FS, switched on');
    // in Arabic: the set-up steps and the labels
    await page.evaluate(() => localStorage.setItem('zyb-dash-prefs', JSON.stringify({ lang: 'ar' }))); await page.reload(); await page.waitForSelector('#cn-ksc [data-act=add]');
    await page.click('#cn-ksc [data-act=add]'); await page.waitForSelector('#gz-n');
    const arTxt = await txt('#modal'); ok(/ربط Kaspersky Security Center/.test(arTxt) && /المستخدمون والأدوار/.test(arTxt) && /حساب القراءة فقط/.test(arTxt) && /التالي/.test(arTxt), 'the Kaspersky wizard in Arabic');
    await page.click('[data-gz=close]'); await page.evaluate(() => localStorage.setItem('zyb-dash-prefs', JSON.stringify({ lang: 'en' })));
    // H3C switches: their own card; SNMPv3 + SSH; the SSH host key confirmed in the hub's own modal, then the first read
    await page.click('#cn-net [data-act=add]'); await page.waitForSelector('#mf select[name=vendor]');
    ok(!(await page.$('#mf select[name=vendor] option[value="h3c-comware"]')) && /H3C switches have their own card/.test(await page.textContent('#modal')), 'the generic card points to the H3C card');
    await page.click('#mcancel');
    ok(await wait(() => !!document.getElementById('cn-h3c')) && /H3C switches/.test(await txt('#cn-h3c')), 'a separate H3C switches card');
    // the card's "Set up" opens the H3C Switch Manager - never the text of a helper function (a bug from the field: the card's
    // set-up-commands helper was also called "setup", so the button's address was the function's source and opening it failed)
    { const sh = await page.$$eval('#cn-h3c .card-footer a.btn', (A) => A.map((a) => a.getAttribute('href')));
      ok(sh.length === 1 && sh[0] === 'h3c-switches.html' && /Set up on H3C Switch Manager/.test(await txt('#cn-h3c .card-footer')), 'H3C card: Set up opens h3c-switches.html: ' + JSON.stringify(sh).slice(0, 120));
      ok(await page.$$eval('.card-footer a.btn', (A) => A.every((a) => /^[a-z0-9-]+\.html([?#].*)?$/i.test(a.getAttribute('href')))), 'every card\'s Set up is a page address'); }
    ok(!!(await page.$('#cn-h3cwlc')) && (await page.$eval('#cn-h3cwlc .card-footer a.btn', (a) => a.getAttribute('href'))) === 'h3c-wireless.html' && /H3C wireless controllers/.test(await txt('#cn-h3cwlc')), 'an H3C wireless controllers card that opens H3C Wireless');
    // Sync now on a connected controller (from the field: "the H3C wireless controller has to be synced"): it reads every table now
    ok(!!(await page.$('#cn-h3cwlc [data-act="x-syncnow"][data-id="wx-syn"]')), 'a connected controller offers Sync now');
    await page.click('#cn-h3cwlc [data-act="x-syncnow"][data-id="wx-syn"]');
    ok(await wait(() => /Read: \d+ APs/.test(document.body.innerText)) && calls.some((c) => c[1] === '/api/soc/netops/h3c-wlan/controllers/wx-syn/read'), 'Sync now reads the controller and says what it read');
    await page.waitForTimeout(4800); await page.$$eval('.toast-zyb', (x) => x.forEach((e) => e.remove()));
    // the wireless controller's SSH port (from the field: SSH to the controller timed out - the form had no port, and the message
    // pointed at "display public-key", which prints no fingerprint): the port is checked, saved with the login, and a timeout says
    // the packets are dropped on the way and what to open
    await page.click('#cn-h3cwlc [data-act=add]'); await page.waitForSelector('#mf [name=ssh_port]');
    ok(await page.$eval('#mf [name=ssh_port]', (x) => x.value) === '22', 'the SSH port field, 22 by default');
    await page.fill('#mf [name=name]', 'wx-dropped'); await page.fill('#mf [name=ip]', '10.0.10.10'); await page.fill('#mf [name=ssh_user]', 'zyb-ro'); await page.fill('#mf [name=ssh_password]', 'Synthetic-ro-1');
    await page.fill('#mf [name=ssh_port]', '70000'); await page.click('#msave'); ok(await wait(() => /SSH port: a number from 1 to 65535/.test(document.body.innerText)) && !calls.some((c) => /wx-dropped\/credentials$/.test(c[1])), 'a bad port: refused, nothing sent');
    await page.fill('#mf [name=ssh_port]', '2222'); await page.click('#msave');
    ok(await wait(() => /cannot reach SSH on 10\.0\.10\.10:2222: packets are dropped on the way.*TCP 2222.*ssh server acl.*ssh server enable/.test(document.body.innerText)), 'a timeout: dropped on the way, what to open and check');
    const wc = calls.filter((c) => /wx-dropped\/credentials$/.test(c[1])).pop(); ok(wc && wc[2].ssh.port === 2222 && wc[2].ssh.username === 'zyb-ro', 'the port saved with the login: ' + JSON.stringify(wc && Object.assign({}, wc[2].ssh, { password: wc && wc[2].ssh.password ? '(set)' : '' })));
    await page.waitForTimeout(4800); await page.$$eval('.toast-zyb', (x) => x.forEach((e) => e.remove()));
    await page.click('#cn-h3c [data-act=add]'); await page.waitForSelector('#mf select[name=role]');
    ok(/SSH read-only user - enough on its own/.test(await page.$eval('#mf', (f) => f.innerText)) && /SNMPv3 user \(optional\)/.test(await page.$eval('#mf', (f) => f.innerText)), 'SSH first, SNMP optional');
    await page.fill('#mf [name=name]', 'SW-SYN-NONE'); await page.fill('#mf [name=ip]', '10.99.0.4'); await page.click('#msave');
    ok(await wait(() => /A read-only SSH user/.test(document.body.innerText)) && !calls.some((c) => c[1] === '/api/soc/netops/devices' && c[0] === 'POST' && c[2].id === 'sw-syn-none'), 'neither SSH nor SNMP: refused, nothing sent');
    await page.fill('#mf [name=name]', 'SW-SYN-CORE-01'); await page.fill('#mf [name=ip]', '10.99.0.2'); await page.fill('#mf [name=site]', 'HQ (synthetic)'); await page.selectOption('#mf [name=role]', 'core');
    await page.fill('#mf [name=snmp_user]', 'ro-snmp'); await page.fill('#mf [name=snmp_auth]', 'Synthetic-Auth-1'); await page.fill('#mf [name=snmp_priv]', 'Synthetic-Priv-1');
    await page.fill('#mf [name=ssh_user]', 'ro-ssh'); await page.fill('#mf [name=ssh_password]', 'Synthetic-Ssh-1'); await page.click('#msave');
    ok(await wait(() => /SyntheticH3cHostKey/.test((document.getElementById('modal') || {}).innerText || '')), 'the SSH host key shown to confirm');
    const dv0 = calls.filter((c) => c[1] === '/api/soc/netops/devices' && c[0] === 'POST').pop(), cr = calls.find((c) => /sw-syn-core-01\/credentials$/.test(c[1]));
    ok(dv0 && dv0[2].id === 'sw-syn-core-01' && dv0[2].vendor === 'h3c-comware' && dv0[2].role === 'core' && dv0[2].poll.snmp === true, 'added as an H3C core switch, the id from the name');
    ok(cr && cr[2].ssh.username === 'ro-ssh' && cr[2].snmp.version === '3' && cr[2].snmp.authProto === 'sha', 'SNMPv3 and the SSH login sent');
    ok(!calls.some((c) => /ssh\/trust$/.test(c[1])), 'not trusted before the person confirms');
    await page.selectOption('#mf [name=ok]', 'yes'); await page.click('#msave');
    for (let i = 0; i < 50 && !calls.some((c) => /h3c\/switches\/sw-syn-core-01\/read$/.test(c[1])); i++) await page.waitForTimeout(100);
    ok(calls.some((c) => /h3c\/switches\/sw-syn-core-01\/read$/.test(c[1])), 'trusted, then the first read');
    ok(calls.find((c) => /ssh\/trust$/.test(c[1]))[2].fingerprint === 'SHA256:SyntheticH3cHostKey0123456789abcdefABCDEF', 'the key that was shown is the key trusted');
    ok(await wait(() => /host key trusted/.test(document.getElementById('cn-h3c').innerText) && /96 ports, 14 VLANs/.test(document.getElementById('cn-h3c').innerText)), 'on the card: host key trusted, ports and VLANs');
    // a switch with no login (it came from Asset Discovery - logins are never copied): Add SSH login, then confirm its host key, then read
    NET.push({ id: 'sw-syn-synced', name: 'SW-SYN-SYNCED', vendor: 'h3c-comware', ip: '10.99.0.20', role: 'access', credentials: { snmp: 'v3' } });
    NET.push({ id: 'sw-syn-nokey', name: 'SW-SYN-NOKEY', vendor: 'h3c-comware', ip: '10.99.0.21', role: 'access', credentials: { ssh: 'user ro' } });
    NET[NET.length - 2].credentials = {};
    await page.reload(); await page.waitForSelector('#cn-h3c');
    ok(await wait(() => !!document.querySelector('#cn-h3c [data-act="x-sshlogin"][data-id="sw-syn-synced"]')) && !(await page.$('#cn-h3c [data-act="x-sshlogin"][data-id="sw-syn-core-01"]')), 'Add SSH login only on a switch without an SSH login');
    ok(!!(await page.$('#cn-h3c [data-act="x-hostkey"][data-id="sw-syn-nokey"]')) && !(await page.$('#cn-h3c [data-act="x-hostkey"][data-id="sw-syn-synced"]')), 'Confirm host key only on a switch with a login and an untrusted key');
    ok(/no SSH or SNMP login - press Add SSH login/.test(await txt('#cn-h3c')), 'the row says what to press');
    await page.click('#cn-h3c [data-act="x-sshlogin"][data-id="sw-syn-synced"]'); await page.waitForSelector('#mf [name=ssh_user]');
    await page.fill('#mf [name=ssh_user]', 'bad user'); await page.fill('#mf [name=ssh_password]', 'x'); await page.click('#msave');
    ok(await wait(() => /SSH user: letters/.test(document.body.innerText)) && !calls.some((c) => /sw-syn-synced\/credentials$/.test(c[1])), 'a bad user name: refused, nothing sent');
    await page.fill('#mf [name=ssh_user]', 'zyb-ro'); await page.fill('#mf [name=ssh_password]', 'Synthetic-Ssh-3'); await page.click('#msave');
    ok(await wait(() => /SyntheticH3cHostKey/.test((document.getElementById('modal') || {}).innerText || '')), 'then its host key shown to confirm');
    const lc = calls.filter((c) => /sw-syn-synced\/credentials$/.test(c[1])).pop(); ok(lc && lc[2].ssh.username === 'zyb-ro' && !('snmp' in lc[2]), 'only the SSH login sent (a stored SNMP login is kept)');
    await page.selectOption('#mf [name=ok]', 'yes'); await page.click('#msave');
    for (let i = 0; i < 50 && !calls.some((c) => /h3c\/switches\/sw-syn-synced\/read$/.test(c[1])); i++) await page.waitForTimeout(100);
    ok(calls.some((c) => /ssh\/trust$/.test(c[1]) && /sw-syn-synced/.test(c[1])) && calls.some((c) => /h3c\/switches\/sw-syn-synced\/read$/.test(c[1])), 'trusted, then read');
    ok(await wait(() => !document.querySelector('#cn-h3c [data-act="x-sshlogin"][data-id="sw-syn-synced"]')), 'the button goes once the login is there');
    await page.click('#cn-h3c [data-act="x-hostkey"][data-id="sw-syn-nokey"]'); ok(await wait(() => /SyntheticH3cHostKey/.test((document.getElementById('modal') || {}).innerText || '')), 'Confirm host key: the key shown');
    await page.selectOption('#mf [name=ok]', 'no'); await page.click('#msave'); await page.waitForTimeout(300); ok(!calls.some((c) => /sw-syn-nokey\/ssh\/trust$/.test(c[1])), 'not confirmed: not trusted');
    // syslog and sFlow on the H3C card: the state per switch, the switch-side commands, the SIEM side registered in one go
    ok(/syslog: not set up/.test(await txt('#cn-h3c')) && /sFlow: flow collection is off/.test(await txt('#cn-h3c')), 'the card: syslog and sFlow state per switch');
    await page.click('#cn-h3c [data-act="x-syslog"][data-id="sw-syn-core-01"]'); await page.waitForSelector('#mf select[name=site]');
    ok(/info-center loghost 10\.0\.0\.50 port 5514/.test(await page.textContent('#modal')) && /undo info-center loghost/.test(await page.textContent('#modal')), 'syslog: the commands and the rollback');
    await page.selectOption('#mf [name=site]', 'dc'); await page.click('#msave');
    ok(await wait(() => /syslog: registered, waiting/.test(document.getElementById('cn-h3c').innerText)), 'syslog: registered, on the card');
    const ob = calls.find((c) => c[1] === '/api/soc/onboard/sources' && c[0] === 'POST'); ok(ob && ob[2].kind === 'h3c-comware' && ob[2].match_ip === '10.99.0.2' && ob[2].site === 'dc' && ob[2].id === 'sw-sw-syn-core-01', 'syslog: an H3C log source for the switch\'s IP and site');
    await page.click('#cn-h3c [data-act="x-syslog"][data-id="sw-syn-core-01"]'); await page.waitForSelector('#msave'); ok(!(await page.$('#mf select[name=reg]')) && /registered, waiting/.test(await page.textContent('#modal')), 'syslog: once registered, only the commands'); await page.click('#mcancel');
    await page.click('#cn-h3c [data-act="x-sflow"][data-id="sw-syn-core-01"]'); await page.waitForSelector('#mf select[name=allow]');
    ok(/sflow collector 1 ip 10\.0\.0\.50 port 6343/.test(await page.textContent('#modal')) && /sflow sampling-rate 4096/.test(await page.textContent('#modal')), 'sFlow: the commands on the uplinks');
    await page.selectOption('#mf [name=on]', 'yes'); await page.click('#msave');
    ok(await wait(() => /sFlow: allowed, nothing yet/.test(document.getElementById('cn-h3c').innerText)), 'sFlow: allowed and collection on, on the card');
    const ex = calls.find((c) => c[1] === '/api/soc/netflow/exporters'); ok(ex && ex[2].ip === '10.99.0.2' && ex[2].sampling === 4096 && calls.some((c) => c[1] === '/api/soc/netflow/settings' && c[2].enabled === true), 'sFlow: the exporter allowed with its sampling, the listeners on');
    ok(!dialogs, 'still no browser pop-ups');
    // FortiGate syslog and flows: the FortiManager fleet in one go; a standalone FortiGate known by a DDNS name asks for its IP
    ok(await wait(() => !!document.querySelector('#cn-fmg [data-act="x-syslog"]')), 'FortiManager: Syslog and Flows buttons');
    await page.click('#cn-fmg [data-act="x-syslog"]'); await page.waitForSelector('#mf select[name=reg]');
    let mt = await page.textContent('#modal'); ok(/FGT-HQ-SYN/.test(mt) && /FGT-JED-SYN/.test(mt) && !/FGT-BR-SYN/.test(mt) && /config log syslogd2 setting/.test(mt) && /CLI template/.test(mt), 'the fleet: its FortiGates (not the standalone one), syslogd2, the CLI template note');
    ok(calls.some((c) => c[1] === '/api/soc/fortimanager/setup' && c[2].ip === '10.20.0.1' && c[2].fleet === '1'), 'the SIEM address from one FortiGate, as a fleet template');
    await page.selectOption('#mf [name=site]', 'hq'); await page.click('#msave'); await page.waitForTimeout(500);
    const fs2 = calls.filter((c) => c[1] === '/api/soc/onboard/sources' && c[0] === 'POST' && c[2].kind === 'fortigate'); ok(fs2.length === 2 && fs2.map((c) => c[2].match_ip).join() === '10.20.0.1,10.30.0.1' && fs2[0][2].id === 'fgt-fgt-hq-syn', 'both FortiGates registered as FortiGate log sources by IP');
    await page.click('#cn-fmg [data-act="x-flows"]'); await page.waitForSelector('#mf select[name=allow]'); mt = await page.textContent('#modal');
    ok(/NetFlow v9 \(recommended/.test(mt) && /set netflow-sampler both/.test(mt) && /Older FortiOS/.test(mt) && /sFlow instead/.test(mt), 'flows: NetFlow v9 in both forms, the interfaces, sFlow as the alternative');
    await page.click('#msave'); await page.waitForTimeout(500); ok(calls.filter((c) => c[1] === '/api/soc/netflow/exporters' && /^10\.(20|30)\.0\.1$/.test(c[2].ip)).length === 2, 'both allowed as flow exporters');
    await page.click('#cn-fmg [data-act="x-syslog"][data-id="FGT-BR-SYN"]'); await page.waitForSelector('#mf [name=ip]');
    ok(/br\.fortiddns\.example is a name/.test(await page.textContent('#modal')), 'a standalone FortiGate by DDNS name: its IP is asked');
    await page.selectOption('#mf [name=site]', 'dc'); await page.click('#msave'); ok(await wait(() => /IP address: like/.test(document.body.innerText)), 'no IP: refused');
    await page.fill('#mf [name=ip]', '10.40.0.1'); await page.click('#msave'); await page.waitForTimeout(400);
    ok(calls.some((c) => c[1] === '/api/soc/onboard/sources' && c[0] === 'POST' && c[2].match_ip === '10.40.0.1' && c[2].label === 'FGT-BR-SYN'), 'registered with the IP given');
    // NewEvol log collectors: one trusted relay source per collector IP, then the forwarding settings for the collector, in the hub's own window
    ok(await wait(() => !!document.querySelector('#cn-newevol [data-act=add]')), 'NewEvol card: Add');
    await page.click('#cn-newevol [data-act=add]'); await page.waitForSelector('#mf [name=match_ip]');
    await page.fill('#mf [name=name]', 'NEV-COLL-SYN'); await page.fill('#mf [name=match_ip]', 'not-an-ip'); await page.click('#msave');
    ok(await wait(() => /Collector IP: an IPv4 address/.test(document.body.innerText)), 'a bad collector IP: refused, naming the field');
    ok(!calls.some((c) => c[1] === '/api/soc/onboard/sources' && c[0] === 'POST' && c[2].kind === 'newevol-collector'), 'nothing registered for a bad IP');
    // the SIEM refuses a source without one of its configured sites (seen on the server: 10.0.1.120 refused): the site is a drop-down of those sites
    const so = await page.$$eval('#mf select[name=site] option', (o) => o.map((x) => x.value)); ok(so.join() === 'hq,dc' && !(await page.$('#mf input[name=site]')), 'site: a drop-down of the SIEM\'s configured sites, not free text: ' + so);
    await page.selectOption('#mf [name=site]', 'dc');
    await page.fill('#mf [name=match_ip]', '10.70.0.9'); await page.click('#msave');
    ok(await wait(() => /Forward a copy from the NewEvol collector 10\.70\.0\.9/.test((document.getElementById('modal') || {}).innerText || '')), 'the forwarding settings shown after registering');
    const nm = await page.textContent('#modal'); ok(/Destination\s+10\.0\.0\.50/.test(nm) && /Port\s+5514/.test(nm) && /keep the original sender/.test(nm) && /allow TCP\/UDP 5514 from 10\.70\.0\.9 to 10\.0\.0\.50/.test(nm), 'SIEM IP, port, raw with the original header, the firewall rule: ' + nm.slice(0, 300));
    const nv = calls.find((c) => c[1] === '/api/soc/onboard/sources' && c[0] === 'POST' && c[2].kind === 'newevol-collector'); ok(nv && nv[2].id === 'nev-nev-coll-syn' && nv[2].match_ip === '10.70.0.9' && nv[2].label === 'NEV-COLL-SYN' && nv[2].site === 'dc', 'registered as a newevol-collector source by its IP, with the site chosen');
    await page.click('#msave'); ok(await wait(() => /collector 10\.70\.0\.9/.test(document.getElementById('cn-newevol').innerText)), 'on the card');
    await page.click('#cn-newevol [data-act=test][data-id="nev-nev-coll-syn"]');
    ok(await wait(() => /Nothing received from the collector yet \(waiting\).*The SIEM side is ready: its syslog listener accepts TCP 5514 on 10\.0\.0\.50/.test(document.body.innerText)), 'Test, nothing forwarded: says the SIEM side is ready, so the collector or the network is left');
    ok(calls.some((c) => c[1] === '/api/soc/onboard/firewall-check' && c[2].ip === '10.70.0.9'), 'the listener checked for the collector IP');
    NEVTEST = { id: 'x', state: 'receiving', events_24h: 0, hosts: ['FGT-SYN-01'], relay: { forwarded_since_start: 1234, devices: 2 } };
    await page.click('#cn-newevol [data-act=test][data-id="nev-nev-coll-syn"]'); ok(await wait(() => /Receiving - 1,234 forwarded since the SIEM started from 2 device\(s\)/.test(document.body.innerText)), 'Test: receiving, counted from what it forwarded (its events are credited to the devices)');
    // the on / off switch: Switch off asks why, the card says SWITCHED OFF and offers Switch on; Switch on brings it back
    await page.click('#cn-newevol [data-act="x-off"][data-id="nev-nev-coll-syn"]'); await page.waitForSelector('#mf [name=reason]');
    await page.fill('#mf [name=reason]', 'load test'); await page.click('#msave');
    ok(await wait(() => /SWITCHED OFF by admin\.syn.*load test/.test(document.getElementById('cn-newevol').innerText)), 'switched off: shown on the card with who and why');
    const rv = calls.filter((c) => /\/receive$/.test(c[1])).pop(); ok(rv && rv[2].on === false && rv[2].reason === 'load test', 'the switch sent with the reason');
    ok(await wait(() => !!document.querySelector('#cn-newevol [data-act="x-on"][data-id="nev-nev-coll-syn"]') && !document.querySelector('#cn-newevol [data-act="x-off"][data-id="nev-nev-coll-syn"]')), 'Switch on offered, Switch off not');
    await page.click('#cn-newevol [data-act="x-on"][data-id="nev-nev-coll-syn"]');
    ok(await wait(() => !/SWITCHED OFF/.test(document.getElementById('cn-newevol').innerText) && !!document.querySelector('#cn-newevol [data-act="x-off"][data-id="nev-nev-coll-syn"]')), 'switched on again');
    ok(!dialogs, 'NewEvol: no browser pop-ups');
    // the CrowdStrike card shows the Falcon API connection made on the CrowdStrike Falcon EDR page - managed there (Open), not "nothing added"
    ok(await wait(() => /Falcon API \(US-2\) - Safari <b>x<\/b>/.test(document.getElementById('cn-edr').innerText) && /412 sensor\(s\) · 91\.5% of computers covered · 3 open alert/.test(document.getElementById('cn-edr').innerText)), 'the Falcon API connection on the CrowdStrike card, escaped');
    ok(!!(await page.$('#cn-edr a[href="crowdstrike.html"]')) && !(await page.$('#cn-edr [data-id="falcon-api"][data-act="del"]')) && !(await page.$('#cn-edr [data-id="falcon-api"][data-act="test"]')), 'managed on the CrowdStrike page: Open, no Test / Delete here');
    // standalone FortiGates: Add API key / Replace API key - the key, the certificate read and confirmed (a changed one said loudly), saved, polled
    ok(await wait(() => !!document.querySelector('#cn-fmg [data-act="x-apikey"][data-id="FGT-NOKEY-SYN"]')) && !!(await page.$('#cn-fmg [data-act="x-rekey"][data-id="FGT-BR-SYN"]')) && !(await page.$('#cn-fmg [data-act="x-apikey"][data-id="FGT-BR-SYN"]')), 'Add API key without a key, Replace API key with one');
    await page.click('#cn-fmg [data-act="x-apikey"][data-id="FGT-NOKEY-SYN"]'); await page.waitForSelector('#mf [name=token]'); ok(/execute api-user generate-key zyb-ro/.test(await page.textContent('#modal')), 'the read-only API admin lines');
    await page.fill('#mf [name=token]', 'SyntheticFortiKey0123456789cd'); await page.click('#msave');
    ok(await wait(() => /Pin the FortiGate's certificate\?/.test((document.getElementById('modal') || {}).innerText || '')), 'the certificate shown to confirm');
    ok(!calls.some((c) => c[0] === 'PUT' && /direct\/FGT-NOKEY-SYN$/.test(c[1])), 'nothing saved before the confirmation');
    await page.selectOption('#mf [name=ok]', 'yes'); await page.click('#msave');
    for (let i = 0; i < 50 && !calls.some((c) => c[0] === 'PUT' && /direct\/FGT-NOKEY-SYN$/.test(c[1])); i++) await page.waitForTimeout(100);
    const kp = calls.find((c) => c[0] === 'PUT' && /direct\/FGT-NOKEY-SYN$/.test(c[1])); ok(kp && kp[2].api_key === 'SyntheticFortiKey0123456789cd' && kp[2].tls_fingerprint === 'AB:'.repeat(31) + 'AB' && kp[2].host === 'nokey.fortiddns.example' && kp[2].port === 8443, 'the key saved with the certificate and the stored address');
    await page.waitForTimeout(300); await page.click('#cn-fmg [data-act="x-rekey"][data-id="FGT-BR-SYN"]'); await page.waitForSelector('#mf [name=token]'); await page.fill('#mf [name=token]', 'SyntheticFortiKey0123456789ef'); await page.click('#msave');
    ok(await wait(() => /certificate CHANGED/.test((document.getElementById('modal') || {}).innerText || '') && /DIFFERENT from the pinned certificate/.test(document.getElementById('modal').innerText)), 'a certificate that changed since it was pinned: said loudly');
    await page.selectOption('#mf [name=ok]', 'no'); await page.click('#msave'); await page.waitForTimeout(300); ok(!calls.some((c) => c[0] === 'PUT' && /direct\/FGT-BR-SYN$/.test(c[1])), 'not confirmed: nothing saved, the old pin stays');
    // the Add form: the fingerprint left empty is read from the FortiGate and confirmed
    await page.click('#cn-fmg [data-act=add]'); await page.waitForSelector('#mf select[name=how]'); await page.selectOption('#mf [name=how]', 'dir'); await page.click('#msave'); await page.waitForSelector('#mf [name=host]');
    await page.fill('#mf [name=name]', 'FGT-NEW-SYN'); await page.fill('#mf [name=host]', 'new.fortiddns.example'); await page.fill('#mf [name=port]', '10443'); await page.fill('#mf [name=api_key]', 'SyntheticFortiKey0123456789gh'); await page.click('#msave');
    ok(await wait(() => /Pin the FortiGate's certificate\?/.test((document.getElementById('modal') || {}).innerText || '')) && calls.some((c) => c[1] === '/api/soc/fortimanager/direct/peek' && c[2].host === 'new.fortiddns.example' && c[2].port === 10443), 'Add without a fingerprint: read from the FortiGate, shown to confirm');
    await page.selectOption('#mf [name=ok]', 'yes'); await page.click('#msave');
    for (let i = 0; i < 50 && !calls.some((c) => c[0] === 'PUT' && /direct\/FGT-NEW-SYN$/.test(c[1])); i++) await page.waitForTimeout(100);
    const np = calls.find((c) => c[0] === 'PUT' && /direct\/FGT-NEW-SYN$/.test(c[1])); ok(np && np[2].tls_fingerprint === 'AB:'.repeat(31) + 'AB' && np[2].api_key === 'SyntheticFortiKey0123456789gh', 'saved with the confirmed certificate');
    // the web server answers 502 itself (the SIEM engine restarting or down): said in words, with what to run - not "HTTP 502"
    await page.waitForTimeout(300); await page.click('#cn-fmg [data-act=add]'); await page.waitForSelector('#mf select[name=how]'); await page.selectOption('#mf [name=how]', 'dir'); await page.click('#msave'); await page.waitForSelector('#mf [name=host]');
    await page.fill('#mf [name=name]', 'FGT-DOWN-SYN'); await page.fill('#mf [name=host]', 'down.fortiddns.example'); await page.fill('#mf [name=api_key]', 'SyntheticFortiKey0123456789ij'); await page.click('#msave');
    ok(await wait(() => /The SIEM engine did not answer \(HTTP 502\)/.test((document.getElementById('modal') || {}).innerText || '') && /journalctl -u sentra-siem/.test(document.getElementById('modal').innerText)), 'a 502 from the web server: what it means and what to run');
    await page.keyboard.press('Escape');
    NET.push({ id: 'fw-syn', name: 'FW-SYN', vendor: 'fortigate', ip: '10.50.0.1', credentials: {} }, { id: 'pa-syn', name: 'PA-SYN', vendor: 'paloalto', ip: '10.50.0.2', credentials: {} });
    await page.reload(); await page.waitForSelector('#cn-net');
    ok(await wait(() => !!document.querySelector('#cn-fmg [data-act="x-flows"][data-id="fw-syn"]')) && !(await page.$('#cn-net [data-act="x-flows"][data-id="pa-syn"]')) && !(await page.$('#cn-net [data-id="fw-syn"]')) && !(await page.$('#cn-fmg [data-id="pa-syn"]')), 'a LAN FortiGate on the FortiGate card with Syslog / Flows; Palo Alto on the other card without');
    ok(/syslog: registered|syslog: not set up/.test(await txt('#cn-fmg')), 'a FortiGate row shows its syslog state');
    // a FortiGate without an API key: Add API key - the read-only API admin lines, the key, its certificate confirmed and pinned with it, a poll
    ok(!!(await page.$('#cn-fmg [data-act="x-apikey"][data-id="fw-syn"]')) && !(await page.$('#cn-net [data-act="x-apikey"][data-id="pa-syn"]')), 'Add API key on a FortiGate without one');
    await page.click('#cn-fmg [data-act="x-apikey"][data-id="fw-syn"]'); await page.waitForSelector('#mf [name=token]');
    ok(/config system api-user/.test(await page.textContent('#modal')) && /set ipv4-trusthost 10\.0\.0\.50 255\.255\.255\.255/.test(await page.textContent('#modal')) && /execute api-user generate-key zyb-ro/.test(await page.textContent('#modal')), 'the read-only API admin, trusted from the SIEM only');
    await page.fill('#mf [name=token]', 'short'); await page.click('#msave'); ok(await wait(() => /API key: the 20-64/.test(document.body.innerText)) && !calls.some((c) => /fw-syn\/tls\/peek$/.test(c[1])), 'a bad key: refused, nothing sent');
    await page.fill('#mf [name=token]', 'SyntheticFortiKey0123456789ab'); await page.click('#msave');
    ok(await wait(() => /EF:EF:EF/.test((document.getElementById('modal') || {}).innerText || '')), 'its certificate shown to confirm');
    ok(!calls.some((c) => /fw-syn\/credentials$/.test(c[1])), 'the key is not saved before the certificate is confirmed');
    await page.selectOption('#mf [name=ok]', 'yes'); await page.click('#msave');
    for (let i = 0; i < 50 && !calls.some((c) => /fw-syn\/poll$/.test(c[1])); i++) await page.waitForTimeout(100);
    const ak = calls.find((c) => /fw-syn\/credentials$/.test(c[1])); ok(ak && ak[2].api.token === 'SyntheticFortiKey0123456789ab' && ak[2].api.fingerprint256 === 'EF:'.repeat(31) + 'EF' && !ak[2].ssh, 'the key saved with the certificate pinned');
    ok(calls.some((c) => c[1] === '/api/soc/netops/devices' && c[0] === 'POST' && c[2].id === 'fw-syn' && c[2].poll.api === true) && calls.some((c) => /fw-syn\/poll$/.test(c[1])), 'API polling on, polled');
    // Re-pin certificate (from the field: "we updated the Fortinet certificate"): the certificate the FortiGate presents now is read
    // on its API port and shown to confirm; only the new pin is sent - no key, the stored key is kept; then it is read again
    await page.reload(); await page.waitForSelector('#cn-fmg');
    ok(await wait(() => !!document.querySelector('#cn-fmg [data-act="x-repin"][data-id="fw-syn"]')), 'a LAN FortiGate with a key offers Re-pin certificate');
    const nPeek = calls.filter((c) => /fw-syn\/tls\/peek$/.test(c[1])).length, nCr = calls.filter((c) => /fw-syn\/credentials$/.test(c[1])).length;
    await page.click('#cn-fmg [data-act="x-repin"][data-id="fw-syn"]');
    ok(await wait(() => /now presents FGT-SYN \(self-signed\)/.test((document.getElementById('modal') || {}).innerText || '') && /The API key is kept/.test(document.getElementById('modal').innerText)), 'the certificate it presents now, shown to confirm');
    ok(calls.filter((c) => /fw-syn\/tls\/peek$/.test(c[1])).length === nPeek + 1 && calls.filter((c) => /fw-syn\/credentials$/.test(c[1])).length === nCr, 'read (a handshake), nothing saved before the confirmation');
    await page.selectOption('#mf [name=ok]', 'yes'); await page.click('#msave');
    for (let i = 0; i < 50 && calls.filter((c) => /fw-syn\/credentials$/.test(c[1])).length === nCr; i++) await page.waitForTimeout(100);
    const rp = calls.filter((c) => /fw-syn\/credentials$/.test(c[1])).pop();
    ok(rp && rp[2].api && rp[2].api.fingerprint256 === 'EF:'.repeat(31) + 'EF' && !rp[2].api.token && Object.keys(rp[2]).join() === 'api', 'only the new pin is sent - no key (the stored key is kept): ' + JSON.stringify(rp && rp[2]));
    ok(await wait(() => /New certificate pinned/.test(document.body.innerText)), 'pinned and read again');
    // Edit a LAN FortiGate (from the field: the merged FortiGate card had no Edit for it): name, IP, role change; secrets left
    // empty keep the stored ones - no credentials call; the id and vendor stay; then it is read again
    await page.reload(); await page.waitForSelector('#cn-fmg');
    ok(await wait(() => !!document.querySelector('#cn-fmg [data-act="edit"][data-id="fw-syn"]')), 'a LAN FortiGate has Edit');
    const nCred = calls.filter((c) => /fw-syn\/credentials$/.test(c[1])).length;
    await page.click('#cn-fmg [data-act="edit"][data-id="fw-syn"]'); await page.waitForSelector('#mf [name=ip]');
    ok(await page.$eval('#mf [name=ip]', (x) => x.value) === '10.50.0.1' && await page.$eval('#mf [name=name]', (x) => x.value) === 'FW-SYN' && !(await page.$('#mf [name=id]')) && !(await page.$('#mf [name=vendor]')) && await page.$eval('#mf [name=token]', (x) => x.type === 'password' && x.value === ''), 'the edit form: the stored name and IP, no id / vendor field, the key empty and masked');
    ok(/set; empty keeps it/.test(await page.textContent('#mf')), 'it says the key is set and an empty field keeps it');
    await page.fill('#mf [name=ip]', '10.0.100.2'); await page.fill('#mf [name=name]', 'Primary firewall'); await page.click('#msave');
    for (let i = 0; i < 50 && !calls.filter((c) => /fw-syn\/poll$/.test(c[1])).length; i++) await page.waitForTimeout(100);
    ok(await wait(() => /Saved/.test(document.body.innerText)), 'saved and read again');
    const ed = calls.filter((c) => c[1] === '/api/soc/netops/devices' && c[0] === 'POST' && c[2].id === 'fw-syn').pop();
    ok(ed && ed[2].ip === '10.0.100.2' && ed[2].name === 'Primary firewall' && ed[2].vendor === 'fortigate' && ed[2].poll.api === true, 'saved: the new IP and name, the same id and vendor, API polling kept: ' + JSON.stringify(ed && ed[2]));
    ok(calls.filter((c) => /fw-syn\/credentials$/.test(c[1])).length === nCred, 'secrets left empty: the stored key is kept (no credentials call)');
    // the HTTPS admin port (from the field: the FortiGate's admin is on 8443, the form had no port): out of range refused in the
    // page, then 8443 alone sent as the API port - the stored key is kept by the engine
    await page.reload(); await page.waitForSelector('#cn-fmg'); await wait(() => !!document.querySelector('#cn-fmg [data-act="edit"][data-id="fw-syn"]'));
    await page.click('#cn-fmg [data-act="edit"][data-id="fw-syn"]'); await page.waitForSelector('#mf [name=api_port]');
    ok(/HTTPS admin port \(API\)/.test(await page.textContent('#mf')), 'the edit form has the HTTPS admin port');
    await page.fill('#mf [name=api_port]', '70000'); await page.click('#msave');
    ok(await wait(() => /HTTPS admin port \(API\): a number from 1 to 65535/.test(document.body.innerText)) && calls.filter((c) => /fw-syn\/credentials$/.test(c[1])).length === nCred, 'an out-of-range port: refused in the page, nothing sent');
    await page.fill('#mf [name=api_port]', '8443'); await page.click('#msave');
    for (let i = 0; i < 50 && calls.filter((c) => /fw-syn\/credentials$/.test(c[1])).length === nCred; i++) await page.waitForTimeout(100);
    const pc = calls.filter((c) => /fw-syn\/credentials$/.test(c[1])).pop();
    ok(pc && pc[2].api && pc[2].api.port === 8443 && !pc[2].api.token && !pc[2].ssh && !pc[2].snmp, 'the port alone is sent as the API port: ' + JSON.stringify(pc && pc[2]));
    await page.reload(); await page.waitForSelector('#cn-fmg'); await wait(() => /10\.0\.100\.2/.test(document.getElementById('cn-fmg').innerText));
    await page.click('#cn-fmg [data-act="x-flows"][data-id="fw-syn"]'); await page.waitForSelector('#mf select[name=allow]');
    ok(calls.some((c) => c[1] === '/api/soc/fortimanager/setup' && c[2].ip === '10.0.100.2' && !c[2].fleet), 'one FortiGate: its own source-ip (its edited IP)'); await page.click('#mcancel');
    ok(!dialogs, 'still no browser pop-ups');
    // SSH only: no SNMP poll, no SNMP credentials; an id already used by another IP is refused
    await page.click('#cn-h3c [data-act=add]'); await page.waitForSelector('#mf select[name=role]');
    await page.fill('#mf [name=name]', 'sw-syn-core-01'); await page.fill('#mf [name=ip]', '10.99.0.9'); await page.fill('#mf [name=ssh_user]', 'ro-ssh'); await page.fill('#mf [name=ssh_password]', 'Synthetic-Ssh-2'); await page.click('#msave');
    ok(await wait(() => /already used by 10\.99\.0\.2/.test(document.body.innerText)), 'a name used by another switch: refused');
    await page.fill('#mf [name=name]', 'SW-SYN-SSH'); await page.click('#msave');
    ok(await wait(() => /SyntheticH3cHostKey/.test((document.getElementById('modal') || {}).innerText || '')), 'SSH only: its host key shown to confirm');
    const dv = calls.filter((c) => c[1] === '/api/soc/netops/devices' && c[0] === 'POST' && c[2].id === 'sw-syn-ssh').pop(), cr2 = calls.filter((c) => /sw-syn-ssh\/credentials$/.test(c[1])).pop();
    ok(dv && dv[2].poll.snmp === false && cr2 && cr2[2].ssh.username === 'ro-ssh' && !cr2[2].snmp, 'SSH only: no SNMP poll, no SNMP credentials');
    await page.selectOption('#mf [name=ok]', 'no'); await page.click('#msave'); await page.waitForTimeout(300);
    ok(!calls.some((c) => /sw-syn-ssh\/read$/.test(c[1])), 'not confirmed: not read');
    // server hardware: an iDRAC added, its certificate pinned after the person confirms
    await page.click('#cn-srvhw [data-act=add]'); await page.waitForSelector('#mf select[name=kind]');
    await page.selectOption('#mf [name=kind]', 'idrac'); await page.fill('#mf [name=label]', 'R740 SYN'); await page.fill('#mf [name=host]', 'idrac-syn.synthetic.test'); await page.fill('#mf [name=username]', 'ro'); await page.fill('#mf [name=password]', 'Synthetic-Ro-1'); await page.fill('#mf [name=location]', 'Rack A3');
    await page.click('#msave'); ok(await wait(() => /cdcdcdcd/.test((document.getElementById('modal') || {}).innerText || '')), 'the controller certificate shown to confirm');
    ok(!calls.some((c) => /hw-001\/pin$/.test(c[1])), 'not pinned before the person confirms');
    await page.selectOption('#mf [name=ok]', 'yes'); await page.click('#msave');
    ok(await wait(() => /certificate pinned/.test(document.getElementById('cn-srvhw').innerText)), 'pinned, shown on the card');
    ok(calls.find((c) => c[1] === '/api/itam/hw/sources')[2].kind === 'idrac' && calls.find((c) => /hw-001\/pin$/.test(c[1]))[2].fingerprint === 'cd'.repeat(32), 'iDRAC registered; the fingerprint shown is the one pinned');
    ok(!dialogs, 'no browser pop-ups for either');
    // the connection check: every layer in the hub's own window, where it stopped; the result kept on the card; 'Check again'
    await page.click('#cn-fmg [data-act="x-check"]'); await page.waitForSelector('#modal .fmg-chk li');
    const ck = await page.$$eval('#modal .fmg-chk li', (L) => L.map((l) => l.getAttribute('data-k') + ':' + l.getAttribute('data-ok')).join(' '));
    ok(ck === 'address:1 dns:1 tcp:0 tls:- key:- api:- fleet:-', 'the check: each layer, stopped at TCP, the rest not tried: ' + ck);
    ok(/Stopped at "HTTPS port answers"/.test(await page.textContent('#modal')) && /<b>x<\/b>/.test(await page.textContent('#modal .fmg-chk')) && !(await page.$('#modal .fmg-chk b')), 'where it stopped said; the text escaped');
    ok(await wait(() => /last check stopped at HTTPS port answers/.test(document.getElementById('cn-fmg').innerText) && /connection check: HTTPS port answers - no answer from 10\.0\.100\.2:443/.test(document.getElementById('cn-fmg').innerText)), 'the result kept on the card');
    await page.click('#msave'); ok(await wait(() => !!document.querySelector('#modal .fmg-chk li[data-k="fleet"][data-ok="1"]')) && /Every layer answers/.test(await page.textContent('#modal')), 'Check again: every layer answers');
    await page.click('#mcancel'); ok(await wait(() => /last check passed/.test(document.getElementById('cn-fmg').innerText)), 'the card says the last check passed'); ok(chkN === 2 && !dialogs, 'two checks, no browser pop-ups');
    FMGCHK = null;
    // servers sending logs to the SIEM: the counts, then what stopped and what never sent, with why
    ok(await wait(() => /1 of 3 monitored servers send logs/.test(document.getElementById('sc-sub').textContent)), 'SIEM coverage: how many send logs');
    ok(/Connected · 1/.test(await page.textContent('#sc-counts')) && /Silent · 1/.test(await page.textContent('#sc-counts')) && /Not connected · 1/.test(await page.textContent('#sc-counts')), 'the counts per state');
    const scRows = await page.$$eval('#sc-list tbody tr', (L) => L.map((r) => r.cells[0].textContent.trim() + '|' + r.cells[2].textContent));
    ok(JSON.stringify(scRows) === JSON.stringify(['SRV-SYN-03 critical|Silent', 'SRV-SYN-02|Not connected']), 'the one that stopped first, then the one that never sent: ' + JSON.stringify(scRows));
    ok(/<b>x<\/b>/.test(await page.textContent('#sc-list')) && !(await page.$('#sc-list td b b')), 'why, escaped');
    // the AI Security Administrator on the hub: it explains connections even before FortiManager is connected
    ok(await wait(() => /FortiManager is not connected yet - it can still explain why/.test(document.getElementById('aistat').textContent) && /FortiManager not polled/.test(document.getElementById('aiw').innerText)), 'AI: status said, the security engineers\' work');
    ok(['fortigate', 'nac', 'ndr'].every((e) => aiDuty.includes(e)), 'AI: the three engineers asked for');
    await page.click('[data-aiq="Why is FortiManager not connecting, and what exactly should be changed and where?"]'); await page.click('#aib');
    ok(await wait(() => /allow TCP 443/.test(document.getElementById('aians').innerText)), 'AI: answered');
    ok(aiAsked.length === 1 && aiAsked[0].question === 'About the Integration Hub (how the network security sources are connected): Why is FortiManager not connecting, and what exactly should be changed and where?', 'AI: the question: ' + JSON.stringify(aiAsked[0]));
    ok(!(await page.evaluate(() => window.PWN)) && /<img/.test(await page.textContent('#aians')) && /<img/.test(await page.textContent('#aiw')), 'AI: answer and work stay text');

    // ---- network device onboarding: "Where it syncs" on the card, Fix opens the assistant at its step, copy buttons, the walk-through,
    // "Why is this failing?", Test = a short read, an interrupted read shown calmly, a hostile device name stays text
    NET.push({ id: 'dc-sw-syn', name: XSSNAME, vendor: 'h3c-comware', ip: '10.0.100.1', role: 'core', credentials: { ssh: 'user zyb-ro' }, ssh_hostkey: true, read_at: Date.now() - 300000 });
    NOBD['dc-sw-syn'] = { id: 'dc-sw-syn', name: XSSNAME, ip: '10.0.100.1', type: 'h3c-switch', status: 'failing', st: { identity: { state: 'pass' }, reach: { state: 'pass' }, account: { state: 'pass' }, credentials: { state: 'pass' }, hostkey: { state: 'pass' }, login: { state: 'pass' } },
      areas: [{ key: 'switch_manager', label: 'Switch Manager', page: 'h3c-switches.html', state: 'ok', at: Date.now() - 300000, detail: 'S6520X' }, { key: 'port_map', label: 'Port Map', page: 'switch-port-map.html', state: 'ok', at: Date.now() - 600000 },
        { key: 'rogue', label: 'Rogue', page: 'rogue-detection.html', state: 'ok' }, { key: 'patch', label: 'Patch', page: 'patch-management.html', state: 'failing', detail: 'no SSH answer', fix_step: 'reach' }, { key: 'syslog', label: 'Syslog', page: 'connections.html', state: 'off', detail: 'not set up', fix_step: 'logs', optional: true }] };
    NOBA.wxi = true;
    await page.reload(); await page.waitForSelector('#cn-h3c .nob-syncs[data-nob-dev="dc-sw-syn"]');
    { const sl = await txt('#cn-h3c .nob-syncs[data-nob-dev="dc-sw-syn"]');
      ok(/Where it syncs: ?Switch Manager ✓ 5 min ago Port Map ✓ 10 min ago Rogue ✓ Patch ✗ failing Fix Syslog – not set up Fix Why is this failing\?/.test(sl), 'the "Where it syncs" line: ' + sl); }
    ok(!(await page.evaluate(() => window.PWN)) && !(await page.$('#cn-h3c img')) && /DC-SW-<img src=x/.test(await txt('#cn-h3c')), 'a hostile device name stays text on the card');
    ok(/DC-SW-<img/.test(await txt('#nob-list')) && /failing/.test(await txt('#nob-list')) && !(await page.$('#nob-list img')), 'the assistant section lists the device as failing, its name as text');
    // the interrupted WX read: a calm note, counted connected, not in "needs attention"
    { const wr = await txt('#cn-h3cwlc'); ok(/interrupted by a restart of the SIEM service - it is read again shortly/.test(wr) && /1\/1 connected/.test(wr) && !/WX2880X-SYN/.test(await page.$eval('#needs', (e) => e.innerText).catch(() => '')), 'interrupted read: calm, connected, not needing attention'); }
    // Test on the card: display version only (the short read), never the full read
    { const n0 = calls.filter((c) => /h3c\/switches\/dc-sw-syn\/read$/.test(c[1])).length;
      await page.click('#cn-h3c [data-act="test"][data-id="dc-sw-syn"]'); ok(await wait(() => /Test passed: display version answered - S6520X-30QC-EI/.test(document.body.innerText)), 'Test: the short read and what it found');
      ok(calls.some((c) => c[1] === '/api/soc/netops/h3c/switches/dc-sw-syn/test') && calls.filter((c) => /h3c\/switches\/dc-sw-syn\/read$/.test(c[1])).length === n0, 'Test calls /test, not /read'); }
    // Fix on Syslog opens the assistant at step 7, with the device lines and copy buttons
    await page.click('#cn-h3c .nob-syncs[data-nob-dev="dc-sw-syn"] [data-nob-fix][data-step="logs"]');
    ok(await wait(() => { const b = document.querySelector('.nob-steps .btn-primary'); return b && /Logs to the SIEM/.test(b.textContent) && document.querySelector('[data-block="syslog"]'); }), 'Fix opens the assistant at the logs step with the syslog lines');
    await page.evaluate(() => { Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: (t) => { window.__copied = t; return Promise.resolve(); } } }); });
    await page.click('[data-nob-copy="syslog"]'); ok(await wait(() => /info-center loghost 10\.0\.0\.50 port 5514/.test(window.__copied || '')) && await wait(() => /Copied/.test(document.body.innerText)), 'Copy puts the lines on the clipboard');
    await page.click('#modal [data-close]'); ok(await wait(() => document.getElementById('ov').style.display === 'none'), 'the assistant closes');
    // "Why is this failing?": cause and next step, escaped; it opens the assistant at that step
    await page.click('#cn-h3c [data-nob-why="dc-sw-syn"]'); ok(await wait(() => /Cause: The device did not answer/.test((document.getElementById('nob-why') || {}).innerText || '')), 'Why is this failing: the cause');
    ok(/<b>x<\/b>/.test(await txt('#nob-why')) && !(await page.$('#nob-why b b')) && /Next: Allow the platform server \(10\.0\.0\.50\)/.test(await txt('#nob-why')), 'cause and next step, as text');
    await page.click('#nob-why [data-nob-fix][data-step="reach"]'); ok(await wait(() => { const b = document.querySelector('.nob-steps .btn-primary'); return b && /Reachable/.test(b.textContent); }), 'and opens the assistant at that step');
    await page.click('#modal [data-close]'); await wait(() => document.getElementById('ov').style.display === 'none');
    // the walk-through for a new H3C switch: every step checked by the platform
    await page.click('#netonboard [data-nob-add="h3c-switch"]'); await page.waitForSelector('#nob-id');
    await page.fill('#nob-id [name=name]', 'SW-SYN-NEW'); await page.fill('#nob-id [name=ip]', '10.99.0.2'); await page.click('#nob-id-save');
    ok(await wait(() => /ip: 10\.99\.0\.2 is already used by SW-SYN-CORE-01/.test((document.getElementById('nob-msg') || {}).textContent || '')), 'step 1: a duplicate IP refused with the field named');
    await page.fill('#nob-id [name=ip]', '10.99.0.77'); await page.click('#nob-id-save');
    ok(await wait(() => { const b = document.querySelector('.nob-steps .btn-primary'); return b && /Reachable/.test(b.textContent); }), 'step 1 passed: on to reachability');
    const st = calls.filter((c) => c[1] === '/api/soc/netops/net-onboard/start').pop(); ok(st && st[2].type === 'h3c-switch' && st[2].name === 'SW-SYN-NEW' && st[2].ip === '10.99.0.77' && st[2].confirm_public === false, 'start: what was sent ' + JSON.stringify(st && st[2]));
    await page.click('[data-nob-act="reach"]'); ok(await wait(() => /firewall or the route between the platform server \(10\.0\.0\.50\)/.test(document.getElementById('nob-panel').innerText) && /fail/.test(document.getElementById('nob-panel').innerText)), 'step 2: a timeout with the fix naming the platform server');
    await page.click('[data-nob-act="reach"]'); ok(await wait(() => { const b = document.querySelector('.nob-steps .btn-primary'); return b && /Read-only account/.test(b.textContent); }), 'step 2 passed: on to the account');
    ok(await wait(() => document.querySelectorAll('#nob-cmds [data-nob-copy]').length === 2 && /authorization-attribute user-role network-operator/.test(document.getElementById('nob-cmds').innerText)), 'step 3: the account commands, each block with a copy button');
    await page.click('[data-nob-act="account-done"]'); await page.waitForSelector('#nob-cred');
    await page.fill('#nob-cred [name=password]', 'Synthetic-ro-1'); await page.click('#nob-cred [type=submit]');
    ok(await wait(() => { const b = document.querySelector('.nob-steps .btn-primary'); return b && /Host key/.test(b.textContent); }), 'step 4 saved: on to the host key');
    const nobCr = calls.find((c) => c[1] === '/api/soc/netops/devices/sw-syn-new/credentials'); ok(nobCr && nobCr[2].ssh.username === 'zyb-ro' && nobCr[2].ssh.password === 'Synthetic-ro-1', 'credentials through the existing route');
    ok(!/Synthetic-ro-1/.test(await page.content()), 'the password is not left on the page');
    await page.click('[data-nob-act="readkey"]'); ok(await wait(() => /SHA256:SyntheticH3cHostKey/.test((document.getElementById('nob-key') || {}).innerText || '')), 'step 5: the host key shown to compare');
    await page.click('[data-nob-act="trust"]'); await wait(() => /Host key trusted/.test(document.body.innerText)); ok(calls.some((c) => c[1] === '/api/soc/netops/devices/sw-syn-new/ssh/trust' && c[2].fingerprint === 'SHA256:SyntheticH3cHostKey0123456789abcdefABCDEF'), 'step 5: trusted through the existing admin route');
    await page.click('[data-nob-act="login"]'); ok(await wait(() => /Login test passed: display version: S6520X/.test((document.getElementById('nob-msg') || {}).textContent || '')), 'step 6: the login test');
    await page.click('[data-nob-go="logs"]'); await page.waitForSelector('[data-nob-act="logs-skip"]'); await page.click('[data-nob-act="logs-skip"]');
    ok(await wait(() => !!document.querySelector('[data-nob-act="sync"]')), 'step 7 skipped: on to the sync');
    await page.click('[data-nob-act="sync"]'); ok(await wait(() => /Syncing: 1 of 2/.test(document.body.innerText)), 'step 8: progress shown');
    ok(await wait(() => !!document.querySelector('#nob-check tr[data-area="port_map"]') && !document.getElementById('nob-run'), 20000), 'step 8: the checklist once the sync finished');
    ok(!!(await page.$('#nob-check a[href="h3c-switches.html"]')) && !!(await page.$('#nob-check a[href="switch-port-map.html"]')) && /not set up/.test(await txt('#nob-check')), 'the checklist: each area with its state and a link');
    await page.click('#modal [data-close]');
    // a viewer
    const v = await browser.newPage(); await v.route('**/dashboards/whoami.json', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: '{"user":"vera","role":"viewer"}' }));
    await v.goto('http://127.0.0.1:' + srv.address().port + '/dashboards/connections.html?standalone=1'); await v.waitForSelector('#cn-virt');
    ok(!(await v.$('#cn-virt [data-act=add]')), 'a viewer cannot add');
    ok(await v.$eval('#aiask', (e) => e.hidden) && await v.waitForFunction(() => /analysts and above/.test(document.getElementById('aiw').innerText)).then(() => true, () => false), 'a viewer: no AI questions, the engineers\' work not shown');
    // a long error (the FortiManager reachability checks) is not cut off: the rest is under "more", escaped
    FMGERR = 'no answer from 10.0.100.2:443 - the connection is dropped on the way or by FortiManager. Check: (1) a firewall policy allows the SIEM server to 10.0.100.2 TCP 443; (2) on FortiManager, the interface has HTTPS in its administrative access; (3) FortiManager\'s HTTPS port is 443 & <b>end</b>';
    await v.reload(); await v.waitForSelector('#cn-fmg .cn-more');
    await v.click('#cn-fmg .cn-more summary'); const fe = await v.$eval('#cn-fmg .cn-err', (e) => e.innerText);
    ok(/[.;]…\s*more\s*\S/.test(fe) && /TCP 443; \(2\) on FortiManager/.test(fe) && /HTTPS port is 443 & <b>end<\/b>/.test(fe) && !(await v.$('#cn-fmg .cn-err b')), 'a long error shown in full under "more", escaped: ' + JSON.stringify(fe)); FMGERR = null;
  } finally { await browser.close(); srv.close(); }
  ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
