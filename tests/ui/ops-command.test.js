// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Operations Command page + the colour layer: every module panel draws from its own API with a chart; a module that is not set
// up says what to connect; one that fails says why and the others still draw; the findings of every module are ranked together
// (critical first), hostile text stays text; KPI tiles carry their status colour; the colour layer is on (html.zyb-color).
// Stub APIs; every device, host and endpoint is SYNTHETIC.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node ops-command.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const NOW = new Date().toISOString();
const API = {
  '/api/soc/fortimanager/fleet': { devices: [{ name: 'FGT-SYN-01', ip: '10.20.0.1', metrics: { cpu: 35, mem: 92, sessions: 9000 }, firmware: '7.2.8', findings: [{ code: 'firmware-patch' }], sslvpn: { sessions: 5, users: 4, without_mfa: 2 } }, { name: 'FGT-SYN-02', ip: '10.20.0.2', via: 'direct', metrics: { cpu: 12, mem: 40, sessions: 300 }, firmware: '7.2.4', findings: [{ code: 'firmware' }], sslvpn: { sessions: 1, users: 1, without_mfa: 0 } }], status: { last_poll_at: NOW, last_error: 'FGT-SYN-03: the FortiGate refused the API key (HTTP 401) <img src=x onerror=alert(12)>' }, kpis: { devices: 4, ok: 2, watch: 0, attention: 1, down: 1, links_down: 1, firmware_behind: 2, tunnels: { up: 5, down: 1 } },
    findings: [{ device: 'FGT-SYN-01', severity: 'high', code: 'vpn-no-mfa', title: '2 SSL VPN user(s) connected without FortiToken', fix: 'Give each a FortiToken' }, { severity: 'critical', device: 'FGT-SYN-01', title: 'offline <img src=x onerror=alert(1)>', fix: 'Check power and the uplink' }, { severity: 'medium', device: 'FGT-SYN-02', title: 'firmware behind target', fix: 'Plan an upgrade' }] },
  '/api/soc/nac/endpoints': { total: 3, learning: false, endpoints: [{ mac: '02:00:00:00:00:01', host: 'PC-SYN-1', risk: 70, reasons: [{ why: 'cloned MAC' }] }, { mac: '02:00:00:00:00:02', risk: 10, reasons: [] }, { mac: '02:00:00:00:00:03', risk: 40, reasons: [] }],
    sites: [{ site: 'Site SYN-A', endpoints: 2, risky: 1 }, { site: 'Site SYN-B', endpoints: 1, risky: 1 }] },
  '/api/soc/ndr': { ran: false, note: 'NDR has not run yet - it runs every hour over the firewalls\' traffic logs, or press Run now.' },
  '/api/itam/hyperv': { kpis: { hosts: 1, vms: 3, running: 2, high: 0, stale_hosts: 0 }, verbs: {}, actions: [], note: '', hosts: [{ name: 'HV-SYN-01', at: NOW, cpu_pct: 40, mem_total_mb: 1000, mem_free_mb: 300, volumes: [], capacity: { volumes: [] }, nics: [], disk: {}, vms: [] }], findings: [{ severity: 'medium', host: 'HV-SYN-01', title: 'checkpoint older than 7 days', fix: 'Merge it' }] },
  '/api/itam/aramco-ccc': { controls_total: 10, score: 62, assessed: 8, applicable: 10, stages: [{ name: 'Scope', done: true }, { name: 'Evidence', done: false, why: '3 controls without evidence', next: 'Collect evidence' }] },
  '/api/soc/duty/items': { items: [{ engineer: 'fortigate', engineer_name: 'AI Firewall Engineer (FortiGate)', severity: 'high', title: 'FGT-SYN CPU high' }, { engineer: 'fortigate', engineer_name: 'AI Firewall Engineer (FortiGate)', severity: 'low', title: 'FGT-SYN firmware' }] },
  '/api/soc/duty/engineers': { engineers: [{ id: 'fw-eng-syn', name: 'AI Firewall Engineer (FortiGate)', on_duty: true, open: 2, critical: 0, by_status: {}, resolved_24h: 0 }] },
  '/api/soc/duty/reports': { reports: [] },
  '/api/soc/netops/fortigate-admin': { ai: { enabled: true } },
  '/api/soc/netops/avail': { summary: { total: 4 }, items: [{ id: 'a', name: 'SRV-SYN-01', critical: true, siem: { state: 'receiving', last_log: Date.now() - 60000, events_24h: 900 } }, { id: 'b', name: 'SRV-SYN-02 <img src=x onerror=alert(9)>', siem: { state: 'silent', why: 'no log for 30 h' } },
    { id: 'c', name: 'SRV-SYN-03', critical: true, siem: { state: 'none', why: 'no log from this server in 30 days' } }, { id: 'd', name: 'SRV-SYN-04', siem: { state: 'none', why: 'x' } }] },
  '/api/itam/duty/engineers': { engineers: [{ id: 'hv-adm-syn', name: 'AI Hyper-V Administrator', on_duty: true, open: 1, critical: 0, by_status: {}, resolved_24h: 0 }] },
  '/api/itam/duty/reports': { reports: [] },
  '/api/itam/falcon': { connection: { cloud: 'us-2' }, at: NOW, kpis: { hosts: 20, stale: 2, rfm: 1, contained: 1, outdated: 3, open_alerts: 4, critical_open: 1, coverage_gap: 3 }, coverage: { pct: 85, computers: 20, covered: 17, users_without_count: 2, licences: { over: 0 } }, hosts: [{ hostname: 'PC-SYN-<b>9</b>', contained: true }] },
  // firmware: H3C against the target per model, the upgrade plans of both (one failed, one waiting for approval)
  '/api/soc/netops/h3c/firmware': { kpis: { switches: 6, behind: 2, no_target: 1, open_plans: 1 }, plans: [{ id: 'H3FW-000001', status: 'proposed', target: 'R6728', names: ['SYN-ACC-A'] }, { id: 'H3FW-000002', status: 'failed', target: 'R6728', names: ['SYN-ACC-B'], error: 'not on R6728 48 h after the upgrade: SYN-ACC-B <img src=x onerror=alert(7)>' }] },
  '/api/soc/fortimanager/changes': { changes: [{ id: 'FGCH-000009', type: 'firmware-upgrade', status: 'verifying', version: '7.2.10', devices: ['FGT-SYN-02'] }, { id: 'FGCH-000008', type: 'install-package', status: 'failed', devices: ['FGT-SYN-01'] }] },
  // single sign-on (synthetic): on, AD FS, MFA not required, four groups mapped, a mapping waiting for a second administrator
  '/auth/admin/config': { sso: { enabled: true, provider: 'ADFS <img src=x onerror=alert(8)>', issuer: 'https://sts.synthetic.test/adfs', clientId: 'syn', hasSecret: true, requireMfa: false, defaultRole: 'none', roleMap: { 'SENTRA-Admins': 'admin', 'SENTRA-Ops': 'operator', 'SENTRA-View': 'viewer', 'SENTRA-View2': 'viewer' } } },
  '/api/itam/sso-groups': { open: { id: 'SSG-000002', status: 'proposed', by: 'omar.syn', mappings: [{ group: 'SENTRA-Audit', role: 'viewer' }] }, applied: null },
  // Microsoft Dynamics 365 (synthetic checks, synthetic data): the front door slower on the service side, the Microsoft sign-in failing
  '/api/soc/netops/synthetic': { checks: [
    { id: 'dyn365-syn', name: 'Dynamics 365 - syn.operations.dynamics.com', app: 'Microsoft Dynamics 365', url: 'https://syn.operations.dynamics.com/', status: 'up', d1: { uptime_pct: 99.3 }, last: { ok: true },
      where: { verdict: 'service', text: 'The service is slower: wait 2400 ms (normally 300 ms) - the provider\'s side', rtt_now: 92, rtt_base: 90, wait_now: 2400, wait_base: 300 },
      recent: [{ at: Date.now() - 240000, ok: true, rtt: 90, wait: 310 }, { at: Date.now() - 120000, ok: true, rtt: 91, wait: 2300 }, { at: Date.now(), ok: true, rtt: 92, wait: 2400 }] },
    { id: 'ms-signin', name: 'Microsoft sign-in <img src=x onerror=alert(11)>', app: 'Microsoft Dynamics 365', url: 'https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration', status: 'down', d1: { uptime_pct: 40 }, last: { ok: false, error: 'timed out after 15000 ms' }, where: { verdict: 'down' }, recent: [] },
    { id: 'syn-portal', name: 'Portal', app: 'Portal', url: 'https://portal.syn.test/', status: 'down', d1: {}, last: { ok: false }, recent: [] }] },
  // the Use Case Library (synthetic): 60 % coverage, one source to connect, one noisy rule
  '/api/soc/soc/usecases': { kpis: { total: 12, enabled: 10, active: 6, coverage_pct: 60, no_data: 4, fired_30d: 37, noisy: 1 },
    coverage: { by_tactic: [{ tactic: 'initial-access', label: 'Initial access', active: 2, no_data: 1 }, { tactic: 'impact', label: 'Impact', active: 1, no_data: 3 }] },
    next_steps: [{ kind: 'connect', text: 'Connect Endpoint protection (EDR) - unlocks 3 use case(s) <img src=x onerror=alert(13)>', how: 'Integration Hub → CrowdStrike Falcon SIEM Connector' }, { kind: 'tune', text: 'Brute force is noisy', how: 'Alarm Rules' }] },
  // browsing (synthetic): a risky category allowed, a risky application allowed, one unusual person
  '/api/soc/web/browsing': { configured: true, totals: { requests: 12000, blocked: 600, blocked_pct: 5, users: 140, sites: 900 },
    sites: [{ site: 'outlook.office365.com', requests: 3000, blocked: 0 }, { site: 'free-proxy.example', requests: 40, blocked: 10 }],
    apps: [{ app: 'YouTube', sessions: 900, blocked: 0, risky: false }, { app: 'Tor', sessions: 12, blocked: 2, risky: true }],
    risky: { allowed: 30, blocked: 22, gaps: [{ category: 'Proxy Avoidance', site: 'free-proxy.example <img src=x onerror=alert(14)>', allowed: 30, blocked: 10 }] }, unusual: [{ who: 'nora.syn' }] },
  '/api/itam/duty/items': { items: [{ engineer_name: 'AI Hyper-V Administrator', severity: 'medium' }] },
};
// the Operations Wall's hourly history (GET /api/itam/ops-wall/history, the engine's shape) - SYNTHETIC; null = not installed (404)
let OWH = null; const owQ = [];
const owHist = (o) => { o = o || {}; const H = 3600000, t1 = Math.floor(Date.now() / H) * H, B = []; for (let i = 167; i >= 0; i--) B.push(t1 - i * H);
  const hr = (t) => new Date(t).getHours(), S = {
    fw_down: B.map((t, i) => (o.empty ? null : i === 167 && o.spike ? 8 : 0)), nac_risky: B.map((t, i) => (o.empty ? null : 4 + Math.floor(i / 12))),
    ai_open: B.map((t, i) => (o.empty ? null : 6 + (hr(t) >= 8 && hr(t) <= 17 ? 4 : 0) + (i % 3))), posture: B.map(() => (o.empty ? null : 74)) };
  return { at: new Date().toISOString(), days: 7, step: 'hour', buckets: B.map((t) => new Date(t).toISOString()), samples: B.map(() => (o.empty ? 0 : 6)), series: S,
    labels: { fw_down: 'FortiGates down', nac_risky: 'Endpoints at risk', ai_open: 'AI engineers open work', posture: 'Security posture' }, bad_when: { fw_down: 'up', nac_risky: 'up', ai_open: 'up', posture: 'down' }, total_samples: o.empty ? 0 : 1008 }; };
// Dynamics 365 performance through the real engine (synthetic telemetry): a form slow for everyone, one person slower
const { dynPerf } = require('./dynperf-stub'); let DPX = dynPerf();
// H3C Wireless through the real engine over the simulated WX controller (synthetic); null = not installed (404) until set below
const { wlan } = require('./wlan-stub'); let WLX = null;
// DLP Detection & Response overview (GET /api/soc/dlp, the engine's shape) - SYNTHETIC counts; null = not installed (404) until set below
let DLPV = null;
// Azure Cloud Servers' summary (GET /api/itam/azure-cloud/summary, the engine's shape) - SYNTHETIC counts; null = not installed (404)
let AZV = null, AZFAIL = false;
// Cloud Data Stores (GET /api/soc/cloud-data/stores) - only the Azure content-scan state is used, SYNTHETIC; null = not installed (404)
let CDV = null;
const dsSum = (o) => Object.assign({ total: 9, by_kind: { storage: 4, sql: 1, sql_mi: 0, cosmos: 1, postgres: 1, mysql: 0, keyvault: 1, backup_vault: 1 }, public: 0, open_network: 0, outside_kingdom: 0, findings_high: 0, stores_high: 0, not_read: 0 }, o || {});
const HOSTAZ = 'vm-<img src=x onerror="window.__xss=1">';
const azView = (o) => Object.assign({ connected: true, read: true, page: 'azure-cloud.html', at: NOW, connect: { done: true, current: null, current_label: null, failing: [] }, errors: [{ section: 'defender', error: 'authz' }],
  approvals_waiting: { plans: 1, power: 1 }, plans: { waiting: 1, done_month: 2, verified_month: 1 }, history: null,
  vms: { total: 4, running: 2, stopped: 1, deallocated: 1, other: 0 }, risk: { high: 1, medium: 1, low: 2 }, backup: { protected: 2, old: 0, none: 1, failed: 1 },
  patches: { critical: 1, security: 1, current: 1, not_assessed: 1 }, defender: null, ports: { vms: 1, internet: 1 },
  cost: { orphan_disks: 2, orphan_ips: 1, stopped_billed: 1, rightsize: 1, advisor_savings: 120, currency: 'USD' }, not_in_register: 2,
  network: { egress: null, public_ip_vms: 1, orphan_ips: 1, vnets: 2, regions: [], open_ports: [{ vm: HOSTAZ, port: 3389, label: 'RDP', nsg: 'nsg-<b>x</b>', rule: 'allow-rdp', internet: true }], hybrid: { state: 'not read' } },
  subscriptions: { total: 2, reader_missing: 1, reader_ok: 1, reader_checked: true, by_subscription: [{ name: 'sub-<script>window.__xss=2</script>', vms: 4, running: 2, high: 1, reader: 'yes' }] } }, o || {});
const dlpView = (o) => Object.assign({ at: NOW, window_h: 24, role: 'operator', named: true,
  kpis: { open: 5, high: 2, medium: 2, people: 3, outbound_mail: 412, exposed_files: 2, files_with_data: 37, proposals_waiting: 1 },
  channels: [['email', 'Outbound email', 'ok', 2, 1], ['sharing', 'OneDrive / SharePoint sharing', 'ok', 2, 1], ['web', 'Web uploads (FortiGate)', 'ok', 1, 0],
    ['usb', 'USB / removable media', 'no data', 0, 0], ['print', 'Printing', 'error', 0, 0], ['at_rest', 'Files at rest', 'not connected', 0, 0], ['camera', 'Photos (deterrence)', 'off', 0, 0]]
    .map(([channel, name, state, findings, high]) => ({ channel, name, state, findings, high, error: state === 'error' ? 'synthetic read failure' : null, connect: state === 'ok' ? null : 'Forward the synthetic ' + channel + ' logs <img src=x onerror=window.__xss=1>' })),
  types: [{ type: 'saudi_id', name: 'Saudi National ID', findings: 2, items: 52 }], trend: [], errors: {},
  top_users: [{ user: 'omar.syn@safari.syn', max_risk: 82 }], proposals: [{ id: 'DLPA-00001', label: 'Customers.xlsx', proposed_by: 'nora.syn', status: 'proposed' }],
  note: 'Indicators for a person to review, not proof.' }, o || {});
// network device onboarding summary (GET /api/soc/netops/onboarding/summary, the engine's shape) - SYNTHETIC; null = not installed (404)
let NOBV = null;
const nobView = (o) => Object.assign({ at: NOW, total: 5, onboarded: 2, in_progress: 1, failing: 2, interrupted: 1,
  by_type: { 'h3c-switch': { total: 2, onboarded: 1, in_progress: 0, failing: 1 }, 'h3c-wlc': { total: 1, onboarded: 1, in_progress: 0, failing: 0 }, fortigate: { total: 2, onboarded: 0, in_progress: 1, failing: 1 }, other: { total: 0, onboarded: 0, in_progress: 0, failing: 0 } },
  by_area: { switch_manager: { label: 'Switch Manager', ok: 1, stale: 0, failing: 1, off: 0, interrupted: 0 }, port_map: { label: 'Port Map', ok: 1, stale: 1, failing: 0, off: 0, interrupted: 0 }, wireless: { label: 'Wireless', ok: 0, stale: 1, failing: 0, off: 0, interrupted: 1 },
    cert: { label: 'Certificate', ok: 1, stale: 0, failing: 1, off: 0, interrupted: 0 }, syslog: { label: 'Syslog', ok: 1, stale: 0, failing: 0, off: 4, interrupted: 0 } },
  failing_devices: [{ id: 'fgt-bad', name: 'FGT-<img src=x onerror=window.__xss=1>', type: 'fortigate', step: 'hostkey', area: 'Certificate', reason: 'The SIEM does not trust the FortiGate\'s certificate (synthetic).', next: 'Re-pin certificate (step 5).', link: 'connections.html?onboard=fgt-bad&step=hostkey#netonboard' },
    { id: 'sw-a', name: 'SW-A-SYN', type: 'h3c-switch', step: 'credentials', area: 'Switch Manager', reason: 'No read-only login is saved.', next: 'Save the login (step 4).', link: 'connections.html?onboard=sw-a&step=credentials#netonboard' },
    { id: 'sw-b', name: 'SW-B-SYN', type: 'h3c-switch', step: 'reach', area: 'Patch', reason: 'No answer.', next: 'Allow the platform server.', link: 'javascript:alert(1)' },
    { id: 'sw-c', name: 'SW-C-SYN', type: 'h3c-switch', step: 'reach', area: 'Patch', reason: 'Fourth (not shown).', next: '', link: 'connections.html?onboard=sw-c&step=reach#netonboard' }],
  in_progress_devices: [{ id: 'fgt-new', name: 'FGT-NEW-SYN', type: 'fortigate', step: 'login', step_label: 'Login test' }],
  calm: [{ id: 'wx-riyadh-ho', name: 'WX-riyadh-ho', areas: ['Wireless'], note: 'the read was interrupted - the SIEM service was stopped or restarted (e.g. during an update) while it ran; it will be read again shortly' }] }, o || {});
// Email Signatures summary (GET /api/itam/email-signatures/summary, the engine's shape) - SYNTHETIC counts only; null = not installed (404)
let SIGV = null;
const sigView = (o) => Object.assign({ set_up: true, at: NOW, templates: { total: 2, active: 2, transport: 1, mailbox: 1, waiting_approval: 1, names: [{ id: 'T0001', name: 'Default <img src=x onerror=window.__xss=1>', method: 'transport', active: true }] },
  transport: { rules: 2, in_sync: 1, drifted: 1, missing: 0, failed: 0, templates: 2, extra_sig: 0, not_deployed: 0 }, mailbox: { in_scope: 40, deployed: 30, in_sync: 25, out_of_date: 5, changed_in_outlook: 1, failed: 0, not_deployed: 10 },
  coverage: { in_scope: 100, applied: 85, pct: 85, no_template: 0 }, data_quality: { users: 100, with_issue: 20, missing_title: 8, missing_department: 4, missing_phone: 6, missing_name_ar: 12, bad_phone: 3, mismatches: 2, pct_with_issue: 20 },
  approvals_waiting: { versions: 1, deployments: 1, total: 2 }, deployments: { running: 0, failed: 0 }, last_deploy: { at: '2026-12-06T10:00:00Z', ok: true, status: 'done' },
  last_readback: { at: '2026-12-07T06:00:00Z', ok: true, error_kind: null }, exo: { configured: true, ready: true, runner: { state: 'ok', at: '2026-12-07T06:00:00Z', why: null } },
  logo: { set: true, reachable: true, checked_at: '2026-12-07T06:00:00Z' }, throughput: null, directory: { users: 100, new_joiners: 2 } }, o || {});
// Microsoft 365 backup summary (GET /api/itam/m365-backup/summary, the engine's shape) - SYNTHETIC counts (m365bk-stub.js); null = 404;
// M365OFF = the page loads a scratch brand copy for an organisation without the module (no card, no request)
const { m365View, offOrgJs } = require('./m365bk-stub'); let MBV = null, M365OFF = false; const mbQ = [];
// AI Security Swarm summary (GET /api/soc/soc/swarm/summary, the engine's shape) - SYNTHETIC counts; null = 404 (not part of this installation)
let SWV = null; const swQ = [];
const swView = (o) => Object.assign({ on: true, status: { enabled: true }, today: { runs: 3, tokens: 9000, auto_runs: 1, auto_cap: 10, hunts: 0 }, running: 0, drafts_waiting: 0, approvals_waiting: 0, auto: false, hunt: false, page: 'ai-security-swarm.html' }, o || {});
// SD-WAN steering summary (GET /api/soc/netops/fortigate-admin/sdwan/summary, the engine's shape) - SYNTHETIC counts; null = 404, 'fail' = 500
let SDV = null; const sdQ = [];
const sdView = (o) => ({ configured: true, at: NOW, note: '', page: 'sdwan-steering.html', kpis: Object.assign({ fortigates: 2, read: 2, rules: 7, links: 5, links_down: 0, links_out_of_sla: 0, rules_links_bad: 0, shadowed: 0, unused: 0, implicit_apps: 0, recommendations: 0, plans_waiting: 0, computed: 2 }, o || {}) });
// Post-quantum readiness summary (GET /api/itam/certs/pqc/summary, engine/pqc.js shape) - SYNTHETIC counts; null = 404, 'fail' = 500
let PQV = null; const pqQ = []; const { pqView } = require('./fixtures/pqc-summary');
// ISP load summary (GET /api/soc/netops/isp-load/summary, engine/netops/isp-load.js shape) - SYNTHETIC counts and ISP link names only; null = 404, 'fail' = 500
let ISV = null; const isQ = [];
const isView = (o) => Object.assign({ configured: true, at: NOW, page: 'isp-load.html', busy_pct: 80, forecast_days: 30, connect: [], note: 'Counts and ISP links only - no user name.',
  kpis: Object.assign({ fortigates: 1, links: 2, up: 2, down: 0, unknown: 0, out_of_sla: 0, saturated: 0, imbalanced: 0, failover_seen: 0, forecasts: 0, judged: 2, busiest: { id: 'FGT-SYN-01/wan1', name: 'ISP-SYN fibre', fortigate: 'FGT-SYN-01', pct: 42, of: 'contract' }, users_online: 3 }, (o || {}).kpis || {}),
  links: [{ id: 'FGT-SYN-01/wan1', fortigate: 'FGT-SYN-01', interface: 'wan1', isp_name: 'ISP-SYN fibre', state: 'up', util_pct: 42, util_of: 'contract', flags: [] }], findings: (o || {}).findings || [] }, (o || {}).top || {});
let WHOROLE = 'operator'; const asked = [], dutyQ = [], fwQ = [];
(async () => {
  const srv = http.createServer((req, res) => {
    const u = req.url.split('?')[0]; const json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u === '/dashboards/whoami.json') return json(200, { user: 'nora.syn', role: WHOROLE });
    if (u === '/api/soc/duty/items') dutyQ.push(new URL(req.url, 'http://x').searchParams.get('engineer'));
    if (u === '/api/soc/netops/siem-presence' && req.method === 'POST') { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const q = JSON.parse(b); fwQ.push(q);
      json(200, { servers: q.servers.map((x) => Object.assign({ name: x.name, ip: x.ip }, x.name === 'FGT-SYN-01' ? { state: 'receiving', last_log: Date.now(), events_24h: 9 } : { state: 'silent', why: 'no log for 12 h <b>x</b>' })) }); }); return; }
    if (u === '/api/soc/netops/fortigate-admin/ask') { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { asked.push(JSON.parse(b)); json(200, { answer: 'Start with FGT-SYN-01 <img src=x onerror=alert(5)>', proposed: ['FGCH-000005', 'NAC-00002', 'SUP-00003'] }); }); return; }
    if (u === '/api/itam/cucm') return json(500, { error: 'internal error' });
    if (u === '/api/soc/netops/dynamics/perf') return DPX.get(WHOROLE).then((r) => json(r.status, r.body));
    if (u === '/api/itam/azure-cloud/summary') return AZFAIL ? json(500, { error: 'internal error' }) : AZV ? json(200, AZV) : json(404, { error: 'not found' });
    if (u === '/api/soc/cloud-data/stores') return CDV ? json(200, CDV) : json(404, { error: 'not found' });
    if (u === '/api/soc/dlp') return DLPV ? json(200, DLPV) : json(404, { error: 'not found' });
    if (u === '/api/itam/email-signatures/summary') return SIGV ? json(200, SIGV) : json(404, { error: 'not found' });
    if (u === '/api/soc/netops/onboarding/summary') return NOBV ? json(200, NOBV) : json(404, { error: 'not found' });
    if (u === '/api/soc/netops/h3c-wlan') return WLX ? WLX.get(WHOROLE).then((r) => json(r.status, r.body)) : json(404, { error: 'not found' });
    if (u === '/api/soc/netops/fortigate-admin/sdwan/summary') { sdQ.push(u); return SDV === 'fail' ? json(500, { error: 'internal error' }) : SDV ? json(200, SDV) : json(404, { error: 'not found' }); }
    if (u === '/api/itam/ops-wall/history') { owQ.push(req.url); return OWH === 'fail' ? json(500, { error: 'internal error' }) : OWH ? json(200, OWH) : json(404, { error: 'not found' }); }
    if (u === '/api/soc/netops/isp-load/summary') { isQ.push(u); return ISV === 'fail' ? json(500, { error: 'internal error' }) : ISV ? json(200, ISV) : json(404, { error: 'not found' }); }
    if (u === '/api/itam/certs/pqc/summary') { pqQ.push(u); return PQV === 'fail' ? json(500, { error: 'internal error' }) : PQV ? json(200, PQV) : json(404, { error: 'not found' }); }
    if (u === '/api/soc/soc/swarm/summary') { swQ.push(u); return SWV ? json(200, SWV) : json(404, { error: 'The AI Security Swarm is not part of this installation' }); }
    if (u === '/api/itam/m365-backup/summary') { mbQ.push(u); return MBV ? json(200, MBV) : json(404, { error: 'Microsoft 365 Backup is not part of this installation' }); }
    if (M365OFF && /\/vendor\/zyb-org\.js$/.test(u)) { res.writeHead(200, { 'Content-Type': 'application/javascript' }); return res.end(offOrgJs()); }
    if (API[u]) return json(200, API[u]);
    if (u.startsWith('/api/')) return json(404, { error: 'not in this test' });
    fs.readFile(path.join(DASH, u.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.endsWith('.js') ? 'application/javascript' : u.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(); const errs = [];
  const p = await browser.newPage({ viewport: { width: 1400, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message));
  await p.goto('http://127.0.0.1:' + srv.address().port + '/ops-command.html?standalone=1');
  await p.waitForSelector('#p-fw canvas', { timeout: 15000 }); await p.waitForTimeout(800);
  const s = await p.evaluate(() => ({ color: document.documentElement.classList.contains('zyb-color'), css: !!document.getElementById('zyb-color-css'),
    drawn: ['fw', 'nac', 'hv', 'cc', 'wk'].filter((id) => { const c = document.getElementById('c-' + id); return c && !c.hidden && c.getAttribute('role') === 'img'; }),
    ndr: (document.getElementById('p-ndr') || {}).textContent || '', uc: (document.getElementById('p-uc') || {}).textContent || '',
    tiles: [...document.querySelectorAll('#kp .t')].map((t) => t.className + '|' + t.textContent), att: document.getElementById('att').innerText,
    first: (document.querySelector('#att .act') || {}).className || '' }));
  ok(s.color && s.css, 'the colour layer is on every page: ' + JSON.stringify({ c: s.color, css: s.css }));
  ok(s.drawn.length === 5, 'charts drawn for fleet, NAC, Hyper-V, Aramco and AI work: ' + s.drawn.join(','));
  ok(/has not run yet/.test(s.ndr), 'a module not set up says what to do');
  ok(/internal error/.test(s.uc), 'a failing module says why; the others still draw');
  ok(s.tiles.some((t) => /\bbad\b/.test(t) && /FortiGates healthy/.test(t) && /2\/4/.test(t)), 'fleet tile red with 2/4 healthy');
  // CrowdStrike Falcon: the EDR coverage tile, a panel with the sensors by state, what needs a person in the attention list
  ok(s.tiles.some((t) => /\bbad\b/.test(t) && /EDR coverage/.test(t) && /85%/.test(t)), 'the EDR coverage tile: 85 %, red (a critical alert and a contained host)');
  ok(await p.$eval('#p-edr', (e) => /20 sensors · 85% of 20 computers covered · 4 open alert/.test(e.textContent) && e.getAttribute('data-go') === 'crowdstrike.html') && await p.$eval('#c-edr', (c) => c.getAttribute('role') === 'img'), 'the Falcon panel: sensors, coverage, open alerts, the ring drawn; opens Falcon EDR');
  ok(/Falcon · 1 critical endpoint alert/.test(s.att) && /2 person\(s\) whose computer has no Falcon sensor/.test(s.att) && /1 sensor\(s\) in reduced functionality mode/.test(s.att) && /PC-SYN-<b>9<\/b> is network-contained/.test(s.att), 'Falcon in the attention list, escaped: ' + s.att.slice(0, 400));
  ok(!(await p.$('#att b b')), 'a host name stays text');
  // SSL VPN: the users connected now, red when some have no FortiToken; the MFA findings under their own label, to FortiGate Administration
  ok(s.tiles.some((t) => /\bbad\b/.test(t) && /SSL VPN users now\s*5/.test(t) && /6 session\(s\) · 2 without FortiToken/.test(t)), 'the SSL VPN tile: 5 users, 6 sessions, 2 without FortiToken, red');
  ok(/SSL VPN · FGT-SYN-01: 2 SSL VPN user\(s\) connected without FortiToken/.test(s.att), 'the attention list: SSL VPN without FortiToken');
  ok(await p.$$eval('#att .act', (L) => L.some((a) => a.getAttribute('data-go') === 'fortigate-admin.html' && /^\s*high\s*SSL VPN · FGT-SYN-01/.test(a.textContent))), 'the SSL VPN item opens FortiGate Administration');
  ok(s.tiles.some((t) => /\bwarn\b/.test(t) && /Aramco/.test(t) && /62%/.test(t)), 'Aramco readiness tile amber with 62%');
  ok(s.tiles.some((t) => /Open AI work/.test(t) && /3/.test(t)), 'open work from both engines counted');
  ok(/bad/.test(s.first) && /FGT-SYN-01/.test(s.att.split('\n')[0] + s.att), 'critical finding ranked first');
  ok(/Hyper-V/.test(s.att) && /NAC/.test(s.att) && /Aramco CCC/.test(s.att), 'findings of every module listed together');
  ok(!(await p.$('img[src="x"]')), 'hostile text stays text');
  // everything opens its module: a tile, a panel, a bar (with what was clicked), a finding; Enter on a focused panel; engineer names short
  const base = 'http://127.0.0.1:' + srv.address().port + '/ops-command.html?standalone=1';
  const back = async () => { await p.goto(base); await p.waitForSelector('#p-fw canvas', { timeout: 15000 }); await p.waitForTimeout(600); };
  const lands = async (fn, re, m, there) => { await Promise.all([p.waitForURL(re, { timeout: 8000 }).catch(() => null), fn()]); ok(re.test(p.url()), m + ': ' + p.url()); if (there) ok(await p.waitForFunction(there, null, { timeout: 10000 }).then(() => true, () => false), m + ' - and the page shows it'); await back(); };
  // a brand that turns a page off sends its links to the page that does the job (zybPageFor: the Safari brand has no FortiManager, so
  // fortigate-fleet -> fortigate-admin); the expected modules go through the same mapping
  const pageFor = (h) => p.evaluate((x) => (window.zybPageFor ? window.zybPageFor(x) : x), h);
  { const want = []; for (const h of 'fortigate-fleet.html,fortigate-nac.html,ndr.html,hyperv.html,cucm.html,aramco-ccc.html,ai-team.html,server-availability.html,crowdstrike.html,fortigate-admin.html,fortigate-fleet.html,sso-access.html,synthetic.html,usecase-library.html,browsing-monitor.html,dynamics-performance.html'.split(',')) want.push(await pageFor(h));
    const got = (await p.$$eval('#kp .t[data-go]', (L) => L.map((t) => t.getAttribute('data-go')))).join(',');
    ok(got === want.join(','), 'every tile names its module' + (got === want.join(',') ? '' : ': ' + got)); }
  // Dynamics 365 performance: the p95 tile, the panel says where the slowdown sits with counts, the findings on the attention list
  // with what to do - and no person's name (an operator's view carries them; the summary never shows them)
  ok(/Dynamics 365 p95 1,600 ms p95 form load · normally 1,500 ms/.test((await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ')), 'the Dynamics performance tile');
  const dpp = await p.textContent('#p-dperf');
  ok(/One form is slow for everyone who opens it/.test(dpp) && /1 slow form\(s\) · 2 slow quer\(ies\) · 1 person\(s\) slower than usual · 1 heavy batch job\(s\) in business hours/.test(dpp) && await p.$eval('#p-dperf', (e) => e.getAttribute('data-go')) === 'dynamics-365.html', 'the Dynamics performance panel: where, counts; it opens the Dynamics 365 hub');
  const dpa = await p.$$eval('#att .act', (L) => L.filter((a) => /Dynamics 365 · /.test(a.textContent)).map((a) => a.textContent).join('\n'));
  ok(/A form is slower than its own normal/.test(dpa) && /Ask the Dynamics partner to trace this form/.test(dpa) , 'Dynamics findings with what to do on the attention list');
  ok(!/nora\.syn|omar\.syn|sara\.syn/.test(dpp + dpa), 'no person named in the Dynamics panel or findings');
  // browsing traffic: the tile, the top sites allowed / blocked, the policy gaps and risky applications on the attention list
  ok(/Web requests 24 h 12,000 5% blocked · 140 users · 30 risky allowed/.test((await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ')), 'the browsing tile');
  ok(await p.$eval('#p-web', (e) => /900 sites · 140 users · top apps: YouTube, Tor · 30 risky allowed/.test(e.textContent)) && JSON.stringify(await p.evaluate(() => Chart.getChart(document.getElementById('c-web')).data.datasets.map((d) => d.data))) === '[[3000,30],[0,10]]', 'the browsing panel: top sites allowed / blocked');
  const aw = await p.$eval('#att', (e) => e.innerText);
  ok(/Web · 30 request\(s\) ALLOWED to a risky category: Proxy Avoidance \(free-proxy\.example <img src=x onerror=alert\(14\)>\)/.test(aw) && /Risky application\(s\) allowed: Tor/.test(aw) && !/nora\.syn/.test(aw), 'policy gaps and risky apps (the unusual-volume indicator is low priority: below the 25 most serious here) - no name on Operations Command');
  // detection coverage: the tile, the panel by tactic, the source to connect and the noisy rules on the attention list
  ok(/Detection coverage 60% 6 of 10 use cases have data/.test((await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ')), 'the detection coverage tile');
  ok(await p.$eval('#p-ucl', (e) => /6 of 10 use cases working · 4 blind spot\(s\) · 1 noisy · 37 alerts in 30 d/.test(e.textContent) && e.getAttribute('data-go') === 'usecase-library.html')
    && JSON.stringify(await p.evaluate(() => Chart.getChart(document.getElementById('c-ucl')).data.datasets.map((d) => d.data))) === '[[2,1],[1,3]]', 'the coverage panel by tactic');
  const auc = await p.$eval('#att', (e) => e.innerText);
  ok(/Detection · Connect Endpoint protection \(EDR\) - unlocks 3 use case\(s\) <img src=x onerror=alert\(13\)>/.test(auc) && /1 noisy rule\(s\)/.test(auc) && !/Brute force is noisy/.test(auc), 'the source to connect and the noisy rules, as text');
  // each FortiGate's CPU and memory (the busiest first), the poll: when, standalone count, tunnels, a failed poll on the attention list
  ok(await p.$eval('#p-fgr', (e) => /polled \d\d:\d\d · 1 standalone · tunnels 5 up, 1 down · last poll had errors/.test(e.textContent)) && JSON.stringify(await p.evaluate(() => { const ch = Chart.getChart(document.getElementById('c-fgr')); return [ch.data.labels, ch.data.datasets.map((d) => d.data)]; })) === JSON.stringify([['FGT-SYN-01', 'FGT-SYN-02'], [[35, 12], [92, 40]]]), 'FortiGates: CPU and memory per firewall, busiest first');
  const af = await p.$eval('#att', (e) => e.innerText);
  ok(/The last FortiGate poll had errors: FGT-SYN-03: the FortiGate refused the API key \(HTTP 401\) <img src=x onerror=alert\(12\)>/.test(af) && /trusted hosts/.test(af), 'a failed poll on the attention list, as text, with what to check');
  // Dynamics 365: down (the sign-in fails), the front door's runs split into round trip and wait, what needs attention
  const kd = await p.$eval('#kp', (e) => e.innerText.replace(/\s+/g, ' '));
  ok(/Dynamics 365 down round trip 92 ms · wait 2400 ms/.test(kd) && await p.$eval('#kp .t[data-go="synthetic.html"]', (t) => /\bbad\b/.test(t.className)), 'the Dynamics tile: down, red, round trip and wait');
  ok(await p.$eval('#p-dyn', (e) => /Microsoft sign-in .* failing · 99\.3% available 24 h/.test(e.textContent)) && JSON.stringify(await p.evaluate(() => Chart.getChart(document.getElementById('c-dyn')).data.datasets.map((d) => d.data))) === '[[90,91,92],[310,2300,2400]]', 'the Dynamics panel: runs split into round trip and wait');
  const ad = await p.$eval('#att', (e) => e.innerText);
  ok(/Dynamics 365 · Microsoft sign-in <img src=x onerror=alert\(11\)> is failing: timed out/.test(ad) && /people cannot sign in to Dynamics/.test(ad) && !/Portal is failing/.test(ad), 'Dynamics on the attention list: only its own checks, the name as text');
  // single sign-on: on / off with the provider and MFA, the AD groups per role, what needs attention - read only, the provider name stays text
  const kss = await p.$eval('#kp', (e) => e.innerText.replace(/\s+/g, ' '));
  ok(/Single sign-on on ADFS <img src=x onerror=alert\(8\)> · MFA not required/.test(kss) && await p.$eval('#kp .t[data-go="sso-access.html"]', (t) => /\bbad\b/.test(t.className)), 'the SSO tile: on, provider, MFA not required - red');
  ok(await p.$eval('#p-sso', (e) => /On · ADFS .* · 4 AD group\(s\) mapped · SSG-000002 proposed/.test(e.textContent)) && JSON.stringify(await p.evaluate(() => Chart.getChart(document.getElementById('c-sso')).data.datasets[0].data)) === '[1,1,2]', 'the SSO panel: groups per role (admin, operator, viewer)');
  const ats = await p.$eval('#att', (e) => e.innerText);
  ok(/Sign-in · Single sign-on does not require MFA/.test(ats) && /AD group mapping SSG-000002 waiting for a second administrator/.test(ats) && !/no AD group is mapped/.test(ats), 'SSO on the attention list');
  // firmware: on target across FortiGates and H3C, the panel by vendor, what needs attention (behind, no target, waiting, a failed plan)
  const kpt = await p.$eval('#kp', (e) => e.innerText.replace(/\s+/g, ' '));
  ok(/Firmware on target 3\/8 3 behind the target · 2 plan\(s\) open/.test(kpt), 'the firmware tile: ' + kpt.slice(-120));
  ok(await p.$eval('#p-fwu', (e) => /being verified/.test(e.textContent)) && JSON.stringify(await p.evaluate(() => { const ch = Chart.getChart(document.getElementById('c-fwu')); return [ch.data.labels, ch.data.datasets.map((d) => d.data)]; })) === JSON.stringify([['FortiGates', 'H3C switches'], [[0, 3], [1, 0], [1, 2], [0, 1]]]), 'the firmware panel: on target / patch / behind / no target, per vendor');
  const at = await p.$eval('#att', (e) => e.innerText);
  ok(/2 H3C switch\(es\) behind/.test(at) && /1 H3C switch\(es\) without a target/.test(at) && /1 firmware plan\(s\) waiting for a second person/.test(at) && /H3C H3FW-000002 not verified: R6728 on SYN-ACC-B/.test(at), 'firmware on the attention list');
  // regression: each item ends with its fix and an "open" link (no "undefined"); the FortiGates' SIEM state is asked once and listed once
  ok(!/undefined/.test(at) && /Plan an upgrade/.test(at) && (at.match(/FGT-SYN-02 stopped sending its logs/g) || []).length === 1 && fwQ.length === 1, 'attention items whole, the SIEM asked once (' + fwQ.length + ')');
  ok(!/FGCH-000008/.test(at) && /<img src=x onerror=alert\(7\)>/.test(at), 'only firmware plans; the error stays text');
  ok((await p.$$eval('.oc-p', (L) => L.filter((x) => !x.getAttribute('data-go')).length)) === 0 && (await p.$$eval('#att .act', (L) => L.every((x) => x.getAttribute('data-go')))), 'every panel and finding names its module');
  ok(JSON.stringify(await p.evaluate(() => Chart.getChart(document.getElementById('c-wk')).data.labels)) === JSON.stringify(['Firewall Engineer', 'Hyper-V Administrator']), 'AI engineer names short on the axis, never cut off');
  const barAt = (id, ds, i) => p.evaluate(([id, ds, i]) => { const c = document.getElementById(id); c.scrollIntoView({ block: 'center' }); const ch = Chart.getChart(c), b = ch.getDatasetMeta(ds).data[i], r = c.getBoundingClientRect(); return b.horizontal ? { x: r.left + (b.x + b.base) / 2, y: r.top + b.y } : { x: r.left + b.x, y: r.top + (b.y + b.base) / 2 }; }, [id, ds, i]);
  { const b0 = await barAt('c-fgr', 1, 0); await lands(() => p.mouse.click(b0.x, b0.y), /fortigate-admin\.html#FGT-SYN-01$/, 'a firewall\'s bar opens it on FortiGate Administration'); }
  await lands(() => p.click('#kp .t[data-go="hyperv.html"]'), /\/hyperv\.html$/, 'a tile opens its module');
  await lands(() => p.click('#p-ndr .oc-note'), /\/ndr\.html$/, 'a panel opens its module (anywhere on it)');
  await lands(() => p.click('#p-ndr h2'), /\/ndr\.html$/, 'its title too');
  await lands(async () => { const b = await barAt('c-hv', 1, 0); await p.mouse.click(b.x, b.y); }, /\/hyperv\.html#host=HV-SYN-01$/, 'a Hyper-V bar opens that host', () => { const e = document.getElementById('hvhost-hv-syn-01'); return e && /solid/.test(e.style.outline); });
  await lands(async () => { const b = await barAt('c-wk', 0, 0); await p.mouse.click(b.x, b.y); }, /\/ai-team\.html#(engineer=AI%20Firewall%20Engineer%20\(FortiGate\)|view=eng)$/, 'an engineer bar opens that engineer (then its card on the Engineers view)', () => { const c = document.querySelector('#team [data-engid="fw-eng-syn"]'); return c && /solid/.test(c.style.outline) && document.getElementById('team').classList.contains('at-on'); });
  { const fl = (await pageFor('fortigate-fleet.html')).replace(/[.?#]/g, '\\$&');
    await lands(() => p.click('#att .act'), new RegExp('/' + fl + '$'), 'a finding opens its module'); }
  await lands(async () => { await p.focus('#p-cc'); await p.keyboard.press('Enter'); }, /\/aramco-ccc\.html$/, 'Enter on a focused panel');
  // the FortiGates' own logs: on the fleet panel; one that stopped goes on the attention list
  ok(await p.waitForFunction(() => /1 of 2 sending/.test((document.getElementById('fw-siem') || {}).textContent || '')).then(() => true, () => false), 'fleet panel: FortiGate logs in the SIEM');
  ok(await p.waitForFunction(() => /FortiGate FGT-SYN-02 stopped sending its logs/.test(document.getElementById('att').textContent)).then(() => true, () => false) && /<b>x<\/b>/.test(await p.textContent('#att')), 'attention: the FortiGate that stopped, why escaped');
  ok(fwQ.length >= 1 && fwQ[0].servers.some((x) => x.ip === '10.20.0.1'), 'asked by name and IP');
  // servers in the SIEM: a ring of the states, a tile, what stopped or never sent on the attention list
  ok(await p.$eval('#c-siem', (c) => c.getAttribute('role') === 'img') && /3 not sending logs · 1 stopped/.test(await p.textContent('#p-siem')), 'SIEM panel: the states drawn, what is not sending');
  ok(/Servers in SIEM\s*1\/4/.test(await p.$eval('#kp', (e) => e.innerText.replace(/\s+/g, ' '))), 'the tile: servers sending logs');
  const at2 = await p.textContent('#att'); ok(/SRV-SYN-02 <img src=x onerror=alert\(9\)> stopped sending logs/.test(at2) && /SRV-SYN-03 \(critical\) sends no logs/.test(at2) && !/SRV-SYN-04/.test(at2), 'attention: the server that stopped, the critical one that never sent - not every non-critical one');
  // the AI Security Administrator: the three security engineers' work, a question, each proposal with where it is approved
  await p.waitForFunction(() => /Firewall/.test(document.getElementById('aiw').innerText) && /AI on/.test(document.getElementById('aistat').textContent));
  ok(/<b>Firewall<\/b>/.test(await p.$eval('#aiw', (e) => e.innerHTML)) && /FGT-SYN CPU high/.test(await p.textContent('#aiw')) && (await p.$$('#aiw a')).length === 3, 'AI: the firewall, NAC and NDR engineers\' work, linked');
  // performance: the SOC desk's open work is read ONCE per round (no per-engineer reads) and split in the page
  { const n0 = dutyQ.length; await p.goto(base); await p.waitForFunction(() => /FGT-SYN CPU high/.test((document.getElementById('aiw') || {}).textContent || ''), null, { timeout: 15000 }); await p.waitForTimeout(500);
    const q = dutyQ.slice(n0); ok(q.length === 1 && q[0] === null, 'one load of the page: the duty list read once, not per engineer: ' + JSON.stringify(q)); }
  await p.click('[data-aiq="Is any NDR detection likely an attack, and what is the response?"]'); await p.click('#aib'); await p.waitForFunction(() => /Start with FGT-SYN-01/.test(document.getElementById('aians').innerText));
  ok(asked.length === 1 && asked[0].question === 'About the network security estate (firewalls, audit, network access, NDR): Is any NDR detection likely an attack, and what is the response?', 'AI: the question: ' + JSON.stringify(asked[0]));
  ok(JSON.stringify(await p.$$eval('#aians a', (L) => L.map((a) => a.getAttribute('href')))) === JSON.stringify(['fortigate-admin.html', 'fortigate-nac.html', 'ndr.html']), 'AI: each proposal links to where it is approved');
  ok(!(await p.$('img[src="x"]')) && /<img/.test(await p.textContent('#aians')), 'AI: the answer stays text');
  await p.click('#aisa h2'); ok(/ops-command\.html/.test(p.url()), 'AI: the section is not a link to another page');
  // light theme still readable: the KPI number is darker than its tile
  await p.evaluate(() => document.documentElement.setAttribute('data-zyb-theme', 'light'));
  const lc = await p.evaluate(() => getComputedStyle(document.querySelector('#kp .t .v')).color);
  ok(/rgb\((\d+), (\d+), (\d+)\)/.test(lc) && RegExp.$1 < 200, 'light theme: KPI number dark enough: ' + lc);
  // a viewer: no questions, and the engineers' work (it names devices and hosts) is not read
  WHOROLE = 'viewer'; const nq = dutyQ.length; await p.goto('http://127.0.0.1:' + srv.address().port + '/ops-command.html?standalone=1'); await p.waitForFunction(() => /analysts and above/.test(document.getElementById('aiw').innerText));
  ok(await p.$eval('#aiask', (e) => e.hidden) && !dutyQ.slice(nq).some((e) => ['fortigate', 'nac', 'ndr'].includes(e)), 'viewer: no AI questions, the engineers\' work not even read');
  ok(!(await p.evaluate(() => /FGT-SYN-01 offline|Firewall<\/b>/.test(document.getElementById('aiw').innerHTML))), 'viewer: the security engineers\' work is not shown');
  // not set up: says how, the local accounts with 2FA stay the way in; then a viewer (neither readable): no panel
  const keepCfg = API['/auth/admin/config']; API['/auth/admin/config'] = { sso: {} }; await back();
  ok(/Not set up: people sign in with platform accounts and 2FA/.test(await p.textContent('#p-sso')) && /Single sign-on not set up/.test((await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ')), 'SSO not set up: what to do');
  const keepG = API['/api/itam/sso-groups']; delete API['/auth/admin/config']; delete API['/api/itam/sso-groups']; await back();
  ok(!(await p.$('#p-sso')) || /not installed|404/.test(await p.textContent('#p-sso')), 'SSO not readable: no misleading panel');
  API['/auth/admin/config'] = keepCfg; API['/api/itam/sso-groups'] = keepG; await back();
  // Dynamics 365 up again but the service slower than its own normal: amber "slow", the finding names the provider's side
  const dynS = API['/api/soc/netops/synthetic'].checks[1]; Object.assign(dynS, { status: 'up', where: { verdict: 'normal' }, last: { ok: true } }); await back();
  ok(/Dynamics 365 slow/.test((await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ')) && /Dynamics 365 is answering slower than usual/.test(await p.$eval('#att', (e) => e.innerText)) && /provider's side/.test(await p.$eval('#att', (e) => e.innerText)), 'Dynamics slower on the service side: amber, said with the figures');
  // Dynamics 365 performance not connected: a quiet note with what to connect, no tile, no alarm
  DPX.cleanup(); DPX = dynPerf({ configured: false }); await back();
  ok(/Not connected yet/.test(await p.textContent('#p-dperf')) && /Monitoring and telemetry parameters/.test(await p.textContent('#p-dperf')) && !/Dynamics 365 p95/.test(await p.$eval('#kp', (e) => e.innerText)), 'Dynamics performance not connected: what to connect');
  DPX.cleanup();
  // Wireless (H3C): the Wi-Fi tile (5 of 6 up, 16 clients - red: an AP is down), the panel with busy radios / overlaps / weak share,
  // the findings on the attention list with what to do - no client identity; not connected → a quiet note, no tile
  WLX = await wlan(); await back();
  ok(/Wi-Fi APs up 5 \/ 6 16 client\(s\) now/.test((await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ')) && await p.$eval('#kp .t[data-go="h3c-wireless.html"]', (t) => /bad/.test(t.className)).catch(() => false), 'the Wi-Fi tile (red: an AP is down)');
  const wlp = await p.textContent('#p-wlan');
  ok(/5 of 6 AP\(s\) up · 16 client\(s\) · 1 busy radio\(s\) \(busiest AP-05 5 GHz 82%\) · 2 co-channel overlap\(s\) · 25% of clients on a weak signal/.test(wlp) && await p.$eval('#p-wlan', (e) => e.getAttribute('data-go')) === 'h3c-wireless.html', 'the wireless panel: ' + wlp.slice(0, 200));
  const wla = await p.$$eval('#att .act', (L) => L.filter((a) => /Wireless · /.test(a.textContent)).map((a) => a.textContent).join('\n'));
  ok(/AP-03 is not running on the controller/.test(wla) && /Check its PoE switch port and cabling/.test(wla), 'wireless findings with what to do on the attention list');
  ok(!/0a1b-2c3d|nora\.syn|user\d+\.syn/.test(wlp + wla + await p.content()) && !(await p.evaluate(() => window.__xss)), 'no client identity, no markup');
  WLX.cleanup(); WLX = await wlan({ configured: false }); await back();
  ok(/No H3C wireless controller yet/.test(await p.textContent('#p-wlan')) && !/Wi-Fi APs up/.test(await p.$eval('#kp', (e) => e.innerText)), 'wireless not connected: what to connect, no tile');
  WLX.cleanup();
  // DLP: the tile (5 open, red - high-risk findings), the panel with counts per risk / channels reading / proposals waiting, the
  // high-risk channels and the waiting approval on the attention list - counts only, no account, file or matched value
  DLPV = dlpView(); await back();
  ok(/DLP open findings 5 2 high risk/.test((await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ')) && await p.$eval('#kp .t[data-go="dlp-center.html"]', (t) => /bad/.test(t.className)).catch(() => false), 'the DLP tile (red: high-risk findings), opens DLP Detection & Response');
  const dlp = await p.textContent('#p-dlp');
  ok(/5 open finding\(s\) · 2 high risk · 2 medium · 3 account\(s\) to review · 1 proposal\(s\) waiting for approval · 3 of 6 channel\(s\) reading/.test(dlp) && await p.$eval('#p-dlp', (e) => e.getAttribute('data-go')) === 'dlp-center.html', 'the DLP panel: counts by risk, channels reading (photos not counted), approvals waiting');
  ok(await p.$eval('#c-dlp', (c) => !!(window.Chart && window.Chart.getChart(c))), 'findings per channel drawn');
  const dla = await p.$$eval('#att .act', (L) => L.filter((a) => /DLP · /.test(a.textContent)).map((a) => a.textContent).join('\n'));
  ok(/2 high-risk DLP finding\(s\) - Outbound email 1, OneDrive \/ SharePoint sharing 1/.test(dla) && /1 DLP containment proposal\(s\) waiting for approval/.test(dla) && /DLP could not read Printing/.test(dla), 'DLP on the attention list: high-risk channels, approvals waiting, a channel that failed');
  ok(!/omar\.syn|Customers\.xlsx|10xxxxxx/.test(dlp + dla + await p.$eval('#kp', (e) => e.innerText)) && !(await p.evaluate(() => window.__xss)), 'counts only - no account, file or matched value; no markup');
  // nothing open and every channel quiet: green, "no open DLP finding"
  DLPV = dlpView({ kpis: { open: 0, high: 0, medium: 0, people: 0, proposals_waiting: 0 }, channels: dlpView().channels.map((c) => Object.assign({}, c, { findings: 0, high: 0, state: c.channel === 'camera' ? 'off' : 'ok', error: null, connect: null })) }); await back();
  ok(await p.$eval('#kp .t[data-go="dlp-center.html"]', (t) => /ok/.test(t.className)).catch(() => false) && /No open DLP finding/.test(await p.textContent('#p-dlp')), 'nothing open: a green tile, the panel says so');
  // installed, never read: what to connect first, no tile, no alarm
  DLPV = dlpView({ at: null, kpis: {}, channels: dlpView().channels.map((c) => Object.assign({}, c, { state: c.channel === 'camera' ? 'off' : 'not read', findings: 0, high: 0, error: null, connect: c.channel === 'camera' ? null : 'Forward the synthetic ' + c.channel + ' logs' })) }); await back();
  ok(/DLP is installed but has not read any source yet - first: Outbound email/.test(await p.textContent('#p-dlp')) && !/DLP open findings/.test(await p.$eval('#kp', (e) => e.innerText)) && !(await p.evaluate(() => window.__xss)), 'DLP not read yet: what to connect, no tile');
  // a viewer: the same counts (the overview carries no names for them)
  DLPV = dlpView({ role: 'viewer', named: false, top_users: { hidden: true }, proposals: 1 }); WHOROLE = 'viewer'; await back();
  ok(/5 open finding\(s\)/.test(await p.textContent('#p-dlp')), 'a viewer sees the DLP counts');
  WHOROLE = 'operator'; DLPV = null;
  // network device onboarding: no tile before the summary exists; the tile N / M (red: failing), the panel with counts per state and
  // type and the calm interrupted read, the stacked bars per area, at most 3 failing devices on the attention list with their fix and the
  // assistant step, a hostile device name as text, a link that is not the assistant's never used
  ok(!/Network devices onboarded/.test(await p.$eval('#kp', (e) => e.innerText)), 'no onboarding tile before the summary is there');
  NOBV = nobView(); await back();
  { const kp = (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/Network devices onboarded 2 \/ 5 2 failing · 1 in progress/.test(kp) && await p.$eval('#kp .t[data-go="connections.html#netonboard"]', (t) => /bad/.test(t.className)).catch(() => false), 'the onboarding tile: 2 / 5, red with failing devices, opens the assistant section'); }
  const nob = await p.textContent('#p-netob');
  ok(/2 onboarded · 1 in progress · 2 failing of 5 network device\(s\) · H3C switches 1\/2, WX controllers 1\/1, FortiGates 0\/2 · 1 read\(s\) interrupted by a restart - read again shortly/.test(nob), 'the panel: counts per state and type, the interrupted read calm: ' + nob);
  ok(await p.$eval('#c-netob', (c) => { const ch = window.Chart && window.Chart.getChart(c); return !!ch && ch.data.labels.join(',') === 'Switch Manager,Port Map,Wireless,Syslog,Certificate' && ch.data.datasets.map((d) => d.label).join(',') === 'OK,Stale,Failing'; }), 'stacked bars per area: OK / stale / failing');
  { const na = await p.$$eval('#att .act', (L) => L.filter((a) => /Network onboarding · /.test(a.textContent)).map((a) => [a.textContent.replace(/\s+/g, ' '), a.getAttribute('data-go')]));
    ok(na.length === 3, 'at most 3 failing devices on the attention list: ' + na.length);
    ok(na.some((x) => /FGT-<img src=x onerror=window.__xss=1>: Certificate - The SIEM does not trust the FortiGate's certificate/.test(x[0]) && /Re-pin certificate \(step 5\)/.test(x[0]) && x[1] === 'connections.html?onboard=fgt-bad&step=hostkey#netonboard'), 'a failing device: its area, the plain reason, the fix and the assistant step');
    ok(na.some((x) => /SW-B-SYN/.test(x[0]) && x[1] === 'connections.html#netonboard'), 'a link that is not the assistant\'s is never used');
    ok(!na.some((x) => /WX-riyadh-ho/.test(x[0])), 'the interrupted read is not on the attention list'); }
  ok(!(await p.evaluate(() => window.__xss)) && !(await p.$('#att img')) && !(await p.$('#kp img')), 'a hostile device name stays text');
  // only in progress / stale: amber; all synced: green
  NOBV = nobView({ failing: 0, onboarded: 4, failing_devices: [], calm: [], interrupted: 0 }); await back();
  ok(await p.$eval('#kp .t[data-go="connections.html#netonboard"]', (t) => /warn/.test(t.className)).catch(() => false), 'in progress: an amber tile');
  NOBV = nobView({ total: 3, onboarded: 3, in_progress: 0, failing: 0, interrupted: 0, failing_devices: [], in_progress_devices: [], calm: [], by_area: { switch_manager: { label: 'Switch Manager', ok: 2, stale: 0, failing: 0, off: 0, interrupted: 0 } } }); await back();
  ok(await p.$eval('#kp .t[data-go="connections.html#netonboard"]', (t) => /\bok\b/.test(t.className)).catch(() => false) && /3 \/ 3/.test(await p.$eval('#kp', (e) => e.innerText)), 'all onboarded and syncing: a green tile');
  // no network device yet: what to do, no tile
  NOBV = nobView({ total: 0, onboarded: 0, in_progress: 0, failing: 0, interrupted: 0, by_type: {}, by_area: {}, failing_devices: [], in_progress_devices: [], calm: [] }); await back();
  ok(/No network device yet - Integration Hub → Add network device/.test(await p.textContent('#p-netob')) && !/Network devices onboarded \d/.test((await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ')), 'no device yet: the empty state, no tile');
  NOBV = null;
  // Email signatures: no tile before the summary exists; the tile with the coverage (red: a ZYB-SIG- rule drifted), the panel with the
  // counts per method, the stacked bars per method, at most 3 on the attention list linking to the right section; amber (out of date,
  // approvals waiting), green; not set up: the empty state, no tile; a hostile template name stays text
  ok(!/Email signatures/.test(await p.$eval('#kp', (e) => e.innerText)), 'no signature tile before the summary is there');
  SIGV = sigView(); await back();
  { const kp = (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/Email signatures 85% 1\/2 rule\(s\) in sync · 25\/40 mailbox\(es\) · 2 waiting/.test(kp) && await p.$eval('#kp .t[data-go="email-signatures.html"]', (t) => /bad/.test(t.className)).catch(() => false), 'the signature tile: coverage, red with a drifted rule: ' + kp.slice(-200)); }
  const sg = (await p.textContent('#p-esig')).replace(/\s+/g, ' ');
  ok(/85 of 100 people covered · rules: 1 in sync, 1 drifted · mailboxes: 25 in sync, 5 out of date · 20 with data gaps · 2 approval\(s\) waiting · last deployment 2026-12-06 ok · read-back 2026-12-07 ok/.test(sg) && await p.$eval('#p-esig', (e) => e.getAttribute('data-go')) === 'email-signatures.html', 'the signature panel: coverage, per method, data quality, approvals, last deployment / read-back: ' + sg);
  ok(await p.$eval('#c-esig', (c) => { const ch = window.Chart && window.Chart.getChart(c); return !!ch && ch.data.labels.join(',') === 'Transport rules,Mailbox signatures' && ch.data.datasets.map((d) => d.label).join(',') === 'In sync,Out of date / drifted,Failed,Not deployed' && ch.data.datasets[1].data.join(',') === '1,5'; }), 'stacked bars per method: in sync / out of date / failed / not deployed');
  { const sa = await p.$$eval('#att .act', (L) => L.filter((a) => /Email signatures · /.test(a.textContent)).map((a) => [a.textContent.replace(/\s+/g, ' '), a.getAttribute('data-go')]));
    ok(sa.length === 3, 'at most 3 signature items on the attention list: ' + sa.length);
    ok(sa.some((x) => /1 ZYB-SIG- transport rule\(s\) changed outside the platform/.test(x[0]) && x[1] === 'email-signatures.html#deploy'), 'a drifted rule, linking to Deployment');
    ok(sa.some((x) => /5 mailbox signature\(s\) out of date/.test(x[0])) && sa.some((x) => /2 signature approval\(s\) waiting/.test(x[0])), 'out of date and approvals waiting'); }
  ok(!(await p.evaluate(() => window.__xss)) && !(await p.$('#kp img')) && !(await p.$('#p-esig img')), 'a hostile template name stays text');
  ok(!/\.syn@|corp\.syn/.test(sg), 'counts only on the panel');
  SIGV = sigView({ transport: { rules: 2, in_sync: 2, drifted: 0, missing: 0, failed: 0, not_deployed: 0 } }); await back();
  ok(await p.$eval('#kp .t[data-go="email-signatures.html"]', (t) => /warn/.test(t.className)).catch(() => false), 'out of date / approvals waiting: an amber tile');
  { const sa = await p.$$eval('#att .act', (L) => L.filter((a) => /Email signatures · /.test(a.textContent)).map((a) => [a.textContent, a.getAttribute('data-go')]));
    ok(sa.some((x) => /20 of 100 people miss details for their signature/.test(x[0]) && x[1] === 'email-signatures.html#quality'), 'a data-quality gap links to Data quality'); }
  SIGV = sigView({ transport: { rules: 2, in_sync: 2, drifted: 0, missing: 0, failed: 0, not_deployed: 0 }, mailbox: { in_scope: 40, in_sync: 40, out_of_date: 0, failed: 0, not_deployed: 0 }, approvals_waiting: { versions: 0, deployments: 0, total: 0 }, data_quality: { users: 100, with_issue: 5 } }); await back();
  ok(await p.$eval('#kp .t[data-go="email-signatures.html"]', (t) => /\bok\b/.test(t.className)).catch(() => false), 'all in sync: a green tile');
  SIGV = sigView({ set_up: false, templates: { total: 0 } }); await back();
  ok(/Email signatures not set up yet - create a template and connect Exchange Online/.test(await p.textContent('#p-esig')) && !/Email signatures \d/.test((await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ')), 'not set up: the empty state, no tile');
  SIGV = null;
  // Microsoft 365 backup: the tile (protected %, green / amber / red), the panel (coverage, RPO, last runs, storage, restore test,
  // anomalies, approvals), the stacked bars per workload, at most 3 attention items into the right section; not set up: a note and no
  // tile; module off (brand): no card and no request; a hostile target name stays text
  ok(!/M365 backup/.test(await p.$eval('#kp', (e) => e.innerText)) && !(await p.$('#p-m365bk')), 'no backup card while the module answers 404');
  MBV = m365View(); await back();
  { const kp = (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/M365 backup 98% protected · RPO 11 h/.test(kp) && await p.$eval('#kp .t[data-go="m365-backup.html"]', (t) => /\bok\b/.test(t.className)).catch(() => false), 'the backup tile: 98 % protected, green: ' + kp); }
  { const mp = (await p.textContent('#p-m365bk')).replace(/\s+/g, ' ');
    ok(/Mailboxes 116\/120 · OneDrive 118\/118 · SharePoint 28\/30 · RPO Mailboxes 10 h, OneDrive 10 h, SharePoint 11 h · last runs Mailboxes ok, OneDrive ok, SharePoint ok/.test(mp) && /restore test passed/.test(mp) && /full in 200 d/.test(mp) && /S3-SYN: no fill date yet, immutable/.test(mp), 'the backup panel: ' + mp);
    ok(await p.$eval('#p-m365bk', (e) => e.getAttribute('data-go')) === 'm365-backup.html', 'the panel opens Microsoft 365 Backup'); }
  ok(await p.$eval('#c-m365bk', (c) => { const ch = window.Chart && window.Chart.getChart(c); return !!ch && ch.data.labels.join(',') === 'Mailboxes,OneDrive,SharePoint' && ch.data.datasets.map((d) => d.label).join(',') === 'Native,Veeam,Both,None' && ch.data.datasets[3].data.join(',') === '4,0,2'; }), 'the stacked bars per workload (native / Veeam / both / none)');
  ok(!(await p.evaluate(() => window.__xss)) && !(await p.$('#p-m365bk img')), 'a hostile target name stays text');
  MBV = m365View({ anomalies: { open: 1, worst: 'critical', latest: [{ workload: 'sharepoint', at: NOW, severity: 'critical', pinned: true }] }, failed_scopes: 2, approvals_waiting: 1,
    last_runs: [{ workload: 'mail', state: 'failed', failed_scopes: 2 }, { workload: 'onedrive', state: 'ok' }, { workload: 'sharepoint', state: 'ok' }] }); await back();
  ok(await p.$eval('#kp .t[data-go="m365-backup.html"]', (t) => /bad/.test(t.className)).catch(() => false), 'an anomaly / failures: a red tile');
  { const ma = await p.$$eval('#att .act', (L) => L.filter((a) => /M365 backup · /.test(a.textContent)).map((a) => [a.textContent.replace(/\s+/g, ' '), a.getAttribute('data-go')]));
    ok(ma.length === 3, 'at most 3 backup items on the attention list: ' + ma.length);
    ok(ma[0] && /1 ransomware-like change pattern\(s\) in Microsoft 365 backup runs - SharePoint/.test(ma[0][0]) && ma[0][1] === 'm365-backup.html#anomalies' && /critical/.test(ma[0][0]), 'the ransomware flag first, to the anomalies section');
    ok(ma.some((x) => /2 Microsoft 365 backup scope\(s\) failed/.test(x[0]) && x[1] === 'm365-backup.html#runs') && ma.some((x) => /1 Microsoft 365 restore \/ export request\(s\) waiting/.test(x[0]) && x[1] === 'm365-backup.html#requests'), 'failed scopes and approvals waiting, each to its section'); }
  MBV = m365View({ restore_test: { state: 'due' }, storage: [{ id: 'nas1', label: 'NAS-SYN', kind: 'local', role: 'primary', reach: 'ok', days_to_full: 25, immutable: false }] }); await back();
  ok(await p.$eval('#kp .t[data-go="m365-backup.html"]', (t) => /warn/.test(t.className)).catch(() => false), 'a restore test due / storage under 30 days: an amber tile');
  MBV = m365View({ storage: [{ id: 'nas1', label: 'NAS-SYN', kind: 'local', role: 'primary', reach: 'ok', days_to_full: 9, immutable: false }] }); await back();
  ok(await p.$eval('#kp .t[data-go="m365-backup.html"]', (t) => /bad/.test(t.className)).catch(() => false) && /Microsoft 365 backup storage is full in about 9 day/.test(await p.textContent('#att')), 'storage under 14 days: red, on the attention list');
  MBV = m365View({ configured: false, note: 'Microsoft 365 Backup is not set up yet - connect the backup app and a storage target' }); await back();
  ok(/not set up yet - connect the backup app and a storage target/.test(await p.textContent('#p-m365bk')) && !/M365 backup/.test(await p.$eval('#kp', (e) => e.innerText)), 'not set up: the note, no tile');
  MBV = m365View(); M365OFF = true; const q0 = mbQ.length; await back();
  ok(!(await p.$('#p-m365bk')) && !/M365 backup/.test(await p.$eval('#kp', (e) => e.innerText)) && mbQ.length === q0, 'module off (brand): no card, no tile, no request');
  M365OFF = false; MBV = null;
  // Azure (Azure Cloud Servers' summary): no tile before it exists; not connected - where to connect it, no tile; the tile running / total
  // (red: a management port open to the internet, critical patches, a failed backup or a high-risk VM), the panel with every area and
  // "not read" for a section not read (never 0), the stacked bars per area, at most 3 attention items opening their Maintain tab; amber;
  // green; counts only - a hostile VM, NSG or subscription name never reaches the page
  ok(!/Azure VMs/.test(await p.$eval('#kp', (e) => e.innerText)), 'no Azure tile before the summary is there');
  AZV = { connected: false, read: false, at: null, vms: null }; await back();
  ok(/Azure is not connected yet - Integration Hub → Microsoft Azure \(Connect Azure\)/.test(await p.textContent('#p-azure')) && !/Azure VMs/.test(await p.$eval('#kp', (e) => e.innerText)) && await p.$eval('#p-azure', (e) => e.getAttribute('data-go')) === 'connections.html#cn-azure', 'Azure not connected: where to connect it, no tile');
  AZV = azView(); await back();
  { const kp = (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/Azure VMs 2 \/ 4 1 high risk/.test(kp) && await p.$eval('#kp .t[data-go="azure-cloud.html"]', (t) => /bad/.test(t.className)).catch(() => false), 'the Azure tile: running / total, red: ' + kp.slice(-80)); }
  { const az = (await p.textContent('#p-azure')).replace(/\s+/g, ' ');
    ok(/2 running · 1 stopped · 1 deallocated · risk 1 high, 1 medium · no backup 1, failed 1 · critical patches 1 · Defender findings not read · management ports open 1 \(internet 1\) · cost items 5 · not in the register 2 · approvals waiting 2 · read /.test(az), 'the Azure panel, "not read" for Defender: ' + az); }
  ok(await p.$eval('#c-azure', (c) => { const ch = window.Chart && window.Chart.getChart(c); return !!ch && ch.data.labels.join(',') === 'Power,Risk,Backup,Patches,Defender,Ports,Register' && ch.data.datasets.map((d) => d.label).join(',') === 'OK,Needs attention,Not read' && ch.data.datasets[2].data[4] === 4; }), 'stacked bars per area: OK / needs attention / not read (Defender not read)');
  { const aa = await p.$$eval('#att .act', (L) => L.filter((a) => /Azure · /.test(a.textContent)).map((a) => [a.textContent.replace(/\s+/g, ' '), a.getAttribute('data-go')]));
    ok(aa.length === 3, 'at most 3 Azure items: ' + aa.length);
    ok(/1 Azure VM\(s\) with a management port \(RDP \/ SSH \/ WinRM\) open to the internet/.test(aa[0][0]) && aa[0][1] === 'azure-cloud.html#maintain=ports' && aa.some((x) => x[1] === 'azure-cloud.html#maintain=patches') && aa.some((x) => x[1] === 'azure-cloud.html#maintain=backup'), 'worst first, each opening its Maintain tab: ' + JSON.stringify(aa)); }
  ok(!(await p.evaluate(() => window.__xss)) && !/vm-<img|nsg-<b>|sub-<script/.test(await p.textContent('main')), 'counts only: a hostile VM, NSG or subscription name never reaches the page');
  AZV = azView({ ports: { vms: 0, internet: 0 }, patches: { critical: 0, security: 0, current: 3, not_assessed: 1 }, backup: { protected: 3, old: 0, none: 1, failed: 0 }, risk: { high: 0, medium: 1, low: 3 } }); await back();
  ok(await p.$eval('#kp .t[data-go="azure-cloud.html"]', (t) => /warn/.test(t.className)).catch(() => false), 'a VM without backup: an amber tile');
  AZV = azView({ ports: { vms: 0, internet: 0 }, patches: { critical: 0, security: 0, current: 4, not_assessed: 0 }, backup: { protected: 4, old: 0, none: 0, failed: 0 }, risk: { high: 0, medium: 0, low: 4 }, errors: [], approvals_waiting: { plans: 0, power: 0 },
    cost: { orphan_disks: 0, orphan_ips: 0, stopped_billed: 0, rightsize: 0 }, vms: { total: 4, running: 4, stopped: 0, deallocated: 0, other: 0 }, subscriptions: { total: 1, reader_missing: 0, reader_ok: 1, by_subscription: [] }, defender: { vms_unhealthy: 0, findings: 0, high: 0 } }); await back();
  ok(await p.$eval('#kp .t[data-go="azure-cloud.html"]', (t) => /\bok\b/.test(t.className)).catch(() => false), 'all clear: a green tile');
  // Azure performance (Azure Monitor metrics in the same summary, counts only): healthy - a panel with the counts and a chart, the tile
  // opens Azure Cloud Servers → Performance and says how many servers are seen; overloaded / an anomaly - amber and in the attention list;
  // not read yet - what to do (Read now / Reader / egress), never zeros; the summary failing - the rest of the page still renders
  const AZOK = { ports: { vms: 0, internet: 0 }, patches: { critical: 0, security: 0, current: 4, not_assessed: 0 }, backup: { protected: 4, old: 0, none: 0, failed: 0 }, risk: { high: 0, medium: 0, low: 4 }, errors: [], approvals_waiting: { plans: 0, power: 0 },
    cost: { orphan_disks: 0, orphan_ips: 0, stopped_billed: 0, rightsize: 0 }, vms: { total: 4, running: 4, stopped: 0, deallocated: 0, other: 0 }, subscriptions: { total: 1, reader_missing: 0, reader_ok: 1, by_subscription: [] }, defender: { vms_unhealthy: 0, findings: 0, high: 0 },
    arc: null, rightsizing: { under: 0, over: 0, idle: 0, schedule: 0, anomalies: 0 },
    coverage: { servers_seen: 4, servers_expected: 4, known_missing: 0, subscriptions: { visible: 1, read: 1, no_reader: 0, not_in_list: 0, not_visible: 0 }, unread_subscriptions: 0, sections_not_read: [], truncated: [], unknown_power: 0, gaps: 0 } };
  const perfV = (o) => Object.assign({ at: NOW, read: 4, not_read: 0, not_collected: 0, throttled: false, errors: {}, running: 4, running_read: 4, running_not_read: 0, cpu_high: 0, mem_low: 0, overloaded: 0, downsize: 0, idle: 0, anomalies: 0 }, o || {});
  const azAtt = () => p.$$eval('#att .act', (L) => L.filter((a) => /Azure · /.test(a.textContent)).map((a) => [a.textContent.replace(/\s+/g, ' '), a.getAttribute('data-go')]));
  AZV = azView(Object.assign({}, AZOK, { performance: perfV() })); await back();
  { const pf = (await p.textContent('#p-azperf')).replace(/\s+/g, ' '), kp = (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/4 of 4 running VM\(s\) measured · overloaded 0 \(p95 CPU > 85 %: 0, memory < 10 % free: 0\) · downsize 0 · idle 0 · anomalies 0 · read /.test(pf), 'performance healthy: the counts and when: ' + pf);
    ok(/Azure VMs 4 \/ 4 running \/ total · all 4 seen/.test(kp) && await p.$eval('#kp .t[data-go="azure-cloud.html#performance"]', (t) => /\bok\b/.test(t.className)).catch(() => false), 'healthy: a green tile opening Performance, servers seen: ' + kp.slice(-80));
    ok(await p.$eval('#c-azperf', (c) => { const ch = window.Chart && window.Chart.getChart(c); return !!ch && ch.data.labels.join(',') === 'Measured,Not read,Overloaded,Downsize,Idle,Anomalies'; }) && await p.$eval('#p-azperf', (e) => e.getAttribute('data-go')) === 'azure-cloud.html#performance', 'the performance chart, the panel opens Performance');
    ok(!(await azAtt()).some((x) => /#performance$/.test(x[1])), 'healthy: no performance item in the attention list'); }
  AZV = azView(Object.assign({}, AZOK, { performance: perfV({ running_read: 3, running_not_read: 1, cpu_high: 1, mem_low: 1, overloaded: 2, downsize: 1, idle: 0, anomalies: 1 }), rightsizing: { under: 1, over: 2, idle: 0, schedule: 0, anomalies: 1 },
    coverage: Object.assign({}, AZOK.coverage, { servers_expected: 6, known_missing: 2, unread_subscriptions: 1 }), arc: { total: 1, connected: 0, disconnected: 1, expired: 0 } })); await back();
  { const aa = await azAtt(), kp = (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(await p.$eval('#kp .t[data-go="azure-cloud.html#performance"]', (t) => /warn/.test(t.className)).catch(() => false) && /4 of 6 seen/.test(kp), 'overloaded: an amber tile, "4 of 6 seen": ' + kp.slice(-80));
    ok(aa.some((x) => /2 Azure VM\(s\) overloaded \(p95 CPU over 85 % or under 10 % memory free, 7 days\)/.test(x[0]) && x[1] === 'azure-cloud.html#performance') && aa.some((x) => /1 Azure VM\(s\) with unusual use in the last 24 h/.test(x[0]) && x[1] === 'azure-cloud.html#performance'), 'overloaded and the anomaly in the attention list, opening Performance: ' + JSON.stringify(aa));
    ok(/3 of 4 running VM\(s\) measured · overloaded 2 .* · 1 running VM\(s\) not read/.test((await p.textContent('#p-azperf')).replace(/\s+/g, ' ')) && await p.$eval('#p-azperf .oc-st', (e) => /warn/.test(e.className)), 'the panel: overloaded, amber, the VM not read'); }
  AZV = azView(Object.assign({}, AZOK, { performance: null })); await back();
  { const pf = (await p.textContent('#p-azperf')).replace(/\s+/g, ' ');
    ok(/Azure performance metrics not read yet - Read now on Azure Cloud Servers → Performance; the app needs the Reader role .*Microsoft\.Insights\/metrics\/read.* management\.azure\.com:443/.test(pf) && !(await p.$('#c-azperf')) && !/overloaded 0/.test(pf), 'not read: guidance, not zeros: ' + pf); }
  AZV = azView(Object.assign({}, AZOK, { performance: perfV({ running_read: 0, running_not_read: 4, read: 0, not_read: 4, errors: { 403: 4 }, cpu_high: null, mem_low: null, overloaded: null, downsize: null, idle: null, anomalies: null }) })); await back();
  ok(/no metrics came back for the 4 running VM\(s\) - Azure refused the metrics \(HTTP 403\): give the app the Reader role/.test((await p.textContent('#p-azperf')).replace(/\s+/g, ' ')), 'refused: the Reader role, not zeros');
  AZV = azView(Object.assign({}, AZOK, { performance: perfV({ running_read: 0, running_not_read: 4, read: 0, errors: { network: 4 }, overloaded: null }) })); await back();
  ok(/allow egress to management\.azure\.com:443/.test(await p.textContent('#p-azperf')), 'not reachable: the egress host');
  // Azure data stores (the same summary, counts only): healthy - a green panel with the counts by kind and the content-scan state from
  // Cloud Data Stores, opening Azure Cloud Servers → Data stores; public / open / outside the Kingdom / a high finding - red or amber and
  // in the attention list (high findings and outside the Kingdom, PDPL); not read yet - guidance, never zeros; no store name on this page
  AZV = azView(Object.assign({}, AZOK, { data_stores: dsSum() })); CDV = { providers: [{ provider: 'azure', configured: true, last_scan: NOW }], stores: [{ provider: 'azure', name: 'zz-synstore', state: 'scanned' }] }; await back();
  { const ds = (await p.textContent('#p-azds')).replace(/\s+/g, ' '), kp = (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
    ok(/9 read \(4 storage, 1 SQL, 1 Cosmos DB, 1 PostgreSQL, 1 Key Vault, 1 backup vault\) · 0 kind\(s\) not read · public 0 · open to all networks \/ the internet 0 · outside the Kingdom 0 · high findings 0 · content scan: connected/.test(ds), 'data stores healthy: the counts by kind and the content scan: ' + ds);
    ok(await p.$eval('#p-azds .oc-st', (e) => /\bok\b/.test(e.className)) && await p.$eval('#p-azds', (e) => e.getAttribute('data-go')) === 'azure-cloud.html#datastores', 'healthy: green, the panel opens Azure Cloud Servers → Data stores');
    ok(/· 9 data store\(s\)/.test(kp), 'the Azure tile mentions the data stores: ' + kp.slice(-90));
    ok(!(await azAtt()).some((x) => /#datastores$/.test(x[1])), 'healthy: no data-store item in the attention list');
    ok(await p.$eval('#c-azds', (c) => { const ch = window.Chart && window.Chart.getChart(c); return !!ch && ch.data.labels.join(',') === 'Public,Open,Outside the Kingdom,High findings,Not read (kinds)'; }), 'the data stores chart'); }
  AZV = azView(Object.assign({}, AZOK, { data_stores: dsSum({ public: 2, open_network: 3, outside_kingdom: 2, findings_high: 2, stores_high: 1, not_read: 1, by_kind: { storage: 4, sql: null, sql_mi: 0, cosmos: 1, postgres: 1, mysql: 0, keyvault: 1, backup_vault: 1 } }) }));
  CDV = { providers: [{ provider: 'azure', configured: true, last_scan: NOW }], stores: [{ provider: 'azure', name: 'a', state: 'scanned' }, { provider: 'azure', name: 'b', state: 'not scanned: data plane refused - the app has no Storage Blob Data Reader role' }] }; await back();
  { const aa = await azAtt(), ds = (await p.textContent('#p-azds')).replace(/\s+/g, ' ');
    ok(aa.some((x) => /2 high finding\(s\) on 1 Azure data store\(s\)/.test(x[0]) && x[1] === 'azure-cloud.html#datastores') && aa.some((x) => /2 Azure data store\(s\) outside the Kingdom \(PDPL/.test(x[0]) && x[1] === 'azure-cloud.html#datastores'), 'high findings and outside the Kingdom in the attention list, opening Data stores: ' + JSON.stringify(aa));
    ok(/1 kind\(s\) not read · public 2 · open to all networks \/ the internet 3 · outside the Kingdom 2 · high findings 2 · content scan: data plane refused on 1 store\(s\)/.test(ds) && await p.$eval('#p-azds .oc-st', (e) => /bad/.test(e.className)), 'the panel red, the refused content scan said: ' + ds);
    ok(await p.$eval('#kp .t[data-go^="azure-cloud.html"]', (t) => /bad/.test(t.className)).catch(() => false), 'a high data-store finding makes the Azure tile red');
    ok(!/zz-synstore|not scanned: data plane/.test(await p.textContent('main')), 'counts only: no store name or row text on Operations Command'); }
  CDV = null; AZV = azView(Object.assign({}, AZOK, { data_stores: null })); await back();
  { const ds = (await p.textContent('#p-azds')).replace(/\s+/g, ' ');
    ok(/Azure data stores not read yet - press Refresh on Azure Cloud Servers - the same Reader credential reads/.test(ds) && !(await p.$('#c-azds')) && !/public 0/.test(ds) && await p.$eval('#p-azds', (e) => e.getAttribute('data-go')) === 'azure-cloud.html#datastores', 'not read: guidance, never zeros: ' + ds); }
  AZV = azView(Object.assign({}, AZOK, { data_stores: dsSum() })); await back();
  ok(/content scan/.test(await p.textContent('#p-azds')) === false && /9 read/.test(await p.textContent('#p-azds')), 'Cloud Data Stores not answering: the data stores panel without the scan state');
  AZV = azView(AZOK); await back();
  ok(!(await p.$('#p-azds')), 'an engine without data stores: no data stores panel');
  AZFAIL = true; await back();
  ok(!(await p.$('#p-azds')) && /Azure VMs/.test(await p.textContent('#p-azure')), 'the summary failing: no data stores panel, the Azure card says so');
  ok(!(await p.$('#p-azperf')) && /Azure VMs/.test(await p.textContent('#p-azure')) && (await p.$$('#kp .t')).length > 3 && (await p.$$('.oc-p')).length > 5, 'the summary failing: the Azure card says so, the rest of the page renders');
  AZFAIL = false;
  AZV = null;
  // AI Security Swarm: no tile while it answers 404; the tile (runs today) green / amber (drafts waiting for a person) / red (proposals
  // waiting for a different approver), the attention items opening the swarm page; module off (brand): no tile, no request
  ok(!/AI Swarm/.test(await p.$eval('#kp', (e) => e.innerText)), 'no swarm tile while the module answers 404');
  SWV = swView(); await back();
  ok(/AI Swarm 3 runs today · 0 draft\(s\), 0 proposal\(s\) waiting/.test((await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ')) && await p.$eval('#kp .t[data-go="ai-security-swarm.html"]', (t) => /\bok\b/.test(t.className)).catch(() => false), 'the swarm tile: runs today, green');
  SWV = swView({ drafts_waiting: 2 }); await back();
  ok(await p.$eval('#kp .t[data-go="ai-security-swarm.html"]', (t) => /warn/.test(t.className)).catch(() => false), 'drafts waiting for a person: amber');
  SWV = swView({ drafts_waiting: 2, approvals_waiting: 1 }); await back();
  ok(await p.$eval('#kp .t[data-go="ai-security-swarm.html"]', (t) => /bad/.test(t.className)).catch(() => false), 'proposals waiting for approval: red');
  { const sw = await p.$$eval('#att .act', (L) => L.filter((a) => /AI Swarm · /.test(a.textContent)).map((a) => [a.textContent.replace(/\s+/g, ' '), a.getAttribute('data-go')]));
    ok(sw.length === 2 && /1 AI Swarm proposal\(s\) waiting for approval by a different person/.test(sw[0][0]) && /2 AI Swarm case draft\(s\) waiting for a person/.test(sw[1][0]) && sw.every((x) => x[1] === 'ai-security-swarm.html'), 'attention items, proposals first: ' + JSON.stringify(sw)); }
  M365OFF = true; const sq0 = swQ.length; await back();
  ok(!/AI Swarm/.test(await p.$eval('#kp', (e) => e.innerText)) && swQ.length === sq0, 'module off (brand): no swarm tile, no request');
  M365OFF = false; SWV = null;
  // SD-WAN steering (counts only): healthy → a green tile opening SD-WAN steering and its panel; a link down / rules with no working
  // link → red tile and attention items; not connected → the panel says what to connect, no tile; the summary failing → no SD-WAN
  // tile or panel, every other module still draws (the request is quiet: no generic error message)
  const sdText = async () => (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
  ok(!/SD-WAN rules/.test(await sdText()) && !(await p.$('#p-sdwan')), 'no SD-WAN tile or panel while the module answers 404');
  SDV = sdView(); await back();
  ok(sdQ.length > 0, 'the SD-WAN summary is asked');
  ok(/SD-WAN rules 7 rules on 2 FortiGate\(s\) · 0 link\(s\) down, 0 out of SLA · 0 plan\(s\) waiting/.test(await sdText()) && await p.$eval('#kp .t[data-go="sdwan-steering.html"]', (t) => /\bok\b/.test(t.className)).catch(() => false), 'healthy: the SD-WAN tile is green and opens SD-WAN steering');
  ok(/2 FortiGate\(s\) read · 7 rule\(s\) · 0 link\(s\) down/.test(await p.$eval('#p-sdwan', (e) => e.textContent)) && await p.$eval('#p-sdwan', (e) => e.getAttribute('data-go')) === 'sdwan-steering.html', 'healthy: the SD-WAN panel with its counts');
  ok(!(await p.$$eval('#att .act', (L) => L.filter((a) => /SD-WAN · /.test(a.textContent)).length)), 'healthy: no SD-WAN attention item');
  SDV = sdView({ links_out_of_sla: 1, shadowed: 1, recommendations: 2 }); await back();
  ok(await p.$eval('#kp .t[data-go="sdwan-steering.html"]', (t) => /warn/.test(t.className)).catch(() => false), 'a link out of SLA: amber');
  SDV = sdView({ links_down: 1, rules_links_bad: 2, links_out_of_sla: 1, plans_waiting: 1, implicit_apps: 4 }); await back();
  ok(await p.$eval('#kp .t[data-go="sdwan-steering.html"]', (t) => /bad/.test(t.className)).catch(() => false), 'a link down / rules with no working link: red');
  { const sa = await p.$$eval('#att .act', (L) => L.filter((a) => /SD-WAN · /.test(a.textContent)).map((a) => [a.textContent.replace(/\s+/g, ' '), a.getAttribute('data-go'), a.className]));
    ok(sa.length === 3 && /2 SD-WAN rule\(s\) whose links are all down or out of SLA/.test(sa[0][0]) && sa.some((x) => /1 SD-WAN link\(s\) down/.test(x[0])) && sa.every((x) => x[1] === 'sdwan-steering.html'), 'degraded: attention items, worst first, opening SD-WAN steering: ' + JSON.stringify(sa)); }
  ok(/4 app\(s\) on the implicit rule · 0 recommendation\(s\) · 1 plan\(s\) waiting/.test(await p.$eval('#p-sdwan', (e) => e.textContent)), 'the panel counts implicit apps and plans waiting');
  SDV = { configured: false, at: NOW, page: 'sdwan-steering.html', note: 'No FortiGate\'s SD-WAN configuration read yet - SD-WAN steering → pick a FortiGate → Read now (operator).', kpis: { fortigates: 1, read: 0 } }; await back();
  ok(/SD-WAN configuration read yet - SD-WAN steering → pick a FortiGate → Read now/.test(await p.$eval('#p-sdwan', (e) => e.textContent).catch(() => '')) && !/SD-WAN rules/.test(await sdText()), 'not connected: the panel says what to connect, no tile');
  SDV = 'fail'; await back();
  ok(!(await p.$('#p-sdwan')) && !/SD-WAN rules/.test(await sdText()), 'the summary failing: no SD-WAN tile or panel');
  ok(await p.$('#p-fw canvas') && await p.$('#p-nac') && (await p.$$eval('#kp .t', (L) => L.length)) >= 9, 'the summary failing: the rest of the page still draws');
  ok(!(await p.$$eval('#zyb-err', (L) => L.length).catch(() => 0)), 'the SD-WAN request is quiet: no generic error message');
  SDV = null;
  // Post-quantum readiness (counts only): healthy → green tile + panel opening Post-Quantum Readiness, no attention; an F grade → red,
  // high-priority vulnerable → amber, both on the attention list; PQ not deployed is not red; nothing read → guidance, no tile; failing → no card
  const pqText = async () => (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
  ok(!/Crypto assets read/.test(await pqText()) && !(await p.$('#p-pqc')), 'no post-quantum tile or panel while the module answers 404');
  PQV = pqView(); await back();
  ok(pqQ.length > 0, 'the post-quantum summary is asked');
  ok(/Crypto assets read 34 crypto assets read · 70.5% quantum-vulnerable · TLS F 0, C 0/.test(await pqText()) && await p.$eval('#kp .t[data-go="pqc-readiness.html"]', (t) => /\bok\b/.test(t.className)).catch(() => false), 'healthy: green tile (PQ not deployed is not red) opening Post-Quantum Readiness');
  ok(/34 crypto asset\(s\) read, 5 not read · 70.5% vulnerable \/ 15.4% hybrid \/ 0% PQ · high priority 0 · TLS F 0, C 0, TLS 1.0\/1.1 0 · roadmap phase 1 of 5 \(Inventory, 66.7%\)/.test(await p.$eval('#p-pqc', (e) => e.textContent)) && await p.$eval('#p-pqc', (e) => e.getAttribute('data-go')) === 'pqc-readiness.html', 'healthy: the panel with its counts');
  ok(!(await p.$$eval('#att .act', (L) => L.filter((a) => /Post-quantum · /.test(a.textContent)).length)), 'healthy: no post-quantum attention item');
  PQV = pqView({ high_priority_vulnerable: 4 }); await back();
  ok(await p.$eval('#kp .t[data-go="pqc-readiness.html"]', (t) => /warn/.test(t.className)).catch(() => false), 'high-priority vulnerable: amber');
  PQV = pqView({ high_priority_vulnerable: 4, tls: { endpoints: 12, graded: 11, not_graded: 1, A: 5, B: 3, C: 1, F: 2, legacy_tls: 3, hybrid_pq: 0 } }); await back();
  ok(await p.$eval('#kp .t[data-go="pqc-readiness.html"]', (t) => /bad/.test(t.className)).catch(() => false), 'a TLS grade F: red');
  { const pa = await p.$$eval('#att .act', (L) => L.filter((a) => /Post-quantum · /.test(a.textContent)).map((a) => [a.textContent.replace(/\s+/g, ' '), a.getAttribute('data-go')]));
    ok(pa.length === 2 && /2 TLS endpoint\(s\) graded F/.test(pa[0][0]) && /certificates\.html#tls$/.test(pa[0][1]) && /4 high-priority asset\(s\) on quantum-vulnerable cryptography/.test(pa[1][0]) && pa[1][1] === 'pqc-readiness.html', 'F grade and high priority on the attention list: ' + JSON.stringify(pa)); }
  ok(!/example\.com|192\.0\.2/.test(await p.$eval('#p-pqc', (e) => e.textContent)), 'counts only on the panel');
  PQV = pqView({ read: false, assets: { total: 0, read: 0, not_read: 0, managed: 0 }, pct: null, high_priority_vulnerable: null, long_lifetime_vulnerable: null, tls: { endpoints: 0, graded: 0, not_graded: 0, A: null, B: null, C: null, F: null, legacy_tls: null, hybrid_pq: null }, roadmap: null, network: { ipsec: null, ssh: null },
    guidance: 'Nothing read yet - run a TLS scan on Certificates -> TLS checks, and connect the SIEM (FortiGate, SSH host keys), Azure Cloud Servers and the Windows agent on the CA.' }); await back();
  ok(/Nothing read yet - run a TLS scan/.test(await p.$eval('#p-pqc', (e) => e.textContent).catch(() => '')) && !/Crypto assets read/.test(await pqText()), 'nothing read: guidance, no tile, no zeros');
  PQV = 'fail'; await back();
  ok(!(await p.$('#p-pqc')) && !/Crypto assets read/.test(await pqText()), 'the summary failing: no post-quantum tile or panel');
  ok(await p.$('#p-fw canvas') && await p.$('#p-nac'), 'the summary failing: the rest of the page still draws');
  PQV = null;
  // ISP load (counts and ISP link names only): healthy → green tile + panel opening ISP Load; a saturated link + a forecast → red tile,
  // attention items opening ISP Load (through zybPageFor); not configured → what to connect, no tile, no zeros; failing → no card
  const isText = async () => (await p.$eval('#kp', (e) => e.innerText)).replace(/\s+/g, ' ');
  const ispPage = await pageFor('isp-load.html');
  ok(!/ISP links up/.test(await isText()) && !(await p.$('#p-isp')), 'no ISP tile or panel while the module answers 404');
  ISV = isView(); await back();
  ok(isQ.length > 0, 'the ISP load summary is asked');
  ok(/ISP links up 2 \/ 2 ISP links up · busiest ISP-SYN fibre 42 % · 0 out of SLA/.test(await isText()) && await p.$eval('#kp .t[data-go="' + ispPage + '"]', (t) => /\bok\b/.test(t.className)).catch(() => false), 'healthy: the ISP tile is green and opens ISP Load: ' + (await isText()).slice(-200));
  ok(/2 of 2 ISP link\(s\) up · busiest ISP-SYN fibre 42 % · 0 out of SLA · 0 saturated · 0 saturation forecast\(s\)/.test(await p.$eval('#p-isp', (e) => e.textContent)) && await p.$eval('#p-isp', (e) => e.getAttribute('data-go')) === ispPage, 'healthy: the ISP panel with its counts');
  ok(!(await p.$$eval('#att .act', (L) => L.filter((a) => /ISP load · /.test(a.textContent)).length)), 'healthy: no ISP attention item');
  ISV = isView({ kpis: { saturated: 1, forecasts: 1, out_of_sla: 1, busiest: { id: 'FGT-SYN-01/wan1', name: 'ISP-SYN fibre <img src=x>', fortigate: 'FGT-SYN-01', pct: 96, of: 'contract' } },
    findings: [{ kind: 'saturated', severity: 'high', link: 'FGT-SYN-01/wan1', title: 'ISP-SYN fibre (FGT-SYN-01/wan1) at 96 % (95th percentile) of its contracted bandwidth' }, { kind: 'forecast', severity: 'medium', link: 'FGT-SYN-01/wan2', title: 'ISP-SYN LTE reaches 90 % in about 12 days' }, { kind: 'app-mix', severity: 'low', link: 'FGT-SYN-01/wan1', title: 'not for the attention list' }] }); await back();
  ok(await p.$eval('#kp .t[data-go="' + ispPage + '"]', (t) => /bad/.test(t.className)).catch(() => false), 'a saturated link: red');
  { const ia = await p.$$eval('#att .act', (L) => L.filter((a) => /ISP load · /.test(a.textContent)).map((a) => [a.textContent.replace(/\s+/g, ' '), a.getAttribute('data-go')]));
    ok(ia.length === 2 && /at 96 % \(95th percentile\)/.test(ia[0][0]) && /reaches 90 % in about 12 days/.test(ia[1][0]) && ia.every((x) => x[1] === ispPage), 'saturated and forecast on the attention list, opening ISP Load: ' + JSON.stringify(ia)); }
  ok(!(await p.$('#kp img')), 'a hostile ISP name stays text');
  await lands(() => p.click('#att .act[data-go="' + ispPage + '"]'), new RegExp(ispPage.replace('.', '\\.')), 'an ISP finding opens ISP Load');
  ISV = { configured: false, at: NOW, kpis: { links: 0, users_online: null }, connect: [{ what: 'traffic logs', text: 'No FortiGate traffic log in 7 days - send them with "Log Allowed Traffic: All Sessions".' }, { what: 'polling', text: 'Poll the FortiGate.' }] }; await back();
  ok(/Not measured yet - No FortiGate traffic log in 7 days/.test(await p.$eval('#p-isp', (e) => e.textContent).catch(() => '')) && !/ISP links up/.test(await isText()), 'not configured: what to connect, no tile, no zeros');
  ISV = 'fail'; await back();
  ok(!(await p.$('#p-isp')) && !/ISP links up/.test(await isText()) && await p.$('#p-fw canvas'), 'the summary failing: no ISP tile or panel, the rest draws');
  ISV = null;
  // Estate at a glance + the AI insights strip (vendor/zyb-viz.js, vendor/zyb-insights.js): health score fused from each module's state
  // (named points), the module matrix, small multiples and the hour-of-week heatmap from the Operations Wall's hourly history;
  // insights from that history (unusual hour, trend, what changed since yesterday); no history: "needs more data", nothing invented
  const gl = async () => p.evaluate(() => ({ gauge: (document.querySelector('#oc-score figure') || {}).getAttribute ? document.querySelector('#oc-score figure').getAttribute('data-state') : null,
    why: document.getElementById('oc-score-why').textContent, mx: [...document.querySelectorAll('#oc-mx tbody tr')].map((r) => r.querySelector('th').textContent + '=' + [...r.querySelectorAll('td')].map((d) => d.getAttribute('data-state')).join('/')),
    ins: (document.getElementById('oc-ins').innerText || '').replace(/\s+/g, ' '), insN: document.querySelectorAll('#oc-ins li').length, need: document.querySelectorAll('#oc-ins li.zin-need').length,
    sm: document.querySelectorAll('#oc-sm .zv-sm > *').length, smState: (document.querySelector('#oc-sm figure') || {}).getAttribute ? document.querySelector('#oc-sm figure').getAttribute('data-state') : null,
    heat: document.querySelectorAll('#oc-heat rect').length, svgA11y: [...document.querySelectorAll('#oc-trend svg[role]')].every((x) => x.querySelector('title') && x.querySelector('desc')) }));
  await back(); let G = await gl();
  ok(G.gauge === 'read' && /Out of 100, from \d+ module\(s\) read/.test(G.why) && /Points lost: /.test(G.why), 'glance: an estate health score with the points lost per module: ' + G.why);
  ok(G.mx.some((x) => /^FortiGate fleet=ok\/bad\/bad$/.test(x)) && G.mx.some((x) => /^Call Manager=bad\/na\/na$/.test(x)), 'glance: the module matrix - read / health / findings, a failing read is red: ' + G.mx.slice(0, 6).join(' | '));
  ok(/Estate health \d+ \/ 100/.test(G.ins) && /computed from your data/.test(G.ins), 'insights: the fused health score, labelled computed from your data');
  ok(G.need >= 1 && /history is not available on this server/.test(G.ins) && G.smState === 'not-read' && G.heat === 0, 'no history (404): "needs more data", empty trend states, nothing invented');
  OWH = owHist({ empty: true }); await back(); G = await gl();
  ok(/no sample in the last 7 days yet/.test(G.ins) && G.smState === 'not-read', 'history with no sample: says what it needs');
  OWH = owHist({ spike: true }); await back(); G = await gl();
  ok(owQ.some((q) => /days=7&step=hour/.test(q)), 'the hourly history is asked: ' + owQ.slice(-1));
  ok(G.sm === 4 && G.heat >= 160 && G.svgA11y, 'small multiples per measure and the hour-of-week heatmap, each with a title and description');
  ok(/FortiGates down is 8 - unusually high/.test(G.ins) && /Endpoints at risk is rising/.test(G.ins), 'insights from the history: the unusual hour and the rising trend: ' + G.ins.slice(0, 400));
  ok(/Window: 7 days, hourly/.test(G.ins) && /Method: robust z-score/.test(G.ins) && G.insN >= 3 && G.insN <= 5, 'each insight names its window and method; 3-5 shown');
  OWH = owHist(); await back(); G = await gl();
  ok(!/FortiGates down is 8/.test(G.ins) && G.need === 0, 'without the spike: no unusual hour, nothing needs more data');
  OWH = 'fail'; await back(); G = await gl();
  ok(/history is not available/.test(G.ins) && await p.$('#p-fw canvas'), 'the history failing: needs-more note, the panels still draw');
  OWH = null;
  ok(!errs.length, 'page errors: ' + errs.join(' | '));
  await browser.close(); srv.close();
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' checks'); process.exit(bad ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
