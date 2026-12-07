// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Use Case Library ({P} = /api/soc): every detection use case of this SIEM in plain language, and whether it actually works here.
 *   GET {P}/soc/usecases     viewer   { kpis, usecases[], coverage{by_tactic[], by_source[]}, analytics[], next_steps[] }
 * Read only, aggregated: no event, no personal data. Built from four facts the platform already holds - nothing is estimated:
 *   the rules     the effective rule set (built-ins + administrator overrides): what each detects, its ATT&CK technique and
 *                 tactic, how it detects (signature / threshold / distinct count / sequence / first-seen / scheduled)
 *   the data      which log sources each rule needs (by rule family) and whether they are configured and receiving now
 *                 (onboard live rows): active, silent (configured, nothing received), not connected
 *   the outcome   the alerts of the last 30 days per rule: fired, true / false positive / benign closures, open, time to close
 *   the response  the playbook the platform suggests for it (soc/playbooks.js) and its automatable actions - always approval
 *                 requests a named person decides, never executed by this module
 * Coverage: per ATT&CK tactic, use cases with data / without; per source family, the use cases it unlocks - connecting the
 * family that unlocks most comes first in next_steps.
 *   buildUseCases({ rules, alerts, sources, playbooks, analytics, now }) is pure (tested); register() wires the route.
 */
const { wrap, prefixOf } = require('./routeutil');

const DAY = 86400000;
// the log sources each rule family needs: onboard source kinds / types that feed it, and where a person connects one
const FAMILIES = [
  { id: 'windows', label: 'Windows & Active Directory', re: /^SENTRA-(AUTH|AD|ADC|IAM|SYS|EXEC|CRED|RAN|NPS|SQL)-/, kinds: ['windows', 'dc', 'exchange-on-prem', 'radius-nps', 'ad-signin', 'mssql-audit', 'iis'], types: ['windows'], connect: 'Log Sources → add the Windows agent on the domain controllers and servers' },
  { id: 'switch', label: 'Switches (H3C / Cisco)', re: /^SENTRA-SW-/, kinds: ['h3c-comware', 'cisco', 'newevol-collector'], types: ['h3c', 'cisco', 'syslog-relay'], connect: 'H3C Switch Manager → a switch → Set-up: syslog to the SIEM (info-center loghost), or a NewEvol collector' },
  { id: 'linux', label: 'Linux servers', re: /^SENTRA-LNX-/, kinds: ['linux', 'haproxy', 'nginx-plus'], types: ['linux'], connect: 'Log Sources → Linux (rsyslog to the SIEM)' },
  { id: 'firewall', label: 'Firewalls & network devices', re: /^SENTRA-(FW|FGT|NET|PAN|NSC|WAF|EXFIL)-/, kinds: ['fortigate', 'palo-alto', 'cisco', 'cisco-asa-ftd', 'check-point', 'sophos-firewall', 'sonicwall', 'f5-afm', 'h3c-comware', 'newevol-collector'], types: ['fortigate', 'cisco', 'h3c', 'syslog-relay'], connect: 'Integration Hub → FortiGate (syslog to the SIEM) or a NewEvol collector' },
  { id: 'threat-intel', label: 'Firewall / web filter traffic (threat-intel matching)', re: /^SENTRA-INTEL-/, kinds: ['fortigate', 'palo-alto', 'cisco-asa-ftd', 'zscaler-zia', 'newevol-collector'], types: ['fortigate', 'syslog-relay'], connect: 'Firewall or web-filter traffic logs to the SIEM' },
  { id: 'webfilter', label: 'Web filtering (browsing)', re: /^SENTRA-WFL-/, kinds: ['fortigate', 'palo-alto', 'zscaler-zia', 'newevol-collector'], types: ['fortigate', 'syslog-relay'], connect: 'FortiGate: a web filter profile on the internet rules, and "log webfilter" events sent to the SIEM (Browsing Traffic fills from the same logs)' },
  { id: 'fw-ha', label: 'Firewall high availability (FortiGate HA)', re: /^SENTRA-FHA-/, kinds: ['fortigate', 'newevol-collector'], types: ['fortigate', 'syslog-relay'], connect: 'FortiGate: event logging with the System / HA events sent to the SIEM (Log & Report → Log Settings → Event logging); FortiGate Administration → HA also reads each cluster directly (read-only API key with System read)' },
  { id: 'email', label: 'Microsoft 365 / Exchange / mail gateway', re: /^SENTRA-(EXO|MAIL|M365)-/, kinds: ['m365', 'exchange-on-prem', 'email-security-gateway', 'azure-entra-signin'], types: ['m365', 'libraesva'], connect: 'Integration Hub → Microsoft 365 (Graph read-only) or the mail gateway' },
  { id: 'endpoint', label: 'Endpoint protection (EDR)', re: /^SENTRA-(EDR|DLP)-/, kinds: ['crowdstrike-falcon', 'microsoft-defender-endpoint', 'sentinelone', 'kaspersky', 'trend-micro-apex', 'sophos-central'], types: ['cef'], connect: 'Integration Hub → CrowdStrike Falcon SIEM Connector (or your EDR) to the SIEM' },
  { id: 'vpn', label: 'Remote access (VPN) sign-ins', re: /^SENTRA-(VPN|TRV)-/, kinds: ['fortigate', 'vpn-forcepoint', 'azure-entra-signin', 'm365', 'newevol-collector'], types: ['fortigate', 'm365', 'syslog-relay'], connect: 'FortiGate event logs (SSL VPN) or Entra ID sign-ins to the SIEM' },
  { id: 'dns', label: 'DNS queries', re: /^SENTRA-DNS-/, kinds: ['windows', 'dc', 'fortigate', 'zscaler-zia', 'newevol-collector'], types: ['windows', 'fortigate', 'syslog-relay'], connect: 'DNS query logs: the domain controllers\' DNS analytical log, or the FortiGate DNS filter log' },
  { id: 'oracle', label: 'Oracle databases', re: /^SENTRA-ORAP?-/, kinds: ['oracle-health', 'oracle-audit'], types: ['oracle-health', 'oracle-audit'], connect: 'Log Sources → Oracle audit / health (read-only account)' },
  { id: 'web', label: 'Web servers & load balancers', re: /^SENTRA-WEB-/, kinds: ['iis', 'nginx-plus', 'f5-bigip', 'citrix-netscaler', 'haproxy', 'kemp'], types: ['linux', 'windows'], connect: 'Web server / load balancer access logs to the SIEM' },
  { id: 'zscaler', label: 'Zscaler', re: /^SENTRA-ZSC-/, kinds: ['zscaler-zia', 'zscaler-zpa'], types: [], connect: 'Integration Hub → Zscaler (NSS feed)' },
  { id: 'dlp', label: 'Data loss prevention (Somansa)', re: /^SENTRA-SOM-/, kinds: ['somansa-privacy-i', 'somansa-mail-i', 'somansa-server-i'], types: ['somansa'], connect: 'Log Sources → Somansa' },
  { id: 'wan', label: 'WAN optimisers (Silver Peak)', re: /^SENTRA-SP-/, kinds: ['silver-peak'], types: ['silverpeak'], connect: 'Log Sources → Silver Peak' },
  { id: 'platform', label: 'The SIEM itself', re: /^SENTRA-(SCH|OPS)-/, kinds: [], types: [], always: true, connect: '' },
];
const TACTICS = {
  reconnaissance: ['Reconnaissance', 'Someone mapping your network or people before an attack'],
  'initial-access': ['Initial access', 'The first foothold: phishing, an exposed service, a stolen password'],
  execution: ['Execution', 'Running the attacker\'s code on your machines'],
  persistence: ['Persistence', 'Staying in after a reboot or a password change'],
  'privilege-escalation': ['Privilege escalation', 'Becoming administrator'],
  'defense-impairment': ['Defence evasion', 'Switching off or hiding from your defences'],
  stealth: ['Stealth', 'Hiding activity: cleared logs, disguised tools'],
  'credential-access': ['Credential access', 'Stealing or guessing passwords and tokens'],
  discovery: ['Discovery', 'Looking around inside the network'],
  'lateral-movement': ['Lateral movement', 'Spreading from one machine to the next'],
  collection: ['Collection', 'Gathering the data to steal'],
  'command-and-control': ['Command and control', 'An infected machine taking orders from outside'],
  exfiltration: ['Exfiltration', 'Data leaving the organisation'],
  impact: ['Impact', 'Damage: encryption (ransomware), outage, fraud, destruction'],
};
const METHOD = { single: ['Signature', 'One event that matches a known-bad pattern'], threshold: ['Rate threshold', 'Too many of the same event in a short window'],
  distinct: ['Distinct count', 'One source touching many different accounts / hosts (spraying, scanning)'], sequence: ['Sequence correlation', 'Several steps in order - e.g. failures then a success'],
  new_value: ['First-seen (behavioural)', 'Something this entity has never done before'], scheduled: ['Scheduled analytics', 'A periodic query over the stored events'] };

// the log types a rule reads, from its src_type conditions (empty: any source of its family)
function srcTypesOf(r) {
  const out = new Set(), walk = (m) => { for (const k of ['all', 'any']) for (const c of (m && m[k]) || []) { if (c && c.field === 'src_type' && (c.op === 'eq' || c.op === 'in')) [].concat(c.value).forEach((v) => out.add(String(v))); if (c && (c.all || c.any)) walk(c); } };
  walk(r.match || {}); return [...out];
}
function familyOf(id) { return FAMILIES.find((f) => f.re.test(String(id || ''))) || null; }
function familyState(f, sources) {
  if (!f || f.always) return { state: 'active', receiving: 0, configured: 0 };
  const mine = (sources || []).filter((s) => f.kinds.includes(String(s.kind || '')) || f.types.includes(String(s.type || '')));
  const rec = mine.filter((s) => s.state === 'receiving' && !s.receive_off).length;
  return { state: rec ? 'active' : mine.length ? 'silent' : 'not-connected', receiving: rec, configured: mine.length };
}

// ---- Azure / cloud: what can be DETECTED from events and what is only seen as POSTURE by the platform's own Azure read. The SIEM parses
// Entra ID sign-ins / directory changes (Microsoft 365 connector, Audit.AzureActiveDirectory) but not the Azure Activity Log nor Defender
// for Cloud alerts - so none of these use cases has a rule here, and none claims coverage: each says which source would make it
// detectable and whether that source arrives. A source arriving without a rule says "collected - no rule yet". Posture (from Azure Cloud
// Servers' read) is labelled "covered by posture, not by event detection".
const AZ_ACTIVITY = { kinds: ['azure-activity', 'azure-activity-log'], label: 'Azure Activity Log', connect: 'Send the Azure Activity Log to the SIEM (each subscription → Activity log → Diagnostic settings → Event Hub or Log Analytics), or use the Azure Cloud Servers read for posture' };
const AZ_DEFENDER = { kinds: ['azure-defender', 'defender-for-cloud'], label: 'Defender for Cloud alerts', connect: 'Stream the Defender for Cloud alerts to the SIEM (Defender for Cloud → Environment settings → Continuous export → Event Hub), or use the Azure Cloud Servers read for posture' };
const AZURE_UC = [
  { id: 'AZ-UC-001', name: 'Azure VM management port opened to the internet', tactic: 'initial-access', mitre: ['T1133'], src: AZ_ACTIVITY, posture: 'Management ports (RDP / SSH / WinRM) open to any source - every Azure read (NSG rules)' },
  { id: 'AZ-UC-002', name: 'An NSG rule changed', tactic: 'defense-impairment', mitre: ['T1562.007'], src: AZ_ACTIVITY, posture: 'The resulting open management ports - not the change itself' },
  { id: 'AZ-UC-003', name: 'A VM started or deallocated outside the change process', tactic: 'impact', mitre: ['T1578'], src: AZ_ACTIVITY, posture: null },
  { id: 'AZ-UC-004', name: 'Defender for Cloud high-severity alert', tactic: 'execution', mitre: ['T1204'], src: AZ_DEFENDER, posture: 'Defender for Cloud unhealthy recommendations (high) per VM - assessments, not alerts' },
  { id: 'AZ-UC-005', name: 'A role assignment added on a subscription', tactic: 'privilege-escalation', mitre: ['T1098.003'], src: AZ_ACTIVITY, posture: null },
  { id: 'AZ-UC-006', name: 'A public IP created', tactic: 'initial-access', mitre: ['T1133'], src: AZ_ACTIVITY, posture: 'VMs with a public IP and public IPs attached to nothing - every Azure read' },
  { id: 'AZ-UC-007', name: 'Backup disabled on a VM', tactic: 'impact', mitre: ['T1490'], src: AZ_ACTIVITY, posture: 'VMs without Azure Backup, failed or old backups - every Azure read' },
];
function azureCoverage(sources, rules) {
  const st = (src) => { const mine = (sources || []).filter((x) => src.kinds.includes(String(x.kind || ''))), rec = mine.filter((x) => x.state === 'receiving' && !x.receive_off).length; return rec ? 'receiving' : mine.length ? 'silent' : 'not collected'; };
  const azRules = (rules || []).filter((r) => /^SENTRA-AZ-/.test(String(r.id || '')) && r.enabled !== false);
  const entra = st({ kinds: ['azure-entra-signin', 'm365'] });
  const usecases = AZURE_UC.map((u) => { const s0 = st(u.src), rule = azRules.find((r) => (r.azure_use_case || '') === u.id) || null;
    const state = rule && s0 === 'receiving' ? 'detected' : s0 === 'receiving' ? 'collected - no rule yet' : s0 === 'silent' ? 'configured, nothing received' : 'needs a data source';
    return { id: u.id, name: u.name, tactic: u.tactic, tactic_label: (TACTICS[u.tactic] || [u.tactic])[0], mitre: u.mitre, source: u.src.label, source_state: s0, state, rule: rule ? rule.id : null,
      connect: state === 'detected' ? null : u.src.connect, posture: u.posture, coverage: state === 'detected' ? 'event detection' : u.posture ? 'covered by posture, not by event detection' : 'not covered' }; });
  return { family: { id: 'azure', label: 'Azure / cloud' }, usecases, detected: usecases.filter((u) => u.state === 'detected').length, posture_only: usecases.filter((u) => u.coverage === 'covered by posture, not by event detection').length,
    not_covered: usecases.filter((u) => u.coverage === 'not covered').length, sources: { activity_log: st(AZ_ACTIVITY), defender_alerts: st(AZ_DEFENDER), entra },
    note: 'Entra ID sign-ins and directory changes arrive through the Microsoft 365 connector (' + entra + '); they do not carry Azure resource changes. Posture comes from the Azure Cloud Servers read (azure-cloud.html), not from events.' };
}

function buildUseCases({ rules = [], alerts = [], sources = [], playbooks = null, analytics = [], now = Date.now() } = {}) {
  const from = now - 30 * DAY, byRule = new Map();
  for (const a of alerts) {
    const t = a.created || a.ts_first || 0; if (!a.rule_id || t < from) continue;
    const s = byRule.get(a.rule_id) || { fired: 0, tp: 0, fp: 0, benign: 0, open: 0, close_ms: 0, closed: 0, last: 0 };
    s.fired++; s.last = Math.max(s.last, t);
    if (a.status === 'closed-true-positive') s.tp++; else if (a.status === 'closed-false-positive') s.fp++; else if (a.status === 'closed-benign') s.benign++; else s.open++;
    if (a.closed_at && t) { s.close_ms += Math.max(0, a.closed_at - t); s.closed++; }
    byRule.set(a.rule_id, s);
  }
  const fam = new Map(FAMILIES.map((f) => [f.id, Object.assign({ id: f.id, label: f.label, connect: f.connect, rules: 0 }, familyState(f, sources))]));
  const usecases = rules.map((r) => {
    const f = familyOf(r.id), fs = f ? fam.get(f.id) : { state: 'unknown', receiving: 0, configured: 0 }, s = byRule.get(r.id) || null;
    if (f) fam.get(f.id).rules++;
    const closures = s ? s.tp + s.fp + s.benign : 0, fpRate = closures ? Math.round(s.fp / closures * 100) : null;
    const status = r.enabled === false ? 'disabled' : !f ? 'unknown-source' : fs.state === 'active' ? (s && s.fired ? 'active' : 'active-quiet') : fs.state;
    let pb = null;
    if (playbooks) { const id = playbooks.suggest([{ rule_id: r.id, mitre: r.mitre || [], tactic: r.tactic, severity: r.severity }]); const p = id ? playbooks.get(id) : null;
      if (p) pb = { id: p.id, name: p.name, automatable: p.tasks.filter((t) => t.kind === 'automatable').map((t) => ({ action: t.action_id, title: (playbooks.ACTIONS[t.action_id] || {}).title || t.title })), manual: p.tasks.filter((t) => t.kind !== 'automatable').length }; }
    const tac = TACTICS[r.tactic] || [r.tactic || 'other', ''], m = METHOD[r.type] || [r.type || 'rule', ''];
    return { id: r.id, name: r.name, what: r.description || '', severity: r.severity, tactic: r.tactic || '', tactic_label: tac[0], why: tac[1], mitre: r.mitre || [], nca: r.nca || [], sama: r.sama || [],
      method: m[0], method_how: m[1], src_types: srcTypesOf(r), source: f ? f.id : null, source_label: f ? f.label : 'not mapped', source_state: fs.state, connect: f ? f.connect : '', status,
      stats: s ? { fired_30d: s.fired, open: s.open, true_positive: s.tp, false_positive: s.fp, benign: s.benign, false_positive_pct: fpRate, mean_close_min: s.closed ? Math.round(s.close_ms / s.closed / 60000) : null, last_fired: new Date(s.last).toISOString() } : { fired_30d: 0, open: 0, true_positive: 0, false_positive: 0, benign: 0, false_positive_pct: null, mean_close_min: null, last_fired: null },
      tuning: fpRate != null && closures >= 5 && fpRate >= 50 ? 'noisy: ' + fpRate + ' % of ' + closures + ' closures were false positives - tune its threshold or add an exception' : null,
      response: pb };
  });
  const ok = (u) => u.status === 'active' || u.status === 'active-quiet';
  const byT = {};
  for (const u of usecases) { if (u.status === 'disabled') continue; const k = u.tactic || 'other'; const t = byT[k] = byT[k] || { tactic: k, label: (TACTICS[k] || [k])[0], total: 0, active: 0, no_data: 0, fired_30d: 0 }; t.total++; if (ok(u)) t.active++; else t.no_data++; t.fired_30d += u.stats.fired_30d; }
  const order = Object.keys(TACTICS);
  const by_tactic = Object.values(byT).sort((a, b) => (order.indexOf(a.tactic) + 1 || 99) - (order.indexOf(b.tactic) + 1 || 99));
  const by_source = [...fam.values()].filter((x) => x.rules).map((x) => Object.assign(x, { unlocks: x.state === 'active' ? 0 : usecases.filter((u) => u.source === x.id && u.status !== 'disabled').length })).sort((a, b) => b.unlocks - a.unlocks || b.rules - a.rules);
  const live = usecases.filter((u) => u.status !== 'disabled'), act = live.filter(ok);
  const closures = usecases.reduce((n, u) => n + u.stats.true_positive + u.stats.false_positive + u.stats.benign, 0), fps = usecases.reduce((n, u) => n + u.stats.false_positive, 0);
  const next_steps = by_source.filter((x) => x.unlocks).slice(0, 5).map((x) => ({ kind: 'connect', text: 'Connect ' + x.label + ' - unlocks ' + x.unlocks + ' use case(s)' + (x.state === 'silent' ? ' (configured, but nothing is being received)' : ''), how: x.connect }))
    .concat(usecases.filter((u) => u.tuning).slice(0, 5).map((u) => ({ kind: 'tune', text: u.name + ' is ' + u.tuning, how: 'Alarm Rules → ' + u.id })));
  return { at: new Date(now).toISOString(), usecases: usecases.sort((a, b) => (b.severity || 0) - (a.severity || 0) || a.id.localeCompare(b.id)),
    kpis: { total: usecases.length, enabled: live.length, active: act.length, coverage_pct: live.length ? Math.round(act.length / live.length * 100) : null, no_data: live.length - act.length,
      fired_30d: usecases.reduce((n, u) => n + u.stats.fired_30d, 0), false_positive_pct: closures ? Math.round(fps / closures * 100) : null, with_response: usecases.filter((u) => u.response && u.response.automatable.length).length, noisy: usecases.filter((u) => u.tuning).length },
    coverage: { by_tactic, by_source }, analytics, next_steps, azure: azureCoverage(sources, rules),
    note: 'Built from the effective rules, the log sources receiving now and the alerts of the last 30 days - nothing estimated. A fix is always an approval request a named person decides.' };
}

function register(api, deps) {
  if (!deps.state) return;
  const P = prefixOf(deps), path = require('node:path');
  const rs = require('../detect/ruleset'), pbs = require('./playbooks');
  const rulesDir = (deps.config && deps.config.detect && deps.config.detect.rules_dir) || path.join(__dirname, '..', 'detect', 'rules');
  const rules = () => { try { return rs.effectiveRules(deps.state, rs.loadBuiltinRules(rulesDir)); } catch (e) { (deps.log || { warn() {} }).warn('usecases: rules not read', { err: String(e.message).slice(0, 200) }); return []; } };
  async function view() {
    let sources = [];
    if (deps.onboard && typeof deps.onboard.liveRows === 'function') { try { sources = (await deps.onboard.liveRows()).rows || []; } catch (e) { (deps.log || { warn() {} }).warn('usecases: sources not read', { err: String(e.message).slice(0, 200) }); } }
    const alerts = deps.alerts ? (typeof deps.alerts.all === 'function' ? deps.alerts.all() : []) : [];
    // the machine-learning and AI analytics that run beside the rules, and whether each runs here
    const analytics = [
      { id: 'ueba', name: 'User & entity behaviour (UEBA)', how: 'Machine learning: each user and host against its own baseline and its peers - unusual hours, volumes, destinations', on: !!deps.ueba, page: 'soc-ueba.html' },
      { id: 'xdr', name: 'XDR incident correlation', how: 'Joins alerts from every source into one incident per attack, with the ATT&CK chain and a score', on: !!deps.xdr, page: 'soc-xdr.html' },
      { id: 'ndr', name: 'Network detection (NDR)', how: 'Machine learning on traffic: beaconing, unusual outbound volume, lateral movement, new countries', on: !!(deps.ndrApi || deps.ndr), page: 'ndr.html' },
      { id: 'browsing', name: 'Browsing analytics', how: 'From the web-filter logs: risky categories let through (policy gaps), first-seen sites against 7 days, and each user\'s hourly volume against their own 7-day average - indicators, not proof', on: !!deps.ch, page: 'browsing-monitor.html' },
      { id: 'dynperf', name: 'Dynamics 365 performance', how: 'Machine learning on the Dynamics 365 telemetry: each form and each user against its own 7-day normal (a robust z-score), then where a slowdown sits - one user, one form, or the service / network path - with slow queries ranked by total time', on: !!(deps.dynPerf && typeof deps.dynPerf.configured === 'function' && deps.dynPerf.configured()), page: 'dynamics-performance.html' },
      { id: 'triage', name: 'AI alert triage', how: 'The AI SOC Analyst reads each new alert, its history and context, and drafts a verdict a person accepts', on: !!deps.copilot, page: 'ai-soc-analyst.html' },
    ];
    return buildUseCases({ rules: rules(), alerts, sources, playbooks: pbs, analytics, now: (deps.now || Date.now)() });
  }
  deps.useCases = { view };
  api.route('GET', `${P}/soc/usecases`, wrap(deps, null, () => view()));
}

module.exports = { srcTypesOf, register, buildUseCases, azureCoverage, AZURE_UC, familyOf, familyState, FAMILIES, TACTICS, METHOD };
