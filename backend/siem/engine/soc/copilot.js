// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
const ZYB_ORG = require('../util/brand');
const crypto = require('node:crypto');
const G = require('../util/ai-guard');
const SC = require('../approvers/scopes');
const playbooks = require('./playbooks');
const { createModel, check, allowed, RANK } = require('./ai-loop');
/*
 * SOC Copilot - one conversational agent beside every Security Operations page. It knows the page and the record the
 * analyst is looking at, chains the platform's READ tools to answer, and when a step is worth doing it records a PROPOSAL
 * that the analyst accepts or rejects in the panel. Nothing changes until a person accepts; the accepted action then runs as
 * that person, with that person's role checked again.
 *
 *   createCopilot({ state, alerts, cases, analyst?, investigate?, behaviour?, intelView?, xdr?, search?, ueba?, intel?, config, log, sdk?, now? })
 *     ask({ question, conversation?, context?{page, kind, id} }, who) → { answer, conversation, steps[], proposals[], usage }
 *     conversations(who) / conversation(id, who)   private to their user
 *     proposals(who, status) / decide(id, {decision, note}, who)
 *
 * Proposal kinds (fixed allow-list; inputs checked when proposed AND again when accepted):
 *   open_case {title, alert_ids[], playbook_id?} · add_case_note {case_id, text} · add_alerts_to_case {case_id, alert_ids[]}
 *   close_alert {alert_id, reason: true-positive|false-positive|benign, note} · assign_alert {alert_id, assignee}
 *   save_hunt {name, q, hours?}
 * Containment (block, isolate, disable) is NOT a copilot action: it stays a playbook approval request that a named approver
 * decides (cases.js). AI rules: tools filtered by the asker's role before the call and re-checked per call, schema-checked
 * input, tool output untrusted + redacted, UNTRUSTED_RULE, budget before / record after (docs/AI-SECURITY.md).
 */
const MAX_STEPS = 12, MAX_RESULT = 20000, H = 3600000;
// Microsoft 365 Backup lives in IT Asset Management and is brand-gated (on only where the brand lists it in modules_on): off = no tool
const M365BK_ON = !(ZYB_ORG.modules_off || []).includes('m365-backup');
const PAGES = ['soc-overview', 'soc-alerts', 'soc-cases', 'soc-hunt', 'soc-ueba', 'soc-ti', 'other'];
const KINDS = ['alert', 'case', 'entity', 'indicator', 'query', 'none'];
const PROPOSE = { open_case: 'operator', add_case_note: 'operator', add_alerts_to_case: 'operator', close_alert: 'operator', assign_alert: 'operator', save_hunt: 'analyst' };
const httpErr = (code, msg) => Object.assign(new Error(msg), { code, status: code });
const S = (o) => Object.assign({ type: 'object', additionalProperties: false }, o);
const STR = (max) => ({ type: 'string', maxLength: max || 4000 });
const IDS = { type: 'array', maxItems: 50, items: STR(40) };

const SYSTEM = `You are the SOC Copilot for ${ZYB_ORG.name}'s Security Operations Centre, working beside an analyst inside the SIEM console.
- Answer from tool results only. Never invent alerts, users, hosts, IPs, counts or times; if the data is not there, say what is missing.
- Start from the context you are given (the page and record the analyst is looking at). Chain tools: e.g. an alert -> related alerts -> the user's behaviour -> threat intel -> correlation -> similar closures.
- Cite record ids (ALR-…, CASE-…, user:…, host:…, XDR-…) inline so the analyst can open them.
- When a step is worth doing (open a case, add a note, close or assign an alert, add alerts to a case, save a hunt), call the matching propose_* tool. It is only RECORDED for the analyst to accept or reject; say so. You cannot contain, block, isolate or disable anything - those are playbook approval requests a named approver decides.
- Microsoft Dynamics 365 slow or down (e.g. payroll reports, sign-in): call dynamics_status and say from its figures whether it is the network path (round trip) or the provider (service wait), against their own normal. It measures the path and the front door only - a report built inside Dynamics adds its own time. For the time spent inside Dynamics (forms, queries, batch jobs) call dynamics_performance too.
- Dynamics 365 performance inside the application ("which forms are slow?", "which queries cost most?", "is a batch job slowing users?", "is it one person or everyone?"): call dynamics_performance. It gives forms, slow queries ranked by total time, batch jobs and findings, each against its own 7-day normal, with what to do - no person's name; say that per-person detail is on Dynamics 365 Performance for operators, and that the advice is for the Dynamics partner / an administrator to act on. For the network path and the front door, call dynamics_status as well.
- Detection coverage ("are we covered for ransomware?", "which use cases have no data?", "which rules are noisy?"): call use_cases. Answer with the use cases, whether their log source is receiving, their 30-day outcome and what to connect or tune next.
- Browsing traffic ("what are people browsing?", "is anything risky let through?", "which applications use the most data?", "any new sites?"): call browsing_traffic. It gives counts only - never who; say that names are on Browsing Traffic for operators, and that a site or volume is an indicator to look at, not proof of wrongdoing. An allowed risky category is a web-filter policy gap on that FortiGate.
- Data leaving the company (DLP: sensitive data in outbound email, OneDrive / SharePoint sharing, web uploads to personal cloud / webmail / AI sites, USB, printing, files left open at rest): call dlp_status. It has counts only - never who or which file; say that names are on DLP Detection & Response for operators, that a finding is an indicator for a person to review and not proof, and that containment is a proposal a second person approves there. Name a channel that is not reading and what to connect.
- Azure cloud servers ("are any Azure VMs exposed?", "which Azure VMs are at highest risk?", "are they backed up and patched?"): call azure_status. Management ports (RDP / SSH / WinRM) open to the internet are a top exposure, then Defender for Cloud high-severity findings, VMs without backup (no recovery from ransomware) and critical patches waiting. It gives counts and states; VM names (and the open SIEM alerts on the same host) only to operators. Say "not read" for a section Azure did not let the platform read - never 0. Power changes made outside the platform are not detectable (the Azure read keeps no history): do not claim one. You cannot change anything in Azure and never propose a power change or a plan from here - recommend the Maintain tab on Azure Cloud Servers (azure-cloud.html#maintain=ports, backup, patches, defender); a change there is a four-eyes plan another person approves. Not connected: say so and point to Connect Azure.
- Email signatures and the Exchange Online transport rules ("has anyone changed our email signature or transport rules outside the platform?", "are all users getting the right signature?", "who is missing details in AD for their signature?"): call email_signature_status. It has counts and times only - never a person, template or rule text. The signatures are Exchange Online TRANSPORT RULES named ZYB-SIG-: a ZYB-SIG- rule that drifted (its content changed outside the platform), one that is missing, an unexpected ZYB-SIG- rule the platform did not deploy, or a recent change to another rule that copies or redirects mail is a SECURITY SIGNAL - attackers add or alter transport rules to redirect, copy or tamper with mail. Correlate with the transport-rule changes the unified audit log shows (the tool gives their count and the latest time; who made them is on the M365 & AD Audit page, m365-ad-audit.html, for operators). Recommend comparing the live rule with the approved version on Email Signatures (email-signatures.html#deploy) and reviewing the change on M365 & AD Audit. You never deploy, approve or revert: a rollback is a four-eyes change a different administrator approves on Email Signatures. Data-quality gaps are fixed in Active Directory (AD Management, four-eyes), never here.
${M365BK_ON ? `- Microsoft 365 backup (mailboxes, OneDrive, SharePoint: coverage, RPO, failed runs, ransomware-like change patterns in backup runs, storage running out, restore tests, restores waiting for approval, Veeam Backup for Microsoft 365): call m365_backup_status. It has counts only - never a user, site or file name. A ransomware-pattern flag in a backup run is a security signal: correlate it with endpoint (EDR) and identity alerts on the same day, recommend checking the affected scope on Microsoft 365 Backup (m365-backup.html#anomalies - names there, for operators, audited), and say that the last good backup point before it is pinned against pruning. You never restore or approve: a restore or export is a four-eyes request on that page that a different named administrator approves.
` : ''}- Post-quantum readiness and TLS ("are we ready for post-quantum?", "which TLS endpoints are weak?", "do we still accept TLS 1.0?", "are our VPNs quantum-safe?"): call pqc_status. It has counts only; "not read" is never safe; post-quantum simply not deployed yet is expected today, so lead with F grades and high-priority vulnerable assets; never claim a vendor version supports PQC - say to check the vendor release notes.
- ISP / internet link load ("is our internet saturated?", "which ISP is busiest?", "what apps use the STC link?", "is the SD-WAN balanced?"): call isp_load_status. It is read only and has COUNTS ONLY - never a user name, even for an operator (PDPL): per ISP link the state, the utilisation (measured from polling or approximate from the traffic logs, judged against the contracted bandwidth when set), latency / jitter / loss against the health-check SLA, the share of the SD-WAN traffic, sessions, a user count, the top applications by bytes and the saturation forecast. Say that the people per link are on ISP Load & SD-WAN Usage for operators, audited, and are indicators, not proof. A steering change is a four-eyes plan on SD-WAN steering; nothing is changed from the SOC.
- The Wi-Fi (H3C wireless controller: APs down, busy radios, co-channel overlap, weak signal, rogue radios, recommended channel / power changes): call wireless_status. It is read only and has counts only - a change is a plan a second person approves on H3C Wireless.
- The firewalls (FortiGate health, CPU / memory, tunnels, SD-WAN links, SSL VPN without FortiToken, firmware, whether the platform can read them): call fortigate_status. It is read only - a firewall change is a FortiGate Administration plan a second person approves; say so, never claim a change was made.
- User behaviour is an indicator, never proof; do not judge people (Saudi PDPL).
- Be concise: lead with the answer, then the evidence, then the proposed next step. Reply in the language of the question (Arabic or English).`;

function createCopilot(deps = {}) {
  const { state, alerts, cases } = deps;
  if (!state || !alerts || !cases) throw new Error('createCopilot needs state, alerts and cases');
  const L = deps.log || { info() {}, warn() {} };
  const now = deps.now || Date.now;
  const chats = state.collection('soc_copilot_chats'), props = state.collection('soc_copilot_proposals');
  const AI = createModel({ config: deps.config, deps, log: L });

  // ------------------------------------------------------------------ tools (read)
  const TOOLS = [
    { name: 'soc_overview', description: 'The SOC at a glance: open alerts by priority band and severity, act-now alerts, MTTA/MTTR, top rules and entities, XDR, UEBA.', input_schema: S({ properties: {} }) },
    { name: 'alert_queue', description: 'Open alerts ranked by explainable priority, optionally filtered by text, label (act-now, investigate, review, low, likely-noise) or severity.', input_schema: S({ properties: { q: STR(200), label: { type: 'string', enum: ['act-now', 'investigate', 'review', 'low', 'likely-noise'] }, limit: { type: 'integer', minimum: 1, maximum: 30 } } }) },
    { name: 'get_alert', description: 'One alert with its fields, notes, history, its priority breakdown and its AI triage if any.', input_schema: S({ properties: { id: STR(40) }, required: ['id'] }) },
    { name: 'related_alerts', description: 'Alerts in the last N hours sharing a user / host / IP with an alert, or involving an entity key (user:x, host:y, ip:z).', input_schema: S({ properties: { id: STR(40), entity: STR(200), hours: { type: 'integer', minimum: 1, maximum: 720 } } }) },
    { name: 'list_cases', description: 'Cases (active by default) with stage, severity, owner and SLA.', input_schema: S({ properties: { status: { type: 'string', enum: ['active', 'all', 'closed'] }, q: STR(200) } }) },
    { name: 'get_case', description: 'One case workspace: alerts, merged timeline, scope, tasks, evidence, approvals, suggested alerts, AI brief.', input_schema: S({ properties: { id: STR(40) }, required: ['id'] }) },
    { name: 'entity_profile', description: 'UEBA behaviour profile of user:<name> or host:<name>: risk, contributions, findings.', role: 'operator', input_schema: S({ properties: { entity: STR(200) }, required: ['entity'] }) },
    { name: 'intel_lookup', description: 'Which threat-intel lists contain an IP, domain or hash.', input_schema: S({ properties: { value: STR(300) }, required: ['value'] }) },
    { name: 'use_cases', description: 'The Use Case Library (read only): detection use cases in plain language with whether their log source is receiving (active / silent / not connected), their 30-day outcome (fired, true / false positives) and the response playbook; coverage by ATT&CK tactic and by log source; what to connect or tune next. Optional q (words, a rule id or ATT&CK id), status (working | nodata | noisy | fired), tactic.', input_schema: S({ properties: { q: { type: 'string', maxLength: 80 }, status: { type: 'string', enum: ['working', 'nodata', 'noisy', 'fired'] }, tactic: { type: 'string', maxLength: 40, pattern: '^[a-z-]{2,40}$' } } }) },
    { name: 'fortigate_status', description: 'The FortiGate firewalls as the platform last read them (read only): the poll (when, errors, stale), and per FortiGate its health, how it is reached (FortiManager / standalone), CPU / memory / sessions, IPsec tunnels up / down, SD-WAN members down or out of SLA, SSL VPN sessions and how many without FortiToken (counts, no names), firmware against the target, and its most serious findings. Optional name narrows to one FortiGate.', input_schema: S({ properties: { name: { type: 'string', maxLength: 63, pattern: '^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,62}$' } } }) },
    { name: 'browsing_traffic', description: 'Internet browsing from the firewall web-filter and application-control logs (read only, COUNTS ONLY - no user names or device IPs, PDPL): totals and blocked share, top sites and categories, risky categories blocked vs ALLOWED (a policy gap), first-seen sites, applications with data moved, and per FortiGate the requests, blocked and risky let through. Optional hours (1 | 24 | 168, default 24), site (a host name), cat (a category), app (an application).', role: 'analyst',
      input_schema: S({ properties: { hours: { type: 'integer', enum: [1, 24, 168] }, site: { type: 'string', maxLength: 253, pattern: '^[a-z0-9.-]{1,253}$' }, cat: { type: 'string', maxLength: 80, pattern: '^[A-Za-z0-9 ._&/()-]{1,80}$' }, app: { type: 'string', maxLength: 80, pattern: '^[A-Za-z0-9 ._+&/()-]{1,80}$' } } }) },
    { name: 'dynamics_performance', description: 'Dynamics 365 performance from its Application Insights telemetry (read only, no user names): form loads and p95 now vs each form\'s own 7-day normal, the forms slower than normal, slow queries ranked by total time (statement redacted, where it runs from), batch jobs (runs in business hours, failures), errors, and findings with what to do (one form slow for everyone, one person slower than colleagues - counted, not named, everything slow at once). Optional form narrows to forms whose name contains it.', role: 'analyst',
      input_schema: S({ properties: { form: { type: 'string', maxLength: 80, pattern: '^[A-Za-z0-9 _.()-]{1,80}$' } } }) },
    { name: 'dlp_status', description: 'Data Loss Prevention (read only, COUNTS ONLY - no person, file, address or matched value, PDPL): open findings by risk, each channel (outbound email, OneDrive / SharePoint sharing, web uploads, USB, printing, files at rest) with its state, findings and what to connect, the sensitive data types found, the daily trend, proposals waiting for approval. Optional channel narrows the answer.',
      input_schema: S({ properties: { channel: { type: 'string', enum: ['email', 'sharing', 'web', 'usb', 'print', 'at_rest'] } } }) },
    { name: 'email_signature_status', description: 'Email signatures and the Exchange Online transport rules behind them (read only, COUNTS AND TIMES ONLY - no person, template or rule text): coverage, the ZYB-SIG- transport rules in sync / drifted (changed outside the platform) / missing, ZYB-SIG- rules the platform did not deploy, other transport rules changed in the last 7 days and those that copy / redirect mail, mailbox signatures in sync / out of date / failed, the last read-back and deployment, approvals waiting, data-quality gaps (counts), and the transport-rule changes in the unified audit log (count and latest time).',
      input_schema: S({ properties: {} }) },
    ...(M365BK_ON ? [{ name: 'm365_backup_status', description: 'Microsoft 365 Backup (read only, COUNTS ONLY - no user, site or file name, PDPL): per workload (mail, OneDrive, SharePoint) coverage protected by native / Veeam / both / none, the RPO against its target, the last run state, failed scopes; ransomware / anomaly flags with workload, time and severity; storage days until full and immutability; the last restore test; restores waiting for approval; Veeam Backup for Microsoft 365 connected and its failed jobs. Optional workload narrows the answer.',
      input_schema: S({ properties: { workload: { type: 'string', enum: ['mail', 'onedrive', 'sharepoint'] } } }) }] : []),
    { name: 'azure_status', description: 'Azure cloud servers (read only, from Azure Cloud Servers: counts and states - no tag, owner or person; VM names and the open SIEM alerts on the same host only for operators): VMs by power, risk, backup, critical / security patches, Defender for Cloud findings, management ports open to the internet, public IPs, cost items, VMs not in the asset register, approvals waiting, Reader per subscription, the egress check, the sections not read, the last read. Optional focus: exposure | risk | backup | patches.',
      input_schema: S({ properties: { focus: { type: 'string', enum: ['exposure', 'risk', 'backup', 'patches'] } } }) },
    { name: 'pqc_status', description: 'Post-quantum readiness and TLS (read only, from IT Asset Management - COUNTS ONLY, no host, certificate subject, owner or note): crypto assets read / not read, % quantum-vulnerable / hybrid post-quantum / post-quantum, high-priority vulnerable assets (score >= 70), long-lifetime data on vulnerable crypto, TLS grades F / C and endpoints still accepting TLS 1.0 / 1.1, IPsec tunnels on classical-only Diffie-Hellman, SSH host-key types on network devices, the migration roadmap phase.', role: 'analyst',
      input_schema: S({ properties: {} }) },
    { name: 'isp_load_status', description: 'ISP / internet link load on the FortiGate SD-WAN (read only, from ISP Load & SD-WAN Usage - COUNTS ONLY, never a user name, PDPL, whatever the asker\'s role): links up / down, the busiest link, links out of SLA, saturated, imbalanced, saturation forecasts; per link (or the one link asked for, <FortiGate>/<interface>) its state, utilisation now / average / peak / 95th percentile in and out with its basis (polled or from traffic logs) and what it is judged against (contract or port speed), the contracted Mbps, latency / jitter / loss against the SLA, its share of the SD-WAN bytes, sessions, a user COUNT, the top applications by bytes and the saturation forecast, plus the findings with their evidence.', role: 'analyst',
      input_schema: S({ properties: { link: { type: 'string', maxLength: 100, pattern: '^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,63}/[A-Za-z0-9][A-Za-z0-9._-]{0,34}$' } } }) },
    { name: 'wireless_status', description: 'The Wi-Fi from the H3C wireless controller (read only, counts - no client identities): APs up / total, clients, the busiest radio, co-channel conflicts, weak-signal share, rogue radios, findings with what to do and the recommended changes, whether wireless changes are switched on.', input_schema: S({ properties: {} }) },
    { name: 'dynamics_status', description: 'Microsoft Dynamics 365 as seen from this site (read only, Synthetic Monitoring checks of the Dynamics front door and the Microsoft sign-in): up / down, availability 24 h / 7 d, the network round trip and the service wait now against their own normal (last 2 hours vs 7 days), and whether a slowdown is the network or the provider.', input_schema: S({ properties: {} }) },
    { name: 'intel_sightings', description: 'Indicators from threat lists seen in alerts in the last 30 days.', input_schema: S({ properties: {} }) },
    { name: 'xdr_incident', description: 'The correlated XDR incident an alert belongs to (domains, ATT&CK chain, score).', input_schema: S({ properties: { alert_id: STR(40) }, required: ['alert_id'] }) },
    { name: 'count_events', description: 'Number of events matching a query (platform query language) in the last N hours.', role: 'analyst', input_schema: S({ properties: { q: STR(1000), hours: { type: 'integer', minimum: 1, maximum: 168 } }, required: ['q'] }) },
    { name: 'top_values', description: 'The 10 most frequent values of a field among events matching a query.', role: 'analyst', input_schema: S({ properties: { q: STR(1000), field: { type: 'string', enum: ['user', 'host', 'src_ip', 'dst_ip', 'domain', 'dns_query', 'process', 'action', 'outcome', 'category', 'src_type', 'event_code'] }, hours: { type: 'integer', minimum: 1, maximum: 168 } }, required: ['q', 'field'] }) },
    { name: 'search_events', description: 'Up to 20 raw events matching a query in the last N hours (newest first, narrow field set).', role: 'analyst', input_schema: S({ properties: { q: STR(1000), hours: { type: 'integer', minimum: 1, maximum: 168 } }, required: ['q'] }) },
    // ---- proposals: recorded for the analyst to accept; never executed by the copilot
    { name: 'propose_open_case', description: 'Propose opening a case for alerts (optionally with a playbook). Recorded for the analyst to accept.', role: 'operator', propose: 'open_case',
      input_schema: S({ properties: { title: STR(300), alert_ids: IDS, playbook_id: { type: 'string', enum: [''].concat(playbooks.PLAYBOOKS.map((p) => p.id)) }, reason: STR(600) }, required: ['title', 'alert_ids', 'reason'] }) },
    { name: 'propose_add_case_note', description: 'Propose adding a note to a case. Recorded for the analyst to accept.', role: 'operator', propose: 'add_case_note', input_schema: S({ properties: { case_id: STR(40), text: STR(4000), reason: STR(600) }, required: ['case_id', 'text', 'reason'] }) },
    { name: 'propose_add_alerts_to_case', description: 'Propose adding alerts to a case. Recorded for the analyst to accept.', role: 'operator', propose: 'add_alerts_to_case', input_schema: S({ properties: { case_id: STR(40), alert_ids: IDS, reason: STR(600) }, required: ['case_id', 'alert_ids', 'reason'] }) },
    { name: 'propose_close_alert', description: 'Propose closing an alert with a reason. Recorded for the analyst to accept.', role: 'operator', propose: 'close_alert',
      input_schema: S({ properties: { alert_id: STR(40), reason: { type: 'string', enum: ['true-positive', 'false-positive', 'benign'] }, note: STR(1000) }, required: ['alert_id', 'reason', 'note'] }) },
    { name: 'propose_assign_alert', description: 'Propose assigning an alert to an analyst. Recorded for the analyst to accept.', role: 'operator', propose: 'assign_alert', input_schema: S({ properties: { alert_id: STR(40), assignee: STR(120), reason: STR(600) }, required: ['alert_id', 'assignee', 'reason'] }) },
    { name: 'propose_save_hunt', description: 'Propose saving a hunt query for the analyst. Recorded for the analyst to accept.', role: 'analyst', propose: 'save_hunt', input_schema: S({ properties: { name: STR(120), q: STR(1000), hours: { type: 'integer', minimum: 1, maximum: 720 }, reason: STR(600) }, required: ['name', 'q', 'reason'] }) },
  ];

  const allAlerts = () => (typeof alerts.all === 'function' ? alerts.all() : state.collection('alerts').all());
  const slim = (a) => ({ id: a.id, rule_id: a.rule_id, rule_name: a.rule_name, severity: a.severity, status: a.status, assignee: a.assignee, case_id: a.case_id, ts_first: a.ts_first && new Date(a.ts_first).toISOString(),
    ts_last: a.ts_last && new Date(a.ts_last).toISOString(), count: a.count, host: a.host, group: a.group, fields: a.fields, summary: a.summary, mitre: a.mitre, notes: (a.notes || []).slice(-6), history: (a.history || []).slice(-6) });
  async function run(name, i, ctx) {
    if (name === 'soc_overview') { if (!deps.analyst) return { note: 'the overview is not available' }; const o = deps.analyst.overview(); return { open: o.open, mtta_min: o.mtta_min, mttr_min: o.mttr_min, act_now: o.act_now, top_rules: o.top_rules, top_entities: o.top_entities, xdr: o.xdr, ueba: o.ueba, noisy_rules: o.noisy_rules }; }
    if (name === 'alert_queue') { if (!deps.analyst) return { note: 'the queue is not available' }; const q = deps.analyst.queue({ q: i.q, label: i.label, limit: i.limit || 15 }); return { total: q.total, bands: q.bands, items: q.items.map((x) => ({ id: x.id, rule_name: x.rule_name, severity: x.severity, priority: x.priority, label: x.label, entities: x.entities, summary: String(x.summary || '').slice(0, 200), triage: x.triage, incident: x.incident && x.incident.id })) }; }
    if (name === 'get_alert') {
      const a = alerts.get(i.id); if (!a) throw new Error('no alert ' + i.id);
      let pr = null; if (deps.analyst) { const q = deps.analyst.queue({ status: 'all', limit: 500 }).items.find((x) => x.id === a.id); if (q) pr = { priority: q.priority, label: q.label, why: q.why, entities: q.entities }; }
      const t = deps.analyst && deps.analyst.getTriage ? deps.analyst.getTriage(a.id) : null;
      return Object.assign(slim(a), { priority: pr, ai_triage: t ? { state: t.state, draft: t.draft } : null });
    }
    if (name === 'related_alerts') {
      const { entitiesOf } = require('../xdr/xdr'); const from = now() - (i.hours || 168) * H;
      let keys;
      if (i.id) { const a = alerts.get(i.id); if (!a) throw new Error('no alert ' + i.id); keys = new Set(entitiesOf(a, new Set()).map((e) => e.replace(/^xip:/, 'ip:'))); }
      else if (i.entity) keys = new Set([String(i.entity).toLowerCase()]); else throw new Error('give an alert id or an entity');
      const rel = allAlerts().filter((x) => x.id !== i.id && (x.ts_last || 0) >= from && entitiesOf(x, new Set()).some((e) => keys.has(e.replace(/^xip:/, 'ip:')))).sort((x, y) => (y.ts_last || 0) - (x.ts_last || 0)).slice(0, 30);
      return { entities: [...keys], total: rel.length, alerts: rel.map((x) => ({ id: x.id, rule_name: x.rule_name, severity: x.severity, status: x.status, case_id: x.case_id, ts_last: new Date(x.ts_last || 0).toISOString(), summary: String(x.summary || '').slice(0, 200) })) };
    }
    if (name === 'list_cases') { const r = cases.list({ status: i.status || 'active', q: i.q, limit: 30 }); return { total: r.total, items: r.items.map((c) => ({ id: c.id, title: c.title, severity: c.severity, status: c.status, owner: c.owner, alerts: (c.alerts || []).length, sla: c.sla_state })) }; }
    if (name === 'get_case') { if (!deps.investigate) { const c = cases.get(i.id); if (!c) throw new Error('no case ' + i.id); return c; } const w = deps.investigate.workspace(i.id); return { case: { id: w.case.id, title: w.case.title, status: w.case.status, owner: w.case.owner, severity: w.case.severity, sla: w.case.sla_state, tasks: w.case.tasks, evidence: w.case.evidence, approvals: w.case.recommended_actions }, alerts: w.alerts, scope: w.scope, timeline: w.timeline.slice(-40), suggested: w.suggested.slice(0, 10), brief: w.brief && w.brief.draft }; }
    if (name === 'entity_profile') { if (!deps.ueba) return { note: 'UEBA is not running' }; const e = deps.ueba.entity(String(i.entity)); if (!e) return { note: 'no UEBA profile for ' + i.entity }; return { entity: e.entity, risk: { score: e.risk.score, tier: e.risk.tier, contributions: (e.risk.contributions || []).slice(0, 8) }, findings: (e.findings || []).slice().sort((x, y) => (y.severity || 0) - (x.severity || 0)).slice(0, 10).map((f) => ({ id: f.id, detector: f.detector, severity: f.severity, status: f.status, explanation: f.explanation })) }; }
    if (name === 'intel_lookup') { if (!deps.intel) return { note: 'threat intelligence is not loaded' }; return { value: i.value, lists: deps.intel.lookup(String(i.value).trim()) }; }
    if (name === 'use_cases') {
      if (!deps.useCases) return { note: 'the Use Case Library is not on this SIEM' };
      const v = await deps.useCases.view(), q = String(i.q || '').toLowerCase();
      const L = v.usecases.filter((u) => (!q || (u.id + ' ' + u.name + ' ' + u.what + ' ' + u.tactic_label + ' ' + u.mitre.join(' ')).toLowerCase().includes(q)) && (!i.tactic || u.tactic === i.tactic)
        && (!i.status || (i.status === 'working' ? /^active/.test(u.status) : i.status === 'nodata' ? (u.status === 'silent' || u.status === 'not-connected') : i.status === 'noisy' ? !!u.tuning : u.stats.fired_30d > 0)));
      return { kpis: v.kpis, matched: L.length, use_cases: L.slice(0, 25).map((u) => ({ id: u.id, name: u.name, what: u.what, tactic: u.tactic_label, mitre: u.mitre, method: u.method, status: u.status, source: u.source_label, connect: /^active/.test(u.status) ? '' : u.connect,
        fired_30d: u.stats.fired_30d, false_positive_pct: u.stats.false_positive_pct, tuning: u.tuning, response: u.response ? u.response.name : null })),
        coverage_by_tactic: v.coverage.by_tactic, sources_to_connect: v.coverage.by_source.filter((x) => x.unlocks).slice(0, 6).map((x) => ({ source: x.label, state: x.state, unlocks: x.unlocks, connect: x.connect })), next_steps: v.next_steps, analytics: v.analytics.map((a) => ({ name: a.name, running: a.on })) };
    }
    if (name === 'fortigate_status') {
      const F = deps.fmgApi; if (!F || !F.fleet) return { note: 'No FortiGate is connected to this SIEM - an administrator adds FortiManager or a standalone FortiGate in the Integration Hub' };
      let fl; try { fl = F.fleet(); } catch (e) { return { note: 'the FortiGate fleet could not be read: ' + String(e.message).slice(0, 200) }; }
      const st = fl.status || {}, at = st.last_poll_at ? Date.parse(st.last_poll_at) : 0;
      let D = fl.devices || []; if (i.name) { D = D.filter((d) => String(d.name).toLowerCase() === String(i.name).toLowerCase()); if (!D.length) return { note: 'no FortiGate named ' + i.name, names: (fl.devices || []).map((d) => d.name).slice(0, 50) }; }
      const SEVR = { critical: 4, high: 3, medium: 2, low: 1 };
      return { poll: { at: st.last_poll_at || null, error: st.last_error || '', stale: !!(at && now() - at > 30 * 60000), via_fortimanager: !!st.fortimanager, standalone: st.standalone || 0 }, kpis: fl.kpis || {},
        devices: D.slice(0, 40).map((d) => { const m = d.metrics || {}, tun = d.tunnels || [], lk = d.links || [], v = d.sslvpn || null;
          return { name: d.name, site: d.site || '', model: d.model || '', reached: d.via === 'direct' ? 'standalone' : 'FortiManager', health: d.health, connected: d.conn === 'up', last_seen: d.last_seen || null,
            cpu_pct: m.cpu == null ? null : m.cpu, mem_pct: m.mem == null ? null : m.mem, sessions: m.sessions == null ? null : m.sessions,
            tunnels: { up: tun.filter((x) => x.up).length, down: tun.filter((x) => !x.up).map((x) => x.name).slice(0, 10) }, sdwan: { down: lk.filter((l) => l.state === 'down').map((l) => l.member).slice(0, 10), out_of_sla: lk.filter((l) => l.state === 'up' && l.sla_ok === false).map((l) => l.member).slice(0, 10) },
            sslvpn: v ? { sessions: v.sessions, users: v.users, without_fortitoken: v.without_mfa, local_users_without_2fa: v.local_no_2fa } : null,
            firmware: d.firmware || '', firmware_offered_on_branch: d.fw ? d.fw.latest_branch || null : null,
            findings: (d.findings || []).slice().sort((a, b) => (SEVR[b.severity] || 0) - (SEVR[a.severity] || 0)).slice(0, 6).map((f) => ({ severity: f.severity, code: f.code, title: f.title, fix: f.fix })) }; }),
        note: 'Read from the platform\'s last FortiGate poll (every 10 minutes). SSL VPN user names are not given here (personal data): operators read them on FortiGate Administration.' };
    }
    if (name === 'browsing_traffic') {
      // counts only: the browsing model runs WITHOUT names (canName false) - no per-user query runs, no name reaches the model
      if (!deps.ch) return { note: 'the event store is not available' };
      const BW = require('./browsing'), db = (deps.config && deps.config.clickhouse && deps.config.clickhouse.database) || 'siem';
      const v = await BW.model(deps.ch, db, BW.options({ hours: i.hours || 24, site: i.site, cat: i.cat, app: i.app }, now(), false), false);
      if (!v.configured) return { configured: false, note: v.note || 'No web-filter log yet - send the FortiGate web-filter (utm/webfilter) logs to the SIEM' };
      return { hours: v.hours, filter: v.filter, totals: v.totals, top_sites: v.sites.slice(0, 15), categories: v.categories.slice(0, 12),
        risky: { allowed: v.risky.allowed, blocked: v.risky.blocked, policy_gaps: v.risky.gaps.slice(0, 10) }, first_seen_sites: v.first_seen.slice(0, 10),
        applications: v.apps.slice(0, 15), per_fortigate: v.devices.slice(0, 20),
        note: 'Counts only - user names are on Browsing Traffic (browsing-monitor.html) for operators and administrators, audited. ' + v.note };
    }
    if (name === 'dynamics_performance') {
      if (!deps.dynPerf) return { note: 'Dynamics 365 Performance is not on this SIEM' };
      const v = await deps.dynPerf.forAI(); if (!v.configured) return { configured: false, note: v.note };
      const q = String(i.form || '').toLowerCase(), F = q ? v.forms.filter((f) => f.form.toLowerCase().includes(q)) : v.forms;
      return { at: v.at, kpis: v.kpis, forms: F.slice(0, 25), slow_queries: v.queries.slice(0, 10), batch: v.batch.slice(0, 15), errors: v.exceptions.slice(0, 5), hourly: v.hourly, findings: q ? v.findings.filter((f) => !f.form || f.form.toLowerCase().includes(q)) : v.findings, streams_seen: v.seen,
        note: 'Read from Application Insights; each form against its own 7 days. No person is named here - per-person detail is on Dynamics 365 Performance (dynamics-performance.html) for operators. ' + v.note };
    }
    if (name === 'dlp_status') {
      const D = deps.dlpInstance; if (!D || !D.overview) return { note: 'DLP Detection & Response is not on this SIEM' };
      // read as a viewer: the overview then carries counts only (no top users, no proposal details, no watermark code) - PDPL
      const v = D.overview('viewer', null), ch = String(i.channel || ''), CH = (v.channels || []).filter((c) => c.channel !== 'camera' && (!ch || c.channel === ch));
      return { at: v.at || null, read: !!v.at, window_h: v.window_h, kpis: v.kpis, proposals_waiting: typeof v.proposals === 'number' ? v.proposals : (v.kpis && v.kpis.proposals_waiting) || 0,
        channels: CH.map((c) => ({ channel: c.channel, name: c.name, state: c.state, error: c.error || null, findings: c.findings, high_risk: c.high, connect: c.connect || null })),
        data_types: (v.types || []).slice(0, 12), trend: (v.trend || []).slice(-14), actions_enabled: !!(v.connected && v.connected.actions_enabled),
        note: 'Counts only - names, files and findings are on DLP Detection & Response (dlp-center.html) for operators, every named read audited. ' + (v.note || '') };
    }
    if (name === 'email_signature_status') {
      let get = deps.emailSignatures;
      if (!get && deps.config && deps.config.onboard && deps.config.onboard.discovery && deps.config.onboard.discovery.secret_file) { const dcl = require('../onboard/discovery-client').createDiscoveryClient({ config: deps.config, log: L }); get = () => dcl.emailSignatureSummary(); }
      if (!get) return { available: false, note: 'IT Asset Management is not linked to this SIEM (onboard.discovery) - Email Signatures cannot be read from here; open email-signatures.html' };
      let v; try { v = await get(); } catch (e) { return { available: false, note: e.status === 404 ? 'Email Signatures is not installed yet - run the platform update' : 'Email Signatures did not answer (' + String(e.message || 'error').slice(0, 120) + ')' }; }
      if (!v || !v.set_up) return { available: false, set_up: false, note: 'Email signatures are not set up yet - create a template and connect Exchange Online on Email Signatures (email-signatures.html)' };
      const n = (x) => (typeof x === 'number' && Number.isFinite(x) ? x : null), at = (x) => (/^\d{4}-\d{2}-\d{2}T[\d:.]+Z$/.test(String(x || '')) ? x : null), one = (x, L0) => (L0.includes(x) ? x : null);
      const T = v.transport || {}, M = v.mailbox || {}, Q = v.data_quality || {}, RB = v.last_readback || {}, KINDS = ['timeout', 'auth', 'runtime', 'not-set-up', 'other'];
      // the unified audit log: transport-rule changes that copy / redirect mail (soc/m365-audit.js forwarding findings) - count and latest time only
      let audit = null;
      if (deps.m365AuditInstance && deps.m365AuditInstance.mailbox) { try { const r = await deps.m365AuditInstance.mailbox(30); const F = (r.findings || []).filter((f) => f.kind === 'forwarding' && /TransportRule/i.test(String((f.detail && f.detail.cmdlet) || '')));
        audit = { transport_rule_changes_30d: F.length, latest: F.length ? new Date(Math.max.apply(null, F.map((f) => Number(f.last) || 0))).toISOString() : null, external: F.filter((f) => f.detail && (f.detail.external || []).length).length }; } catch (e) { audit = { error: 'the unified audit log could not be read here (' + String(e.message || 'error').slice(0, 80) + ')' }; } }
      // a fixed projection: numbers, ISO times and states from fixed lists - a template or rule name carrying instructions never reaches the model
      return { available: true, at: at(v.at),
        coverage: { in_scope: n((v.coverage || {}).in_scope), applied: n((v.coverage || {}).applied), pct: n((v.coverage || {}).pct) },
        transport_rules: { deployed: n(T.rules), in_sync: n(T.in_sync), drifted: n(T.drifted), missing: n(T.missing), failed: n(T.failed), not_deployed_by_platform: n(T.extra_sig), drifted_changed_at: at(RB.drifted_changed_at) },
        other_transport_rules: { total: n(RB.other_rules), changed_7d: n(RB.other_rules_changed_7d), copy_or_redirect: n(RB.other_rules_redirecting), last_change: at(RB.last_rule_change) },
        mailbox_signatures: { in_scope: n(M.in_scope), in_sync: n(M.in_sync), out_of_date: n(M.out_of_date), changed_in_outlook: n(M.changed_in_outlook), failed: n(M.failed), not_deployed: n(M.not_deployed) },
        last_readback: v.last_readback ? { at: at(RB.at), ok: RB.ok === true, error_kind: one(RB.error_kind, KINDS) } : null, last_deploy: v.last_deploy ? { at: at(v.last_deploy.at), ok: v.last_deploy.ok === true } : null,
        approvals_waiting: n((v.approvals_waiting || {}).total), exchange_online: { ready: !!(v.exo && v.exo.ready), runner: one(v.exo && v.exo.runner && v.exo.runner.state, ['ok', 'failed', 'unknown']) },
        data_quality: { people: n(Q.users), with_gap: n(Q.with_issue), missing_title: n(Q.missing_title), missing_department: n(Q.missing_department), missing_phone: n(Q.missing_phone), missing_arabic_name: n(Q.missing_name_ar), phone_format: n(Q.bad_phone), ad_entra_mismatch: n(Q.mismatches) },
        unified_audit_log: audit,
        note: 'Counts and times only - who changed a rule is on M365 & AD Audit (m365-ad-audit.html), the people and the rule text on Email Signatures (email-signatures.html), for operators, audited. Compare a drifted rule with the approved version there; a rollback is a four-eyes change. Nothing is changed from the SOC.' };
    }
    if (name === 'm365_backup_status') {
      if (!M365BK_ON) return { available: false, note: 'Microsoft 365 Backup is not part of this installation' };
      let get = deps.m365Backup;
      if (!get && deps.config && deps.config.onboard && deps.config.onboard.discovery && deps.config.onboard.discovery.secret_file) { const dcl = require('../onboard/discovery-client').createDiscoveryClient({ config: deps.config, log: L }); get = () => dcl.m365BackupSummary(); }
      if (!get) return { available: false, note: 'IT Asset Management is not linked to this SIEM (onboard.discovery) - Microsoft 365 Backup cannot be read from here; open m365-backup.html' };
      let v; try { v = await get(); } catch (e) { return { available: false, note: e.status === 404 ? 'Microsoft 365 Backup is not part of this installation (or not installed yet - run the platform update)' : 'Microsoft 365 Backup did not answer (' + String(e.message || 'error').slice(0, 120) + ')' }; }
      if (!v || !v.configured) return { available: false, configured: false, note: (v && v.note) || 'Microsoft 365 Backup is not set up yet - connect the backup app and a storage target on Microsoft 365 Backup -> Settings' };
      const w = String(i.workload || ''), only = (L0) => (L0 || []).filter((x) => !w || x.workload === w);
      const n = (x) => (typeof x === 'number' && Number.isFinite(x) ? x : null);
      // every text value is from a fixed list (or an ISO time): a name or an instruction planted anywhere in the answer cannot pass
      const one = (x, L0) => (L0.includes(x) ? x : null), WLS = ['mail', 'onedrive', 'sharepoint'], SEV = ['medium', 'high', 'critical'], at = (x) => (/^\d{4}-\d{2}-\d{2}T[\d:.]+Z$/.test(String(x || '')) ? x : null);
      const STATE = ['ok', 'partial', 'failed', 'running', 'interrupted', 'none'];
      // a fixed projection of the summary: numbers, states and workload names only - whatever else the answer carries is dropped
      return { available: true, at: at(v.at), workload: w || 'all', protected_pct: n(v.protected_pct),
        coverage: only(v.coverage).map((c) => ({ workload: one(c.workload, WLS), total: n(c.total), native: n(c.native), veeam: n(c.veeam), both: n(c.both), none: n(c.none), protected_pct: n(c.protected_pct) })),
        rpo: only(v.rpo).map((r) => ({ workload: one(r.workload, WLS), hours: n(r.hours), target_hours: n(r.target_hours), ok: r.ok === true })),
        last_runs: only(v.last_runs).map((r) => ({ workload: one(r.workload, WLS), state: one(r.state, STATE), at: at(r.at), failed_scopes: n(r.failed_scopes) })),
        failed_scopes: n(v.failed_scopes), failing_scopes: n(v.failing_scopes),
        anomalies: { open: n(v.anomalies && v.anomalies.open), worst: one(v.anomalies && v.anomalies.worst, SEV), latest: only(v.anomalies && v.anomalies.latest).map((a) => ({ workload: one(a.workload, WLS), at: at(a.at), severity: one(a.severity, SEV), last_good_pinned: a.pinned === true })) },
        storage: (v.storage || []).slice(0, 10).map((x) => ({ kind: one(x.kind, ['local', 's3', 'azure']), role: one(x.role, ['primary', 'copy']), reachable: x.reach === 'ok', days_to_full: n(x.days_to_full), immutable: x.immutable === true })),
        restore_test: v.restore_test ? { state: one(v.restore_test.state, ['passed', 'failed', 'due', 'none']), at: at(v.restore_test.at), failed: n(v.restore_test.failed) } : null,
        approvals_waiting: n(v.approvals_waiting), veeam: v.veeam ? { set: !!v.veeam.set, connected: !!v.veeam.connected, failed_jobs: n(v.veeam.failures) } : null,
        note: 'Counts only - user, site and file names are on Microsoft 365 Backup (m365-backup.html) for operators, every named read audited. A restore or export is a four-eyes request there; nothing is restored from the SOC.' };
    }
    if (name === 'pqc_status') return pqcStatus();
    if (name === 'isp_load_status') return ispLoadStatus(i);
    if (name === 'azure_status') return azureStatus(i, ctx);
    if (name === 'wireless_status') { if (!deps.h3cWlan || !deps.h3cWlan.forAI) return { note: 'H3C Wireless is not on this SIEM' }; return deps.h3cWlan.forAI(); }
    if (name === 'dynamics_status') {
      const SY = deps.syntheticInstance; if (!SY || !SY.view) return { note: 'Synthetic Monitoring is not running on this SIEM' };
      const host = (u) => { try { return new URL(u).hostname; } catch (e) { return ''; /* not a URL: no host */ } };
      const D = (SY.view().checks || []).filter((c) => /dynamics 365/i.test(c.app || '') || /\.dynamics\.com$/i.test(host(c.url)));
      if (!D.length) return { checks: [], note: 'No Dynamics 365 check yet - an administrator adds it in Synthetic Monitoring -> Settings & checks (Ready-made: Microsoft Dynamics 365)' };
      return { checks: D.map((c) => { const w = c.where || {}; return { name: c.name, host: host(c.url), status: c.status, availability_24h_pct: c.d1 ? c.d1.uptime_pct : null, availability_7d_pct: c.d7 ? c.d7.uptime_pct : null,
        where: w.verdict || null, explanation: w.text || '', rtt_now_ms: w.rtt_now == null ? null : w.rtt_now, rtt_normal_ms: w.rtt_base == null ? null : w.rtt_base, wait_now_ms: w.wait_now == null ? null : w.wait_now, wait_normal_ms: w.wait_base == null ? null : w.wait_base,
        last_run: c.last ? { at: new Date(c.last.at).toISOString(), ok: c.last.ok, http: c.last.status, error: c.last.error || '' } : null }; }),
        // the latest Dynamics 365 Diagnosis an operator ran (dynamics-diag.js): the likely causes with their evidence - not re-run from here
        last_diagnosis: deps.dynDiag && deps.dynDiag.last() ? deps.dynDiag.last() : null,
        note: 'Measured from the SIEM server with GET-only checks; nothing is read from Dynamics. A report built inside Dynamics adds its own time on top. The causes and fixes: Dynamics 365 Diagnosis (dynamics-diagnosis.html), run by an operator.' };
    }
    if (name === 'intel_sightings') { if (!deps.intelView) return { note: 'threat intelligence is not loaded' }; const o = deps.intelView.overview(); return o.enabled ? { sightings: o.sightings.slice(0, 20), total: o.sightings_total, open: o.open_sightings } : { note: o.note }; }
    if (name === 'xdr_incident') { if (!deps.xdr) return { note: 'XDR is not running' }; const m = deps.xdr.byAlert().get(i.alert_id); if (!m) return { incident: null }; const inc = deps.xdr.incident(m.id); return inc ? { id: inc.id, title: inc.title, score: inc.score, why: inc.why, domains: Object.keys(inc.domains || {}), tactics: inc.tactics } : m; }
    if (name === 'count_events') { if (!deps.search) return { note: 'the event store is not available' }; deps.search.parse(i.q); const r = await deps.search.histogram({ q: i.q, from: now() - (i.hours || 24) * H, to: now(), buckets: 24 }); return { q: i.q, count: r.buckets.reduce((s, x) => s + x.n, 0) }; }
    if (name === 'top_values') { if (!deps.search) return { note: 'the event store is not available' }; deps.search.parse(i.q); const r = await deps.search.top({ q: i.q, from: now() - (i.hours || 24) * H, to: now(), field: i.field, limit: 10 }); return { values: r.values }; }
    if (name === 'search_events') { if (!deps.search) return { note: 'the event store is not available' }; deps.search.parse(i.q); const r = await deps.search.search({ q: i.q, from: now() - (i.hours || 24) * H, to: now(), limit: 20, fields: ['host', 'user', 'src_ip', 'dst_ip', 'category', 'action', 'outcome', 'process', 'message'] }); return { rows: (r.rows || []).map((e) => Object.assign({}, e, { message: String(e.message || '').slice(0, 300) })) }; }
    throw new Error('unknown tool ' + name);
  }

  // ------------------------------------------------------------------ proposals
  function validate(kind, x) {
    const mustAlert = (id) => { if (!alerts.get(id)) throw httpErr(404, 'alert ' + id + ' not found'); };
    const mustCase = (id) => { if (!cases.get(id)) throw httpErr(404, 'case ' + id + ' not found'); };
    if (kind === 'open_case') { if (!x.alert_ids.length) throw httpErr(400, 'alert_ids: at least one alert'); x.alert_ids.forEach(mustAlert); }
    if (kind === 'add_case_note') mustCase(x.case_id);
    if (kind === 'add_alerts_to_case') { mustCase(x.case_id); if (!x.alert_ids.length) throw httpErr(400, 'alert_ids: at least one alert'); x.alert_ids.forEach(mustAlert); }
    if (kind === 'close_alert' || kind === 'assign_alert') mustAlert(x.alert_id);
    if (kind === 'assign_alert' && !SC.isHuman(x.assignee)) throw httpErr(400, 'assignee must be a person');
    if (kind === 'save_hunt') { if (!deps.search) throw httpErr(503, 'the event store is not available'); try { deps.search.parse(x.q); } catch (e) { throw httpErr(400, 'q: ' + e.message); } }
  }
  function propose(kind, input, ctx) {
    const x = Object.assign({}, input); delete x.reason;
    validate(kind, x);
    const p = { id: 'CPP-' + now().toString(36).toUpperCase() + crypto.randomBytes(2).toString('hex').toUpperCase(), kind, params: x, reason: String(input.reason || input.note || '').slice(0, 600),
      status: 'pending', requested_by: ctx.user, conversation: ctx.conversation, at: now(), needs_role: PROPOSE[kind] };
    props.put(p); ctx.proposals.push(p);
    return { recorded: p.id, kind, status: 'pending', note: 'Recorded for the analyst to accept or reject in the Copilot panel. Nothing has changed.' };
  }
  function decide(id, b, who) {
    if (!SC.isHuman(who.user)) throw httpErr(403, 'only a person accepts a copilot proposal: ' + String(who.user || 'this identity') + ' is a service / AI identity');
    const p = props.get(id); if (!p) throw httpErr(404, 'proposal not found');
    if (p.status !== 'pending') throw httpErr(409, 'this proposal was already ' + p.status + ' by ' + p.decided_by);
    // a proposal belongs to the conversation that produced it: the analyst who asked decides it (an administrator may clear one)
    if (String(p.requested_by || '').toLowerCase() !== String(who.user || '').toLowerCase() && who.role !== 'admin') throw httpErr(403, 'this proposal was made in ' + p.requested_by + '\'s conversation - they decide it');
    if ((RANK[who.role] || 0) < RANK[p.needs_role]) throw httpErr(403, 'accepting this needs the ' + p.needs_role + ' role - it runs as you');
    let result = null;
    if (b.decision === 'accept') {
      const x = p.params; validate(p.kind, x);   // checked again: the record may have changed since it was proposed
      const by = who.user, note = ' (proposed by the SOC Copilot, accepted by ' + by + ')';
      if (p.kind === 'open_case') { const c = cases.create({ title: x.title, alert_ids: x.alert_ids, playbook_id: x.playbook_id || undefined, auto_playbook: !x.playbook_id, owner: by, description: (p.reason || '') + note }, by); result = { case_id: c.id, approvals: (c.approvals || []).length }; }
      else if (p.kind === 'add_case_note') { cases.note(x.case_id, x.text + note, by); result = { case_id: x.case_id }; }
      else if (p.kind === 'add_alerts_to_case') { cases.addAlerts(x.case_id, x.alert_ids, by); result = { case_id: x.case_id, added: x.alert_ids.length }; }
      else if (p.kind === 'close_alert') { alerts.close(x.alert_id, x.reason, by, x.note + note); result = { alert_id: x.alert_id, closed: x.reason }; }
      else if (p.kind === 'assign_alert') { alerts.assign(x.alert_id, x.assignee, by); result = { alert_id: x.alert_id, assignee: x.assignee }; }
      else if (p.kind === 'save_hunt') { const h = deps.investigate.save({ name: x.name, q: x.q, hours: x.hours || 24, shared: false }, who); result = { hunt_id: h.id }; }
    }
    props.put(Object.assign({}, p, { status: b.decision === 'accept' ? 'accepted' : 'rejected', decided_by: who.user, decided_at: now(), decision_note: b.note || '', result }));
    return props.get(id);
  }
  function proposals(who, status) { return props.all((p) => p.requested_by === who.user && (!status || p.status === status)).sort((a, b) => b.at - a.at).slice(0, 100); }

  // ------------------------------------------------------------------ the conversation loop
  async function exec(block, ctx, steps, flags) {
    const def = TOOLS.find((t) => t.name === block.name), t0 = Date.now();
    if (!def || !ctx.offered.has(block.name) || !allowed(def, ctx.role)) { steps.push({ tool: block.name, ok: false, refused: true }); return { type: 'tool_result', tool_use_id: block.id, content: `not allowed: ${block.name} is not available to the ${ctx.role} role`, is_error: true }; }
    const err = check(def.input_schema, block.input);
    if (err) { steps.push({ tool: block.name, ok: false, error: err }); return { type: 'tool_result', tool_use_id: block.id, content: 'invalid input: ' + err, is_error: true }; }
    try {
      const out = def.propose ? propose(def.propose, block.input, ctx) : await run(block.name, block.input, ctx);
      let text = JSON.stringify(out); if (text.length > MAX_RESULT) text = text.slice(0, MAX_RESULT) + ' …[truncated]';
      const f = G.injectionSignals(text); if (f.length) flags.push(...f);
      steps.push({ tool: block.name, ok: true, ms: Date.now() - t0, proposal: def.propose ? out.recorded : undefined, injection_signals: f.length ? f : undefined });
      return { type: 'tool_result', tool_use_id: block.id, content: G.untrusted('tool:' + block.name, text) };
    } catch (e) {
      steps.push({ tool: block.name, ok: false, ms: Date.now() - t0, error: String(e.message || e).slice(0, 200) });
      return { type: 'tool_result', tool_use_id: block.id, content: G.untrusted('tool-error:' + block.name, 'error: ' + String(e.message || e).slice(0, 300)), is_error: true };
    }
  }

  // ---- Post-quantum readiness (IT Asset Management's GET /api/itam/certs/pqc/summary, the server-to-server client). A FIXED projection:
  // numbers, a roadmap phase name from a fixed list and an ISO time; the SSH host-key types only when they match a key-type pattern - any
  // other text the answer carries (a host, a subject, an instruction) is dropped. Read only: nothing here proposes or changes anything.
  async function pqcStatus() {
    let get = deps.pqcSummary;
    if (!get && deps.config && deps.config.onboard && deps.config.onboard.discovery && deps.config.onboard.discovery.secret_file) { const dcl = require('../onboard/discovery-client').createDiscoveryClient({ config: deps.config, log: L }); get = () => dcl.pqcSummary(); }
    if (!get) return { available: false, note: 'IT Asset Management is not linked to this SIEM (onboard.discovery) - post-quantum readiness cannot be read from here; open pqc-readiness.html' };
    let v; try { v = await get(); } catch (e) { return { available: false, note: e.status === 404 ? 'Post-Quantum Readiness is not installed on IT Asset Management yet (run the platform update)' : 'Post-Quantum Readiness did not answer (' + String(e.message || 'error').slice(0, 80) + ')' }; }
    if (!v || typeof v !== 'object') return { available: false, note: 'Post-Quantum Readiness gave no answer' };
    const n = (x) => (typeof x === 'number' && Number.isFinite(x) ? x : null), at = (x) => (/^\d{4}-\d{2}-\d{2}T[\d:.]+Z$/.test(String(x || '')) ? x : null);
    const PH = ['Inventory', 'Prioritise', 'Crypto-agility', 'Hybrid deployment', 'PQC certificates and PKI'], A = v.assets || {}, P = v.pct || null, T = v.tls || null, R = v.roadmap || null, N = v.network || {};
    const hk = {}; if (N.ssh && N.ssh.by_host_key && typeof N.ssh.by_host_key === 'object') for (const [k, c] of Object.entries(N.ssh.by_host_key)) if (/^[a-z0-9@.-]{2,40}$/.test(k) && n(c) != null) hk[k] = c;
    return { available: true, read: v.read === true, at: at(v.at),
      assets: { read: n(A.read), not_read: n(A.not_read), managed: n(A.managed) },
      pct: P ? { vulnerable: n(P.vulnerable), hybrid: n(P.hybrid), pq: n(P.pq), not_read: n(P.not_read) } : null,
      high_priority_vulnerable: n(v.high_priority_vulnerable), long_lifetime_vulnerable: n(v.long_lifetime_vulnerable),
      tls: T ? { endpoints: n(T.endpoints), graded: n(T.graded), not_graded: n(T.not_graded), F: n(T.F), C: n(T.C), B: n(T.B), A: n(T.A), legacy_tls_1_0_1_1: n(T.legacy_tls), hybrid_pq: n(T.hybrid_pq) } : null,
      ipsec: N.ipsec ? { tunnels: n(N.ipsec.tunnels), read: n(N.ipsec.read), classical_only_dh: n(N.ipsec.classical_only), hybrid_ml_kem: n(N.ipsec.hybrid) } : null,
      ssh: N.ssh ? { services: n(N.ssh.services), read: n(N.ssh.read), by_host_key: Object.keys(hk).length ? hk : null, hybrid_kex: n(N.ssh.hybrid_kex), kex_not_read: n(N.ssh.kex_not_read) } : null,
      roadmap: R ? { phase: n(R.phase), name: PH.includes(R.name) ? R.name : null, progress_pct: n(R.progress), of: n(R.of) } : null,
      sources_not_read: n(v.sources_not_read),
      note: 'Counts only - the assets, hosts and certificates are on Post-Quantum Readiness (pqc-readiness.html) and Certificates -> TLS checks. "Not read" is not safe. Post-quantum not deployed yet is expected today; an F grade and high-priority vulnerable assets come first. A TLS fix is a four-eyes plan on Certificates -> TLS checks; nothing is changed from the SOC. Do not state which vendor version supports PQC - say to check the vendor release notes.' };
  }

  // ---- ISP load (netops/isp-load.js, in-process: deps.ispLoad). A FIXED projection: numbers, states and flags from fixed lists, the link id /
  // FortiGate / interface / ISP display name / application names (charset-checked and clipped) and the finding titles - never a user name or a
  // per-user figure, even for an operator (PDPL; the people are on isp-load.html for operators, audited). Read only: nothing is proposed or changed.
  async function ispLoadStatus(i) {
    const X = deps.ispLoad;
    if (!X || typeof X.summary !== 'function' || typeof X.view !== 'function') return { configured: false, note: 'ISP Load is not running on this SIEM (it needs the FortiGate SD-WAN modules) - open isp-load.html after the platform update' };
    let link = null; if (i && i.link) { try { link = X.parseLink(i.link); } catch (e) { return { configured: false, note: 'link must be <FortiGate>/<interface>, for example FGT-HQ/wan1' }; } }
    let sm, v; try { sm = await X.summary(); v = await X.view(24); } catch (e) { return { configured: false, note: 'ISP Load did not answer (' + String(e.message || 'error').slice(0, 80) + ')' }; }
    if (!sm || !v) return { configured: false, note: 'ISP Load gave no answer' };
    const n = (x) => (typeof x === 'number' && Number.isFinite(x) ? x : null), at = (x) => (/^\d{4}-\d{2}-\d{2}T[\d:.]+Z$/.test(String(x || '')) ? x : null);
    const one = (x, L0) => (L0.includes(x) ? x : null), txt = (x, max) => { const t = String(x == null ? '' : x).replace(/[^A-Za-z0-9 ._()&+:/-]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max); return t || null; };
    const STATES = ['up', 'down', 'disabled', 'unknown'], FLAGS = ['saturated', 'out-of-sla', 'down', 'failover-seen', 'imbalance', 'no-data'], KINDS = ['down', 'saturated', 'sla', 'forecast', 'failover', 'imbalance', 'unusual-hour', 'app-mix'];
    const st = (o) => (o ? { current: n(o.current), avg: n(o.avg), peak: n(o.peak), p95: n(o.p95) } : null), K = sm.kpis || {};
    if (!sm.configured) return { configured: false, note: 'No ISP link read yet', connect: (sm.connect || []).map((c) => txt(c.text, 300)).filter(Boolean).slice(0, 6) };
    const L = (v.links || []).filter((x) => !link || x.id === link.id);
    if (link && !L.length) return { configured: true, note: 'no ISP link ' + link.id + ' on this SIEM - ask without a link to list them' };
    return { configured: true, at: at(sm.at), window_h: 24,
      kpis: { fortigates: n(K.fortigates), links: n(K.links), up: n(K.up), down: n(K.down), unknown: n(K.unknown), out_of_sla: n(K.out_of_sla), saturated: n(K.saturated), imbalanced: n(K.imbalanced), failover_seen: n(K.failover_seen), forecasts: n(K.forecasts), judged: n(K.judged), users_online: n(K.users_online),
        busiest: K.busiest ? { link: txt(K.busiest.id, 100), isp_name: txt(K.busiest.name, 64), pct: n(K.busiest.pct), of: one(K.busiest.of, ['contract', 'port']) } : null },
      thresholds: { busy_pct: n(sm.busy_pct), forecast_days: n(sm.forecast_days) },
      links: L.slice(0, 40).map((x) => ({ link: txt(x.id, 100), fortigate: txt(x.fortigate, 64), interface: txt(x.interface, 35), isp_name: txt(x.isp_name, 64), state: one(x.state, STATES),
        basis: one(x.basis, ['poll', 'logs']), util_of: one(x.util_of, ['contract', 'port']), util_in_pct: st(x.util && x.util.in), util_out_pct: st(x.util && x.util.out), mbps_in: st(x.mbps && x.mbps.in), mbps_out: st(x.mbps && x.mbps.out),
        contract: x.contract ? { down_mbps: n(x.contract.down_mbps), up_mbps: n(x.contract.up_mbps) } : null,
        sla: x.sla ? { latency_ms: n(x.sla.latency_ms), jitter_ms: n(x.sla.jitter_ms), loss_pct: n(x.sla.loss_pct), out_of_sla: x.sla.out_of_sla === true, read: x.sla.read === true } : null,
        share_pct: n(x.share_pct), bytes: n(x.bytes), sessions: n(x.sessions), user_count: n(x.users),
        top_apps: (x.top_apps || []).slice(0, 5).map((a) => ({ app: txt(a.app, 80), bytes: n(a.bytes), share_pct: n(a.share_pct) })),
        flags: (x.flags || []).filter((f) => FLAGS.includes(f)),
        forecast: x.forecast ? { cross_in_days: n(x.forecast.cross_in_days), at: /^\d{4}-\d{2}-\d{2}$/.test(String(x.forecast.at || '')) ? x.forecast.at : null, text: txt(x.forecast.text, 200) } : null })),
      findings: (v.findings || []).filter((f) => KINDS.includes(f.kind) && (!link || f.link === link.id)).slice(0, 12).map((f) => ({ kind: f.kind, severity: one(f.severity, ['low', 'medium', 'high']), link: txt(f.link, 100), title: txt(f.title, 240) })),
      note: 'Counts only - the people per link are on ISP Load & SD-WAN Usage (isp-load.html) for operators, every named view audited, and are indicators, not proof. Utilisation from traffic logs is approximate (a session is logged when it ends); polling measures it. A steering change is a four-eyes plan on SD-WAN steering (sdwan-steering.html); nothing is changed from the SOC.' };
  }

  // ---- Azure (IT Asset Management's GET /api/itam/azure-cloud/summary, read with the platform's server-to-server client - the same one the
  // other ITAM reads use). A FIXED projection: numbers, states from fixed lists and ISO times; VM names only for operators, each with the
  // count of open SIEM alerts on the same host. Read only: nothing here proposes or changes anything in Azure.
  async function azureStatus(i, ctx) {
    let get = deps.azureSummary;
    if (!get && deps.config && deps.config.onboard && deps.config.onboard.discovery && deps.config.onboard.discovery.secret_file) { const dcl = require('../onboard/discovery-client').createDiscoveryClient({ config: deps.config, log: L }); get = () => dcl.azureSummary(); }
    if (!get) return { connected: false, note: 'IT Asset Management is not linked to this SIEM (onboard.discovery) - Azure cannot be read from here; open azure-cloud.html' };
    let v; try { v = await get(); } catch (e) { return { connected: false, note: e.status === 404 ? 'Azure Cloud Servers is not installed on IT Asset Management yet (run the platform update)' : 'Azure Cloud Servers did not answer (' + String(e.message || e).slice(0, 80) + ')' }; }
    if (!v || !v.connected) return { connected: false, note: 'Azure is not connected - Connect Azure (azure-cloud.html?connect=1, or Integration Hub → Microsoft Azure)' };
    const n = (x) => (typeof x === 'number' && Number.isFinite(x) ? x : null), at = (x) => (/^\d{4}-\d{2}-\d{2}T[\d:.]+Z$/.test(String(x || '')) ? x : null), one = (x, L0) => (L0.includes(x) ? x : null);
    const pick = (o, keys) => (o && typeof o === 'object' ? Object.fromEntries(keys.map((k) => [k, n(o[k])])) : null);   // null = not read, never 0
    const SECT = ['subs', 'vms', 'nics', 'pips', 'disks', 'nsg', 'backup', 'patches', 'advisor', 'score', 'defender'], CODES = ['open', 'timeout', 'refused', 'dns', 'unreachable', 'tls', 'reset', 'error'];
    const op = (RANK[ctx && ctx.role] || 0) >= (RANK.operator || 2), N = v.network || {};
    const out = { connected: true, read: !!v.read, at: at(v.at), focus: one(i && i.focus, ['exposure', 'risk', 'backup', 'patches']) || 'all',
      vms: pick(v.vms, ['total', 'running', 'stopped', 'deallocated']), risk: pick(v.risk, ['high', 'medium', 'low']), backup: pick(v.backup, ['protected', 'old', 'none', 'failed']),
      patches: pick(v.patches, ['critical', 'security', 'current', 'not_assessed']), defender: pick(v.defender, ['vms_unhealthy', 'findings', 'high']), ports: pick(v.ports, ['vms', 'internet']),
      public_ip_vms: n(N.public_ip_vms), cost: pick(v.cost, ['orphan_disks', 'orphan_ips', 'stopped_billed', 'rightsize']), not_in_register: n(v.not_in_register),
      approvals_waiting: pick(v.approvals_waiting, ['plans', 'power']), subscriptions: pick(v.subscriptions, ['total', 'reader_missing']),
      sections_not_read: (v.errors || []).map((e) => one(e && e.section, SECT)).filter(Boolean),
      egress: N.egress && Array.isArray(N.egress.hosts) ? { at: at(N.egress.at), hosts: N.egress.hosts.map((h) => ({ host: one(h.host, ['login.microsoftonline.com', 'management.azure.com']), code: one(h.code, CODES) })).filter((h) => h.host) } : null,
      power_changes_outside_platform: 'not detectable - the Azure read keeps no history',
      maintain: { ports: 'azure-cloud.html#maintain=ports', backup: 'azure-cloud.html#maintain=backup', patches: 'azure-cloud.html#maintain=patches', defender: 'azure-cloud.html#maintain=defender' } };
    // the exposed VMs: the port and whether it faces the internet for everyone; the VM name and the SIEM alerts on that host for operators
    const all = op ? allAlerts() : [];
    out.open_ports = Array.isArray(N.open_ports) ? N.open_ports.slice(0, 30).map((o) => { const r = { port: n(o.port), label: one(o.label, ['SSH', 'RDP', 'WinRM', 'SMB', 'SQL Server', 'MySQL']), internet: o.internet === true };
      if (op) { const h = String(o.vm || '').slice(0, 64); r.vm = h; r.siem_open_alerts = all.filter((a) => a.status !== 'closed' && String(a.host || '').toLowerCase().split('.')[0] === h.toLowerCase()).length; } return r; }) : null;
    out.note = 'Read only, from Azure Cloud Servers. ' + (op ? '' : 'VM names are shown to operators. ') + 'Changes are four-eyes plans on Azure Cloud Servers (Maintain) - never proposed from the SOC copilot.';
    return out;
  }

  async function ask(b, who) {
    const st = AI.status(); if (!st.enabled) throw httpErr(503, st.reason);
    const role = RANK[who.role] !== undefined ? who.role : 'viewer', user = who.user || 'unknown';
    let conv = b.conversation ? chats.get(b.conversation) : null;
    if (b.conversation && (!conv || conv.user !== user)) throw httpErr(404, 'conversation not found');   // private to its user
    if (!conv) conv = { id: 'CPC-' + crypto.randomBytes(6).toString('hex'), user, created: now(), messages: [], title: String(b.question).slice(0, 80) };
    if (conv.messages.length > 120 || JSON.stringify(conv.messages).length > 500000) throw httpErr(409, 'this conversation is too long - start a new one');
    const ctxLine = b.context && b.context.kind && b.context.kind !== 'none' ? `[context: the analyst is on ${b.context.page || 'a SOC page'} looking at ${b.context.kind} ${b.context.id || ''}]` : `[context: the analyst is on ${(b.context && b.context.page) || 'a SOC page'}]`;
    const tools = TOOLS.filter((t) => allowed(t, role)), offered = new Set(tools.map((t) => t.name));
    const budget = G.sharedBudget({ log: L, limits: () => (deps.config && deps.config.ai_limits) || {} }), qflags = G.injectionSignals(b.question);
    budget.admit(user, 'soc.copilot', b.question.length);
    const messages = conv.messages.concat([{ role: 'user', content: ctxLine + '\n' + b.question }]);
    const steps = [], flags = [...qflags], ctx = { user, role, conversation: conv.id, offered, proposals: [] };
    const client = AI.client(); let usage = { input_tokens: 0, output_tokens: 0, cache_read_input_tokens: 0 }, answer = null;
    try {
      for (let i = 0; i < MAX_STEPS; i++) {
        const resp = await client.messages.create({ model: AI.model(), max_tokens: 8000, thinking: { type: 'adaptive' }, output_config: { effort: AI.effort() },
          system: SYSTEM + '\n\n' + G.UNTRUSTED_RULE, tools: tools.map((t) => ({ name: t.name, description: t.description, input_schema: t.input_schema })), messages, cache_control: { type: 'ephemeral' } });
        for (const k of Object.keys(usage)) usage[k] += (resp.usage && resp.usage[k]) || 0;
        messages.push({ role: 'assistant', content: resp.content });
        if (resp.stop_reason === 'refusal') { answer = 'The Copilot declined this request. Rephrase it as a security operations question.'; break; }
        if (resp.stop_reason === 'pause_turn') continue;
        const uses = resp.content.filter((x) => x.type === 'tool_use');
        if (resp.stop_reason !== 'tool_use' || !uses.length) { answer = resp.content.filter((x) => x.type === 'text').map((x) => x.text).join('\n').trim(); break; }
        const results = [];
        for (const u of uses) results.push(await exec(u, ctx, steps, flags));
        messages.push({ role: 'user', content: results });
      }
    } finally { budget.record(user, 'soc.copilot', usage, [...new Set(flags)]); }
    if (answer === null) answer = 'Stopped after ' + MAX_STEPS + ' steps. The evidence gathered so far is in the steps; ask a narrower follow-up.';
    conv.messages = messages; conv.updated = now(); chats.put(conv);
    L.info('soc copilot', { user, role, steps: steps.length, proposals: ctx.proposals.length, in: usage.input_tokens, out: usage.output_tokens });
    return { answer, conversation: conv.id, steps, proposals: ctx.proposals, usage, injection_signals: [...new Set(flags)], model: AI.model() };
  }
  function conversations(who) { return chats.all((c) => c.user === who.user).sort((a, b) => (b.updated || 0) - (a.updated || 0)).slice(0, 30).map((c) => ({ id: c.id, title: c.title, updated: c.updated })); }
  function conversation(id, who) {
    const c = chats.get(id); if (!c || c.user !== who.user) throw httpErr(404, 'conversation not found');
    // what the analyst saw: their questions and the copilot's answers (tool traffic stays out)
    const turns = [];
    for (const m of c.messages) {
      if (m.role === 'user' && typeof m.content === 'string') turns.push({ role: 'analyst', text: m.content.replace(/^\[context:[^\]]*\]\n/, '') });
      else if (m.role === 'assistant') { const t = (m.content || []).filter((x) => x.type === 'text').map((x) => x.text).join('\n').trim(); if (t) turns.push({ role: 'copilot', text: t }); }
    }
    return { id: c.id, title: c.title, turns, proposals: props.all((p) => p.conversation === c.id).sort((a, b) => a.at - b.at) };
  }

  // the READ tools for another guarded AI feature (the AI Security Swarm, swarm/tools.js) - one implementation, not a copy. A
  // propose_* tool is never offered; the role is checked again and the input schema-checked here, whatever the caller did before.
  const READ_TOOLS = TOOLS.filter((t) => !t.propose);
  async function readTool(name, input, who) {
    const def = READ_TOOLS.find((t) => t.name === name), w = who || {};
    if (!def) throw httpErr(404, 'no read tool ' + String(name).slice(0, 60));
    if (!allowed(def, w.role)) throw httpErr(403, name + ' is not available to the ' + (w.role || 'viewer') + ' role');
    const err = check(def.input_schema, input || {}); if (err) throw httpErr(400, 'invalid input: ' + err);
    return run(name, input || {}, { user: w.user, role: w.role, proposals: [] });
  }

  return { ask, decide, proposals, conversations, conversation, status: () => AI.status(), readTool, READ_TOOLS, TOOLS, PAGES, KINDS };
}

module.exports = { createCopilot, PAGES, KINDS, PROPOSE };
