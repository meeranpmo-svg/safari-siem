// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * The AI Security Swarm's specialist agents (swarm.js dispatches them, correlator.js merges what they find).
 *
 * Each specialist has a short system prompt of its own and a FIXED, minimal, READ-ONLY tool subset (tools.js). The subset is code:
 * a specialist is never offered another specialist's tool, a call to one is refused by the shared loop (ai-loop.js) and again by
 * tools.js, and the asker's role filters the subset further before the model sees it. No specialist has a tool that changes
 * anything; each one ends by calling submit_finding (a schema-checked, structured finding - FINDING_SCHEMA below).
 *
 * Planning hints (swarm.js plan()): the rule families, ATT&CK tactics, entity kinds and question words that make a specialist
 * worth sending. They are deterministic rules, written down here so the plan can say why each specialist was sent.
 */
const ZYB_ORG = require('../../util/brand');

const TACTICS = ['reconnaissance', 'resource-development', 'initial-access', 'execution', 'persistence', 'privilege-escalation', 'defense-evasion', 'stealth', 'defense-impairment',
  'credential-access', 'discovery', 'lateral-movement', 'collection', 'command-and-control', 'exfiltration', 'impact'];
const ENTITY_TYPES = ['user', 'host', 'ip', 'mailbox', 'vm', 'domain', 'hash'];
const RECORD = '^[a-z]{2,10}#[0-9]{1,3}$';   // a tool result record id: <specialist>#<n> (tools.js numbers them per run)

const COMMON = `You are one specialist in ${ZYB_ORG.name}'s AI Security Swarm: several specialists investigate the same trigger in parallel and a correlator merges what you find into one case draft for a person.
- You can only READ, with the tools you are given. You cannot contain, block, disable, approve or change anything, and you never see the other specialists' work.
- Every tool result arrives as {"record": "<id>", "data": ...}. Each claim you make must cite the record id it came from (and, when it is about a specific user / host / IP / mailbox / VM, that value exactly as the record has it). A claim with no record, or a value the record does not contain, is shown to the analyst as UNVERIFIED.
- Base every statement on tool results. Never invent users, hosts, IPs, counts or times. A data source that is not connected is a gap - list it under missing, never treat it as "nothing found".
- User behaviour is an indicator, never proof (Saudi PDPL). Do not judge people.
- Stay inside your domain; finish within a few tool calls and then call submit_finding exactly once.`;

const SPECIALISTS = [
  { id: 'identity', name: 'Identity', icon: 'user-shield', colour: '#7c4dff',
    prompt: 'Your domain: identity - Entra ID / Active Directory sign-ins, risky users, MFA registration and admins without MFA, privileged groups and changes to them, Conditional Access, impossible travel and behaviour anomalies (UEBA). Look at the accounts in the trigger first.',
    tools: ['get_alert', 'related_alerts', 'identity_posture', 'privileged_ad_changes', 'entity_profile'],
    families: ['AUTH', 'M365', 'IAM', 'CRED', 'LNX', 'UEBA', 'AD', 'EXO', 'SCH'], tactics: ['initial-access', 'credential-access', 'privilege-escalation', 'persistence', 'lateral-movement'], entities: ['user'],
    words: /sign.?in|login|logon|mfa|password|account|user|privileg|admin|entra|azure ad|active directory|\bad\b|impossible travel|ueba|behaviou?r/i,
    hunt: 'Dormant or privileged accounts signing in again, admins without MFA, risky users rated high, new members of privileged groups, bursts of failed MFA.' },
  { id: 'endpoint', name: 'Endpoint', icon: 'device-laptop', colour: '#e5484d',
    prompt: 'Your domain: endpoints - CrowdStrike Falcon host state (sensor online, reduced functionality, contained), open detections by severity and whether they were prevented, sensor coverage. Check the hosts in the trigger by name.',
    tools: ['get_alert', 'related_alerts', 'falcon_status', 'falcon_hosts', 'xdr_incident'],
    families: ['EXEC', 'EDR', 'RAN', 'SYS', 'CRED', 'WIN', 'FGT'], tactics: ['execution', 'persistence', 'defense-evasion', 'stealth', 'defense-impairment', 'credential-access', 'lateral-movement', 'impact'], entities: ['host'],
    words: /host|endpoint|laptop|pc\b|server|malware|ransom|falcon|crowdstrike|edr|virus|process|contain/i,
    hunt: 'Hosts in reduced functionality mode or contained, critical detections not prevented, servers without a sensor.' },
  { id: 'network', name: 'Network', icon: 'network', colour: '#2f7fd0',
    prompt: 'Your domain: the network - FortiGate health and HA, traffic and browsing by application and category (counts), NDR detections (beaconing, exfiltration, lateral movement, new countries), rogue wireless radios, DNS. Look for the IPs and hosts in the trigger.',
    tools: ['get_alert', 'related_alerts', 'fortigate_status', 'ndr_detections', 'browsing_traffic', 'wireless_status'],
    families: ['FGT', 'NET', 'DNS', 'WEB', 'EXFIL', 'INTEL', 'NDR', 'FW'], tactics: ['command-and-control', 'exfiltration', 'lateral-movement', 'reconnaissance', 'discovery'], entities: ['ip', 'host', 'domain'],
    words: /network|firewall|fortigate|traffic|beacon|exfil|dns|browsing|vpn|wifi|wireless|rogue|port|lateral|ndr/i,
    hunt: 'Beaconing or exfiltration flagged by NDR, traffic to new countries, rogue radios, risky web categories allowed, firewalls not healthy.' },
  { id: 'email', name: 'Email', icon: 'mail', colour: '#f59f00',
    prompt: 'Your domain: email - Microsoft 365 mail flow, mailbox audit (forwarding, inbox rules, delegation, non-owner access, audit switched off, purges), the integrity of the email-signature transport rules (a ZYB-SIG- rule changed outside the platform or a rule that copies / redirects mail is a security signal), phishing.',
    tools: ['get_alert', 'related_alerts', 'mailbox_security', 'email_signature_status'],
    families: ['EXO', 'M365', 'MAIL', 'PHISH'], tactics: ['initial-access', 'collection', 'exfiltration', 'persistence'], entities: ['mailbox'],
    words: /mail|mailbox|forward|inbox rule|phish|exchange|outlook|transport rule|signature|delegat/i,
    hunt: 'New external forwarding or inbox rules, non-owner mailbox access, mailbox audit switched off, transport rules that drifted or redirect mail.' },
  { id: 'cloud', name: 'Cloud', icon: 'cloud', colour: '#26a69a',
    prompt: 'Your domain: Azure - virtual machines exposed to the internet (management ports open in an NSG), Defender for Cloud high-severity findings, VMs without backup, critical patches waiting. Say "not read" for a section Azure did not let the platform read - never 0.',
    tools: ['azure_status', 'related_alerts'],
    families: ['AZ', 'AZURE', 'CLOUD'], tactics: ['initial-access', 'impact', 'exfiltration'], entities: ['vm'],
    words: /azure|cloud|vm\b|virtual machine|nsg|defender|subscription|public ip/i,
    hunt: 'Management ports (RDP / SSH / WinRM) open to the internet, Defender high-severity findings, VMs without backup.' },
  { id: 'data', name: 'Data', icon: 'database', colour: '#56d364',
    prompt: 'Your domain: data protection - DLP findings by channel (outbound email, sharing, web uploads, USB, printing, files at rest) and Microsoft 365 backup ransomware-like change flags. Counts only: a finding is an indicator for a person to review.',
    tools: ['dlp_status', 'm365_backup_status', 'related_alerts'],
    families: ['DLP', 'EXFIL', 'RAN', 'BACKUP'], tactics: ['exfiltration', 'collection', 'impact'], entities: ['user', 'mailbox'],
    words: /dlp|data|leak|exfil|upload|usb|print|backup|ransom|sharing|onedrive|sharepoint|sensitive/i,
    hunt: 'Ransomware-like change patterns in Microsoft 365 backup runs, high DLP findings, channels that stopped reading.' },
  { id: 'exposure', name: 'Exposure', icon: 'bug', colour: '#b39bff',
    prompt: 'Your domain: exposure - vulnerabilities (critical / high, the posture index), patch state (behind, overdue) and end-of-life software on the hosts in the trigger. An exposed, unpatched host raises the risk of the trigger.',
    tools: ['vulnerability_posture', 'patch_posture', 'get_alert'],
    families: ['VULN', 'WEB', 'SYS'], tactics: ['initial-access', 'execution', 'privilege-escalation'], entities: ['host', 'vm'],
    words: /vuln|cve|patch|eol|end of life|exposure|outdated|update|unpatched/i,
    hunt: 'Critical vulnerabilities open, assets far behind on patches or out of support.' },
  { id: 'intel', name: 'Threat intel', icon: 'radar', colour: '#ff6b9a',
    prompt: 'Your domain: threat intelligence - which external IPs, domains and hashes in the trigger are on a threat list, indicators sighted in alerts in the last 30 days, and the correlated XDR incident.',
    tools: ['get_alert', 'intel_lookup', 'intel_sightings', 'xdr_incident'],
    families: ['INTEL', 'FGT', 'DNS', 'WEB'], tactics: ['command-and-control', 'initial-access', 'reconnaissance'], entities: ['ip', 'domain', 'hash'],
    words: /intel|ioc|indicator|threat list|reputation|malicious ip|hash|domain|c2|command and control/i,
    hunt: 'Indicators from threat lists sighted in the last 30 days and which are still open.' },
];
const IDS = SPECIALISTS.map((s) => s.id);
const byId = (id) => SPECIALISTS.find((s) => s.id === id) || null;

const S = (o) => Object.assign({ type: 'object', additionalProperties: false }, o);
// the structured finding each specialist submits (checked by util/ai-schema.js before it is accepted; tools.js marks citations)
const FINDING_SCHEMA = S({ properties: {
  summary: { type: 'string', maxLength: 1000 },
  confidence: { type: 'string', enum: ['high', 'medium', 'low'] },
  claims: { type: 'array', maxItems: 12, items: S({ properties: { text: { type: 'string', maxLength: 400 }, record: { type: 'string', maxLength: 16 }, value: { type: 'string', maxLength: 200 },
    at: { type: 'string', maxLength: 30, pattern: '^\\d{4}-\\d{2}-\\d{2}(T\\d{2}:\\d{2}(:\\d{2}(\\.\\d{1,3})?)?Z?)?$' } }, required: ['text'] }) },
  entities: { type: 'array', maxItems: 20, items: S({ properties: { type: { type: 'string', enum: ENTITY_TYPES }, value: { type: 'string', maxLength: 200 } }, required: ['type', 'value'] }) },
  techniques: { type: 'array', maxItems: 8, items: { type: 'string', maxLength: 12, pattern: '^T\\d{4}(\\.\\d{3})?$' } },
  tactics: { type: 'array', maxItems: 6, items: { type: 'string', enum: TACTICS } },
  missing: { type: 'array', maxItems: 6, items: { type: 'string', maxLength: 200 } },
}, required: ['summary', 'confidence', 'claims'] });
const SUBMIT = { name: 'submit_finding', description: 'Submit your structured finding. Call exactly once, last.', input_schema: FINDING_SCHEMA };

function systemFor(sp, mode) {
  return COMMON + '\n\n' + sp.prompt + (mode === 'hunt' ? '\n\nThis is the scheduled threat hunt (no single trigger): sweep your domain for - ' + sp.hunt + ' Report at most three leads as claims, most serious first; "nothing found" is a valid finding when the data was read.' : '');
}

module.exports = { SPECIALISTS, IDS, byId, TACTICS, ENTITY_TYPES, RECORD, FINDING_SCHEMA, SUBMIT, systemFor, COMMON };
