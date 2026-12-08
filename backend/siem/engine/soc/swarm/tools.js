// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * The AI Security Swarm's READ-ONLY tools (specialists.js gives each specialist a fixed subset of them).
 *
 *   createSwarmTools(deps) → { defs(names, role) → [tool for the model], run(name, input, who) → result, signal(name, input, result) → {…} }
 *
 * One implementation, not a copy: the tools the SOC Copilot already has (alerts, UEBA, intel, XDR, FortiGate, browsing, wireless, DLP,
 * Microsoft 365 backup, Azure, email signatures) run through copilot.readTool, which re-checks the role and the input schema. The
 * few the copilot does not have read what the platform already computes: Email & AD Command's identity and mailbox-audit sections
 * (soc/email-ad.js - names only for operators, as there), AD changes to privileged objects (soc/adchanges.js), NDR (soc/ndr.js), and
 * through the existing SIEM -> IT Asset Management client (onboard/discovery-client.js) CrowdStrike Falcon, the vulnerability
 * dashboard and the patch hub. Nothing here writes anything.
 *
 * What the code (not the prompt) holds: a tool outside the specialist's subset, or above the asker's role, is refused (also here,
 * whatever the loop did); every input is schema-checked by the loop AND again here; the risk signals (signal()) are read by code from
 * the tool result - the model cannot raise or lower them.
 */
const SCH = require('../../util/ai-schema');

const RANK = { viewer: 0, analyst: 1, operator: 2, admin: 3 };
const S = (o) => Object.assign({ type: 'object', additionalProperties: false }, o);
const HOST = { type: 'string', maxLength: 120, pattern: '^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$' };
const COPILOT = ['get_alert', 'related_alerts', 'entity_profile', 'intel_lookup', 'intel_sightings', 'xdr_incident', 'fortigate_status', 'browsing_traffic', 'wireless_status', 'dlp_status', 'm365_backup_status', 'azure_status', 'email_signature_status'];
const OWN = [
  { name: 'identity_posture', description: 'Identity as Email & AD Command reads it (read only): Active Directory accounts (enabled, dormant, never logged on, password never expires), privileged groups and their size, dormant privileged accounts; Entra ID MFA registration, admins without MFA, risky users by level, Conditional Access. Counts for every role; account names only for operators.', input_schema: S({ properties: {} }) },
  { name: 'privileged_ad_changes', description: 'Changes to privileged Active Directory objects (groups such as Domain Admins, admin accounts, ACLs, GPOs) in the last N hours (default 168): what changed, on which object, when, by whom.', role: 'analyst', input_schema: S({ properties: { hours: { type: 'integer', minimum: 1, maximum: 720 } } }) },
  { name: 'mailbox_security', description: 'Microsoft 365 mailbox audit for 30 days (read only): findings by kind (non-owner access, access volume, permission, forwarding, inbox rule, audit off, purge, eDiscovery) and severity, plus the inbox rules that forward outside. Counts for every role; actor and mailbox names only for operators.', input_schema: S({ properties: {} }) },
  { name: 'ndr_detections', description: 'Network Detection & Response over the firewalls\' traffic logs (read only): beaconing, exfiltration, lateral movement and new-country detections with the host, destination and why; optional host (an internal IP or host name) narrows the list.', role: 'analyst', input_schema: S({ properties: { host: { type: 'string', maxLength: 120, pattern: '^[A-Za-z0-9][A-Za-z0-9._:-]{0,119}$' } } }) },
  { name: 'falcon_status', description: 'CrowdStrike Falcon as IT Asset Management last read it (read only, counts): hosts with the sensor, online, contained, reduced functionality, stale, outdated, open detections by severity and how many were not prevented, coverage of the asset inventory.', input_schema: S({ properties: {} }) },
  { name: 'falcon_hosts', description: 'The Falcon state of up to 20 named machines (read only): contained, reduced functionality, stale, outdated or protected, with the sensor version and last seen.', role: 'analyst', input_schema: S({ properties: { hosts: { type: 'array', minItems: 1, maxItems: 20, items: HOST } }, required: ['hosts'] }) },
  { name: 'vulnerability_posture', description: 'The vulnerability dashboard (read only): the posture index and its pillars, open infrastructure findings by severity, the fix rate; hosts only for operators.', input_schema: S({ properties: {} }) },
  { name: 'patch_posture', description: 'The patch hub (read only): assets current / behind / overdue / end of life per class, and for operators the patch state of one named host.', input_schema: S({ properties: { host: HOST } }) },
];
SCH.assertSchemas(OWN, 'swarm tools');

const n = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const clip = (v, k) => String(v == null ? '' : v).slice(0, k);
const low = (v) => String(v || '').trim().toLowerCase();
const isOp = (who) => (RANK[(who && who.role) || 'viewer'] || 0) >= RANK.operator;
const err = (code, msg) => Object.assign(new Error(msg), { code, status: code });

function createSwarmTools(deps = {}) {
  const L = deps.log || { info() {}, warn() {} };
  const copilot = () => deps.copilot || null;
  let dcl = null;
  function itam() {
    if (deps.swarmItam) return deps.swarmItam;
    if (deps.discoveryClient && typeof deps.discoveryClient.falconSummary === 'function') return deps.discoveryClient;
    const d = deps.config && deps.config.onboard && deps.config.onboard.discovery;
    if (!dcl && d && d.secret_file) dcl = require('../../onboard/discovery-client').createDiscoveryClient({ config: deps.config, log: L });
    return dcl;
  }
  // the model-facing definition of every tool (the copilot's own descriptions and schemas for the shared ones)
  function catalogue() {
    const C = copilot(), out = new Map();
    if (C && Array.isArray(C.READ_TOOLS)) for (const t of C.READ_TOOLS) if (COPILOT.includes(t.name)) out.set(t.name, { name: t.name, description: t.description, input_schema: t.input_schema, role: t.role || null, via: 'copilot' });
    for (const t of OWN) out.set(t.name, { name: t.name, description: t.description, input_schema: t.input_schema, role: t.role || null, via: 'swarm' });
    return out;
  }
  // the tools of a subset that exist on this SIEM (Microsoft 365 backup is brand-gated in the copilot), with their minimum role
  function defs(names) { const cat = catalogue(); return (names || []).map((x) => cat.get(x)).filter(Boolean); }

  async function itamCall(fn, ...a) {
    const c = itam(); if (!c || typeof c[fn] !== 'function') return { available: false, note: 'IT Asset Management is not linked to this SIEM (onboard.discovery) - this cannot be read from here' };
    try { return { available: true, v: await c[fn](...a) }; } catch (e) { return { available: false, note: e.status === 404 ? 'not installed on IT Asset Management yet - run the platform update' : 'IT Asset Management did not answer (' + clip(e.message || e, 120) + ')' }; }
  }

  async function own(name, i, who) {
    if (name === 'identity_posture' || name === 'mailbox_security') {
      const X = deps.emailAdInstance; if (!X || typeof X.view !== 'function') return { available: false, note: 'Email & AD Command is not on this SIEM - connect Active Directory and Microsoft 365 (Integration Hub)' };
      const v = await X.view(who.role || 'viewer');
      if (name === 'identity_posture') {
        const id = v.identity || {}, ad = id.ad || {}, en = id.entra || {};
        return { named: !!v.named, ad: ad.state === 'ok' ? { synced: ad.synced || null, counts: ad.counts, privileged_groups: (ad.privileged_groups || []).slice(0, 10), flagged_privileged: ad.names ? ad.names.privileged_flagged : undefined } : { state: 'not read', why: ad.why || 'Active Directory is not read' },
          entra: en.state === 'ok' ? { updated: en.updated || null, mfa: en.mfa, risky: en.risky, conditional_access: en.ca ? { enabled: en.ca.enabled, report_only: en.ca.report_only, baseline_missing: en.ca.baseline_missing } : null, admins_no_mfa: en.names ? en.names.admins_no_mfa : undefined, risky_high: en.names ? en.names.risky : undefined } : { state: 'not read', why: en.why || 'Entra ID is not read (Microsoft Graph)' } };
      }
      const ms = v.mailbox_security || {}, au = ms.audit || {}, fw = (v.email || {}).forwarding || {};
      return { named: !!v.named, audit: au.state === 'ok' ? { days: 30, total: au.total, by_kind: au.by_kind, by_severity: au.by_severity, findings: au.names ? au.names.findings : undefined } : { state: 'not read', why: au.why || 'the unified audit log is not collected' },
        forwarding: fw.state === 'ok' ? { inbox_rules_forwarding: fw.inbox_rules, risky_rules: fw.risky_rules, rules_scanned: fw.rules_scanned } : { state: 'not read', why: fw.why || 'mailbox rules are not read' } };
    }
    if (name === 'privileged_ad_changes') {
      const X = deps.adChanges; if (!X || typeof X.changes !== 'function') return { available: false, note: 'AD change auditing is not on this SIEM - forward the domain controllers\' security logs' };
      const r = await X.changes({ hours: i.hours || 168, privileged: '1', limit: 50 });
      return { available: r.available !== false, hours: i.hours || 168, counts: r.counts || {}, total: r.total || 0, items: (r.items || []).slice(0, 25).map((x) => ({ at: x.at || null, kind: x.kind, op: x.op, object: clip(x.object_name || x.object_dn, 200), attribute: clip(x.attribute, 80), who: clip(x.who, 120), severity: x.severity, summary: clip(x.summary, 300) })), note: r.note || undefined };
    }
    if (name === 'ndr_detections') {
      const X = deps.ndrApi; if (!X || typeof X.view !== 'function') return { available: false, note: 'NDR is not on this SIEM - send the FortiGate traffic logs' };
      const v = X.view(); if (!v.ran) return { available: true, ran: false, note: v.note };
      let D = v.detections || []; if (i.host) { const h = low(i.host); D = D.filter((d) => low(d.host) === h || low(d.host_name) === h); }
      return { available: true, ran: true, at: v.at || null, total: D.length, detections: D.slice(0, 20).map((d) => ({ kind: d.kind, host: clip(d.host, 120), host_name: clip(d.host_name, 120) || undefined, dst: clip(d.dst || d.country, 120), score: n(d.score), why: clip(d.why || d.reason, 300) })), hosts_at_risk: (v.hosts || []).slice(0, 10).map((h) => ({ host: clip(h.host, 120), risk: n(h.risk) })) };
    }
    if (name === 'falcon_status') {
      const r = await itamCall('falconSummary', { user: who.user, role: who.role }); if (!r.available) return r;
      const v = r.v || {}; if (!v.connected) return { connected: false, note: 'CrowdStrike Falcon is not connected - CrowdStrike Falcon EDR page (a read-only API client)' };
      return { connected: true, at: v.at || null, error: v.error || null, kpis: v.kpis || {}, coverage: v.coverage || null };
    }
    if (name === 'falcon_hosts') {
      const r = await itamCall('falconPresence', i.hosts.map((h) => ({ name: h })), { user: who.user, role: who.role }); if (!r.available) return r;
      const v = r.v || {};
      return { connected: !!v.connected, at: v.at || null, machines: (v.machines || []).map((m, k) => ({ asked: i.hosts[k], state: m.state, why: clip(m.why, 200), hostname: clip(m.hostname, 120) || undefined, agent_version: m.agent_version || undefined, last_seen: m.last_seen || undefined, prevention: m.prevention || undefined })) };
    }
    if (name === 'vulnerability_posture') {
      const r = await itamCall('vulnPosture', { user: who.user, role: who.role }); if (!r.available) return r;
      const v = r.v || {}, inf = v.infra || null;
      return { index: n(v.index), index_why: clip(v.index_why, 300), pillars: Object.values(v.pillars || {}).slice(0, 10).map((p) => ({ name: clip(p.label || p.name || p.key, 60), score: n(p.score), available: !!p.available })),
        infrastructure: inf ? { counts: inf.counts || {}, fix_rate_per_day: n(inf.fix_rate_per_day), top: isOp(who) ? (inf.top || []).slice(0, 10) : undefined } : { state: 'not read', why: 'no infrastructure findings source - scan the server and network ranges (Vulnerability Management)' } };
    }
    if (name === 'patch_posture') {
      const r = await itamCall('patching', { user: who.user, role: who.role }); if (!r.available) return r;
      const v = r.v || {};
      const out = { at: v.at || null, summary: v.summary || {}, classes: (v.classes || []).map((c) => ({ class: c.class, total: c.total, current: c.current, behind: c.behind, overdue: c.overdue, eol: c.eol, not_measured: c.not_measured })) };
      if (i.host) {
        if (!isOp(who)) out.host_note = 'the patch state of a named host is shown to operators';
        else { const h = low(i.host); out.host = (v.items || []).filter((x) => low(x.name) === h || low(x.name).split('.')[0] === h || low(x.ip) === h).slice(0, 5).map((x) => ({ name: clip(x.name, 120), class: x.class, status: x.status, version: clip(x.version, 60), days_behind: n(x.days_behind), priority: n(x.priority) })); }
      }
      return out;
    }
    throw err(404, 'unknown tool ' + name);
  }

  /* run(name, input, who, allowedNames) - re-checks everything: the tool is in the specialist's subset, the asker's role holds it, the
   * input fits its schema - then runs it. */
  async function run(name, input, who, allowedNames) {
    const w = who || {};
    if (allowedNames && !allowedNames.includes(name)) throw err(403, name + ' is not one of this specialist\'s tools');
    const def = catalogue().get(name); if (!def) throw err(404, 'unknown tool ' + name);
    if (def.role && (RANK[w.role] || 0) < RANK[def.role]) throw err(403, name + ' is not available to the ' + (w.role || 'viewer') + ' role');
    const e = SCH.checkInput(def.input_schema, input || {}); if (e) throw err(400, 'invalid input: ' + e);
    if (def.via === 'copilot') return copilot().readTool(name, input || {}, { user: w.user, role: w.role });
    return own(name, input || {}, w);
  }

  /* the risk signals in a tool result, read by code (risk fusion in ml.js names each point) - never from the model's text */
  function signal(name, input, r) {
    if (!r || typeof r !== 'object') return null;
    if (name === 'entity_profile' && r.risk) return { ueba: [{ entity: clip((r.entity && r.entity.id) || input.entity, 200), score: n(r.risk.score), tier: clip(r.risk.tier, 20) }] };
    if (name === 'falcon_status' && r.kpis) return { falcon: { critical: n(r.kpis.critical_open) || 0, high: n(r.kpis.high_open) || 0, not_prevented: n(r.kpis.not_prevented) || 0 } };
    if (name === 'falcon_hosts' && Array.isArray(r.machines)) { const bad = r.machines.filter((m) => m.state === 'contained' || m.state === 'rfm' || m.state === 'stale'); return bad.length ? { falcon_hosts: bad.map((m) => ({ host: clip(m.asked, 120), state: m.state })) } : null; }
    if (name === 'dlp_status' && r.kpis) return { dlp: { high: n(r.kpis.high) || 0, open: n(r.kpis.open) || 0 } };
    if (name === 'm365_backup_status' && r.anomalies) return { backup: { open: n(r.anomalies.open) || 0, worst: clip(r.anomalies.worst, 20) || null } };
    if (name === 'vulnerability_posture' && r.infrastructure && r.infrastructure.counts) return { exposure: { critical: n(r.infrastructure.counts.critical) || 0, high: n(r.infrastructure.counts.high) || 0 } };
    if (name === 'patch_posture' && Array.isArray(r.host)) { const bad = r.host.filter((x) => x.status === 'overdue' || x.status === 'eol'); return bad.length ? { patch: bad.map((x) => ({ host: x.name, status: x.status })) } : null; }
    if (name === 'intel_lookup' && Array.isArray(r.lists) && r.lists.length) return { intel: [{ value: clip(r.value, 200), lists: r.lists.length }] };
    if (name === 'identity_posture' && r.entra && r.entra.risky) return { identity: { risky_high: n(r.entra.risky.high) || 0, admins_no_mfa: r.entra.mfa ? n(r.entra.mfa.admins_no_mfa) || 0 : 0 } };
    if (name === 'ndr_detections' && r.total) return { ndr: { detections: r.total } };
    return null;
  }

  return { defs, run, signal, catalogue, COPILOT, OWN };
}

module.exports = { createSwarmTools, COPILOT, OWN };
