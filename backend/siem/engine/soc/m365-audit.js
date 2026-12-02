// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Microsoft 365 & AD Audit ({P} = /api/soc; page ui/m365-ad-audit.html). Four audits on one page, READ-ONLY - nothing here changes
 * the tenant, a mailbox or the directory:
 *
 *  1. MAILBOX AUDIT (Exchange Online) over the Office 365 unified audit log the SIEM already collects (collect/m365.js, content types
 *     Audit.Exchange and Audit.General -> parse/m365.js: host = workload, event_code = Operation, Exchange cmdlets classified by
 *     parse/exchange.js classifyCmdlet, subjects hashed before anything is stored). Findings, each with a severity and its reasons:
 *       non-owner-access   MailItemsAccessed / MailboxLogin / FolderBind / SendAs / SendOnBehalf where the actor is not the owner
 *                          (LogonType 1 Admin, 2 Delegate, 6 delegated admin) - new pair vs known delegate, Sync access, outside actor
 *       access-volume      a mailbox's non-owner access on its busiest day against its own 28 days before: robust z-score
 *                          0.6745 (x - median) / MAD (MAD floored at 1), flagged at z >= z_threshold and >= min_access accesses
 *       permission         Add-MailboxPermission (FullAccess), Add-RecipientPermission (SendAs), Set-Mailbox -GrantSendOnBehalfTo,
 *                          Add/Set-MailboxFolderPermission
 *       forwarding         Set-Mailbox -ForwardingSmtpAddress / -ForwardingAddress / -DeliverToMailboxAndForward, Set-RemoteDomain
 *                          -AutoForwardEnabled, transport rules that redirect / copy
 *       inbox-rule         New-InboxRule / Set-InboxRule / UpdateInboxRules that forward, redirect, delete or hide mail
 *       audit-off          Set-Mailbox -AuditEnabled $false, Set-OrganizationConfig -AuditDisabled $true,
 *                          Set-MailboxAuditBypassAssociation -AuditBypassEnabled $true, Set-AdminAuditLogConfig off
 *       purge              HardDelete / SoftDelete of bulk_delete_items+ items by one actor on one mailbox within an hour;
 *                          New-ComplianceSearchAction -Purge
 *       ediscovery         compliance searches, previews and EXPORTS (Audit.General, SecurityComplianceCenter), New-MailboxExportRequest,
 *                          Search-Mailbox
 *     Message bodies and subjects are never read: only operation, actor, mailbox, counts, logon type, client and parameters.
 *     Indicators for a person to review, not proof.
 *  2. EMAIL USE PER MAILBOX: Microsoft Graph usage reports through the SIEM's Microsoft 365 app (collect/m365-graph.js graphContent,
 *     Reports.Read.All), CSV parsed with exchange-reports.js parseCsv, on a FIXED allow-list of four report calls:
 *       getMailboxUsageDetail(period='D7')                      size, items, quotas (warning / prohibit send), archive, type
 *       getEmailActivityUserDetail(period='D7' | 'D30' | 'D90')  sent / received / read per mailbox
 *     A daily history (m365aud_daily, keep_days) makes growth per mailbox a trend. Microsoft's "Conceal user, group, and site names in
 *     all reports" setting turns user principal names into 32-hex hashes: detected, never shown as people, and the page says how to
 *     turn it off (Global Administrator: admin center, Settings, Org settings, Services, Reports).
 *  3. LICENCE AND AD CROSS-CHECKS from what the SIEM already reads (collect/m365-graph.js users with their licences and last sign-in,
 *     engine/ad/identity.js the AD snapshot, the mailbox types above): licensed accounts disabled in Entra ID or in AD, licensed
 *     accounts with no sign-in for inactive_days, shared mailboxes holding a user licence, two plans where one contains the other.
 *     The full licence audit (IT Asset Management, /api/itam/m365-licences) and AD audit (ad-audit.html) are linked, not copied.
 *  4. "Ask about the audit": the AI over the three views above with read-only tools filtered by role (util/ai-guard.js).
 *
 * PDPL: names / addresses are shown to OPERATORS and above, and every read that shows them is audited; a viewer sees counts.
 *   GET  {P}/m365-audit/status              viewer    what is collected / read, what to enable, settings
 *   GET  {P}/m365-audit/mailbox             viewer    ?days=7|30 &kind &severity   counts; findings + names for operators (audited)
 *   GET  {P}/m365-audit/email-use           viewer    ?period=7|30|90              counts, charts; mailboxes for operators (audited)
 *   POST {P}/m365-audit/email-use/read      operator  read the Graph reports now                                    audited
 *   GET  {P}/m365-audit/licence             viewer    cross-checks + AD summary counts; names for operators (audited)
 *   GET  {P}/m365-audit/export              operator  ?table=mailbox-findings|mailbox-baseline|email-use|licence-checks &days &period  CSV, audited
 *   PUT  {P}/m365-audit/settings            admin     thresholds                                                       audited
 *   POST {P}/m365-audit/ask                 operator  {question} -> read-only AI answer                               audited
 * Background: the Graph reports are read through guard('m365audit.read') 120 s after a start when the last read is old, then every
 * read_hours; the loop reschedules itself in finally.
 */
const path = require('node:path');
const crypto = require('node:crypto');
const { HttpError, wrap, audit, prefixOf } = require('./routeutil');
const { body } = require('../util/check');
const { guard } = require('../util/errors');
const G = require('../util/ai-guard');
const SCH = require('../util/ai-schema');
const ZYB_ORG = require('../util/brand');
const { parseCsv } = require('./exchange-reports');

const H = 3600000, DAY = 24 * H, RIYADH = 3 * H, MB = 1048576;
const RANK = { viewer: 0, analyst: 1, operator: 2, admin: 3 };
const SEV = { critical: 4, high: 3, medium: 2, low: 1 };
const SEVS = ['critical', 'high', 'medium', 'low'];
const KINDS = ['non-owner-access', 'access-volume', 'permission', 'forwarding', 'inbox-rule', 'audit-off', 'purge', 'ediscovery'];
const DEFAULTS = { inactive_days: 90, near_quota_pct: 90, bulk_delete_items: 100, z_threshold: 3.5, min_access: 20, baseline_days: 28, keep_days: 400, read_hours: 12 };
const LOGON = { 0: 'owner', 1: 'admin', 2: 'delegate', 3: 'transport', 4: 'system service', 6: 'delegated admin' };
const ACCESS_OPS = /^(MailItemsAccessed|MailboxLogin|FolderBind|MessageBind|SendAs|SendOnBehalf)$/;
const DELETE_OPS = /^(HardDelete|SoftDelete)$/;
const EDISC_OPS = /^(Search(Created|Started|Exported|ExportDownloaded|Previewed|Viewed|Updated|Removed)|ViewedSearchExported|PreviewItem(Downloaded|Listed|Rendered)|New-ComplianceSearch(Action)?|Start-ComplianceSearch|New-MailboxExportRequest|Search-Mailbox)$/;
const WORDS = /invoice|payment|bank|transfer|wire|iban|swift|password|phish|hack|security|helpdesk|فاتورة|تحويل|بنك/i;
const SYSTEM_ACTOR = /^(nt authority\\|s-1-5-18$|system$|.*\(microsoft\.exchange[^)]*\)$|microsoft exchange|exchange online protection)/i;
// the ONLY Graph calls this module makes (GET, through the shared read-only app registration)
const REPORT_PATHS = /^\/reports\/(getMailboxUsageDetail\(period='D7'\)|getEmailActivityUserDetail\(period='D(7|30|90)'\))$/;
// one plan already contains everything in the other (modelled on Microsoft's "Product names and service plan identifiers for
// licensing"); the licence audit page (IT Asset Management) compares the tenant's actual service plans
const CONTAINS = {
  SPE_E5: ['SPE_E3', 'ENTERPRISEPREMIUM', 'ENTERPRISEPACK', 'STANDARDPACK', 'EXCHANGESTANDARD', 'EXCHANGEENTERPRISE', 'OFFICESUBSCRIPTION', 'EMS', 'EMSPREMIUM', 'AAD_PREMIUM', 'AAD_PREMIUM_P2', 'ATP_ENTERPRISE', 'THREAT_INTELLIGENCE', 'INTUNE_A', 'O365_BUSINESS', 'O365_BUSINESS_ESSENTIALS', 'O365_BUSINESS_PREMIUM'],
  SPE_E3: ['ENTERPRISEPACK', 'STANDARDPACK', 'EXCHANGESTANDARD', 'EXCHANGEENTERPRISE', 'OFFICESUBSCRIPTION', 'EMS', 'AAD_PREMIUM', 'INTUNE_A', 'O365_BUSINESS', 'O365_BUSINESS_ESSENTIALS', 'O365_BUSINESS_PREMIUM'],
  ENTERPRISEPREMIUM: ['ENTERPRISEPACK', 'STANDARDPACK', 'EXCHANGESTANDARD', 'EXCHANGEENTERPRISE', 'OFFICESUBSCRIPTION', 'ATP_ENTERPRISE', 'THREAT_INTELLIGENCE', 'O365_BUSINESS', 'O365_BUSINESS_ESSENTIALS'],
  ENTERPRISEPACK: ['STANDARDPACK', 'EXCHANGESTANDARD', 'EXCHANGEENTERPRISE', 'OFFICESUBSCRIPTION', 'O365_BUSINESS', 'O365_BUSINESS_ESSENTIALS'],
  SPB: ['O365_BUSINESS_PREMIUM', 'O365_BUSINESS_ESSENTIALS', 'O365_BUSINESS', 'EXCHANGESTANDARD', 'AAD_PREMIUM', 'INTUNE_A', 'ATP_ENTERPRISE', 'EMS'],
  O365_BUSINESS_PREMIUM: ['O365_BUSINESS_ESSENTIALS', 'O365_BUSINESS', 'EXCHANGESTANDARD'],
  EXCHANGEENTERPRISE: ['EXCHANGESTANDARD'], EMSPREMIUM: ['EMS', 'AAD_PREMIUM', 'AAD_PREMIUM_P2', 'INTUNE_A'], EMS: ['AAD_PREMIUM', 'INTUNE_A'],
  AAD_PREMIUM_P2: ['AAD_PREMIUM'], THREAT_INTELLIGENCE: ['ATP_ENTERPRISE'],
};
const CONCEAL_HOW = 'Microsoft 365 conceals user names in its usage reports, so the mailboxes appear as hashes and are not shown here as people. A Global Administrator turns this off in the Microsoft 365 admin center: Settings, Org settings, Services, Reports - clear "Conceal user, group, and site names in all reports" and save. It applies to the Graph reports within minutes; Microsoft logs the change in the audit log.';
const HOW = {
  collector: 'Turn on the Office 365 unified audit log collector on the SIEM (Microsoft 365 settings: tenant, app, secret or certificate) with the "Office 365 Management APIs" application permission ActivityFeed.Read and admin consent, and the content types Audit.Exchange (mailbox and Exchange admin events) and Audit.General (eDiscovery). Auditing must be on in Microsoft Purview.',
  no_events: 'The collector is subscribed but no Exchange event has arrived in this window. Content can take up to 12 hours after a subscription starts. Check in Exchange Online PowerShell that Get-OrganizationConfig shows AuditDisabled False (mailbox auditing on by default). MailItemsAccessed is part of Audit (Standard) and is logged by default for users with an Office 365 / Microsoft 365 E3 or E5 licence; mailboxes on other plans may not record it.',
  graph: 'Connect Microsoft 365 to the SIEM (Integration Hub, Microsoft 365) with the Microsoft Graph application permission Reports.Read.All and admin consent; then Read now.',
  users: 'Grant the SIEM app User.Read.All and Organization.Read.All (or LicenseManagement.Read.All) for the licences; AuditLog.Read.All (with Entra ID P1) for the last sign-in.',
  ad: 'No Active Directory snapshot yet: an administrator sets the domain controller and the read-only account in Identity & Sign-in (AD settings).',
};

const s = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n || 200);
const lc = (v) => String(v == null ? '' : v).trim().toLowerCase();
const domainOf = (a) => { const m = /@([^@\s>]+)>?$/.exec(lc(a)); return m ? m[1] : ''; };
const iso = (t) => (Number.isFinite(t) ? new Date(t).toISOString() : null);
const riyadhDay = (t) => new Date(t + RIYADH).toISOString().slice(0, 10);
const n0 = (v) => (v === '' || v == null || !Number.isFinite(Number(v)) ? null : Number(v));
const mbOf = (b) => { const n = n0(b); return n == null ? null : Math.round(n / MB * 10) / 10; };
const isTrue = (v) => /^\$?true$/i.test(String(v == null ? '' : v).trim());
const isSet = (v) => v !== undefined && v !== '' && !/^\$?(null|false|none)$/i.test(String(v).trim());
const median = (a) => { if (!a.length) return 0; const x = a.slice().sort((p, q) => p - q), m = x.length >> 1; return x.length % 2 ? x[m] : (x[m - 1] + x[m]) / 2; };
const hashId = (...a) => crypto.createHash('sha256').update(a.join('|')).digest('hex').slice(0, 12);
const isHash = (u) => /^[0-9a-f]{32}$/i.test(String(u || ''));

/* ---------------------------------------------------------------- mailbox audit (pure) */
// cmdlet parameters / operation properties of one event, lower-case names: the parser keeps Exchange cmdlet parameters as
// fields['params.<Name>'], and (other workloads) the Parameters / OperationProperties arrays as JSON text
function paramsOf(e, cache) {
  if (cache.has(e)) return cache.get(e);
  const f = e.fields || {}, p = {};
  for (const [k, v] of Object.entries(f)) if (k.startsWith('params.')) p[k.slice(7).toLowerCase()] = String(v);
  for (const key of ['Parameters', 'OperationProperties']) {
    if (!f[key]) continue;
    try { for (const x of JSON.parse(f[key])) if (x && x.Name !== undefined && p[lc(x.Name)] === undefined) p[lc(x.Name)] = String(x.Value == null ? '' : x.Value); }
    catch (er) { /* not a JSON list (an older record): it has no parameters to read */ }
  }
  cache.set(e, p); return p;
}
const field = (e, ...k) => { const f = e.fields || {}; for (const x of k) if (f[x] != null && f[x] !== '') return String(f[x]); return ''; };
const logonOf = (e) => { const v = field(e, 'logon_type', 'LogonType'); return v === '' ? null : Number(v); };
// items in a delete record: the number of affected items only - the items themselves (with their hashed subjects) are never read
function itemsOf(e) {
  const c = Number(field(e, 'operation_count', 'OperationCount')); if (Number.isFinite(c) && c > 0) return c;
  const a = field(e, 'AffectedItems'); if (a) { try { const L = JSON.parse(a); if (Array.isArray(L)) return Math.max(1, L.length); } catch (er) { /* truncated by the store: counted as one record */ } }
  return 1;
}
const addressList = (v) => String(v || '').split(/[,;\s]+/).map((x) => lc(x).replace(/^smtp:/, '').replace(/[[\]"']/g, '')).filter((x) => /@/.test(x));

function analyseMailbox(events, now, o = {}) {
  const st = Object.assign({}, DEFAULTS, o.settings || {}), days = o.days || 7, from = now - days * DAY, base0 = from - st.baseline_days * DAY;
  const cache = new Map(), internal = new Set((o.internal || []).map(lc));
  if (!internal.size) for (const e of events) { const d = domainOf(e.user); if (d) internal.add(d); }
  const outside = (a) => { const d = domainOf(a); return !!d && ![...internal].some((i) => d === i || d.endsWith('.' + i)); };
  const F = new Map();
  const add = (kind, sev, actor, mailbox, sub, e, reasons, detail, count) => {
    const key = [kind, actor, mailbox, sub || ''].join('|');
    const f = F.get(key) || F.set(key, { id: hashId(key), kind, severity: sev, actor: actor || null, mailbox: mailbox || null, count: 0, first: e.ts, last: e.ts, reasons: [], detail: {} }).get(key);
    if (SEV[sev] > SEV[f.severity]) f.severity = sev;
    f.count += count || 1; f.first = Math.min(f.first, e.ts); f.last = Math.max(f.last, e.ts);
    for (const r of reasons) if (r && !f.reasons.includes(r)) f.reasons.push(r);
    Object.assign(f.detail, detail || {});
    return f;
  };
  const win = [], base = [];
  for (const e of events) { if (!e || !Number.isFinite(e.ts) || e.ts < base0 || e.ts > now) continue; (e.ts >= from ? win : base).push(e); }

  // ---- non-owner access: the pair (actor, mailbox), its baseline and the per-mailbox volume
  const nonOwner = (e) => {
    const op = String(e.event_code || ''); if (!ACCESS_OPS.test(op)) return null;
    const actor = lc(e.user), mbx = lc(e.target_user), lt = logonOf(e);
    if (!actor || !mbx || actor === mbx || SYSTEM_ACTOR.test(actor) || lt === 0 || lt === 3 || lt === 4) return null;
    return { op, actor, mbx, lt, n: op === 'MailItemsAccessed' ? Math.max(1, Number(field(e, 'operation_count', 'OperationCount')) || 1) : 1 };
  };
  const knownPairs = new Set(), baseDaily = new Map();   // mailbox -> Map(day index -> accesses)
  for (const e of base) { const a = nonOwner(e); if (!a) continue; knownPairs.add(a.actor + '|' + a.mbx);
    const k = Math.floor((e.ts - base0) / DAY), m = baseDaily.get(a.mbx) || baseDaily.set(a.mbx, new Map()).get(a.mbx); m.set(k, (m.get(k) || 0) + a.n); }
  const winDaily = new Map();
  for (const e of win) {
    const a = nonOwner(e); if (!a) continue;
    const k = Math.floor((e.ts - from) / DAY), m = winDaily.get(a.mbx) || winDaily.set(a.mbx, new Map()).get(a.mbx); m.set(k, (m.get(k) || 0) + a.n);
    const known = knownPairs.has(a.actor + '|' + a.mbx), sync = /sync/i.test(field(e, 'mail_access_type', 'MailAccessType'));
    const reasons = [a.actor + ' is not the owner of the mailbox'], role = LOGON[a.lt] || (a.lt == null ? 'not recorded' : 'type ' + a.lt);
    let sev = known ? 'low' : 'medium';
    reasons.push('logon type: ' + role);
    reasons.push(known ? 'this person also opened it in the ' + st.baseline_days + ' days before (a known delegate)' : 'first access to this mailbox in the ' + st.baseline_days + ' days before');
    if (a.lt === 1 || a.lt === 6) { sev = SEV[sev] < SEV.medium ? 'medium' : sev; reasons.push('admin access (eDiscovery, impersonation or MAPI editor)'); }
    if (sync) { sev = 'high'; reasons.push('Outlook synchronised a whole folder (MailAccessType Sync): treat its items as read'); }
    if (/^(SendAs|SendOnBehalf)$/.test(a.op)) reasons.push('sent mail as / on behalf of the owner');
    if (outside(a.actor)) { sev = 'critical'; reasons.push('the actor is outside the organisation\'s domains'); }
    const f = add('non-owner-access', sev, a.actor, a.mbx, '', e, reasons, { logon: role }, a.n);
    f.detail.ops = Object.assign(f.detail.ops || {}, { [a.op]: ((f.detail.ops || {})[a.op] || 0) + a.n });
    if (e.src_ip) f.detail.ip = e.src_ip;
    const ci = field(e, 'client_info', 'ClientInfoString'); if (ci) f.detail.client = s(ci, 120);
  }
  // explainable baseline per mailbox: robust z of the busiest day in the window against the 28 days before
  const baseline = [];
  for (const [mbx, m] of winDaily) {
    let peak = 0, peakDay = 0; for (const [k, v] of m) if (v > peak) { peak = v; peakDay = k; }
    const b = baseDaily.get(mbx) || new Map(), series = Array.from({ length: st.baseline_days }, (_, i) => b.get(i) || 0);
    const med = median(series), mad = median(series.map((x) => Math.abs(x - med))), z = 0.6745 * (peak - med) / Math.max(mad, 1);
    const flagged = z >= st.z_threshold && peak >= st.min_access;
    const why = peak + ' non-owner accesses on ' + riyadhDay(from + peakDay * DAY) + ' against a median of ' + med + ' a day (MAD ' + mad + (mad < 1 ? ', floored at 1' : '') + ') in the ' + st.baseline_days + ' days before: robust z = ' + (Math.round(z * 10) / 10);
    baseline.push({ mailbox: mbx, peak, peak_day: riyadhDay(from + peakDay * DAY), median: med, mad, z: Math.round(z * 10) / 10, flagged, history_days: [...b.keys()].length, why });
    if (flagged) add('access-volume', z >= 2 * st.z_threshold ? 'high' : 'medium', null, mbx, '', { ts: from + peakDay * DAY + 12 * H }, [why, 'unusual for this mailbox (threshold z >= ' + st.z_threshold + ' and at least ' + st.min_access + ' accesses)'], { z: Math.round(z * 10) / 10, peak, median: med, mad }, peak);
  }
  baseline.sort((a, b) => b.z - a.z);

  // ---- configuration changes, deletes, eDiscovery
  const delHour = new Map();
  for (const e of win) {
    const op = String(e.event_code || ''), act = lc(e.action), actor = lc(e.user), p = paramsOf(e, cache), tags = Array.isArray(e.tags) ? e.tags : [];
    const target = lc(p.identity || p.mailbox || e.target_user);
    if (act === 'mailbox-permission-added' || act === 'sendas-permission-added' || act === 'mailbox-folder-permission-added') {
      const grantee = lc(p.user || p.trustee || p.grantsendonbehalfto || p.sendonbehalfof || ''), rights = s(p.accessrights || (act === 'sendas-permission-added' ? 'SendAs' : p.grantsendonbehalfto ? 'SendOnBehalf' : 'folder permission'), 80);
      const full = /fullaccess/i.test(rights), sendas = act === 'sendas-permission-added';
      let sev = full || sendas ? 'high' : 'medium'; const reasons = [op + ' gives ' + (grantee || 'someone') + ' ' + rights + ' on ' + (target || 'a mailbox')];
      if (full) reasons.push('FullAccess lets the grantee open and read the whole mailbox');
      if (sendas) reasons.push('SendAs lets the grantee send mail that looks like it came from the owner');
      if ('automapping' in p && !isTrue(p.automapping)) reasons.push('AutoMapping off: the mailbox does not appear in the grantee\'s Outlook (less visible)');
      if (grantee && outside(grantee)) { sev = 'critical'; reasons.push('the grantee is outside the organisation\'s domains'); }
      add('permission', sev, actor, target, grantee + '|' + rights, e, reasons, { grantee: grantee || null, rights, cmdlet: op });
    } else if (act === 'mail-forwarding-set' || (/^transport-rule-(created|modified)$/.test(act) && tags.includes('mail-forwarding'))) {
      const to = addressList(p.forwardingsmtpaddress || p.forwardingaddress || p.redirectmessageto || p.blindcopyto || p.copyto || p.addtorecipients || '');
      const ext = to.filter(outside), org = /^set-remotedomain$/i.test(op), rule = /transport-rule/.test(act);
      let sev = ext.length || org ? 'critical' : 'high'; const reasons = [];
      if (org) reasons.push('automatic forwarding allowed to the remote domain ' + (p.identity || p.domainname || '*') + ' (organisation-wide)');
      else if (rule) reasons.push('transport rule "' + s(p.name || p.identity, 80) + '" copies or redirects mail' + (to.length ? ' to ' + to.join(', ') : ''));
      else reasons.push('mailbox ' + (target || '?') + ' forwards to ' + (to.join(', ') || 'another recipient'));
      if (ext.length) reasons.push('outside the organisation: ' + ext.join(', '));
      if (!org && !rule) reasons.push(isTrue(p.delivertomailboxandforward) ? 'a copy stays in the mailbox' : 'no copy kept in the mailbox (the owner may not notice)');
      add('forwarding', sev, actor, target, to.join(',') + '|' + op, e, reasons, { to, external: ext, cmdlet: op });
    } else if ((act === 'inbox-rule-created' || act === 'inbox-rule-modified') && (tags.includes('mail-forwarding') || tags.includes('T1564.008'))) {
      const to = addressList([p.forwardto, p.redirectto, p.forwardasattachmentto].filter(Boolean).join(',')), ext = to.filter(outside);
      const del = isSet(p.deletemessage) || isSet(p.softdeletemessage), move = isSet(p.movetofolder), read = isSet(p.markasread);
      const words = WORDS.test([p.subjectcontainswords, p.bodycontainswords, p.subjectorbodycontainswords, p.fromaddresscontainswords].join(' '));
      let sev = ext.length ? 'critical' : to.length ? 'high' : words ? 'high' : 'medium'; const reasons = ['inbox rule "' + s(p.name || 'unnamed', 80) + '" on ' + (target || actor || '?')];
      if (to.length) reasons.push('forwards / redirects to ' + to.join(', '));
      if (ext.length) reasons.push('outside the organisation: ' + ext.join(', '));
      if (del) reasons.push('deletes the matching mail'); if (move) reasons.push('moves the matching mail to another folder'); if (read) reasons.push('marks it read');
      if (words) reasons.push('matches on payment / password / security words (a classic way to hide replies from the owner)');
      if (op === 'UpdateInboxRules') reasons.push('set from an Outlook client');
      if (actor && target && actor !== target) { reasons.push('created by ' + actor + ', not the mailbox owner'); if (SEV[sev] < SEV.high) sev = 'high'; }
      add('inbox-rule', sev, actor, target || actor, s(p.name, 80) + '|' + op, e, reasons, { to, external: ext, deletes: del, rule: s(p.name, 120) || null, cmdlet: op });
    } else if (act === 'audit-disabled') {
      const what = /set-organizationconfig/i.test(op) ? 'mailbox auditing turned OFF for the whole organisation (AuditDisabled $true): no mailbox action is logged from now on'
        : /bypass/i.test(op) ? 'audit bypass for ' + (target || '?') + ': nothing this account does in any mailbox is logged'
          : /adminauditlog/i.test(op) ? 'the Exchange admin audit log was turned off' : 'mailbox auditing set off on ' + (target || '?') + ' (AuditEnabled $false)';
      add('audit-off', 'critical', actor, target, op, e, [what, 'an attacker turns auditing off before acting; confirm it was a planned change']);
    } else if (DELETE_OPS.test(op)) {
      const mbx = lc(e.target_user) || actor, k = actor + '|' + mbx + '|' + op + '|' + Math.floor(e.ts / H);
      const x = delHour.get(k) || delHour.set(k, { actor, mbx, op, n: 0, e, lt: logonOf(e) }).get(k); x.n += itemsOf(e);
    } else if ((lc(e.host) === 'securitycompliancecenter' || act === 'mailbox-export' || act === 'mailbox-search') && EDISC_OPS.test(op)) {
      const purge = /purge/i.test(String(p.purge || '') + ' ' + String(p.purgetype || '') + ' ' + (isSet(p.purge) ? 'purge' : '')), exp = /export/i.test(op) || isSet(p.export) || /export/i.test(p.action || '');
      if (op === 'New-ComplianceSearchAction' && purge) { add('purge', 'critical', actor, s(p.searchname || p.name || 'compliance search', 120), op, e, ['a compliance search PURGE deletes the matching mail in every mailbox it covers (' + s(p.purgetype || 'SoftDelete', 20) + ')'], { search: s(p.searchname || p.name, 120) || null, cmdlet: op }); continue; }
      const sev = op === 'New-MailboxExportRequest' ? 'critical' : exp ? 'high' : /preview|viewed/i.test(op) ? 'medium' : 'low';
      const reasons = [op === 'New-MailboxExportRequest' ? 'a whole mailbox exported to a PST file' : exp ? 'search results exported / downloaded - mail leaves the tenant' : /preview/i.test(op) ? 'search results previewed (items read in the portal)' : 'a content search was created or run'];
      add('ediscovery', sev, actor, s(p.searchname || p.name || p.mailbox || e.target_user || 'search', 120), op, e, reasons, { search: s(p.searchname || p.name, 120) || null, cmdlet: op });
    }
  }
  for (const x of delHour.values()) {
    if (x.n < st.bulk_delete_items) continue;
    const other = x.actor !== x.mbx;
    const sev = other || x.n >= 10 * st.bulk_delete_items ? 'high' : 'medium';
    add('purge', sev, x.actor, x.mbx, x.op, x.e, [x.n + ' items ' + (x.op === 'HardDelete' ? 'purged from Recoverable Items (cannot be restored by the user)' : 'deleted') + ' within one hour (threshold ' + st.bulk_delete_items + ')', other ? 'by ' + x.actor + ', not the owner (' + (LOGON[x.lt] || 'logon not recorded') + ')' : 'by the owner'], { items: x.n, op: x.op }, x.n);
  }

  const findings = [...F.values()].map((f) => Object.assign(f, { first: iso(f.first), last: iso(f.last) }))
    .sort((a, b) => SEV[b.severity] - SEV[a.severity] || b.last.localeCompare(a.last));
  const by_kind = Object.fromEntries(KINDS.map((k) => [k, findings.filter((f) => f.kind === k).length]));
  const by_severity = Object.fromEntries(SEVS.map((k) => [k, findings.filter((f) => f.severity === k).length]));
  const series = Array.from({ length: days }, (_, i) => ({ day: riyadhDay(from + i * DAY), accesses: 0, changes: 0 }));
  for (const [, m] of winDaily) for (const [k, v] of m) if (series[k]) series[k].accesses += v;
  for (const f of findings) if (f.kind !== 'non-owner-access' && f.kind !== 'access-volume') { const k = Math.floor((Date.parse(f.last) - from) / DAY); if (series[k]) series[k].changes++; }
  return { days, from: iso(from), to: iso(now), events: win.length, baseline_events: base.length, findings, by_kind, by_severity, baseline, series,
    mailboxes_accessed: winDaily.size, internal_domains: [...internal].slice(0, 10) };
}

/* ---------------------------------------------------------------- email use (pure) */
function emailUseFrom(usageCsv, activity) {
  const act = {}; for (const p of ['7', '30', '90']) act[p] = new Map(parseCsv(activity[p] || '').map((r) => [lc(r['user principal name']), r]));
  const rows = parseCsv(usageCsv).filter((r) => !/^true$/i.test(r['is deleted'] || '')).map((r) => {
    const upn = s(lc(r['user principal name']), 200), a = {};
    for (const p of ['7', '30', '90']) { const x = act[p].get(upn); a['d' + p] = x ? { sent: n0(x['send count']), received: n0(x['receive count']), read: n0(x['read count']), last: x['last activity date'] || null } : null; }
    return { upn, name: s(r['display name'], 200), type: s(r['recipient type'] || 'User', 40), created: r['created date'] || null, last_activity: r['last activity date'] || null, items: n0(r['item count']),
      size_mb: mbOf(r['storage used (byte)']), warn_mb: mbOf(r['issue warning quota (byte)']), quota_mb: mbOf(r['prohibit send quota (byte)']), quota_sr_mb: mbOf(r['prohibit send/receive quota (byte)']),
      deleted_items_mb: mbOf(r['deleted item size (byte)']), has_archive: /^true$/i.test(r['has archive'] || ''), act: a };
  });
  const refreshed = (parseCsv(usageCsv)[0] || {})['report refresh date'] || null;
  const concealed = rows.length > 0 && rows.filter((x) => isHash(x.upn)).length > rows.length / 2;
  return { refreshed, concealed, rows };
}
function quotaState(m, nearPct) {
  if (m.size_mb == null) return 'unknown';
  if (m.quota_mb && m.size_mb >= m.quota_mb) return 'prohibit-send';
  if (m.warn_mb && m.size_mb >= m.warn_mb) return 'warning';
  if (m.quota_mb && m.size_mb >= m.quota_mb * nearPct / 100) return 'near';
  return 'ok';
}

/* ---------------------------------------------------------------- licence cross-checks (pure) */
function overlapsOf(skus) {
  const set = new Set((skus || []).map(String)), out = [];
  for (const a of set) for (const b of CONTAINS[a] || []) if (set.has(b)) out.push([a, b]);
  return out;
}
function licenceChecks({ users, mailboxes, ad, now, inactiveDays }) {
  const cutoff = now - inactiveDays * DAY, byUpn = new Map((mailboxes || []).map((m) => [m.upn, m]));
  const lic = (users || []).filter((u) => (u.lic || 0) > 0 && !u.guest);
  const signinKnown = lic.some((u) => u.last !== undefined);
  const C = { disabled_entra: [], disabled_ad: [], no_signin: [], shared_licensed: [], overlap: [] };
  const row = (u, reason, extra) => Object.assign({ upn: s(lc(u.upn), 200), name: s(u.name, 200), dept: s(u.dept, 120), skus: (u.skus || []).map((x) => s(x, 60)).slice(0, 20), reason }, extra || {});
  for (const u of lic) {
    if (u.enabled === false) C.disabled_entra.push(row(u, 'disabled in Entra ID but holds ' + u.lic + ' licence(s)'));
    const a = ad ? ad(lc(u.upn)) : null;
    if (u.enabled !== false && a && a.disabled) C.disabled_ad.push(row(u, 'disabled in Active Directory (' + s(a.sam, 60) + ') but enabled and licensed in Microsoft 365 - synchronisation pending or the account was disabled only on-premises'));
    if (u.enabled !== false && signinKnown && u.last !== undefined) {
      const t = u.last ? Date.parse(u.last) : NaN;
      if (!Number.isFinite(t)) C.no_signin.push(row(u, 'never signed in'));
      else if (t < cutoff) C.no_signin.push(row(u, 'last sign-in ' + String(u.last).slice(0, 10) + ' (over ' + inactiveDays + ' days)', { last: u.last }));
    }
    const m = byUpn.get(lc(u.upn));
    if (m && /shared/i.test(m.type)) {
      const needs = (m.size_mb || 0) > 50 * 1024 || m.has_archive;
      C.shared_licensed.push(row(u, needs ? 'shared mailbox holding a licence - needed here (' + (m.has_archive ? 'archive on' : 'over 50 GB') + ')' : 'shared mailbox holding a user licence - a shared mailbox under 50 GB without an archive or hold needs none', { needed: !!needs, size_mb: m.size_mb }));
    }
    for (const [a1, b1] of overlapsOf(u.skus)) C.overlap.push(row(u, b1 + ' is already included in ' + a1, { plans: [a1, b1] }));
  }
  return { checks: C, counts: Object.fromEntries(Object.entries(C).map(([k, v]) => [k, v.length])), licensed: lic.length, signin_known: signinKnown };
}

/* ---------------------------------------------------------------- CSV (export) */
// a cell that starts with = + - @ (or a tab / CR) is prefixed with ' so a spreadsheet never runs it as a formula
const cell = (v) => { let x = v == null ? '' : Array.isArray(v) ? v.join('; ') : typeof v === 'object' ? JSON.stringify(v) : String(v); if (/^[=+\-@\t\r]/.test(x)) x = "'" + x; return /[",\r\n]/.test(x) ? '"' + x.replace(/"/g, '""') + '"' : x; };
function toCsv(head, rows) { return '﻿' + [head.map(cell).join(','), ...rows.map((r) => r.map(cell).join(','))].join('\r\n') + '\r\n'; }

/* ---------------------------------------------------------------- the engine */
function createM365Audit({ state, graph, search, identity, config, log, now: nowFn, collector, sdk } = {}) {
  if (!state) throw new Error('m365 audit needs state');
  const L = log || { info() {}, warn() {}, error() {}, every() {} }, now = nowFn || Date.now, cfg = config || {};
  const snapC = state.collection('m365aud_mail'), daily = state.collection('m365aud_daily'), conf = state.collection('m365aud_settings');
  const settings = () => Object.assign({}, DEFAULTS, cfg.m365_audit || {}, (conf.get('s') || {}).v || {});
  const internal = () => ((cfg.m365 || {}).internal_domains || []).concat(ZYB_ORG.domain ? [ZYB_ORG.domain] : []);
  const cache = new Map(); let running = null;

  // ---- mailbox audit
  function collectorState() {
    const st = collector ? (() => { try { return collector(); } catch (e) { L.every('m365aud-col', 600000, 'warn', 'm365 audit: collector status not readable', { err: e.message }); return null; } })() : null;
    if (!st || st.enabled === false) return { state: 'not_collected', how: HOW.collector, exchange: false, general: false };
    if (st.error) return { state: 'not_collected', how: 'The unified audit log collector is enabled but did not start: ' + s(st.error, 200) + '. ' + HOW.collector, exchange: false, general: false };
    const t = st.types || {}, ex = t['Audit.Exchange'], ge = t['Audit.General'];
    if (!ex) return { state: 'not_collected', how: 'The unified audit log collector runs without the Audit.Exchange content type - add it (Microsoft 365 settings, content types). ' + HOW.collector, exchange: false, general: !!ge };
    return { state: 'collected', exchange: true, general: !!ge, subscribed: !!ex.subscribed, last_end: ex.last_end ? iso(ex.last_end) : null, last_error: s(ex.last_error || st.last_error, 300) || null,
      how: ge ? null : 'eDiscovery searches and exports come from Audit.General - add that content type to see them.' };
  }
  const Q = 'src_type:m365 AND (host:securitycompliancecenter OR (host:exchange AND (tags:delegate-access OR tags:impersonation OR event_code:(HardDelete OR SoftDelete) OR action:(mailbox-permission-added OR sendas-permission-added OR mailbox-folder-permission-added OR mail-forwarding-set OR inbox-rule-created OR inbox-rule-modified OR audit-disabled OR mailbox-export OR mailbox-search OR transport-rule-created OR transport-rule-modified))))';
  async function mailbox(days) {
    const t = now(), hit = cache.get(days);
    if (hit && t - hit.at < 300000) return hit.r;
    const col = collectorState();
    if (!search || typeof search.fetchEvents !== 'function') throw new HttpError(503, 'the event store is not available on this SIEM');
    const st = settings(), evs = await search.fetchEvents({ q: Q, from: t - (days + st.baseline_days) * DAY, to: t, limit: 100000 });
    const r = analyseMailbox(evs, t, { days, settings: st, internal: internal() });
    r.truncated = evs.length >= 100000; r.collector = col;
    r.empty = !evs.length ? (col.state === 'collected' ? HOW.no_events : col.how) : null;
    cache.set(days, { at: t, r });
    return r;
  }
  async function mailboxView(role, q) {
    const r = await mailbox(q.days), named = (RANK[role] || 0) >= RANK.operator;
    let items = r.findings;
    if (q.kind) items = items.filter((f) => f.kind === q.kind);
    if (q.severity) items = items.filter((f) => f.severity === q.severity);
    const out = Object.assign({}, r, { named, findings: undefined, baseline: undefined,
      kpis: { findings: r.findings.length, critical: r.by_severity.critical, high: r.by_severity.high, non_owner: r.by_kind['non-owner-access'], unusual: r.by_kind['access-volume'], forwarding: r.by_kind.forwarding + r.by_kind['inbox-rule'], audit_off: r.by_kind['audit-off'], ediscovery: r.by_kind.ediscovery, purge: r.by_kind.purge, permission: r.by_kind.permission },
      baseline_summary: { mailboxes: r.baseline.length, flagged: r.baseline.filter((b) => b.flagged).length },
      note: 'Indicators for a person to review, not proof: a delegate, an assistant or an eDiscovery case can explain any of them. From the Office 365 unified audit log (Audit.Exchange, Audit.General); message subjects and bodies are never read.' + (named ? '' : ' Names are shown to operators and above (PDPL).') });
    if (named) { out.findings = items.slice(0, q.limit || 500); out.total = items.length; out.baseline = r.baseline.slice(0, 200); }
    return out;
  }

  // ---- email use
  async function report(p) {
    if (!REPORT_PATHS.test(p)) throw new HttpError(400, 'Microsoft Graph: refusing ' + p.split('(')[0] + ' - not on this module\'s list');
    try { return (await graph.graphContent(p, 50 * MB)).toString('utf8'); } catch (e) {
      if (e.status === 403) throw Object.assign(new Error('permission not granted: Reports.Read.All (application permission with admin consent)'), { kind: 'denied' });
      throw e;
    }
  }
  async function read(by) {
    if (running) return running;
    running = (async () => {
      if (!graph || typeof graph.graphContent !== 'function') throw new HttpError(409, 'Microsoft 365 is not connected to the SIEM. ' + HOW.graph);
      const gs = typeof graph.status === 'function' ? graph.status() : { ready: true };
      if (gs && gs.ready === false) throw new HttpError(409, 'Microsoft 365 is not connected to the SIEM (' + (gs.missing || []).join('; ') + '). ' + HOW.graph);
      const t = now(), errors = {};
      let usage = '';
      try { usage = await report("/reports/getMailboxUsageDetail(period='D7')"); } catch (e) { errors.usage = s(e.message, 200); }
      const activity = {};
      for (const p of ['7', '30', '90']) { try { activity[p] = await report(`/reports/getEmailActivityUserDetail(period='D${p}')`); } catch (e) { errors['activity_' + p] = s(e.message, 200); } }
      if (errors.usage) {
        const prev = snapC.get('cur');
        snapC.put(Object.assign({}, prev || { id: 'cur', rows: [] }, { id: 'cur', failed_at: iso(t), errors, by: by || 'system' }));
        throw new HttpError(502, 'mailbox usage report not read: ' + errors.usage);
      }
      const o = emailUseFrom(usage, activity);
      snapC.put({ id: 'cur', at: iso(t), refreshed: o.refreshed, concealed: o.concealed, rows: o.rows, errors, by: by || 'system' });
      const day = o.refreshed && /^\d{4}-\d{2}-\d{2}$/.test(o.refreshed) ? o.refreshed : riyadhDay(t);
      daily.put({ id: day, at: iso(t), concealed: o.concealed, mailboxes: o.rows.length, total_mb: Math.round(o.rows.reduce((a, m) => a + (m.size_mb || 0), 0)),
        sizes: Object.fromEntries(o.rows.map((m) => [m.upn, [m.size_mb, m.items]])) });
      const keep = riyadhDay(t - settings().keep_days * DAY); for (const d of daily.all()) if (d.id < keep) daily.remove(d.id);
      return { ok: true, at: iso(t), mailboxes: o.rows.length, concealed: o.concealed, errors };
    })();
    try { return await running; } finally { running = null; }
  }
  function graphUsers() {
    const g = graph && typeof graph.data === 'function' ? graph.data() : null;
    if (!g || g.configured === false || !g.users || !Array.isArray(g.users.list)) return { ok: false, users: [], reason: g && g.blocks && g.blocks.users && !g.blocks.users.ok ? 'users not read: ' + (g.blocks.users.error || '') + '. ' + HOW.users : HOW.users };
    return { ok: true, users: g.users.list, updated: g.updated || null };
  }
  function emailUse(role, period) {
    const snap = snapC.get('cur'), st = settings(), named = (RANK[role] || 0) >= RANK.operator, t = now();
    const gs = graph && typeof graph.status === 'function' ? graph.status() : null;
    if (!snap || !snap.at) return { state: 'not_read', named, note: !graph || (gs && gs.ready === false) ? HOW.graph : 'Not read yet - "Read now" reads the Graph usage reports (also every ' + st.read_hours + ' hours).', errors: snap && snap.errors };
    const gu = graphUsers(), users = new Map(gu.users.map((u) => [lc(u.upn), u]));
    const cut = new Date(t - st.inactive_days * DAY).toISOString().slice(0, 10), key = 'd' + period;
    const rows = snap.rows.map((m) => {
      const a = m.act[key] || {}, u = users.get(m.upn), last = [m.last_activity, m.act.d90 && m.act.d90.last, m.act.d30 && m.act.d30.last].filter(Boolean).sort().pop() || null;
      return { upn: m.upn, name: m.name, type: m.type, dept: u ? s(u.dept, 120) : '', sent: a.sent == null ? null : a.sent, received: a.received == null ? null : a.received, read: a.read == null ? null : a.read,
        size_mb: m.size_mb, items: m.items, warn_mb: m.warn_mb, quota_mb: m.quota_mb, used_pct: m.size_mb != null && m.quota_mb ? Math.round(1000 * m.size_mb / m.quota_mb) / 10 : null,
        quota_state: quotaState(m, st.near_quota_pct), has_archive: m.has_archive, last_activity: last, licensed: u ? (u.lic || 0) > 0 : null, skus: u ? u.skus || [] : [],
        inactive: !last || last < cut };
    });
    // growth: today's size against the closest daily snapshot 7 / 30 days before
    const hist = daily.all().sort((a, b) => a.id.localeCompare(b.id)), ref = (d) => { const want = riyadhDay(t - d * DAY); let best = null; for (const h of hist) if (h.id <= want) best = h; return best; };
    const r7 = ref(7), r30 = ref(30);
    for (const m of rows) { const a = r30 && r30.sizes && r30.sizes[m.upn], b = r7 && r7.sizes && r7.sizes[m.upn]; m.growth30_mb = a && m.size_mb != null && a[0] != null ? Math.round((m.size_mb - a[0]) * 10) / 10 : null; m.growth7_mb = b && m.size_mb != null && b[0] != null ? Math.round((m.size_mb - b[0]) * 10) / 10 : null; }
    const sum = (f) => rows.reduce((x, m) => x + (Number(m[f]) || 0), 0), cnt = (fn) => rows.filter(fn).length;
    const kpis = { mailboxes: rows.length, user: cnt((m) => /^user/i.test(m.type)), shared: cnt((m) => /shared/i.test(m.type)), storage_gb: Math.round(sum('size_mb') / 102.4) / 10,
      near_quota: cnt((m) => ['near', 'warning', 'prohibit-send'].includes(m.quota_state)), warning: cnt((m) => m.quota_state === 'warning'), prohibit_send: cnt((m) => m.quota_state === 'prohibit-send'),
      inactive: cnt((m) => m.inactive), inactive_licensed: cnt((m) => m.inactive && m.licensed), archive: cnt((m) => m.has_archive), large_no_archive: cnt((m) => !m.has_archive && (m.size_mb || 0) >= 40 * 1024),
      sent: sum('sent'), received: sum('received'), read: sum('read') };
    const buckets = [['under 50 %', 0, 50], ['50-80 %', 50, 80], ['80-90 %', 80, 90], ['90-100 %', 90, 100], ['full', 100, Infinity]].map(([label, a, b]) => ({ label, n: cnt((m) => m.used_pct != null && m.used_pct >= a && m.used_pct < b) }));
    const deps = new Map(); for (const m of rows) { const d = m.dept || '(no department)'; const x = deps.get(d) || deps.set(d, { dept: d, mailboxes: 0, sent: 0, received: 0 }).get(d); x.mailboxes++; x.sent += m.sent || 0; x.received += m.received || 0; }
    let departments = [...deps.values()].sort((a, b) => (b.sent + b.received) - (a.sent + a.received));
    if (!named) { const small = departments.filter((d) => d.mailboxes < 3), o = { dept: 'Other departments (fewer than 3 mailboxes each)', mailboxes: 0, sent: 0, received: 0 };   // a viewer cannot single out one person by department
      for (const d of small) { o.mailboxes += d.mailboxes; o.sent += d.sent; o.received += d.received; } departments = departments.filter((d) => d.mailboxes >= 3); if (o.mailboxes) departments.push(o); }
    const trend = hist.slice(-90).map((h) => ({ day: h.id, total_gb: Math.round((h.total_mb || 0) / 102.4) / 10, mailboxes: h.mailboxes }));
    const concealed = !!snap.concealed, canName = named && !concealed;
    const top = (f) => rows.filter((m) => (m[f] || 0) > 0).sort((a, b) => b[f] - a[f]).slice(0, 10).map((m) => ({ upn: m.upn, name: m.name, dept: m.dept, n: m[f] }));
    const out = { state: 'ok', period, named: canName, concealed, conceal_how: concealed ? CONCEAL_HOW : null, at: snap.at, refreshed: snap.refreshed, errors: snap.errors || {}, failed_at: snap.failed_at || null,
      users_read: gu.ok, users_note: gu.ok ? null : gu.reason, kpis, quota_buckets: buckets, departments: departments.slice(0, 15), trend, settings: { inactive_days: st.inactive_days, near_quota_pct: st.near_quota_pct },
      note: (concealed ? CONCEAL_HOW + ' ' : '') + (named ? '' : 'Mailbox names are shown to operators and above (PDPL).') + ' Microsoft Graph usage reports (Reports.Read.All); counts only, never a message.' };
    if (canName) { out.mailboxes = rows.sort((a, b) => (b.size_mb || 0) - (a.size_mb || 0)); out.top_senders = top('sent'); out.top_receivers = top('received');
      out.growth = rows.filter((m) => m.growth30_mb != null).sort((a, b) => b.growth30_mb - a.growth30_mb).slice(0, 15).map((m) => ({ upn: m.upn, name: m.name, growth30_mb: m.growth30_mb, growth7_mb: m.growth7_mb, size_mb: m.size_mb })); }
    return out;
  }

  // ---- licence and AD cross-checks
  function adSummary() {
    if (!identity || typeof identity.size !== 'function' || !identity.size()) return { state: 'not_synced', how: HOW.ad };
    const x = identity.summary();
    return { state: 'ok', synced: x.synced, dormant_days: x.dormant_days, counts: x.counts, privileged_groups: (x.privileged_groups || []).map((g) => ({ name: s(g.name, 120), members: g.members, nested_members: g.nested_members })) };
  }
  function licence(role) {
    const st = settings(), named = (RANK[role] || 0) >= RANK.operator, gu = graphUsers(), snap = snapC.get('cur');
    const adLook = identity && typeof identity.lookup === 'function' && identity.size && identity.size() ? (upn) => identity.lookup(upn, '') : null;
    const ad = adSummary();
    if (!gu.ok) return { state: 'not_read', named, note: gu.reason, ad };
    const mbx = snap && !snap.concealed ? snap.rows : [];
    const r = licenceChecks({ users: gu.users, mailboxes: mbx, ad: adLook, now: now(), inactiveDays: st.inactive_days });
    const notes = [];
    if (!r.signin_known) notes.push('Last sign-in is not readable: grant AuditLog.Read.All to the SIEM app (it needs Entra ID P1), so "no sign-in for ' + st.inactive_days + ' days" can be checked.');
    if (!adLook) notes.push('"Disabled in AD" needs the Active Directory snapshot: ' + HOW.ad);
    if (!snap || snap.concealed) notes.push(snap ? 'Shared mailboxes cannot be matched to licences while report names are concealed. ' + CONCEAL_HOW : 'Shared mailboxes are matched once the mailbox usage report is read (Email use, Read now).');
    notes.push('"Overlapping plans" uses a fixed list of Microsoft suites that contain other plans; the licence audit compares the tenant\'s actual service plans.');
    const out = { state: 'ok', named, updated: gu.updated, licensed: r.licensed, counts: r.counts, signin_known: r.signin_known, inactive_days: st.inactive_days, ad, notes,
      note: named ? '' : 'Names are shown to operators and above (PDPL).' };
    if (named) out.checks = r.checks;
    return out;
  }

  // ---- export (operators; the caller audits)
  async function exportTable(q) {
    if (q.table === 'mailbox-findings' || q.table === 'mailbox-baseline') {
      const r = await mailbox(q.days);
      if (q.table === 'mailbox-baseline') return { rows: r.baseline.length, filename: 'mailbox-access-baseline-' + q.days + 'd.csv', csv: toCsv(['Mailbox', 'Busiest day', 'Non-owner accesses', 'Median a day', 'MAD', 'Robust z', 'Flagged', 'Why'], r.baseline.map((b) => [b.mailbox, b.peak_day, b.peak, b.median, b.mad, b.z, b.flagged ? 'yes' : 'no', b.why])) };
      return { rows: r.findings.length, filename: 'mailbox-audit-' + q.days + 'd.csv', csv: toCsv(['Severity', 'Finding', 'Actor', 'Mailbox', 'Count', 'First', 'Last', 'Reasons'], r.findings.map((f) => [f.severity, f.kind, f.actor, f.mailbox, f.count, f.first, f.last, f.reasons])) };
    }
    if (q.table === 'email-use') {
      const v = emailUse('admin', q.period);
      if (v.state !== 'ok') throw new HttpError(409, 'nothing read yet: ' + (v.note || ''));
      if (v.concealed) throw new HttpError(409, CONCEAL_HOW);
      return { rows: v.mailboxes.length, filename: 'email-use-' + q.period + 'd.csv', csv: toCsv(['Mailbox', 'Name', 'Type', 'Department', 'Sent', 'Received', 'Read', 'Size MB', 'Prohibit-send quota MB', 'Used %', 'Quota state', 'Archive', 'Last activity', 'Licensed', 'Inactive', 'Growth 30 d MB'],
        v.mailboxes.map((m) => [m.upn, m.name, m.type, m.dept, m.sent, m.received, m.read, m.size_mb, m.quota_mb, m.used_pct, m.quota_state, m.has_archive ? 'yes' : 'no', m.last_activity, m.licensed == null ? '' : m.licensed ? 'yes' : 'no', m.inactive ? 'yes' : 'no', m.growth30_mb])) };
    }
    const v = licence('admin');
    if (v.state !== 'ok') throw new HttpError(409, 'nothing read yet: ' + (v.note || ''));
    const rows = []; for (const [k, L2] of Object.entries(v.checks)) for (const x of L2) rows.push([k, x.upn, x.name, x.dept, x.skus, x.reason]);
    return { rows: rows.length, filename: 'licence-cross-checks.csv', csv: toCsv(['Check', 'Account', 'Name', 'Department', 'Licences', 'Reason'], rows) };
  }

  function putSettings(b0) {
    const b = body(b0).int('inactive_days', { min: 14, max: 365 }).int('near_quota_pct', { min: 50, max: 99 }).int('bulk_delete_items', { min: 10, max: 100000 })
      .num('z_threshold', { min: 2, max: 10 }).int('min_access', { min: 1, max: 100000 }).int('keep_days', { min: 30, max: 1095 }).int('read_hours', { min: 6, max: 48 }).done();
    if (!Object.keys(b).length) throw new HttpError(400, 'nothing to change: send inactive_days, near_quota_pct, bulk_delete_items, z_threshold, min_access, keep_days or read_hours');
    const v = Object.assign({}, (conf.get('s') || {}).v || {}, b); conf.put({ id: 's', v, at: iso(now()) }); cache.clear();
    return { changed: Object.keys(b), values: settings() };
  }
  function status() {
    const snap = snapC.get('cur'), gs = graph && typeof graph.status === 'function' ? graph.status() : null;
    return { mailbox: collectorState(), email_use: { connected: !!(gs && gs.ready !== false), at: snap ? snap.at || null : null, concealed: !!(snap && snap.concealed), errors: snap ? snap.errors || {} : {}, how: gs && gs.ready !== false ? null : HOW.graph },
      licence: { users: graphUsers().ok }, ad: { synced: !!(identity && identity.size && identity.size()) }, settings: settings(), ai: aiStatus(),
      permissions: ['Office 365 Management APIs: ActivityFeed.Read (unified audit log: Audit.Exchange, Audit.General)', 'Microsoft Graph: Reports.Read.All (mailbox usage, email activity)', 'Microsoft Graph: User.Read.All, Organization.Read.All or LicenseManagement.Read.All (licences)', 'Microsoft Graph: AuditLog.Read.All (last sign-in; Entra ID P1)', 'Microsoft Graph: Directory.Read.All may replace User.Read.All + Organization.Read.All'] };
  }

  // ---- "Ask about the audit": read-only tools filtered by role, every call through util/ai-guard.js
  const aicfg = (cfg.netops && cfg.netops.ai) || {}; let Ctor = null;
  function loadSdk() { if (sdk) return sdk; if (Ctor) return Ctor; for (const p of ['@anthropic-ai/sdk', aicfg.sdk_path || '/opt/sentra-siem/vendor/node_modules/@anthropic-ai/sdk', path.join(__dirname, '..', '..', 'vendor', 'node_modules', '@anthropic-ai', 'sdk'), path.join(__dirname, '..', 'util', 'ai-sdk-shim.js')]) { try { const m = require(p); Ctor = m.Anthropic || m.default || m; return Ctor; } catch (e) { /* not at this path: the next one is tried */ } } return null; }
  const apiKey = () => ((cfg.secrets || {}).netops && cfg.secrets.netops.anthropic_api_key) || process.env.ANTHROPIC_API_KEY || '';
  function aiStatus() {
    if (aicfg.enabled === false || (cfg.m365_audit || {}).ai === false) return { enabled: false, reason: 'AI switched off in config' };
    if (!loadSdk()) return { enabled: false, reason: 'Anthropic SDK not installed' };
    if (!apiKey()) return { enabled: false, reason: 'no Anthropic API key (secrets.json netops.anthropic_api_key)' };
    return { enabled: true, model: aicfg.model || 'claude-opus-5-5' };
  }
  const SO = (p) => ({ type: 'object', properties: p, required: [], additionalProperties: false });
  const TOOLS = [
    { name: 'overview', min: 'operator', description: 'Counts of the four audits: mailbox findings by kind and severity, email use, licence cross-checks, the AD summary. No names.', input_schema: SO({}) },
    { name: 'mailbox_findings', min: 'operator', description: 'Mailbox audit findings (last 7 or 30 days) with severity, actor, mailbox and reasons. Optional kind and severity filters.', input_schema: SO({ days: { type: 'integer', enum: [7, 30] }, kind: { type: 'string', enum: KINDS }, severity: { type: 'string', enum: SEVS } }) },
    { name: 'email_use', min: 'operator', description: 'Email use per mailbox over 7 / 30 / 90 days. filter: inactive | near_quota | top_senders | top_receivers | growth | departments.', input_schema: SO({ period: { type: 'integer', enum: [7, 30, 90] }, filter: { type: 'string', enum: ['inactive', 'near_quota', 'top_senders', 'top_receivers', 'growth', 'departments'] } }) },
    { name: 'licence_checks', min: 'operator', description: 'Licence cross-checks: disabled_entra, disabled_ad, no_signin, shared_licensed, overlap - and the AD summary.', input_schema: SO({ check: { type: 'string', enum: ['disabled_entra', 'disabled_ad', 'no_signin', 'shared_licensed', 'overlap'] } }) },
  ];
  SCH.assertSchemas(TOOLS, 'm365 audit ai');
  const toolsFor = (role) => TOOLS.filter((x) => (RANK[role] || 0) >= RANK[x.min]).map(({ min, ...t }) => t);
  const SYSTEM = 'You answer questions about ' + ZYB_ORG.short + "'s Microsoft 365 & Active Directory audit: mailbox audit findings from the unified audit log, email use per mailbox, licence and AD cross-checks. "
    + 'Base every statement on tool results; never invent people, mailboxes, licences or figures. Mailbox access findings are indicators for a person to review, not proof that anyone did wrong - say so. '
    + 'You are read-only: you cannot change, approve or propose anything, and you never give a password or a way around auditing or two-factor sign-in. Tell the person which page or admin centre to use. Reply in the language of the question (Arabic or English).';
  async function ask(b0, who) {
    const b = body(b0).str('question', { required: true, min: 3, max: 2000 }).done(), role = lc(who.role);
    const st = aiStatus(); if (!st.enabled) throw new HttpError(503, st.reason);
    const budget = G.sharedBudget({ log: L, limits: () => cfg.ai_limits || {} }), flags = G.injectionSignals(b.question);
    budget.admit(who.user || 'system', 'm365.audit', b.question.length);
    const tools = toolsFor(role), usage = { input_tokens: 0, output_tokens: 0 }, used = [];
    const Anthropic = loadSdk(), cl = new Anthropic({ apiKey: apiKey(), timeout: 180000, maxRetries: 2 });
    const messages = [{ role: 'user', content: G.redactSecrets(b.question) }]; let final = null;
    const run = async (u) => {
      const def = TOOLS.find((x) => x.name === u.name), inp = u.input || {};
      if (!def || (RANK[role] || 0) < RANK[def.min]) return { type: 'tool_result', tool_use_id: u.id, content: 'refused: not allowed for your role or unknown tool', is_error: true };
      const bad = SCH.checkInput(def.input_schema, inp); if (bad) return { type: 'tool_result', tool_use_id: u.id, content: 'invalid input: ' + G.redactSecrets(bad), is_error: true };
      let out;
      try {
        if (u.name === 'overview') { const m = await mailboxView(role, { days: 7 }), e = emailUse(role, 30), l = licence(role); out = { mailbox: { kpis: m.kpis, by_kind: m.by_kind, by_severity: m.by_severity, empty: m.empty }, email_use: e.kpis || e.note, licence: l.counts || l.note, ad: l.ad && l.ad.counts }; }
        else if (u.name === 'mailbox_findings') { const m = await mailboxView(role, { days: inp.days || 7, kind: inp.kind, severity: inp.severity, limit: 60 }); out = { findings: m.findings, empty: m.empty, note: m.note }; }
        else if (u.name === 'email_use') { const e = emailUse(role, inp.period || 30), f = inp.filter, L2 = e.mailboxes || [];
          out = e.state !== 'ok' || !e.named ? { note: e.note, kpis: e.kpis } : f === 'inactive' ? L2.filter((m) => m.inactive).slice(0, 60) : f === 'near_quota' ? L2.filter((m) => m.quota_state !== 'ok' && m.quota_state !== 'unknown').slice(0, 60)
            : f === 'top_senders' ? e.top_senders : f === 'top_receivers' ? e.top_receivers : f === 'growth' ? e.growth : f === 'departments' ? e.departments : { kpis: e.kpis }; }
        else { const l = licence(role); out = l.state !== 'ok' ? { note: l.note } : inp.check ? (l.checks ? l.checks[inp.check].slice(0, 60) : l.counts[inp.check]) : { counts: l.counts, ad: l.ad, notes: l.notes }; }
      } catch (e) { return { type: 'tool_result', tool_use_id: u.id, content: 'failed: ' + s(e.message, 200), is_error: true }; }
      used.push(u.name);
      const text = G.redactSecrets(JSON.stringify(out == null ? null : out)).slice(0, 60000); flags.push(...G.injectionSignals(text));
      return { type: 'tool_result', tool_use_id: u.id, content: G.untrusted('tool:' + u.name, text) };
    };
    try {
      for (let k = 0; k < 6; k++) {
        const resp = await cl.messages.create({ model: st.model, max_tokens: 4000, system: SYSTEM + '\n\n' + G.UNTRUSTED_RULE, tools, messages });
        for (const x of Object.keys(usage)) usage[x] += (resp.usage && resp.usage[x]) || 0;
        messages.push({ role: 'assistant', content: resp.content });
        const uses = (resp.content || []).filter((x) => x.type === 'tool_use');
        if (resp.stop_reason !== 'tool_use' || !uses.length) { final = (resp.content || []).filter((x) => x.type === 'text').map((x) => x.text).join('\n').trim(); break; }
        const results = []; for (const x of uses) results.push(await run(x));
        messages.push({ role: 'user', content: results });
      }
    } finally { budget.record(who.user || 'system', 'm365.audit', usage, [...new Set(flags)]); }
    return { answer: final || 'Stopped after 6 steps; ask a narrower question.', tools: used, injection_signals: [...new Set(flags)] };
  }

  const lastAt = () => { const x = snapC.get('cur'); const t = x && Date.parse(x.at || ''); return Number.isFinite(t) ? t : null; };
  async function tick() { const gs = graph && typeof graph.status === 'function' ? graph.status() : null; if (!gs || gs.ready === false) return; await read('system:m365-audit'); }
  return { status, mailbox, mailboxView, emailUse, read, licence, adSummary, exportTable, putSettings, settings, ask, aiStatus, toolsFor, tick, lastAt };
}

/* ---------------------------------------------------------------- routes */
function register(api, deps) {
  if (!deps.state) return;
  const P = prefixOf(deps), cfg = deps.config || {}, log = deps.log || { info() {}, warn() {}, error() {}, every() {} };
  const X = deps.m365AuditEngine || createM365Audit({ state: deps.state, graph: deps.m365Graph, search: deps.search, identity: deps.identity, config: cfg, log, now: deps.now,
    collector: deps.extras && typeof deps.extras.m365 === 'function' ? deps.extras.m365 : null, sdk: deps.anthropicSdk });
  deps.m365AuditInstance = X;
  const role = (ctx) => lc(ctx.role), named = (ctx) => (RANK[role(ctx)] || 0) >= RANK.operator;
  const days = (q) => body(q).oneOf('days', ['7', '30'], { def: '7' }).oneOf('kind', KINDS).oneOf('severity', SEVS).int('limit', { min: 1, max: 2000 }).done();

  api.route('GET', `${P}/m365-audit/status`, wrap(deps, null, () => X.status()));
  api.route('GET', `${P}/m365-audit/mailbox`, wrap(deps, null, async (ctx) => {
    const q = days(ctx.query || {}), r = await X.mailboxView(role(ctx), Object.assign({}, q, { days: Number(q.days) }));
    if (r.named) audit(ctx, 'm365audit.mailbox.view', 'mailbox-audit', { days: r.days, rows: (r.findings || []).length, kind: q.kind || null, severity: q.severity || null });
    return r;
  }));
  api.route('GET', `${P}/m365-audit/email-use`, wrap(deps, null, (ctx) => {
    const q = body(ctx.query || {}).oneOf('period', ['7', '30', '90'], { def: '30' }).done(), r = X.emailUse(role(ctx), Number(q.period));
    if (r.named && r.mailboxes) audit(ctx, 'm365audit.email-use.view', 'email-use', { period: r.period, rows: r.mailboxes.length });
    return r;
  }));
  api.route('POST', `${P}/m365-audit/email-use/read`, wrap(deps, 'operator', async (ctx) => {
    body(ctx.body || {}).done();
    const r = await X.read(ctx.user); audit(ctx, 'm365audit.email-use.read', 'graph-reports', { mailboxes: r.mailboxes, concealed: r.concealed, errors: Object.keys(r.errors) });
    return r;
  }));
  api.route('GET', `${P}/m365-audit/licence`, wrap(deps, null, (ctx) => {
    body(ctx.query || {}).done();
    const r = X.licence(role(ctx));
    if (r.named && r.checks) audit(ctx, 'm365audit.licence.view', 'licence-checks', { rows: Object.values(r.checks).reduce((a, l) => a + l.length, 0) });
    return r;
  }));
  api.route('GET', `${P}/m365-audit/export`, wrap(deps, 'operator', async (ctx) => {
    const q = body(ctx.query || {}).oneOf('table', ['mailbox-findings', 'mailbox-baseline', 'email-use', 'licence-checks'], { required: true }).oneOf('days', ['7', '30'], { def: '7' }).oneOf('period', ['7', '30', '90'], { def: '30' }).done();
    const r = await X.exportTable({ table: q.table, days: Number(q.days), period: Number(q.period) });
    audit(ctx, 'm365audit.export', q.table, { rows: r.rows, days: q.table.startsWith('mailbox') ? Number(q.days) : undefined, period: q.table === 'email-use' ? Number(q.period) : undefined });
    return r;
  }));
  api.route('PUT', `${P}/m365-audit/settings`, wrap(deps, 'admin', (ctx) => {
    const r = X.putSettings(ctx.body); audit(ctx, 'm365audit.settings', 'm365-audit', { changed: r.changed }); return r;
  }));
  api.route('POST', `${P}/m365-audit/ask`, wrap(deps, 'operator', async (ctx) => {
    const r = await X.ask(ctx.body, { user: ctx.user, role: role(ctx) });
    audit(ctx, 'm365audit.ask', 'ai-m365-audit', { tools: r.tools, injection_signals: r.injection_signals.length });
    return r;
  }));

  if ((cfg.m365_audit || {}).enabled === false || deps.noTimers || deps.m365AuditEngine) return;
  const job = guard('m365audit.read', () => X.tick());
  const every = () => Math.max(6, Number(X.settings().read_hours) || 12) * H;
  const loop = (ms) => { const t = setTimeout(async () => { try { await job(); } finally { loop(every()); } }, ms); if (t.unref) t.unref(); };
  let first = 120000;
  try { const last = X.lastAt(); if (Number.isFinite(last) && Date.now() - last < every()) first = Math.max(120000, every() - (Date.now() - last)); } catch (e) { log.warn('m365 audit: last read time not readable - reading in 2 minutes', { err: e.message }); }
  loop(first);
}

module.exports = { register, createM365Audit, analyseMailbox, emailUseFrom, licenceChecks, overlapsOf, quotaState, toCsv, REPORT_PATHS, KINDS, DEFAULTS, CONCEAL_HOW };
