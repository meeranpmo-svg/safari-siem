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
 *  4. "Ask about the audit": the AI over the views here with read-only tools filtered by role (util/ai-guard.js).
 *  5. MAILBOX USAGE AUDIT, three lists of indicators for a person to review (not proof), over a window of 30 / 90 / 180 days:
 *       internal-only    internal senders with at least internal_only_min_sent messages where EVERY recipient was in the company's
 *                        own domains - from the Exchange Online message trace the SIEM stores (collect/m365-mailtrace.js -> parse/m365.js
 *                        messageTrace: src_type m365, host exchange-mailflow, user = sender, target_user = recipient), AGGREGATED IN
 *                        ClickHouse per sender (never fetchEvents: 90 days of mail is far more than the event store's 100000 cap);
 *                        distribution-list expansion rows (mail-expanded) are left out; messages = distinct message_id, else rows.
 *                        The coverage (earliest trace event in the window) is reported: a "90 days" claim on 20 days of trace is wrong.
 *       licensed-silent  licensed USER mailboxes (not shared / resource) in the Graph mailbox report that sent nothing in the trace
 *                        window AND whose Graph send count is 0 or empty - each row says which source(s) it rests on
 *       idle             mailboxes with no activity for idle_tiers days (default 90 / 180 / 365) or never used, with the type, licence,
 *                        size and last sign-in; the licensed ones are the money (linked to the licence audit)
 *     Internal domains: config m365.internal_domains plus the brand domain; when none is configured, the domains of the Graph users'
 *     sign-in names are added (and the page says to set m365.internal_domains).
 *
 * PDPL: names / addresses are shown to OPERATORS and above, and every read that shows them is audited; a viewer sees counts.
 *   GET  {P}/m365-audit/status              viewer    what is collected / read, what to enable, settings
 *   GET  {P}/m365-audit/mailbox             viewer    ?days=7|30 &kind &severity   counts; findings + names for operators (audited)
 *   GET  {P}/m365-audit/email-use           viewer    ?period=7|30|90              counts, charts; mailboxes for operators (audited)
 *   POST {P}/m365-audit/email-use/read      operator  read the Graph reports now                                    audited
 *   GET  {P}/m365-audit/licence             viewer    cross-checks + AD summary counts; names for operators (audited)
 *   GET  {P}/m365-audit/mail-usage          viewer    ?window=30|90|180            counts; the three lists with names for operators (audited)
 *   GET  {P}/m365-audit/export              operator  ?table=mailbox-findings|mailbox-baseline|email-use|licence-checks|internal-only|
 *                                                     licensed-silent|idle-mailboxes &days &period &window   CSV, audited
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
const { createMemo } = require('./qmemo');

const H = 3600000, DAY = 24 * H, RIYADH = 3 * H, MB = 1048576;
const RANK = { viewer: 0, analyst: 1, operator: 2, admin: 3 };
const SEV = { critical: 4, high: 3, medium: 2, low: 1 };
const SEVS = ['critical', 'high', 'medium', 'low'];
const KINDS = ['non-owner-access', 'access-volume', 'permission', 'forwarding', 'inbox-rule', 'audit-off', 'purge', 'ediscovery'];
const DEFAULTS = { inactive_days: 90, near_quota_pct: 90, bulk_delete_items: 100, z_threshold: 3.5, min_access: 20, baseline_days: 28, keep_days: 400, read_hours: 12, internal_only_min_sent: 5, idle_tiers: [90, 180, 365], delegate_many: 10 };
const MAIL_WINDOWS = [30, 90, 180], SENDER_MAX = 20000, DOMAIN_RE = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/;
const USAGE_TABLES = ['internal-only', 'licensed-silent', 'idle-mailboxes'], SHARING_TABLES = ['shared-mailboxes', 'forwarding', 'delegation'];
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
  trace: 'Exchange Online message trace is not collected - connect Microsoft 365 in the Integration Hub (message trace): the SIEM\'s app registration (tenant, client ID, secret or certificate) with the Microsoft Graph application permission ExchangeMessageTrace.Read.All and admin consent, and m365.mailtrace not set to false. The SIEM keeps the trace from the day collection starts (Microsoft itself keeps 10 days).',
  domains: 'The company\'s own mail domains are not known - set m365.internal_domains (the tenant\'s accepted domains, e.g. in Exchange admin center, Mail flow, Accepted domains) in the SIEM settings.',
};
const MAIL_NOTE = 'Indicators for a person to review, not proof: a role that only works inside the company, leave, a shared or delegated mailbox or a second address explains many of them. Decide with the person and their manager.';
const CONSIDER = ['Whether this person needs to send mail outside the company at all - ask them and their manager.',
  'If company policy is that some roles mail only internally, a transport rule (Exchange admin center, Mail flow, Rules) that restricts external sending for them - a decision for the mail owner, not this page.',
  'Whether a lighter licence (for example an Exchange-only or frontline plan) covers what they use - see the licence audit.'];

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

/* ---------------------------------------------------------------- mailbox usage audit (pure) */
const tiersOf = (st) => { const t = (Array.isArray(st && st.idle_tiers) ? st.idle_tiers : []).map(Number).filter((x) => Number.isInteger(x) && x > 0).sort((a, b) => a - b); return t.length ? t : DEFAULTS.idle_tiers.slice(); };
const lastOf = (m) => [m.last_activity, m.act && m.act.d90 && m.act.d90.last, m.act && m.act.d30 && m.act.d30.last].filter(Boolean).sort().pop() || null;
// the company's own domains: configured (plus the brand domain); with none configured, the domains of the Graph users' sign-in names
// are added. Only plain DNS names, at most 50.
function mailDomainsOf({ configured, brand, users }) {
  const ok = (d) => DOMAIN_RE.test(d) && d.length <= 200, conf = (configured || []).map(lc).filter(ok);
  const set = new Set(conf.concat(brand ? [lc(brand)] : []).filter(ok));
  let source = conf.length ? 'configured' : set.size ? 'brand' : 'none';
  if (!conf.length) {
    const before = set.size;
    for (const u of users || []) { if (u.guest || /#ext#/i.test(String(u.upn || ''))) continue; const d = domainOf(u.upn); if (d && ok(d)) set.add(d); }
    if (set.size > before) source = before ? 'brand+graph-users' : 'graph-users';
  }
  return { domains: [...set].slice(0, 50), source };
}
/*
 * The three lists from what was read: trace = { state, note, first, n, senders: [{ sender, msgs, ext_rows, ext_domains, int_domains, last }],
 * truncated } (aggregated in the database), rows = the Graph mailbox rows (emailUseFrom), users = the Graph users. Names are left in;
 * the engine removes them for a viewer.
 */
function mailUsageFrom({ now, window, settings: st0, trace, rows, users, concealed, graphRead }) {
  const st = Object.assign({}, DEFAULTS, st0 || {}), from = now - window * DAY, tiers = tiersOf(st), minSent = st.internal_only_min_sent;
  const U = new Map((users || []).map((u) => [lc(u.upn), u]));
  const person = (upn) => { const u = U.get(upn); return { upn: s(upn, 200), name: u ? s(u.name, 200) : '', dept: u ? s(u.dept, 120) : '', skus: u ? (u.skus || []).map((x) => s(x, 60)).slice(0, 20) : [], licensed: u ? (u.lic || 0) > 0 : null, last_signin: u && u.last !== undefined ? u.last || null : undefined }; };
  const tok = !!(trace && trace.state === 'ok');
  // coverage: the earliest trace event in the window; a later start means the counts cover fewer days than the window
  let cov = null;
  if (tok) {
    const partial = trace.first > from + DAY, days = partial ? Math.max(1, Math.ceil((now - trace.first) / DAY)) : window;
    cov = { covered_from: iso(trace.first), covered_days: days, partial,
      note: partial ? 'The message trace reaches back only to ' + iso(trace.first).slice(0, 10) + ' - ' + days + ' of the ' + window + ' days. Counts cover those ' + days + ' days, not ' + window + '.' : null };
  }
  const span = cov ? (cov.partial ? cov.covered_days + ' days (trace since ' + cov.covered_from.slice(0, 10) + ')' : window + ' days') : window + ' days';
  // 1. only mails internal addresses
  const io = { state: tok ? 'ok' : trace ? trace.state : 'not_collected', note: tok ? null : trace && trace.note, min_sent: minSent, consider: CONSIDER, rows: [] };
  if (tok) {
    for (const x of trace.senders) {
      if (x.ext_rows > 0 || x.msgs < minSent) continue;
      const doms = (x.int_domains || []).map((d) => s(d, 200)).filter(Boolean);
      io.rows.push(Object.assign(person(x.sender), { sent: x.msgs, window, covered_days: cov.covered_days, last_sent: iso(x.last), domains: doms,
        reason: x.msgs + ' message' + (x.msgs === 1 ? '' : 's') + ' in ' + span + ', all to ' + (doms.join(', ') || 'the company\'s own domains') }));
    }
    io.rows.sort((a, b) => b.sent - a.sent || a.upn.localeCompare(b.upn));
    if (trace.truncated) io.note = 'More than ' + SENDER_MAX + ' senders in the window: only the ' + SENDER_MAX + ' busiest were checked.';
  }
  // 2. licensed, but sent nothing: both sources, each row says which it rests on
  const gkey = window >= 90 ? 'd90' : 'd30', glabel = 'Graph email activity (' + (gkey === 'd90' ? 90 : 30) + ' days)';
  const ls = { state: 'ok', note: null, rows: [] };
  if (!graphRead) { ls.state = 'not_read'; ls.note = 'The Graph mailbox report is not read yet - Email use, Read now (Reports.Read.All).'; }
  else if (concealed) { ls.state = 'concealed'; ls.note = CONCEAL_HOW; }
  else if (!U.size) { ls.state = 'no_users'; ls.note = 'Licences are not readable: ' + HOW.users; }
  else {
    const sent = new Map(tok ? trace.senders.map((x) => [x.sender, x.msgs]) : []);
    for (const m of rows || []) {
      if (!/^user/i.test(m.type || '')) continue;
      const u = U.get(m.upn); if (!u || !((u.lic || 0) > 0)) continue;
      const g = m.act && m.act[gkey] ? m.act[gkey].sent : null, t = tok ? sent.get(m.upn) || 0 : null;
      if ((t != null && t > 0) || (g != null && g > 0) || (t == null && g == null)) continue;
      const source = t != null && g != null ? 'both' : t != null ? 'trace' : 'graph';
      const by = source === 'both' ? 'message trace (' + span + ') and ' + glabel : source === 'trace' ? 'message trace only (' + span + '); the Graph report has no send count' : glabel + ' only; the message trace is not collected';
      ls.rows.push(Object.assign(person(m.upn), { type: s(m.type, 40), created: m.created || null, sent_trace: t, sent_graph: g, source, size_mb: m.size_mb, last_activity: lastOf(m),
        new_mailbox: !!(m.created && Date.parse(m.created) > from), reason: 'licensed (' + (u.skus || []).join(', ') + ') and no message sent - ' + by }));
    }
    ls.rows.sort((a, b) => (b.skus.length - a.skus.length) || a.upn.localeCompare(b.upn));
    if (!tok) ls.note = 'The message trace cannot be used here (' + (trace && trace.note ? trace.note : HOW.trace) + '), so this list rests on the Graph report alone.';
  }
  // 3. not used for a long time, by tier, and never used (a mailbox created less than the first tier ago is new, not idle)
  const id = { state: graphRead ? 'ok' : 'not_read', note: graphRead ? null : ls.note, tiers, rows: [] };
  if (graphRead) {
    for (const m of rows || []) {
      const last = lastOf(m), u = U.get(m.upn);
      let days = null, tier;
      if (!last) { if (m.created && Date.parse(m.created) > now - tiers[0] * DAY) continue; tier = 'never'; }
      else { days = Math.floor((now - Date.parse(last)) / DAY); if (!(days >= tiers[0])) continue; tier = String(tiers.filter((x) => x <= days).pop()); }
      id.rows.push(Object.assign(person(m.upn), { type: s(m.type, 40), size_mb: m.size_mb, items: m.items, created: m.created || null, last_activity: last, days_idle: days, tier,
        reason: tier === 'never' ? 'no activity recorded since the mailbox was created' + (m.created ? ' (' + String(m.created).slice(0, 10) + ')' : '') : 'no activity for ' + days + ' days (last ' + String(last).slice(0, 10) + ')' }));
    }
    id.rows.sort((a, b) => (b.days_idle == null ? Infinity : b.days_idle) - (a.days_idle == null ? Infinity : a.days_idle) || a.upn.localeCompare(b.upn));
  }
  const idle = {}; for (const x of tiers) idle[x] = id.rows.filter((r) => r.days_idle != null && r.days_idle >= x).length;
  const kpis = { internal_only: tok ? io.rows.length : null, licensed_silent: ls.state === 'ok' ? ls.rows.length : null, idle, never: graphRead ? id.rows.filter((r) => r.tier === 'never').length : null,
    idle_licensed: graphRead ? id.rows.filter((r) => r.licensed).length : null };
  return { window, coverage: cov, kpis, internal_only: io, licensed_silent: ls, idle: id };
}

/* ---------------------------------------------------------------- shared mailboxes, forwarding & delegation (pure) */
const ADDR_RE = /^[a-z0-9._%+'-]{1,64}@[a-z0-9.-]{1,190}\.[a-z]{2,24}$/;
const RIGHTS = ['FullAccess', 'SendAs', 'SendOnBehalf'];
const EXO_HOW = 'No Exchange Online inventory has reached the SIEM. Set up Exchange Online PowerShell in IT Asset Management (HR Offboarding, Exchange Online settings): '
  + 'an Entra ID app registration with the Office 365 Exchange Online application permission Exchange.ManageAsApp (admin consent), an Exchange role for its service principal - '
  + 'a read-only role is enough here: "View-Only Recipients" and "View-Only Configuration" - its certificate (.pfx) on the platform server, PowerShell 7 (pwsh) and the ExchangeOnlineManagement module 3.x. '
  + 'IT Asset Management then reads the mailboxes, permissions and forwarding daily (or Read now there) and sends them here.';
// the inventory IT Asset Management sends (engine/exo-inventory.js there): every list bounded, every entry checked, a bad entry is a
// 400 naming it; fields not declared are dropped
function checkInventory(b0) {
  const b = body(b0).oneOf('state', ['ok', 'not_configured'], { required: true }).str('at', { required: true, max: 40 }).str('by', { max: 120 }).str('how', { max: 2000 }).str('scope', { max: 40 })
    .list('mailboxes', { max: 50000 }).list('permissions', { max: 200000 }).int('perm_read', { min: 0, max: 50000 }).int('perm_total', { min: 0, max: 50000 }).int('perm_failed', { min: 0, max: 50000 })
    .bool('partial').bool('capped').bool('account_disabled_read').int('took_s', { min: 0, max: 100000 }).done();
  if (Number.isNaN(Date.parse(b.at))) throw new HttpError(400, 'at must be a time');
  const t = b0.tenant && typeof b0.tenant === 'object' ? b0.tenant : {}, e = b0.errors && typeof b0.errors === 'object' ? b0.errors : {};
  const addr = (v, f) => { const a = lc(v); if (a && !ADDR_RE.test(a)) throw new HttpError(400, f + ' must be a mail address'); return a; };
  const mailboxes = (b.mailboxes || []).map((m, i) => {
    if (!m || typeof m !== 'object') throw new HttpError(400, 'mailboxes[' + i + '] must be an object');
    const f = 'mailboxes[' + i + ']', address = addr(m.address, f + '.address'), upn = addr(m.upn, f + '.upn');
    if (!address && !upn) throw new HttpError(400, f + ' needs an address or a upn');
    const fwd = m.fwd && typeof m.fwd === 'object' ? { address: addr(m.fwd.address, f + '.fwd.address'), type: s(m.fwd.type, 60), raw: s(m.fwd.raw, 200) } : null;
    return { upn, address, name: s(m.name, 200), type: s(m.type, 60), fwd_smtp: addr(m.fwd_smtp, f + '.fwd_smtp'), fwd, keep_copy: m.keep_copy === true,
      send_on_behalf: (Array.isArray(m.send_on_behalf) ? m.send_on_behalf : []).slice(0, 50).map((x, j) => ({ address: addr(x && x.address, f + '.send_on_behalf[' + j + '].address'), raw: s(x && x.raw, 200), type: s(x && x.type, 60) })),
      hidden: m.hidden === true, audit: m.audit !== false, created: m.created && !Number.isNaN(Date.parse(m.created)) ? iso(Date.parse(m.created)) : null, archive: s(m.archive, 40), disabled: typeof m.disabled === 'boolean' ? m.disabled : null };
  });
  const permissions = (b.permissions || []).map((x, i) => {
    if (!x || typeof x !== 'object' || !['FullAccess', 'SendAs'].includes(x.right)) throw new HttpError(400, 'permissions[' + i + '].right must be FullAccess or SendAs');
    const mbx = addr(x.mailbox, 'permissions[' + i + '].mailbox'), user = s(lc(x.user), 320);
    if (!mbx || !user) throw new HttpError(400, 'permissions[' + i + '] needs a mailbox and a user');
    return { mailbox: mbx, user, right: x.right };
  });
  const tenant = { remote_domains: Array.isArray(t.remote_domains) ? t.remote_domains.slice(0, 200).map((x) => ({ domain: s(x && x.domain, 200), auto_forward: !!(x && x.auto_forward) })) : null,
    outbound_policies: Array.isArray(t.outbound_policies) ? t.outbound_policies.slice(0, 100).map((x) => ({ name: s(x && x.name, 200), mode: s(x && x.mode, 40), default: !!(x && x.default) })) : null };
  const errors = {}; for (const k of ['permissions', 'tenant']) if (e[k]) errors[k] = s(e[k], 300);
  return Object.assign(b, { mailboxes, permissions, tenant, errors });
}
const grantKey = (g) => g.mailbox + '|' + g.user + '|' + g.right;
/*
 * The three lists from the inventory and what the SIEM already reads: users = Graph users ({upn, name, enabled, lic, skus}), ad(upn) the
 * AD snapshot, rows = the Graph mailbox report rows (size, archive, last activity), rules = inbox-rule findings from the audit log,
 * history = [{id: day, keys}] the daily grant lists (oldest first, today's included), protectedSet = config m365.protected_accounts.
 */
function sharingFrom({ inv, users, ad, rows, rules, domains, protectedSet, history, now, st }) {
  const U = new Map((users || []).map((u) => [lc(u.upn), u])), R = new Map((rows || []).map((m) => [m.upn, m]));
  const M = new Map(); for (const m of inv.mailboxes) { if (m.address) M.set(m.address, m); if (m.upn) M.set(m.upn, m); }
  const internal = (a) => { const d = domainOf(a); return !!d && domains.some((x) => d === x || d.endsWith('.' + x)); };
  const cut = new Date(now - st.inactive_days * DAY).toISOString().slice(0, 10), usersRead = U.size > 0;
  // who a delegate / target is: a Graph user (enabled or not), disabled in AD, a mailbox in the inventory, or not found at all
  const stateOf = (who) => {
    const a = lc(who), u = U.get(a), x = ad ? ad(a) : null, m = M.get(a);
    if (u && u.enabled === false) return { state: 'disabled', why: 'disabled in Entra ID' };
    if (x && x.disabled) return { state: 'disabled', why: 'disabled in Active Directory' };
    if (u || m) return { state: 'ok', why: '' };
    if (!ADDR_RE.test(a)) return { state: 'unresolved', why: 'not a mail address (a group or an old name) - check it in Exchange' };
    return usersRead ? { state: 'missing', why: 'no such user or mailbox (deleted or left?)' } : { state: 'unknown', why: '' };
  };
  // the grants: FullAccess / SendAs read from the permissions, SendOnBehalf from the mailboxes
  const grants = inv.permissions.map((g) => ({ mailbox: g.mailbox, user: g.user, right: g.right }));
  for (const m of inv.mailboxes) for (const x of m.send_on_behalf) grants.push({ mailbox: m.address || m.upn, user: x.address || lc(x.raw), right: 'SendOnBehalf' });
  const keys = new Set(grants.map(grantKey)), prior = (history || []).filter((h) => h.id < riyadhDay(Date.parse(inv.at)));
  const prev = prior.length ? new Set(prior[prior.length - 1].keys) : null, firstSeen = new Map();
  for (const h of history || []) for (const k of h.keys) if (!firstSeen.has(k)) firstSeen.set(k, h.id);
  const perUser = new Map(); for (const g of grants) { const x = perUser.get(g.user) || perUser.set(g.user, new Set()).get(g.user); x.add(g.mailbox); }
  const protectedOf = (mbx) => { const m = M.get(mbx); return protectedSet.has(mbx) || (m && (protectedSet.has(m.upn) || protectedSet.has(m.address))); };
  const delegation = grants.map((g) => {
    const ds = stateOf(g.user), m = M.get(g.mailbox), many = (perUser.get(g.user) || new Set()).size, flags = [], reasons = [];
    if (ds.state === 'disabled' || ds.state === 'missing') { flags.push('orphaned'); reasons.push(g.user + ' holds ' + g.right + ' on ' + g.mailbox + ' but is ' + ds.why); }
    if (ds.state === 'unresolved') reasons.push(ds.why);
    if (many >= st.delegate_many) { flags.push('many'); reasons.push(g.user + ' has access to ' + many + ' mailboxes (threshold ' + st.delegate_many + ')'); }
    if (g.right === 'SendAs' && protectedOf(g.mailbox)) { flags.push('protected-sendas'); reasons.push('SendAs on a protected (executive / VIP) mailbox: mail from ' + g.mailbox + ' can be sent by ' + g.user); }
    const fs0 = firstSeen.get(grantKey(g)) || null;
    if (prev && !prev.has(grantKey(g))) { flags.push('new'); reasons.push('new since the last snapshot (' + prior[prior.length - 1].id + ')'); }
    const sev = flags.includes('protected-sendas') || flags.includes('orphaned') ? 'high' : flags.length ? 'medium' : 'low';
    return { mailbox: g.mailbox, mailbox_name: m ? m.name : '', mailbox_type: m ? m.type : '', user: g.user, user_name: (U.get(g.user) || {}).name || '', right: g.right, delegate_state: ds.state, mailboxes_for_user: many, first_seen: fs0, flags, severity: sev, reasons };
  }).sort((a, b) => SEV[b.severity] - SEV[a.severity] || a.mailbox.localeCompare(b.mailbox) || a.user.localeCompare(b.user));
  const removed = prev ? [...prev].filter((k) => !keys.has(k)).map((k) => { const [mailbox, user, right] = k.split('|'); return { mailbox, user, right, last_seen: prior[prior.length - 1].id }; }) : [];
  // shared mailboxes
  const shared = inv.mailboxes.filter((m) => /^SharedMailbox$/i.test(m.type)).map((m) => {
    const id = m.address || m.upn, u = U.get(m.upn) || U.get(m.address), r = R.get(m.upn) || R.get(m.address), flags = [], reasons = [];
    const ds = delegation.filter((g) => g.mailbox === id), orphans = ds.filter((g) => g.flags.includes('orphaned'));
    const signIn = u ? u.enabled !== false : m.disabled === false ? true : null;
    if (signIn) { flags.push('sign-in'); reasons.push('its account can sign in - block sign-in for a shared mailbox (Microsoft 365 admin center, the user, Block sign-in)'); }
    const lic = u ? (u.lic || 0) > 0 : null, size = r ? r.size_mb : null, arch = (r && r.has_archive) || /^active$/i.test(m.archive), needs = (size || 0) > 50 * 1024 || arch;
    if (lic) { flags.push('licensed'); reasons.push(needs ? 'holds a licence - needed here (' + (arch ? 'archive on' : 'over 50 GB') + ')' : 'holds a licence it does not need (under 50 GB, no archive) - see the licence cross-check'); }
    else if (needs && lic === false) { flags.push('needs-licence'); reasons.push('over 50 GB or with an archive but no licence'); }
    if (!ds.length) { flags.push('no-delegate'); reasons.push(inv.partial ? 'no delegate read (the permission read was partial)' : 'nobody has FullAccess, SendAs or SendOnBehalf - who reads it?'); }
    if (orphans.length) { flags.push('orphaned'); reasons.push(orphans.length + ' delegate(s) disabled or gone: ' + orphans.map((g) => g.user).slice(0, 5).join(', ')); }
    const last = r ? lastOf(r) : null;
    if (r && (!last || last < cut)) { flags.push('inactive'); reasons.push(last ? 'no activity since ' + String(last).slice(0, 10) : 'no activity recorded'); }
    return { mailbox: id, name: m.name, sign_in: signIn, licensed: lic, skus: u ? (u.skus || []).slice(0, 20) : [], size_mb: size, archive: !!arch, last_activity: last, hidden: m.hidden,
      full_access: ds.filter((g) => g.right === 'FullAccess').map((g) => g.user), send_as: ds.filter((g) => g.right === 'SendAs').map((g) => g.user), send_on_behalf: ds.filter((g) => g.right === 'SendOnBehalf').map((g) => g.user),
      flags, severity: flags.includes('sign-in') || flags.includes('orphaned') ? 'high' : flags.length ? 'medium' : 'low', reasons };
  }).sort((a, b) => SEV[b.severity] - SEV[a.severity] || a.mailbox.localeCompare(b.mailbox));
  // forwarding, current state
  const forwarding = inv.mailboxes.filter((m) => m.fwd_smtp || m.fwd).map((m) => {
    const target = m.fwd_smtp || (m.fwd && m.fwd.address) || '', how = m.fwd_smtp ? 'ForwardingSmtpAddress' : 'ForwardingAddress', flags = [], reasons = [];
    const ext = !!target && !internal(target), gone = m.fwd && !m.fwd_smtp && (/^not-found$/i.test(m.fwd.type) || !m.fwd.address);
    if (ext) { flags.push('external'); reasons.push('forwards outside the company to ' + target); }
    if (gone) { flags.push('no-recipient'); reasons.push('forwards to a recipient that does not exist (' + (m.fwd.raw || '?') + ')'); }
    else if (target && !ext) { const ts = stateOf(target); if (ts.state === 'disabled') { flags.push('disabled-target'); reasons.push('forwards to ' + target + ', ' + ts.why); } }
    reasons.push(m.keep_copy ? 'a copy stays in the mailbox' : 'no copy kept in the mailbox (the owner may not see the mail)');
    return { mailbox: m.address || m.upn, name: m.name, type: m.type, target: target || (m.fwd && m.fwd.raw) || '', how, external: ext, keep_copy: m.keep_copy, flags,
      severity: ext ? 'high' : flags.length ? 'medium' : 'low', reasons };
  }).sort((a, b) => SEV[b.severity] - SEV[a.severity] || a.mailbox.localeCompare(b.mailbox));
  // the tenant-wide answer to "is forwarding outside allowed at all?"
  const T = inv.tenant || {}, star = (T.remote_domains || []).find((d) => d.domain === '*'), pol = (T.outbound_policies || []).find((p) => p.default) || (T.outbound_policies || [])[0];
  const policy = !T.remote_domains && !T.outbound_policies ? { read: false, note: 'The tenant forwarding policy was not read (the Exchange role needs "View-Only Configuration").' }
    : { read: true, remote_default_auto_forward: star ? star.auto_forward : null, outbound_mode: pol ? pol.mode : null, policies: T.outbound_policies, remote_domains: T.remote_domains,
      note: pol && /^off$/i.test(pol.mode) ? 'Automatic external forwarding is OFF in the outbound spam filter policy: external forwarding set on a mailbox is blocked at send time (still a sign of intent).'
        : pol && /^on$/i.test(pol.mode) ? 'Automatic external forwarding is ON in the outbound spam filter policy: forwarding outside the company is delivered.'
          : pol ? 'Outbound spam filter policy: AutoForwardingMode ' + pol.mode + ' (Automatic means Microsoft blocks automatic external forwarding by default).' : null };
  const ruleFwd = (rules || []).filter((f) => f.kind === 'inbox-rule' && f.detail && Array.isArray(f.detail.to) && f.detail.to.length)
    .map((f) => ({ mailbox: f.mailbox, actor: f.actor, to: f.detail.to, external: f.detail.external || [], rule: f.detail.rule || null, last: f.last, severity: f.severity, source: 'seen in the audit log' }));
  const kpis = { shared: shared.length, shared_sign_in: shared.filter((x) => x.flags.includes('sign-in')).length, shared_licensed: shared.filter((x) => x.flags.includes('licensed')).length,
    shared_no_delegate: shared.filter((x) => x.flags.includes('no-delegate')).length, shared_inactive: shared.filter((x) => x.flags.includes('inactive')).length,
    forwarding: forwarding.length, forwarding_external: forwarding.filter((x) => x.external).length, forwarding_bad_target: forwarding.filter((x) => x.flags.includes('no-recipient') || x.flags.includes('disabled-target')).length,
    rule_forwarding: ruleFwd.length, grants: delegation.length, orphaned: delegation.filter((g) => g.flags.includes('orphaned')).length, many: new Set(delegation.filter((g) => g.flags.includes('many')).map((g) => g.user)).size,
    protected_sendas: delegation.filter((g) => g.flags.includes('protected-sendas')).length, new_grants: prev ? delegation.filter((g) => g.flags.includes('new')).length : null, removed_grants: prev ? removed.length : null };
  return { kpis, shared, forwarding, rule_forwarding: ruleFwd, policy, delegation, removed, compared_with: prior.length ? prior[prior.length - 1].id : null };
}

/* ---------------------------------------------------------------- CSV (export) */
// a cell that starts with = + - @ (or a tab / CR) is prefixed with ' so a spreadsheet never runs it as a formula
const cell = (v) => { let x = v == null ? '' : Array.isArray(v) ? v.join('; ') : typeof v === 'object' ? JSON.stringify(v) : String(v); if (/^[=+\-@\t\r]/.test(x)) x = "'" + x; return /[",\r\n]/.test(x) ? '"' + x.replace(/"/g, '""') + '"' : x; };
function toCsv(head, rows) { return '﻿' + [head.map(cell).join(','), ...rows.map((r) => r.map(cell).join(','))].join('\r\n') + '\r\n'; }

/* ---------------------------------------------------------------- the engine */
function createM365Audit({ state, graph, search, identity, config, log, now: nowFn, collector, sdk, ch, db: dbName, mailTrace, brandDomain } = {}) {
  if (!state) throw new Error('m365 audit needs state');
  const L = log || { info() {}, warn() {}, error() {}, every() {} }, now = nowFn || Date.now, cfg = config || {};
  const snapC = state.collection('m365aud_mail'), daily = state.collection('m365aud_daily'), conf = state.collection('m365aud_settings');
  const settings = () => Object.assign({}, DEFAULTS, cfg.m365_audit || {}, (conf.get('s') || {}).v || {});
  const internal = () => ((cfg.m365 || {}).internal_domains || []).concat(ZYB_ORG.domain ? [ZYB_ORG.domain] : []);
  const cache = new Map(); let running = null;
  const db = dbName || ((cfg.clickhouse || {}).database) || 'siem';
  const exoC = state.collection('m365aud_exo'), grantsC = state.collection('m365aud_grants');
  // the message-trace aggregation is shared for 5 minutes (mail volume moves slowly) and by callers arriving at the same moment
  const traceMemo = createMemo({ ttl: 300000, max: 50, now });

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

  // ---- mailbox usage audit
  function traceCollector() {
    let st = null;
    if (mailTrace) { try { st = mailTrace(); } catch (e) { L.every('m365aud-mt', 600000, 'warn', 'm365 audit: message trace collector status not readable', { err: e.message }); } }
    if (!st || st.enabled === false || st.ready === false) return { collected: false, how: HOW.trace + (st && st.enabled === false ? ' (it is switched off: m365.mailtrace is false)' : '') + (st && (st.missing || []).length ? ' Missing: ' + st.missing.map((x) => s(x, 80)).join('; ') + '.' : '') };
    return { collected: true, last_poll_at: st.last_poll_at || null, last_error: s(st.last_error, 300) || null };
  }
  // per sender, IN THE DATABASE: every value a parameter, time-bounded, tagged, read-only, at most SENDER_MAX senders
  async function traceRead(window, domains) {
    if (!ch || typeof ch.query !== 'function') return { state: 'no_store', note: 'The event store (ClickHouse) is not available on this SIEM, so the message trace cannot be read.' };
    const col = traceCollector();
    return traceMemo.get(window + '|' + domains.join(','), async () => {
      const to = now(), from = to - window * DAY, T = `${db}.events`;
      const p = { t_from: { type: 'Int64', value: from }, t_to: { type: 'Int64', value: to }, d: { type: 'Array(String)', value: domains }, lim: { type: 'UInt32', value: SENDER_MAX } };
      const W = "ts >= fromUnixTimestamp64Milli({t_from:Int64}) AND ts < fromUnixTimestamp64Milli({t_to:Int64}) AND src_type = 'm365' AND host = 'exchange-mailflow'";
      const DOM = (c) => `lower(substring(${c}, position(${c}, '@') + 1))`, IN = (c) => `arrayExists(x -> (${DOM(c)} = x OR endsWith(${DOM(c)}, concat('.', x))), {d:Array(String)})`;
      const q = (tag, sql) => ch.query(`/*q:${tag}*/ ` + sql, p, { readonly: true, timeout_ms: 90000, settings: { max_execution_time: 80 } });
      let cov, snd;
      try {
        [cov, snd] = await Promise.all([
          q('m365aud_trace_cov', `SELECT count() AS n, toUnixTimestamp64Milli(min(ts)) AS first FROM ${T} WHERE ${W} AND action != 'mail-expanded'`),
          q('m365aud_trace_senders', `SELECT user AS sender, uniqExactIf(fields['message_id'], fields['message_id'] != '') + countIf(fields['message_id'] = '') AS msgs, `
            + `countIf(NOT ${IN('target_user')}) AS ext_rows, uniqExactIf(${DOM('target_user')}, NOT ${IN('target_user')}) AS ext_domains, groupUniqArrayIf(5)(${DOM('target_user')}, ${IN('target_user')}) AS int_domains, `
            + `toUnixTimestamp64Milli(max(ts)) AS last FROM ${T} WHERE ${W} AND action != 'mail-expanded' AND position(user, '@') > 0 AND position(target_user, '@') > 0 AND ${IN('user')} `
            + 'GROUP BY sender ORDER BY msgs DESC LIMIT {lim:UInt32}'),
        ]);
      } catch (e) {
        L.every('m365aud-trace', 600000, 'warn', 'm365 audit: message trace aggregation failed', { err: s(e.message, 300), window });
        throw new HttpError(503, 'the event store did not answer the message trace query - try again in a minute');
      }
      const n = Number((cov[0] || {}).n) || 0;
      if (!n) return col.collected ? { state: 'no_events', note: 'The message trace collector is running but no trace has reached the SIEM in the last ' + window + ' days.' + (col.last_error ? ' Last pull failed: ' + col.last_error : '') + (col.last_poll_at ? ' Last pull ' + String(col.last_poll_at).slice(0, 16).replace('T', ' ') + ' UTC.' : '') }
        : { state: 'not_collected', note: col.how };
      const senders = snd.map((r) => ({ sender: lc(r.sender), msgs: Number(r.msgs) || 0, ext_rows: Number(r.ext_rows) || 0, ext_domains: Number(r.ext_domains) || 0, int_domains: Array.isArray(r.int_domains) ? r.int_domains.map(lc) : [], last: Number(r.last) || null }));
      return { state: 'ok', n, first: Number((cov[0] || {}).first) || from, senders, truncated: snd.length >= SENDER_MAX };
    });
  }
  async function mailUsage(role, window) {
    const st = settings(), named = (RANK[role] || 0) >= RANK.operator, gu = graphUsers(), snap = snapC.get('cur');
    const dm = mailDomainsOf({ configured: (cfg.m365 || {}).internal_domains, brand: brandDomain === undefined ? ZYB_ORG.domain : brandDomain, users: gu.users });
    const graphRead = !!(snap && snap.at), concealed = !!(snap && snap.concealed);
    // a failed trace query (already logged in traceRead) leaves the Graph lists answering; the page says the trace part failed
    const trace = dm.domains.length ? await traceRead(window, dm.domains).catch((e) => { if (e.code !== 503) throw e; return { state: 'failed', note: e.message }; }) : { state: 'no_domains', note: HOW.domains };
    const r = mailUsageFrom({ now: now(), window, settings: st, trace, rows: graphRead ? snap.rows : [], users: gu.users, concealed, graphRead });
    const canGraph = named && !concealed;
    const out = { state: 'ok', window, named, concealed, domains: dm.domains, domains_source: dm.source,
      domains_note: dm.source === 'configured' ? null : dm.source === 'none' ? HOW.domains : 'm365.internal_domains is not set: the company domains are taken from ' + (dm.source === 'brand' ? 'the brand domain' : 'the brand domain and the Graph users\' sign-in names') + ' (' + dm.domains.join(', ') + '). Set m365.internal_domains to the tenant\'s accepted domains to be sure.',
      trace: { state: r.internal_only.state, note: r.internal_only.state === 'ok' ? null : r.internal_only.note, events: trace.n || 0, truncated: !!trace.truncated }, coverage: r.coverage,
      graph: { read: graphRead, at: graphRead ? snap.at : null, refreshed: snap ? snap.refreshed || null : null, concealed, conceal_how: concealed ? CONCEAL_HOW : null, users_read: gu.ok, users_note: gu.ok ? null : gu.reason },
      kpis: r.kpis, settings: { internal_only_min_sent: st.internal_only_min_sent, idle_tiers: r.idle.tiers },
      internal_only: { state: r.internal_only.state, note: r.internal_only.note, min_sent: r.internal_only.min_sent, consider: r.internal_only.consider, count: r.internal_only.rows.length },
      licensed_silent: { state: r.licensed_silent.state, note: r.licensed_silent.note, count: r.licensed_silent.rows.length },
      idle: { state: r.idle.state, note: r.idle.note, tiers: r.idle.tiers, count: r.idle.rows.length },
      note: MAIL_NOTE + (named ? '' : ' Names are shown to operators and above (PDPL); every view of them is recorded.') };
    // the trace carries real addresses (never concealed); the Graph lists name people only while Microsoft does not conceal them
    if (named && r.internal_only.state === 'ok') out.internal_only.rows = r.internal_only.rows;
    if (canGraph && r.licensed_silent.state === 'ok') out.licensed_silent.rows = r.licensed_silent.rows;
    if (canGraph && r.idle.state === 'ok') out.idle.rows = r.idle.rows;
    return out;
  }

  // ---- shared mailboxes, forwarding & delegation (the inventory IT Asset Management reads from Exchange Online)
  function receiveInventory(b0) {
    const b = checkInventory(b0), t = now();
    if (b.state !== 'ok') { exoC.put(Object.assign({}, exoC.get('cur') || {}, { id: 'cur', status: { state: b.state, at: b.at, how: b.how ? s(b.how, 2000) : null, received: iso(t) } })); return { stored: false, state: b.state }; }
    exoC.put({ id: 'cur', inv: b, received: iso(t), status: { state: 'ok', at: b.at, received: iso(t) } });
    // the day's grant list: "new since yesterday" and "removed" from one snapshot to the next (changes outside the audit window too)
    const g = b.permissions.map(grantKey); for (const m of b.mailboxes) for (const x of m.send_on_behalf) g.push(grantKey({ mailbox: m.address || m.upn, user: x.address || lc(x.raw), right: 'SendOnBehalf' }));
    grantsC.put({ id: riyadhDay(Date.parse(b.at)), keys: [...new Set(g)], at: b.at });
    const keep = riyadhDay(t - 120 * DAY); for (const d of grantsC.all()) if (d.id < keep) grantsC.remove(d.id);
    return { stored: true, mailboxes: b.mailboxes.length, grants: g.length };
  }
  async function sharing(role) {
    const st = settings(), named = (RANK[role] || 0) >= RANK.operator, cur = exoC.get('cur');
    const base = { named, note: 'Indicators for a person to review, not proof: a delegate may be expected, a forward may be agreed. Nothing is changed here - remove access or forwarding through HR Offboarding (clear forwarding) or the Microsoft 365 mail administration proposals (four-eyes).' + (named ? '' : ' Names are shown to operators and above (PDPL); every view of them is recorded.'),
      links: { offboarding: 'hr-offboarding.html', mail_admin: 'm365-mail-admin.html', licences: 'm365-licences.html' }, settings: { delegate_many: st.delegate_many, inactive_days: st.inactive_days } };
    if (!cur || !cur.inv) {
      const sx = cur && cur.status;
      return Object.assign(base, { state: sx && sx.state === 'not_configured' ? 'not_configured' : 'not_received', how: sx && sx.how ? sx.how : EXO_HOW, last_report: sx ? sx.at : null });
    }
    const inv = cur.inv, gu = graphUsers(), snap = snapC.get('cur');
    const dm = mailDomainsOf({ configured: (cfg.m365 || {}).internal_domains, brand: brandDomain === undefined ? ZYB_ORG.domain : brandDomain, users: gu.users });
    const adLook = identity && typeof identity.lookup === 'function' && identity.size && identity.size() ? (upn) => identity.lookup(upn, '') : null;
    let rules = [], rulesNote = null;
    try { rules = (await mailbox(30)).findings; } catch (e) { rulesNote = 'Inbox-rule forwarding from the audit log is not available: ' + s(e.message, 200); L.every('m365aud-rules', 600000, 'warn', 'm365 audit: inbox-rule findings not read for the sharing view', { err: s(e.message, 200) }); }
    const prot = new Set((((cfg.m365 || {}).protected_accounts) || []).map(lc).filter((x) => ADDR_RE.test(x)));
    const r = sharingFrom({ inv, users: gu.users, ad: adLook, rows: snap && !snap.concealed ? snap.rows : [], rules, domains: dm.domains, protectedSet: prot,
      history: grantsC.all().sort((a, b) => a.id.localeCompare(b.id)), now: now(), st });
    const notes = [];
    if (inv.partial) notes.push(inv.perm_read + ' of ' + inv.perm_total + ' mailboxes\' permissions read (the read stops at its time limit) - delegates of the rest are not listed.');
    if (inv.capped) notes.push('The mailbox read stopped at its size limit: not every mailbox is listed.');
    if (inv.scope !== 'all') notes.push('Permissions are read for shared mailboxes and mailboxes that forward; an administrator can widen this to every mailbox in IT Asset Management (perm_scope all).');
    if (!gu.ok) notes.push('Microsoft Graph users are not read, so sign-in, licences and disabled delegates cannot be checked: ' + gu.reason);
    if (!adLook) notes.push('Without the Active Directory snapshot, accounts disabled only on-premises are not seen. ' + HOW.ad);
    if (!prot.size) notes.push('No protected (executive / VIP) accounts are set: add m365.protected_accounts to flag SendAs on them.');
    if (inv.errors && inv.errors.permissions) notes.push('Permissions not read: ' + inv.errors.permissions);
    if (rulesNote) notes.push(rulesNote);
    if (dm.source !== 'configured') notes.push('m365.internal_domains is not set: internal / external forwarding is judged by ' + dm.domains.join(', ') + '.');
    const out = Object.assign(base, { state: 'ok', at: inv.at, received: cur.received, scope: inv.scope, perm_read: inv.perm_read, perm_total: inv.perm_total, partial: !!inv.partial, mailboxes: inv.mailboxes.length,
      kpis: r.kpis, policy: r.policy, compared_with: r.compared_with, notes, domains: dm.domains, protected_set: prot.size > 0 });
    if (named) Object.assign(out, { shared: r.shared, forwarding: r.forwarding, rule_forwarding: r.rule_forwarding, delegation: r.delegation, removed: r.removed });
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
    if (SHARING_TABLES.includes(q.table)) {
      const v = await sharing('admin');
      if (v.state !== 'ok') throw new HttpError(409, 'nothing to export: ' + v.how);
      if (q.table === 'shared-mailboxes') return { rows: v.shared.length, filename: 'shared-mailboxes.csv', csv: toCsv(['Mailbox', 'Name', 'Severity', 'Flags', 'Can sign in', 'Licensed', 'Licences', 'Size MB', 'Archive', 'Last activity', 'FullAccess', 'SendAs', 'SendOnBehalf', 'Why'],
        v.shared.map((x) => [x.mailbox, x.name, x.severity, x.flags, x.sign_in == null ? '' : x.sign_in ? 'yes' : 'no', x.licensed == null ? '' : x.licensed ? 'yes' : 'no', x.skus, x.size_mb, x.archive ? 'yes' : 'no', x.last_activity, x.full_access, x.send_as, x.send_on_behalf, x.reasons])) };
      if (q.table === 'forwarding') return { rows: v.forwarding.length + v.rule_forwarding.length, filename: 'mailbox-forwarding.csv', csv: toCsv(['Mailbox', 'Name', 'Severity', 'Source', 'Forwards to', 'External', 'Keeps a copy', 'Why'],
        v.forwarding.map((x) => [x.mailbox, x.name, x.severity, x.how, x.target, x.external ? 'yes' : 'no', x.keep_copy ? 'yes' : 'no', x.reasons])
          .concat(v.rule_forwarding.map((x) => [x.mailbox, '', x.severity, 'inbox rule (seen in the audit log)', x.to, x.external.length ? 'yes' : 'no', '', x.rule ? 'rule ' + x.rule : '']))) };
      return { rows: v.delegation.length, filename: 'mailbox-delegation.csv', csv: toCsv(['Mailbox', 'Mailbox type', 'Delegate', 'Right', 'Delegate state', 'Mailboxes this delegate can open', 'First seen', 'Severity', 'Flags', 'Why'],
        v.delegation.map((x) => [x.mailbox, x.mailbox_type, x.user, x.right, x.delegate_state, x.mailboxes_for_user, x.first_seen, x.severity, x.flags, x.reasons])) };
    }
    if (USAGE_TABLES.includes(q.table)) {
      const v = await mailUsage('admin', q.window), w = q.window + 'd';
      if (q.table === 'internal-only') {
        if (!v.internal_only.rows) throw new HttpError(409, 'nothing to export: ' + (v.internal_only.note || ''));
        return { rows: v.internal_only.rows.length, filename: 'internal-only-senders-' + w + '.csv', csv: toCsv(['Account', 'Name', 'Department', 'Licences', 'Messages sent', 'Window (days)', 'Days of trace', 'Last sent', 'Recipient domains', 'Why'],
          v.internal_only.rows.map((x) => [x.upn, x.name, x.dept, x.skus, x.sent, x.window, x.covered_days, x.last_sent, x.domains, x.reason])) };
      }
      if (q.table === 'licensed-silent') {
        if (!v.licensed_silent.rows) throw new HttpError(409, 'nothing to export: ' + (v.licensed_silent.note || ''));
        return { rows: v.licensed_silent.rows.length, filename: 'licensed-not-sending-' + w + '.csv', csv: toCsv(['Account', 'Name', 'Department', 'Licences', 'Sent (trace)', 'Sent (Graph)', 'Source', 'Created', 'Last activity', 'Why'],
          v.licensed_silent.rows.map((x) => [x.upn, x.name, x.dept, x.skus, x.sent_trace, x.sent_graph, x.source, x.created, x.last_activity, x.reason])) };
      }
      if (!v.idle.rows) throw new HttpError(409, 'nothing to export: ' + (v.idle.note || (v.concealed ? CONCEAL_HOW : '')));
      return { rows: v.idle.rows.length, filename: 'idle-mailboxes.csv', csv: toCsv(['Account', 'Name', 'Type', 'Days idle', 'Tier', 'Last activity', 'Licensed', 'Licences', 'Size MB', 'Last sign-in', 'Why'],
        v.idle.rows.map((x) => [x.upn, x.name, x.type, x.days_idle == null ? 'never' : x.days_idle, x.tier, x.last_activity, x.licensed == null ? '' : x.licensed ? 'yes' : 'no', x.skus, x.size_mb, x.last_signin === undefined ? '' : x.last_signin || 'never', x.reason])) };
    }
    const v = licence('admin');
    if (v.state !== 'ok') throw new HttpError(409, 'nothing read yet: ' + (v.note || ''));
    const rows = []; for (const [k, L2] of Object.entries(v.checks)) for (const x of L2) rows.push([k, x.upn, x.name, x.dept, x.skus, x.reason]);
    return { rows: rows.length, filename: 'licence-cross-checks.csv', csv: toCsv(['Check', 'Account', 'Name', 'Department', 'Licences', 'Reason'], rows) };
  }

  function putSettings(b0) {
    const b = body(b0).int('inactive_days', { min: 14, max: 365 }).int('near_quota_pct', { min: 50, max: 99 }).int('bulk_delete_items', { min: 10, max: 100000 })
      .num('z_threshold', { min: 2, max: 10 }).int('min_access', { min: 1, max: 100000 }).int('keep_days', { min: 30, max: 1095 }).int('read_hours', { min: 6, max: 48 })
      .int('internal_only_min_sent', { min: 1, max: 10000 }).int('delegate_many', { min: 2, max: 1000 }).list('idle_tiers', { required: false, max: 4 })
      .rule((o) => { if (o.idle_tiers === undefined) return null; const t = o.idle_tiers;
        if (!t.length || !t.every((x) => Number.isInteger(x) && x >= 30 && x <= 1095)) return 'idle_tiers must be 1 to 4 whole numbers of days, each 30-1095';
        for (let i = 1; i < t.length; i++) if (t[i] <= t[i - 1]) return 'idle_tiers must be in ascending order with no repeats';
        return null; }).done();
    if (!Object.keys(b).length) throw new HttpError(400, 'nothing to change: send inactive_days, near_quota_pct, bulk_delete_items, z_threshold, min_access, keep_days, read_hours, internal_only_min_sent, idle_tiers or delegate_many');
    const v = Object.assign({}, (conf.get('s') || {}).v || {}, b); conf.put({ id: 's', v, at: iso(now()) }); cache.clear(); traceMemo.clear();
    return { changed: Object.keys(b), values: settings() };
  }
  function status() {
    const snap = snapC.get('cur'), gs = graph && typeof graph.status === 'function' ? graph.status() : null;
    return { mailbox: collectorState(), email_use: { connected: !!(gs && gs.ready !== false), at: snap ? snap.at || null : null, concealed: !!(snap && snap.concealed), errors: snap ? snap.errors || {} : {}, how: gs && gs.ready !== false ? null : HOW.graph },
      licence: { users: graphUsers().ok }, mail_trace: traceCollector(), exchange_inventory: (exoC.get('cur') || {}).status || { state: 'not_received' }, ad: { synced: !!(identity && identity.size && identity.size()) }, settings: settings(), ai: aiStatus(),
      permissions: ['Office 365 Management APIs: ActivityFeed.Read (unified audit log: Audit.Exchange, Audit.General)', 'Microsoft Graph: Reports.Read.All (mailbox usage, email activity)', 'Microsoft Graph: ExchangeMessageTrace.Read.All (message trace - who mails only internal addresses)', 'Exchange Online PowerShell (IT Asset Management): Exchange.ManageAsApp with a read-only role - View-Only Recipients + View-Only Configuration (shared mailboxes, forwarding, delegation)', 'Microsoft Graph: User.Read.All, Organization.Read.All or LicenseManagement.Read.All (licences)', 'Microsoft Graph: AuditLog.Read.All (last sign-in; Entra ID P1)', 'Microsoft Graph: Directory.Read.All may replace User.Read.All + Organization.Read.All'] };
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
    { name: 'mail_scope', min: 'operator', description: 'Mailbox usage audit over 30 / 90 / 180 days: list = internal_only (senders whose every recipient was internal), licensed_silent (licensed user mailboxes that sent nothing), idle (no activity for the idle tiers, or never). Without list: the counts and the trace coverage.', input_schema: SO({ window: { type: 'integer', enum: MAIL_WINDOWS }, list: { type: 'string', enum: ['internal_only', 'licensed_silent', 'idle'] } }) },
    { name: 'licence_checks', min: 'operator', description: 'Licence cross-checks: disabled_entra, disabled_ad, no_signin, shared_licensed, overlap - and the AD summary.', input_schema: SO({ check: { type: 'string', enum: ['disabled_entra', 'disabled_ad', 'no_signin', 'shared_licensed', 'overlap'] } }) },
  ];
  SCH.assertSchemas(TOOLS, 'm365 audit ai');
  const toolsFor = (role) => TOOLS.filter((x) => (RANK[role] || 0) >= RANK[x.min]).map(({ min, ...t }) => t);
  const SYSTEM = 'You answer questions about ' + ZYB_ORG.short + "'s Microsoft 365 & Active Directory audit: mailbox audit findings from the unified audit log, email use per mailbox, the mailbox usage audit (internal-only senders, licensed but not sending, idle mailboxes), licence and AD cross-checks. "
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
        else if (u.name === 'mail_scope') { const v = await mailUsage(role, inp.window || 90), x = inp.list ? v[inp.list] : null;
          out = x ? { state: x.state, note: x.note, rows: (x.rows || []).slice(0, 60), count: x.count } : { kpis: v.kpis, coverage: v.coverage, trace: v.trace, domains: v.domains, note: v.note }; }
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
  return { status, mailbox, mailboxView, emailUse, mailUsage, receiveInventory, sharing, read, licence, adSummary, exportTable, putSettings, settings, ask, aiStatus, toolsFor, tick, lastAt };
}

/* ---------------------------------------------------------------- routes */
function register(api, deps) {
  if (!deps.state) return;
  const P = prefixOf(deps), cfg = deps.config || {}, log = deps.log || { info() {}, warn() {}, error() {}, every() {} };
  const X = deps.m365AuditEngine || createM365Audit({ state: deps.state, graph: deps.m365Graph, search: deps.search, identity: deps.identity, config: cfg, log, now: deps.now,
    collector: deps.extras && typeof deps.extras.m365 === 'function' ? deps.extras.m365 : null, sdk: deps.anthropicSdk,
    ch: deps.ch, db: (cfg.clickhouse || {}).database || 'siem', mailTrace: deps.m365Mail && typeof deps.m365Mail.status === 'function' ? () => deps.m365Mail.status() : null });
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
  api.route('GET', `${P}/m365-audit/mail-usage`, wrap(deps, null, async (ctx) => {
    const q = body(ctx.query || {}).oneOf('window', MAIL_WINDOWS.map(String), { def: '90' }).done(), r = await X.mailUsage(role(ctx), Number(q.window));
    if (r.named) audit(ctx, 'm365audit.mail-usage.view', 'mail-usage', { window: r.window, internal_only: (r.internal_only.rows || []).length, licensed_silent: (r.licensed_silent.rows || []).length, idle: (r.idle.rows || []).length });
    return r;
  }));
  // IT Asset Management sends the Exchange Online inventory (engine/exo-inventory.js there) - only its own service identity
  api.route('POST', `${P}/m365-audit/exo-inventory`, wrap(deps, 'admin', (ctx) => {
    if (String(ctx.user || '') !== 'system:itam-exo-inventory') throw new HttpError(403, 'only IT Asset Management (Exchange Online inventory) sends this');
    const r = X.receiveInventory(ctx.body); audit(ctx, 'm365audit.exo-inventory.received', 'exchange-online', r); return r;
  }), { maxBody: 64 * 1048576 });
  api.route('GET', `${P}/m365-audit/sharing`, wrap(deps, null, async (ctx) => {
    body(ctx.query || {}).done();
    const r = await X.sharing(role(ctx));
    if (r.named && r.state === 'ok') audit(ctx, 'm365audit.sharing.view', 'sharing', { shared: r.shared.length, forwarding: r.forwarding.length, grants: r.delegation.length });
    return r;
  }));
  api.route('GET', `${P}/m365-audit/export`, wrap(deps, 'operator', async (ctx) => {
    const q = body(ctx.query || {}).oneOf('table', ['mailbox-findings', 'mailbox-baseline', 'email-use', 'licence-checks'].concat(USAGE_TABLES, SHARING_TABLES), { required: true }).oneOf('days', ['7', '30'], { def: '7' }).oneOf('period', ['7', '30', '90'], { def: '30' })
      .oneOf('window', MAIL_WINDOWS.map(String), { def: '90' }).done();
    const r = await X.exportTable({ table: q.table, days: Number(q.days), period: Number(q.period), window: Number(q.window) });
    audit(ctx, 'm365audit.export', q.table, { rows: r.rows, days: q.table.startsWith('mailbox') ? Number(q.days) : undefined, period: q.table === 'email-use' ? Number(q.period) : undefined, window: USAGE_TABLES.includes(q.table) ? Number(q.window) : undefined });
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

module.exports = { register, createM365Audit, analyseMailbox, emailUseFrom, licenceChecks, mailUsageFrom, mailDomainsOf, sharingFrom, checkInventory, EXO_HOW, overlapsOf, quotaState, toCsv, REPORT_PATHS, KINDS, DEFAULTS, CONCEAL_HOW, HOW, SENDER_MAX };
