// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
const ZYB_ORG = require('./brand');
const { spawn } = require('node:child_process');
const path = require('node:path');
const { body } = require('./check');
const { createSealer } = require('./discovery/vault');
/*
 * Exchange Online for the platform (used by HR Offboarding to remove a leaver's mailbox forwarding and convert the mailbox to a
 * shared mailbox). Microsoft Graph cannot change a mailbox type or another user's inbox rules - only Exchange Online PowerShell
 * can - so this runs engine/exo/exo-run.ps1 under PowerShell 7 with the ExchangeOnlineManagement module, app-only sign-in with
 * a certificate. A FIXED list of operations, each validated
 * here and again in the script; the certificate password is sealed in the vault and handed to the script on stdin only.
 *   GET  /offboarding/exo          operator  settings (never the password)
 *   POST /offboarding/exo          admin     {enabled, organization, app_id, cert_path, cert_password?, pwsh?, autoreply_template?,
 *                                            spo_admin_url?, onedrive_days?}  audited
 * SharePoint Online (the leaver's OneDrive given to the manager) runs engine/exo/spo-run.ps1 with PnP.PowerShell and the SAME
 * app and certificate; it is on when spo_admin_url (https://<tenant>-admin.sharepoint.com) is set.
 *   POST /offboarding/exo/test     admin     sign in and read the organisation name (read-only)                             audited
 * READ-ONLY inventory operations for the Microsoft 365 & AD Audit (engine/exo-inventory.js): inv-mailboxes {max}, inv-permissions
 * {identities[], seconds} and inv-tenant {} - Get-* cmdlets only; a read-only Exchange role ("View-Only Recipients" plus
 * "View-Only Configuration") is enough for them. Their answer may be up to 32 MB and take as long as their own deadline.
 * EMAIL SIGNATURES (engine/email-signatures.js; every write only after four-eyes approval) - SIG_OPS, validated here and again in the script:
 *   sig-get-rules {}                       READ: the ZYB-SIG- transport rules in full, the other rules by name / state / whether they redirect
 *   sig-set-rule {name, html, scope, except[], except_replies, comments}
 *                                          New-TransportRule or Set-TransportRule of ONE rule named ZYB-SIG-..., ApplyHtmlDisclaimer Append / Wrap,
 *                                          Mode Enforce, read back
 *   sig-remove-rule {name}                 Remove-TransportRule of ONE ZYB-SIG- rule (the only Remove- the signatures use), read back
 *   sig-get-mailboxes {identities[]}       READ: Get-MailboxMessageConfiguration (the signature each mailbox has)
 *   sig-set-mailboxes {items[{identity, html}], pause_ms}
 *                                          Set-MailboxMessageConfiguration -SignatureHTML -AutoAddSignature -AutoAddSignatureOnReply, at most 50 per run,
 *                                          a pause between mailboxes (throttling), each read back
 */
const OPS = ['test', 'get-mailbox', 'convert-shared', 'add-fullaccess', 'set-autoreply', 'get-forwarding', 'clear-forwarding', 'disable-inbox-rule', 'inv-mailboxes', 'inv-permissions', 'inv-tenant',
  'sig-get-rules', 'sig-set-rule', 'sig-remove-rule', 'sig-get-mailboxes', 'sig-set-mailboxes'];
// READ-ONLY inventory operations (engine/exo-inventory.js): Get-* cmdlets only, no identity; bounded size and run time
const INV_OPS = ['inv-mailboxes', 'inv-permissions', 'inv-tenant'];
const INV_MAX_MAILBOXES = 50000, INV_MAX_IDENTITIES = 20000;
const SPO_OPS = ['spo-test', 'get-onedrive', 'add-site-admin', 'remove-site-admin'];
const SIG_OPS = ['sig-get-rules', 'sig-set-rule', 'sig-remove-rule', 'sig-get-mailboxes', 'sig-set-mailboxes'];
const SIG_RULE = /^ZYB-SIG-[A-Za-z0-9-]{1,60}$/, SIG_ATTR = /^(Department|Company|Office|Title|CustomAttribute([1-9]|1[0-5]))$/, SIG_WORD = /^[\p{L}\p{N} &._()/'-]{1,64}$/u;
const SIG_RULE_MAX = 5120, SIG_MAILBOX_MAX = 16000, SIG_BATCH = 50;
// inside a tag only: an escaped value in the text (&lt;img onerror=...&gt;) is text, not markup
const unsafeHtml = (h) => /<\s*(script|iframe|object|embed|form|style|svg|meta|link|base)\b/i.test(h) || /<[^>]*\son[a-z]+\s*=/i.test(h) || /<[^>]*=\s*["']?\s*(javascript|vbscript|data)\s*:/i.test(h);
function sigScope(sc, what) {
  if (!sc || typeof sc !== 'object') return what + ' is required';
  if (sc.type === 'all') return Object.keys(sc).length === 1 ? null : what + ': unexpected field';
  if (sc.type === 'group') return ADDR.test(String(sc.group || '')) && Object.keys(sc).length === 2 ? null : what + ': group must be the group\'s e-mail address';
  if (sc.type === 'attribute') return SIG_ATTR.test(String(sc.attribute || '')) && Array.isArray(sc.words) && sc.words.length >= 1 && sc.words.length <= 10 && sc.words.every((w) => SIG_WORD.test(String(w))) && Object.keys(sc).length === 3 ? null : what + ': attribute must be Department, Company, Office, Title or CustomAttribute1-15 with 1-10 words (letters, digits, spaces, & . _ ( ) / \' -)';
  return what + ': type must be all, group or attribute';
}
function sigCheck(op, p) {
  const keys = { 'sig-get-rules': [], 'sig-set-rule': ['name', 'html', 'scope', 'except', 'except_replies', 'comments'], 'sig-remove-rule': ['name'], 'sig-get-mailboxes': ['identities'], 'sig-set-mailboxes': ['items', 'pause_ms'] }[op];
  if (Object.keys(p).some((k) => !keys.includes(k))) return 'unexpected parameter for ' + op;
  if ((op === 'sig-set-rule' || op === 'sig-remove-rule') && !SIG_RULE.test(String(p.name || ''))) return 'the rule name must start with ZYB-SIG- (the platform touches only its own rules)';
  if (op === 'sig-set-rule') {
    if (typeof p.html !== 'string' || !p.html || p.html.length > SIG_RULE_MAX) return 'html must be 1-' + SIG_RULE_MAX + ' characters (the transport rule disclaimer limit)';
    if (unsafeHtml(p.html)) return 'html is not in the safe subset';
    const e1 = sigScope(p.scope, 'scope'); if (e1) return e1;
    if (!Array.isArray(p.except || []) || (p.except || []).length > 40) return 'except must be a list of at most 40 exceptions';
    for (const x of p.except || []) { if (x && x.type === 'all') return 'an exception cannot be everyone'; const e2 = sigScope(x, 'except'); if (e2) return e2; }
    if (p.except_replies !== undefined && typeof p.except_replies !== 'boolean') return 'except_replies must be true or false';
    if (p.comments !== undefined && (typeof p.comments !== 'string' || p.comments.length > 200 || /[\u0000-\u001f]/.test(p.comments))) return 'comments: plain text, at most 200 characters';
  }
  if (op === 'sig-get-mailboxes' && !(Array.isArray(p.identities) && p.identities.length >= 1 && p.identities.length <= 200 && p.identities.every((x) => ADDR.test(String(x))))) return 'identities must be 1-200 mailbox addresses';
  if (op === 'sig-set-mailboxes') {
    if (!(Array.isArray(p.items) && p.items.length >= 1 && p.items.length <= SIG_BATCH)) return 'items must be 1-' + SIG_BATCH + ' mailboxes';
    for (const it of p.items) {
      if (!it || Object.keys(it).some((k) => k !== 'identity' && k !== 'html') || !ADDR.test(String(it.identity || ''))) return 'each item is {identity (a mailbox address), html}';
      if (typeof it.html !== 'string' || !it.html || it.html.length > SIG_MAILBOX_MAX || unsafeHtml(it.html)) return 'html must be 1-' + SIG_MAILBOX_MAX + ' characters in the safe subset';
    }
    if (!(Number.isInteger(p.pause_ms) && p.pause_ms >= 0 && p.pause_ms <= 5000)) return 'pause_ms must be a whole number 0-5000';
  }
  return null;
}
const ONEDRIVE = /^https:\/\/[a-z0-9-]{1,63}-my\.sharepoint\.com\/personal\/[A-Za-z0-9_]{1,200}\/?$/;
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ORG = /^[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$/;
const ADDR = /^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$/;
const httpErr = (status, msg) => Object.assign(new Error(msg), { status });

function trustedProgram(p, stat) {
  if (!p || p === 'pwsh') return null;
  if (!require('path').isAbsolute(p)) return 'pwsh must be "pwsh" or an absolute path';
  let st; try { st = (stat || require('fs').statSync)(p); } catch (e) { return 'PowerShell 7 (pwsh) is not installed at ' + p; }
  if (!st.isFile()) return p + ' is not a file';
  if (st.uid !== 0) return p + ' must be owned by root before the certificate password is given to it';
  if (st.mode & 0o022) return p + ' must not be writable by group or others (chmod 755)';
  if (!(st.mode & 0o111)) return p + ' is not executable';
  return null;
}
function createExo(app, opts = {}) {
  const now = opts.now || Date.now, store = app.store;
  const iso = () => new Date(now()).toISOString();
  const dc = (app.config && app.config.discovery) || {};
  const sealer = opts.sealer || createSealer({ keyFile: dc.vault_key_file, createKey: dc.vault_create_key !== false, purpose: 'sentra-itam-exo' });
  const cfgC = () => store.collection('exo_cfg');
  const cfg = () => Object.assign({ enabled: false, pwsh: 'pwsh', autoreply_template: ('{name} no longer works at ' + ZYB_ORG.short + '. For anything you need, please contact {delegate}.') }, cfgC().get('cfg') || {});
  const enabled = () => { const c = cfg(); return !!(c.enabled && c.organization && c.app_id && c.cert_path && c.pass_enc); };
  const spoEnabled = () => enabled() && !!cfg().spo_admin_url;
  const onedriveDays = () => { const v = cfg().onedrive_days; return Number.isInteger(v) ? v : 60; };
  const audit = (who, action, target, detail) => { if (app.audit) app.audit({ by: who.user, role: who.role || '', ip: who.ip || '', action, target, detail }); };

  function view() {
    const c = cfg();
    return { enabled: !!c.enabled, ready: enabled(), organization: c.organization || '', app_id: c.app_id || '', cert_path: c.cert_path || '', cert_password_set: !!c.pass_enc, pwsh: c.pwsh, spo_admin_url: c.spo_admin_url || '', onedrive_days: onedriveDays(), sharepoint_ready: spoEnabled(),
      autoreply_template: c.autoreply_template, last_test: c.last_test || null, updated_by: c.updated_by || null, updated_at: c.updated_at || null,
      vault: sealer.available() ? 'available' : 'unavailable: ' + sealer.unavailableReason(),
      requirements: 'PowerShell 7 (pwsh) and the ExchangeOnlineManagement module (3.x) on the platform server; an app registration with Exchange.ManageAsApp and an Exchange role allowing Get-EXOMailbox, Set-Mailbox, Add-MailboxPermission, Set-MailboxAutoReplyConfiguration, Get-InboxRule, Disable-InboxRule and Get-AcceptedDomain; its certificate as a .pfx on the server. The Exchange Online inventory for the Microsoft 365 & AD Audit reads only (Get-* cmdlets): a read-only role (View-Only Recipients + View-Only Configuration) is enough for it. Email signatures: the "Transport Rules" role (ZYB-SIG- rules) and "Mail Recipients" (Set-MailboxMessageConfiguration). OneDrive for leavers: the PnP.PowerShell module (2.x, PowerShell 7.4) and the SharePoint application permission Sites.FullControl.All on the same app' };
  }
  function configure(input, who) {
    if (/^(duty|system|core|ai|svc|service|agent|bot)[:._-]/i.test(String(who.user || ''))) throw httpErr(403, 'a service or AI identity cannot change these settings');
    const b = body(input || {}).bool('enabled').str('organization', { max: 253, re: ORG, msg: 'organization must be the tenant domain (contoso.onmicrosoft.com)' })
      .str('app_id', { max: 36, re: GUID, msg: 'app_id must be the application (client) id - a GUID' }).str('cert_path', { max: 300, re: /^\/[^\0]{1,298}\.pfx$/i, msg: 'cert_path must be the absolute path of the app certificate (.pfx) on the server' })
      .str('cert_password', { max: 200 }).str('pwsh', { max: 200, re: /^(pwsh|\/[A-Za-z0-9._\/-]{1,199})$/, msg: 'pwsh must be "pwsh" or the absolute path of PowerShell 7' })
      .str('autoreply_template', { max: 1000, min: 10 })
      .str('spo_admin_url', { max: 120, re: /^$|^https:\/\/[a-z0-9-]{1,63}-admin\.sharepoint\.com\/?$/, msg: 'spo_admin_url must be https://<tenant>-admin.sharepoint.com (empty switches OneDrive off)' })
      .num('onedrive_days', { min: 7, max: 365 }).done();
    if (b.onedrive_days !== undefined && !Number.isInteger(b.onedrive_days)) throw httpErr(400, 'onedrive_days must be a whole number of days');
    const c = Object.assign({}, cfg());
    for (const k of ['enabled', 'organization', 'app_id', 'cert_path', 'pwsh', 'autoreply_template', 'spo_admin_url', 'onedrive_days']) if (b[k] !== undefined) c[k] = b[k];
    if (c.spo_admin_url) c.spo_admin_url = c.spo_admin_url.replace(/\/$/, '');
    if (b.cert_password) { if (!sealer.available()) throw httpErr(503, 'credential vault unavailable: ' + sealer.unavailableReason()); c.pass_enc = sealer.seal('pfx', b.cert_password); c.pass_at = iso(); }
    if (c.enabled && !(c.organization && c.app_id && c.cert_path && c.pass_enc)) throw httpErr(400, 'enabled needs organization, app_id, cert_path and cert_password first');
    Object.assign(c, { id: 'cfg', updated_by: who.user, updated_at: iso() });
    cfgC().put(c);
    audit(who, 'offboarding.exo.settings', 'exo', { enabled: !!c.enabled, organization: c.organization || null, app_id: c.app_id || null, cert_path: c.cert_path || null, cert_password: b.cert_password ? 'changed' : 'unchanged', spo_admin_url: c.spo_admin_url || null, onedrive_days: c.onedrive_days || null });
    return view();
  }

  // one operation: validated, then the script with everything on stdin; resolves {ok, data|error}
  function run(op, params) {
    const spo = SPO_OPS.includes(op);
    if (!OPS.includes(op) && !spo) return Promise.resolve({ ok: false, error: 'operation not allowed' });
    const p = params || {};
    if (spo && !cfg().spo_admin_url) return Promise.resolve({ ok: false, error: 'SharePoint is not set up - add the SharePoint admin address in Exchange Online settings' });
    if ((op === 'add-site-admin' || op === 'remove-site-admin') && (!ONEDRIVE.test(String(p.site || '')) || !ADDR.test(String(p.user || '')))) return Promise.resolve({ ok: false, error: 'site must be a OneDrive address and user a user address' });
    const inv = INV_OPS.includes(op);
    if (op === 'inv-mailboxes' && !(Number.isInteger(p.max) && p.max >= 1 && p.max <= INV_MAX_MAILBOXES)) return Promise.resolve({ ok: false, error: 'max must be a whole number 1-' + INV_MAX_MAILBOXES });
    if (op === 'inv-permissions') {
      if (!Array.isArray(p.identities) || p.identities.length > INV_MAX_IDENTITIES || !p.identities.every((x) => ADDR.test(String(x)))) return Promise.resolve({ ok: false, error: 'identities must be a list of at most ' + INV_MAX_IDENTITIES + ' mailbox addresses' });
      if (!(Number.isInteger(p.seconds) && p.seconds >= 30 && p.seconds <= 1800)) return Promise.resolve({ ok: false, error: 'seconds must be a whole number 30-1800' });
    }
    if (inv && Object.keys(p).some((k) => !({ 'inv-mailboxes': ['max'], 'inv-permissions': ['identities', 'seconds'], 'inv-tenant': [] }[op]).includes(k))) return Promise.resolve({ ok: false, error: 'unexpected parameter for ' + op });
    const sig = SIG_OPS.includes(op);
    if (sig) { const why = sigCheck(op, p); if (why) return Promise.resolve({ ok: false, error: why }); }
    if (!spo && !inv && !sig && op !== 'test' && !ADDR.test(String(p.identity || ''))) return Promise.resolve({ ok: false, error: 'identity must be a mailbox address' });
    if (op === 'get-onedrive' && !ADDR.test(String(p.identity || ''))) return Promise.resolve({ ok: false, error: 'identity must be a user address' });
    if (op === 'add-fullaccess' && !ADDR.test(String(p.user || ''))) return Promise.resolve({ ok: false, error: 'user must be a mailbox address' });
    if (op === 'disable-inbox-rule' && !/^\d{1,20}$/.test(String(p.rule || ''))) return Promise.resolve({ ok: false, error: 'rule must be the inbox rule id (digits)' });
    if (opts.run) return Promise.resolve(opts.run(op, p));
    const c = cfg();
    // the program that receives the certificate password must be one only root can change (as netops/pam.js): a planted binary named
    // in the settings never gets the password. "pwsh" alone is found on the service's PATH.
    const bad = trustedProgram(c.pwsh, opts.stat); if (bad) return Promise.resolve({ ok: false, error: bad });
    let pass; try { pass = sealer.unseal('pfx', c.pass_enc); } catch (e) { return Promise.resolve({ ok: false, error: 'the certificate password cannot be opened from the vault - save it again' }); }
    return new Promise((resolve) => {
      let out = '', err = '', done = false;
      const fin = (v) => { if (!done) { done = true; resolve(v); } };
      let child;
      try { child = spawn(c.pwsh, ['-NoLogo', '-NoProfile', '-NonInteractive', '-File', path.join(__dirname, 'exo', spo ? 'spo-run.ps1' : 'exo-run.ps1')], { stdio: ['pipe', 'pipe', 'pipe'] }); }
      catch (e) { return fin({ ok: false, error: 'PowerShell 7 could not be started (' + c.pwsh + '): ' + e.code }); }
      // an inventory read may take as long as its own deadline plus sign-in; everything else 3 minutes
      // signature batches: up to 50 mailboxes with their pauses and read-backs - 15 minutes; their answer carries the HTML read back (8 MB)
      const limitMs = opts.timeoutMs || (inv ? ((p.seconds || 600) + 300) * 1000 : sig ? 900000 : 180000), cap = inv ? 32 * 1048576 : sig ? 8 * 1048576 : 65536;
      const t = setTimeout(() => { child.kill('SIGKILL'); fin({ ok: false, error: 'Exchange Online did not answer within ' + Math.round(limitMs / 60000) + ' minutes' }); }, limitMs);
      child.on('error', (e) => { clearTimeout(t); fin({ ok: false, error: e.code === 'ENOENT' ? 'PowerShell 7 (pwsh) is not installed on the platform server' : 'PowerShell could not be started: ' + e.code }); });
      child.stdout.on('data', (d) => { out += d; if (out.length > cap) { child.kill('SIGKILL'); fin({ ok: false, error: 'the Exchange Online answer was larger than ' + Math.round(cap / 1048576 * 10) / 10 + ' MB' }); } });
      child.stderr.on('data', (d) => { err += d; if (err.length > 8192) err = err.slice(-8192); });
      child.on('close', () => {
        clearTimeout(t);
        const line = out.trim().split(/\r?\n/).filter(Boolean).pop() || '';
        try { const j = JSON.parse(line); fin(j && typeof j === 'object' ? j : { ok: false, error: 'unexpected output' }); }
        catch (e) { fin({ ok: false, error: 'the Exchange Online runner gave no result' + (err ? ': ' + err.replace(/\s+/g, ' ').slice(0, 200) : '') }); }
      });
      child.stdin.end(JSON.stringify(Object.assign({ org: c.organization, app_id: c.app_id, cert_path: c.cert_path, cert_password: pass, op, params: p }, spo ? { admin_url: c.spo_admin_url } : {})));
      pass = null;
    });
  }
  async function test(who) {
    const r = await run('test', {});
    const rec = r.ok ? { ok: true, organization: r.data && r.data.organization } : { ok: false, error: String(r.error || '').slice(0, 240) };
    if (cfg().spo_admin_url) { const s = await run('spo-test', {}); rec.sharepoint = s.ok ? { ok: true } : { ok: false, error: String(s.error || '').slice(0, 240) }; }
    cfgC().put(Object.assign({}, cfg(), { id: 'cfg', last_test: Object.assign({ at: iso(), by: who.user }, rec) }));
    audit(who, 'offboarding.exo.test', 'exo', rec);
    return rec;
  }
  return { view, configure, enabled, spoEnabled, onedriveDays, run, test, template: () => cfg().autoreply_template };
}

function registerExoRoutes(srv, app, X) {
  srv.route('GET', '/offboarding/exo', (ctx) => { ctx.need('operator'); return X.view(); });
  srv.route('POST', '/offboarding/exo', (ctx) => { ctx.need('admin'); return X.configure(ctx.body, ctx.who); });
  srv.route('POST', '/offboarding/exo/test', (ctx) => { ctx.need('admin'); body(ctx.body).done(); if (/^(duty|system|core|ai|svc|service|agent|bot)[:._-]/i.test(String(ctx.who.user || ''))) throw httpErr(403, 'a person does this'); return X.test(ctx.who); });
}

module.exports = { createExo, registerExoRoutes, trustedProgram, OPS, SPO_OPS, INV_OPS, SIG_OPS, SIG_RULE, SIG_RULE_MAX, SIG_MAILBOX_MAX, SIG_BATCH, sigCheck, INV_MAX_MAILBOXES, INV_MAX_IDENTITIES, ONEDRIVE };
