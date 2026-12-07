// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
const ZYB_ORG = require('./brand');
const { body, param } = require('./check');
const { guardOf } = require('./errors');
const { isHuman } = require('./approve-scopes');
const G = require('./ai-guard');
const L = require('./email-signatures-lib');
/*
 * Email Signatures ({P} = /api/itam; page ui/email-signatures.html) - one signature for every Microsoft 365 (Exchange Online) mailbox,
 * from templates, filled in from the directory.
 *
 *   SOURCE      the person's attributes, READ ONLY, from Active Directory (the directory connection HR onboarding holds; LDAPS, the bind
 *               password sealed), Entra ID (Graph GET /users, the HR onboarding Microsoft 365 app, User.Read.All) or both - AD first and
 *               Entra ID per field when AD is empty. A per-field mapping (title <- AD title or Entra jobTitle; the Arabic name <- the
 *               extensionAttributeN an administrator chooses). Nothing is ever written to AD or Entra ID: the data-quality list says what to
 *               fix and links to AD Management, where a change is four-eyes.
 *   TEMPLATES   several, each with rules (department, company, office / site, group, OU, or the default) and a priority; a safe HTML
 *               subset (sanitised here, on every save, on every render); {{placeholders}}, {{#if field}} lines hidden when empty,
 *               English and Arabic (RTL) blocks, the legal disclaimer, an optional banner, the brand colours and a HOSTED https logo
 *               (a transport-rule disclaimer cannot carry an embedded CID image). Versions with history and a diff; a version is used
 *               only once a DIFFERENT administrator approved it (four-eyes; never a service or AI identity).
 *   PREVIEW     any person's signature (operators; reading a person's attributes is audited), desktop and mobile widths, and a test
 *               e-mail to the requester's OWN mailbox through the platform's e-mail relay (the SIEM Reports relay).
 *   DEPLOY      two methods, chosen per template, both four-eyes (an administrator proposes, a different named administrator approves),
 *               both through the Exchange Online runner (engine/exo.js -> exo/exo-run.ps1) with FIXED operations:
 *               (a) transport  one Exchange Online transport rule per template, named ZYB-SIG-<template> (the platform touches only its
 *                              own rules), ApplyHtmlDisclaimer Append / Wrap, Mode Enforce, scoped by FromMemberOf or
 *                              SenderADAttributeContainsWords, with the scopes of the templates that come first as exceptions;
 *                              placeholders become Exchange's tokens (%%DisplayName%% ...). Read back after the change and on a schedule:
 *                              in sync / drifted (changed outside the platform) / missing. Rollback = the previous approved version;
 *                              removal = the platform's rule only.
 *               (b) mailbox    Set-MailboxMessageConfiguration -SignatureHTML (rendered per person here) -AutoAddSignature
 *                              -AutoAddSignatureOnReply, 50 mailboxes per run with a pause between them, each read back, resumable.
 *               A dry-run shows exactly which rule or which mailboxes would change.
 *   SYNC        a person's attributes or the template changed -> the mailbox is "out of date"; a re-push is a new four-eyes change, or
 *               "auto re-push" on the template re-pushes once a version is approved (one approval per version, not per person).
 *               New joiners (created in the last 30 days) are listed with their state; HR Onboarding has no hook for this yet.
 *   ASK         "help me write a template": the AI drafts HTML inside the safe subset (sanitised like any template), from the request
 *               and the brand only - no person's data is sent - and it can neither save nor deploy.
 * Roles: viewer reads templates and counts (no person's data); operator reads people, previews, test-sends and reads back; administrator
 * sets the source, writes templates, approves versions (not their own), proposes and approves deployments (not their own).
 *   GET  /email-signatures                                   viewer    settings, templates, deployments (counts), read-back, AI status
 *   GET  /email-signatures/summary                           viewer    COUNTS ONLY (Operations Command, Network Estate, the AI SOC engineer)
 *   GET  /email-signatures/users                             operator  who gets which template and its state                    audited
 *   GET  /email-signatures/quality                           operator  the data-quality list                                    audited
 *   GET  /email-signatures/templates/:id/diff?a=&b=          viewer    line diff of two versions
 *   GET  /email-signatures/deployments/:id                   operator  one deployment with each rule / mailbox                   audited
 *   POST /email-signatures/settings                          admin     {source, mapping, group, phone_format, website, logo_url, pause_ms, auto_read_hours}  audited
 *   POST /email-signatures/directory/read                    operator  read AD / Entra ID now (a person)                         audited
 *   POST /email-signatures/templates                         admin     {name, method, rules[], priority, html?, disclaimer?, banner?}  audited
 *   POST /email-signatures/templates/:id                     admin     {name?, method?, rules?, priority?, active?, except_replies?, auto_repush?}  audited
 *   POST /email-signatures/templates/:id/versions            admin     {html, disclaimer?, banner?, note?} -> a draft version     audited
 *   POST /email-signatures/templates/:id/versions/:v/submit  admin     the draft goes for approval                                audited
 *   POST /email-signatures/templates/:id/versions/:v/decide  admin     {decision: approve|reject, reason?} - not by its author     audited
 *   POST /email-signatures/preview                           operator  {template_id?, v?, html?, disclaimer?, banner?, user?}   audited with a user
 *   POST /email-signatures/test-send                         operator  {template_id, v?, user?} -> the requester's own mailbox   audited
 *   POST /email-signatures/dry-run                           admin     {template_id, action}                                      audited
 *   POST /email-signatures/deployments                       admin     {template_id, action: deploy|repush|rollback|remove, reason}  audited
 *   POST /email-signatures/deployments/:id/decide            admin     {decision: approve|reject, reason?} - not by its proposer  audited
 *   POST /email-signatures/deployments/:id/resume            admin     retry the mailboxes that failed, under the same approval    audited
 *   POST /email-signatures/readback                          operator  read the rules (and pushed mailboxes) back now           audited
 *   POST /email-signatures/ask                               operator  {request} -> a draft template (never saved)              audited
 * Background: guardOf(app, 'email_sig.tick') each minute - runs approved deployments a batch at a time, reads back every
 * auto_read_hours, checks the logo address every 6 h.
 */
const httpErr = (status, msg) => Object.assign(new Error(msg), { status });
const H = 3600000, DAY = 24 * H;
const METHODS = ['transport', 'mailbox'], ACTIONS = ['deploy', 'repush', 'rollback', 'remove'], SOURCES = ['ad', 'entra', 'both'];
const RULE_ATTR = { department: 'Department', company: 'Company', office: 'Office' };
const SYS = { user: 'system:email-signatures', role: 'system', ip: '' };
const DEFAULTS = { source: 'both', mapping: L.DEFAULT_MAP, group: '', phone_format: 'e164', website: ZYB_ORG.website || '', logo_url: '', pause_ms: 1500, auto_read_hours: 6 };
const s = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n || 200);

function errorKind(msg) {
  const m = String(msg || '');
  if (/did not answer within|timed? ?out|ETIMEDOUT|ECONNRESET|ENOTFOUND|EAI_AGAIN|outlook\.office365\.com|network/i.test(m)) return 'timeout';
  if (/unauthori[sz]ed|AADSTS|certificate|access (is )?denied|forbidden|\b401\b|\b403\b|password|not (be )?opened from the vault/i.test(m)) return 'auth';
  if (/not installed|ENOENT|PowerShell 7|ExchangeOnlineManagement|pwsh/i.test(m)) return 'runtime';
  if (/not set up|not configured/i.test(m)) return 'not-set-up';
  return 'other';
}

function createEmailSignatures(app, opts = {}) {
  const now = opts.now || Date.now, store = app.store, iso = () => new Date(now()).toISOString();
  const lg = app.log || { info() {}, warn() {}, error() {}, every() {} };
  const C = () => store.collection('email_sig'), T = () => store.collection('email_sig_tpl'), D = () => store.collection('email_sig_dep'), M = () => store.collection('email_sig_mbx');
  const audit = (who, action, target, detail) => { if (app.audit) app.audit({ by: who.user, role: who.role || '', ip: who.ip || '', action, target, detail }); };
  const doc = (id) => (C().get(id) || {}).v || null;
  const putDoc = (id, v) => C().put({ id, v });
  const settings = () => { const x = Object.assign({}, DEFAULTS, doc('settings') || {}); x.mapping = Object.assign({}, L.DEFAULT_MAP, x.mapping || {}); return x; };
  const human = (who, what) => { if (!isHuman(who.user)) throw httpErr(403, what + ' is done by a person, not a service or AI identity'); };
  // the platform's dependencies, found when needed (a module that is not installed is said, never an error at start)
  const exo = () => opts.exo || (app.addons && app.addons.offboarding && app.addons.offboarding.exo) || null;
  const exoReady = () => { const X = exo(); return !!(X && X.enabled && X.enabled()); };
  const adSide = () => opts.ad || (app.addons && app.addons.onboarding && app.addons.onboarding.ad) || null;
  const entraSide = () => opts.entra || (app.addons && app.addons.onboarding && app.addons.onboarding.lic) || null;
  const request = opts.request || require('./discovery/httpc').request;
  let memo = null, busy = false;
  const stamp = () => { const d = C().get('dir'), st = C().get('settings'), m = C().get('stamp'); return [d && d.v && d.v.at, st && JSON.stringify(st.v), m && m.v].join('|'); };
  const touch = () => { putDoc('stamp', iso() + ':' + Math.random().toString(36).slice(2, 8)); memo = null; };

  // ---------------------------------------------------------------------------------------------------------------- directory
  function sourcesState() {
    const st = settings(), A = adSide(), E = entraSide();
    let ad = { ok: false, why: 'HR onboarding (which holds the directory connection) is not installed - run the update' };
    if (A) { const c = A.cfg ? A.cfg() : {}; ad = c.bind_enc && (c.servers || []).length && c.base_dn ? { ok: true } : { ok: false, why: 'the directory connection is not set - HR Onboarding -> Directory settings' }; }
    let entra = { ok: false, why: 'HR onboarding (which holds the Microsoft 365 app) is not installed - run the update' };
    if (E) entra = E.connected && E.connected() ? { ok: true } : { ok: false, why: 'Microsoft 365 is not connected - HR Onboarding -> Microsoft 365 (User.Read.All)' };
    return { source: st.source, ad: st.source === 'entra' ? Object.assign({ used: false }, ad) : Object.assign({ used: true }, ad), entra: st.source === 'ad' ? Object.assign({ used: false }, entra) : Object.assign({ used: true }, entra) };
  }
  async function readDirectory(who, scheduled) {
    if (!scheduled) human(who, 'reading the directory');
    const st = settings(), ss = sourcesState(), errors = [];
    const wantAd = st.source !== 'entra' && ss.ad.ok, wantEntra = st.source !== 'ad' && ss.entra.ok;
    if (!wantAd && !wantEntra) throw httpErr(409, 'no source can be read: ' + [st.source !== 'entra' ? 'AD - ' + ss.ad.why : '', st.source !== 'ad' ? 'Entra ID - ' + ss.entra.why : ''].filter(Boolean).join('; '));
    const attrs = [...new Set(Object.values(st.mapping).map((m) => m && m.ad).filter((a) => a && L.AD_ATTRS.includes(a)))];
    const byKey = new Map(); let truncated = false;
    if (wantAd) {
      try {
        const r = await adSide().writer().signatureUsers({ group: st.group || undefined, attrs });
        truncated = !!r.truncated;
        for (const u of r.users || []) {
          const mail = s(u.attrs && u.attrs.mail, 320).toLowerCase(); if (!mail) continue;
          byKey.set(mail, { key: mail, sam: s(u.sam, 120), upn: s(u.upn, 320).toLowerCase(), dn: s(u.dn, 600), enabled: u.enabled !== false, created: u.created || null, groups: (u.groups || []).slice(0, 300).map((g) => s(g, 600)), ad: u.attrs || {}, entra: null });
        }
      } catch (e) { errors.push('AD: ' + s(e.message, 240)); lg.every('email-sig:ad', 600000, 'warn', 'email signatures: AD could not be read', { err: s(e.message, 200) }); }
    }
    if (wantEntra) {
      try {
        for (const u of await entraSide().signatureUsers()) {
          const k = u.mail || u.upn; if (!k) continue;
          const x = byKey.get(k) || [...byKey.values()].find((y) => y.upn && y.upn === u.upn);
          if (x) { x.entra = u.attrs; if (u.enabled === false) x.enabled = false; }
          else if (!wantAd || !st.group) byKey.set(k, { key: k, sam: '', upn: u.upn, dn: '', enabled: u.enabled !== false, created: u.created || null, groups: [], ad: null, entra: u.attrs });
        }
      } catch (e) { errors.push('Entra ID: ' + s(e.message, 240)); lg.every('email-sig:entra', 600000, 'warn', 'email signatures: Entra ID could not be read', { err: s(e.message, 200) }); }
    }
    if (!byKey.size && errors.length) throw httpErr(424, 'the directory could not be read: ' + errors.join('; '));
    const users = [...byKey.values()].sort((a, b) => a.key.localeCompare(b.key));
    putDoc('dir', { at: iso(), by: who.user, source: st.source, truncated, errors, users }); memo = null;
    audit(who, scheduled ? 'email_sig.directory.auto_read' : 'email_sig.directory.read', st.source, { users: users.length, ad: wantAd, entra: wantEntra, errors: errors.length, truncated });
    return { at: iso(), users: users.length, errors, truncated };
  }
  const dir = () => doc('dir') || { at: null, users: [], errors: [] };

  // ---------------------------------------------------------------------------------------------------------------- templates
  const tpls = () => T().all().sort((a, b) => (a.priority || 100) - (b.priority || 100) || String(a.id).localeCompare(String(b.id)));
  const tpl = (id) => { const t = T().get(param(id, 'template')); if (!t) throw httpErr(404, 'no template ' + id); return t; };
  const ver = (t, v) => { const x = (t.versions || []).find((y) => y.v === v); if (!x) throw httpErr(404, 'template ' + t.id + ' has no version ' + v); return x; };
  const approvedVer = (t) => (t.approved_v ? ver(t, t.approved_v) : null);
  const nextId = (col, prefix) => { const n = col().all().map((x) => parseInt(String(x.id).slice(prefix.length), 10) || 0).reduce((a, b) => Math.max(a, b), 0) + 1; return prefix + String(n).padStart(4, '0'); };
  const ruleName = (t) => 'ZYB-SIG-' + String(t.id).replace(/[^A-Za-z0-9-]/g, '').slice(0, 50);
  function checkRules(list, method) {
    if (!Array.isArray(list) || !list.length || list.length > 30) throw httpErr(400, 'rules must be a list of 1-30 rules');
    const out = list.map((r, i) => {
      const b = body(r).oneOf('type', L.RULE_TYPES, { required: true }).str('value', { max: 600 }).str('group_address', { max: 254, email: true }).done();
      if (b.type !== 'default' && !b.value) throw httpErr(400, 'rules[' + i + '].value is required for a ' + b.type + ' rule');
      if (b.type === 'ou' && !/^(OU|DC)=[^\u0000-\u001f]+$/i.test(b.value)) throw httpErr(400, 'rules[' + i + '].value must be the OU distinguished name (OU=...,DC=...)');
      if (['department', 'company', 'office'].includes(b.type) && !/^[\p{L}\p{N} &._()/'-]{1,64}$/u.test(b.value)) throw httpErr(400, 'rules[' + i + '].value: letters, digits, spaces and & . _ ( ) / \' - only, at most 64');
      return b.type === 'default' ? { type: 'default' } : b;
    });
    if (method === 'transport') transportScope({ rules: out });   // refused here when Exchange cannot express it
    return out;
  }
  // how a template's rules become one transport rule condition: all, a group (by its address) or the words of one attribute
  function transportScope(t) {
    const rs = t.rules || [];
    if (rs.some((r) => r.type === 'default')) { if (rs.length > 1) throw httpErr(400, 'rules: a default template has only the default rule'); return { type: 'all' }; }
    if (rs.some((r) => r.type === 'ou')) throw httpErr(400, 'rules: an Exchange transport rule cannot select by OU - use a group, the department, company or office, or the mailbox method');
    const kinds = [...new Set(rs.map((r) => r.type))];
    if (kinds.length > 1) throw httpErr(400, 'rules: a transport-rule template uses one kind of rule (one Exchange condition): ' + kinds.join(' + ') + ' cannot be combined');
    if (kinds[0] === 'group') { if (rs.length > 1 || !rs[0].group_address) throw httpErr(400, 'rules: a transport-rule template selects one group, by the group\'s e-mail address (group_address)'); return { type: 'group', group: rs[0].group_address.toLowerCase() }; }
    if (rs.length > 10) throw httpErr(400, 'rules: at most 10 values for one transport rule');
    return { type: 'attribute', attribute: RULE_ATTR[kinds[0]], words: rs.map((r) => r.value) };
  }
  function cleanVersion(b0) {
    const b = body(b0 || {}).str('html', { required: true, max: 20000 }).str('disclaimer', { max: 1500 }).str('note', { max: 300 }).done();
    let banner = null;
    if (b0 && b0.banner) {
      const x = body(b0.banner).str('image_url', { max: 500 }).str('link', { max: 500 }).str('alt', { max: 120 }).done();
      if (x.image_url && !/^https:\/\/[^\s"'<>@]+$/i.test(x.image_url)) throw httpErr(400, 'banner.image_url must be an https address');
      if (x.link && !/^https:\/\/[^\s"'<>@]+$/i.test(x.link)) throw httpErr(400, 'banner.link must be an https address');
      if (x.image_url) banner = x;
    }
    const sz = L.sanitize(b.html);
    if (!sz.html.trim()) throw httpErr(400, 'html: nothing is left after the safe subset is applied');
    return { html: sz.html, disclaimer: b.disclaimer || '', banner, note: b.note || '', removed: sz.removed };
  }
  function createTemplate(b0, who) {
    human(who, 'writing a template');
    const b = body(b0 || {}).str('name', { required: true, max: 80 }).oneOf('method', METHODS, { required: true }).int('priority', { min: 1, max: 999, def: 100 }).bool('except_replies', { def: false }).bool('auto_repush', { def: false }).done();
    const rules = checkRules(b0 && b0.rules, b.method);
    const v1 = cleanVersion(Object.assign({ html: L.starter(ZYB_ORG) }, b0 && b0.html ? { html: b0.html, disclaimer: b0.disclaimer, banner: b0.banner } : {}));
    const t = { id: nextId(T, 'T'), name: b.name, method: b.method, rules, priority: b.priority, active: true, except_replies: b.except_replies, auto_repush: b.method === 'mailbox' && b.auto_repush, approved_v: null,
      versions: [{ v: 1, html: v1.html, disclaimer: v1.disclaimer, banner: v1.banner, note: v1.note || 'first version', status: 'draft', by: who.user, at: iso() }], created_by: who.user, created_at: iso() };
    T().put(t); touch();
    audit(who, 'email_sig.template.create', t.id, { name: t.name, method: t.method, rules: rules.length, removed_by_sanitiser: v1.removed });
    return Object.assign(tplView(t), { removed: v1.removed });
  }
  function updateTemplate(id, b0, who) {
    human(who, 'changing a template');
    const t = tpl(id);
    const b = body(b0 || {}).str('name', { max: 80 }).oneOf('method', METHODS).int('priority', { min: 1, max: 999 }).bool('active').bool('except_replies').bool('auto_repush').done();
    const before = { name: t.name, method: t.method, priority: t.priority, active: t.active, except_replies: t.except_replies, auto_repush: t.auto_repush, rules: t.rules };
    const method = b.method || t.method;
    if (b.method && b.method !== t.method && (doc('rules') || {})[t.id]) throw httpErr(409, 'this template has a deployed transport rule - remove it (a four-eyes change) before changing the method');
    const rules = b0 && b0.rules !== undefined ? checkRules(b0.rules, method) : (method === 'transport' ? (transportScope(t), t.rules) : t.rules);
    Object.assign(t, b, { rules, auto_repush: method === 'mailbox' && (b.auto_repush !== undefined ? b.auto_repush : t.auto_repush), updated_by: who.user, updated_at: iso() });
    T().put(t); touch();
    const changed = Object.keys(before).filter((k) => JSON.stringify(before[k]) !== JSON.stringify(t[k]));
    audit(who, 'email_sig.template.update', t.id, { changed });
    return tplView(t);
  }
  function addVersion(id, b0, who) {
    human(who, 'writing a template');
    const t = tpl(id), x = cleanVersion(b0);
    if ((t.versions || []).length >= 200) throw httpErr(409, 'a template keeps at most 200 versions');
    const v = Math.max(0, ...t.versions.map((y) => y.v)) + 1;
    t.versions.push({ v, html: x.html, disclaimer: x.disclaimer, banner: x.banner, note: x.note, status: 'draft', by: who.user, at: iso() });
    T().put(t); touch();
    audit(who, 'email_sig.version.create', t.id + ' v' + v, { removed_by_sanitiser: x.removed, size: x.html.length });
    return Object.assign(tplView(t), { removed: x.removed, v });
  }
  function submitVersion(id, v0, who) {
    human(who, 'submitting a version');
    const t = tpl(id), v = ver(t, Number(v0));
    if (v.status !== 'draft') throw httpErr(409, 'version ' + v.v + ' is ' + v.status + ', not a draft');
    if (t.method === 'transport') { const th = L.transportHtml(v, { mapping: settings().mapping, website: settings().website, logo: settings().logo_url }); if (th.size > 5120) throw httpErr(400, 'this version is ' + th.size + ' characters as a transport rule - the Exchange Online disclaimer limit is 5120; shorten it or use the mailbox method'); }
    Object.assign(v, { status: 'proposed', submitted_by: who.user, submitted_at: iso() });
    T().put(t); touch();
    audit(who, 'email_sig.version.submit', t.id + ' v' + v.v, {});
    return tplView(t);
  }
  function decideVersion(id, v0, b0, who) {
    human(who, 'approving a version');
    const b = body(b0 || {}).oneOf('decision', ['approve', 'reject'], { required: true }).str('reason', { max: 500 }).done();
    const t = tpl(id), v = ver(t, Number(v0));
    if (v.status !== 'proposed') throw httpErr(409, 'version ' + v.v + ' is ' + v.status + ' - only a proposed version is decided');
    if (v.by === who.user || v.submitted_by === who.user) throw httpErr(403, 'four-eyes: the person who wrote or submitted a version does not approve it');
    Object.assign(v, { status: b.decision === 'approve' ? 'approved' : 'rejected', decided_by: who.user, decided_at: iso(), reason: b.reason || '' });
    if (b.decision === 'approve') { v.previous_v = t.approved_v || null; t.approved_v = v.v; }
    T().put(t); touch();
    audit(who, 'email_sig.version.' + (b.decision === 'approve' ? 'approve' : 'reject'), t.id + ' v' + v.v, { reason: b.reason || null, previous: v.previous_v || null });
    // auto re-push: the approval of the version is the approval of pushing it (one approval per version, not per person)
    let dep = null;
    if (b.decision === 'approve' && t.auto_repush && t.method === 'mailbox' && exoReady()) {
      const targets = mailboxTargets(t, v, 'repush');
      if (targets.length) {
        dep = { id: nextId(D, 'SIG-'), template_id: t.id, template_name: t.name, version: v.v, method: 'mailbox', action: 'repush', reason: 'auto re-push after version ' + v.v + ' was approved', proposed_by: v.submitted_by || v.by, proposed_at: iso(),
          status: 'running', decided_by: who.user, decided_at: iso(), auto: true, targets, at: iso() };
        D().put(dep); audit(who, 'email_sig.deploy.auto_repush', dep.id, { template: t.id, version: v.v, mailboxes: targets.length });
        kick();
      }
    }
    return Object.assign(tplView(t), dep ? { auto_deployment: dep.id } : {});
  }
  function tplView(t) {
    const st = settings(), av = approvedVer(t);
    let th = null; try { th = t.method === 'transport' && av ? L.transportHtml(av, { mapping: st.mapping, website: st.website, logo: st.logo_url }) : null; } catch (e) { th = null; /* shown without the transport check */ }
    return { id: t.id, name: t.name, method: t.method, rules: t.rules, priority: t.priority, active: t.active !== false, except_replies: !!t.except_replies, auto_repush: !!t.auto_repush, approved_v: t.approved_v || null,
      rule_name: t.method === 'transport' ? ruleName(t) : null, transport: th ? { size: th.size, warnings: th.warnings } : null,
      versions: (t.versions || []).map((v) => ({ v: v.v, status: v.status, by: v.by, at: v.at, note: v.note, submitted_by: v.submitted_by || null, decided_by: v.decided_by || null, decided_at: v.decided_at || null, reason: v.reason || '', html: v.html, disclaimer: v.disclaimer, banner: v.banner })),
      created_by: t.created_by, created_at: t.created_at };
  }
  function diffVersions(id, a, b) {
    const t = tpl(id), x = ver(t, a), y = ver(t, b), d = L.diff(x.html, y.html);
    return { a, b, lines: d.lines, added: d.added, removed: d.removed, disclaimer_changed: (x.disclaimer || '') !== (y.disclaimer || ''), banner_changed: JSON.stringify(x.banner || null) !== JSON.stringify(y.banner || null) };
  }

  // ---------------------------------------------------------------------------------------------------------------- people, state
  const renderFor = (u, v, st) => L.render(v, L.effective(u, st).values, { website: st.website, logo: st.logo_url });
  // every person in scope: the template they get and the state of their signature - kept until the directory, settings or templates change
  function computed() {
    const k = stamp(); if (memo && memo.k === k) return memo.v;
    const st = settings(), all = tpls(), D0 = dir(), rulesState = doc('rules') || {}, rb = doc('readback') || {}, mbx = new Map(M().all().map((x) => [x.id, x]));
    const people = [];
    for (const u of D0.users) {
      if (u.enabled === false) continue;
      const t = L.assign(u, all, st), row = { key: u.key, sam: u.sam, name: L.effective(u, st).values.displayName || u.key, created: u.created, template: t ? t.id : null, method: t ? t.method : null, state: 'no template' };
      if (t && t.method === 'transport') {
        const rs = rulesState[t.id], live = rb.rules && rb.rules[ruleName(t)];
        row.state = !rs ? 'not deployed' : rs.failed ? 'failed' : live === 'drifted' || live === 'missing' ? live : rs.verified ? 'in sync' : 'not verified';
      } else if (t) {
        const av = approvedVer(t), cur = av ? renderFor(u, av, st).hash : null, m = mbx.get(u.key);
        row.state = !m ? 'not deployed' : m.ok === false ? 'failed' : m.changed_outside ? 'changed in Outlook' : m.hash === cur && m.template === t.id ? 'in sync' : 'out of date';
      }
      people.push(row);
    }
    memo = { k, v: { people, st } }; return memo.v;
  }
  function usersView(who, q0) {
    const { people } = computed(), byT = {};
    for (const p of people) byT[p.template || '-'] = (byT[p.template || '-'] || 0) + 1;
    const joinCut = now() - 30 * DAY;
    audit(who, 'email_sig.users.read', 'people', { rows: people.length });
    return { at: dir().at, total: people.length, per_template: byT, people: people.slice(0, 20000), joiners: people.filter((p) => p.created && Date.parse(p.created) >= joinCut),
      note: 'New joiners: HR Onboarding has no signature hook yet - the people created in the last 30 days are listed here with their state.' };
  }
  function qualityView(who) {
    const d = dir(), st = settings(), r = L.quality(d.users, st);
    audit(who, 'email_sig.quality.read', 'people', Object.assign({}, r.counts));
    return { at: d.at, counts: r.counts, rows: r.rows.slice(0, 20000), fix_in: 'ad-manage.html', note: 'Fix these in Active Directory (AD Management: a change there is proposed and approved by a second person). Nothing is edited from this page. Entra ID values come from AD for synced users.' };
  }

  // ---------------------------------------------------------------------------------------------------------------- preview / send
  function findPerson(key) { const k = s(key, 320).toLowerCase(); const u = dir().users.find((x) => x.key === k || (x.sam && x.sam.toLowerCase() === k)); if (!u) throw httpErr(404, 'that person is not in the last directory read'); return u; }
  function previewSrc(b0) {
    const b = body(b0 || {}).str('template_id', { id: true }).int('v', { min: 1, max: 100000 }).str('user', { max: 320 }).done();
    let v;
    if (b0 && b0.html !== undefined) v = cleanVersion({ html: b0.html, disclaimer: b0.disclaimer, banner: b0.banner });
    else { if (!b.template_id) throw httpErr(400, 'template_id or html is required'); const t = tpl(b.template_id); v = b.v ? ver(t, b.v) : approvedVer(t) || t.versions[t.versions.length - 1]; }
    return { b, v };
  }
  function preview(b0, who) {
    const { b, v } = previewSrc(b0), st = settings();
    const r = b.user ? renderFor(findPerson(b.user), v, st) : L.renderLabels(v, { website: st.website, logo: st.logo_url });
    const th = L.transportHtml(v, { mapping: st.mapping, website: st.website, logo: st.logo_url });
    if (b.user) audit(who, 'email_sig.preview.person', b.template_id || 'draft', { person: findPerson(b.user).sam || 'entra-only', v: b.v || null });
    return { html: r.html, size: r.size, removed: (v.removed || []).concat(r.removed || []), transport: { html: th.html, size: th.size, warnings: th.warnings, over_limit: th.size > 5120 }, labels: !b.user };
  }
  async function relay(m) {
    if (opts.relay) return opts.relay(m);
    const S = app.discovery && app.discovery.siem;
    if (!S || typeof S.call !== 'function' || (S.configured && !S.configured())) return { ok: false, error: 'the SIEM link is not configured, so the platform e-mail relay cannot be reached' };
    try { const r = await S.call('POST', '/reports/deliver', { user: 'system:itam-notify', role: 'admin' }, m); return r && r.status === 200 ? { ok: true } : { ok: false, error: (r && r.json && r.json.error) || 'the e-mail relay answered HTTP ' + (r && r.status) }; }
    catch (e) { return { ok: false, error: s(e.message || 'the e-mail relay is not reachable', 200) }; }
  }
  async function testSend(b0, who) {
    human(who, 'a test e-mail');
    const { b, v } = previewSrc(b0), st = settings();
    const me = dir().users.find((u) => [u.sam, u.upn, u.key, (u.upn || '').split('@')[0]].map((x) => String(x || '').toLowerCase()).includes(String(who.user).toLowerCase()));
    if (!me || !me.key) throw httpErr(409, 'your own mailbox address is not in the last directory read - a test e-mail goes only to the requester\'s own mailbox');
    const r = b.user ? renderFor(findPerson(b.user), v, st) : L.renderLabels(v, { website: st.website, logo: st.logo_url });
    const out = await relay({ id: ('sig-test-' + now()).slice(0, 80), subject: 'Signature test - ' + ZYB_ORG.short, text: 'This is a test of an e-mail signature template. Nothing was deployed.', html: '<p>This is a test of an e-mail signature template. Nothing was deployed.</p><br>' + r.html, recipients: [me.key] });
    audit(who, 'email_sig.test_send', b.template_id || 'draft', { to_domain: me.key.split('@')[1], person: b.user ? (findPerson(b.user).sam || 'entra-only') : null, ok: !!out.ok });
    if (!out.ok) throw httpErr(424, 'the test e-mail was not sent: ' + s(out.error, 300) + ' - check the e-mail relay (Reporting Center -> Delivery)');
    return { ok: true, sent_to: me.key };
  }

  // ---------------------------------------------------------------------------------------------------------------- deployment
  // templates that come before t: specific rules before the default, then priority - their scopes are exceptions of t's transport rule
  function exceptionsFor(t) {
    const all = tpls().filter((x) => x.active !== false && x.approved_v && x.id !== t.id), isDef = (x) => (x.rules || []).some((r) => r.type === 'default');
    const before = all.filter((x) => (isDef(t) && !isDef(x)) || (isDef(t) === isDef(x) && ((x.priority || 100) < (t.priority || 100) || ((x.priority || 100) === (t.priority || 100) && x.id < t.id))));
    const ex = [];
    for (const x of before) { try { const sc = transportScope(x); if (sc.type !== 'all') ex.push(sc); } catch (e) { /* an OU / mixed template cannot be an Exchange exception: said in the dry-run */ } }
    return ex.slice(0, 40);
  }
  function mailboxTargets(t, v, action) {
    const st = settings(), mbx = new Map(M().all().map((x) => [x.id, x])), all = tpls();
    const out = [];
    for (const u of dir().users) {
      if (u.enabled === false || !u.key) continue;
      const a = L.assign(u, all, st); if (!a || a.id !== t.id) continue;
      const r = renderFor(u, v, st), m = mbx.get(u.key);
      if (action === 'repush' && m && m.ok !== false && m.hash === r.hash && m.template === t.id && !m.changed_outside) continue;
      if (r.size > 16000) continue;
      out.push({ key: u.key, sam: u.sam, html: r.html, hash: r.hash, state: 'pending' });
    }
    return out;
  }
  function plan(t, action) {
    const st = settings(), av = approvedVer(t);
    if (action !== 'remove' && !av) throw httpErr(409, 'template ' + t.id + ' has no approved version yet - a different administrator approves a version first');
    let v = av;
    if (action === 'rollback') {
      const prev = av.previous_v ? ver(t, av.previous_v) : null;
      if (!prev) throw httpErr(409, 'there is no earlier approved version to go back to');
      v = prev;
    }
    if (t.method === 'transport') {
      if (action === 'repush') throw httpErr(400, 'a transport rule needs no re-push: Exchange fills each person\'s details when the message is sent');
      const name = ruleName(t);
      if (action === 'remove') return { method: 'transport', version: null, targets: [{ kind: 'rule', name, op: 'remove', state: 'pending' }], warnings: [] };
      const th = L.transportHtml(v, { mapping: st.mapping, website: st.website, logo: st.logo_url });
      if (th.size > 5120) throw httpErr(400, 'the rendered rule is ' + th.size + ' characters - the Exchange Online limit is 5120');
      const scope = transportScope(t), except = exceptionsFor(t), had = !!(doc('rules') || {})[t.id];
      return { method: 'transport', version: v.v, warnings: th.warnings, targets: [{ kind: 'rule', name, op: had ? 'update' : 'create', html: th.html, hash: th.hash, scope, except, except_replies: !!t.except_replies, state: 'pending' }] };
    }
    if (action === 'remove') throw httpErr(400, 'the mailbox method has no removal here - deploy a different template, or clear the signature in Outlook');
    const targets = mailboxTargets(t, v, action);
    return { method: 'mailbox', version: v.v, targets, warnings: targets.length ? [] : ['no mailbox would change'] };
  }
  function dryRun(b0, who) {
    const b = body(b0 || {}).str('template_id', { required: true, id: true }).oneOf('action', ACTIONS, { required: true }).done();
    const t = tpl(b.template_id), p = plan(t, b.action);
    audit(who, 'email_sig.dry_run', t.id, { action: b.action, method: p.method, targets: p.targets.length });
    return { template_id: t.id, action: b.action, method: p.method, version: p.version, warnings: p.warnings, count: p.targets.length,
      targets: p.targets.slice(0, 5000).map((x) => (x.kind === 'rule' ? { kind: 'rule', name: x.name, op: x.op, scope: x.scope || null, except: x.except || [], except_replies: !!x.except_replies, size: x.html ? x.html.length : 0, html: x.html || null } : { kind: 'mailbox', key: x.key, sam: x.sam, size: x.html.length })) };
  }
  function propose(b0, who) {
    human(who, 'proposing a deployment');
    const b = body(b0 || {}).str('template_id', { required: true, id: true }).oneOf('action', ACTIONS, { required: true }).str('reason', { required: true, min: 10, max: 600 }).done();
    if (!exoReady()) throw httpErr(409, 'Exchange Online PowerShell is not set up - an administrator sets it in HR Offboarding -> Exchange Online settings');
    const t = tpl(b.template_id), p = plan(t, b.action);
    if (!p.targets.length) throw httpErr(409, 'nothing would change - every mailbox already has this signature');
    if (D().all().some((x) => x.template_id === t.id && ['proposed', 'running'].includes(x.status))) throw httpErr(409, 'template ' + t.id + ' already has a deployment waiting or running');
    const dep = { id: nextId(D, 'SIG-'), template_id: t.id, template_name: t.name, version: p.version, method: p.method, action: b.action, reason: b.reason, warnings: p.warnings, proposed_by: who.user, proposed_at: iso(), status: 'proposed', targets: p.targets, at: iso() };
    D().put(dep);
    audit(who, 'email_sig.deploy.propose', dep.id, { template: t.id, version: p.version, method: p.method, action: b.action, targets: p.targets.length });
    return depView(dep, true);
  }
  function decide(id, b0, who) {
    human(who, 'approving a deployment');
    const b = body(b0 || {}).oneOf('decision', ['approve', 'reject'], { required: true }).str('reason', { max: 500 }).done();
    const dep = D().get(param(id)); if (!dep) throw httpErr(404, 'no deployment ' + id);
    if (dep.status !== 'proposed') throw httpErr(409, dep.id + ' is ' + dep.status);
    if (dep.proposed_by === who.user) throw httpErr(403, 'four-eyes: the person who proposed a deployment does not approve it');
    Object.assign(dep, { status: b.decision === 'approve' ? 'running' : 'rejected', decided_by: who.user, decided_at: iso(), decision_reason: b.reason || '' });
    D().put(dep);
    audit(who, 'email_sig.deploy.' + (b.decision === 'approve' ? 'approve' : 'reject'), dep.id, { template: dep.template_id, version: dep.version, method: dep.method, action: dep.action, targets: dep.targets.length });
    if (b.decision === 'approve') kick();
    return depView(dep, true);
  }
  function resume(id, who) {
    human(who, 'resuming a deployment');
    const dep = D().get(param(id)); if (!dep) throw httpErr(404, 'no deployment ' + id);
    if (!['partial', 'failed'].includes(dep.status)) throw httpErr(409, dep.id + ' is ' + dep.status + ' - only a partial or failed deployment is resumed');
    let n = 0; for (const x of dep.targets) if (x.state === 'failed') { x.state = 'pending'; x.error = null; n++; }
    dep.status = 'running'; D().put(dep);
    audit(who, 'email_sig.deploy.resume', dep.id, { retried: n });
    kick(); return depView(dep, true);
  }
  const kick = () => { if (opts.noKick) return; setImmediate(() => { pump().catch((e) => lg.every('email-sig:pump', 600000, 'warn', 'email signatures: a deployment step failed', { err: s(e.message, 200) })); }); };
  // one step of every running deployment: a transport rule, or one batch of mailboxes; resumable (the state is in the store)
  async function pump() {
    if (busy) return 0; busy = true; let steps = 0;
    try {
      for (const dep of D().all((x) => x.status === 'running')) { await step(dep); steps++; }
    } finally { busy = false; }
    return steps;
  }
  async function step(dep) {
    const X = exo(); const fail = (msg) => { for (const x of dep.targets) if (x.state === 'pending') { x.state = 'failed'; x.error = msg; } };
    if (!X || !exoReady()) fail('Exchange Online PowerShell is not set up');
    else if (dep.method === 'transport') {
      const x = dep.targets[0], rules = doc('rules') || {};
      if (x.state === 'pending') {
        const r = x.op === 'remove' ? await X.run('sig-remove-rule', { name: x.name })
          : await X.run('sig-set-rule', { name: x.name, html: x.html, scope: x.scope, except: x.except || [], except_replies: !!x.except_replies, comments: ('Managed by the IT platform - template ' + dep.template_id + ' v' + dep.version + ', ' + dep.id).slice(0, 200) });
        if (!r || !r.ok) { x.state = 'failed'; x.error = s(r && r.error, 300); rules[dep.template_id] = Object.assign({}, rules[dep.template_id] || { name: x.name }, { failed: true, error: x.error, at: iso() }); }
        else if (x.op === 'remove') { x.state = r.data && r.data.gone ? 'verified' : 'failed'; x.error = r.data && r.data.gone ? null : 'read back: the rule is still there'; if (x.state === 'verified') delete rules[dep.template_id]; }
        else {
          const same = L.normHtml(r.data && r.data.html) === L.normHtml(x.html), on = /^enabled$/i.test(String(r.data && r.data.state || 'Enabled'));
          x.state = same && on ? 'verified' : 'failed'; x.error = same ? (on ? null : 'read back: the rule is ' + s(r.data.state, 40)) : 'read back: the rule text in Exchange differs from what was approved';
          rules[dep.template_id] = { name: x.name, version: dep.version, hash: x.hash, html: x.html, at: iso(), deployment: dep.id, verified: x.state === 'verified', failed: x.state !== 'verified', error: x.error };
        }
        putDoc('rules', rules);
      }
    } else {
      const st = settings();
      // one mailbox the runner would refuse never fails the batch: it is marked here
      for (const x of dep.targets) if (x.state === 'pending') { const why = require('./exo').sigCheck('sig-set-mailboxes', { items: [{ identity: x.key, html: x.html }], pause_ms: 0 }); if (why) { x.state = 'failed'; x.error = why; } }
      const batch = dep.targets.filter((x) => x.state === 'pending').slice(0, 50);
      if (batch.length) {
        const t0 = now(), r = await X.run('sig-set-mailboxes', { items: batch.map((x) => ({ identity: x.key, html: x.html })), pause_ms: Math.max(0, Math.min(5000, st.pause_ms)) });
        const back = new Map(((r && r.ok && r.data && r.data.items) || []).map((y) => [String(y.identity || '').toLowerCase(), y]));
        for (const x of batch) {
          const y = back.get(x.key);
          if (!r || !r.ok) { x.state = 'failed'; x.error = s(r && r.error, 300); }
          else if (!y || !y.ok) { x.state = 'failed'; x.error = s(y && y.error || 'no answer for this mailbox', 300); }
          else if (L.normHtml(y.html) !== L.normHtml(x.html)) { x.state = 'failed'; x.error = 'read back: the signature in Exchange differs from what was sent'; }
          else x.state = 'verified';
          const prev = M().get(x.key) || {};
          M().put(x.state === 'verified' ? { id: x.key, template: dep.template_id, version: dep.version, hash: x.hash, at: iso(), ok: true, deployment: dep.id }
            : Object.assign({}, prev, { id: x.key, ok: prev.ok === true && prev.template === dep.template_id ? prev.ok : false, error: x.error, failed_at: iso(), deployment: dep.id }));
        }
        const secs = Math.max(1, Math.round((now() - t0) / 1000));
        putDoc('throughput', { at: iso(), mailboxes: batch.length, seconds: (r && r.data && r.data.seconds) || secs, per_minute: Math.round(batch.length / Math.max(1, (r && r.data && r.data.seconds) || secs) * 600) / 10 });
      }
    }
    const left = dep.targets.filter((x) => x.state === 'pending').length, bad = dep.targets.filter((x) => x.state === 'failed').length;
    if (!left) {
      dep.status = bad === 0 ? 'done' : bad === dep.targets.length ? 'failed' : 'partial'; dep.finished_at = iso();
      putDoc('last_deploy', { at: iso(), id: dep.id, ok: bad === 0, status: dep.status });
      audit(SYS, 'email_sig.deploy.' + dep.status, dep.id, { template: dep.template_id, version: dep.version, method: dep.method, verified: dep.targets.length - bad, failed: bad, approved_by: dep.decided_by });
    }
    D().put(dep); memo = null;
  }
  function depView(dep, names) {
    const c = (st) => dep.targets.filter((x) => x.state === st).length;
    const v = { id: dep.id, template_id: dep.template_id, template_name: dep.template_name, version: dep.version, method: dep.method, action: dep.action, reason: dep.reason, warnings: dep.warnings || [], status: dep.status,
      proposed_by: dep.proposed_by, proposed_at: dep.proposed_at, decided_by: dep.decided_by || null, decided_at: dep.decided_at || null, auto: !!dep.auto, finished_at: dep.finished_at || null,
      counts: { total: dep.targets.length, pending: c('pending'), verified: c('verified'), failed: c('failed') } };
    if (dep.method === 'transport') v.rules = dep.targets.map((x) => ({ name: x.name, op: x.op, state: x.state, error: x.error || null, scope: x.scope || null, except: x.except || [], html: x.html || null }));
    if (names && dep.method === 'mailbox') v.mailboxes = dep.targets.map((x) => ({ key: x.key, sam: x.sam, state: x.state, error: x.error || null }));
    return v;
  }
  function depDetail(id, who) { const dep = D().get(param(id)); if (!dep) throw httpErr(404, 'no deployment ' + id); audit(who, 'email_sig.deploy.read', dep.id, { mailboxes: dep.method === 'mailbox' ? dep.targets.length : 0 }); return depView(dep, true); }

  // ---------------------------------------------------------------------------------------------------------------- read-back
  async function readback(who, scheduled) {
    if (!scheduled) human(who, 'a read-back');
    const X = exo(), rules = doc('rules') || {};
    if (!X || !exoReady()) { const rb = { at: iso(), ok: false, error: 'Exchange Online PowerShell is not set up', error_kind: 'not-set-up', rules: {}, by: who.user }; putDoc('readback', rb); memo = null; if (!scheduled) throw httpErr(409, rb.error + ' - HR Offboarding -> Exchange Online settings'); return rb; }
    const r = await X.run('sig-get-rules', {});
    let rb;
    if (!r || !r.ok) {
      rb = Object.assign({}, doc('readback') || {}, { at: iso(), ok: false, error: s(r && r.error, 300), error_kind: errorKind(r && r.error), by: who.user });
      lg.every('email-sig:readback', 3600000, 'warn', 'email signatures: the transport rules could not be read back', { kind: rb.error_kind });
    } else {
      const live = new Map(((r.data && r.data.rules) || []).map((x) => [String(x.name), x])), state = {};
      for (const [tid, x] of Object.entries(rules)) {
        if (!x.name) continue; const l = live.get(x.name);
        state[x.name] = !l ? 'missing' : !/^enabled$/i.test(String(l.state || '')) ? 'drifted' : x.html && L.normHtml(l.html) !== L.normHtml(x.html) ? 'drifted' : 'in_sync';
        if (state[x.name] !== 'in_sync') state[x.name + ':changed'] = l && l.changed ? String(l.changed).slice(0, 30) : null;
      }
      const known = new Set(Object.values(rules).map((x) => x.name)), extra = [...live.keys()].filter((n) => !known.has(n));
      const others = (r.data && r.data.others) || [], cut = now() - 7 * DAY;
      rb = { at: iso(), ok: true, error: null, error_kind: null, by: who.user, rules: state, extra_sig: extra.length, extra_sig_names: extra.slice(0, 50).map((n) => s(n, 80)),
        others: { total: others.length, changed_7d: others.filter((o) => o.changed && Date.parse(o.changed) >= cut).length, redirecting: others.filter((o) => o.redirects).length, last_changed: others.map((o) => o.changed).filter(Boolean).sort().pop() || null } };
      // pushed mailboxes: a signature changed by its owner in Outlook is shown (at most 200 read per read-back)
      const pushed = M().all((m) => m.ok === true).slice(0, 200);
      if (pushed.length) {
        const mr = await X.run('sig-get-mailboxes', { identities: pushed.map((m) => m.id) });
        if (mr && mr.ok) {
          const byId = new Map(((mr.data && mr.data.items) || []).map((y) => [String(y.identity).toLowerCase(), y]));
          const D0 = dir(), st = settings(), all = tpls();
          for (const m of pushed) {
            const y = byId.get(m.id); if (!y || !y.ok) continue;
            const u = D0.users.find((z) => z.key === m.id), t = all.find((z) => z.id === m.template), v = t && (t.versions || []).find((z) => z.v === m.version);
            if (!u || !v) continue;
            const exp = renderFor(u, v, st);
            const changed = L.normHtml(y.html) !== L.normHtml(exp.html) && exp.hash === m.hash;
            if (!!m.changed_outside !== changed) M().put(Object.assign({}, m, { changed_outside: changed }));
          }
          rb.mailboxes_read = pushed.length;
        } else rb.mailboxes_error = s(mr && mr.error, 200);
      }
    }
    putDoc('readback', rb); memo = null;
    audit(who, scheduled ? 'email_sig.readback.auto' : 'email_sig.readback', 'exchange-online', { ok: rb.ok, error_kind: rb.error_kind || null, drifted: Object.values(rb.rules || {}).filter((x) => x === 'drifted').length, missing: Object.values(rb.rules || {}).filter((x) => x === 'missing').length, extra_sig: rb.extra_sig || 0 });
    return rb;
  }
  // the hosted logo: HTTPS HEAD from the platform server, kept 6 hours
  async function checkLogo(force) {
    const st = settings(), prev = doc('logo');
    if (!st.logo_url) { putDoc('logo', null); return null; }
    if (!force && prev && prev.url === st.logo_url && now() - Date.parse(prev.at) < 6 * H) return prev;
    let rec;
    try {
      const r = await request(st.logo_url, { method: 'HEAD', timeoutMs: 15000 });
      const ct = String((r.headers && (r.headers['content-type'] || r.headers['Content-Type'])) || '');
      rec = { url: st.logo_url, at: iso(), ok: r.status >= 200 && r.status < 300 && (!ct || /^image\//i.test(ct)), status: r.status, type: ct.slice(0, 60), error: r.status >= 300 ? 'HTTP ' + r.status : ct && !/^image\//i.test(ct) ? 'not an image (' + ct.slice(0, 40) + ')' : null };
    } catch (e) { rec = { url: st.logo_url, at: iso(), ok: false, status: null, error: s(e.message, 200) }; }
    putDoc('logo', rec); return rec;
  }

  // ---------------------------------------------------------------------------------------------------------------- settings
  function saveSettings(b0, who) {
    human(who, 'changing the signature settings');
    const b = body(b0 || {}).oneOf('source', SOURCES).str('group', { max: 400, re: /^$|^[A-Za-z0-9 ._$-]{1,256}$|^CN=[^\u0000-\u001f]{1,396}$/i, msg: 'group must be a group name (sAMAccountName) or its DN (CN=...), or empty for everyone with a mailbox' })
      .oneOf('phone_format', ['e164', 'any']).str('website', { max: 300 }).str('logo_url', { max: 500 }).int('pause_ms', { min: 0, max: 5000 }).oneOf('auto_read_hours', [0, 1, 6, 12, 24]).done();
    for (const k of ['website', 'logo_url']) if (b[k] && !/^https:\/\/[A-Za-z0-9.-]+(:\d{2,5})?(\/[^\s"'<>]*)?$/.test(b[k])) throw httpErr(400, k + ' must be an https address (a hosted logo: a transport rule cannot embed an image)');
    let mapping;
    if (b0 && b0.mapping !== undefined) {
      if (!b0.mapping || typeof b0.mapping !== 'object' || Array.isArray(b0.mapping)) throw httpErr(400, 'mapping must be an object {field: {ad, entra}}');
      mapping = {};
      for (const [f, m] of Object.entries(b0.mapping)) {
        if (!L.FIELDS.includes(f)) throw httpErr(400, 'mapping: ' + f + ' is not a field (' + L.FIELDS.join(', ') + ')');
        const x = body(m).str('ad', { max: 40 }).str('entra', { max: 40 }).done();
        if (x.ad && !L.AD_ATTRS.includes(x.ad)) throw httpErr(400, 'mapping.' + f + '.ad: ' + x.ad + ' is not an attribute that may be read');
        if (x.entra && !L.ENTRA_PROPS.includes(x.entra)) throw httpErr(400, 'mapping.' + f + '.entra: ' + x.entra + ' is not a property that may be read');
        mapping[f] = { ad: x.ad || '', entra: x.entra || '' };
      }
    }
    const prev = settings(), next = Object.assign({}, prev, b, mapping ? { mapping: Object.assign({}, prev.mapping, mapping) } : {});
    putDoc('settings', Object.assign({}, next, { updated_by: who.user, updated_at: iso() })); memo = null;
    const changed = Object.keys(b).concat(mapping ? ['mapping'] : []).filter((k) => JSON.stringify(prev[k]) !== JSON.stringify(next[k]));
    audit(who, 'email_sig.settings', 'settings', { changed, source: next.source, mapping: mapping ? Object.keys(mapping) : [] });
    if (b.logo_url !== undefined) checkLogo(true).catch((e) => lg.every('email-sig:logo', 3600000, 'warn', 'email signatures: the logo check failed', { err: s(e.message, 200) }));
    return view(who);
  }

  // ---------------------------------------------------------------------------------------------------------------- views
  function counts() {
    const { people } = computed(), c = (m, st) => people.filter((p) => p.method === m && p.state === st).length;
    const rules = doc('rules') || {}, rb = doc('readback') || {}, rstate = rb.rules || {};
    const names = Object.values(rules).map((x) => x.name).filter(Boolean);
    const transport = { rules: names.length, in_sync: names.filter((n) => rstate[n] === 'in_sync' || (rstate[n] === undefined && Object.values(rules).find((x) => x.name === n).verified)).length,
      drifted: names.filter((n) => rstate[n] === 'drifted').length, missing: names.filter((n) => rstate[n] === 'missing').length, failed: Object.values(rules).filter((x) => x.failed).length,
      templates: tpls().filter((t) => t.method === 'transport' && t.active !== false && t.approved_v).length, extra_sig: rb.extra_sig || 0 };
    transport.not_deployed = Math.max(0, transport.templates - names.length);
    const mailbox = { in_scope: people.filter((p) => p.method === 'mailbox').length, deployed: c('mailbox', 'in sync') + c('mailbox', 'out of date') + c('mailbox', 'changed in Outlook'), in_sync: c('mailbox', 'in sync'), out_of_date: c('mailbox', 'out of date') + c('mailbox', 'changed in Outlook'), changed_in_outlook: c('mailbox', 'changed in Outlook'), failed: c('mailbox', 'failed'), not_deployed: c('mailbox', 'not deployed') };
    const inScope = people.filter((p) => p.template).length, applied = people.filter((p) => p.state === 'in sync').length;
    return { people, transport, mailbox, coverage: { in_scope: inScope, applied, pct: inScope ? Math.round(applied / inScope * 1000) / 10 : null, no_template: people.filter((p) => !p.template).length } };
  }
  // COUNTS ONLY - no person's name, address or attribute; template names are configuration, shown as text
  function summary() {
    const all = tpls(), d = dir(), q = L.quality(d.users, settings()).counts, k = counts(), rb = doc('readback'), ld = doc('last_deploy'), X = exo(), lt = X && X.view ? X.view().last_test : null, logo = doc('logo'), tp = doc('throughput');
    const waitingV = all.reduce((n, t) => n + (t.versions || []).filter((v) => v.status === 'proposed').length, 0), waitingD = D().all((x) => x.status === 'proposed').length;
    const setUp = all.length > 0 || exoReady();
    const runner = rb && rb.at ? { state: rb.ok ? 'ok' : 'failed', at: rb.at, why: rb.ok ? null : rb.error_kind } : lt ? { state: lt.ok ? 'ok' : 'failed', at: lt.at || null, why: lt.ok ? null : errorKind(lt.error) } : { state: 'unknown', at: null, why: null };
    const joinCut = now() - 30 * DAY;
    return { set_up: setUp, at: iso(),
      templates: { total: all.length, active: all.filter((t) => t.active !== false && t.approved_v).length, transport: all.filter((t) => t.method === 'transport').length, mailbox: all.filter((t) => t.method === 'mailbox').length, waiting_approval: waitingV,
        names: all.slice(0, 50).map((t) => ({ id: t.id, name: t.name, method: t.method, active: t.active !== false && !!t.approved_v })) },
      transport: k.transport, mailbox: k.mailbox, coverage: k.coverage,
      data_quality: { users: q.users, with_issue: q.with_issue, missing_title: q.missing_title, missing_department: q.missing_department, missing_phone: q.missing_phone, missing_name_ar: q.missing_name_ar, bad_phone: q.bad_phone, mismatches: q.mismatches, pct_with_issue: q.users ? Math.round(q.with_issue / q.users * 1000) / 10 : null },
      approvals_waiting: { versions: waitingV, deployments: waitingD, total: waitingV + waitingD },
      deployments: { running: D().all((x) => x.status === 'running').length, failed: D().all((x) => x.status === 'failed' || x.status === 'partial').length },
      last_deploy: ld ? { at: ld.at, ok: !!ld.ok, status: ld.status } : null,
      last_readback: rb && rb.at ? { at: rb.at, ok: !!rb.ok, error_kind: rb.error_kind || null, other_rules: rb.others ? rb.others.total : null, other_rules_changed_7d: rb.others ? rb.others.changed_7d : null, other_rules_redirecting: rb.others ? rb.others.redirecting : null, last_rule_change: rb.others ? rb.others.last_changed : null,
        drifted_changed_at: Object.entries(rb.rules || {}).filter(([n, v]) => /:changed$/.test(n) && v).map(([, v]) => v).sort().pop() || null } : null,
      exo: { configured: !!X, ready: exoReady(), runner },
      logo: { set: !!settings().logo_url, reachable: logo ? !!logo.ok : null, checked_at: logo ? logo.at : null, status: logo ? logo.status : null, why: logo && !logo.ok ? s(logo.error, 120) : null },
      throughput: tp ? { at: tp.at, mailboxes: tp.mailboxes, seconds: tp.seconds, per_minute: tp.per_minute } : null,
      directory: { at: d.at, users: d.users.filter((u) => u.enabled !== false).length, new_joiners: d.users.filter((u) => u.enabled !== false && u.created && Date.parse(u.created) >= joinCut).length, source: settings().source } };
  }
  function aiStatus() {
    const cfg = (app.config && app.config.email_signatures_ai) || {};
    if (cfg.enabled === false) return { enabled: false, reason: 'AI switched off in config (email_signatures_ai.enabled)' };
    let ok = false; try { ok = !!(opts.sdk || (app.settings && require('./ai-backend').allowed(app.settings.get()))); } catch (e) { ok = false; /* settings unreadable: external AI stays off */ }
    if (!ok) return { enabled: false, reason: 'external AI is not allowed in IT Asset Management settings, or the AI engine is off' };
    if (!getKey()) return { enabled: false, reason: 'no Anthropic API key' };
    if (!loadSdk()) return { enabled: false, reason: 'Anthropic SDK not installed' };
    return { enabled: true, model: cfg.model || 'claude-opus-5-5' };
  }
  function view(who) {
    const st = settings(), k = counts(), X = exo();
    return { settings: { source: st.source, mapping: st.mapping, group: st.group, phone_format: st.phone_format, website: st.website, logo_url: st.logo_url, pause_ms: st.pause_ms, auto_read_hours: st.auto_read_hours, updated_by: st.updated_by || null, updated_at: st.updated_at || null },
      sources: sourcesState(), fields: L.FIELDS.map((f) => ({ id: f, label: L.LABEL[f], token: L.TOKENS[f] || null })), ad_attrs: L.AD_ATTRS, entra_props: L.ENTRA_PROPS, tags: [...L.TAGS], rule_types: L.RULE_TYPES,
      brand: { colors: ZYB_ORG.colors || {}, website: ZYB_ORG.website || '' },
      directory: { at: dir().at, by: dir().by || null, users: dir().users.length, errors: dir().errors || [], truncated: !!dir().truncated },
      exo: X ? { ready: exoReady(), view: X.view ? (({ organization, last_test }) => ({ organization, last_test }))(X.view()) : null } : { ready: false, why: 'HR Offboarding (which holds the Exchange Online runner) is not installed' },
      templates: tpls().map(tplView), counts: { transport: k.transport, mailbox: k.mailbox, coverage: k.coverage },
      deployments: D().all().sort((a, b) => String(b.id).localeCompare(String(a.id))).slice(0, 100).map((d) => depView(d, false)),
      readback: doc('readback'), logo: doc('logo'), throughput: doc('throughput'), ai: aiStatus(),
      limits: {
        transport: 'Transport rule (recommended): Exchange appends the signature at the bottom of the message as it leaves - it is not visible in the sender\'s Sent Items or while writing; it follows the whole thread, not just the new text; Exchange fills the values from ITS directory (an AD extensionAttribute only when synced to Exchange as CustomAttributeN); a line cannot be hidden when a value is empty; images must be hosted https addresses (no embedded CID images); the HTML is limited to 5120 characters; an encrypted or signed message gets the "Wrap" fallback.',
        mailbox: 'Mailbox signature push: Set-MailboxMessageConfiguration sets the Outlook on the web signature; new Outlook and Outlook desktop use it only when roaming signatures are on in the tenant. The person can change it in Outlook (shown as "changed in Outlook"). Values are filled in here, so a change in AD needs a re-push.',
      } };
  }

  // ---------------------------------------------------------------------------------------------------------------- AI drafting helper
  const dc = (app.config && app.config.discovery) || {};
  let Ctor = null;
  const getKey = opts.getKey || (() => { try { return require('./secret-values').fileValue(process.env.SENTRA_ITAM_SECRETS || '/etc/sentra-itam/secrets.json', 'anthropic_api_key', dc.vault_key_file); } catch (e) { return ''; /* no key file: AI off */ } });
  function loadSdk() { if (opts.sdk) return opts.sdk; if (Ctor) return Ctor;
    for (const p of ['@anthropic-ai/sdk', '/opt/sentra-itam/vendor/node_modules/@anthropic-ai/sdk', '/opt/sentra-siem/vendor/node_modules/@anthropic-ai/sdk']) { try { const m = require(p); Ctor = require('./ai-backend').wrap(m.Anthropic || m.default || m); return Ctor; } catch (e) { /* not at this path: the next one is tried */ } }
    return null; }
  const SYSTEM = 'You draft e-mail signature TEMPLATES (HTML) for an IT platform. Output ONE ```html fenced block, then at most 5 short notes. '
    + 'Use only these placeholders, exactly: ' + L.PLACEHOLDERS.map((p) => '{{' + p + '}}').join(' ') + '. Wrap an optional line in {{#if field}} ... {{/if}} so it is hidden when the value is empty. '
    + 'Use tables and inline styles only (e-mail clients ignore <style>). Allowed tags: ' + [...L.TAGS].join(', ') + '. No scripts, event handlers, forms, iframes or embedded images; links only https:, mailto:{{email}}, tel:{{mobile}} / tel:{{phone}} or {{website}}; images only {{logo}} or https. '
    + 'An Arabic block uses <div dir="rtl" lang="ar">. Never invent a person, phone number or address - placeholders only. You cannot save, approve or deploy anything: a person reviews the draft, saves it as a version and a different administrator approves it.';
  async function ask(b0, who) {
    human(who, 'asking the AI');
    const b = body(b0 || {}).str('request', { required: true, min: 5, max: 2000 }).done();
    const st = aiStatus(); if (!st.enabled) throw httpErr(503, st.reason);
    const budget = G.sharedBudget({ log: lg, limits: () => ((app.config && app.config.ai) || {}).limits || {} });
    const brand = 'Brand colours: ' + JSON.stringify(ZYB_ORG.colors || {}) + '. Website placeholder {{website}}; logo placeholder {{logo}}.';
    const prompt = G.redactSecrets(b.request) + '\n\n' + G.untrusted('brand', brand);
    budget.admit(who.user, 'itam.email-signatures', prompt.length);
    const flags = G.injectionSignals(b.request), usage = { input_tokens: 0, output_tokens: 0 };
    let text = '';
    try {
      const Anthropic = loadSdk(), cl = new Anthropic({ apiKey: getKey(), timeout: 120000, maxRetries: 2 });
      const resp = await cl.messages.create({ model: st.model, max_tokens: 4000, system: SYSTEM + '\n\n' + G.UNTRUSTED_RULE, messages: [{ role: 'user', content: prompt }] });
      for (const x of Object.keys(usage)) usage[x] += (resp.usage && resp.usage[x]) || 0;
      text = (resp.content || []).filter((x) => x.type === 'text').map((x) => x.text).join('\n');
    } finally { budget.record(who.user, 'itam.email-signatures', usage, [...new Set(flags)]); }
    const m = /```html\s*([\s\S]*?)```/i.exec(text), raw = m ? m[1] : text;
    const sz = L.sanitize(raw), notes = s((m ? text.replace(m[0], '') : '').replace(/```[\s\S]*?```/g, ''), 1200);
    audit(who, 'email_sig.ask', 'draft', { chars: b.request.length, removed_by_sanitiser: sz.removed.length, injection_signals: [...new Set(flags)].length });
    return { html: sz.html, removed: sz.removed, notes, saved: false, note: 'A draft only: review it, save it as a version, and a different administrator approves it before it can be deployed.' };
  }

  // ---------------------------------------------------------------------------------------------------------------- background
  async function tick() {
    await pump();
    const st = settings(), rb = doc('readback');
    if (st.auto_read_hours && exoReady() && Object.keys(doc('rules') || {}).length && (!rb || now() - Date.parse(rb.at) >= st.auto_read_hours * H)) await readback(SYS, true);
    await checkLogo(false);
  }
  if (!(app.noTimers || opts.noTimer)) { const t = setInterval(guardOf(app, 'email_sig.tick', tick), 60000); if (t.unref) t.unref(); }

  return { view, summary, usersView, qualityView, readDirectory, createTemplate, updateTemplate, addVersion, submitVersion, decideVersion, diffVersions, preview, testSend, dryRun, propose, decide, resume, depDetail,
    pump, readback, checkLogo, saveSettings, ask, tick, settings, aiStatus, ruleName, errorKind };
}

function registerEmailSignatures(srv, app, X) {
  const P = '/email-signatures';
  srv.route('GET', P, (ctx) => { ctx.need('viewer'); return X.view(ctx.who); });
  srv.route('GET', P + '/summary', (ctx) => { ctx.need('viewer'); return X.summary(); });
  srv.route('GET', P + '/users', (ctx) => { ctx.need('operator'); return X.usersView(ctx.who); });
  srv.route('GET', P + '/quality', (ctx) => { ctx.need('operator'); return X.qualityView(ctx.who); });
  srv.route('GET', P + '/templates/:id/diff', (ctx) => { ctx.need('viewer'); const q = ctx.query || {}, n = (k) => { const v = Number(q[k]); if (!Number.isInteger(v) || v < 1) throw httpErr(400, k + ' must be a version number'); return v; }; return X.diffVersions(param(ctx.params.id), n('a'), n('b')); });
  srv.route('GET', P + '/deployments/:id', (ctx) => { ctx.need('operator'); return X.depDetail(param(ctx.params.id), ctx.who); });
  srv.route('POST', P + '/settings', (ctx) => { ctx.need('admin'); return X.saveSettings(ctx.body, ctx.who); }, { maxBody: 16384 });
  srv.route('POST', P + '/directory/read', (ctx) => { ctx.need('operator'); body(ctx.body).done(); return X.readDirectory(ctx.who); });
  srv.route('POST', P + '/templates', (ctx) => { ctx.need('admin'); return X.createTemplate(ctx.body, ctx.who); }, { maxBody: 65536 });
  srv.route('POST', P + '/templates/:id', (ctx) => { ctx.need('admin'); return X.updateTemplate(param(ctx.params.id), ctx.body, ctx.who); }, { maxBody: 16384 });
  srv.route('POST', P + '/templates/:id/versions', (ctx) => { ctx.need('admin'); return X.addVersion(param(ctx.params.id), ctx.body, ctx.who); }, { maxBody: 65536 });
  srv.route('POST', P + '/templates/:id/versions/:v/submit', (ctx) => { ctx.need('admin'); body(ctx.body).done(); return X.submitVersion(param(ctx.params.id), param(ctx.params.v, 'v'), ctx.who); });
  srv.route('POST', P + '/templates/:id/versions/:v/decide', (ctx) => { ctx.need('admin'); return X.decideVersion(param(ctx.params.id), param(ctx.params.v, 'v'), ctx.body, ctx.who); });
  srv.route('POST', P + '/preview', (ctx) => { ctx.need('operator'); return X.preview(ctx.body, ctx.who); }, { maxBody: 65536 });
  srv.route('POST', P + '/test-send', (ctx) => { ctx.need('operator'); return X.testSend(ctx.body, ctx.who); }, { maxBody: 65536 });
  srv.route('POST', P + '/dry-run', (ctx) => { ctx.need('admin'); return X.dryRun(ctx.body, ctx.who); });
  srv.route('POST', P + '/deployments', (ctx) => { ctx.need('admin'); return X.propose(ctx.body, ctx.who); });
  srv.route('POST', P + '/deployments/:id/decide', (ctx) => { ctx.need('admin'); return X.decide(param(ctx.params.id), ctx.body, ctx.who); });
  srv.route('POST', P + '/deployments/:id/resume', (ctx) => { ctx.need('admin'); body(ctx.body).done(); return X.resume(param(ctx.params.id), ctx.who); });
  srv.route('POST', P + '/readback', (ctx) => { ctx.need('operator'); body(ctx.body).done(); return X.readback(ctx.who); });
  srv.route('POST', P + '/ask', (ctx) => { ctx.need('operator'); return X.ask(ctx.body, ctx.who); }, { maxBody: 8192 });
}

module.exports = { createEmailSignatures, registerEmailSignatures, errorKind };
