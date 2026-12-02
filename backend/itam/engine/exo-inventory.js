// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Exchange Online INVENTORY for the Microsoft 365 & AD Audit (SIEM page m365-ad-audit.html, "Shared mailboxes, forwarding &
 * delegation"). The unified audit log only shows CHANGES; Microsoft Graph exposes neither mailbox permissions nor forwarding - so
 * the CURRENT STATE is read here, through the Exchange Online runner HR Offboarding already uses (engine/exo.js -> exo/exo-run.ps1,
 * PowerShell 7, app-only certificate sign-in, the password sealed and handed over on stdin), with READ-ONLY operations only:
 *   inv-mailboxes    Get-EXOMailbox: type, forwarding (SMTP / recipient, resolved), keep a copy, send on behalf, hidden, audit, created
 *   inv-permissions  Get-EXOMailboxPermission (FullAccess, not inherited) + Get-EXORecipientPermission (SendAs) for the SHARED
 *                    mailboxes and every mailbox that forwards (perm_scope 'shared+forwarding', the default) or for every mailbox
 *                    ('all'), until perm_seconds have passed - a partial read says "N of M read"
 *   inv-tenant       Get-RemoteDomain AutoForwardEnabled and the outbound spam filter policies' AutoForwardingMode
 * A read-only Exchange role is enough ("View-Only Recipients" + "View-Only Configuration"). The HR Offboarding app may hold a broader
 * role (it changes leavers' mailboxes); this module never asks for more and never adds a write.
 * The snapshot is kept here and sent to the SIEM (POST {siem}/api/soc/m365-audit/exo-inventory as system:itam-exo-inventory, over the
 * platform's one SIEM link), where it is read against the Graph users, AD, mailbox use and the audit log. Removing access or
 * forwarding is NOT done here: HR Offboarding (clear forwarding, four-eyes) and the Microsoft 365 mail administration proposals.
 *   GET  /exo/inventory            viewer    counts; mailboxes, forwarding and grants with names for operators (audited)
 *   POST /exo/inventory/read       operator  read now (a person)                                                       audited
 *   POST /exo/inventory/settings   admin     {perm_scope, perm_seconds, max_mailboxes, daily}                          audited
 * Daily: guardOf(app, 'exo.inventory.read'), checked every hour, read when the last read is a day old; reschedules in finally.
 */
const { body } = require('./check');
const { guardOf } = require('./errors');

const H = 3600000, DAY = 24 * H;
const ADDR = /^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$/;
const SYS = { user: 'system:itam-exo-inventory', role: 'admin', ip: '' };
const DEFAULTS = { perm_scope: 'shared+forwarding', perm_seconds: 600, max_mailboxes: 20000, daily: true };
const RANK = { viewer: 0, analyst: 1, operator: 2, admin: 3 };
const HOW = 'Exchange Online PowerShell is not set up. An administrator sets it in HR Offboarding, Exchange Online settings (the same app as the leaver steps): '
  + 'an Entra ID app registration with the Office 365 Exchange Online application permission Exchange.ManageAsApp (admin consent), an Exchange role assigned to its service principal - '
  + 'a read-only role is enough for this inventory: "View-Only Recipients" and "View-Only Configuration" (the HR Offboarding steps need a broader one) - '
  + 'its certificate (.pfx) on the platform server with the password saved in the settings, PowerShell 7 (pwsh) and the ExchangeOnlineManagement module 3.x (install/add-exo-runtime.sh).';
const httpErr = (status, msg) => Object.assign(new Error(msg), { status });
const s = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n || 200);
const lc = (v) => s(v, 320).toLowerCase();
const isService = (u) => /^(duty|system|core|ai|svc|service|agent|bot)[:._-]/i.test(String(u || ''));

// the runner's answer, checked: only the fields the SIEM uses, strings capped, addresses lower-case
function parseMailboxes(data) {
  const L = Array.isArray(data && data.mailboxes) ? data.mailboxes : [];
  const out = [];
  for (const m of L) {
    if (!m || typeof m !== 'object') continue;
    const address = lc(m.address), upn = lc(m.upn);
    if (!ADDR.test(address) && !ADDR.test(upn)) continue;
    const fwd = m.fwd && typeof m.fwd === 'object' ? { address: ADDR.test(lc(m.fwd.address)) ? lc(m.fwd.address) : '', type: s(m.fwd.type, 60), raw: s(m.fwd.raw, 200) } : null;
    out.push({ upn, address, name: s(m.name, 200), type: s(m.type, 60), fwd_smtp: ADDR.test(lc(m.fwd_smtp)) ? lc(m.fwd_smtp) : '', fwd, keep_copy: m.keep_copy === true,
      send_on_behalf: (Array.isArray(m.send_on_behalf) ? m.send_on_behalf : []).slice(0, 50).map((x) => ({ address: ADDR.test(lc(x && x.address)) ? lc(x.address) : '', raw: s(x && x.raw, 200), type: s(x && x.type, 60) })),
      hidden: m.hidden === true, audit: m.audit !== false, created: m.created && !Number.isNaN(Date.parse(m.created)) ? new Date(m.created).toISOString() : null,
      archive: s(m.archive, 40), disabled: typeof m.disabled === 'boolean' ? m.disabled : null });
  }
  return { mailboxes: out, capped: !!(data && data.capped), account_disabled_read: !!(data && data.account_disabled_read) };
}
function parsePermissions(data) {
  const items = (Array.isArray(data && data.items) ? data.items : []).filter((x) => x && ADDR.test(lc(x.mailbox)) && (x.right === 'FullAccess' || x.right === 'SendAs') && s(x.user, 320))
    .map((x) => ({ mailbox: lc(x.mailbox), user: lc(x.user), right: x.right }));
  const n = (v) => (Number.isInteger(v) && v >= 0 ? v : 0);
  return { items, read: n(data && data.read), total: n(data && data.total), failed: n(data && data.failed) };
}
function parseTenant(data) {
  const rd = Array.isArray(data && data.remote_domains) ? data.remote_domains.slice(0, 200).map((x) => ({ domain: s(x && x.domain, 200), auto_forward: !!(x && x.auto_forward) })) : null;
  const sp = Array.isArray(data && data.outbound_policies) ? data.outbound_policies.slice(0, 100).map((x) => ({ name: s(x && x.name, 200), mode: s(x && x.mode, 40), default: !!(x && x.default) })) : null;
  return { remote_domains: rd, outbound_policies: sp };
}
// which mailboxes' permissions to read: shared first, then the ones that forward, then (scope 'all') the rest
function permTargets(mailboxes, scope) {
  const id = (m) => m.address || m.upn, shared = [], fwd = [], rest = [];
  for (const m of mailboxes) { if (!id(m)) continue; if (/^SharedMailbox$/i.test(m.type)) shared.push(id(m)); else if (m.fwd_smtp || m.fwd) fwd.push(id(m)); else rest.push(id(m)); }
  return [...new Set(shared.concat(fwd, scope === 'all' ? rest : []))].slice(0, 20000);
}

function createExoInventory(app, opts = {}) {
  const now = opts.now || Date.now, store = app.store, exo = opts.exo;
  const lg = app.log || { info() {}, warn() {}, error() {}, every() {} };
  const C = () => store.collection('exo_inventory');
  const settings = () => Object.assign({}, DEFAULTS, (C().get('settings') || {}).v || {});
  const iso = () => new Date(now()).toISOString();
  const audit = (who, action, target, detail) => { if (app.audit) app.audit({ by: who.user, role: who.role || '', ip: who.ip || '', action, target, detail }); };
  const ready = () => !!(exo && typeof exo.enabled === 'function' && exo.enabled());
  let running = null;

  async function push(doc) {
    if (opts.siem) return opts.siem(doc);
    const L = app.discovery && app.discovery.siem;
    if (!L || typeof L.call !== 'function') return { pushed: false, error: 'the SIEM link is not configured' };
    try { const r = await L.call('POST', '/m365-audit/exo-inventory', SYS, doc); return { pushed: !!(r && r.status >= 200 && r.status < 300), status: r && r.status, error: r && r.status >= 300 ? 'SIEM answered HTTP ' + r.status : null }; }
    catch (e) { lg.every('exo-inv-push', 3600000, 'warn', 'exo inventory: not sent to the SIEM', { err: s(e.message, 200) }); return { pushed: false, error: s(e.message, 200) }; }
  }
  async function read(who) {
    if (running) return running;
    running = (async () => {
      const st = settings(), t0 = now();
      if (!ready()) {
        const doc = { state: 'not_configured', how: HOW, at: iso(), by: who.user };
        C().put(Object.assign({ id: 'cur' }, doc)); doc.push = await push(doc); C().put(Object.assign({ id: 'cur' }, doc));
        throw httpErr(409, HOW);
      }
      const errors = {};
      const mb = await exo.run('inv-mailboxes', { max: st.max_mailboxes });
      // a 4xx: the message (role, certificate, module) is what the administrator fixes
      if (!mb || !mb.ok) { const err = s(mb && mb.error, 300) || 'no answer'; C().put(Object.assign({}, C().get('cur') || {}, { id: 'cur', failed_at: iso(), error: err })); throw httpErr(409, 'Exchange Online mailboxes not read: ' + err); }
      const M = parseMailboxes(mb.data), targets = permTargets(M.mailboxes, st.perm_scope);
      let P = { items: [], read: 0, total: targets.length, failed: 0 };
      if (targets.length) { const pr = await exo.run('inv-permissions', { identities: targets, seconds: st.perm_seconds }); if (pr && pr.ok) P = parsePermissions(pr.data); else errors.permissions = s(pr && pr.error, 300) || 'no answer'; }
      const tr = await exo.run('inv-tenant', {}); const T = tr && tr.ok ? parseTenant(tr.data) : { remote_domains: null, outbound_policies: null }; if (!tr || !tr.ok) errors.tenant = s(tr && tr.error, 300) || 'no answer';
      const doc = { state: 'ok', at: iso(), by: who.user, took_s: Math.round((now() - t0) / 1000), scope: st.perm_scope, mailboxes: M.mailboxes, capped: M.capped, account_disabled_read: M.account_disabled_read,
        permissions: P.items, perm_read: P.read, perm_total: P.total, perm_failed: P.failed, partial: P.read < P.total, tenant: T, errors };
      doc.push = await push(doc);
      C().put(Object.assign({ id: 'cur' }, doc));
      audit(who, 'exo.inventory.read', 'exchange-online', { mailboxes: M.mailboxes.length, grants: P.items.length, perm_read: P.read, perm_total: P.total, pushed: doc.push.pushed, errors: Object.keys(errors) });
      return summary(doc);
    })();
    try { return await running; } finally { running = null; }
  }
  function summary(d) {
    if (!d) return { state: 'not_read', ready: ready(), how: ready() ? 'Not read yet - Read now, or wait for the daily read.' : HOW };
    if (d.state !== 'ok') return { state: d.state, ready: ready(), how: d.how || HOW, at: d.at || null, error: d.error || null };
    const shared = d.mailboxes.filter((m) => /^SharedMailbox$/i.test(m.type)).length, fwd = d.mailboxes.filter((m) => m.fwd_smtp || m.fwd).length;
    return { state: 'ok', ready: ready(), at: d.at, took_s: d.took_s, scope: d.scope, mailboxes: d.mailboxes.length, shared, forwarding: fwd, grants: d.permissions.length, perm_read: d.perm_read, perm_total: d.perm_total,
      partial: d.partial, partial_note: d.partial ? d.perm_read + ' of ' + d.perm_total + ' mailboxes\' permissions read within ' + settings().perm_seconds + ' s - raise perm_seconds or read again.' : null,
      capped: d.capped, errors: d.errors || {}, error: d.error || null, failed_at: d.failed_at || null, pushed: d.push || null, tenant_read: !!(d.tenant && (d.tenant.remote_domains || d.tenant.outbound_policies)) };
  }
  function view(role) {
    const d = C().get('cur'), out = summary(d && d.state ? d : null), named = (RANK[role] || 0) >= RANK.operator;
    out.named = named; out.settings = settings();
    out.note = 'Current state from Exchange Online PowerShell (read-only). Indicators for a person to review, not proof. Changes go through HR Offboarding or the Microsoft 365 mail administration proposals (four-eyes), never from here.' + (named ? '' : ' Names are shown to operators and above (PDPL).');
    if (named && d && d.state === 'ok') { out.list = d.mailboxes.filter((m) => /^SharedMailbox$/i.test(m.type) || m.fwd_smtp || m.fwd); out.permissions = d.permissions; out.tenant = d.tenant; }
    return out;
  }
  function putSettings(b0, who) {
    const b = body(b0 || {}).oneOf('perm_scope', ['shared+forwarding', 'all']).int('perm_seconds', { min: 30, max: 1800 }).int('max_mailboxes', { min: 100, max: 50000 }).bool('daily').done();
    if (!Object.keys(b).length) throw httpErr(400, 'nothing to change: send perm_scope, perm_seconds, max_mailboxes or daily');
    const v = Object.assign({}, (C().get('settings') || {}).v || {}, b); C().put({ id: 'settings', v, at: iso(), by: who.user });
    audit(who, 'exo.inventory.settings', 'exchange-online', { changed: b });
    return settings();
  }
  // daily: checked every hour; a failed read is logged by guardOf and tried again the next hour
  let timer = null;
  const job = guardOf(app, 'exo.inventory.read', async () => {
    if (!settings().daily) return;
    const d = C().get('cur'), last = d && Date.parse(d.at || d.failed_at || '');
    if (Number.isFinite(last) && now() - last < DAY - H / 2) return;
    try { await read(SYS); } catch (e) { if (e.status !== 409) throw e; /* not configured: the empty state was stored and sent to the SIEM */ }
  });
  function start() {
    if (app.noTimers || opts.noTimer) return;
    const loop = (ms) => { timer = setTimeout(async () => { try { await job(); } finally { loop(H); } }, ms); if (timer.unref) timer.unref(); };
    loop(5 * 60000);
  }
  start();
  return { read, view, summary, putSettings, settings, ready, stop: () => clearTimeout(timer) };
}

function registerExoInventory(srv, app, X) {
  const role = (ctx) => String((ctx.who && ctx.who.role) || '').toLowerCase();
  srv.route('GET', '/exo/inventory', (ctx) => {
    ctx.need('viewer'); body(ctx.query || {}).done();
    const r = X.view(role(ctx));
    if (r.named && r.list) app.audit && app.audit({ by: ctx.who.user, role: ctx.who.role || '', ip: ctx.who.ip || '', action: 'exo.inventory.view', target: 'exchange-online', detail: { mailboxes: r.list.length, grants: r.permissions.length } });
    return r;
  });
  srv.route('POST', '/exo/inventory/read', async (ctx) => {
    ctx.need('operator'); body(ctx.body || {}).done();
    if (isService(ctx.who.user)) throw httpErr(403, 'a person reads now; the daily read runs by itself');
    try { return await X.read(ctx.who); } catch (e) {
      if (app.audit) app.audit({ by: ctx.who.user, role: ctx.who.role || '', ip: ctx.who.ip || '', action: 'exo.inventory.read', target: 'exchange-online', detail: { ok: false, error: s(e.message, 200) } });
      throw e;
    }
  });
  srv.route('POST', '/exo/inventory/settings', (ctx) => { ctx.need('admin'); return X.putSettings(ctx.body, ctx.who); });
}

module.exports = { createExoInventory, registerExoInventory, parseMailboxes, parsePermissions, parseTenant, permTargets, HOW, SYS, DEFAULTS };
