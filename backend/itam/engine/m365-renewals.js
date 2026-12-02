// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Microsoft licence renewal alerts ({P} = /api/itam, Microsoft 365 Licences -> Renewals), READ-ONLY towards the tenant.
 * Warns before a Microsoft 365 / Microsoft subscription renews or expires, early enough to renew, true-up, reduce seats or cancel.
 *   source       the subscriptions read with the licences (engine/m365-licensing.js userApps(): GET /directory/subscriptions -
 *                nextLifecycleDateTime, status Enabled / Warning / Suspended / LockedOut / Deleted, isTrial, totalLicenses), joined
 *                with GET /subscribedSkus (assigned seats) and the analysis of engine/m365-licence-intel.js (prices an administrator
 *                entered, waste, least-squares forecast). No new credential, no new call of its own.
 *   per sub      friendly name, seats bought / assigned / free, renewal or expiry date and days left, status, trial, auto-renew
 *                (recorded by a person - Graph does not say), the cost a seat and the annual cost at renewal; the right-size: seats
 *                to keep = assigned - reclaimable (disabled, inactive, never used) + the forecast growth to one term after renewal
 *                - the seats other subscriptions of the same licence already give -> "renew N instead of M, save X".
 *   no date      Graph gives none for some subscriptions: said, and an administrator enters the date and the contract reference
 *                (validated, audited). A date is never guessed; a date Graph gives cannot be overridden by hand.
 *   alerts       at the lead times (default 90 / 60 / 30 / 14 / 7 days, admin setting) - each threshold once per date (the first
 *                reading inside several thresholds fires the nearest only); at once when a subscription enters Warning (grace),
 *                Suspended, LockedOut or Deleted; a trial about to end; seats removed; a renewal recorded as done whose Graph date
 *                never moved. Alerts are signals for Notification & Escalation (through the Renewal Autopilot) and rows in Renewals
 *                & Expiry; every alert is audited.
 *   tasks        a "Microsoft subscription" kind in the Renewal Autopilot (engine/renewals.js): its task opens by itself at the first
 *                threshold, a person requests, a different administrator approves, the renewal is recorded with the new date, and
 *                Microsoft Graph verifies it when nextLifecycleDateTime moves (a manual date: a second administrator verifies).
 *   lines up     the Support Contracts and Software & Licences registers: a matching Microsoft contract and its end date.
 *   GET  /m365-renewals                         viewer    subscriptions, KPIs, 12-month timeline, alerts, tasks (costs, owners,
 *                                                         contract references: operator and above)
 *   POST /m365-renewals/evaluate                operator  look at the last reading now (a person)                       audited
 *   PUT  /m365-renewals/settings                admin     {lead_days[], trial_days, version}                            audited
 *   PUT  /m365-renewals/subscriptions/:id       admin     {renews?, contract_ref?, auto_renew?, owner?, notes?}         audited
 *   POST /m365-renewals/alerts/:id/ack          operator  {note}  closes the alert (it never fires again for that threshold)  audited
 * Hourly in the background (guardOf, rescheduled in finally) and after every licence read. PDPL: no user is named here.
 */
const { body } = require('./check');
const { isHuman } = require('./approve-scopes');
const { guardOf } = require('./errors');
const { NAMES, FREE } = require('./m365-licence-intel');

const DAY = 86400000;
const bad = (msg, status = 400) => Object.assign(new Error(msg), { status });
const DEF = { lead_days: [90, 60, 30, 14, 7], trial_days: 30 };
const PERM = 'LicenseManagement.Read.All (or Organization.Read.All)';
const RANK = { viewer: 0, analyst: 1, operator: 2, admin: 3 };
// what each companySubscription status means (Microsoft Graph docs) and how loud it is (Notification & Escalation severity)
const STATUS = {
  Warning: [3, 'is in its grace period (Warning)', 'it has passed its end date and still works for now - renew it before it is suspended'],
  Suspended: [4, 'is suspended', 'users have lost access to the services; administrators can still reach the data for a while - renew to restore it'],
  LockedOut: [4, 'is locked out', 'nobody can use it; contact the Microsoft partner or billing at once'],
  Deleted: [3, 'is deleted / disabled', 'its seats are gone - if this was not planned, check the subscription in the Microsoft 365 admin centre'],
};
// an alert's id is a hash of its subscription and its key ("lead:30:2027-01-31"): written once, never twice
const aid = (sub, key) => 'MA-' + require('node:crypto').createHash('sha256').update(sub + '\n' + key).digest('hex').slice(0, 20);
const r2 = (n) => Math.round(n * 100) / 100;
const d10 = (v) => { if (!v) return null; const t = Date.parse(String(v).length <= 10 ? v + 'T00:00:00Z' : v); return Number.isFinite(t) ? new Date(t).toISOString().slice(0, 10) : null; };
const fmt = (n) => Number(n).toLocaleString('en-US');
const seatsOnly = (t) => String(t).replace(/, save .*$/, '').replace(/ \(enter a price[^)]*\)/, '');

function createM365Renewals(app, opts = {}) {
  const now = opts.now || Date.now, iso = () => new Date(now()).toISOString(), C = (x) => app.store.collection(x);
  const MAN = () => C('m365ren_manual'), ST = () => C('m365ren_state'), AL = () => C('m365ren_alerts'), CF = () => C('m365ren_cfg');
  const SYS = { user: 'system:m365-renewals', role: 'system', ip: '' };
  const audit = (who, action, target, detail) => { if (app.audit) app.audit({ by: who.user, role: who.role || '', ip: who.ip || '', action: 'm365ren.' + action, target, detail }); };
  const warn = (k, msg, d) => { if (app.log && app.log.every) app.log.every('m365ren:' + k, 3600000, 'warn', msg, d); };
  const person = (who, what) => { if (!who || !isHuman(who.user)) throw bad('a named person ' + what + ' - not a service or AI identity', 403); };
  const intel = () => opts.intel || (app.addons && app.addons.m365LicenceIntel) || null;
  const ren = () => opts.renewals || (app.addons && app.addons.renewals) || null;
  const reading = () => C('m365lic_latest').get('cur') || null;
  const settings = () => { const c = CF().get('s'); return Object.assign({}, DEF, c ? c.v : {}, { version: c ? c.version : 0 }); };
  const licSettings = () => Object.assign({ inactive_days: 90, currency: 'SAR', prices: {} }, (C('m365lic_settings').get('s') || {}).v || {});

  // other registers a renewal should line up with: a Microsoft support contract or a licence record for the same product
  function lineup(name, part, ref, date) {
    const low = (x) => String(x || '').toLowerCase(), N = low(name), P = low(part), R = low(ref), out = [];
    const about = (txt) => (N.length > 3 && low(txt).includes(N)) || (P.length > 3 && low(txt).includes(P));
    try {
      for (const c of C('support_contracts').all((x) => x.status !== 'retired')) if ((R && low(c.contract_number) === R) || (/microsoft/i.test(c.vendor || '') && about(c.product))) out.push({ register: 'Support Contracts', name: [c.vendor, c.product, c.contract_number].filter(Boolean).join(' · '), ends: d10(c.end) });
      for (const l of C('licences').all((x) => x.status !== 'inactive')) if (about(l.product) || (R && low(l.contract || l.reference) === R)) out.push({ register: 'Software & Licences', name: String(l.product || ''), ends: d10(l.expiry) });
    } catch (e) { warn('lineup', 'Microsoft renewals: the contract registers could not be read', { err: String(e.message).slice(0, 200) }); }
    return out.slice(0, 5).map((x) => Object.assign(x, { differs_days: x.ends && date ? Math.round((Date.parse(x.ends) - Date.parse(date)) / DAY) : null }));
  }

  // ---- every subscription with its date, seats, money and right-size (pure over the last reading)
  function build() {
    const r = reading(), t = now();
    if (!r) return { read: null, rows: [] };
    if (!Array.isArray(r.subs)) return { read: { at: r.at }, error: r.subs_error || 'the subscription dates were not read yet - Refresh reads them', rows: [] };
    const LS = licSettings(), X = intel(), A = X && typeof X.analyse === 'function' ? X.analyse(r, LS) : null;
    const byPart = new Map(((A && A.licences) || []).map((l) => [l.part, l])), skuBy = new Map((r.skus || []).map((s) => [s.part, s]));
    const waste = {};
    for (const w of (A && A.waste.items) || []) if (['disabled', 'inactive', 'never-used'].includes(w.reason)) { const o = waste[w.part] = waste[w.part] || { disabled: 0, inactive: 0, 'never-used': 0, total: 0 }; o[w.reason]++; o.total++; }
    const live = (s) => s.status !== 'Deleted';
    const multi = {}; for (const s of r.subs) if (live(s)) multi[s.part] = (multi[s.part] || 0) + 1;
    const rows = r.subs.map((s) => {
      const m = MAN().get(s.id) || null, L = byPart.get(s.part) || null, sku = skuBy.get(s.part) || null;
      const gdate = d10(s.next), date = gdate || (m && m.renews) || null, days = date ? Math.floor((Date.parse(date + 'T00:00:00Z') - t) / DAY) : null;
      const price = Number((LS.prices || {})[s.part]), hasPrice = Number.isFinite(price) && price > 0, seats = s.total;
      const free = FREE.test(s.part), name = (NAMES[s.part] || s.part) + (multi[s.part] > 1 ? ' (' + (seats == null ? '?' : seats) + ' seats)' : '');
      let rs = null;
      if (!free && live(s) && seats != null && L) {
        const wst = waste[s.part] || { disabled: 0, inactive: 0, 'never-used': 0, total: 0 };
        const others = r.subs.filter((o) => o !== s && o.part === s.part && live(o) && o.total).reduce((a, o) => a + o.total, 0);
        const horizon = Math.max(0, days == null ? 0 : days) + 365, g = L.growth_per_day;
        const growth = g != null && g > 0 ? Math.ceil(g * horizon) : 0, need = Math.max(0, L.assigned - wst.total) + growth, keep = Math.max(0, need - others), cut = seats - keep;
        const saving = cut > 0 && hasPrice ? r2(cut * price * 12) : null;
        rs = { assigned: L.assigned, reclaimable: wst.total, by_reason: { disabled: wst.disabled, inactive: wst.inactive, 'never-used': wst['never-used'] }, growth,
          growth_basis: g == null ? 'no forecast yet (it needs 5 days of history)' : g > 0 ? 'about ' + g + ' seat(s) a day for ' + horizon + ' days (to one year after the renewal)' : 'assignments are not growing',
          other_seats: others, keep, current: seats, change: keep - seats, action: cut > 0 ? 'reduce' : cut < 0 ? 'true-up' : 'keep', saving_year: saving,
          text: cut > 0 ? 'Renew ' + keep + ' seats instead of ' + seats + (saving != null ? ', save ' + fmt(saving) + ' ' + LS.currency + ' a year' : ' (enter a price to see the saving)') : cut < 0 ? 'True-up: ' + need + ' seats are needed with the forecast - buy ' + (-cut) + ' more at renewal' : 'Renew all ' + seats + ' seats - they are needed' };
      }
      return { id: s.id, part: s.part, name, free_sku: free, status: s.status || 'Enabled', is_trial: !!s.is_trial, created: d10(s.created), commerce_id: s.commerce_id || null,
        seats, assigned: sku ? sku.consumed : null, bought_sku: sku ? sku.enabled : null, free: sku && seats != null ? Math.max(0, sku.enabled - sku.consumed) : null,
        date, days, source: gdate ? 'graph' : m && m.renews ? 'manual' : 'none', graph_date: gdate, auto_renew: m && m.auto_renew != null ? m.auto_renew : null,
        contract_ref: (m && m.contract_ref) || null, owner: (m && m.owner) || null, notes: (m && m.notes) || null, manual_by: m ? m.by : null,
        price: hasPrice ? price : null, currency: LS.currency, annual: hasPrice && seats != null ? r2(seats * price * 12) : null, rightsize: rs, lineup: lineup(NAMES[s.part] || '', s.part, m && m.contract_ref, date) };
    });
    return { read: { at: r.at }, rows };
  }

  // ---- alerts: each once per threshold (an alert's id is its key, so it can never be written twice)
  function evaluate() {
    const R = ren();
    if (R && typeof R.sync === 'function') R.sync(null);   // opens the tasks at the first threshold, verifies by Graph, flags stale renewals
    const B = build(), S = settings(), TH = S.lead_days.slice().sort((a, b) => b - a), fired = [];
    const fire = (s, kind, key, severity, title, text, extra) => {
      const id = aid(s.id, key); if (AL().get(id)) return null;
      const a = Object.assign({ id, sub: s.id, part: s.part, name: s.name, kind, key, severity, title: String(title).slice(0, 200), text: String(text).slice(0, 500), at: iso(), active: true }, extra || {});
      AL().put(a); audit(SYS, 'alert', s.id, { kind, key, severity }); fired.push(a); return a;
    };
    const close = (pred, why) => { for (const a of AL().all((x) => x.active && pred(x))) { Object.assign(a, { active: false, closed_at: iso(), closed_why: why }); AL().put(a); } };
    for (const s of B.rows) {
      if (s.free_sku && !s.is_trial) continue;   // a free licence (Power BI free, Teams Exploratory ...) renews nothing that costs money
      const st = ST().get(s.id) || { id: s.id, first_seen: iso() };
      if (s.status !== st.status) { st.status = s.status; st.status_since = iso(); }
      // lead times / expired / trial: one date at a time - a moved date closes the old date's alerts
      close((x) => x.sub === s.id && ['lead', 'expired', 'trial'].includes(x.kind) && x.date !== s.date, 'the date is now ' + (s.date || 'unknown'));
      if (s.date && s.status !== 'Deleted') {
        const when = s.days < 0 ? 'passed its date ' + s.date : 'renews or expires on ' + s.date + ' (' + s.days + ' day(s))';
        // no money in the alert text: it reaches every role through Notification & Escalation (costs are for operators and above)
        const what = (s.seats != null ? s.seats + ' seats' : 'seats unknown') + (s.rightsize && s.rightsize.action !== 'keep' ? ' - ' + seatsOnly(s.rightsize.text) : '') + ' - Microsoft 365 Licences -> Renewals';
        if (s.is_trial) { if (s.days >= 0 && s.days <= S.trial_days) fire(s, 'trial', 'trial:' + s.date, s.days <= 7 ? 3 : 2, 'Trial of ' + s.name + ' ends in ' + s.days + ' day(s)', 'decide: buy it, or let it end on ' + s.date + ' (' + what + ')', { date: s.date }); }
        else if (s.days < 0) { close((x) => x.sub === s.id && x.kind === 'lead', 'the date has passed'); fire(s, 'expired', 'expired:' + s.date, 4, s.name + ' has passed its renewal / expiry date', when + ' - ' + what, { date: s.date }); }
        else {
          const crossed = TH.filter((T) => s.days <= T);
          if (crossed.length) {
            const T = crossed[crossed.length - 1], key = 'lead:' + T + ':' + s.date;
            if (!AL().get(aid(s.id, key))) {
              // thresholds already passed when first seen are recorded as passed, never sent late one after another
              for (const U of crossed.slice(0, -1)) if (!AL().get(aid(s.id, 'lead:' + U + ':' + s.date))) AL().put({ id: aid(s.id, 'lead:' + U + ':' + s.date), sub: s.id, part: s.part, name: s.name, kind: 'lead', key: 'lead:' + U + ':' + s.date, threshold: U, date: s.date, at: iso(), active: false, skipped: true, closed_why: 'already inside the ' + T + '-day threshold when read' });
              close((x) => x.sub === s.id && x.kind === 'lead', 'the ' + T + '-day threshold fired');
              fire(s, 'lead', key, T <= 7 ? 3 : T <= 30 ? 2 : 1, s.name + ' renews in ' + s.days + ' day(s)', when + ' - ' + what, { date: s.date, threshold: T });
            }
          }
        }
      }
      // status: at once when it leaves Enabled; again only after it came back and left again
      close((x) => x.sub === s.id && x.kind === 'status' && x.status !== s.status, 'the status is now ' + s.status);
      if (s.status && s.status !== 'Enabled') { const m = STATUS[s.status] || [3, 'is ' + s.status, 'check the subscription in the Microsoft 365 admin centre'];
        fire(s, 'status', 'status:' + s.status + ':' + st.status_since, m[0], s.name + ' ' + m[1], m[2] + (s.date ? ' (next change ' + s.date + ')' : ''), { status: s.status }); }
      // seats removed
      if (st.total != null && s.seats != null && s.seats < st.total) fire(s, 'seats', 'seats:' + st.total + '>' + s.seats + ':' + iso().slice(0, 10), 2, s.name + ': ' + (st.total - s.seats) + ' seat(s) removed', 'the subscription went from ' + st.total + ' to ' + s.seats + ' seats - if this was not planned, check it with the Microsoft partner or in the admin centre', { from: st.total, to: s.seats });
      if (s.seats != null) st.total = s.seats;
      // a renewal recorded as done whose Graph date never moved (flagged by the Renewal Autopilot)
      const tasks = R && typeof R.tasksFor === 'function' ? R.tasksFor('m365:' + s.id) : [];
      for (const tk of tasks.filter((x) => x.state === 'renewed' && x.stale_since)) fire(s, 'stale', 'stale:' + tk.id, 3, s.name + ': renewal ' + tk.id + ' recorded but the date never moved', 'recorded as renewed on ' + String(tk.renewed_at || '').slice(0, 10) + ' (new date ' + (tk.new_expiry || '?') + ') but Microsoft Graph still shows ' + (s.date || 'no date') + ' - check the order with the partner', { task: tk.id });
      close((x) => x.sub === s.id && x.kind === 'stale' && !tasks.some((tk) => tk.id === x.task && tk.state === 'renewed' && tk.stale_since), 'the renewal was verified or cancelled');
      ST().put(st);
    }
    return { fired: fired.map((a) => ({ id: a.id, kind: a.kind, title: a.title, severity: a.severity })) };
  }

  function taskOf(id) {
    const R = ren(); if (!R || typeof R.tasksFor !== 'function') return null;
    const L = R.tasksFor('m365:' + id).filter((x) => x.state !== 'cancelled').sort((a, b) => String(b.opened_at).localeCompare(String(a.opened_at)));
    const t = L.find((x) => x.state !== 'verified') || L[0]; return t ? { id: t.id, state: t.state, due: t.due, stale: !!t.stale_since, new_expiry: t.new_expiry || null } : null;
  }

  function view(who) {
    const role = String((who && who.role) || 'viewer').toLowerCase(), named = (RANK[role] || 0) >= 2, t = now(), S = settings(), B = build();
    const base = { generated_at: iso(), named, settings: { lead_days: S.lead_days, trial_days: S.trial_days, version: S.version }, permission: PERM, read: B.read };
    if (!B.read || B.error) return Object.assign(base, { rows: [], alerts: [], timeline: [], kpis: null,
      empty: { why: !B.read ? 'Microsoft 365 has not been read yet - connect it in HR Onboarding -> Microsoft 365, then Refresh on this page.' : 'The subscription renewal dates cannot be read: ' + B.error, permission: PERM,
        how: 'Grant the app registration the ' + PERM + ' application permission (read-only) with admin consent in Entra ID, then Refresh.' } });
    const rows = B.rows.map((s) => {
      const o = Object.assign({}, s, { task: taskOf(s.id), alerts: AL().all((a) => a.sub === s.id && a.active).map((a) => ({ id: a.id, kind: a.kind, severity: a.severity, title: a.title })),
        fired: AL().all((a) => a.sub === s.id && a.kind === 'lead' && !a.skipped && a.date === s.date).map((a) => a.threshold).sort((x, y) => y - x) });
      if (!named) { for (const k of ['price', 'annual', 'owner', 'contract_ref', 'notes', 'manual_by', 'lineup', 'commerce_id']) delete o[k]; if (o.rightsize) o.rightsize = Object.assign({}, o.rightsize, { saving_year: undefined, text: seatsOnly(o.rightsize.text) }); }
      return o;
    }).sort((a, b) => (a.days == null ? 1e9 : a.days) - (b.days == null ? 1e9 : b.days));
    const live = rows.filter((s) => s.status !== 'Deleted' && !s.free_sku), inn = (n) => live.filter((s) => s.days != null && s.days >= 0 && s.days <= n);
    const kpis = { subscriptions: live.length, renew_30: inn(30).length, renew_90: inn(90).length, grace: live.filter((s) => s.status === 'Warning').length, suspended: live.filter((s) => ['Suspended', 'LockedOut'].includes(s.status)).length,
      no_date: live.filter((s) => !s.date).length, trials: rows.filter((s) => s.is_trial && s.days != null && s.days >= 0 && s.days <= S.trial_days).length, alerts: AL().all((a) => a.active).length,
      cost_90: named ? r2(inn(90).reduce((a, s) => a + (s.annual || 0), 0)) : undefined, cost_90_unpriced: named ? inn(90).filter((s) => s.annual == null).length : undefined,
      savings: named ? r2(live.reduce((a, s) => a + ((s.rightsize && s.rightsize.saving_year) || 0), 0)) : undefined, reducible: live.filter((s) => s.rightsize && s.rightsize.action === 'reduce').length, currency: licSettings().currency };
    const months = Array.from({ length: 12 }, (_, i) => { const d = new Date(t); d.setUTCDate(1); d.setUTCMonth(d.getUTCMonth() + i); return d.toISOString().slice(0, 7); });
    const timeline = months.map((m) => { const L = live.filter((s) => s.date && s.date.slice(0, 7) === m && s.days >= 0);
      return { month: m, items: L.map((s) => ({ id: s.id, name: s.name, date: s.date, days: s.days, seats: s.seats, status: s.status, trial: s.is_trial, cost: named ? s.annual : undefined })), cost: named ? r2(L.reduce((a, s) => a + (s.annual || 0), 0)) : undefined }; });
    const alerts = AL().all((a) => a.active).sort((a, b) => b.severity - a.severity || String(b.at).localeCompare(String(a.at))).slice(0, 200).map((a) => ({ id: a.id, sub: a.sub, name: a.name, kind: a.kind, severity: a.severity, title: a.title, text: a.text, at: a.at }));
    return Object.assign(base, { rows, kpis, timeline, alerts,
      note: rows.length && !rows.some((s) => s.date) ? 'Microsoft Graph gives no renewal date for these subscriptions - an administrator enters the date from the invoice or the partner (it is never guessed).' : null });
  }

  // ---- people
  function putSettings(b0, who) {
    person(who, 'changes the renewal alert settings');
    const b = body(b0 || {}).list('lead_days', { required: true, max: 8 }).int('trial_days', { min: 1, max: 90 }).int('version', { required: true, min: 0 }).done();
    const days = b.lead_days.map((x, i) => { if (!Number.isInteger(x) || x < 1 || x > 365) throw bad('lead_days[' + i + '] must be a whole number of days from 1 to 365'); return x; });
    if (new Set(days).size !== days.length) throw bad('lead_days: each lead time once');
    const cur = settings(); if (b.version !== cur.version) throw bad('version: the settings were changed by someone else since you loaded them - reload', 409);
    const v = { lead_days: days.sort((x, y) => y - x), trial_days: b.trial_days || cur.trial_days };
    CF().put({ id: 's', v, version: cur.version + 1, by: who.user, at: iso() });
    audit(who, 'settings', 'm365-renewals', { from: { lead_days: cur.lead_days, trial_days: cur.trial_days }, to: v });
    return view(who);
  }
  function putManual(id0, b0, who) {
    person(who, 'records a subscription date');
    const id = String(id0 || ''); if (!/^[A-Za-z0-9-]{1,80}$/.test(id)) throw bad('id is not a valid subscription id');
    const r = reading(), s = r && Array.isArray(r.subs) ? r.subs.find((x) => x.id === id) : null; if (!s) throw bad('no Microsoft subscription ' + id.slice(0, 40) + ' in the last reading', 404);
    const t = now();
    const b = body(b0 || {}).date('renews').str('contract_ref', { max: 80, re: /^[A-Za-z0-9 ._/#-]+$/, msg: 'contract_ref may hold letters, digits, spaces and . _ / # - only' }).bool('auto_renew').str('owner', { max: 120 }).str('notes', { max: 1000 })
      .rule((o) => (Object.keys(o).length ? null : 'renews, contract_ref, auto_renew, owner or notes is required'))
      .rule((o) => (o.renews && (Date.parse(o.renews + 'T00:00:00Z') < t - 365 * DAY || Date.parse(o.renews + 'T00:00:00Z') > t + 5 * 365 * DAY) ? 'renews must be within a year in the past and five years ahead' : null)).done();
    if (b.renews && d10(s.next)) throw bad('renews: Microsoft Graph gives this subscription\'s date (' + d10(s.next) + ') - it cannot be replaced by hand', 409);
    const prev = MAN().get(id) || null, rec = Object.assign({ id, created_at: iso(), created_by: who.user }, prev || {}, b, { by: who.user, at: iso() });
    MAN().put(rec);
    audit(who, 'manual', id, { part: s.part, renews: b.renews || null, from: prev ? prev.renews || null : null, contract_ref: b.contract_ref !== undefined ? b.contract_ref : undefined, auto_renew: b.auto_renew, owner_set: b.owner !== undefined });
    evaluate();
    return view(who);
  }
  function ack(id0, b0, who) {
    person(who, 'closes a renewal alert');
    const b = body(b0 || {}).str('note', { required: true, min: 3, max: 500 }).done(), id = String(id0 || '');
    if (!/^MA-[0-9a-f]{20}$/.test(id)) throw bad('id is not a valid alert id');
    const a = AL().get(id); if (!a || a.skipped) throw bad('no renewal alert ' + id.slice(0, 60), 404);
    if (!a.active) throw bad('the alert is already closed (' + (a.closed_why || '') + ')', 409);
    Object.assign(a, { active: false, closed_at: iso(), closed_by: who.user, closed_why: 'acknowledged: ' + b.note }); AL().put(a);
    audit(who, 'alert.ack', a.sub, { alert: a.key, note: b.note.slice(0, 200) });
    return view(who);
  }
  function runNow(b0, who) { person(who, 'runs the renewal alerts'); body(b0 || {}).done(); const r = evaluate(); audit(who, 'evaluate', 'm365-renewals', { fired: r.fired.length }); return Object.assign(view(who), { fired: r.fired }); }

  // ---- what other modules read
  const signals = () => AL().all((a) => a.active).map((a) => ({ fp: 'm365ren:' + a.id, source: 'platform', title: a.title, text: a.text, severity: a.severity, condition: true }));
  const provider = {
    label: 'Microsoft subscription', verifier: 'Microsoft Graph',
    items: () => build().rows.filter((s) => s.status !== 'Deleted' && (!s.free_sku || s.is_trial)).map((s) => ({ id: s.id, name: s.name, expires: s.date, auto_renew: s.auto_renew, cost: s.annual, currency: s.currency, owner: s.owner || '', provider: 'Microsoft',
      lead: Math.max.apply(null, settings().lead_days), auto_verify: s.source === 'graph', plan: s.part + ' · ' + (s.seats == null ? '?' : s.seats) + ' seats' + (s.is_trial ? ' · trial' : '') + (s.source === 'manual' ? ' · date entered by hand' : s.source === 'none' ? ' · no date from Graph' : ''),
      advice: s.rightsize ? s.rightsize.text : null, advice_seats: s.rightsize ? seatsOnly(s.rightsize.text) : null,
      risk: [].concat(s.status !== 'Enabled' ? [{ points: s.status === 'Warning' ? 30 : 40, text: 'Microsoft status ' + s.status }] : [], s.is_trial ? [{ points: 5, text: 'a trial' }] : []) })),
    onVerified: (id, date, who) => { const m = MAN().get(id); if (m) { const from = m.renews; m.renews = date; m.by = who.user; m.at = iso(); MAN().put(m); audit(who, 'manual.renewed', id, { from, to: date }); } },
    signals,
  };
  const expiryItems = () => build().rows.filter((s) => s.date && s.status !== 'Deleted' && !s.free_sku).map((s) => ({ kind: 'm365', id: s.id, name: s.name, expires: s.date, cost: s.annual, owner: s.owner || null, auto_renew: s.auto_renew, source: 'Microsoft 365 Licences', href: 'm365-licences.html#renewals' }));

  // hourly, rescheduled in finally
  let timer = null;
  const tick = guardOf(app, 'm365ren.tick', () => { evaluate(); });
  function start() { if (timer || app.noTimers || opts.noTimer) return; const loop = (ms) => { timer = setTimeout(async () => { try { await tick(); } finally { loop(3600000); } }, ms); if (timer.unref) timer.unref(); }; loop(90000); }

  return { view, evaluate, putSettings, putManual, ack, runNow, signals, provider, expiryItems, build, tick, start, DEF, PERM };
}

function registerM365Renewals(srv, app, X) {
  srv.route('GET', '/m365-renewals', (ctx) => { ctx.need('viewer'); return X.view(ctx.who); });
  srv.route('POST', '/m365-renewals/evaluate', (ctx) => { ctx.need('operator'); return X.runNow(ctx.body, ctx.who); }, { maxBody: 256 });
  srv.route('PUT', '/m365-renewals/settings', (ctx) => { ctx.need('admin'); return X.putSettings(ctx.body, ctx.who); }, { maxBody: 2048 });
  srv.route('PUT', '/m365-renewals/subscriptions/:id', (ctx) => { ctx.need('admin'); return X.putManual(ctx.params.id, ctx.body, ctx.who); }, { maxBody: 4096 });
  srv.route('POST', '/m365-renewals/alerts/:id/ack', (ctx) => { ctx.need('operator'); return X.ack(ctx.params.id, ctx.body, ctx.who); }, { maxBody: 2048 });
  if (!X || typeof X.view !== 'function') return X;   // the contract test registers with a stand-in
  (app.addons = app.addons || {}).m365Renewals = X;
  const R = app.addons.renewals; if (R && typeof R.addKind === 'function') R.addKind('m365', X.provider);
  X.start();
  return X;
}

module.exports = { createM365Renewals, registerM365Renewals, DEF };
