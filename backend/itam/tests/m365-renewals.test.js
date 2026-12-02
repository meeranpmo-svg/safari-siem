// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Microsoft licence renewal alerts (engine/m365-renewals.js) through the real routes over a SYNTHETIC tenant (the HR Onboarding
// connection faked, the subscriptions as GET /directory/subscriptions returns them): per subscription name / seats / date / days /
// status / trial / cost / annual cost; the right-size maths (assigned - reclaimable + forecast - other subscriptions' seats);
// the lead-time thresholds fire once each (the first reading inside several fires the nearest only); grace / suspended / trial /
// seats-removed alerts; the Renewal Autopilot task opens by itself at the first threshold, four eyes, verified when Graph shows
// the new date, flagged when the date never moves; signals reach Notification & Escalation; the manual date (no date from Graph)
// validated (400 naming the field), admin-only, refused for an AI identity, audited; settings admin-only, validated, versioned;
// the empty state names the permission; viewers see no costs; Renewals & Expiry lists the subscriptions; userApps reads
// /directory/subscriptions with GET only and names the permission.
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp } = require('./helpers');
const { createM365LicenceIntel, registerM365LicenceIntel } = require('../engine/m365-licence-intel');
const { createRenewals, registerRenewals } = require('../engine/renewals');
const { createM365Renewals, registerM365Renewals } = require('../engine/m365-renewals');

const DAY = 86400000;
const ADM = { user: 'syed.syn', role: 'admin' }, ADM2 = { user: 'fatima.syn', role: 'admin' }, OP = { user: 'omar.syn', role: 'operator' }, VIEW = { user: 'vera.syn', role: 'viewer' }, BOT = { user: 'ai:renewals', role: 'admin' };
const T0 = Date.parse('2026-12-02T08:00:00Z');
const dayOf = (t) => new Date(t).toISOString().slice(0, 10);
const L = (...ids) => ids.map((skuId) => ({ skuId, disabledPlans: [] }));

function tenant(clock) {
  const at = (d) => dayOf(T0 + d * DAY) + 'T00:00:00Z';
  const S = {
    skus: [{ sku_id: 'sku-e3', part: 'SPE_E3', enabled: 20, consumed: 15, plans: [] }, { sku_id: 'sku-exo', part: 'EXCHANGEENTERPRISE', enabled: 10, consumed: 9, plans: [] },
      { sku_id: 'sku-bp', part: 'SPB', enabled: 5, consumed: 5, plans: [] }, { sku_id: 'sku-cop', part: 'Microsoft_365_Copilot', enabled: 25, consumed: 2, plans: [] },
      { sku_id: 'sku-vis', part: 'VISIOCLIENT', enabled: 3, consumed: 1, plans: [] }, { sku_id: 'sku-bi', part: 'POWER_BI_STANDARD', enabled: 1000000, consumed: 4, plans: [] }],
    subs: [{ id: 'sub-e3', sku_id: 'sku-e3', part: 'SPE_E3', status: 'Enabled', is_trial: false, total: 20, next: at(95), commerce_id: 'cm-1' },
      { id: 'sub-exo', sku_id: 'sku-exo', part: 'EXCHANGEENTERPRISE', status: 'Enabled', is_trial: false, total: 10, next: at(20) },
      { id: 'sub-bp', sku_id: 'sku-bp', part: 'SPB', status: 'Warning', is_trial: false, total: 5, next: at(25) },
      { id: 'sub-cop', sku_id: 'sku-cop', part: 'Microsoft_365_Copilot', status: 'Enabled', is_trial: true, total: 25, next: at(10) },
      { id: 'sub-vis', sku_id: 'sku-vis', part: 'VISIOCLIENT', status: 'Enabled', is_trial: false, total: 3, next: null },
      { id: 'sub-bi', sku_id: 'sku-bi', part: 'POWER_BI_STANDARD', status: 'Warning', is_trial: false, total: 1000000, next: at(5) }],
    subs_error: null, at,
  };
  // E3: 11 active, 2 disabled, 1 inactive (200 days), 1 never used = 4 reclaimable
  const act = (d) => dayOf(clock() - d * DAY);
  S.users = Array.from({ length: 15 }, (_, i) => ({ userPrincipalName: 'u' + i + '.syn@corp.test', displayName: 'User ' + i + ' Syn', accountEnabled: !(i === 11 || i === 12), assignedLicenses: L('sku-e3') }));
  S.act = () => S.users.map((u, i) => (i === 13 ? { userPrincipalName: u.userPrincipalName, exchangeLastActivityDate: act(200) } : i === 14 ? { userPrincipalName: u.userPrincipalName } : { userPrincipalName: u.userPrincipalName, exchangeLastActivityDate: act(1) }));
  return S;
}

async function setup(t, o = {}) {
  let NOW = T0; const clock = () => NOW;
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  const S = tenant(clock);
  const intel = createM365LicenceIntel(e.app, { now: clock, source: () => ({ connected: () => true, userApps: async () => ({ skus: S.skus, users: S.users, act: S.act(), apps: [], errors: [], subs: o.noSubs ? null : S.subs.map((x) => Object.assign({}, x)), subs_error: o.noSubs ? 'subscription dates: the app registration needs the LicenseManagement.Read.All (or Organization.Read.All) application permission (admin consent)' : null }) }) });
  registerM365LicenceIntel(e.app.srv, e.app, intel, { noTimer: true });
  e.app.addons.m365LicenceIntel = intel;
  const ren = createRenewals(e.app, { now: clock, noTimer: true, fetch: async () => ({ status: 500, json: null }) }); e.app.addons.renewals = ren; registerRenewals(e.app.srv, e.app, ren);
  const X = registerM365Renewals(e.app.srv, e.app, createM365Renewals(e.app, { now: clock, noTimer: true }));
  const call = (m, p, b, who) => e.req(m, p, Object.assign(b !== undefined ? { body: b } : {}, who));
  const get = async (who = OP) => { const r = await call('GET', '/m365-renewals', undefined, who); assert.equal(r.status, 200, r.text); return r.json; };
  const refresh = async () => { const r = await call('POST', '/m365-licences/refresh', {}, OP); assert.equal(r.status, 200, r.text); };
  const audit = (a) => e.app.store.auditTail(1000).filter((x) => x.action === 'm365ren.' + a || x.action === a);
  const alerts = () => e.app.store.collection('m365ren_alerts').all(() => true).filter((a) => !a.skipped);
  if (o.prices !== false) assert.equal((await call('PUT', '/m365-licences/settings', { prices: { SPE_E3: 100, EXCHANGEENTERPRISE: 40, SPB: 80 } }, ADM)).status, 200);
  return { e, S, X, ren, call, get, refresh, audit, alerts, tick: (d) => { NOW += d * DAY; }, now: clock, set: (t2) => { NOW = t2; } };
}

test('no permission: the empty state names it (read-only), for every role; nothing fires', async (t) => {
  const s = await setup(t, { noSubs: true });
  let v = await s.get(VIEW); assert.match(v.empty.why, /not been read yet/);
  await s.refresh();
  v = await s.get(VIEW);
  assert.equal(v.rows.length, 0); assert.match(v.empty.permission, /LicenseManagement\.Read\.All/); assert.match(v.empty.permission, /Organization\.Read\.All/); assert.match(v.empty.how, /read-only/);
  assert.match(v.empty.why, /LicenseManagement\.Read\.All/);
  assert.equal(s.alerts().length, 0);
});

test('per subscription: name, seats, date, status, trial, money; the right-size maths; viewers see no costs', async (t) => {
  const s = await setup(t);
  await s.refresh();
  const v = await s.get(OP), row = (id) => v.rows.find((x) => x.id === id);
  const e3 = row('sub-e3');
  assert.deepEqual([e3.name, e3.seats, e3.assigned, e3.free, e3.date, e3.days, e3.status, e3.is_trial, e3.source], ['Microsoft 365 E3', 20, 15, 5, '2027-03-07', 94, 'Enabled', false, 'graph']);
  assert.equal(e3.price, 100); assert.equal(e3.annual, 24000, '20 seats x 100 x 12');
  // right-size: 15 assigned - 4 reclaimable (2 disabled, 1 inactive, 1 never used) + 0 growth (no history) - 0 other seats = 11
  assert.equal(e3.rightsize.reclaimable, 4); assert.deepEqual(e3.rightsize.by_reason, { disabled: 2, inactive: 1, 'never-used': 1 });
  assert.equal(e3.rightsize.keep, 11); assert.equal(e3.rightsize.action, 'reduce'); assert.equal(e3.rightsize.saving_year, 10800, '9 seats x 100 x 12');
  assert.match(e3.rightsize.text, /Renew 11 seats instead of 20, save 10,800 SAR a year/);
  const exo = row('sub-exo'); assert.equal(exo.rightsize.keep, 9); assert.equal(exo.rightsize.saving_year, 480);
  assert.equal(row('sub-cop').is_trial, true); assert.equal(row('sub-cop').rightsize.saving_year, null, 'no price: no saving claimed'); assert.match(row('sub-cop').rightsize.text, /enter a price/);
  assert.equal(row('sub-bp').status, 'Warning');
  const vis = row('sub-vis'); assert.equal(vis.date, null); assert.equal(vis.source, 'none', 'no date from Graph - said, never guessed');
  assert.equal(v.kpis.renew_30, 3); assert.equal(v.kpis.renew_90, 3); assert.equal(v.kpis.grace, 1); assert.equal(v.kpis.no_date, 1);
  assert.equal(v.kpis.cost_90, 4800 + 4800, 'EXO 4800 + Business Premium 4800 (Copilot trial unpriced)'); assert.equal(v.kpis.cost_90_unpriced, 1);
  assert.equal(v.kpis.savings, 10800 + 480);
  assert.equal(v.timeline.length, 12); assert.ok(v.timeline.find((m) => m.month === '2027-03').items.some((x) => x.id === 'sub-e3'));
  const vv = await s.get(VIEW), ve3 = vv.rows.find((x) => x.id === 'sub-e3');
  assert.equal(ve3.annual, undefined); assert.equal(ve3.price, undefined); assert.equal(vv.kpis.cost_90, undefined); assert.equal(vv.kpis.savings, undefined); assert.equal(ve3.rightsize.saving_year, undefined);
  assert.ok(!/SAR/.test(ve3.rightsize.text), 'a viewer sees the seats, not the money');
});

test('right-size with growth: the forecast to one year after the renewal, minus the seats another subscription gives', async (t) => {
  const s = await setup(t);
  // 10 days of history, +0.1 seat a day, ending at 15 today
  for (let k = 10; k >= 1; k--) s.e.app.store.collection('m365lic_daily').put({ id: dayOf(T0 - k * DAY), skus: { SPE_E3: { enabled: 20, consumed: 15 - 0.1 * k } } });
  s.S.subs.push({ id: 'sub-e3b', sku_id: 'sku-e3', part: 'SPE_E3', status: 'Enabled', is_trial: false, total: 30, next: s.S.at(200) });
  await s.refresh();
  const v = await s.get(ADM), e3 = v.rows.find((x) => x.id === 'sub-e3');
  // growth = ceil(0.1 x (94 + 365)) = 46; need = 15 - 4 + 46 = 57; other subscription 30 -> keep 27 (> 20): true-up 7
  assert.equal(e3.rightsize.growth, 46); assert.equal(e3.rightsize.other_seats, 30); assert.equal(e3.rightsize.keep, 27);
  assert.equal(e3.rightsize.action, 'true-up'); assert.match(e3.rightsize.text, /buy 7 more/); assert.equal(e3.name, 'Microsoft 365 E3 (20 seats)', 'two subscriptions of one licence are told apart');
});

test('alerts: each threshold once; first reading inside several fires the nearest only; grace, suspended, trial, seats removed; audited', async (t) => {
  const s = await setup(t);
  await s.refresh();
  const by = (sub, kind) => s.alerts().filter((a) => a.sub === sub && a.kind === kind);
  // E3 at 94 days: no lead alert yet
  assert.equal(by('sub-e3', 'lead').length, 0);
  // EXO first seen at 19 days: only the 30-day threshold fires; 90 and 60 are recorded as passed, not sent
  assert.deepEqual(by('sub-exo', 'lead').map((a) => a.threshold), [30]);
  assert.ok(s.e.app.store.collection('m365ren_alerts').all((a) => a.skipped && a.sub === 'sub-exo').length === 2);
  // grace (Warning) at once, severity 3; trial ending
  assert.equal(by('sub-bp', 'status').length, 1); assert.equal(by('sub-bp', 'status')[0].severity, 3); assert.match(by('sub-bp', 'status')[0].title, /grace period/);
  assert.equal(by('sub-cop', 'trial').length, 1); assert.match(by('sub-cop', 'trial')[0].title, /Trial of Microsoft 365 Copilot ends in 9 day/);
  assert.equal(by('sub-cop', 'lead').length, 0, 'a trial gets the trial alert, not the lead-time ones');
  // run again: nothing new
  const n = s.alerts().length; assert.equal((await s.call('POST', '/m365-renewals/evaluate', {}, OP)).json.fired.length, 0); assert.equal(s.alerts().length, n);
  // E3 crosses 90, then 60: each once, the older closes
  s.tick(5); await s.refresh(); assert.deepEqual(by('sub-e3', 'lead').map((a) => a.threshold), [90]);
  await s.refresh(); assert.equal(by('sub-e3', 'lead').length, 1, 'the 90-day alert fires once');
  s.tick(30); await s.refresh();
  const e3 = by('sub-e3', 'lead').sort((a, b) => b.threshold - a.threshold);
  assert.deepEqual(e3.map((a) => [a.threshold, a.active]), [[90, false], [60, true]]);
  // status: back to Enabled closes it; Suspended fires again at once (severity 4)
  s.S.subs.find((x) => x.id === 'sub-bp').status = 'Enabled'; await s.refresh(); assert.ok(by('sub-bp', 'status').every((a) => !a.active));
  s.S.subs.find((x) => x.id === 'sub-bp').status = 'Suspended'; await s.refresh();
  const sus = by('sub-bp', 'status').find((a) => a.active); assert.equal(sus.severity, 4); assert.match(sus.title, /suspended/);
  s.S.subs.find((x) => x.id === 'sub-bp').status = 'LockedOut'; await s.refresh(); assert.match(by('sub-bp', 'status').find((a) => a.active).title, /locked out/);
  // seats removed
  s.S.subs.find((x) => x.id === 'sub-exo').total = 8; await s.refresh();
  const st = by('sub-exo', 'seats'); assert.equal(st.length, 1); assert.match(st[0].title, /2 seat\(s\) removed/); await s.refresh(); assert.equal(by('sub-exo', 'seats').length, 1, 'once');
  assert.equal(s.alerts().filter((x) => x.sub === 'sub-bi').length, 0, 'a free licence raises no alert');
  assert.ok(s.alerts().every((x) => !/SAR|a year/.test(x.text + x.title)), 'no money in an alert: every role sees them in Notification & Escalation');
  assert.ok(s.audit('alert').length >= 7, 'every alert audited'); assert.ok(s.audit('alert').every((a) => a.by === 'system:m365-renewals'));
  assert.ok(s.audit('evaluate').some((a) => a.by === 'omar.syn'));
  assert.equal((await s.call('POST', '/m365-renewals/evaluate', {}, VIEW)).status, 403, 'a viewer cannot run it');
  assert.equal((await s.call('POST', '/m365-renewals/evaluate', {}, { user: 'ai:engineer', role: 'operator' })).status, 403, 'an AI identity cannot run it');
  // acknowledging closes an alert; it never fires again for that threshold
  const a = s.alerts().find((x) => x.active && x.kind === 'expired' && x.sub === 'sub-exo'); assert.ok(a, 'EXO passed its date: expired alert');
  assert.equal((await s.call('POST', '/m365-renewals/alerts/' + a.id + '/ack', {}, OP)).status, 400, 'note required');
  assert.equal((await s.call('POST', '/m365-renewals/alerts/' + a.id + '/ack', { note: 'seen' }, VIEW)).status, 403);
  assert.equal((await s.call('POST', '/m365-renewals/alerts/' + a.id + '/ack', { note: 'partner asked for a quote (synthetic)' }, OP)).status, 200);
  await s.refresh(); assert.ok(by('sub-exo', 'expired').every((x) => !x.active), 'not raised again'); assert.ok(s.audit('alert.ack').length === 1);
});

test('signals reach Notification & Escalation through the Renewal Autopilot (no duplicate); Renewals & Expiry lists them', async (t) => {
  const s = await setup(t);
  await s.refresh();
  const sig = s.ren.signals();
  assert.ok(sig.some((x) => /^m365ren:MA-/.test(x.fp) && /Exchange Online \(Plan 2\) renews in 19/.test(x.title)), 'the lead-time alert is a signal');
  assert.ok(!sig.some((x) => /^renewal:due:m365:/.test(x.fp)), 'the autopilot does not raise a second one for the same subscription');
  s.e.app.addons.updateHealth = { view: () => ({ pages: [] }) };   // the platform source is read (as on the server), so a cleared condition resolves
  const nc = require('../engine/notify-center').createNotifyCenter(s.e.app, { noTimer: true, now: s.now, siem: async () => ({ ok: false, status: 0, error: 'not linked (synthetic)' }) });
  await nc.tick(null);
  const inc = s.e.app.store.collection('nc_incidents').all(() => true);
  assert.ok(inc.some((i) => /grace period/.test(i.title) && i.severity === 3), 'grace incident');
  assert.ok(inc.some((i) => /Trial of Microsoft 365 Copilot/.test(i.title)), 'trial incident');
  await nc.tick(null); assert.equal(s.e.app.store.collection('nc_incidents').all(() => true).length, inc.length, 'the same alert is one incident');
  // the 30-day alert is closed when the 14-day one fires: its incident resolves, a new one opens
  s.tick(6); await s.refresh(); await nc.tick(null);
  const inc2 = s.e.app.store.collection('nc_incidents').all((i) => /Exchange Online/.test(i.title));
  assert.equal(inc2.length, 2); assert.equal(inc2.filter((i) => i.status === 'resolved').length, 1);
  const ex = require('../engine/expiry-hub').createExpiryHub(s.e.app, { now: s.now });
  const ev = await ex.view('operator'), items = ev.items || ev.list || [];
  assert.ok(JSON.stringify(ev).includes('Microsoft 365 E3'), 'Renewals & Expiry lists the Microsoft subscriptions');
  assert.ok(Array.isArray(items));
});

test('the renewal task opens by itself at the first threshold; four eyes; Graph verifies a moved date; a date that never moves is flagged', async (t) => {
  const s = await setup(t);
  await s.refresh();
  let rv = (await s.call('GET', '/renewals', undefined, OP)).json;
  const item = (id) => rv.items.find((x) => x.kind === 'm365' && x.id === id);
  assert.ok(item('sub-e3') && !item('sub-e3').task, 'E3 at 94 days: no task before the first threshold (90)');
  assert.equal(item('sub-e3').kind_label, 'Microsoft subscription'); assert.equal(item('sub-e3').auto_verify, 'Microsoft Graph'); assert.equal(item('sub-e3').cost, 24000);
  assert.ok(item('sub-exo').task && item('sub-exo').task.state === 'open', 'EXO inside 90 days: opened');
  assert.ok(!rv.items.some((x) => x.id === 'sub-vis' && x.expires), 'no invented date');
  s.tick(5); await s.refresh(); rv = (await s.call('GET', '/renewals', undefined, OP)).json;
  const id = item('sub-e3').task.id; assert.equal(item('sub-e3').task.state, 'open');
  assert.ok(s.e.app.store.auditTail(500).some((a) => a.action === 'renewals.task.open' && a.target === id && a.by === 'system:renewals'));
  const adv = (to, b, who) => s.call('POST', '/renewals/tasks/' + id + '/advance', Object.assign({ to }, b), who);
  assert.equal((await adv('requested', { note: 'renew 11 seats (synthetic)' }, BOT)).status, 403, 'an AI identity never moves it');
  assert.equal((await adv('requested', { note: 'renew 11 seats (synthetic)' }, ADM)).status, 200);
  assert.match((await adv('approved', { note: 'looks fine' }, ADM)).text, /four eyes/);
  assert.equal((await adv('approved', { note: 'budget ok (synthetic)' }, OP)).status, 403, 'approval needs an administrator');
  assert.equal((await adv('approved', { note: 'budget ok (synthetic)' }, ADM2)).status, 200);
  assert.equal((await adv('renewed', { note: 'ordered from the partner (synthetic)', new_expiry: '2028-03-07', evidence: 'PO-SYN-1', cost: 13200 }, OP)).status, 200);
  assert.match((await adv('verified', { note: 'checked', evidence: 'portal' }, ADM2)).text, /verified by Microsoft Graph automatically/);
  // Graph shows the new date: verified by itself
  s.S.subs.find((x) => x.id === 'sub-e3').next = '2028-03-07T00:00:00Z'; await s.refresh();
  rv = (await s.call('GET', '/renewals', undefined, OP)).json;
  const done = rv.tasks.find((x) => x.id === id); assert.equal(done.state, 'verified'); assert.equal(done.verified_by, 'Microsoft Graph'); assert.equal(done.verified_expiry, '2028-03-07');
  // EXO: renewed, but Graph never moves -> flagged, an alert, an action
  const ex = item('sub-exo').task.id, adv2 = (to, b, who) => s.call('POST', '/renewals/tasks/' + ex + '/advance', Object.assign({ to }, b), who);
  await adv2('requested', { note: 'renew (synthetic)' }, OP); await adv2('approved', { note: 'ok (synthetic)' }, ADM); await adv2('renewed', { note: 'done (synthetic)', new_expiry: '2027-12-22', evidence: 'PO-SYN-2' }, OP);
  s.tick(8); await s.refresh();
  rv = (await s.call('GET', '/renewals', undefined, OP)).json;
  assert.ok(rv.tasks.find((x) => x.id === ex).stale_since, 'flagged'); assert.ok(rv.actions.some((a) => a.filter === 'stale'));
  assert.ok(s.alerts().some((a) => a.kind === 'stale' && a.active && a.task === ex));
  assert.ok(s.e.app.store.auditTail(800).some((a) => a.action === 'renewals.task.stale' && a.target === ex));
  const mv = await s.get(OP); assert.equal(mv.rows.find((x) => x.id === 'sub-exo').task.stale, true);
});

test('manual date: admin only, a person, validated (400 naming the field), never over a Graph date, audited; verified by a second admin', async (t) => {
  const s = await setup(t);
  await s.refresh();
  const put = (id, b, who) => s.call('PUT', '/m365-renewals/subscriptions/' + id, b, who);
  assert.equal((await put('sub-vis', { renews: '2027-01-31' }, VIEW)).status, 403);
  assert.equal((await put('sub-vis', { renews: '2027-01-31' }, OP)).status, 403, 'operators cannot');
  assert.equal((await put('sub-vis', { renews: '2027-01-31' }, BOT)).status, 403, 'an AI identity cannot');
  let r = await put('sub-vis', { renews: '31/01/2027' }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^renews must be a date/);
  r = await put('sub-vis', { renews: '2035-01-01' }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /renews must be within/);
  r = await put('sub-vis', { contract_ref: 'EA <script>' }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^contract_ref/);
  r = await put('sub-vis', { auto_renew: 'yes' }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^auto_renew must be true or false/);
  r = await put('sub-vis', { role: 'admin' }, ADM); assert.equal(r.status, 400, 'undeclared fields are dropped - nothing left'); assert.match(r.json.error, /renews, contract_ref/);
  assert.equal((await put('sub-nope', { renews: '2027-01-31' }, ADM)).status, 404);
  r = await put('sub-e3', { renews: '2027-01-31' }, ADM); assert.equal(r.status, 409); assert.match(r.json.error, /^renews: Microsoft Graph gives/);
  assert.equal((await put('sub-e3', { contract_ref: 'EA-SYN-0042', auto_renew: true, owner: 'it.syn' }, ADM)).status, 200, 'the reference and auto-renew can be recorded on a Graph date');
  r = await put('sub-vis', { renews: '2027-01-31', contract_ref: 'CSP-SYN-7', auto_renew: false }, ADM); assert.equal(r.status, 200, r.text);
  const vis = r.json.rows.find((x) => x.id === 'sub-vis'); assert.equal(vis.date, '2027-01-31'); assert.equal(vis.source, 'manual'); assert.equal(vis.contract_ref, 'CSP-SYN-7');
  assert.ok(s.audit('manual').some((a) => a.target === 'sub-vis' && a.by === 'syed.syn' && a.detail.renews === '2027-01-31'));
  assert.ok(vis.alerts.some((a) => a.kind === 'lead'), 'the entered date is checked against the thresholds at once');
  // the task for a manual date is verified by a second administrator, who moves the date
  const rv = (await s.call('GET', '/renewals', undefined, OP)).json, tk = rv.items.find((x) => x.id === 'sub-vis').task; assert.ok(tk);
  const adv = (to, b, who) => s.call('POST', '/renewals/tasks/' + tk.id + '/advance', Object.assign({ to }, b), who);
  await adv('requested', { note: 'renew (synthetic)' }, OP); await adv('approved', { note: 'ok (synthetic)' }, ADM);
  assert.equal((await adv('renewed', { note: 'renewed (synthetic)', new_expiry: '2028-01-31', evidence: 'INV-SYN-9' }, ADM)).status, 200);
  assert.match((await adv('verified', { note: 'checked', evidence: 'invoice' }, ADM)).text, /four eyes/);
  assert.equal((await adv('verified', { note: 'checked the invoice (synthetic)', evidence: 'INV-SYN-9' }, ADM2)).status, 200);
  const v = await s.get(OP); assert.equal(v.rows.find((x) => x.id === 'sub-vis').date, '2028-01-31');
  assert.ok(s.audit('manual.renewed').some((a) => a.target === 'sub-vis' && a.detail.to === '2028-01-31'));
});

test('settings: admin only, validated, versioned, audited; the new lead times are used', async (t) => {
  const s = await setup(t);
  const put = (b, who) => s.call('PUT', '/m365-renewals/settings', b, who);
  assert.equal((await put({ lead_days: [45], version: 0 }, OP)).status, 403);
  assert.equal((await put({ lead_days: [45], version: 0 }, BOT)).status, 403);
  let r = await put({ lead_days: [45, 400], version: 0 }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^lead_days\[1\]/);
  r = await put({ lead_days: [], version: 0 }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^lead_days/);
  r = await put({ lead_days: [30, 30], version: 0 }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^lead_days: each/);
  r = await put({ lead_days: [45, 10], trial_days: 200, version: 0 }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^trial_days/);
  r = await put({ lead_days: [10, 45], trial_days: 5, version: 0 }, ADM); assert.equal(r.status, 200, r.text); assert.deepEqual(r.json.settings.lead_days, [45, 10]);
  assert.equal((await put({ lead_days: [20], version: 0 }, ADM2)).status, 409, 'a stale version is refused');
  assert.ok(s.audit('settings').some((a) => a.by === 'syed.syn' && a.detail.to.trial_days === 5));
  await s.refresh();
  const exo = s.alerts().filter((a) => a.sub === 'sub-exo' && a.kind === 'lead'); assert.deepEqual(exo.map((a) => a.threshold), [45]);
  assert.equal(s.alerts().filter((a) => a.kind === 'trial').length, 0, 'trial 9 days > 5-day trial setting');
  const rv = (await s.call('GET', '/renewals', undefined, OP)).json; assert.equal(rv.items.find((x) => x.id === 'sub-e3').lead_days, 45);
});

test('userApps reads /directory/subscriptions with GET only and names the permission when refused', async (t) => {
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  let deny = false; const calls = [];
  const request = async (url, o) => { calls.push([o.method, url]); const j = (status, json) => ({ status, json });
    if (/oauth2\/v2\.0\/token/.test(url)) return j(200, { access_token: 'tok-synthetic' });
    if (/\/v1\.0\/subscribedSkus/.test(url)) return j(200, { value: [] });
    if (/\/v1\.0\/directory\/subscriptions/.test(url)) return deny ? j(403, { error: { code: 'Authorization_RequestDenied', message: 'Insufficient privileges' } }) : j(200, { value: [{ id: 'sub-1', commerceSubscriptionId: 'cm-1', skuId: 'sku-1', skuPartNumber: 'SPE_E3', status: 'Warning', isTrial: false, totalLicenses: 12, createdDateTime: '2024-01-01T00:00:00Z', nextLifecycleDateTime: '2027-02-01T00:00:00Z', ownerId: 'tenant-owner-synthetic' }] });
    return j(200, { value: [] }); };
  const Lc = require('../engine/m365-licensing').createM365Licensing(e.app, { request, sealer: { unseal: () => 'secret-synthetic', seal: (x) => x } });
  e.app.store.collection('onboarding_m365').put({ id: 'cfg', tenant_id: '00000000-0000-0000-0000-000000000001', client_id: '00000000-0000-0000-0000-000000000002', secret_enc: 'sealed' });
  let r = await Lc.userApps();
  assert.deepEqual(r.subs, [{ id: 'sub-1', commerce_id: 'cm-1', sku_id: 'sku-1', part: 'SPE_E3', status: 'Warning', is_trial: false, total: 12, created: '2024-01-01T00:00:00Z', next: '2027-02-01T00:00:00Z' }], 'only what the alerts need - no owner id');
  assert.ok(calls.filter(([, u]) => !/oauth2/.test(u)).every(([m]) => m === 'GET'), 'Graph is only read');
  deny = true; r = await Lc.userApps();
  assert.equal(r.subs, null); assert.match(r.subs_error, /LicenseManagement\.Read\.All/);
  assert.ok(!r.errors.some((x) => /subscription dates/.test(x)), 'the other readers are not told about it');
});
