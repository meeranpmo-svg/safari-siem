// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Microsoft 365 Licences -> Renewals (m365-licences.html #renewals) against the REAL engines (m365-licence-intel.js, renewals.js,
// m365-renewals.js) over a SYNTHETIC tenant: KPI tiles (renewing in 30 / 90 days, cost renewing in 90 days, right-size savings,
// grace / suspended), the 12-month timeline, the table with status, right-size advice, alert and task state; an operator runs the
// alerts and acknowledges one; an administrator enters a date Graph does not give (audited) and changes the lead times; a viewer
// sees no money and no buttons; without the permission the empty state names it; a hostile licence name stays text.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node m365-renewals.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const ITAM = path.resolve(__dirname, '../../backend/itam'), DASH = path.resolve(__dirname, '../../ui');
const H = require(path.join(ITAM, 'tests/helpers'));
const { createM365LicenceIntel, registerM365LicenceIntel } = require(path.join(ITAM, 'engine/m365-licence-intel'));
const { createRenewals, registerRenewals } = require(path.join(ITAM, 'engine/renewals'));
const { createM365Renewals, registerM365Renewals } = require(path.join(ITAM, 'engine/m365-renewals'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>', DAY = 86400000;
const at = (d) => new Date(Date.now() + d * DAY).toISOString().slice(0, 10) + 'T00:00:00Z', ago = (d) => new Date(Date.now() - d * DAY).toISOString().slice(0, 10);
const L = (...ids) => ids.map((skuId) => ({ skuId, disabledPlans: [] }));
const SKUS = [{ sku_id: 'e3', part: 'SPE_E3', enabled: 20, consumed: 15, plans: [] }, { sku_id: 'exo', part: 'EXCHANGEENTERPRISE', enabled: 10, consumed: 9, plans: [] },
  { sku_id: 'bp', part: 'SPB', enabled: 5, consumed: 5, plans: [] }, { sku_id: 'vis', part: 'VISIOCLIENT', enabled: 3, consumed: 1, plans: [] }, { sku_id: 'x', part: XSS, enabled: 2, consumed: 1, plans: [] }];
const SUBS = [{ id: 'sub-e3', sku_id: 'e3', part: 'SPE_E3', status: 'Enabled', is_trial: false, total: 20, next: at(45) },
  { id: 'sub-exo', sku_id: 'exo', part: 'EXCHANGEENTERPRISE', status: 'Enabled', is_trial: false, total: 10, next: at(20) },
  { id: 'sub-bp', sku_id: 'bp', part: 'SPB', status: 'Warning', is_trial: false, total: 5, next: at(25) },
  { id: 'sub-vis', sku_id: 'vis', part: 'VISIOCLIENT', status: 'Enabled', is_trial: false, total: 3, next: null },
  { id: 'sub-x', sku_id: 'x', part: XSS, status: 'Enabled', is_trial: false, total: 2, next: at(200) }];
const USERS = Array.from({ length: 15 }, (_, i) => ({ userPrincipalName: 'u' + i + '.syn@corp.test', displayName: 'User ' + i + ' Syn', accountEnabled: !(i === 11 || i === 12), assignedLicenses: L('e3') }));
const ACT = USERS.map((u, i) => (i === 13 ? { userPrincipalName: u.userPrincipalName, exchangeLastActivityDate: ago(200) } : i === 14 ? { userPrincipalName: u.userPrincipalName } : { userPrincipalName: u.userPrincipalName, exchangeLastActivityDate: ago(1) }));

(async () => {
  const e = await H.startApp({ noAi: true }), st = { subs: true };
  const intel = createM365LicenceIntel(e.app, { source: () => ({ connected: () => true, userApps: async () => ({ skus: SKUS, users: USERS, act: ACT, apps: [], errors: [],
    subs: st.subs ? SUBS.map((x) => Object.assign({}, x)) : null, subs_error: st.subs ? null : 'subscription dates: the app registration needs the LicenseManagement.Read.All (or Organization.Read.All) application permission (admin consent)' }) }) });
  registerM365LicenceIntel(e.app.srv, e.app, intel, { noTimer: true }); e.app.addons.m365LicenceIntel = intel;
  const ren = createRenewals(e.app, { noTimer: true, fetch: async () => ({ status: 500, json: null }) }); e.app.addons.renewals = ren; registerRenewals(e.app.srv, e.app, ren);
  registerM365Renewals(e.app.srv, e.app, createM365Renewals(e.app, { noTimer: true }));
  const api = async (who, m, p, body) => { const r = await e.req(m, p, Object.assign(body !== undefined ? { body } : {}, who)); if (r.status !== 200) throw new Error(p + ': ' + r.raw); return r.json; };
  await api({ user: 'admin.syn', role: 'admin' }, 'PUT', '/m365-licences/settings', { prices: { SPE_E3: 100, EXCHANGEENTERPRISE: 40, SPB: 80 } });
  await api({ user: 'op.syn', role: 'operator' }, 'POST', '/m365-licences/refresh', {});
  let WHO = { user: 'op.syn', role: 'operator' };
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    if (u.pathname === '/dashboards/whoami.json') { res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify(WHO)); }
    if (u.pathname.startsWith('/api/itam/')) { const h = Object.assign({}, req.headers, { 'x-sentra-proxy-secret': H.SECRET, 'x-auth-user': WHO.user, 'x-auth-role': WHO.role });
      const up = http.request({ host: '127.0.0.1', port: e.port, method: req.method, path: req.url, headers: h }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); }); req.pipe(up); return; }
    if (u.pathname.startsWith('/api/')) { res.writeHead(404); return res.end('{}'); }
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/m365-licences.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async (sel) => { const p = await browser.newPage({ viewport: { width: 1400, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); await p.goto(url); await p.waitForSelector(sel || '#rbody:not([hidden])', { timeout: 15000 }); return p; };
  const txt = async (p, sel) => (await p.$eval(sel, (x) => x.innerText)).replace(/\s+/g, ' ');
  try {
    // operator: tiles, timeline, table, alerts
    let p = await open();
    const kp = await txt(p, '#rkp');
    ok(/Renewing in 30 days 2/.test(kp) && /Renewing in 90 days 3/.test(kp) && /Cost renewing in 90 days 33,600 SAR/.test(kp) && /Savings by right-sizing 11,280 SAR/.test(kp) && /In grace \/ suspended 1 \/ 0/.test(kp) && /No date from Graph 1/.test(kp), 'renewal tiles: ' + kp);
    ok((await p.$$('#rtl > div')).length === 12 && /Exchange Online \(Plan 2\)/.test(await txt(p, '#rtl')), '12-month timeline');
    const tab = await txt(p, '#rtab');
    ok(/Renew 11 seats instead of 20, save 10,800 SAR a year/.test(tab) && /15 assigned - 4 reclaimable/.test(tab), 'right-size advice: ' + tab.slice(0, 300));
    ok(/Grace \(Warning\)/.test(tab) && /no date from Graph/.test(tab) && /from Graph/.test(tab), 'status and date source');
    ok(/RN-\d{4} opened|RN-\d{4} open/.test(tab), 'the renewal task opened by itself: ' + tab.slice(0, 600));
    ok(/lead time/.test(tab) && /fired: 30 days/.test(tab), 'alert state per row');
    ok(!(await p.evaluate(() => window.PWN)) && /<img src=x/.test(await p.textContent('#rtab')), 'a hostile licence name stays text');
    const al = await txt(p, '#ral'); ok(/grace period/.test(al) && /renews in 19 day/.test(al), 'open alerts: ' + al.slice(0, 300));
    await p.click('#rev'); ok(await p.waitForFunction(() => /No new alert|new alert/.test(document.body.innerText), null, { timeout: 8000 }).then(() => true, () => false), 'check alerts now');
    const before = (await p.$$('#ral [data-ack]')).length;
    p.once('dialog', (d) => d.accept('asked the partner for a quote (synthetic)'));
    await p.click('#ral [data-ack]');
    ok(await p.waitForFunction((b) => document.querySelectorAll('#ral [data-ack]').length === b - 1, before, { timeout: 8000 }).then(() => true, () => false), 'an alert acknowledged');
    ok(e.app.store.auditTail(200).some((a) => a.action === 'm365ren.alert.ack' && a.by === 'op.syn'), 'acknowledgement audited');
    ok(!(await p.$('[data-man]')) && !(await p.$('#rsf')), 'an operator has no date entry and no settings');
    await p.close();
    // administrator: enter a date Graph does not give; change the lead times
    WHO = { user: 'admin.syn', role: 'admin' }; p = await open();
    await p.click('tr[data-sub="sub-vis"] [data-man]'); await p.waitForSelector('#rmf');
    await p.fill('#rmf [name=contract_ref]', 'bad<ref'); await p.fill('#rmf [name=renews]', new Date(Date.now() + 70 * DAY).toISOString().slice(0, 10)); await p.click('#rmf button[type=submit]');
    ok(await p.waitForFunction(() => /contract_ref/.test(document.getElementById('rmm').textContent), null, { timeout: 8000 }).then(() => true, () => false), 'the server names the bad field');
    await p.fill('#rmf [name=contract_ref]', 'CSP-SYN-7'); await p.selectOption('#rmf [name=auto_renew]', 'false'); await p.click('#rmf button[type=submit]');
    ok(await p.waitForFunction(() => /entered by hand/.test(document.querySelector('tr[data-sub="sub-vis"]').innerText), null, { timeout: 8000 }).then(() => true, () => false), 'the date is entered by hand');
    ok(/CSP-SYN-7/.test(await txt(p, 'tr[data-sub="sub-vis"]')) && /no auto-renew/.test(await txt(p, 'tr[data-sub="sub-vis"]')), 'contract reference and auto-renew shown');
    ok(e.app.store.auditTail(200).some((a) => a.action === 'm365ren.manual' && a.by === 'admin.syn' && a.target === 'sub-vis'), 'manual date audited');
    await p.fill('#rsf [name=lead_days]', '60, 15'); await p.click('#rsf button[type=submit]');
    ok(await p.waitForFunction(() => document.querySelector('#rsf [name=lead_days]') && document.querySelector('#rsf [name=lead_days]').value === '60, 15', null, { timeout: 8000 }).then(() => true, () => false), 'lead times saved');
    ok(e.app.store.auditTail(200).some((a) => a.action === 'm365ren.settings' && a.by === 'admin.syn'), 'settings audited');
    await p.close();
    // viewer: no money, no buttons
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open();
    const vt = await txt(p, '#renewals');
    ok(!/SAR/.test(vt) && !/Cost renewing/.test(vt) && !(await p.$('#ral [data-ack]')) && await p.$eval('#rev', (x) => x.hidden) && /Renew 11 seats instead of 20/.test(vt), 'viewer: seats, no money, no buttons: ' + vt.slice(0, 900));
    await p.close();
    // no permission: the empty state names it
    st.subs = false; await api({ user: 'op.syn', role: 'operator' }, 'POST', '/m365-licences/refresh', {}); WHO = { user: 'op.syn', role: 'operator' };
    p = await open('#rempty .empty');
    const em = await txt(p, '#rempty'); ok(/LicenseManagement\.Read\.All/.test(em) && /Organization\.Read\.All/.test(em) && /read-only/.test(em), 'empty state names the permission: ' + em);
    await p.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); await e.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' m365-renewals checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
