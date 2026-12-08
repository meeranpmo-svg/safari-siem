// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Work From Home page against the REAL engine (engine/remote-work.js), SYNTHETIC people: an employee asks for days and sees the
// request; the department approver sees it waiting and approves (the person who asked is not offered Approve); IT (operator) sees
// the board with today's remote workers, laptop and VPN readiness and the charts; administrators see the policy and the VPN
// indicators with the "not proof" note; a viewer sees neither; hostile text stays text.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node work-from-home.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), ITAM = path.resolve(__dirname, '../../backend/itam');
const H = require(path.join(ITAM, 'tests/helpers'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
(async () => {
  const e = await H.startApp({ noAi: true });
  const clock = Date.parse('2026-11-29T06:00:00Z');
  const RW = require(path.join(ITAM, 'engine/remote-work')); RW.registerRemoteWork(e.app.srv, e.app, RW.createRemoteWork(e.app, { now: () => clock, noTimer: true }));
  e.app.discovery = { siem: { call: async () => ({ status: 200, json: { values: [{ v: 'sara.syn', n: 2 }, { v: 'khalid.syn', n: 1 }] } }) } };
  let WHO = { user: 'sara.syn', role: 'viewer' };
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    if (u.pathname === '/dashboards/whoami.json') { res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify(WHO)); }
    if (u.pathname.startsWith('/api/itam/')) { const h = Object.assign({}, req.headers, { 'x-sentra-proxy-secret': H.SECRET, 'x-auth-user': WHO.user, 'x-auth-role': WHO.role });
      const up = http.request({ host: '127.0.0.1', port: e.port, method: req.method, path: req.url, headers: h }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); }); req.pipe(up); return; }
    if (u.pathname.startsWith('/api/')) { res.writeHead(404, { 'Content-Type': 'application/json' }); return res.end('{"error":"not in this test"}'); }
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1400, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept('')); await p.goto('http://127.0.0.1:' + srv.address().port + '/dashboards/work-from-home.html?standalone=1'); await p.waitForSelector('#wgo', { timeout: 15000 }); return p; };
  const toast = async (p) => { await p.waitForSelector('.toast', { timeout: 8000 }); const t = await p.$$eval('.toast', (x) => x.map((y) => y.textContent).join(' | ')); await p.$$eval('.toast', (x) => x.forEach((y) => y.remove())); return t; };
  // the approver of Finance (admin sets the policy through the page later; here directly through the API as the admin)
  const PUT = async (b) => { const r = await e.req('PUT', '/remote-work/policy', { user: 'admin.syn', role: 'admin', body: b }); if (r.status !== 200) throw new Error(r.text); };
  await PUT({ max_days_month: 8, notice_days: 0, departments: { finance: { allowed: true, approvers: ['fahad.syn'] } } });
  // 1 an employee (viewer) asks
  let p = await open();
  ok(await p.$eval('#boardw', (x) => x.hidden) && await p.$eval('#polc', (x) => x.hidden), 'a viewer sees no board and no policy');
  ok(/No company laptop is on record for you/.test(await p.textContent('#mine')), 'says when no laptop is on record');
  await p.fill('#wf', '2026-11-29'); await p.fill('#wt', '2026-11-30'); await p.selectOption('#wd', 'finance'); await p.fill('#wr', 'Synthetic reason <img src=x onerror=window.__x=1>');
  await p.click('#wgo'); ok(/WFH-00001 sent/.test(await toast(p)), 'sent');
  await p.waitForFunction(() => /WFH-00001/.test(document.getElementById('myreq').textContent));
  ok(/2 working day\(s\)/.test(await p.textContent('#myreq')) && /pending/.test(await p.textContent('#myreq')), 'my request listed, pending, 2 working days');
  ok(!(await p.$('#myreq img')) && !(await p.evaluate(() => window.__x)), 'hostile text stays text');
  ok(await p.$eval('#waitc', (x) => x.hidden) && !(await p.$('[data-dec]')), 'the person who asked is not offered Approve');
  await p.close();
  // 2 the department approver approves
  WHO = { user: 'fahad.syn', role: 'viewer' }; p = await open(); await p.waitForSelector('#wait [data-dec="approved"]');
  await p.click('#wait [data-dec="approved"]'); ok(/WFH-00001 approved/.test(await toast(p)), 'the approver approves'); await p.close();
  // 3 IT sees the board
  WHO = { user: 'nora.syn', role: 'operator' }; p = await open(); await p.waitForFunction(() => !document.getElementById('boardw').hidden);
  await p.waitForSelector('#nextc[role="img"]');
  const k = await p.textContent('#kp'), td = await p.textContent('#today');
  ok(/At home today\s*1/.test(k) && /No company laptop\s*1/.test(k) && /No VPN logon yet\s*0/.test(k), 'KPIs: at home, no laptop, VPN: ' + k);
  ok(/sara\.syn/.test(td) && /Finance/.test(td) && /none on record/.test(td) && /connected/.test(td), 'today: who, department, laptop, VPN: ' + td);
  ok(await p.$eval('#nextc', (c) => /Approved/.test(c.getAttribute('aria-label'))), 'next working days chart');
  ok(await p.$eval('#indc', (x) => x.hidden) && await p.$eval('#polc', (x) => x.hidden), 'an operator sees no indicators and no policy');
  await p.waitForFunction(() => !!document.querySelector('#wf-ins [data-zi]') && !!document.querySelector('#wfk-ready figure'), null, { timeout: 15000 });
  let K = await p.evaluate(() => ({ ins: document.getElementById('wf-ins').innerText.replace(/\s+/g, ' '), ts: !!document.querySelector('#wfk-home figure[data-zv="timeseries"]'), cal: !!document.querySelector('#wfk-cal figure[data-zv="heatmap"]'),
    don: (document.querySelector('#wfk-ready figure[data-zv="donut"]') || {}).textContent || '' }));
  ok(/1 person\(s\) at home today with no company laptop on record/.test(K.ins) && /Method: rule: anyone at home without a company laptop/.test(K.ins), 'rule item: at home without a laptop (a count)');
  ok(/needs more data/i.test(K.ins) && /People at home per working day: needs 8 more days of history \(1 of 9\)/.test(K.ins) && /kept from 2026-11-29/.test(K.ins) && !/unusually|is rising|is falling/.test(K.ins), 'one working day kept: needs more data, nothing judged');
  ok(K.ts && K.cal && /None on record/.test(K.don), 'kit: people at home per day, the calendar, laptop readiness donut');
  ok(!/sara\.syn|Finance/.test(K.ins + await p.textContent('#wf-kit')), 'the strip and the kit name no person or department');
  await p.close();
  // 4 the administrator: indicators with the note, the policy saved from the page
  WHO = { user: 'admin.syn', role: 'admin' }; p = await open(); await p.waitForFunction(() => !document.getElementById('indc').hidden && !document.getElementById('polc').hidden);
  const ind = await p.textContent('#ind'); ok(/not proof/.test(ind) && /khalid\.syn/.test(ind) && !/sara\.syn/.test(ind), 'indicators: VPN without an approved day, with the not-proof note: ' + ind);
  await p.fill('#pm', '6'); await p.click('#psave'); ok(/Policy saved/.test(await toast(p)), 'policy saved');
  ok((await e.req('GET', '/remote-work/policy', { user: 'admin.syn', role: 'admin' })).json.max_days_month === 6, 'saved in the engine');
  await p.close();
  // 5 a SYNTHETIC history: 3 people at home on each of the 25 working days before, 10 today - called unusual against its own history
  const RQ = e.app.store.collection('rw_requests'), WD = []; for (let d = 1; WD.length < 25; d++) { const x = new Date(clock - d * 86400000); if (![5, 6].includes(x.getUTCDay())) WD.push(x.toISOString().slice(0, 10)); }
  let q = 0; const put = (day, n) => { for (let i = 0; i < n; i++) { q++; RQ.put({ id: 'WFH-S' + q, user: 'syn.p' + q, department: 'finance', from: day, to: day, days: [day], status: 'approved', reason: 'synthetic', created_at: day + 'T05:00:00Z', notes: [] }); } };
  WD.forEach((d) => put(d, 3)); put('2026-11-29', 9);
  WHO = { user: 'nora.syn', role: 'operator' }; p = await open(); await p.waitForFunction(() => !!document.querySelector('#wfk-home [data-zv-band]') && !!document.querySelector('#wf-ins [data-zi]'), null, { timeout: 15000 });
  K = await p.evaluate(() => ({ ins: document.getElementById('wf-ins').innerText.replace(/\s+/g, ' '), an: document.querySelectorAll('#wfk-home [data-zv-anomaly]').length }));
  ok(/People at home per working day is 10 - unusually high/.test(K.ins) && K.an >= 1, 'the busy day today is called unusual and marked: ' + K.ins.slice(0, 300));
  ok(!/syn\.p\d/.test(K.ins), 'the strip names no person');
  await p.close();
  // a viewer gets no board, so no strip and no kit
  WHO = { user: 'sara.syn', role: 'viewer' }; p = await open(); ok(await p.$eval('#boardw', (x) => x.hidden) && !(await p.$('#wf-ins [data-zi]')), 'a viewer sees no insights strip (the board is for operators)'); await p.close();
  ok(!errs.length, 'page errors: ' + errs.join(' | '));
  await browser.close(); srv.close(); await e.close();
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
