// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Log Sources (soc-sources.html) - the on / off switch per source: an administrator switches a source off (the SIEM then drops what
// it sends, before reading it) and on again from the table; the state column says "switched off" and by whom; the click does not
// open the detail; an analyst sees on / off but no switch; a refused switch says why. Stubbed API, synthetic data only.
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
let WHO = { user: 'adam.syn', role: 'admin' }, DENY = false;
const SRC = [
  { id: 'nev-syn', label: 'NEWEVOL SYN', kind: 'newevol-collector', type: 'syslog-relay', match_ip: '10.70.0.9', site: 'hq', state: 'receiving', last_seen: Date.now() - 60000, events_24h: 900, hosts: [] },
  { id: 'fw-syn', label: 'FW SYN', kind: 'fortigate', type: 'fortigate', match_ip: '10.70.0.1', site: 'hq', state: 'waiting', events_24h: 0, hosts: [], receive_off: { by: 'sara.syn', reason: 'noisy <b>x</b>' } }];
const calls = [];
(async () => {
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/soc/onboard/sources') return json(200, { sources: SRC, summary: { receiving: 1, silent: 0, waiting: 1, total: 2 }, sites: [{ id: 'hq', name: 'HQ (synthetic)' }] });
    const m = /^\/api\/soc\/onboard\/sources\/([^/]+)\/receive$/.exec(u.pathname);
    if (m && req.method === 'POST') { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', () => { const j = JSON.parse(b); calls.push([decodeURIComponent(m[1]), j]);
      if (DENY) return json(403, { error: 'requires role admin' });
      json(200, { id: m[1], receiving_on: j.on, receive_off_by: j.on ? null : WHO.user, receive_off_at: j.on ? null : new Date().toISOString() }); }); return; }
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    const f = path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + srv.address().port + '/soc-sources.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  const wait = (p, fn) => p.waitForFunction(fn, null, { timeout: 15000 }).then(() => true, () => false);
  const rowText = (p, id) => p.$eval('tr[data-src="' + id + '"]', (e) => e.innerText.replace(/\s+/g, ' '));
  try {
    const p = await browser.newPage({ viewport: { width: 1500, height: 1000 } }); p.on('pageerror', (e) => errs.push(e.message));
    await p.goto(url); ok(await wait(p, () => document.querySelectorAll('#srcs [data-rcv]').length === 2), 'an administrator: a switch on every source');
    ok(await p.$eval('[data-rcv="nev-syn"]', (b) => b.getAttribute('aria-checked')) === 'true' && await p.$eval('[data-rcv="fw-syn"]', (b) => b.getAttribute('aria-checked')) === 'false', 'on and off shown');
    const fw = await rowText(p, 'fw-syn'); ok(/switched off/.test(fw) && /by sara\.syn - noisy <b>x<\/b>/.test(fw), 'switched off: who and why, escaped: ' + fw);
    await p.click('[data-rcv="nev-syn"]');
    ok(await wait(p, () => document.querySelector('[data-rcv="nev-syn"]').getAttribute('aria-checked') === 'false'), 'switched off from the table');
    ok(calls.at(-1)[0] === 'nev-syn' && calls.at(-1)[1].on === false && /Log Sources/.test(calls.at(-1)[1].reason), 'the switch sent, with a reason for the audit');
    ok(/switched off/.test(await rowText(p, 'nev-syn')) && /by adam\.syn/.test(await rowText(p, 'nev-syn')), 'the state says so, and by whom');
    ok(!(await p.evaluate(() => { const e = document.getElementById('zd-e'); return !!e && e.textContent === 'Log source'; })), 'the switch does not open the source detail');
    await p.click('tr[data-src="nev-syn"] td:nth-child(2)'); ok(await wait(p, () => { const e = document.getElementById('zd-e'); return !!e && e.textContent === 'Log source'; }), 'a click elsewhere on the row still opens the detail');
    await p.click('#zd .zd-back'); await wait(p, () => document.getElementById('zd').hidden || !document.getElementById('zd').offsetParent);
    await p.click('[data-rcv="nev-syn"]'); ok(await wait(p, () => document.querySelector('[data-rcv="nev-syn"]').getAttribute('aria-checked') === 'true'), 'switched on again');
    ok(calls.at(-1)[1].on === true, 'on sent');
    DENY = true; await p.click('[data-rcv="nev-syn"]'); ok(await wait(p, () => /Only an administrator can switch a source/.test(document.getElementById('sc').textContent)), 'refused: says why');
    ok(await p.$eval('[data-rcv="nev-syn"]', (b) => b.getAttribute('aria-checked')) === 'true', 'refused: still on');
    DENY = false;
    // an analyst: on / off shown, no switch
    WHO = { user: 'nora.syn', role: 'analyst' }; await p.goto(url); await wait(p, () => document.querySelectorAll('#srcs tr[data-src]').length === 2);
    ok(!(await p.$('#srcs [data-rcv]')) && /^off /.test((await rowText(p, 'fw-syn')) + ' '), 'an analyst: on / off shown, no switch');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
