// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// NDR page: not run yet says so; hosts by itemised risk and the detections (hostile text stays text); an analyst proposes a
// suppression (destination for a beacon, kind for volume); the proposer is not offered Approve, another person is; a viewer is
// told why it is closed. Stub SIEM; addresses SYNTHETIC.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node ndr.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
let ROLE = 'analyst', USER = 'ana.syn', RAN = false, SUP = [], AION = true; const duty = [], siemQ = [];
const RUN = { ran: true, at: '2026-11-25T11:00:00Z', suppressed: 0, errors: [],
  detections: [{ kind: 'beacon', host: '10.1.1.5', dst: '203.0.113.9:443', severity: 'high', why: '40 connections every ~300 s <img src=x onerror=alert(1)>' }, { kind: 'exfil', host: '10.1.1.7', dst: '', severity: 'medium', why: '900 MB out today, usual 21 MB' }],
  hosts: [{ host: '10.1.1.5', risk: 45, reasons: [{ kind: 'beacon', points: 35, why: 'regular' }, { kind: 'country', points: 10, why: 'first traffic' }] }, { host: '10.1.1.7', risk: 30, reasons: [{ kind: 'exfil', points: 30, why: 'volume' }] }] };
const posts = [];
(async () => {
  const srv = http.createServer((req, res) => {
    const u = req.url.split('?')[0]; const json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    const body = (fn) => { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const j = b ? JSON.parse(b) : null; posts.push([req.method, u, j]); fn(j); }); };
    if (u === '/dashboards/whoami.json') return json(200, { user: USER, role: ROLE });
    if (u === '/api/soc/ndr') return ROLE === 'viewer' ? json(403, { error: 'forbidden' }) : json(200, RAN ? RUN : { ran: false, detections: [], hosts: [], suppressed: 0, errors: [], note: 'NDR has not run yet' });
    if (u === '/api/soc/ndr/suppressions' && req.method === 'GET') return json(200, { suppressions: SUP });
    if (u === '/api/soc/ndr/suppressions') return body((b) => { const s = Object.assign({ id: 'SUP-0000' + (SUP.length + 1), status: 'proposed', proposed_by: USER }, b); SUP.unshift(s); json(200, s); });
    if (/\/decide$/.test(u)) return body((b) => { SUP[0].status = b.decision; json(200, SUP[0]); });
    if (u === '/api/soc/ndr/run') return body(() => { RAN = true; json(200, RUN); });
    // the AI Security Administrator (stubbed; its engine and adversarial tests are in the SIEM suite)
    if (u === '/api/soc/netops/siem-presence' && req.method === 'POST') return body((b) => { siemQ.push(b);
      json(200, { servers: b.servers.map((x) => Object.assign({ name: x.name, ip: x.ip }, x.ip === '10.1.1.5' ? { state: 'receiving', last_log: Date.now() - 120000, events_24h: 700 } : { state: 'none', why: 'no log from this server in 30 days <b>x</b>' })) }); });
    if (u === '/api/soc/netops/fortigate-admin') return json(200, { ai: AION ? { enabled: true } : { enabled: false, reason: 'AI switched off in config' } });
    if (u === '/api/soc/duty/items') { const q = new URL(req.url, 'http://x').searchParams; duty.push({ engineer: q.get('engineer'), role: ROLE }); return json(200, { total: 1, items: [{ id: 'DI-3', engineer: 'ndr', severity: 'high', title: '10.1.1.5 beaconing to 203.0.113.9 <img src=x onerror=alert(2)>', target: '10.1.1.5', status: 'open' }] }); }
    if (u === '/api/soc/netops/fortigate-admin/ask') return body(() => { SUP.unshift({ id: 'SUP-00009', host: '10.1.1.5', dst: '203.0.113.9:443', reason: 'the updater the asker named (synthetic)', status: 'proposed', proposed_by: 'ai:security-admin', requested_by: USER, expires: '2026-12-31' });
      json(200, { answer: 'Regular 300 s check-ins <img src=x onerror=alert(3)>', proposed: ['NAC-00011', 'SUP-00009'] }); });
    if (u.startsWith('/api/')) return json(404, { error: 'not in this test' });
    fs.readFile(path.join(DASH, u.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.endsWith('.js') ? 'application/javascript' : u.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const URL0 = 'http://127.0.0.1:' + srv.address().port + '/ndr.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(); const errs = []; let answers = [];
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1400, height: 900 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept(answers.length ? answers.shift() : '')); await p.goto(URL0); return p; };
  const toast = async (p) => { await p.waitForSelector('.toast', { timeout: 8000 }); const t = await p.$$eval('.toast', (x) => x.map((e) => e.textContent).join(' | ')); await p.$$eval('.toast', (x) => x.forEach((e) => e.remove())); return t; };
  let p = await open(); await p.waitForFunction(() => /has not run yet/.test(document.body.innerText)); ok(await p.$eval('#run', (b) => b.hidden), 'an analyst does not run it'); await p.close();
  RAN = true; p = await open(); await p.waitForSelector('[data-sup]');
  ok(!(await p.$('img[src="x"]')), 'hostile text stays text');
  ok(/\+35 Beaconing/.test(await p.textContent('#body')) && /10\.1\.1\.5/.test(await p.textContent('#body')), 'risk itemised');
  // SIEM: do the hosts at risk send their own logs - by IP; "no own logs" is neutral (the detection rests on the firewall traffic alone)
  await p.waitForFunction(() => /\d+ \/ \d+/.test((document.querySelector('#siemt .v') || {}).textContent || ''));
  ok(/own logs in SIEM/.test(await p.textContent('#body [data-host="10.1.1.5"]')) && /no own logs/.test(await p.textContent('#body [data-host="10.1.1.7"]')), 'each host at risk: its own logs in the SIEM, or none');
  ok(/1 \/ 2/.test(await p.textContent('#siemt')) && siemQ.length >= 1 && JSON.stringify(siemQ[0].servers) === JSON.stringify([{ name: '', ip: '10.1.1.5' }, { name: '', ip: '10.1.1.7' }]), 'asked by IP; the tile');
  ok(/firewall traffic alone/.test(await p.getAttribute('#body [data-host="10.1.1.7"] [data-siem] span', 'title')) && !(await p.$('[data-siem] b')), 'why on hover, escaped');
  answers = ['the vendor update check (synthetic)', '2027-01-31']; await p.click('[data-sup="0"]'); ok(/SUP-00001 proposed/.test(await toast(p)), 'proposed');
  const s1 = posts.find((x) => x[1] === '/api/soc/ndr/suppressions'); ok(s1 && s1[2].dst === '203.0.113.9:443' && !s1[2].kind && s1[2].expires === '2027-01-31', 'a beacon is suppressed by destination: ' + JSON.stringify(s1 && s1[2]));
  answers = ['nightly backup to the cloud (synthetic)', '']; await p.click('[data-sup="1"]'); await toast(p);
  const s2 = posts.filter((x) => x[1] === '/api/soc/ndr/suppressions').pop(); ok(s2 && s2[2].kind === 'exfil' && !s2[2].dst, 'volume is suppressed by kind');
  await p.waitForSelector('#body .act .pill'); ok(!(await p.$('[data-dec="approved"]')), 'the proposer is not offered Approve');
  await p.close();
  // the AI Security Administrator: an analyst reads its work but cannot ask
  p = await open(); await p.waitForSelector('[data-sup]'); await p.waitForFunction(() => /beaconing to 203/.test(document.getElementById('aiw').innerText));
  ok(await p.$eval('#aiask', (e) => e.hidden) && !(await p.$('[data-aidet]')) && duty.some((d) => d.engineer === 'ndr'), 'AI: an analyst reads the AI NDR Analyst\'s work, cannot ask'); await p.close();
  ROLE = 'operator'; USER = 'op.syn'; p = await open(); await p.waitForSelector('[data-aidet]'); await p.waitForFunction(() => /AI on/.test(document.getElementById('aistat').textContent));
  await p.click('[data-aidet="0"]'); ok(/about Beaconing on 10\.1\.1\.5 to 203\.0\.113\.9:443/.test(await p.textContent('#aiabout')), 'AI: Ask AI on a detection');
  await p.click('#aib'); await p.waitForFunction(() => /300 s check-ins/.test(document.getElementById('aians').innerText));
  const ask = posts.find((x) => x[1] === '/api/soc/netops/fortigate-admin/ask');
  ok(ask && ask[2].question === 'About Network Detection (NDR), the detection Beaconing on 10.1.1.5 to 203.0.113.9:443: Is this malicious, how sure are you, and what is the response?', 'AI: the question about that detection: ' + JSON.stringify(ask && ask[2]));
  ok(/NAC-00011, SUP-00009/.test(await p.textContent('#aians')) && (await p.$eval('#aians a', (a) => a.getAttribute('href'))) === 'fortigate-nac.html' && /Suppressions on this page/.test(await p.textContent('#aians')), 'AI: each proposal named with where it is approved');
  await p.waitForFunction(() => /SUP-00009/.test(document.getElementById('body').innerText)); ok(!(await p.$('[data-dec="approved"][data-id="SUP-00009"]')), 'AI: the person who asked for the suppression is not offered Approve');
  ok(!(await p.$('img[src="x"]')) && /<img/.test(await p.textContent('#aians')) && /<img/.test(await p.textContent('#aiw')), 'AI: answer and work stay text');
  await p.close(); SUP = SUP.filter((x) => x.id !== 'SUP-00009');
  AION = false; p = await open(); await p.waitForFunction(() => /AI off/.test(document.getElementById('aistat').textContent)); ok(await p.$eval('#aib', (b) => b.disabled), 'AI off: Ask disabled'); await p.close(); AION = true;
  USER = 'sec.syn'; ROLE = 'admin'; p = await open(); await p.waitForSelector('[data-dec="approved"]'); await p.click('[data-dec="approved"]'); ok(/approved/.test(await toast(p)), 'approved by another person');
  ok(!(await p.$eval('#run', (b) => b.hidden)), 'an operator / admin can run it'); await p.click('#run'); ok(/2 detection/.test(await toast(p)), 'run');
  await p.close();
  ROLE = 'viewer'; USER = 'vera.syn'; const nd = duty.length; p = await open(); await p.waitForFunction(() => /names hosts/.test(document.body.innerText)); ok(true, 'viewer told why');
  await p.waitForFunction(() => /visible to analysts and above/.test(document.getElementById('aiw').innerText)); ok(duty.length === nd && await p.$eval('#aiask', (e) => e.hidden), 'viewer: the AI\'s work (it names hosts) not even read, no questions'); await p.close();
  ok(!errs.length, 'errors: ' + errs.join(' | '));
  await browser.close(); srv.close();
  console.log(bad ? `${bad}/${n} FAILED` : `OK ${n}/${n} checks`); process.exit(bad ? 1 : 0);
})();
