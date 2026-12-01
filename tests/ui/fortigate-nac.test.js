// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// FortiGate NAC page: nothing detected says what to switch on; endpoints ranked with itemised reasons (hostile text stays text),
// search and minimum risk filter; an operator proposes authorise (owner + purpose) and quarantine; the proposer is not offered
// Approve, another person is; an approved quarantine is marked carried out. The AI Security Administrator: its status, the AI Network
// Access Engineer's open work, a question (operator) about one endpoint or all, the proposal named; the person who asked the AI for a
// decision is not offered Approve; an analyst cannot ask. Stub SIEM; MACs and people SYNTHETIC.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node fortigate-nac.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
const falconAsked = [];
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
let USER = 'op.syn', ROLE = 'operator', EMPTY = true, DEC = [], AION = true, SIEMUP = true; const siemQ = [];
const E = (mac, risk, reasons, o) => Object.assign({ mac, ip: '10.7.0.5', host: 'PC-' + mac.slice(-2), os: 'Windows', hw: 'Dell', user: '', site: 'Site 7', fortigate: 'FGT-S7', last_seen: '2026-11-25T11:00:00Z', risk, reasons, notes: [], authorised: false, quarantine: null }, o);
const VIEW = () => ({ connected: true, learning: false, sources: { fortigate: 2, switch_ports: 3, switches: 1 }, total: EMPTY ? 0 : 3, sites: [{ site: 'Site 7', endpoints: 3, risky: 1, exposure: 33 }], decisions: DEC,
  endpoints: EMPTY ? [] : [E('aa:00:00:00:00:01', 65, [{ points: 35, code: 'two-sites', why: 'at FGT-S7 and FGT-S8 within 30 min <img src=x onerror=alert(1)>' }, { points: 30, code: 'identity', why: 'reported as windows and then linux' }], { sw: { switch: 'SW-2F-SYN', port: 'GE1/0/4', vlan: '20', desc: 'PRINTER', shared: 1 }, quarantine_steps: { switch: 'SW-2F-SYN', port: 'GE1/0/4', vendor: 'H3C Comware', lines: ['system-view', 'interface GE1/0/4', 'port access vlan 999', 'quit', 'save'], note: 'moves the port to quarantine VLAN 999' } }), E('aa:00:00:00:00:02', 10, [{ points: 10, code: 'unauthorised', why: 'seen for 20 days' }]), E('aa:00:00:00:00:03', 0, [], { authorised: true, host: 'PRINTER', os: 'Printer firmware' })] });
const posts = [];
(async () => {
  const srv = http.createServer((req, res) => {
    const u = req.url.split('?')[0]; const json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    const body = (fn) => { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const j = b ? JSON.parse(b) : null; posts.push([req.method, u, j]); fn(j); }); };
    if (u === '/dashboards/whoami.json') return json(200, { user: USER, role: ROLE });
    if (u === '/api/soc/nac/endpoints') return json(200, VIEW());
    if (u === '/api/soc/nac/decisions') return body((b) => { const d = Object.assign({ id: 'NAC-0000' + (DEC.length + 1), status: 'proposed', proposed_by: USER }, b); DEC.unshift(d); json(200, d); });
    if (/\/decide$/.test(u)) return body((b) => { DEC[0].status = b.decision; json(200, DEC[0]); });
    if (/\/done$/.test(u)) return body(() => { DEC[0].status = 'done'; json(200, DEC[0]); });
    if (u === '/api/soc/netops/siem-presence' && req.method === 'POST') return body((b) => { siemQ.push(b); if (!SIEMUP) return json(502, { error: 'down' });
      json(200, { servers: b.servers.map((x) => Object.assign({ name: x.name, ip: x.ip }, x.name === 'PC-01' ? { state: 'receiving', last_log: Date.now() - 300000, events_24h: 120 } : x.name === 'PC-02' ? { state: 'silent', last_log: Date.now() - 3 * 86400000, why: 'no log for 72 h <b>x</b>' } : { state: 'none', why: 'no log from this server in 30 days' })) }); });
    if (u === '/api/soc/netops/fortigate-admin') return json(200, { ai: AION ? { enabled: true } : { enabled: false, reason: 'AI switched off in config' } });
    if (u === '/api/soc/duty/items') { const q = new URL(req.url, 'http://x').searchParams; posts.push(['GET', u, { engineer: q.get('engineer'), status: q.get('status') }]);
      return json(200, { total: 1, items: [{ id: 'DI-9', engineer: 'nac', severity: 'high', title: 'aa:00:00:00:00:01 at two sites at once <img src=x onerror=alert(3)>', target: 'aa:00:00:00:00:01', status: 'open' }] }); }
    if (u === '/api/soc/netops/fortigate-admin/ask') return body(() => { DEC.unshift({ id: 'NAC-00009', mac: 'aa:00:00:00:00:01', action: 'quarantine', reason: 'cloned MAC (synthetic)', status: 'proposed', proposed_by: 'ai:security-admin', requested_by: USER });
      json(200, { answer: 'aa:00:00:00:00:01 is at two sites within 30 minutes <img src=x onerror=alert(4)>', proposed: ['NAC-00009'] }); });
    if (u === '/api/itam/falcon/presence') { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const q = JSON.parse(b); falconAsked.push(q.machines); json(200, { connected: true, machines: q.machines.map((m) => (m.name === 'PC-01' ? { state: 'protected', why: 'online' } : { state: 'none', why: 'no sensor <b>x</b>' })) }); }); return; }
    if (u.startsWith('/api/')) return json(404, { error: 'not in this test' });
    fs.readFile(path.join(DASH, u.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.endsWith('.js') ? 'application/javascript' : u.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const URL0 = 'http://127.0.0.1:' + srv.address().port + '/fortigate-nac.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(); const errs = []; let answers = [];
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1400, height: 900 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept(answers.length ? answers.shift() : '')); await p.goto(URL0); return p; };
  const toast = async (p) => { await p.waitForSelector('.toast', { timeout: 8000 }); const t = await p.$$eval('.toast', (x) => x.map((e) => e.textContent).join(' | ')); await p.$$eval('.toast', (x) => x.forEach((e) => e.remove())); return t; };
  let p = await open(); await p.waitForFunction(() => /Device detection/.test(document.body.innerText)); ok(true, 'empty state says what to switch on'); await p.close();
  EMPTY = false; p = await open(); await p.waitForSelector('#body table');
  // the CrowdStrike Falcon sensor of each computer the FortiGates see; a printer is not asked
  await p.waitForFunction(() => document.querySelectorAll('#body [data-edr-n] .zedr').length === 2, null, { timeout: 10000 }).catch(() => { /* checked below */ });
  ok((await p.$$eval('#body thead th', (L) => L.map((x) => x.textContent))).join(',').includes('SIEM,Falcon'), 'a Falcon column after SIEM');
  ok(/● Falcon/.test(await p.$eval('#body [data-edr-n="PC-01"]', (e) => e.textContent).catch(() => '')) && /No Falcon sensor/.test(await p.$eval('#body [data-edr-n="PC-02"]', (e) => e.textContent).catch(() => '')), 'a protected PC, a PC without a sensor');
  ok(!(await p.$('[data-edr-n="PRINTER"]')) && falconAsked.flat().every((m) => m.name !== 'PRINTER') && !(await p.$('#body [data-edr-n] b')), 'a printer is not asked; why escaped');
  // SIEM: does each endpoint send logs - sending, stopped, or a neutral "no logs" (most endpoints are not expected to)
  await p.waitForFunction(() => /\d+ \/ \d+/.test((document.querySelector('#siemt .v') || {}).textContent || ''));
  const sc = await p.$$eval('#body tbody tr', (L) => L.map((r) => r.cells[0].querySelector('b').textContent + '|' + r.cells[1].innerText.replace(/\s+/g, ' ').trim()));
  ok(sc.some((x) => /^PC-01\|sending 5 min ago$/.test(x)) && sc.some((x) => /^PC-02\|stopped last 3 d ago$/.test(x)) && sc.some((x) => /^PRINTER\|no logs$/.test(x)), 'the SIEM column: sending, stopped, a neutral no logs: ' + JSON.stringify(sc));
  ok((await p.$$eval('#body thead th', (L) => L.map((t) => t.textContent))).slice(0, 2).join() === 'Endpoint,SIEM', 'the SIEM column after the endpoint');
  ok(/1 \/ 3/.test(await p.textContent('#siemt')) && /1 stopped or set up without logs/.test(await p.textContent('#siemt')), 'the tile');
  ok(siemQ.length === 1 && siemQ[0].servers.length === 3 && siemQ[0].servers[0].name === 'PC-01' && siemQ[0].servers[0].ip === '10.7.0.5', 'asked once, by host name and IP');
  ok(!(await p.$('[data-siem] b')) && /no log for 72 h <b>x<\/b>/.test(await p.getAttribute('[data-siem="aa:00:00:00:00:02"] .pill', 'title')), 'why on hover, escaped');
  await p.fill('#q', 'PC-0'); ok(/sending/.test(await p.textContent('#body tbody')) && await p.waitForFunction(() => /1 \/ 3/.test(document.getElementById('siemt').textContent)).then(() => true, () => false), 'a search redraw keeps the SIEM state, the tile too'); await p.fill('#q', '');
  await p.close(); SIEMUP = false; p = await open(); await p.waitForFunction(() => /\?/.test((document.querySelector('#siemt .v') || {}).textContent || ''));
  ok(!/sending|stopped|no logs/.test(await p.$$eval('#body tbody tr', (L) => L.map((r) => r.cells[1].textContent).join(' '))), 'the SIEM not answering: "?" - never "no logs"'); await p.close(); SIEMUP = true;
  p = await open(); await p.waitForSelector('#body table');
  ok(!(await p.$('img[src="x"]')), 'hostile text stays text');
  ok(/\+35 at FGT-S7 and FGT-S8/.test(await p.textContent('#body')), 'reasons itemised');
  ok(/SW-2F-SYN GE1\/0\/4/.test(await p.textContent('#body')) && /not on a read switch/.test(await p.textContent('#body')), 'switch port column');
  ok(/1 switch\(es\) · 2 seen by FortiGates/.test(await p.textContent('#kp')), 'sources said');
  ok(await p.$$eval('#body tbody tr', (r) => r[0].innerText.includes('aa:00:00:00:00:01')), 'riskiest first');
  await p.selectOption('#min', '30'); ok((await p.$$('#body tbody tr')).length === 1, 'minimum risk filter');
  await p.selectOption('#min', '0'); await p.fill('#q', 'PRINTER'); ok((await p.$$('#body tbody tr')).length === 1, 'search');
  await p.fill('#q', '');
  answers = ['Site 7 office', 'the reception PC (synthetic)']; await p.click('[data-auth="aa:00:00:00:00:02"]'); ok(/NAC-00001 proposed/.test(await toast(p)), 'authorise proposed');
  const a1 = posts.find((x) => x[2] && x[2].action === 'authorise'); ok(a1 && a1[2].owner === 'Site 7 office' && a1[2].mac === 'aa:00:00:00:00:02', 'authorise body');
  answers = ['cloned MAC at two sites (synthetic)']; await p.click('[data-quar="aa:00:00:00:00:01"]'); await toast(p);
  ok(posts.some((x) => x[2] && x[2].action === 'quarantine' && x[2].mac === 'aa:00:00:00:00:01'), 'quarantine proposed');
  await p.waitForFunction(() => /NAC-00002/.test(document.body.innerText), null, { timeout: 8000 }).catch(async () => console.log('BODY', (await p.textContent('#body')).slice(-600))); ok(!(await p.$('[data-dec="approved"]')), 'the proposer is not offered Approve');
  await p.close();
  // the AI Security Administrator
  p = await open(); await p.waitForSelector('#body table'); await p.waitForFunction(() => /two sites at once/.test(document.getElementById('aiw').innerText));
  ok(/AI on/.test(await p.textContent('#aistat')) && posts.some((x) => x[1] === '/api/soc/duty/items' && x[2].engineer === 'nac' && x[2].status === 'open') && /ai-team\.html#engineer=AI%20Network%20Access%20Engineer/.test(await p.$eval('#aiw a', (a) => a.getAttribute('href'))), 'AI: status and the AI Network Access Engineer\'s open work');
  await p.click('[data-aimac="aa:00:00:00:00:01"]'); ok(/about aa:00:00:00:00:01/.test(await p.textContent('#aiabout')) && /should it be authorised or quarantined/.test(await p.inputValue('#aiq')), 'AI: Ask AI on an endpoint');
  await p.click('#aib'); await p.waitForFunction(() => /two sites within 30 minutes/.test(document.getElementById('aians').innerText));
  const ask = posts.find((x) => x[1] === '/api/soc/netops/fortigate-admin/ask');
  ok(ask && ask[2].question === 'About Network Access Control, the endpoint aa:00:00:00:00:01: Why is this device risky, and should it be authorised or quarantined?', 'AI: the question about that endpoint: ' + JSON.stringify(ask && ask[2]));
  ok(/NAC-00009/.test(await p.textContent('#aians')) && /different person approves/.test(await p.textContent('#aians')), 'AI: the proposal named');
  await p.waitForFunction(() => /NAC-00009/.test(document.getElementById('body').innerText)); ok(!(await p.$('[data-dec="approved"][data-id="NAC-00009"]')), 'AI: the person who asked for it is not offered Approve');
  ok(!(await p.$('img[src="x"]')) && /<img/.test(await p.textContent('#aians')) && /<img/.test(await p.textContent('#aiw')), 'AI: answer and work stay text');
  await p.click('[data-aiq="Is any MAC address cloned or used at two sites at once?"]'); ok((await p.textContent('#aiabout')) === '', 'AI: a suggested question is about all endpoints');
  await p.close();
  ROLE = 'analyst'; USER = 'an.syn'; p = await open(); await p.waitForSelector('#body table'); ok(await p.$eval('#aiask', (e) => e.hidden) && !(await p.$eval('#aiview', (e) => e.hidden)) && !(await p.$('[data-aimac]')), 'AI: an analyst reads its work, cannot ask'); await p.close();
  ROLE = 'operator'; USER = 'op.syn'; AION = false; p = await open(); await p.waitForFunction(() => /AI off/.test(document.getElementById('aistat').textContent)); ok(await p.$eval('#aib', (b) => b.disabled), 'AI off: Ask disabled'); await p.close(); AION = true;
  DEC = DEC.filter((d) => d.id !== 'NAC-00009');
  USER = 'sec.syn'; ROLE = 'admin'; p = await open(); await p.waitForSelector('[data-dec="approved"]'); await p.click('[data-dec="approved"]'); ok(/approved/.test(await toast(p)), 'another person approves');
  await p.waitForSelector('[data-done]'); ok(/port access vlan 999/.test(await p.textContent('#body')) && /H3C Comware/.test(await p.textContent('#body')), 'the exact switch commands are shown for the approved quarantine');
  answers = ['MAC added to the quarantine group in FortiManager (synthetic)']; await p.click('[data-done]'); ok(/done/.test(await toast(p)), 'carried out');
  await p.close();
  ok(!errs.length, 'errors: ' + errs.join(' | '));
  await browser.close(); srv.close();
  console.log(bad ? `${bad}/${n} FAILED` : `OK ${n}/${n} checks`); process.exit(bad ? 1 : 0);
})();
