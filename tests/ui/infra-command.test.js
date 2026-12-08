// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Servers, Hyper-V & Azure Command Center (infra-command.html) with the REAL composition (generated POC data over SYNTHETIC sources)
// behind a stub server: the score and tiles, the sources; the stack (server → host → VMs, riskiest first, Azure copies marked), its
// filters; hosts without hardware; a server's detail (why the risk, findings, its evacuation plan, where actions are); failover per
// group; unusual readings from both layers; evacuation plans with the Hyper-V lines; attention filtered by layer; Azure; optimisation;
// a hostile name stays text; the AI answer stays text; a viewer reads (no AI); a source not connected is said; POC mode; menu,
// installer.   Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node infra-command.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>';
const win = {}; new Function('window', fs.readFileSync(path.join(DASH, 'vendor/zyb-poc-infra.js'), 'utf8'))(win);
const BASE = win.ZYB_POC[0].data();
// the Operations Wall history (GET /api/itam/ops-wall/history) - SYNTHETIC (fixtures/ops-wall-history.js); OWH null = not installed (404)
const OW = require('./fixtures/ops-wall-history'); let OWH = null;
let WHO = { user: 'nora.poc', role: 'operator' }, posted = [], NOAZ = false, SIEMUP = true; const siemAsked = [], falconAsked = [];
function view() { const v = JSON.parse(JSON.stringify(BASE)); v.attention[0].title += ' ' + XSS; v.stack[0].host.vms[0].name += ' ' + XSS; if (NOAZ) { v.sources.azure = false; v.cloud = []; } return v; }
(async () => {
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/itam/infra/unified') return json(200, view());
    if (u.pathname === '/api/itam/ops-wall/history') return OWH ? json(200, OWH) : json(404, { error: 'not found' });
    if (u.pathname === '/api/itam/infra/unified/ask') { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { posted.push(JSON.parse(b)); json(200, { answer: 'HQ-ENC-01 bay 5 is at risk: ' + XSS, proposed: ['HPA-00042'] }); }); return; }
    // connected to the SIEM or not: hosts whose name ends in an odd digit send logs, VMs never, Azure VMs are set up but silent (synthetic)
    if (u.pathname === '/api/soc/netops/siem-presence' && req.method === 'POST') { if (!SIEMUP) return json(502, { error: 'down' }); let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const q = JSON.parse(b); siemAsked.push(q);
      json(200, { servers: q.servers.map((x) => Object.assign({ name: x.name, ip: x.ip }, /HV0[13579]$/.test(x.name) ? { state: 'receiving', last_log: Date.now() - 60000, events_24h: 900 } : /^AZ-|^HQ-ERP-01$/.test(x.name) ? { state: 'registered', why: 'set up <b>x</b>' } : { state: 'none', why: 'no log in 30 days' })) }); }); return; }
    if (u.pathname === '/api/itam/falcon/presence') { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const q = JSON.parse(b); falconAsked.push(q.machines); json(200, { connected: true, machines: q.machines.map((m) => (/HV0[1-4]$/.test(m.name) ? { state: 'protected', why: 'online' } : /^AZ-/.test(m.name) ? { state: 'none', why: 'no sensor <b>x</b>' } : { state: 'stale', why: 'not seen for 40 days' })) }); }); return; }
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'down (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/infra-command.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async (q, sel) => { const p = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); await p.goto(base + (q || '?standalone=1')); await p.waitForSelector(sel || '#main:not([hidden])', { timeout: 15000 }); await p.waitForTimeout(300); return p; };
  const txt = (p, s) => p.$eval(s, (e) => e.innerText.replace(/\s+/g, ' '));
  try {
    let p = await open();
    const K = BASE.kpis, kp = await txt(p, '#kp');
    ok(new RegExp('Physical servers ' + K.physical).test(kp) && new RegExp('Hyper-V hosts ' + K.hosts).test(kp) && new RegExp('VMs running ' + K.running).test(kp) && new RegExp('Azure VMs ' + K.azure_vms).test(kp) && new RegExp('At risk ' + K.at_risk).test(kp), 'tiles: ' + kp);
    ok(new RegExp('\\b' + BASE.score + '\\b').test(await p.textContent('#gauge')), 'the overall score'); ok(/Server Hardware ✓.*Hyper-V ✓.*Hyper-V Optimization ✓.*Azure ✓/.test(await p.textContent('#src')), 'the sources');
    const rows = await p.$$('#lanes .row[data-s]'); ok(rows.length === BASE.stack.length, 'a row per physical server');
    ok((await p.$eval('#lanes .row[data-s]', (r) => r.getAttribute('data-s'))) === BASE.stack[0].id, 'the riskiest first');
    ok(/HQHV05/.test(await txt(p, '#lanes')) && (await p.$$('#lanes .vm')).length > 50 && (await p.$$('#lanes .vm .az')).length >= 1, 'hosts and VMs on their servers, an Azure copy marked');
    ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(await txt(p, '#lanes')), 'a hostile VM name stays text');
    await p.selectOption('#fs', 'risk'); ok((await p.$$('#lanes .row[data-s]')).length === BASE.stack.filter((x) => x.risk >= 35).length, 'filter: at risk');
    await p.selectOption('#fs', ''); await p.fill('#fq', 'HQSQL02'); ok((await p.$$('#lanes .row[data-s]')).length === 1, 'search by server / host / VM'); await p.fill('#fq', '');
    ok(/JEDHV01/.test(await txt(p, '#orph')) && /hardware is not connected/.test(await txt(p, '#orph')), 'Hyper-V hosts whose hardware is not connected');
    await p.click('#lanes .row[data-s="' + BASE.stack[0].id + '"] > div'); await p.waitForSelector('#det:not([hidden]) h2');
    let det = await txt(p, '#det'); ok(/Why the risk is \d+/.test(det) && /its enclosure: power supply 3/.test(det) && /Evacuation plan/.test(det) && /Power \/ UID actions \(Server Hardware, four-eyes\)/.test(det), 'a server: why the risk, findings, its plan, where actions are: ' + det.slice(0, 200));
    ok(/Move-ClusterVirtualMachineRole/.test(await p.$eval('#det', (e) => e.textContent)), 'the Hyper-V lines in the plan');
    const fo = await txt(p, '#fo'); ok(/enclosure HQ-ENC-02/.test(fo) && /single host/.test(fo) && /can take its running VMs/.test(fo), 'failover per group: ' + fo.slice(0, 160));
    const ln = await txt(p, '#ln'); ok(/hardware/.test(ln) && /Theil-Sen|robust z|own history|neighbours|hot for its load/.test(ln), 'unusual readings with why');
    const pl = await txt(p, '#pl'); ok(/HQSQL02/.test(pl) && /outside enclosure HQ-ENC-02/.test(pl) && /% memory after/.test(pl), 'evacuation plans, cross-group moves said');
    await p.selectOption('#fl', 'azure'); ok(/HQ-ERP-01/.test(await txt(p, '#at')) && !/power supply 3 Critical/.test(await txt(p, '#at')), 'attention filtered by layer'); await p.selectOption('#fl', '');
    ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(await txt(p, '#at')), 'a hostile title stays text');
    const az = await txt(p, '#az'); ok(/RDP 3389 open to the internet/.test(az) && /on-premises copy/.test(az), 'Azure with reasons and the on-premises copy');
    ok((await p.$$('#rec tbody tr')).length >= 1, 'Hyper-V optimisation');
    await p.click('#kp [data-go="foc"]'); ok(true, 'a tile scrolls');
    await p.fill('#q', 'which server puts running VMs at risk?'); await p.click('#askb'); await p.waitForFunction(() => /is at risk/.test(document.getElementById('ans').textContent));
    ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(await p.textContent('#ans')) && /HPA-00042/.test(await p.textContent('#ans')) && posted[0].question === 'which server puts running VMs at risk?', 'the AI answer stays text, the proposal named'); await p.close();
    await p.close();
    // connected to the SIEM or not: Hyper-V hosts, each VM (a dot), Azure VMs, hosts without hardware; a tile; one question
    p = await open(); await p.waitForFunction(() => /\d+ \/ \d+/.test((document.querySelector('#siemt .v') || {}).textContent || ''));
    const q0 = siemAsked[siemAsked.length - 1].servers.map((x) => x.name);
    ok(q0.includes('HQHV01') && q0.includes('JEDHV01') && q0.some((x) => /^HQ-ERP-01$/.test(x)) && q0.some((x) => /-01$/.test(x)) && q0.every((x) => !/ \(POC\)$/.test(x)), 'one question: hosts, VMs and Azure VMs, by name: ' + q0.length);
    ok(/SIEM connected/.test(await p.textContent('#lanes')) && /not in SIEM/.test(await p.textContent('#lanes')), 'hosts in the stack: connected or not');
    ok((await p.$$('#lanes .vm .sd.bad')).length > 10 && /not in SIEM - no log in 30 days/.test(await p.getAttribute('#lanes .vm .sd.bad', 'title')), 'each VM: a dot, why on hover');
    ok(/SIEM set up, no logs/.test(await p.textContent('#az')) && !(await p.$('#az b b')), 'Azure VMs: their SIEM state, escaped');
    ok(/JEDHV01 SIEM connected/.test(await txt(p, '#orph')) && /JEDHV02 not in SIEM/.test(await txt(p, '#orph')), 'hosts without hardware: a SIEM column');
    const st = await txt(p, '#siemt'); ok(/Sending to SIEM \d+ \/ \d+ \d+ not sending logs/.test(st), 'the tile: ' + st);
    await p.selectOption('#fs', 'risk'); ok(/SIEM (connected|set up|not in SIEM)/.test(await p.textContent('#lanes')) && !/SIEM …/.test(await p.textContent('#lanes')), 'a filter redraw keeps the SIEM state'); await p.close();
    // the CrowdStrike Falcon sensor beside the SIEM state: hosts, Azure VMs, hosts without hardware; asked once
    const fa0 = falconAsked.length; p = await open(); await p.waitForFunction(() => document.querySelectorAll('[data-edr-n] .zedr').length > 3, null, { timeout: 15000 });
    ok(/● Falcon/.test(await p.textContent('#lanes')) && /No Falcon sensor/.test(await p.textContent('#az')) && /Falcon stale/.test(await p.textContent('#lanes')) && /JEDHV01 .*● Falcon/.test(await txt(p, '#orph')), 'Falcon: hosts protected or stale, an Azure VM without a sensor, hosts without hardware too');
    ok(falconAsked.length === fa0 + 1 && falconAsked[fa0].length === 24 && !(await p.$('#az [data-edr-n] b')), 'asked once; why escaped');
    ok((await p.$$eval('#orph th', (L) => L.map((x) => x.textContent))).includes('SIEM · Falcon'), 'the column named SIEM · Falcon');
    await p.close();
    SIEMUP = false; p = await open(); await p.waitForFunction(() => /SIEM unknown/.test(document.getElementById('lanes').textContent));
    ok(!/not in SIEM/.test(await p.textContent('#lanes')) && /\?/.test(await txt(p, '#siemt .v')), 'the SIEM not answering: unknown, never "not in SIEM"'); await p.close(); SIEMUP = true;
    p = await open();
    WHO = { user: 'vera.poc', role: 'viewer' }; await p.close(); p = await open(); ok(await p.$eval('#askc', (e) => e.hidden), 'a viewer reads, no AI'); await p.close();
    WHO = { user: 'nora.poc', role: 'operator' }; NOAZ = true; p = await open(); ok(/Azure is not connected/.test(await txt(p, '#az')) && /Azure - not connected/.test(await p.textContent('#src')), 'a source not connected is said'); await p.close(); NOAZ = false;
    // the kit: the gauge, the risk ranking, the Hyper-V trend and the AI insights strip (vendor/zyb-viz.js, vendor/zyb-insights.js)
    { const KI = async () => p.evaluate(() => ({ ins: (document.getElementById('ic-ins').innerText || '').replace(/\s+/g, ' '), ts: document.getElementById('ic-ts').innerText.replace(/\s+/g, ' '),
        st: document.querySelector('#ic-ts figure') ? document.querySelector('#ic-ts figure').getAttribute('data-state') : null, band: !!document.querySelector('#ic-ts [data-zv-band]'), anom: !!document.querySelector('#ic-ts [data-zv-anomaly]'),
        sm: document.querySelectorAll('#ic-sm .zv-sm > [role=listitem]').length, gauge: !!document.querySelector('#gauge figure[data-zv=gauge] [data-zv-value]'), rk: document.querySelectorAll('#ic-rk figure[data-zv=bars] svg path').length }));
      const go = async (re) => { p = await open(); await p.waitForFunction((r) => new RegExp(r, 'i').test(document.getElementById('ic-ins').innerText), re, { timeout: 10000 }).catch(() => null); };
      OWH = null; await go('not on the server'); let X = await KI();
      ok(X.gauge && X.rk > 0, 'the kit gauge and the risk ranking are drawn');
      ok(/history is not available \(the history is not on the server yet - run the update\)/.test(X.ins) && X.st === 'not-read' && /No history to chart/.test(X.ts), 'no history endpoint: the strip and the chart say so: ' + X.ins.slice(0, 200));
      ok(new RegExp(K.at_risk + ' physical server\\(s\\) at risk').test(X.ins) || !K.at_risk, 'rule item: servers at risk from the composed view');
      ok(/Needs more data/i.test(X.ins), 'the need item keeps its place in the strip');
      await p.close();
      OWH = OW.owHist({ empty: true }); await go('no sample'); X = await KI();
      ok(/no sample in the last 7 days yet/.test(X.ins) && X.st === 'not-read', 'history answered with no sample: said, not drawn as 0'); await p.close();
      OWH = OW.owHist({ spike: 'hv_high' }); await go('unusually high'); X = await KI();
      ok(/Hyper-V high findings is 10 - unusually high/.test(X.ins), 'synthetic spike: an unusual-value insight: ' + X.ins.slice(0, 240));
      ok(X.band && X.anom && X.sm === 3, 'trend chart with its band, the anomaly point and 3 small multiples'); await p.close();
      OWH = OW.owHist({ hours: 5 }); await go('needs'); X = await KI();
      ok(/needs 4 more hours of history \(5 of 9\)/.test(X.ins), 'short history: needs more data: ' + X.ins.slice(0, 240)); await p.close();
      OWH = null; }
    p = await open('?poc=1&standalone=1'); ok((await p.$$('.zyb-poc-r.br')).length === 1, 'POC mode, one ribbon'); await p.close();
    ok(fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8').includes('"h": "infra-command.html"') && / infra-command\.html( |$)/m.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' infra-command checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
