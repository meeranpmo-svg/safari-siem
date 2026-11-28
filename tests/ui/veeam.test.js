// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Veeam Backup & Replication (veeam.html) with the REAL analysis (backend/itam engine/veeam-manager.js analyse) over SYNTHETIC Veeam data
// behind a stub server: the score, tiles, the 3-2-1-1-0 scorecard, the charts, findings with their fix, the jobs (filter, search),
// repositories with fill dates and immutability; an operator proposes a job action (with a reason), an administrator approves it;
// the AI answer is text only; the action login form is for administrators and never shows a password; a viewer has no action
// controls; a hostile job name stays text; nothing read yet says where to register Veeam; POC mode with one ribbon; menu and installer.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node veeam.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), V = require(path.resolve(__dirname, '../../backend/itam/engine/veeam-manager'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const NOW = Date.now(), H = 36e5, t = (h) => new Date(NOW - h * H).toISOString(), XSS = '<img src=x onerror=window.PWN=1>';
const JA = 'aaaaaaaa-0000-0000-0000-000000000001', JB = 'aaaaaaaa-0000-0000-0000-000000000002';
const SNAP = { id: 'vbr1', platform: { id: 'vbr1', label: 'VBR-SYN' }, at: t(0.2), jobs: [{ id: JA, name: 'ERP-SYN nightly', type: 'Backup' }, { id: JB, name: XSS, type: 'Backup' }],
  states: [{ id: JA, status: 'inactive', lastResult: 'Failed', lastRun: t(8), lastResultMessage: 'snapshot failed (synthetic)', repositoryName: 'REPO-SYN' }, { id: JB, status: 'inactive', lastResult: 'Success', lastRun: t(5) }],
  repos: [{ id: 'r1', name: 'REPO-SYN', type: 'WinLocal' }], repoStates: [{ id: 'r1', capacityGB: 1000, freeGB: 50, usedSpaceGB: 950 }], sessions: [{ id: 's', jobId: JA, creationTime: t(9), endTime: t(8), result: { result: 'Failed' } }], malware: [] };
let VIEW, posted = [], WHO = { user: 'nora.syn', role: 'operator' };
function view() { const v = V.analyse({ snaps: VIEW === 'empty' ? [] : [SNAP], now: NOW }); v.platforms = VIEW === 'empty' ? [] : [{ id: 'vbr1', label: 'VBR-SYN', action_login: false }]; v.action_names = V.ACTIONS; v.ai = { enabled: true };
  v.actions = posted.filter((p) => p.url === '/api/itam/veeam/actions').map((p, i) => ({ id: 'VBA-0000' + (i + 1), platform: 'vbr1', job_id: p.body.job_id, job: 'ERP-SYN nightly', action: p.body.action, reason: p.body.reason, status: 'proposed', proposed_by: 'nora.syn' })); return v; }
(async () => {
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname === '/api/itam/veeam' && req.method === 'GET') return json(200, view());
    if (u.pathname.startsWith('/api/itam/veeam')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const body = b ? JSON.parse(b) : {}; posted.push({ url: u.pathname, method: req.method, body });
      if (u.pathname === '/api/itam/veeam/ask') return json(200, { answer: 'ERP-SYN nightly failed: ' + XSS, proposed: [] }); return json(200, { ok: true }); }); return; }
    if (u.pathname.startsWith('/api/')) return json(500, { error: 'down (synthetic)' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/veeam.html';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async (q) => { const p = await browser.newPage({ viewport: { width: 1440, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept(/reject/i.test(d.message()) ? 'not now (synthetic)' : 'the snapshot space was freed (synthetic)')); await p.goto(base + (q || '?standalone=1')); await p.waitForSelector('#main:not([hidden])', { timeout: 15000 }); await p.waitForTimeout(300); return p; };
  try {
    let p = await open();
    const kp = (await p.$eval('#kp', (x) => x.innerText)).replace(/\s+/g, ' ');
    ok(/Jobs 2/.test(kp) && /Failed 1/.test(kp) && /50 GB|0 TB free/.test(kp + ' ' + (await p.textContent('#repos'))), 'tiles: ' + kp.slice(0, 160));
    ok(/backup health/.test(await p.textContent('#gauge')) && /✗ An immutable copy/.test(await p.textContent('#rule')), 'score and 3-2-1-1-0 scorecard');
    ok((await p.$$('canvas')).length === 2, 'two charts');
    const fd = await p.textContent('#find'); ok(/ERP-SYN nightly: the last run failed/.test(fd) && /retry the job/.test(fd) && /only 5% free/.test(fd), 'findings with how to fix');
    await p.selectOption('#jf', 'failed'); ok((await p.$$('#jobs tbody tr')).length === 1, 'filter failed jobs');
    await p.selectOption('#jf', ''); await p.fill('#jq', 'erp'); ok((await p.$$('#jobs tbody tr')).length === 1, 'search'); await p.fill('#jq', ''); await p.dispatchEvent('#jq', 'input');
    await p.selectOption('#jobs select[data-job="' + JA + '"]', 'retry'); await p.waitForTimeout(500);
    const pr = posted.find((x) => x.url === '/api/itam/veeam/actions'); ok(pr && pr.body.action === 'retry' && pr.body.job_id === JA && pr.body.platform === 'vbr1' && /freed/.test(pr.body.reason), 'an operator proposes a job action with a reason');
    ok(!(await p.$('#acts [data-dec]')), 'an operator does not get Approve');
    await p.fill('#q', 'Which jobs failed?'); await p.click('#askb'); await p.waitForFunction(() => /ERP-SYN nightly failed/.test(document.getElementById('ans').textContent));
    ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(await p.textContent('#ans')), 'the AI answer and a hostile job name stay text');
    ok(await p.$eval('#setc', (e) => e.hidden), 'the action login is for administrators'); await p.close();
    WHO = { user: 'syed.syn', role: 'admin' }; p = await open();
    await p.click('#acts [data-dec="approved"]'); await p.waitForTimeout(400); ok(posted.some((x) => /\/decide$/.test(x.url) && x.body.decision === 'approved'), 'an administrator approves');
    ok(!(await p.$eval('#setc', (e) => e.hidden)) && (await p.$eval('#set input[type="password"]', (e) => e.value)) === '', 'the action login form, no password shown');
    await p.fill('#set [data-u="vbr1"]', 'veeam-operator'); await p.fill('#set [data-p="vbr1"]', 'Synthetic-9'); await p.click('#set [data-save="vbr1"]'); await p.waitForTimeout(300);
    ok(posted.some((x) => /action-login$/.test(x.url) && x.method === 'PUT' && x.body.username === 'veeam-operator'), 'the action login is saved'); await p.close();
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open(); ok(!(await p.$('#jobs select[data-job]')) && await p.$eval('#sync', (e) => e.hidden), 'a viewer has no action controls'); await p.close();
    VIEW = 'empty'; p = await open(); ok(/register it on the Backup page/.test(await p.textContent('#ins')), 'nothing read yet: where to register Veeam'); await p.close(); VIEW = null;
    p = await open('?poc=1&standalone=1'); ok((await p.$$('.zyb-poc-r.br')).length === 1 && /POC/.test(await p.textContent('#jobs')), 'POC: illustrative jobs, one ribbon'); await p.close();
    ok(fs.readFileSync(path.join(DASH, 'vendor/zyb-nav.js'), 'utf8').includes('"h": "veeam.html"') && / veeam\.html( |$)/m.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' veeam checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
