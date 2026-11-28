// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Agents & Downloads → "Install on many Windows computers" (agents.html) with the packages really built (ui/build-agents.py) and a stubbed
// /api/itam/agents/rollout, SYNTHETIC computers: the counts; the list of computers needing an agent with filters and search; picking
// by checkbox, "select all shown" and pasted names; an administrator creates ONE deployment key for exactly those computers; the
// push script (Invoke-Command with the admin's own rights), the Group Policy start-up script (downloadable, skips other computers) and
// the one-computer command each download the agent from this portal, check the SHA-256 the manifest gives before running it, and hold
// the key; the progress ticks off a computer once its agent connects; an operator sees the list but cannot create a key; a viewer
// does not see the section; hostile text stays text.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node agents-rollout.test.js
const http = require('http'), fs = require('fs'), os = require('os'), path = require('path');
const { execFileSync } = require('child_process');
const ROOT = path.resolve(__dirname, '../..'), DASH = path.join(ROOT, 'ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.PWN=1>';
const STAGE = fs.mkdtempSync(path.join(os.tmpdir(), 'agents-ro-')); execFileSync('python3', [path.join(DASH, 'build-agents.py'), STAGE, ROOT]);
const SHA = JSON.parse(fs.readFileSync(path.join(STAGE, 'agents/manifest.json'), 'utf8')).items.find((i) => i.file === 'sentra-asset-agent.ps1').sha256;
let WHO = { user: 'admin.syn', role: 'admin' }, KEYED = false; const POSTS = [];
const C = (host, type, state, site, os) => ({ id: 'a-' + host, name: host, host, type, os: os || 'Windows Server 2022', site, ip: '10.9.0.' + host.length, state, agent_last_seen: null, os_unknown: !os && os !== undefined });
function view() { return { kpis: { windows: 5, connected: KEYED ? 2 : 1, silent: 1, none: KEYED ? 2 : 3, servers: 3 }, sites: ['HQ (synthetic)', XSS],
  computers: [C('HQ-FS-01', 'server', 'none', 'HQ (synthetic)'), C('HQ-SQL-01', 'vm', KEYED ? 'connected' : 'none', 'HQ (synthetic)'), C('JED-PC-004', 'workstation', 'none', XSS, 'Windows 11'), C('HQ-DC-01', 'server', 'silent', 'HQ (synthetic)'), C('HQ-PC-001', 'workstation', 'connected', 'HQ (synthetic)', 'Windows 11')],
  deployments: KEYED ? [{ token_prefix: 'dep10000', hosts: 2, enrolled: 1, created_by: 'admin.syn', expires_at: '2026-12-01T10:00:00Z', used_at: null, expired: false }] : [] }; }
(async () => {
  const srv = http.createServer((q, r) => { const u = decodeURIComponent(q.url.split('?')[0]), j = (c, o) => { r.writeHead(c, { 'Content-Type': 'application/json' }); r.end(JSON.stringify(o)); };
    if (u.endsWith('whoami.json')) return j(200, WHO);
    if (u === '/api/itam/agents/rollout') return j(200, view());
    if (u === '/api/itam/agents/rollout/key') { let b = ''; q.on('data', (d) => { b += d; }); q.on('end', () => { const x = JSON.parse(b); POSTS.push(x); KEYED = true; j(200, { token: 'dep10000synthetickey0001', expires_at: '2026-12-01T10:00:00Z', hosts: x.hosts, kind: 'deployment' }); }); return; }
    if (u.startsWith('/api/')) return j(404, { error: 'not in this test' });
    const rel = u.replace(/^\/dashboards\//, '/'), f = rel.startsWith('/agents/') ? path.join(STAGE, rel) : path.join(DASH, rel);
    fs.readFile(f, (e, d) => { if (e) { r.writeHead(404); return r.end(); } r.writeHead(200, { 'Content-Type': f.endsWith('.js') ? 'application/javascript' : f.endsWith('.json') ? 'application/json' : f.endsWith('.css') ? 'text/css' : 'text/html' }); r.end(d); }); });
  await new Promise((res) => srv.listen(0, '127.0.0.1', res));
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/agents.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1400, height: 1000 }, acceptDownloads: true }); p.on('pageerror', (x) => errs.push(x.message)); await p.goto(url); await p.waitForTimeout(800); return p; };
  try {
    let p = await open(); await p.waitForSelector('#ro .k');
    ok(/No agent yet\s*3/.test(await p.$eval('#ro .k', (e) => e.innerText)), 'counts');
    ok((await p.$$('#ro input[data-h]')).length === 4, 'by default the computers needing an agent (none or silent)');
    await p.selectOption('#ro-st', 'connected'); ok((await p.$$('#ro input[data-h]')).length === 1, 'filter: connected'); await p.selectOption('#ro-st', 'todo');
    await p.selectOption('#ro-ty', 'servers'); ok((await p.$$('#ro input[data-h]')).length === 3, 'filter: servers'); await p.selectOption('#ro-ty', '');
    await p.fill('#ro-q', 'jed'); ok((await p.$$('#ro input[data-h]')).length === 1, 'search'); await p.fill('#ro-q', '');
    ok(!(await p.evaluate(() => window.PWN)) && /<img/.test(await p.textContent('#ro')), 'hostile text stays text');
    ok(await p.$eval('#ro-go', (b) => b.disabled), 'nothing picked: no key');
    await p.check('#ro input[data-h="HQ-FS-01"]'); ok(/1 selected/.test(await p.textContent('#ro-n')) && !(await p.$eval('#ro-go', (b) => b.disabled)), 'pick by checkbox');
    await p.click('#ro details summary'); await p.fill('#ro-paste', 'hq-sql-01.corp.syn, bad_name!\nHQ-FS-01'); await p.click('#ro-add');
    ok(/2 selected/.test(await p.textContent('#ro-n')), 'pasted names: short, upper case, invalid ones dropped, no duplicates');
    await p.selectOption('#ro-h', '168'); await p.click('#ro-go'); await p.waitForSelector('#ro-script');
    ok(POSTS[0] && POSTS[0].hosts.sort().join() === 'HQ-FS-01,HQ-SQL-01' && POSTS[0].hours === 168, 'one key for exactly the computers picked');
    const push = await p.textContent('#ro-script');
    ok(/Invoke-Command -ComputerName \$Computers/.test(push) && /\$Computers = @\('HQ-FS-01', 'HQ-SQL-01'\)|\$Computers = @\('HQ-SQL-01', 'HQ-FS-01'\)/.test(push), 'push: Invoke-Command to exactly those computers');
    ok(push.includes("'" + SHA.toUpperCase() + "'") && /Get-FileHash \$f -Algorithm SHA256\)\.Hash -ne \$Sha\) \{ Remove-Item/.test(push) && /\/agent\/packages\/sentra-asset-agent\.ps1/.test(push) && push.indexOf('Get-FileHash') < push.indexOf('-Install'), 'push: the fingerprint is checked before anything runs');
    ok(push.includes("'dep10000synthetickey0001'") && /-TokenFile \$k/.test(push) && /Remove-Item \$k/.test(push) && !/-EnrolToken/.test(push), 'the key travels in a file that is removed, never on a command line');
    ok(!/password/i.test(push), 'no Windows password anywhere');
    ok(/Progress\s*1 of 2 connected/.test(await p.textContent('#ro-out')) && (await p.$$('#ro-out .prog .done')).length === 1, 'progress: the connected computer ticked off');
    await p.click('[data-way="gpo"]'); const gpo = await p.textContent('#ro-script');
    ok(/-notin @\(/.test(gpo) && /Startup/.test(gpo) && gpo.includes(SHA.toUpperCase()) && /already installed/.test(gpo), 'Group Policy: skips other and installed computers');
    const [dl] = await Promise.all([p.waitForEvent('download'), p.click('#ro-dl')]); const txt = fs.readFileSync(await dl.path(), 'utf8');
    ok(dl.suggestedFilename() === 'install-sentra-agent.ps1' && /\r\n/.test(txt) && txt.includes('dep10000synthetickey0001'), 'the GPO script downloads as a .ps1');
    await p.click('[data-way="one"]'); ok(/On the computer itself/.test(await p.textContent('#ro-script')), 'one computer');
    ok(/dep10000…/.test(await p.textContent('#ro')), 'the deployment key listed by its prefix only'); await p.close();
    WHO = { user: 'op.syn', role: 'operator' }; KEYED = false; p = await open(); await p.waitForSelector('#ro .k');
    ok(!(await p.$('#ro-go')) && /administrator creates the deployment key/.test(await p.textContent('#ro')), 'an operator sees the list, not the key button'); await p.close();
    WHO = { user: 'v.syn', role: 'viewer' }; p = await open(); ok(await p.$eval('#roc', (e) => e.hidden), 'a viewer does not see the section'); await p.close();
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' agent rollout checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
