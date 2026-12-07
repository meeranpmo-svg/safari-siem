// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Azure managed from one place (azure-cloud.html) against the REAL IT Asset Management engine with a fake Azure, SYNTHETIC servers: the
// subscriptions strip, the overview worst first with the new columns and filters (backup, patch, region, tag for operators), a hostile
// VM name, tag and Defender finding stay text, Maintain (backup / ports / cost / patches tabs) proposing manual plans and the existing
// deallocate proposal, the proposer cannot approve, a second administrator approves, the operator marks it done and the next read
// verifies it, "Ask about Azure" answers as text, and a viewer sees the Maintain lists as counts only, no tags, no people.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node azure-fleet.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), ITAM = path.resolve(__dirname, '../../backend/itam');
const H = require(path.join(ITAM, 'tests/helpers')), AZ = require(path.join(ITAM, 'tests/azure-fake'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const HOSTILE = 'web-<img src=x onerror="window.PWN=1">', TAG = '<script>window.PWN=2</script>b.syn', FIND = 'Close <b onclick="window.PWN=3">ports</b> (synthetic)';
(async () => {
  const e = await H.startApp({ noAi: true }), calls = [];
  const O = { vms: [{ id: AZ.VM('web-syn'), name: HOSTILE, location: 'uaenorth', resourceGroup: 'rg-syn', subscriptionId: AZ.SUB, tags: { owner: 'a.syn' }, osType: 'Windows', osName: 'Windows Server 2022', vmSize: 'Standard_D4s_v5', powerState: 'PowerState/running' },
    { id: AZ.VM('app-syn'), name: 'app-syn', location: 'uaenorth', resourceGroup: 'rg-syn', subscriptionId: AZ.SUB, tags: {}, osType: 'Linux', vmSize: 'Standard_B2s', powerState: 'PowerState/stopped' },
    { id: AZ.VM('db-syn'), name: 'db-syn', location: 'westeurope', resourceGroup: 'rg-syn', subscriptionId: AZ.SUB, tags: { owner: TAG }, osType: 'Windows', vmSize: 'Standard_E8s_v5', powerState: 'PowerState/deallocated', licenseType: 'Windows_Server' }],
    backups: [{ vm: AZ.VM('db-syn'), lastBackup: new Date(Date.now() - 3600000).toISOString(), health: 'Passed', state: 'Protected' }, { vm: AZ.VM('app-syn'), lastBackup: new Date(Date.now() - 9 * 86400000).toISOString(), health: 'Unhealthy', state: 'Protected' }] };
  const prompts = [];
  class FakeAnthropic { constructor() { this.messages = { create: async (q) => { prompts.push(q); return { stop_reason: 'end_turn', usage: {}, content: [{ type: 'text', text: 'Fix <b>web</b> first (synthetic).' }] }; } }; } }
  e.app.settings.update({ external_ai_allowed: true }, { user: 'admin.syn', role: 'admin' });
  require(path.join(ITAM, 'engine/duty')).registerDuty(e.app.srv, e.app, { noTimer: true, azureRequest: AZ.fakeAzure(calls, O), azureEgress: async () => ({ code: 'open', ms: 3 }), azureSdk: FakeAnthropic, azureKey: () => 'sk-ant-synthetic' });
  const X = e.app.addons.azureCloud, ADM = { user: 'admin.syn', role: 'admin' };
  const mk = (client, secret) => { const x = e.app.discovery.createCredential({ kind: 'azure', label: 'syn', target: { tenant_id: AZ.TEN, client_id: client, subscriptions: [AZ.SUB] }, secret: { client_secret: secret } }, ADM); return x.credential ? x.credential.id : x.id; };
  X.putSettings({ credential_id: mk(AZ.APP, 'Synthetic-Read-1'), action_credential_id: mk(AZ.APP2, 'Synthetic-Act-1') }, ADM); await X.refresh(ADM);
  // a Defender finding with hostile text (in the stored read)
  e.app.store.collection('azure_cloud').patch('snapshot', (s) => { s.raw.defender = [{ res: AZ.VM('web-syn'), name: FIND, severity: 'High' }]; return s; });
  let WHO = { user: 'op.syn', role: 'operator' }, PROMPT = 'synthetic reason for the change';
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x');
    if (u.pathname === '/dashboards/whoami.json') { res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify(WHO)); }
    if (u.pathname.startsWith('/api/itam/')) { const h = Object.assign({}, req.headers, { 'x-sentra-proxy-secret': H.SECRET, 'x-auth-user': WHO.user, 'x-auth-role': WHO.role });
      const up = http.request({ host: '127.0.0.1', port: e.port, method: req.method, path: req.url, headers: h }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); }); req.pipe(up); return; }
    if (u.pathname.startsWith('/api/')) { res.writeHead(404, { 'Content-Type': 'application/json' }); return res.end('{}'); }
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/azure-cloud.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1600, height: 1100 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept(d.type() === 'prompt' ? PROMPT : undefined)); await p.goto(url); await p.waitForSelector('#main:not([hidden])', { timeout: 15000 }); return p; };
  const rows = (p) => p.$$eval('#vms tbody tr', (L) => L.map((r) => r.querySelector('b').textContent));
  const tab = async (p, k) => { await p.click('[data-mt="' + k + '"]'); return p.textContent('#mbody'); };
  const plansText = (p) => p.textContent('#plans');
  try {
    let p = await open();
    // the subscriptions strip and the overview
    ok(/Safari Production \(synthetic\)/.test(await p.textContent('#subs')) && /3 VM\(s\)/.test(await p.textContent('#subs')) && /Reader/.test(await p.textContent('#subs')), 'the subscriptions strip: ' + (await p.textContent('#subs')).slice(0, 160));
    ok((await rows(p))[0] === HOSTILE, 'worst first; the hostile name is text');
    const head = await p.$$eval('#vms thead th', (L) => L.map((x) => x.textContent));
    ok(['Backup', 'Patches', 'Defender', 'Ports', 'Cost', 'Why'].every((h) => head.includes(h)), 'the new columns: ' + head.join('|'));
    const first = (await p.$eval('#vms tbody tr', (x) => x.innerText)).replace(/\s+/g, ' ');
    ok(/RDP 3389/.test(first) && /3 critical/.test(first) && /1 \(1 high\)/.test(first) && /not in register/.test(first), 'per VM: ports, patches, Defender, register: ' + first);
    ok(/stopped but billed/.test(await p.textContent('#vms')), 'the cost flag');
    // filters
    await p.selectOption('[data-fl="backup"]', 'failed'); ok(JSON.stringify(await rows(p)) === '["app-syn"]', 'filter: backup failed');
    await p.selectOption('[data-fl="backup"]', ''); await p.selectOption('[data-fl="patch"]', 'critical'); ok((await rows(p)).length === 1 && (await rows(p))[0] === HOSTILE, 'filter: critical patches');
    await p.selectOption('[data-fl="patch"]', ''); await p.selectOption('[data-fl="region"]', 'westeurope'); ok(JSON.stringify(await rows(p)) === '["db-syn"]', 'filter: region');
    await p.selectOption('[data-fl="region"]', ''); await p.fill('[data-fl="tag"]', 'owner=a.syn'); ok((await rows(p)).length === 1 && (await rows(p))[0] === HOSTILE, 'filter: tag owner=a.syn');
    await p.fill('[data-fl="tag"]', ''); ok((await rows(p)).length === 3, 'filters cleared');
    // hostile text stays text everywhere
    ok(!(await p.$('#vms img')) && !(await p.$('#vms script')) && (await p.evaluate(() => window.PWN)) === undefined && /<script>window\.PWN=2<\/script>b\.syn/.test(await p.textContent('#vms')), 'a hostile name and tag stay text');
    // Maintain: backup → a manual plan; the proposer cannot approve it
    let t = await tab(p, 'backup'); ok(/Plan: enable backup/.test(t) && /Plan: fix the backup/.test(t) && /Nothing is written to Azure/.test(t), 'Maintain → Backup');
    PROMPT = 'no restore point for web (synthetic)'; await p.click('#mbody [data-plan="backup-enable"]');
    await p.waitForFunction(() => /AZP-00001/.test(document.getElementById('plans').textContent), null, { timeout: 10000 });
    ok(/proposed/.test(await plansText(p)) && /another administrator approves/.test(await plansText(p)) && !(await p.$('#plans [data-pd]')), 'the proposer sees "another administrator approves"');
    t = await tab(p, 'ports'); ok(/RDP 3389/.test(t) && /nsg-syn · allow-rdp/.test(t) && /public IP - open to the internet/.test(t), 'Maintain → Open management ports');
    PROMPT = 'RDP open to the internet (synthetic)'; await p.click('#mbody [data-plan="nsg-close"]'); await p.waitForFunction(() => /AZP-00002/.test(document.getElementById('plans').textContent), null, { timeout: 10000 });
    t = await tab(p, 'defender'); ok(t.includes(FIND) && !(await p.$('#mbody b[onclick]')), 'Maintain → Defender: the finding as text');
    t = await tab(p, 'patches'); ok(/Plan: install in Update Manager/.test(t) && (await p.getAttribute('#mbody a[href*="patch-management"]', 'href')) === 'patch-management.html', 'Maintain → Patches links Unified Patch Management');
    t = await tab(p, 'cost'); ok(/Disk attached to nothing/.test(t) && /Public IP attached to nothing/.test(t) && /Stopped but billed/.test(t) && /Advisor right-size/.test(t), 'Maintain → Cost clean-up');
    PROMPT = 'stopped and billed (synthetic)'; await p.click('#mbody [data-pw="deallocate"]'); await p.waitForFunction(() => /pending/.test(document.getElementById('acts').textContent), null, { timeout: 10000 });
    ok(/app-syn/.test(await p.textContent('#acts')) && /deallocate/.test(await p.textContent('#acts')), 'deallocate: the existing four-eyes proposal');
    t = await tab(p, 'register'); ok(/Add these 3 VM\(s\) to the asset register/.test(t), 'Maintain → Register missing VMs');
    t = await tab(p, 'connection'); ok(/Re-run the checks/.test(t), 'Maintain → Connection');
    // Ask about Azure: the answer is text
    await p.fill('#aq', 'which VM first?'); await p.click('#ab'); await p.waitForFunction(() => /synthetic/.test(document.getElementById('aa').textContent), null, { timeout: 10000 });
    ok(!(await p.$('#aa b')) && /Fix <b>web<\/b> first/.test(await p.textContent('#aa')), 'the AI answer is rendered as text');
    ok(prompts.length === 1 && !JSON.stringify(prompts[0]).includes('a.syn'), 'no tag reaches the model');
    await p.close();
    // a second administrator approves both plans; the operator marks the backup done; the next read verifies it
    WHO = { user: 'admin2.syn', role: 'admin' }; p = await open(); PROMPT = 'ok (synthetic)';
    await p.click('[data-pd="approved"][data-id="AZP-00001"]'); await p.waitForFunction(() => /approved by admin2\.syn/.test(document.getElementById('plans').textContent), null, { timeout: 10000 });
    await p.click('[data-pd="approved"][data-id="AZP-00002"]'); await p.waitForFunction(() => !document.querySelector('[data-pd]'), null, { timeout: 10000 });
    await p.close();
    WHO = { user: 'op.syn', role: 'operator' }; p = await open(); PROMPT = 'enabled in the vault (synthetic)';
    await p.click('[data-pdone="AZP-00001"]'); await p.waitForFunction(() => /done by op\.syn/.test(document.getElementById('plans').textContent), null, { timeout: 10000 });
    O.backups = O.backups.concat([{ vm: AZ.VM('web-syn'), lastBackup: new Date().toISOString(), health: 'Passed', state: 'Protected' }]);
    await p.click('#rf'); await p.waitForFunction(() => /verified/.test(document.getElementById('plans').textContent), null, { timeout: 15000 });
    const pt = await plansText(p); ok(/AZP-00001.*verified/.test(pt.replace(/\s+/g, ' ')) && /seen: backup ok/.test(pt), 'verified by the next read: ' + pt.replace(/\s+/g, ' ').slice(0, 300));
    ok(/not yet: port 3389 still allowed/.test(pt), 'the NSG plan is approved but not seen yet');
    await p.close();
    // a viewer: counts only, no tags, no plan buttons, no people
    WHO = { user: 'vera.syn', role: 'viewer' }; p = await open();
    const mv = await p.textContent('#mbody');
    ok(/Counts only/.test(mv) && /Management ports open to any source/.test(mv) && !(await p.$('[data-plan]')) && !/app-syn/.test(mv), 'a viewer: the Maintain lists as counts');
    const vw = { tag: !!(await p.$('[data-fl="tag"]')), owner: /a\.syn|b\.syn/.test(await p.textContent('#vms')), people: /op\.syn|admin2\.syn/.test(await plansText(p)), ask: await p.$eval('#askc', (x) => x.hidden) };
    ok(!vw.tag && !vw.owner && !vw.people && vw.ask, 'a viewer: no tags, no people, no Ask ' + JSON.stringify(vw));
    await p.close();
    ok(!calls.some((c) => /\/(start|powerOff|restart)\?/.test(c.url) || (c.method !== 'POST' && c.method !== 'GET')), 'nothing written to Azure');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); await e.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' azure-fleet checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
