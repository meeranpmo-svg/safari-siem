// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Hyper-V Servers page: no host says how to set up the report script; hosts with CPU / memory / volumes and the forecast, VMs with
// demand against assigned (hostile text stays text), findings; an operator proposes a VM action with a reason; the proposer is
// not offered Approve, another administrator is; a viewer gets no action menu. Stub ITAM; hosts and VMs SYNTHETIC.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node hyperv.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
let USER = 'nora.syn', ROLE = 'operator', HOSTS = false, ACTS = [], INVITED = [], SIEMUP = true; const siemAsked = [];
const VERBS = { start: 'Start', shutdown: 'Shut down (guest)', 'turn-off': 'Turn off', restart: 'Restart (reset)', checkpoint: 'Take a checkpoint', 'set-vcpu': 'Change vCPUs', 'set-memory': 'Change memory' };
const VIEW = () => (HOSTS ? { kpis: { hosts: 1, vms: 2, running: 2, high: 1, stale_hosts: 0 }, verbs: VERBS, actions: ACTS, note: '',
  findings: [{ severity: 'high', code: 'heartbeat', host: 'HV-SYN-01', target: 'DB-SYN-01', title: 'DB-SYN-01: heartbeat LostCommunication <img src=x onerror=alert(1)>', fix: 'Check it from the console' }],
  hosts: [{ name: 'HV-SYN-01', at: new Date().toISOString(), stale: false, cores: 8, cpu_pct: 35, mem_total_mb: 262144, mem_free_mb: 60000,
    nics: [{ name: 'Team-SYN-10G', link_mbps: 10000, rx_bps: 8.6e9, tx_bps: 4e8 }, { name: 'Mgmt-SYN', link_mbps: 100, rx_bps: 2e6, tx_bps: 1e6 }], disk: { latency_ms: 23.5, read_bps: 5e7, write_bps: 2e7 },
    trend: Array.from({ length: 6 }, (_, i) => ({ t: new Date(Date.now() - (6 - i) * 900000).toISOString(), cpu: 30 + i, mem_pct: 70, rx_bps: 8e9, tx_bps: 3e8, disk_ms: 20 })), volumes: [{ name: 'C:\\ClusterStorage\\Volume1', size_gb: 2000, free_gb: 800 }], capacity: { memory: 21, volumes: [{ name: 'C:\\ClusterStorage\\Volume1', days: 90 }] }, vcpu_ratio: 5, snapshots: 14,
    vms: [{ name: 'DB-SYN-01', nics: [{ name: 'Network Adapter', switch: 'vSwitch-SET', switch_type: 'external', connected: true, uplinks: [{ name: 'NIC1', link_mbps: 10000 }, { name: 'NIC2', link_mbps: 10000 }], link_mbps: 20000, cap_mbps: 1000, speed_mbps: 1000, vlan: 20 }], state: 'running', vcpus: 24, cpu_pct: 40, mem_assigned_mb: 16384, mem_demand_mb: 15800, heartbeat: 'LostCommunication', checkpoints: 0, replication: { state: 'Replicating', health: 'Critical' }, net_rx_bps: 7.2e9, net_tx_bps: 5e7 }, { name: 'APP-SYN-01', state: 'running', vcpus: 16, cpu_pct: 20, mem_assigned_mb: 32768, mem_demand_mb: 6000, heartbeat: 'OkApplicationsHealthy', checkpoints: 1, replication: {} }] }] }
  : { kpis: { hosts: 0 }, hosts: [], findings: [], actions: [], verbs: VERBS, note: 'No Hyper-V host has reported metrics yet: run install/hyperv-report.ps1 on each host' });
const posts = [];
(async () => {
  const srv = http.createServer((req, res) => {
    const u = req.url.split('?')[0]; const json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    const body = (fn) => { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const j = b ? JSON.parse(b) : null; posts.push([req.method, u, j]); fn(j); }); };
    if (u === '/dashboards/whoami.json') return json(200, { user: USER, role: ROLE });
    if (u === '/api/itam/hyperv') return json(200, VIEW());
    if (u === '/api/itam/discovery/hyperv/hosts') return json(200, { hosts: [], scopes: [{ id: 'sc_hq', name: 'HQ Hyper-V (synthetic)', site: 'Riyadh HQ', targets: ['10.20.8.0/24'], auto_register: false }] });
    if (u === '/api/itam/discovery/scopes/sc_hq') return body((b) => json(200, { scope: { id: 'sc_hq', methods: b.methods } }));
    if (u === '/api/itam/hyperv/onboard' && req.method === 'GET') return ROLE === 'admin' ? json(200, { script: { name: 'hyperv-report.ps1', sha256: 'ab'.repeat(32), bytes: 9000 }, invited: INVITED }) : json(403, { error: 'admin only' });
    if (u === '/api/itam/hyperv/onboard') return body((b) => { INVITED = b.hosts.map((h, i) => ({ id: 'abcd000' + i, host: h, state: 'waiting for the host', created_at: new Date().toISOString(), created_by: USER, expires_at: new Date(Date.now() + 86400000).toISOString() }));
      json(200, { script_sha256: 'ab'.repeat(32), hosts: b.hosts.map((h, i) => ({ host: h, token: 'synthetic' + i + "'tok", expires_at: new Date().toISOString() })) }); });
    { const m = /^\/api\/itam\/hyperv\/onboard\/([0-9a-f]{8})(\/remove)?$/.exec(u);
      if (m) return body((b) => { const i = INVITED.findIndex((x) => x.id === m[1]); if (i < 0) return json(404, { error: 'that host is not in the list' });
        if (m[2]) INVITED.splice(i, 1); else INVITED[i].host = b.host; json(200, { invited: INVITED }); }); }
    if (u === '/api/itam/hyperv/actions') return body((b) => { const a = Object.assign({ id: 'HVAC-00001', status: 'proposed', proposed_by: USER }, b); ACTS = [a]; json(200, a); });
    if (/\/decide$/.test(u)) return body((b) => { ACTS[0].status = b.decision; ACTS[0].decided_by = USER; json(200, ACTS[0]); });
    // is each host / VM connected to the SIEM (the SIEM answers by name or IP)
    if (u === '/api/soc/netops/siem-presence' && req.method === 'POST') { if (!SIEMUP) return json(502, { error: 'down (synthetic)' }); let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const q = JSON.parse(b); siemAsked.push(q);
      const st = { 'HV-SYN-01': { state: 'receiving', last_log: Date.now() - 120000, events_24h: 4200, source: { id: 'win-hv-syn-01' } }, 'DB-SYN-01': { state: 'none', why: 'no log from this server in 30 days <b>x</b>' }, 'APP-SYN-01': { state: 'silent', last_log: Date.now() - 2 * 86400000, why: 'no log for 48 h' } };
      json(200, { servers: q.servers.map((x) => Object.assign({ name: x.name, ip: x.ip }, st[x.name] || { state: 'none' })) }); }); return; }
    // Connect to SIEM (vendor/zyb-siem-connect.js): IT Asset Management finds / adds the VM, then registers the SIEM log source
    if (u === '/api/itam/falcon/presence') return body((b) => json(200, { connected: true, at: new Date().toISOString(), machines: b.machines.map((m) => ({ 'hv-syn-01': { state: 'protected', why: 'online, sensor 7.18' }, 'db-syn-01': { state: 'none', why: 'no Falcon sensor <b>x</b>' }, 'app-syn-01': { state: 'rfm', why: 'reduced functionality mode' } })[String(m.name).toLowerCase()] || { state: 'none', why: 'none' }) }));
    if (u === '/api/itam/assets' && req.method === 'GET') return json(200, { assets: [] });
    if (u === '/api/itam/discovery/connect' && req.method === 'GET') return ROLE === 'admin' ? json(200, { connections: [], candidates: [], kinds: [] }) : json(403, { error: 'admin only' });
    if (u === '/api/soc/onboard/catalog') return json(200, { siem: { host: 'siem.synthetic.test', ip: '10.0.0.50' } });
    if (u === '/api/itam/assets' && req.method === 'POST') return body((b) => json(200, { asset: { id: 'as_syn0001', name: b.name, site: b.site, type: b.type } }));
    if (u === '/api/itam/discovery/connect' && req.method === 'POST') return body((b) => json(200, { source_id: 'itam-db-syn-01', token: 'synthetic-token-once', instructions: [{ title: 'Install the agent', body: 'install-agent.ps1 -Token synthetic-token-once <b>x</b>' }], steps: ['Run it on the server'] }));
    if (u.startsWith('/api/')) return json(404, { error: 'not in this test' });
    fs.readFile(path.join(DASH, u.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.endsWith('.js') ? 'application/javascript' : u.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const URL0 = 'http://127.0.0.1:' + srv.address().port + '/hyperv.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(); const errs = [];
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1400, height: 900 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept('guest stopped answering (synthetic)')); await p.goto(URL0); return p; };
  const toast = async (p) => { await p.waitForSelector('.toast', { timeout: 8000 }); const t = await p.$$eval('.toast', (x) => x.map((e) => e.textContent).join(' | ')); await p.$$eval('.toast', (x) => x.forEach((e) => e.remove())); return t; };
  let p = await open(); await p.waitForFunction(() => /hyperv-report/.test(document.body.innerText));
  ok(/EnrolToken/.test(await p.textContent('#body')), 'setup steps shown'); await p.close();
  HOSTS = true; p = await open(); await p.waitForSelector('.host');
  // connected to the SIEM or not: the host, each VM, a tile
  await p.waitForFunction(() => /SIEM connected/.test(document.querySelector('#hvhost-hv-syn-01 h3').innerText));
  ok(/2 min ago · 4,200 in 24 h/.test(await p.textContent('#hvhost-hv-syn-01 h3')), 'the host: SIEM connected, last log and the 24 h count');
  const vmSiem = await p.$$eval('#hvhost-hv-syn-01 tbody tr', (L) => L.filter((r) => r.querySelector(':scope > td[data-siem]')).map((r) => r.cells[0].querySelector('b').textContent + '|' + r.querySelector(':scope > td[data-siem]').textContent.trim()));
  ok(vmSiem.some((x) => /^DB-SYN-01\|● Not in SIEM Connect$/.test(x)) && vmSiem.some((x) => /^APP-SYN-01\|● SIEM silent last log 2 d ago Connect$/.test(x)), 'each VM in its own SIEM column: ' + JSON.stringify(vmSiem));
  ok((await p.$$eval('#hvhost-hv-syn-01 thead tr', (L) => L.map((r) => [...r.cells].map((c) => c.textContent)).find((h) => h[0] === 'VM') || [])).slice(3, 5).join() === 'IP,SIEM', 'the SIEM column after IP');
  ok(/1 \/ 3/.test(await p.textContent('#siemt')) && /2 not sending logs/.test(await p.textContent('#siemt')), 'the tile: hosts and VMs sending to the SIEM');
  ok(siemAsked.length === 1 && siemAsked[0].servers.length === 3 && siemAsked[0].servers[0].name === 'HV-SYN-01', 'one question for the host and its VMs');
  ok(!(await p.$('[data-siem] b')) && /why|30 days/.test(await p.$eval('[data-siem="vm|db-syn-01"] .pill', (e) => e.title)), 'why on hover, escaped');
  ok(!(await p.$('[data-siem="host|hv-syn-01"] [data-siemc]')), 'a connected host: no Connect button');
  // the CrowdStrike Falcon sensor of the host and each VM, from the platform's last Falcon reading, asked once
  await p.waitForFunction(() => !!document.querySelector('#hvhost-hv-syn-01 [data-edr-n="DB-SYN-01"] .zedr'), null, { timeout: 8000 });
  ok(/● Falcon/.test(await p.textContent('#hvhost-hv-syn-01 h3 [data-edr-n]')) && /No Falcon sensor/.test(await p.textContent('[data-edr-n="DB-SYN-01"]')) && /Reduced functionality/.test(await p.textContent('[data-edr-n="APP-SYN-01"]')), 'Falcon: the host protected, a VM without a sensor, one in reduced functionality');
  const fp = posts.filter((x) => x[1] === '/api/itam/falcon/presence'); ok(fp.length === 1 && fp[0][2].machines.length === 3, 'one question for the host and its VMs');
  ok(await p.$eval('[data-edr-n="DB-SYN-01"] .zedr', (a) => a.getAttribute('href') === 'crowdstrike.html' && /<b>x<\/b>/.test(a.title)) && !(await p.$('[data-edr-n] b')), 'opens Falcon EDR; why on hover, escaped');
  // Connect a VM that is not in the SIEM: the shared flow - the VM added to IT Asset Management as a VM, connected as the Windows agent, the install command once
  ROLE = 'admin';
  await p.click('[data-siem="vm|db-syn-01"] [data-siemc]'); await p.waitForSelector('[data-zsc="go"]', { timeout: 10000 });
  ok(/DB-SYN-01/.test(await p.textContent('#zd')) && /not registered yet - it will be added as a virtual machine/.test(await p.textContent('#zd')) && await p.$eval('#zsc-kind', (e) => e.value) === 'windows', 'Connect: the VM, added as a VM, the Windows agent chosen');
  await p.click('[data-zsc="go"]'); await p.waitForFunction(() => /install-agent\.ps1/.test((document.getElementById('zsc-out') || {}).textContent || ''), null, { timeout: 10000 });
  const pa = posts.find((x) => x[1] === '/api/itam/assets' && x[0] === 'POST'), pc = posts.find((x) => x[1] === '/api/itam/discovery/connect' && x[0] === 'POST');
  ok(pa && pa[2].type === 'vm' && pa[2].name === 'DB-SYN-01' && pc && pc[2].asset_id === 'as_syn0001' && pc[2].kind === 'windows', 'added as a VM, connected with the Windows agent');
  ok(/shown only once/.test(await p.textContent('#zsc-out')) && !(await p.$('#zsc-out b:not(:first-child) b')) && /<b>x<\/b>/.test(await p.textContent('#zsc-out')), 'the install command once, escaped');
  ok(siemAsked.length === 2, 'the SIEM state asked again after connecting');
  await p.close();
  ROLE = 'operator'; p = await open(); await p.waitForSelector('.host'); await p.waitForSelector('[data-siem="vm|db-syn-01"] [data-siemc]');
  await p.click('[data-siem="vm|db-syn-01"] [data-siemc]'); ok(await p.waitForFunction(() => /Only IT Asset Management administrators/.test(document.getElementById('zd').textContent), null, { timeout: 10000 }).then(() => true, () => false), 'not an administrator: says who can connect');
  await p.close();
  SIEMUP = false; p = await open(); await p.waitForSelector('.host'); await p.waitForFunction(() => /SIEM unknown/.test(document.querySelector('#hvhost-hv-syn-01 h3').innerText));
  ok(!/Not in SIEM/.test(await p.textContent('.host')) && /\?/.test(await p.textContent('#siemt')), 'the SIEM not answering: unknown, never "not in SIEM"'); await p.close(); SIEMUP = true;
  p = await open(); await p.waitForSelector('.host');
  ok(!(await p.$('img[src="x"]')), 'hostile text stays text');
  const t = await p.textContent('#body');
  ok(/1 Gbps/.test(t) && /capped 1 Gbps/.test(t) && /2 × 10 Gbps team/.test(t) && /VLAN 20/.test(t), 'each VM\'s network card: speed, team, cap, VLAN');
  ok(/95 % in ~21 days/.test(t) && /full in ~90 days/.test(t) && /vCPU ratio 5:1/.test(t), 'capacity shown');
  ok(/15800 \/ 16384 MB/.test(t) && /Critical/.test(t), 'VM memory and replication');
  ok(/Team-SYN-10G/.test(t) && /10 Gbps/.test(t) && /8\.6 Gbps/.test(t) && /86 %/.test(t) && /Mgmt-SYN/.test(t) && /100 Mbps\s*slow/.test(t), 'network speed per NIC against its link, a slow link flagged');
  ok(/disk latency 23\.5 ms/.test(t) && /7\.2 Gbps \/ 50 Mbps/.test(t), 'disk latency and VM network in / out');
  ok(await p.$eval('#hvr0', (c) => c.getAttribute('role') === 'img' && /CPU %/.test(c.getAttribute('aria-label'))) && await p.$eval('#hvn0', (c) => /Receive Mbps/.test(c.getAttribute('aria-label'))), '24 h trend charts: resources and network');
  ok(await p.$eval('#addh', (b) => b.hidden), 'an operator is not offered Add Hyper-V hosts');
  // one-click Stop on a running VM: a proposal (a different administrator approves), then the row shows it waiting instead of the button
  ok(await p.$('[data-qa="shutdown"][data-vm="APP-SYN-01"]') && !(await p.$('[data-qa="start"][data-vm="APP-SYN-01"]')), 'a running VM: Stop, not Start');
  await p.click('[data-qa="shutdown"][data-vm="APP-SYN-01"]'); ok(/HVAC-00001 proposed - a different administrator approves/.test(await toast(p)), 'Stop: proposed');
  const qs = posts.filter((x) => x[1] === '/api/itam/hyperv/actions').pop(); ok(qs[2].vm === 'APP-SYN-01' && qs[2].action === 'shutdown' && qs[2].host === 'HV-SYN-01' && /synthetic/.test(qs[2].reason), 'Stop = a guest shut down proposal: ' + JSON.stringify(qs[2]));
  ok(await p.waitForFunction(() => !document.querySelector('[data-qa][data-vm="APP-SYN-01"]') && /HVAC-00001 Shut down \(guest\): proposed/.test(document.body.innerText), null, { timeout: 8000 }).then(() => true, () => false), 'waiting: shown on the row instead of the button');
  ACTS = [];
  await p.selectOption('select[data-vm="DB-SYN-01"]', 'restart'); ok(/HVAC-00001 proposed/.test(await toast(p)), 'proposed');
  const pr = posts.filter((x) => x[1] === '/api/itam/hyperv/actions').pop(); ok(pr && pr[2].host === 'HV-SYN-01' && pr[2].vm === 'DB-SYN-01' && pr[2].action === 'restart' && /synthetic/.test(pr[2].reason), 'action body');
  await p.waitForSelector('.act .pill'); ok(!(await p.$('[data-dec="approved"]')), 'the proposer is not offered Approve'); await p.close();
  USER = 'sec.syn'; ROLE = 'admin'; p = await open(); await p.waitForSelector('[data-dec="approved"]'); await p.click('[data-dec="approved"]'); ok(/approved/.test(await toast(p)), 'another administrator approves');
  await p.waitForFunction(() => /the host runs it on its next report/.test(document.body.innerText)); ok(true, 'says the host runs it'); await p.close();
  // adding hosts: an administrator types the names and gets one command per host (the key only in that command)
  p = await open(); await p.waitForSelector('.host'); await p.click('#addh'); await p.waitForFunction(() => /script fingerprint abab/.test(document.getElementById('onbsha').textContent));
  await p.fill('#onbh', 'HV-SYN-02\nHV-SYN-03'); await p.click('#onbgo'); await p.waitForSelector('#onbout pre');
  const cmds = await p.$$eval('#onbout pre', (x) => x.map((e) => e.textContent));
  const ob = posts.find((x) => x[1] === '/api/itam/hyperv/onboard');
  ok(ob && JSON.stringify(ob[2]) === '{"hosts":["HV-SYN-02","HV-SYN-03"]}', 'the host names, nothing else, sent: ' + JSON.stringify(ob && ob[2]));
  ok(cmds.length === 2 && cmds.every((c, i) => c.includes("'synthetic" + i + "''tok'") && c.includes("'" + 'ab'.repeat(32) + "'") && /\/agent'; /.test(c) && /\/hyperv\/script/.test(c) && /schtasks \/Create \/F \/TN 'Sentra Hyper-V report'/.test(c) && /throw 'the downloaded script does not match/.test(c)),
    'one command per host: its own key (quoted for PowerShell), the fingerprint check, enrol, the scheduled task: ' + cmds[0]);
  ok(/Copy each command now/.test(await p.textContent('#onbout')) && /HV-SYN-02/.test(await p.textContent('#onbinv')) && /waiting for the host/.test(await p.textContent('#onbinv')), 'shown once, and the added hosts listed with their state');
  // a host's name opens its virtual machines; one that has not reported says what it is waiting for
  await p.click('[data-hshow="HV-SYN-02"]'); await p.waitForTimeout(300); ok(/has not run its command yet/.test(await p.evaluate(() => [].map.call(document.querySelectorAll('.toast'), (t) => t.textContent).join(' '))), 'a host without a report says why');
  ok(!!(await p.$('#hvhost-hv-syn-01')) && /Guest OS/.test(await p.textContent('#hvhost-hv-syn-01')), 'each reporting host has its VM table with the guest OS');
  // a host still waiting: the help says how to check it from the host; every command switches on TLS 1.2 and keeps a log
  ok(/still says "waiting for the host"/.test(await p.textContent('#onbhelp')) && /Test-NetConnection/.test(await p.textContent('#onbtest')) && /Trusted Root/.test(await p.textContent('#onbhelp')), 'help for a host that stays waiting');
  ok(/Tls12/.test(await p.textContent('#onbout')) && /hyperv-enrol\.log/.test(await p.textContent('#onbout')) && /1\/4 Reaching/.test(await p.textContent('#onbout')), 'the command uses TLS 1.2, says each step and keeps a log');
  // Hosts added: Edit corrects the name (same key), Remove asks first and takes it off the list
  p.removeAllListeners('dialog'); let asked = '';
  p.on('dialog', (d) => { asked = d.message(); d.type() === 'prompt' ? d.accept('HQPSUPERM01.safari.local') : d.accept(); });
  await p.click('[data-hedit="abcd0000"]'); await p.waitForFunction(() => /HQPSUPERM01\.safari\.local/.test(document.getElementById('onbinv').textContent));
  const ed = posts.find((x) => x[0] === 'PUT'); ok(ed && ed[1] === '/api/itam/hyperv/onboard/abcd0000' && ed[2].host === 'HQPSUPERM01.safari.local' && /computer name/.test(asked), 'Edit: the new name is sent for that key');
  await p.click('[data-hdel="abcd0001"]'); await p.waitForFunction(() => !/HV-SYN-03/.test(document.getElementById('onbinv').textContent));
  ok(/Remove HV-SYN-03\?/.test(asked) && /one-time key is cancelled/.test(asked) && posts.some((x) => x[1] === '/api/itam/hyperv/onboard/abcd0001/remove'), 'Remove: asks first, says what happens, the host leaves the list');
  // the VMs into the inventory automatically: one switch per scope, saved as the scope's Hyper-V setting
  await p.waitForSelector('[data-autoreg="sc_hq"]'); await p.check('[data-autoreg="sc_hq"]'); await p.waitForTimeout(400);
  ok(posts.some((x) => x[1] === '/api/itam/discovery/scopes/sc_hq' && x[2] && x[2].methods.hyperv.auto_register === true && x[2].methods.hyperv.enabled === true), 'switching on automatic adding saves it on the scope');
  await p.close();
  // from Connections (Add connection on the Hyper-V card): ?add=1 opens the set-up for an administrator, not for a viewer
  p = await browser.newPage(); p.on('pageerror', (x) => errs.push(x.message)); await p.goto(URL0 + (URL0.includes('?') ? '&' : '?') + 'add=1');
  await p.waitForFunction(() => !document.getElementById('onb').hidden, null, { timeout: 10000 }).catch(() => {}); ok(!(await p.$eval('#onb', (e) => e.hidden)), '?add=1 opens Add Hyper-V hosts for an admin'); await p.close();
  ROLE = 'viewer'; p = await browser.newPage(); await p.goto(URL0 + (URL0.includes('?') ? '&' : '?') + 'add=1'); await p.waitForSelector('.host'); ok(await p.$eval('#onb', (e) => e.hidden), '... and not for a viewer'); await p.close();
  USER = 'vera.syn'; ROLE = 'viewer'; p = await open(); await p.waitForSelector('.host'); ok(!(await p.$('[data-vm]')), 'viewer: no action menu'); await p.close();
  // change vCPUs / memory: the new value asked (the current one shown), then why; vCPUs refused on a running VM before anything is sent
  { USER = 'nora.syn'; ROLE = 'operator'; ACTS = []; HOSTS = true; const answers = [], asked2 = [];
    const q = await browser.newPage({ viewport: { width: 1400, height: 900 } }); q.on('pageerror', (x) => errs.push(x.message)); q.on('dialog', (d) => { asked2.push(d.message()); d.accept(answers.shift() || ''); });
    await q.goto(URL0); await q.waitForSelector('select[data-vm="DB-SYN-01"]');
    const n0 = posts.filter((x) => x[1] === '/api/itam/hyperv/actions').length;
    await q.selectOption('select[data-vm="DB-SYN-01"]', 'set-vcpu'); ok(/is running - Hyper-V changes vCPUs only on a VM that is off\. Propose a shut down first/.test(await toast(q)) && posts.filter((x) => x[1] === '/api/itam/hyperv/actions').length === n0, 'vCPUs on a running VM: said, nothing sent');
    answers.push('20480', 'capacity review after the demand finding (synthetic)'); await q.selectOption('select[data-vm="DB-SYN-01"]', 'set-memory');
    ok(/HVAC-00001 proposed/.test(await toast(q)), 'memory change proposed');
    ok(/New memory in MB for DB-SYN-01 \(now 16384 MB assigned/.test(asked2[0]) && /change memory DB-SYN-01 to 20480 MB\?/.test(asked2[1]), 'asked the new value (the current one shown), then why: ' + JSON.stringify(asked2));
    const pm = posts.filter((x) => x[1] === '/api/itam/hyperv/actions').pop(); ok(pm[2].action === 'set-memory' && pm[2].value === 20480 && /capacity review/.test(pm[2].reason), 'sent with the value: ' + JSON.stringify(pm[2]));
    await q.waitForFunction(() => /Change memory → 20480 MB/.test(document.body.innerText), null, { timeout: 8000 }).then(() => ok(true, ''), () => ok(false, 'the proposal shows the new value'));
    answers.push('lots'); await q.selectOption('select[data-vm="DB-SYN-01"]', 'set-memory'); ok(/the value must be a whole number/.test(await toast(q)), 'not a number: refused on the page');
    await q.close(); }
  ok(!errs.length, 'errors: ' + errs.join(' | '));
  await browser.close(); srv.close();
  console.log(bad ? `${bad}/${n} FAILED` : `OK ${n}/${n} checks`); process.exit(bad ? 1 : 0);
})();
