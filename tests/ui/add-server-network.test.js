// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Add a network device - an H3C switch read over SSH (add-server.html) against the REAL IT Asset Management engine (sites) and a stub
// SIEM network inventory, SYNTHETIC names: choosing H3C offers "Read with" SSH by default and hides the SNMP block; the SSH user and
// password and the approval fields are required on the page; Add puts the switch in the network inventory (vendor H3C, SNMP poll
// off, the approval in its notes), saves only the SSH login, shows the switch's SSH key for the person to compare (no browser
// pop-up) and trusts it only on "It matches", then reads it and links to H3C Switch Manager; "It does not match" trusts and reads
// nothing; a name whose device id belongs to another IP is refused; SNMP stays available; nothing about SNMP or SSH reaches IT
// Asset Management's own credentials.
// Also: a FortiGate (SNMP, a firewall) and its Syslog / Flows buttons (the FortiOS lines, a FortiGate log source, a flow exporter).
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node add-server-network.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui'), ITAM = path.resolve(__dirname, '../../backend/itam');
const H = require(path.join(ITAM, 'tests/helpers'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const FP = 'SHA256:SyntheticCoreSwitchKey0123456789abcdefABCD';
(async () => {
  const e = await H.startApp({ noAi: true }), WHO = { user: 'admin.syn', role: 'admin' }, soc = [], itam = [];
  const DEV = { 'other-sw': { id: 'other-sw', ip: '10.99.9.9' } }, SIDE = { ob: [], ex: [], on: false }, LIST = [];
  const srv = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (/^\/api\/soc\/(onboard|netflow|fortimanager)\//.test(u.pathname)) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const body = b ? JSON.parse(b) : null; soc.push({ m: req.method, p: u.pathname, body });
      if (u.pathname === '/api/soc/onboard/sources' && req.method === 'GET') return json(200, { sources: SIDE.ob, sites: [{ id: 'riyadh-hq', name: 'Riyadh HQ' }, { id: 'jeddah', name: 'Jeddah DR' }] });
      if (u.pathname === '/api/soc/onboard/sources') { SIDE.ob.push({ id: body.id, match_ip: body.match_ip, state: 'waiting' }); return json(200, { source: body }); }
      if (u.pathname === '/api/soc/fortimanager/setup') { soc.push({ m: 'GET', p: u.pathname, body: { ip: u.searchParams.get('ip') } }); return json(200, { siem_ip: '10.0.0.50', notes: ['syslogd2 (synthetic)'], syslog: ['config log syslogd2 setting', '    set server "10.0.0.50"', '    set mode reliable', 'end'], rollback_syslog: ['config log syslogd2 setting', '    set status disable', 'end'],
        netflow: ['config system netflow', '    config collectors', '        edit 1', '            set collector-ip 10.0.0.50', 'end'], netflow_old: ['config system netflow', '    set collector-ip 10.0.0.50', 'end'], interfaces: { netflow: ['config system interface', '    edit "<WAN_PORT>"', '        set netflow-sampler both', 'end'], sflow: ['config system interface', 'end'] }, sflow: ['config system sflow', 'end'], rollback_netflow: ['config system netflow', 'end'] }); }
      if (u.pathname === '/api/soc/netflow/status') return json(200, { settings: { enabled: SIDE.on }, exporters: SIDE.ex, unknown_senders: [] });
      if (u.pathname === '/api/soc/netflow/exporters') { SIDE.ex.push({ ip: body.ip }); return json(200, { exporter: body }); }
      if (u.pathname === '/api/soc/netflow/settings') { SIDE.on = !!body.enabled; return json(200, {}); }
      return json(404, { error: 'not in this test' }); }); return; }
    if (u.pathname.startsWith('/api/soc/netops/')) { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { const body = b ? JSON.parse(b) : null; soc.push({ m: req.method, p: u.pathname, body });
      if (u.pathname === '/api/soc/netops/devices' && req.method === 'GET') return json(200, { items: LIST });
      let m = /^\/api\/soc\/netops\/devices\/([a-z0-9-]+)$/.exec(u.pathname); if (m && req.method === 'GET') return DEV[m[1]] ? json(200, { device: DEV[m[1]] }) : json(404, { error: 'device not found' });
      if (u.pathname === '/api/soc/netops/devices' && req.method === 'POST') { DEV[body.id] = body; return json(200, body); }
      if (/\/credentials$/.test(u.pathname)) return json(200, { credentials: body.ssh ? { ssh: 'user ' + body.ssh.username } : { api: 'token' } });
      if (/\/ssh\/hostkey$/.test(u.pathname)) return json(200, { fingerprint: FP, matches: null });
      if (/\/tls\/peek$/.test(u.pathname)) return json(200, { fingerprint256: 'CD:'.repeat(31) + 'CD', subject: 'FGT-HQ-SYN', issuer: 'FGT-HQ-SYN', self_signed: true, host: '10.20.0.1', port: (body && body.port) || 443 });
      if (/\/poll$/.test(u.pathname)) return json(200, { ok: true, sources: ['ping', 'api'], errors: [] });
      if (/\/ssh\/trust$/.test(u.pathname)) return json(200, { fingerprint: body.fingerprint });
      if (/\/h3c\/switches\/[a-z0-9-]+\/read$/.test(u.pathname)) return json(200, { ports: 96, vlans: 14, macs: 1210 });
      if (/\/h3c\/switches\/[a-z0-9-]+\/setup$/.test(u.pathname)) return json(200, { detected: 7, sets: { 7: { syslog: ['system-view', 'info-center loghost 10.0.0.50 port 5514 facility local7', 'save force'], syslog_notes: ['to 10.0.0.50 UDP 5514 (synthetic)'], rollback_syslog: ['undo info-center loghost 10.0.0.50'], sflow: ['system-view', 'sflow collector 1 ip 10.0.0.50 port 6343 description ZYBERON-FLOWS', 'save force'], sflow_notes: ['1 in 4096 (synthetic)'], rollback_sflow: ['undo sflow collector 1'] } } });
      return json(404, { error: 'not in this test' }); }); return; }
    if (u.pathname.startsWith('/api/itam/')) { if (req.method !== 'GET') itam.push(req.method + ' ' + u.pathname); const h = Object.assign({}, req.headers, { 'x-sentra-proxy-secret': H.SECRET, 'x-auth-user': WHO.user, 'x-auth-role': WHO.role });
      const up = http.request({ host: '127.0.0.1', port: e.port, method: req.method, path: req.url, headers: h }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); }); req.pipe(up); return; }
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    fs.readFile(path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')), (err, d) => { if (err) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = []; let dialogs = 0;
  const open = async () => { const p = await browser.newPage({ viewport: { width: 1300, height: 1100 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => { dialogs++; d.dismiss(); });
    await p.goto('http://127.0.0.1:' + srv.address().port + '/dashboards/add-server.html?standalone=1&type=network&vendor=h3c-comware'); await p.waitForSelector('#dtype'); await p.waitForFunction(() => document.querySelectorAll('#site option').length > 1); return p; };
  const fill = async (p, name, ip) => { await p.fill('#ip', ip); await p.fill('#nm', name); await p.selectOption('#site', { index: 1 }); await p.selectOption('#nlayer', 'core');
    await p.fill('#nsu', 'zyb-ro'); await p.fill('#nsp', 'Synthetic-Ssh-1'); await p.check('#fw'); await p.fill('#soc', 'soc.lead.syn'); await p.fill('#appr', 'it.manager.syn'); };
  try {
    let p = await open();
    ok(await p.inputValue('#dvend') === 'h3c-comware' && await p.inputValue('#nread') === 'ssh' && await p.isVisible('#nsu') && !(await p.isVisible('#nver')), 'H3C: read with SSH by default, the SNMP block hidden');
    ok(/Add a network device/.test(await p.textContent('.top h1')), 'the title');
    await p.click('#go'); ok(/SSH user/.test(await p.textContent('#hint')) && /SSH password/.test(await p.textContent('#hint')) && !soc.length, 'the SSH login is required; nothing sent');
    await fill(p, 'HQ Core SYN', '10.99.0.10'); await p.click('#go');
    await p.waitForSelector('#hkfp'); ok(await p.textContent('#hkfp') === FP && /display public-key local rsa public/.test(await p.textContent('#hk')), 'the switch\'s SSH key shown to compare, in the page');
    ok(!soc.some((x) => /ssh\/trust|\/read$/.test(x.p)), 'nothing trusted or read before the person compares');
    const dv = soc.find((x) => x.m === 'POST' && x.p === '/api/soc/netops/devices').body;
    ok(dv.id === 'hq-core-syn' && dv.vendor === 'h3c-comware' && dv.ip === '10.99.0.10' && dv.role === 'core' && dv.poll.snmp === false && /Approved by it\.manager\.syn; soc\.lead\.syn/.test(dv.notes), 'the switch in the network inventory: H3C, core, no SNMP poll, the approval in its notes');
    const cr = soc.find((x) => /\/credentials$/.test(x.p)).body; ok(cr.ssh.username === 'zyb-ro' && !cr.snmp, 'only the SSH login is saved');
    await p.click('#hkyes'); await p.waitForTimeout(800); if (process.env.DBG) console.log(await p.textContent('#steps'), '|', await p.innerHTML('#act')); await p.waitForSelector('a[href="h3c-switches.html#hq-core-syn"]', { timeout: 5000 });
    ok(soc.find((x) => /ssh\/trust$/.test(x.p)).body.fingerprint === FP && /96 ports, 14 VLANs, 1210 MAC addresses/.test(await p.textContent('#steps')), 'trusted the key shown, then read: ports, VLANs, MACs');
    ok(!itam.some((x) => /credential/.test(x)), 'no login stored in IT Asset Management');
    // syslog and sFlow from the result: the state, the commands, the SIEM side in one click
    await p.click('#ss-syslog'); await p.waitForSelector('#ss-reg');
    ok(/not set up/.test(await p.textContent('#ss-state')) && /info-center loghost 10\.0\.0\.50 port 5514/.test(await p.textContent('#ss-panel')) && /undo info-center loghost/.test(await p.textContent('#ss-panel')), 'syslog: state, commands, rollback');
    ok(await p.inputValue('#ss-site') === 'riyadh-hq', 'the SIEM site matching the site chosen above');
    await p.click('#ss-reg'); await p.waitForFunction(() => /Registered as/.test(document.getElementById('ss-msg').textContent));
    const ob = soc.find((x) => x.p === '/api/soc/onboard/sources' && x.m === 'POST').body; ok(ob.kind === 'h3c-comware' && ob.match_ip === '10.99.0.10' && ob.site === 'riyadh-hq' && ob.id === 'sw-hq-core-syn', 'syslog: an H3C log source for its IP and site');
    await p.click('#ss-sflow'); await p.waitForSelector('#ss-allow');
    ok(/flow collection is off/.test(await p.textContent('#ss-state')) && /sflow collector 1 ip 10\.0\.0\.50 port 6343/.test(await p.textContent('#ss-panel')), 'sFlow: state and commands');
    await p.check('#ss-on'); await p.click('#ss-allow'); await p.waitForFunction(() => /allowed as a flow exporter, flow listeners on/.test(document.getElementById('ss-msg').textContent));
    ok(soc.some((x) => x.p === '/api/soc/netflow/exporters' && x.body.ip === '10.99.0.10' && x.body.sampling === 4096) && soc.some((x) => x.p === '/api/soc/netflow/settings' && x.body.enabled === true), 'sFlow: allowed as an exporter, listeners on');
    await p.click('#ss-syslog'); await p.waitForFunction(() => /registered, waiting/.test((document.getElementById('ss-state') || {}).textContent || '')); ok(!(await p.$('#ss-reg')), 'syslog: once registered, only the commands');
    await p.close();
    // the key does not match: nothing trusted, nothing read
    soc.length = 0; p = await open(); await fill(p, 'HQ Access SYN', '10.99.0.11'); await p.click('#go'); await p.waitForSelector('#hkno'); await p.click('#hkno'); await p.waitForTimeout(300);
    ok(!soc.some((x) => /ssh\/trust|\/read$/.test(x.p)) && /key not trusted/.test(await p.textContent('#steps')), 'It does not match: nothing trusted or read'); await p.close();
    // a name that gives another switch's id
    soc.length = 0; p = await open(); await fill(p, 'Other SW', '10.99.0.12'); await p.click('#go'); await p.waitForTimeout(500);
    ok(/already used by 10\.99\.9\.9/.test(await p.textContent('#steps')) && !soc.some((x) => x.m === 'POST' && x.p === '/api/soc/netops/devices'), 'another switch\'s id is not overwritten');
    // SNMP stays available
    await p.selectOption('#nread', 'snmp'); ok(await p.isVisible('#nver') && !(await p.isVisible('#nsu')), 'Read with SNMP: the SNMP block back'); await p.close();
    // a FortiGate: read by SNMP discovery (no SSH choice), a firewall; after the scan its Syslog / Flows buttons give the FortiOS lines
    p = await open(); await p.selectOption('#dvend', 'fortigate'); await p.dispatchEvent('#dvend', 'change');
    ok(await p.inputValue('#drole') === 'firewall' && !(await p.isVisible('#nread')) && await p.isVisible('#nver') && !(await p.isVisible('#nsu')), 'FortiGate: a firewall read by SNMP, no SSH choice');
    await p.selectOption('#site', { index: 1 });
    await p.evaluate(() => { document.getElementById('f').insertAdjacentHTML('afterend', '<button type="button" id="ss-syslog" data-kind="fgt" data-sw="FGT-HQ-SYN" data-ip="10.20.0.1" data-nm="FGT-HQ-SYN">s</button><button type="button" id="ss-sflow" data-kind="fgt" data-sw="FGT-HQ-SYN" data-ip="10.20.0.1" data-nm="FGT-HQ-SYN">f</button><div id="ss-panel"></div>'); });
    await p.click('#ss-syslog'); await p.waitForSelector('#ss-reg'); let t = await p.textContent('#ss-panel');
    ok(/config log syslogd2 setting/.test(t) && /On the FortiGate/.test(t) && /NewEvol/.test(t) && soc.some((x) => x.p === '/api/soc/fortimanager/setup' && x.body && x.body.ip === '10.20.0.1'), 'FortiGate syslog: the FortiOS lines for its IP');
    await p.click('#ss-reg'); await p.waitForFunction(() => /Registered as fgt-fgt-hq-syn - now paste the commands on the FortiGate/.test(document.getElementById('ss-msg').textContent));
    ok(soc.some((x) => x.p === '/api/soc/onboard/sources' && x.m === 'POST' && x.body && x.body.kind === 'fortigate' && x.body.match_ip === '10.20.0.1'), 'FortiGate syslog: a FortiGate log source for its IP');
    await p.click('#ss-sflow'); await p.waitForSelector('#ss-panel h3'); t = await p.textContent('#ss-panel');
    ok(/NetFlow v9 - FortiOS 7\.2 and later/.test(t) && /Older FortiOS/.test(t) && /set netflow-sampler both/.test(t) && /sFlow instead/.test(t), 'FortiGate flows: NetFlow v9 in both forms, the interfaces, sFlow as the alternative');
    if (await p.$('#ss-allow')) { await p.click('#ss-allow'); await p.waitForTimeout(300); }
    ok(soc.some((x) => x.p === '/api/soc/netflow/exporters' && x.body && x.body.ip === '10.20.0.1' && x.body.sampling === undefined), 'FortiGate flows: allowed as an exporter (NetFlow is not sampled)'); await p.close();
    // an H3C switch read by SNMP: Add SSH login on its scan result - found in the network inventory by IP or added, the login, the key, the read
    soc.length = 0; DEV['snmp-sw-syn'] = { id: 'snmp-sw-syn', ip: '10.99.0.30', vendor: 'h3c-comware' }; LIST.push(DEV['snmp-sw-syn']);
    p = await open(); await p.selectOption('#site', { index: 1 }); await p.fill('#appr', 'it.manager.syn'); await p.fill('#soc', 'soc.lead.syn');
    await p.evaluate(() => { document.getElementById('f').insertAdjacentHTML('afterend', '<button type="button" class="pri" id="ss-login" data-ip="10.99.0.30" data-nm="ACC-SW-SYN" data-vend="h3c-comware">Add SSH login</button><div id="ss-panel"></div>'); });
    await p.click('#ss-login'); await p.waitForSelector('#sl-go'); ok(/network-operator/.test(await p.textContent('#ss-panel')), 'Add SSH login: what the user must be');
    await p.fill('#sl-u', 'bad user'); await p.click('#sl-go'); ok(/SSH user: letters/.test(await p.textContent('#sl-out')) && !soc.some((x) => /credentials$/.test(x.p)), 'a bad user: refused, nothing sent');
    await p.fill('#sl-u', 'zyb-ro'); await p.fill('#sl-p', 'Synthetic-Ssh-4'); await p.click('#sl-go'); await p.waitForSelector('#sl-yes');
    ok(!soc.some((x) => x.m === 'POST' && x.p === '/api/soc/netops/devices'), 'already in the network inventory (by IP): not added again');
    ok(soc.some((x) => x.p === '/api/soc/netops/devices/snmp-sw-syn/credentials' && x.body.ssh.username === 'zyb-ro' && !x.body.snmp), 'the SSH login saved on the switch found by IP');
    ok(await p.textContent('#sl-fp') === FP && !soc.some((x) => /ssh\/trust$|\/read$/.test(x.p)), 'the key shown; nothing trusted or read yet');
    await p.click('#sl-yes'); await p.waitForSelector('#sl-out .pill.ok');
    ok(/96 ports, 14 VLANs/.test(await p.textContent('#sl-out')) && soc.some((x) => x.p === '/api/soc/netops/devices/snmp-sw-syn/ssh/trust') && !!(await p.$('#sl-out #ss-syslog')), 'trusted, read; then Syslog / sFlow offered');
    // a switch not in the network inventory yet: added there with the approval
    soc.length = 0; await p.evaluate(() => { document.getElementById('ss-panel').insertAdjacentHTML('afterend', '<button type="button" class="pri" id="ss-login2" data-ip="10.99.0.31" data-nm="NEW SW SYN" data-vend="h3c-comware">x</button>'); const b = document.getElementById('ss-login'); if (b) b.remove(); document.getElementById('ss-login2').id = 'ss-login'; });
    await p.click('#ss-login'); await p.waitForSelector('#sl-go'); await p.fill('#sl-u', 'zyb-ro'); await p.fill('#sl-p', 'Synthetic-Ssh-5'); await p.click('#sl-go'); await p.waitForSelector('#sl-yes');
    const nd = soc.find((x) => x.m === 'POST' && x.p === '/api/soc/netops/devices'); ok(nd && nd.body.id === 'new-sw-syn' && nd.body.ip === '10.99.0.31' && nd.body.vendor === 'h3c-comware' && nd.body.poll.snmp === false && /Approved by it\.manager\.syn/.test(nd.body.notes), 'not in the inventory yet: added with the approval');
    await p.click('#sl-no'); ok(/Key not trusted/.test(await p.textContent('#sl-out')) && !soc.some((x) => /ssh\/trust$/.test(x.p)), 'It does not match: nothing trusted'); await p.close();
    // a FortiGate: Add API key - the API admin lines, the key, the certificate confirmed in the page and pinned with it, a poll (never SSH)
    soc.length = 0; p = await open(); await p.selectOption('#dvend', 'fortigate'); await p.dispatchEvent('#dvend', 'change'); await p.selectOption('#site', { index: 1 }); await p.fill('#appr', 'it.manager.syn'); await p.fill('#soc', 'soc.lead.syn');
    await p.evaluate(() => { document.getElementById('f').insertAdjacentHTML('afterend', '<button type="button" class="pri" id="ss-apikey" data-ip="10.20.0.1" data-nm="FGT-HQ-SYN">Add API key</button><div id="ss-panel"></div>'); });
    await p.click('#ss-apikey'); await p.waitForSelector('#ak-go');
    ok(/config system api-user/.test(await p.textContent('#ss-panel')) && /execute api-user generate-key zyb-ro/.test(await p.textContent('#ss-panel')), 'the read-only API admin lines');
    await p.fill('#ak-t', 'short'); await p.click('#ak-go'); ok(/API key: the 20-64/.test(await p.textContent('#ak-out')) && !soc.some((x) => /tls\/peek$/.test(x.p)), 'a bad key: refused, nothing sent');
    await p.fill('#ak-t', 'SyntheticFortiKey0123456789ab'); await p.fill('#ak-p', '8443'); await p.click('#ak-go'); await p.waitForSelector('#ak-yes');
    const nf = soc.find((x) => x.m === 'POST' && x.p === '/api/soc/netops/devices'); ok(nf && nf.body.vendor === 'fortigate' && nf.body.role === 'firewall' && nf.body.ip === '10.20.0.1' && /Approved by it\.manager\.syn/.test(nf.body.notes), 'not in the inventory yet: added as a FortiGate firewall with the approval');
    ok(await p.textContent('#ak-fp') === 'CD:'.repeat(31) + 'CD' && soc.some((x) => /tls\/peek$/.test(x.p) && x.body.port === 8443) && !soc.some((x) => /credentials$/.test(x.p)), 'the certificate on its admin port shown; the key not saved yet');
    await p.click('#ak-yes'); await p.waitForSelector('#ak-out .pill');
    const ac = soc.find((x) => /credentials$/.test(x.p)); ok(ac && ac.body.api.token === 'SyntheticFortiKey0123456789ab' && ac.body.api.fingerprint256 === 'CD:'.repeat(31) + 'CD' && ac.body.api.port === 8443 && !ac.body.ssh, 'the key saved with the certificate pinned and its port');
    ok(/read over the API/.test(await p.textContent('#ak-out')) && soc.some((x) => x.m === 'POST' && x.p === '/api/soc/netops/devices' && x.body.poll && x.body.poll.api === true), 'API polling on, read'); await p.close();
    ok(!dialogs, 'no browser pop-ups'); ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); await e.close(); }
  console.log((bad ? 'FAILED ' : 'ok ') + (n - bad) + '/' + n + ' add-server network checks'); process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
