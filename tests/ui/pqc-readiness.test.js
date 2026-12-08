// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Post-Quantum Readiness (pqc-readiness.html, vendor/zyb-pqcpage.js) against the REAL ITAM engine (pqc.js, cert-tls.js,
// pyengine/pqc_rules.py + tls_rules.py) with a stubbed TLS probe, SIEM crypto facts, Azure data stores and Microsoft 365 -
// SYNTHETIC data only (example.com, 192.0.2.x): nothing read -> what to connect, never a 0% that looks safe; then the CBOM with
// every source, the headline, the priority list with named points, the filters (kind, status, priority, lifetime, search), the
// five roadmap phases, the standards; an operator records a data lifetime, vendor support and a milestone (each audited); a
// viewer can change nothing; a hostile device name stays text; the AI is off without a key; menu and installer; no page errors.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node pqc-readiness.test.js
const http = require('http'), fs = require('fs'), path = require('path');
const ITAM = path.join(__dirname, '..', '..', 'backend', 'itam'), DASH = path.join(__dirname, '..', '..', 'ui');
const H = require(path.join(ITAM, 'tests', 'helpers'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.__xss=1>';

const G = (pq) => ({ x25519: { state: 'accepted' }, p256: { state: 'accepted' }, p384: { state: 'refused' }, x25519mlkem768: { state: pq ? 'accepted' : 'refused' }, p256mlkem768: { state: 'refused' } });
const scan = (pq) => ({ ok: true, at: Date.now(), protocols: { ssl3: { state: 'not-testable', why: 'x' }, tls10: { state: 'refused' }, tls11: { state: 'refused' }, tls12: { state: 'accepted', cipher: 'ECDHE-RSA-AES128-GCM-SHA256' }, tls13: { state: 'accepted', cipher: 'TLS_AES_256_GCM_SHA384' } },
  suites: { ecdhe_aead: { state: 'accepted', cipher: 'ECDHE-RSA-AES128-GCM-SHA256' }, ecdhe_cbc: { state: 'refused' }, dhe: { state: 'refused' }, static_rsa: { state: 'refused' }, '3des': { state: 'not-testable' }, rc4: { state: 'not-testable' }, null: { state: 'refused' }, export: { state: 'not-testable' } },
  groups: G(pq), hybrid_pq: pq ? 'yes' : 'no', order: { state: 'server' }, ocsp_stapled: false, cert: { key_alg: 'rsa', key_bits: 2048, sig_alg: 'sha256WithRSAEncryption' }, hsts: { state: 'present', max_age: 31536000 } });
const FACTS = { fortigate: { read: true, at: '2026-12-01T00:00:00Z', devices: [{ id: 'FGT-SYN-1', name: 'fgt-hq-syn', ip: '192.0.2.10', global: {}, sslvpn: null, unread: {},
  phase1: [{ name: 'to-dr-syn', interface: 'wan1', 'ike-version': '2', proposal: 'aes256-sha256', dhgrp: '14', addke: [], authmethod: 'psk', 'remote-gw': '192.0.2.20' },
    { name: 'to-branch-syn', interface: 'wan1', 'ike-version': '2', proposal: 'aes256gcm-prfsha384', dhgrp: '20', addke: ['36'], authmethod: 'signature', 'remote-gw': '192.0.2.30' }],
  phase2: [{ name: 'p2-dr', phase1name: 'to-dr-syn', proposal: 'aes256-sha256', dhgrp: '14', pfs: 'enable' }] }] },
ssh: { read: true, devices: [{ id: 'NET-1', name: 'core-sw-syn ' + XSS, ip: '192.0.2.50', vendor: 'h3c-comware', host_key_type: 'ssh-rsa', host_key_bits: 2048, kex: 'curve25519-sha256', cipher: 'aes128-ctr', trusted_at: '2026-11-01T00:00:00Z', why: '' },
  { id: 'NET-2', name: 'old-sw-syn', ip: '192.0.2.52', vendor: 'cisco-ios', host_key_type: null, host_key_bits: null, kex: null, cipher: null, trusted_at: null, why: 'the SSH host key is not trusted yet' }] } };
const AZ = { read: true, at: '2026-12-01T00:00:00Z', kind_labels: { storage: 'Storage account', backup_vault: 'Backup vault' }, rows: [
  { id: '/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/rg-syn/providers/microsoft.storage/storageaccounts/stsyn', name: 'stsyn', kind: 'storage', tls_min: 'TLS1_2', encryption: { cmk: false }, public: true, location: 'uaenorth' },
  { id: '/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/rg-syn/providers/microsoft.recoveryservices/vaults/bvsyn', name: 'bvsyn', kind: 'backup_vault', tls_min: null, encryption: { cmk: null }, public: false, location: 'uaenorth' }] };

(async () => {
  let FACTS_ON = false;
  const e = await H.startApp({ noAi: true });
  require(path.join(ITAM, 'engine/duty')).registerDuty(e.app.srv, e.app, { noTimer: true, python: process.env.PYTHON || 'python3',
    readCert: async (h) => ({ ok: true, subject: h, issuer: 'Synthetic CA', names: [h], name_ok: true, trusted: true, self_signed: false, not_after: Date.now() + 90 * 864e5, not_after_iso: '2027-03-01', key_type: 'rsa', key_bits: 2048, serial: 'S' + h.length, fingerprint256: 'FP' }),
    certSiem: async () => ({ _down: 'the SIEM link is not configured (synthetic)' }), tlsProbe: async (h) => scan(h.startsWith('pq')),
    tlsSiem: async (p) => (FACTS_ON && p === '/netops/crypto-facts' ? FACTS : { _down: 'the SIEM link is not configured (synthetic)' }) });
  let WHO = { user: 'nora.syn', role: 'operator' };
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, WHO);
    if (u.pathname.startsWith('/api/itam/')) {
      const h = Object.assign({}, req.headers, { 'x-sentra-proxy-secret': H.SECRET, 'x-auth-user': WHO.user, 'x-auth-role': WHO.role });
      const up = http.request({ host: '127.0.0.1', port: e.port, method: req.method, path: req.url, headers: h }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
      req.pipe(up); return;
    }
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not in this test' });
    const f = path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/pqc-readiness.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  const has = (p, sel, re, t) => p.waitForFunction((a) => new RegExp(a[1]).test((document.querySelector(a[0]) || {}).textContent || ''), [sel, re.source], { timeout: t || 15000 }).then(() => true, () => false);
  const rowsN = (p) => p.$$eval('#pq tr[data-row]', (a) => a.filter((r) => r.closest('table') && /Lifetime/.test(r.closest('table').textContent)).length);
  try {
    const p = await browser.newPage({ viewport: { width: 1400, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept('synthetic evidence'));
    // nothing read: what to connect, sources not read, no percentage that looks safe
    await p.goto(url);
    ok(await has(p, '#pq', /Nothing read yet - add certificate endpoints and run TLS checks/), 'nothing read: what to connect');
    let tx = (await p.textContent('#pq')).replace(/\s+/g, ' ');
    ok(/not read/.test(tx) && !/\b100%/.test(tx) && /Nothing to prioritise until assets are read/.test(tx), 'sources not read; no 100% safe; nothing to prioritise');
    ok((await p.$$('[data-ms]')).length >= 5 && /1\. Inventory/.test(tx) && /5\. PQC certificates and PKI/.test(tx), 'the five roadmap phases with milestones');
    ok(/FIPS 203/.test(tx) && /FIPS 204/.test(tx) && /FIPS 205/.test(tx) && /NIST IR 8547/.test(tx) && /NCA/.test(tx), 'the standards panel');
    // read: endpoints scanned, SIEM facts, Azure, Microsoft 365
    for (const b of [{ host: 'pq.example.com', port: 443, deploy_target: 'linux-nginx' }, { host: 'portal.example.com', port: 443, deploy_target: 'fortigate', critical: true }, { host: 'never.example.com', port: 8443 }]) {
      const r = await e.req('POST', '/certs/endpoints', { body: b, user: 'nora.syn', role: 'operator' }); if (r.status !== 200) throw new Error(JSON.stringify(r.json));
    }
    await e.app.addons.certTls.startScan('CE-0001', WHO); await e.app.addons.certTls.startScan('CE-0002', WHO);
    FACTS_ON = true; e.app.addons.azureCloud = { dataStores: () => AZ }; e.app.store.collection('exo_cfg').put({ id: 'cfg', organization: 'example.onmicrosoft.com' });
    await e.app.addons.certTls.fleet(true);   // the facts are cached 10 minutes: read them again now that the SIEM answers
    await p.reload();
    ok(await has(p, '#pq', /Cryptographic inventory \(CBOM\)/) && await p.waitForFunction(() => document.querySelectorAll('#pq tr[data-row]').length > 4, null, { timeout: 15000 }).then(() => true, () => false), 'the CBOM is drawn');
    tx = (await p.textContent('#pq')).replace(/\s+/g, ' ');
    const kinds = await p.$$eval('#fkind option', (a) => a.map((o) => o.value).filter(Boolean));
    ok(['tls-endpoint', 'ssh', 'ipsec', 'azure-store', 'backup', 'saas'].every((k) => kinds.includes(k)), 'every source in the CBOM: ' + kinds.join(','));
    ok(/Quantum-vulnerable · \d+ asset/.test(tx) && /Hybrid PQ · \d+ asset/.test(tx) && /Managed by Microsoft|managed by the vendor/.test(tx), 'headline by status; Microsoft 365 managed, not scored');
    ok(/What to do first/.test(tx) && /\+\d+/.test(tx), 'the priority list with named points');
    ok(!(await p.evaluate(() => window.__xss)) && !(await p.$('#pq img')) && tx.includes('<img src=x'), 'a hostile device name stays text');
    // filters
    const all = await rowsN(p);
    await p.selectOption('#fkind', 'ipsec'); const ipn = await rowsN(p);
    ok(ipn >= 2 && ipn < all && (await p.$$eval('#pq tr[data-row]', (a) => a.filter((r) => /IPsec/i.test(r.textContent)).length)) >= 2, 'kind filter: IPsec only (' + ipn + ' of ' + all + ')');
    await p.selectOption('#fkind', ''); await p.selectOption('#fstatus', 'hybrid');
    const hy = await p.$$eval('#pq tr[data-row]', (a) => a.filter((r) => r.closest('table') && /Lifetime/.test(r.closest('table').textContent)).map((r) => r.textContent));
    ok(hy.length >= 2 && hy.every((t) => /Hybrid PQ/.test(t)), 'status filter: hybrid (the X25519MLKEM768 endpoint and the IKEv2 ML-KEM tunnel)');
    await p.selectOption('#fstatus', ''); await p.selectOption('#fpri', 'high'); const hi = await rowsN(p); await p.selectOption('#fpri', '');
    ok(hi < all, 'priority filter');
    await p.fill('#fq', 'portal'); ok((await rowsN(p)) === 1, 'search'); await p.fill('#fq', '');
    // an operator records the data lifetime of the vulnerable endpoint
    const key = await p.$$eval('#pq tr[data-row]', (a) => (a.find((r) => /portal\.example\.com/.test(r.textContent)) || {}).dataset.row);
    await p.click('#pq tr[data-row="' + key + '"] td'); await p.waitForSelector('#pqlf');
    ok(await has(p, '#zd-b', /Priority \d+/) && await has(p, '#zd-b', /quantum-vulnerable/), 'detail: algorithms with their class, the priority points');
    await p.selectOption('#pqlf [name=lifetime]', 'very_long'); await p.selectOption('#pqlf [name=sensitivity]', 'high'); await p.fill('#pqlf [name=note]', 'claims archive 10 years (synthetic)');
    await Promise.all([p.waitForResponse((r) => /\/pqc\/lifetime$/.test(r.url())), p.click('#pqlf [type=submit]')]);
    await p.selectOption('#flife', 'very_long'); ok(await p.waitForFunction(() => document.querySelectorAll('#pq tr[data-row]').length >= 1, null, { timeout: 8000 }).then(() => true, () => false) && /portal\.example\.com/.test(await p.textContent('#pq')), 'lifetime saved and filterable'); await p.selectOption('#flife', '');
    // vendor support
    await p.waitForSelector('[data-vendor]'); const prod = await p.getAttribute('[data-vendor]', 'data-vendor'); await p.click('[data-vendor]'); await p.waitForSelector('#pqvf');
    await p.selectOption('#pqvf [name=status]', 'planned'); await p.fill('#pqvf [name=reference]', 'https://docs.example.com/release-notes'); await p.fill('#pqvf [name=note]', 'synthetic');
    await Promise.all([p.waitForResponse((r) => /\/pqc\/vendors$/.test(r.url())), p.click('#pqvf [type=submit]')]);
    ok(await has(p, '#pq', /Planned/) && await p.$eval('#pq a[href="https://docs.example.com/release-notes"]', (a) => a.rel.includes('noopener')).catch(() => false), 'vendor support recorded for ' + prod + ', its reference a safe link');
    // a milestone
    await Promise.all([p.waitForResponse((r) => /\/pqc\/milestones$/.test(r.url())), p.check('[data-ms="m1a"]')]);
    ok(await has(p, '#pq', /\(nora\.syn\)/), 'milestone recorded by name');
    const aud = e.app.store.auditTail(500).map((a) => a.action);
    ok(['pqc.lifetime', 'pqc.vendor', 'pqc.milestone'].every((x) => aud.includes(x)), 'operator inputs audited: ' + aud.filter((x) => /pqc/.test(x)).join(','));
    // the AI: off without a key - the form says so and cannot be sent
    ok(await has(p, '#pq', /Ask about crypto readiness/) && await has(p, '#pq', /AI off/) && await p.$eval('#pqaf [type=submit]', (b) => b.disabled), 'the AI ask: off without a key, the button disabled');
    // a viewer changes nothing
    WHO = { user: 'vera.syn', role: 'viewer' }; await p.reload(); await has(p, '#pq', /Cryptographic inventory/);
    ok(!(await p.$('[data-vendor]')) && !(await p.$('#pqaf')) && await p.$$eval('[data-ms]', (a) => a.length > 0 && a.every((x) => x.disabled)), 'a viewer: no Record, no ask, milestones read only');
    await p.click('#pq tr[data-row="' + key + '"] td'); await has(p, '#zd-b', /Priority/);
    ok(!(await p.$('#pqlf')), 'a viewer cannot record a lifetime');
    const nav = fs.readFileSync(path.join(DASH, 'vendor', 'zyb-nav.js'), 'utf8');
    ok(/"h": "pqc-readiness\.html"/.test(nav) && / pqc-readiness\.html /.test(fs.readFileSync(path.join(DASH, 'install-dashboards.sh'), 'utf8')), 'menu entry and installer');
    ok(!/onclick=|onchange=|onsubmit=/i.test(fs.readFileSync(path.join(DASH, 'pqc-readiness.html'), 'utf8') + fs.readFileSync(path.join(DASH, 'vendor', 'zyb-pqcpage.js'), 'utf8')), 'no inline handlers');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); await e.close(); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n);
  process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
