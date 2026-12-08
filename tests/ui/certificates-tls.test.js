// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Certificates -> TLS checks (certificates.html#tls, vendor/zyb-certtls.js) against the REAL ITAM engine (cert-tls.js, tls-probe.js,
// pyengine/tls_rules.py) and REAL local TLS servers with a SYNTHETIC self-signed certificate made here: before a scan the page says
// what to do; an operator scans and sees A (modern), C (TLS 1.0 / 1.1, CBC, static RSA) and "not read" (closed port) - never
// graded; the detail lists the protocol / cipher / group matrix, what this OpenSSL cannot test (not shown as refused), the
// reasons with the fix for the device kind; "Propose fix" records a MANUAL plan, the proposer cannot approve it, a different
// operator does; the fleet card says the SIEM is not linked; the admin policy saves; a viewer gets no scan, no propose, no
// owner; a hostile label stays text; no page errors.
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node certificates-tls.test.js
const http = require('http'), https = require('https'), tls = require('tls'), net = require('net'), fs = require('fs'), os = require('os'), path = require('path');
const { execFileSync } = require('child_process');
const ITAM = path.join(__dirname, '..', '..', 'backend', 'itam'), DASH = path.join(__dirname, '..', '..', 'ui');
const H = require(path.join(ITAM, 'tests', 'helpers'));
const { probeEndpoint } = require(path.join(ITAM, 'engine', 'tls-probe'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror=window.__xss=1>';

function cert(dir) {
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-nodes', '-days', '2', '-subj', '/CN=tls-page.example.com', '-keyout', path.join(dir, 'k.pem'), '-out', path.join(dir, 'c.pem')], { stdio: 'ignore' });
  return { key: fs.readFileSync(path.join(dir, 'k.pem')), cert: fs.readFileSync(path.join(dir, 'c.pem')) };
}
const listen = (s) => new Promise((r) => s.listen(0, '127.0.0.1', () => r(s.address().port)));

(async () => {
  try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); } catch (e) { console.log('SKIP no openssl CLI'); process.exit(0); }
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tls-page-')), c = cert(tmp);
  const modern = https.createServer({ key: c.key, cert: c.cert, minVersion: 'TLSv1.2', maxVersion: 'TLSv1.3', ciphers: 'ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256', honorCipherOrder: true }, (q, r) => { r.setHeader('Strict-Transport-Security', 'max-age=31536000'); r.end('synthetic'); });
  const legacy = tls.createServer({ key: c.key, cert: c.cert, minVersion: 'TLSv1', maxVersion: 'TLSv1.2', ciphers: 'ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA:AES128-SHA:@SECLEVEL=0' }, (s) => s.end());
  for (const s of [modern, legacy]) s.on('tlsClientError', () => { /* the probe's refused offers end here on purpose */ });
  const pm = await listen(modern), pl = await listen(legacy);
  const closed = net.createServer(), pc = await listen(closed); await new Promise((r) => closed.close(r));

  const e = await H.startApp({ noAi: true });
  require(path.join(ITAM, 'engine/duty')).registerDuty(e.app.srv, e.app, { noTimer: true, python: process.env.PYTHON || 'python3',
    readCert: async (h) => ({ ok: true, subject: h, issuer: 'Synthetic CA', names: [h], name_ok: true, trusted: false, self_signed: true, not_after: Date.now() + 90 * 864e5, not_after_iso: '2027-03-01', key_type: 'rsa', key_bits: 2048, serial: 'AB01', fingerprint: 'AA:BB' }),
    tlsProbe: (h, p, sni, o) => probeEndpoint(h, p, sni, Object.assign({}, o, { http: true })), tlsSiem: async () => ({ _down: 'the SIEM link is not configured (synthetic)' }) });
  const ADM = { user: 'syed', role: 'admin' };
  let WHO = { user: 'nora.syn', role: 'operator' };
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (cd, b) => { res.writeHead(cd, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b)); };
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
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/certificates.html?standalone=1#tls';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch(), errs = [];
  const has = (p, sel, re, t) => p.waitForFunction((a) => new RegExp(a[1]).test((document.querySelector(a[0]) || {}).textContent || ''), [sel, re.source], { timeout: t || 15000 }).then(() => true, () => false);
  try {
    const p = await browser.newPage({ viewport: { width: 1400, height: 1000 } }); p.on('pageerror', (x) => errs.push(x.message)); p.on('dialog', (d) => d.accept(d.defaultValue() || 'synthetic reason'));
    // the path the page uses
    const probe = await e.req('GET', '/certs/tls', { user: 'nora.syn', role: 'operator' });
    if (probe.status !== 200) throw new Error('GET /certs/tls ' + probe.status + ' ' + JSON.stringify(probe.json));
    await p.goto(url);
    ok(await has(p, '#tlsv', /No certificate endpoint|add.*endpoint|Nothing/i), 'empty state says what to do: ' + (await p.textContent('#tlsv')).slice(0, 200));
    ok(await has(p, '#tlsv', /Nothing read yet - connect FortiManager/) && await has(p, '#tlsv', /not read/), 'fleet: nothing read, says what to connect, each source labelled');
    for (const b of [{ host: '127.0.0.1', port: pm, sni: 'tls-page.example.com', owner: 'web-team@example.com', deploy_target: 'linux-nginx', label: 'web ' + XSS },
      { host: '127.0.0.1', port: pl, deploy_target: 'iis', label: 'legacy.example.com' }, { host: '127.0.0.1', port: pc, label: 'gone.example.com' }]) {
      const r = await e.req('POST', '/certs/endpoints', { body: b, user: 'nora.syn', role: 'operator' }); if (r.status !== 200) throw new Error(JSON.stringify(r.json));
    }
    await p.reload(); await p.waitForSelector('[data-tla="scan"]');
    ok(await has(p, '#tlsv', /Not read \/ not scanned/) && (await p.$$('#tlsv tr[data-tlr]')).length === 3, 'three endpoints, not scanned yet');
    await p.click('[data-tla="scan"]');
    ok(await p.waitForFunction(() => (document.querySelectorAll('#tlsv tr[data-tlr] .badge.bg-green, #tlsv tr[data-tlr] .badge.bg-orange').length >= 2), null, { timeout: 90000 }).then(() => true, () => false), 'scan graded the two live endpoints');
    const tx = (await p.textContent('#tlsv')).replace(/\s+/g, ' ');
    ok(/legacy\.example\.com/.test(tx) && /TLS 1\.0/.test(tx) && /not read/i.test(tx), 'C names TLS 1.0; the closed port is not read: ' + tx.slice(0, 400));
    ok(!(await p.evaluate(() => window.__xss)) && !(await p.$('#tlsv img')) && tx.includes('<img src=x'), 'a hostile label stays text');
    ok(/This server: Node .*OpenSSL/.test(tx), 'the local OpenSSL is shown');
    // filter tiles
    await p.click('[data-tlf="C"]'); ok((await p.$$('#tlsv tr[data-tlr]')).length === 1, 'grade C tile filters'); await p.click('[data-tlf="C"]');
    await p.fill('#tlsq', 'gone'); ok((await p.$$('#tlsv tr[data-tlr]')).length === 1, 'search'); await p.fill('#tlsq', '');
    // the closed port: never graded, never "refused"
    const rows = await p.$$eval('#tlsv tr[data-tlr]', (a) => a.map((r) => r.textContent.replace(/\s+/g, ' ')));
    ok(rows.some((r) => /gone\.example\.com/.test(r) && /not graded/.test(r)), 'the unreachable endpoint is not graded');
    // the legacy detail: matrix, not testable, reasons with the IIS fix, propose
    const legacyId = await p.$$eval('#tlsv tr[data-tlr]', (a) => (a.find((r) => /legacy\.example\.com/.test(r.textContent)) || {}).dataset.tlr);
    await p.click('#tlsv tr[data-tlr="' + legacyId + '"] td');
    ok(await has(p, '#zd-b', /Protocols/) && await has(p, '#zd-b', /TLS 1\.3 key exchange groups/) && await has(p, '#zd-b', /SCHANNEL/), 'detail: matrix and the IIS fix (SCHANNEL)');
    const zd = (await p.textContent('#zd-b')).replace(/\s+/g, ' ');
    ok(/not testable here/.test(zd) && /Not tested/.test(zd) && !/SSL 3\.0: refused/.test(zd), 'what this OpenSSL cannot offer is "not testable here", never refused');
    ok(/Cipher order: .* · OCSP stapling: .* · HSTS: .* · Certificate: rsa 2048/.test(zd), 'order, stapling, HSTS and the certificate signature listed');
    await p.click('#zd-b [data-tlpropose="tls10"]');
    ok(await has(p, '#tlsv', /Fix plans \(manual, four-eyes\)/) && await has(p, '#tlsv', /Proposed - waiting for a second person/), 'a manual plan proposed');
    ok(!(await p.$('#tlsv [data-tlp="approve"]')), 'the proposer cannot approve their own plan');
    WHO = { user: 'omar.syn', role: 'operator' }; await p.reload(); await p.waitForSelector('#tlsv [data-tlp="approve"]');
    await p.click('#tlsv [data-tlp="approve"]');
    ok(await has(p, '#tlsv', /Approved - make the change/), 'a different operator approves');
    await p.click('#tlsv [data-tlp="done"]');
    ok(await has(p, '#tlsv', /Done - waiting for the next scan/), 'marked done; the next scan verifies (the device is unchanged, so it stays done)');
    const aud = e.app.store.auditTail(500).map((a) => a.action);
    ok(['certs.tls.scan', 'certs.tls.plan.propose', 'certs.tls.plan.approve', 'certs.tls.plan.done'].every((x) => aud.includes(x)), 'audited: ' + aud.filter((x) => /tls/.test(x)).join(','));
    // admin policy
    WHO = ADM; await p.reload(); await p.waitForSelector('[data-tla="policy"]'); await p.click('[data-tla="policy"]'); await p.waitForSelector('#tlpf');
    await p.check('#tlpf [name=hsts_internal]'); await p.fill('#tlpf [name=every_hours]', '48');
    await p.fill('#tlpf [name=exclusions]', legacyId + ' static_rsa | appliance replaced next quarter (synthetic)');
    await Promise.all([p.waitForResponse((r) => /certs\/tls\/policy$/.test(r.url())), p.click('#tlpf [type=submit]')]);
    const pol = (await e.req('GET', '/certs/tls', { user: 'syed', role: 'admin' })).json.policy;
    ok(pol.hsts_internal === true && pol.every_hours === 48 && pol.exclusions.length === 1 && pol.exclusions[0].checks[0] === 'static_rsa', 'the admin policy saved: ' + JSON.stringify(pol));
    // operator cannot change the policy; viewer: no scan, no propose, no owner
    WHO = { user: 'nora.syn', role: 'operator' }; await p.reload(); await p.waitForSelector('[data-tla="scan"]');
    ok(!(await p.$('[data-tla="policy"]')), 'no Policy button for an operator');
    WHO = { user: 'vera.syn', role: 'viewer' }; await p.reload(); await p.waitForSelector('#tlsv tr[data-tlr]');
    ok(!(await p.$('[data-tla="scan"]')) && !(await p.$('[data-tlp]')), 'a viewer cannot scan or decide');
    ok(!/web-team@example\.com/.test(await p.textContent('#tlsv')), 'a viewer sees no owner');
    await p.click('#tlsv tr[data-tlr="' + legacyId + '"] td'); await has(p, '#zd-b', /Protocols/);
    ok(!(await p.$('#zd-b [data-tlpropose]')) && !(await p.$('#zd-b [data-tla="scan-one"]')), 'a viewer gets no Propose fix / scan');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); modern.close(); legacy.close(); await e.close(); fs.rmSync(tmp, { recursive: true, force: true }); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n);
  process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
