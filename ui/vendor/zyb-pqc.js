// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
/* Post-quantum readiness and TLS status, shared by the pages that show it (Operations Command, Network Estate, AI SOC Engineer) - READ ONLY.
 * From GET /api/itam/certs/pqc/summary (engine/pqc.js): crypto assets read / not read, % quantum-vulnerable / hybrid-PQ / PQ,
 * high-priority vulnerable assets (score >= 70), long-lifetime data on vulnerable crypto, TLS grades F / C and endpoints still
 * accepting TLS 1.0 / 1.1, network counts (IPsec tunnels on classical-only DH, SSH host-key types), the roadmap phase.
 * COUNTS ONLY - no host, subject, owner or note is in the summary or put in it. A figure not read is null, never 0.
 *   zybPqc.load()        → Promise<summary | null>   (null when not installed, refused or failed: the caller hides its card)
 *   zybPqc.summary(v)    → null | { configured, read, state, tone, note, tile{v,sub,tone}, kpis, network, findings[{sev,t,todo,page}], attention, page }
 *   kpis also carry the TLS grades A / B (tls_a, tls_b), internet-facing vulnerable assets and vendor support not yet recorded (CISO Dashboard)
 * Tone: red for any F grade; amber for high-priority vulnerable assets; C grades and TLS 1.0 / 1.1 are listed (low); post-quantum
 * simply not deployed yet is NOT red - that is expected today. */
(function () {
  'use strict';
  var MEMO = null;
  function pg(h) { return typeof window.zybPageFor === 'function' ? window.zybPageFor(h) : h; }
  // one request for the callers at the same moment; a result kept 90 s in this page's memory only; a failure (null) is not kept
  function load(o) {
    if (MEMO && !(o && o.fresh) && (MEMO.p || Date.now() - MEMO.at < 90000)) return MEMO.p || Promise.resolve(MEMO.v);
    var m = { at: Date.now() };
    m.p = new Promise(function (ok) { var x = new XMLHttpRequest(); x.open('GET', '/api/itam/certs/pqc/summary'); x.withCredentials = true; x.timeout = 45000; x.zybQuiet = true;
      x.onload = function () { var j = null; try { j = JSON.parse(x.responseText); } catch (e) { j = null; /* not readable: no post-quantum status */ } ok(x.status >= 200 && x.status < 300 ? j : null); };
      x.onerror = x.ontimeout = function () { ok(null); /* IT Asset Management did not answer: the page shows no post-quantum status */ }; x.send(); })
      .then(function (v) { m.v = v; m.at = Date.now(); m.p = null; if (v == null && MEMO === m) MEMO = null; return v; });
    MEMO = m; return m.p;
  }
  var num = function (x) { return typeof x === 'number' && isFinite(x) ? x : null; };
  var nr = function (x) { return x == null ? 'not read' : String(x); };
  var pct = function (x) { return x == null ? 'not read' : x + '%'; };
  function summary(v) {
    if (!v || typeof v !== 'object') return null;
    var page = pg('pqc-readiness.html'), A = v.assets || {}, T = v.tls || null, P = v.pct || null, R = v.roadmap || null, N = v.network || {};
    var tlsRead = !!(T && T.graded);
    var k = { assets_read: num(A.read), assets_not_read: num(A.not_read), managed: num(A.managed), vulnerable_pct: P ? num(P.vulnerable) : null, hybrid_pct: P ? num(P.hybrid) : null, pq_pct: P ? num(P.pq) : null,
      high_priority: num(v.high_priority_vulnerable), long_lifetime: num(v.long_lifetime_vulnerable), tls_endpoints: T ? num(T.endpoints) : null, tls_graded: T ? num(T.graded) : null,
      tls_f: tlsRead ? num(T.F) : null, tls_c: tlsRead ? num(T.C) : null, tls_legacy: tlsRead ? num(T.legacy_tls) : null, sources_not_read: num(v.sources_not_read),
      tls_a: tlsRead ? num(T.A) : null, tls_b: tlsRead ? num(T.B) : null, internet_vulnerable: num(v.internet_vulnerable),
      vendor_products: v.vendor_support ? num(v.vendor_support.products) : null, vendor_missing: v.vendor_support ? num(v.vendor_support.missing) : null,
      phase: R ? num(R.phase) : null, phase_name: R ? String(R.name || '') : '', phase_progress: R ? num(R.progress) : null, phases: R ? num(R.of) : null };
    var ip = N.ipsec || null, ss = N.ssh || null;
    var network = { ipsec_tunnels: ip ? num(ip.tunnels) : null, ipsec_classical_only: ip ? num(ip.classical_only) : null, ipsec_hybrid: ip ? num(ip.hybrid) : null,
      ssh_services: ss ? num(ss.services) : null, ssh_by_host_key: ss && ss.by_host_key ? ss.by_host_key : null, ssh_hybrid_kex: ss ? num(ss.hybrid_kex) : null, ssh_kex_not_read: ss ? num(ss.kex_not_read) : null };
    if (!v.read && !tlsRead) return { configured: false, read: false, state: 'not read yet', tone: '', note: v.guidance || 'Nothing read yet - run a TLS scan on Certificates → TLS checks and connect the sources (SIEM, Azure, the Windows agent on the CA).',
      tile: { v: 'not read yet', sub: 'run a TLS scan, connect sources', tone: '' }, kpis: k, network: network, findings: [], attention: [], page: page };
    var F = [];
    if (k.tls_f) F.push({ sev: 'high', t: k.tls_f + ' TLS endpoint(s) graded F', todo: 'Open TLS checks on Certificates: each F names its reason (SSL 3.0, RC4 / NULL / EXPORT, no TLS 1.2+, MD5, RSA < 1024) and the fix for the device', page: pg('certificates.html') + '#tls' });
    if (k.high_priority) F.push({ sev: 'medium', t: k.high_priority + ' high-priority asset(s) on quantum-vulnerable cryptography (score ≥ 70)', todo: 'See the priority list on Post-Quantum Readiness: plan hybrid key exchange where the vendor supports it', page: page });
    if (k.tls_legacy) F.push({ sev: 'low', t: k.tls_legacy + ' TLS endpoint(s) still accept TLS 1.0 / 1.1', todo: 'Propose the fix on Certificates → TLS checks (a second person approves; the next scan verifies)', page: pg('certificates.html') + '#tls' });
    if (k.tls_c) F.push({ sev: 'low', t: k.tls_c + ' TLS endpoint(s) graded C', todo: 'Open TLS checks for the reasons', page: pg('certificates.html') + '#tls' });
    if (k.long_lifetime) F.push({ sev: 'low', t: k.long_lifetime + ' long-lifetime asset(s) on vulnerable cryptography (harvest now, decrypt later)', todo: 'Review the data lifetime on Post-Quantum Readiness', page: page });
    var tone = k.tls_f ? 'bad' : k.high_priority ? 'warn' : 'ok';
    var state = tone === 'bad' ? 'TLS grade F' : tone === 'warn' ? 'needs a look' : 'on track';
    var sub = (k.vulnerable_pct == null ? 'crypto not read' : pct(k.vulnerable_pct) + ' quantum-vulnerable') + ' · TLS F ' + nr(k.tls_f) + ', C ' + nr(k.tls_c);
    return { configured: true, read: !!v.read, at: v.at || null, state: state, tone: tone, note: v.read ? '' : (v.guidance || ''),
      tile: { v: k.assets_read == null ? 'not read' : String(k.assets_read), sub: 'crypto assets read · ' + sub, tone: tone }, kpis: k, network: network,
      line: nr(k.assets_read) + ' crypto asset(s) read, ' + nr(k.assets_not_read) + ' not read · ' + pct(k.vulnerable_pct) + ' vulnerable / ' + pct(k.hybrid_pct) + ' hybrid / ' + pct(k.pq_pct) + ' PQ · high priority ' + nr(k.high_priority)
        + ' · TLS F ' + nr(k.tls_f) + ', C ' + nr(k.tls_c) + ', TLS 1.0/1.1 ' + nr(k.tls_legacy) + (k.phase ? ' · roadmap phase ' + k.phase + ' of ' + nr(k.phases) + ' (' + k.phase_name + (k.phase_progress == null ? '' : ', ' + k.phase_progress + '%') + ')' : ''),
      findings: F, attention: F.filter(function (f) { return f.sev !== 'low'; }), page: page };
  }
  window.zybPqc = { load: load, summary: summary };
})();
