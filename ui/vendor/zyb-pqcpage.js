// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
/* Post-Quantum Readiness (pqc-readiness.html; GET /api/itam/pqc). The cryptographic inventory (CBOM) of what the platform READ, each
 * algorithm classified, the priority with its named points, the five-phase roadmap with computed progress and manual milestones,
 * the vendor support your team recorded, the standards. "Not read" is never shown as safe. Operators record data lifetime /
 * sensitivity, vendor support and milestones (audited). No inline handlers: delegated listeners. Every value is escaped. */
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var esc = function (s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); };
  var V = null, WHO = null, AI = null, FL = { kind: '', status: '', pri: '', life: '', q: '' };
  var STC = { vulnerable: ['Quantum-vulnerable', 'red', '#d63939'], hybrid: ['Hybrid PQ', 'teal', '#0ca678'], pq: ['Post-quantum', 'green', '#2fb344'], 'not-read': ['Not read', 'secondary', '#667382'], managed: ['Managed by Microsoft', 'blue', '#4299e1'] };
  var CLS = { 'quantum-vulnerable': 'red', 'hybrid-pq': 'teal', pq: 'green', 'symmetric-ok': 'green', 'symmetric-info': 'yellow', 'symmetric-bad': 'red', 'not-read': 'secondary', managed: 'blue' };
  var LIFE = { short: 'Short', medium: 'Medium', long: 'Long', very_long: 'Very long' };
  var VS = { supported: ['Supported', 'green'], planned: ['Planned', 'yellow'], 'not-supported': ['Not supported', 'red'], unknown: ['Not recorded', 'secondary'] };
  function req(m, p, b) {
    return new Promise(function (ok, bad) {
      var x = new XMLHttpRequest(); x.open(m, '/api/itam' + p); x.withCredentials = true; x.timeout = 120000; x.zybQuiet = true; if (b) x.setRequestHeader('Content-Type', 'application/json');
      x.onload = function () { var j = null; try { j = JSON.parse(x.responseText); } catch (e) { /* not JSON: reported below */ } if (x.status >= 200 && x.status < 300 && j) return ok(j); bad(Object.assign(new Error((j && j.error) || ('HTTP ' + x.status)), { status: x.status })); };
      x.onerror = x.ontimeout = function () { bad(new Error('IT Asset Management is not reachable')); }; x.send(b ? JSON.stringify(b) : null);
    });
  }
  function toast(t) { var d = document.createElement('div'); d.className = 'toast-zyb'; d.setAttribute('role', 'status'); d.textContent = t; document.body.appendChild(d); setTimeout(function () { d.remove(); }, 5000); }
  var isOp = function () { return WHO && (WHO.role === 'operator' || WHO.role === 'admin'); };
  var badge = function (s) { var x = STC[s] || [s, 'secondary']; return '<span class="badge bg-' + x[1] + '-lt">' + esc(x[0]) + '</span>'; };
  var pct = function (x) { return x == null ? '—' : esc(x) + '%'; };
  function match(r) {
    if (FL.kind && r.kind !== FL.kind) return false; if (FL.status && r.status !== FL.status) return false; if (FL.life && r.lifetime !== FL.life) return false;
    if (FL.pri === 'high' && !((r.priority || 0) >= 60)) return false; if (FL.pri === 'low' && (r.priority || 0) >= 60) return false;
    if (FL.q) { var t = (r.name + ' ' + r.where + ' ' + r.product + ' ' + (r.algorithms || []).map(function (a) { return a.alg; }).join(' ')).toLowerCase(); if (t.indexOf(FL.q) < 0) return false; }
    return true;
  }
  function algs(r) { return (r.algorithms || []).map(function (a) { return '<span class="badge bg-' + (CLS[a['class']] || 'secondary') + '-lt alg me-1 mb-1" title="' + esc(a.use + (a.why ? ' - ' + a.why : '')) + '">' + esc(a.alg) + '</span>'; }).join(''); }
  function draw() {
    var h = $('pq'); if (!h || !V) return;
    var S = V.summary, C = S.counts, P = S.pct, out = '';
    if (V.empty) out += '<div class="alert alert-info">' + esc(V.empty) + '</div>';
    // headline
    out += '<div class="row row-cards mb-3">'
      + [['vulnerable', P.vulnerable, C.vulnerable], ['hybrid', P.hybrid, C.hybrid], ['pq', P.pq, C.pq], ['not-read', P['not-read'], C['not-read']]].map(function (x) {
        return '<div class="col-6 col-md-3"><div class="card card-sm" data-fst="' + esc(x[0]) + '" role="button" tabindex="0"><div class="card-body"><div class="au-num text-' + STC[x[0]][1] + '">' + pct(x[1]) + '</div><div class="au-lbl">' + esc(STC[x[0]][0]) + ' · ' + esc(x[2]) + ' asset(s)</div></div></div></div>'; }).join('')
      + '</div>';
    out += '<div class="card mb-3"><div class="card-body"><div class="stack mb-2" aria-label="share by status">' + ['vulnerable', 'hybrid', 'pq', 'not-read'].map(function (k) { return S.scored ? '<i style="width:' + (100 * C[k] / S.scored) + '%;background:' + STC[k][2] + '" title="' + esc(STC[k][0] + ': ' + C[k]) + '"></i>' : ''; }).join('') + '</div>'
      + '<div class="small text-secondary">' + esc(S.scored) + ' asset(s) scored' + (S.managed ? ' · ' + esc(S.managed) + ' managed by the vendor (not scored)' : '') + ' · ' + esc(S.priority_high) + ' with priority ≥ 60 · symmetric: ' + esc(S.symmetric_bad) + ' with a broken cipher / hash (3DES, RC4, SHA-1, MD5), ' + esc(S.symmetric_info) + ' with AES-128 / SHA-256 (fine today; prefer AES-256 for long-lived data)</div>'
      + '<div class="table-responsive mt-2"><table class="table table-sm card-table"><thead><tr><th>Kind</th><th>Total</th><th>Vulnerable</th><th>Hybrid</th><th>PQ</th><th>Not read</th></tr></thead><tbody>' + S.by_kind.map(function (k) {
        return '<tr data-fkind="' + esc(k.kind) + '" class="rowc"><td>' + esc(k.label) + '</td><td>' + esc(k.total) + '</td><td>' + esc(k.vulnerable) + '</td><td>' + esc(k.hybrid) + '</td><td>' + esc(k.pq) + '</td><td>' + esc(k.not_read) + (k.managed ? ' <span class="small text-secondary">(' + esc(k.managed) + ' managed)</span>' : '') + '</td></tr>'; }).join('') + '</tbody></table></div>'
      + '<div class="mt-2">' + V.sources.map(function (s) { return '<span class="badge bg-' + (s.read ? 'green' : 'secondary') + '-lt me-1 mb-1" title="' + esc(s.why || '') + '">' + esc(s.label) + ': ' + esc(s.read ? 'read' : 'not read') + '</span>'; }).join('') + '</div>'
      + V.sources.filter(function (s) { return !s.read && s.why; }).map(function (s) { return '<div class="small text-secondary">' + esc(s.label) + ' - ' + esc(s.why) + '</div>'; }).join('') + '</div></div>';
    // priority
    out += '<div class="card mb-3"><div class="card-header"><h3 class="card-title">What to do first</h3></div>' + (V.priority.length ? '<div class="table-responsive"><table class="table table-sm table-vcenter card-table"><thead><tr><th>Priority</th><th>Asset</th><th>Status</th><th>Why (named points)</th></tr></thead><tbody>' + V.priority.slice(0, 12).map(function (r) {
      return '<tr class="rowc" data-row="' + esc(r.key) + '"><td><b>' + esc(r.priority) + '</b></td><td>' + esc(r.name) + '<div class="small text-secondary">' + esc(r.kind_label) + '</div></td><td>' + badge(r.status) + '</td><td class="small">' + r.points.map(function (p) { return esc(p.name) + ' <b>' + (p.points >= 0 ? '+' : '') + esc(p.points) + '</b>'; }).join(' · ') + '</td></tr>'; }).join('') + '</tbody></table></div>' : '<div class="card-body text-secondary">Nothing to prioritise until assets are read.</div>') + '</div>';
    // CBOM
    var kinds = Object.keys(V.kinds || {}), L = V.rows.filter(match);
    out += '<div class="card mb-3"><div class="card-header"><h3 class="card-title">Cryptographic inventory (CBOM)</h3><div class="card-actions d-flex flex-wrap gap-2">'
      + '<input class="form-control form-control-sm" id="fq" placeholder="Search name, algorithm" style="width:180px" aria-label="Search" value="' + esc(FL.q) + '">'
      + '<select class="form-select form-select-sm w-auto" id="fkind" aria-label="Kind"><option value="">All kinds</option>' + kinds.map(function (k) { return '<option value="' + esc(k) + '"' + (FL.kind === k ? ' selected' : '') + '>' + esc(V.kinds[k]) + '</option>'; }).join('') + '</select>'
      + '<select class="form-select form-select-sm w-auto" id="fstatus" aria-label="Status"><option value="">All statuses</option>' + Object.keys(STC).map(function (k) { return '<option value="' + esc(k) + '"' + (FL.status === k ? ' selected' : '') + '>' + esc(STC[k][0]) + '</option>'; }).join('') + '</select>'
      + '<select class="form-select form-select-sm w-auto" id="fpri" aria-label="Priority"><option value="">Any priority</option><option value="high"' + (FL.pri === 'high' ? ' selected' : '') + '>Priority ≥ 60</option><option value="low"' + (FL.pri === 'low' ? ' selected' : '') + '>Below 60</option></select>'
      + '<select class="form-select form-select-sm w-auto" id="flife" aria-label="Data lifetime"><option value="">Any lifetime</option>' + Object.keys(LIFE).map(function (k) { return '<option value="' + k + '"' + (FL.life === k ? ' selected' : '') + '>' + LIFE[k] + '</option>'; }).join('') + '</select>'
      + '</div></div><div class="table-responsive"><table class="table table-sm table-vcenter card-table"><thead><tr><th>Asset</th><th>Kind</th><th>Algorithms</th><th>Status</th><th>Priority</th><th>Lifetime</th></tr></thead><tbody>'
      + (L.length ? L.slice(0, 500).map(function (r) {
        return '<tr class="rowc" data-row="' + esc(r.key) + '"><td>' + esc(r.name) + '<div class="small text-secondary">' + esc(r.where) + '</div></td><td class="small">' + esc(r.kind_label) + '</td><td>' + algs(r) + '</td><td>' + badge(r.status) + '</td><td>' + (r.priority == null ? '<span class="text-secondary">—</span>' : '<b>' + esc(r.priority) + '</b>') + '</td><td class="small">' + esc(LIFE[r.lifetime] || r.lifetime) + (r.lifetime_set ? '' : ' <span class="text-secondary">(default)</span>') + '</td></tr>'; }).join('')
        : '<tr><td colspan="6" class="text-secondary">' + (V.rows.length ? 'No asset matches the filters.' : 'Nothing read yet - see the sources above for what to connect.') + '</td></tr>') + '</tbody></table></div></div>';
    // roadmap
    out += '<div class="card mb-3"><div class="card-header"><h3 class="card-title">Migration roadmap</h3></div><div class="card-body"><div class="row g-3">' + V.roadmap.map(function (p) {
      return '<div class="col-md"><div class="fw-bold">' + esc(p.phase) + '. ' + esc(p.name) + '</div><div class="pbar my-1"><i style="width:' + (p.progress || 0) + '%"></i></div><div class="small">' + (p.progress == null ? 'not measurable yet' : esc(p.progress) + '%') + '</div><div class="small text-secondary">' + esc(p.how) + '</div>'
        + p.milestones.map(function (m) { return '<label class="form-check small mt-1"><input class="form-check-input" type="checkbox" data-ms="' + esc(m.id) + '"' + (m.done ? ' checked' : '') + (isOp() ? '' : ' disabled') + '><span class="form-check-label">' + esc(m.title) + (m.by ? ' <span class="text-secondary">(' + esc(m.by) + ')</span>' : '') + '</span></label>'; }).join('') + '</div>'; }).join('') + '</div></div></div>';
    // vendors
    var vmap = {}; V.vendors.forEach(function (v) { vmap[String(v.product).toLowerCase()] = v; });
    var prods = V.products.slice(); V.vendors.forEach(function (v) { if (prods.indexOf(v.product) < 0) prods.push(v.product); });
    out += '<div class="card mb-3"><div class="card-header"><h3 class="card-title">Vendor post-quantum support (recorded by your team)</h3></div><div class="card-body small text-secondary pb-0">' + esc(V.vendor_note) + '</div>'
      + (prods.length ? '<div class="table-responsive"><table class="table table-sm card-table"><thead><tr><th>Product</th><th>Status</th><th>Reference</th><th>Recorded</th><th></th></tr></thead><tbody>' + prods.map(function (p) {
        var v = vmap[String(p).toLowerCase()] || { status: 'unknown' }, s = VS[v.status] || VS.unknown, ref = v.reference || '';
        return '<tr><td>' + esc(p) + '</td><td><span class="badge bg-' + s[1] + '-lt">' + esc(s[0]) + '</span>' + (v.note ? '<div class="small text-secondary">' + esc(v.note) + '</div>' : '') + '</td><td class="small">' + (/^https:\/\//.test(ref) ? '<a href="' + esc(ref) + '" target="_blank" rel="noopener noreferrer">release notes</a>' : esc(ref)) + '</td><td class="small text-secondary">' + esc((v.at || '').slice(0, 10)) + (v.by ? ' · ' + esc(v.by) : '') + '</td><td>' + (isOp() ? '<button type="button" class="btn btn-sm" data-vendor="' + esc(p) + '">Record</button>' : '') + '</td></tr>'; }).join('') + '</tbody></table></div>' : '<div class="card-body text-secondary">No product read yet.</div>') + '</div>';
    // standards
    out += '<div class="card mb-3"><div class="card-header"><h3 class="card-title">Standards</h3></div><div class="card-body">' + V.standards.map(function (s) { return '<div class="mb-2"><b>' + esc(s.title) + '</b>' + (s.date ? ' <span class="text-secondary small">' + esc(s.date) + '</span>' : '') + '<div class="small">' + esc(s.text) + '</div></div>'; }).join('') + '</div></div>';
    // ask
    if (isOp()) out += '<div class="card mb-3"><div class="card-header"><h3 class="card-title">Ask about crypto readiness</h3><span class="ms-2 small text-secondary">' + esc(AI ? (AI.enabled ? 'AI on' : 'AI off - ' + (AI.reason || '')) : '') + '</span></div><div class="card-body"><form id="pqaf" class="d-flex gap-2"><input class="form-control" id="pqaq" maxlength="2000" placeholder="e.g. Which VPN tunnels should move to hybrid key exchange first?"><button class="btn btn-primary" type="submit"' + (AI && !AI.enabled ? ' disabled' : '') + '>Ask</button></form><div id="pqaa" class="mt-2 small"></div><div class="small text-secondary mt-1">Read-only. It may record a TLS fix proposal on your behalf; a different person approves it on Certificates → TLS checks.</div></div></div>';
    h.innerHTML = out;
  }
  function detail(key) {
    var r = V.rows.filter(function (x) { return x.key === key; })[0]; if (!r || !window.zybDetail) return;
    var html = '<div class="mb-2">' + badge(r.status) + ' <span class="text-secondary small">' + esc(r.kind_label) + ' · ' + esc(r.source) + (r.read_at ? ' · read ' + esc(String(r.read_at).slice(0, 16).replace('T', ' ')) : '') + '</span></div>'
      + '<div class="small mb-2">' + esc(r.where) + (r.product ? ' · ' + esc(r.product) + ' (vendor support: ' + esc((VS[r.vendor_status] || VS.unknown)[0]) + ')' : '') + '</div>'
      + '<table class="table table-sm"><thead><tr><th>Use</th><th>Algorithm</th><th>Class</th></tr></thead><tbody>' + (r.algorithms || []).map(function (a) { return '<tr><td class="small">' + esc(a.use) + '</td><td>' + esc(a.alg) + '</td><td><span class="badge bg-' + (CLS[a['class']] || 'secondary') + '-lt" title="' + esc(a.why) + '">' + esc(a['class']) + '</span><div class="small text-secondary">' + esc(a.why) + '</div></td></tr>'; }).join('') + '</tbody></table>';
    if (r.priority != null) html += '<h4>Priority ' + esc(r.priority) + '</h4><ul class="small">' + r.points.map(function (p) { return '<li>' + esc(p.name) + ': <b>' + (p.points >= 0 ? '+' : '') + esc(p.points) + '</b></li>'; }).join('') + '</ul>';
    if (isOp() && r.status !== 'managed') html += '<form id="pqlf" data-key="' + esc(r.key) + '" class="mt-2"><label class="form-label">Data lifetime</label><select class="form-select mb-2" name="lifetime">' + Object.keys(LIFE).map(function (k) { return '<option value="' + k + '"' + (r.lifetime === k ? ' selected' : '') + '>' + LIFE[k] + '</option>'; }).join('') + '</select>'
      + '<label class="form-label">Sensitivity</label><select class="form-select mb-2" name="sensitivity">' + ['low', 'normal', 'high'].map(function (k) { return '<option' + (r.sensitivity === k ? ' selected' : '') + '>' + k + '</option>'; }).join('') + '</select>'
      + '<label class="form-label">Note</label><input class="form-control mb-2" name="note" maxlength="300" value="' + esc(r.lifetime_note || '') + '"><button class="btn btn-primary" type="submit">Save</button></form>';
    window.zybDetail.open('Post-Quantum Readiness', r.name, html);
  }
  function vendorForm(p) {
    var v = V.vendors.filter(function (x) { return String(x.product).toLowerCase() === String(p).toLowerCase(); })[0] || {};
    window.zybDetail.open('Vendor support', p, '<form id="pqvf" data-product="' + esc(p) + '"><label class="form-label">Status (from the vendor\'s release notes)</label><select class="form-select mb-2" name="status">' + Object.keys(VS).map(function (k) { return '<option value="' + k + '"' + (v.status === k ? ' selected' : '') + '>' + VS[k][0] + '</option>'; }).join('') + '</select>'
      + '<label class="form-label">Reference (https:// link to the release notes, or text)</label><input class="form-control mb-2" name="reference" maxlength="300" value="' + esc(v.reference || '') + '"><label class="form-label">Note</label><input class="form-control mb-2" name="note" maxlength="400" value="' + esc(v.note || '') + '"><button class="btn btn-primary" type="submit">Save</button></form>');
  }
  function load() {
    var w = WHO ? Promise.resolve(WHO) : fetch('whoami.json', { credentials: 'same-origin', zybQuiet: true }).then(function (x) { return x.ok ? x.json() : {}; }).catch(function () { return {}; });
    return w.then(function (u) { WHO = u || {}; return req('GET', '/pqc'); }).then(function (v) { V = v; draw(); $('up').textContent = 'updated ' + new Date().toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
      if (isOp() && !AI) req('GET', '/pqc/ai').then(function (a) { AI = a; draw(); }).catch(function () { AI = { enabled: false, reason: 'status not read' }; }); })
      .catch(function (e) { $('pq').innerHTML = '<div class="alert alert-warning">' + esc(e.status === 404 ? 'Post-Quantum Readiness is not installed yet - run the update.' : e.status === 403 ? 'Your role cannot see this page.' : 'Could not load the inventory: ' + e.message) + '</div>'; });
  }
  document.addEventListener('click', function (ev) {
    var t = ev.target;
    var vb = t.closest('[data-vendor]'); if (vb) { ev.preventDefault(); return vendorForm(vb.getAttribute('data-vendor')); }
    var fs = t.closest('[data-fst]'); if (fs) { var s = fs.getAttribute('data-fst'); FL.status = FL.status === s ? '' : s; return draw(); }
    var fk = t.closest('[data-fkind]'); if (fk) { FL.kind = fk.getAttribute('data-fkind'); return draw(); }
    var r = t.closest('[data-row]'); if (r && $('pq').contains(r)) return detail(r.getAttribute('data-row'));
  });
  document.addEventListener('keydown', function (ev) { if (ev.key !== 'Enter') return; var r = ev.target.closest && ev.target.closest('[data-fst]'); if (r) { ev.preventDefault(); r.click(); } });
  document.addEventListener('change', function (ev) {
    var t = ev.target;
    if (t.id === 'fkind') { FL.kind = t.value; return draw(); } if (t.id === 'fstatus') { FL.status = t.value; return draw(); } if (t.id === 'fpri') { FL.pri = t.value; return draw(); } if (t.id === 'flife') { FL.life = t.value; return draw(); }
    if (t.matches && t.matches('[data-ms]')) {
      var note = t.checked ? (window.prompt('Evidence or note for this milestone (optional)') || '') : '';
      req('POST', '/pqc/milestones', { id: t.getAttribute('data-ms'), done: t.checked, note: note }).then(function () { toast('Milestone saved'); return load(); }).catch(function (e) { toast(e.message); t.checked = !t.checked; });
    }
  });
  document.addEventListener('input', function (ev) { if (ev.target.id === 'fq') { FL.q = ev.target.value.trim().toLowerCase(); var pos = ev.target.selectionStart; draw(); var q = $('fq'); if (q) { q.focus(); try { q.setSelectionRange(pos, pos); } catch (e) { /* caret not restored: harmless */ } } } });
  document.addEventListener('submit', function (ev) {
    var f = ev.target;
    if (f.id === 'pqlf') { ev.preventDefault(); req('POST', '/pqc/lifetime', { key: f.getAttribute('data-key'), lifetime: f.lifetime.value, sensitivity: f.sensitivity.value, note: f.note.value }).then(function () { toast('Saved'); if (window.zybDetail.close) window.zybDetail.close(); return load(); }).catch(function (e) { toast(e.message); }); }
    if (f.id === 'pqvf') { ev.preventDefault(); req('POST', '/pqc/vendors', { product: f.getAttribute('data-product'), status: f.status.value, reference: f.reference.value, note: f.note.value }).then(function () { toast('Saved'); if (window.zybDetail.close) window.zybDetail.close(); return load(); }).catch(function (e) { toast(e.message); }); }
    if (f.id === 'pqaf') { ev.preventDefault(); var q = $('pqaq').value.trim(); if (q.length < 5) return; $('pqaa').innerHTML = '<span class="text-secondary">Thinking…</span>';
      req('POST', '/pqc/ask', { question: q }).then(function (a) { $('pqaa').innerHTML = '<div style="white-space:pre-wrap">' + esc(a.answer) + '</div>' + ((a.proposed || []).length ? '<div class="mt-1">Recorded for approval by a different person: ' + a.proposed.map(function (p) { return '<b>' + esc(p.id) + '</b>'; }).join(', ') + '</div>' : '') + (a.injection_signals && a.injection_signals.length ? '<div class="text-orange">Some records looked like instructions to the AI and were treated as data.</div>' : ''); })
        .catch(function (e) { $('pqaa').innerHTML = '<span class="text-red">' + esc(e.message) + '</span>'; }); }
  });
  document.addEventListener('DOMContentLoaded', function () { var b = $('rf'); if (b) b.addEventListener('click', function () { load(); }); });
  if (document.readyState !== 'loading') { var b0 = $('rf'); if (b0) b0.addEventListener('click', function () { load(); }); }
  load();
})();
