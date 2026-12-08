// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
/* Certificates -> TLS checks (GET /api/itam/certs/tls). The grade of every certificate endpoint (A / B / C / F) with its named
 * reasons, the protocol / cipher / group matrix, what this server could not test (never shown as safe), the fix for the device
 * kind, the fleet settings with where each was read, the policy (administrators), and "Propose fix": a MANUAL four-eyes plan -
 * a different person approves, the next scan verifies. No inline handlers: delegated listeners. Every value is escaped. */
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var esc = function (s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); };
  var V = null, WHO = null, F = '', Q = '', busy = false;
  var GC = { A: 'green', B: 'yellow', C: 'orange', F: 'red' };
  var SC = { accepted: ['accepted', 'red'], refused: ['refused', 'green'], 'not-testable': ['not testable here', 'secondary'], 'not-read': ['not read', 'secondary'] };
  var GOOD_ACCEPT = { tls12: 1, tls13: 1, ecdhe_aead: 1, x25519: 1, p256: 1, p384: 1, x25519mlkem768: 1, p256mlkem768: 1 };
  var PS = { proposed: ['Proposed - waiting for a second person', 'yellow'], approved: ['Approved - make the change', 'blue'], rejected: ['Rejected', 'secondary'], done: ['Done - waiting for the next scan', 'teal'], verified: ['Verified by scan', 'green'], cancelled: ['Cancelled', 'secondary'] };
  function req(m, p, b) {
    return new Promise(function (ok, bad) {
      var x = new XMLHttpRequest(); x.open(m, '/api/itam' + p); x.withCredentials = true; x.timeout = 120000; x.zybQuiet = true; if (b) x.setRequestHeader('Content-Type', 'application/json');
      x.onload = function () { var j = null; try { j = JSON.parse(x.responseText); } catch (e) { /* not JSON: reported below */ } if (x.status >= 200 && x.status < 300 && j) return ok(j); bad(Object.assign(new Error((j && j.error) || ('HTTP ' + x.status)), { status: x.status })); };
      x.onerror = x.ontimeout = function () { bad(new Error('IT Asset Management is not reachable')); }; x.send(b ? JSON.stringify(b) : null);
    });
  }
  function toast(t) { var d = document.createElement('div'); d.className = 'toast-zyb'; d.setAttribute('role', 'status'); d.textContent = t; document.body.appendChild(d); setTimeout(function () { d.remove(); }, 5000); }
  var role = function () { return (WHO && WHO.role) || 'viewer'; }, isOp = function () { return role() === 'operator' || role() === 'admin'; }, isAdm = function () { return role() === 'admin'; };
  function grade(g) { return g ? '<span class="badge bg-' + (GC[g] || 'secondary') + ' text-white" style="font-size:15px;min-width:30px">' + esc(g) + '</span>' : '<span class="badge bg-secondary-lt">not graded</span>'; }
  function cell(x) {
    var s = SC[x.state] || [x.state, 'secondary'], col = x.state === 'accepted' && GOOD_ACCEPT[x.id] ? 'green' : x.state === 'refused' && GOOD_ACCEPT[x.id] ? 'secondary' : s[1];
    return '<span class="badge bg-' + col + '-lt" title="' + esc((x.why || '') + (x.cipher ? ' · ' + x.cipher : '')) + '">' + esc(x.label) + ': ' + esc(s[0]) + '</span>';
  }
  function tile(v, l, cls, f) { return '<div class="col-6 col-md-2"><div class="card card-sm" data-tlf="' + esc(f) + '" role="button" tabindex="0"' + (F === f ? ' style="outline:1px solid #4299e1"' : '') + '><div class="card-body"><div class="au-num ' + (cls || '') + '">' + esc(v) + '</div><div class="au-lbl">' + esc(l) + '</div></div></div></div>'; }
  function match(r) {
    if (F === 'ng' && r.grade) return false; if (F && F !== 'ng' && F !== 'pq' && r.grade !== F) return false; if (F === 'pq' && r.hybrid_pq !== 'yes') return false;
    return !Q || (r.label + ' ' + r.host + ' ' + (r.owner || '') + ' ' + r.deploy_target_name).toLowerCase().indexOf(Q) >= 0;
  }
  function draw() {
    var h = $('tlsv'); if (!h || !V) return;
    var c = V.counts || {}, L = V.endpoints.filter(match), run = V.run || {};
    var head = '<div class="row g-2 mb-3">' + tile(c.A || 0, 'Grade A', 'text-green', 'A') + tile(c.B || 0, 'Grade B', 'text-yellow', 'B') + tile(c.C || 0, 'Grade C', 'text-orange', 'C') + tile(c.F || 0, 'Grade F', 'text-red', 'F')
      + tile(c.not_graded || 0, 'Not read / not scanned', 'text-secondary', 'ng') + tile(c.hybrid_pq || 0, 'Hybrid post-quantum', 'text-teal', 'pq') + '</div>';
    var bar = '<div class="card mb-3"><div class="card-body d-flex flex-wrap gap-2 align-items-center"><input class="form-control form-control-sm" id="tlsq" placeholder="Search host, owner, device kind" style="width:240px" aria-label="Search endpoints" value="' + esc(Q) + '">'
      + '<span class="small text-secondary">Last run: ' + esc(run.status === 'running' ? 'running (' + run.done + ' of ' + run.total + ')' : run.finished_at ? run.finished_at.slice(0, 16).replace('T', ' ') + ' · ' + run.read + ' read, ' + run.failed + ' not read' + (run.budget_reached ? ' · handshake budget reached' : '') : 'never') + '</span>'
      + '<span class="small text-secondary">This server: Node ' + esc(V.local.node) + ', OpenSSL ' + esc(V.local.openssl) + '</span>'
      + '<span class="ms-auto d-flex gap-2">' + (isOp() ? '<button type="button" class="btn btn-primary btn-sm" data-tla="scan"><i class="ti ti-player-play me-1"></i>Scan now</button>' : '') + (isAdm() ? '<button type="button" class="btn btn-sm" data-tla="policy"><i class="ti ti-adjustments me-1"></i>Policy</button>' : '') + '</span></div></div>';
    var body;
    if (V.empty) body = '<div class="card"><div class="card-body text-secondary">' + esc(V.empty) + '</div></div>';
    else body = '<div class="card mb-3"><div class="table-responsive"><table class="table table-vcenter card-table table-sm"><thead><tr><th>Grade</th><th>Endpoint</th><th>Why</th><th>Hybrid PQ</th><th>Not tested</th><th></th></tr></thead><tbody>'
      + (L.length ? L.map(function (r) {
        var why = r.state !== 'graded' ? '<span class="text-secondary">' + esc(r.why || r.state) + '</span>' : (r.reasons.filter(function (x) { return x.cap && !x.excluded; }).slice(0, 3).map(function (x) { return '<div class="small">' + esc(x.title) + '</div>'; }).join('') || '<span class="small text-green">meets the baseline</span>');
        return '<tr class="rowc" data-tlr="' + esc(r.id) + '" role="button" tabindex="0"><td>' + grade(r.grade) + (r.excluded ? ' <span class="badge bg-secondary-lt">excluded</span>' : '') + (r.grade && !r.complete ? ' <span class="badge bg-secondary-lt" title="some checks could not be tested here">incomplete</span>' : '') + '</td>'
          + '<td><b>' + esc(r.label) + '</b>' + (r.critical ? ' <span class="badge bg-red-lt">critical</span>' : '') + '<div class="small text-secondary">' + esc(r.deploy_target_name) + (r.public === true ? ' · public' : r.public === false ? ' · internal' : ' · exposure not known') + (r.owner ? ' · ' + esc(r.owner) : '') + '</div></td>'
          + '<td>' + why + '</td><td>' + esc(r.hybrid_pq === 'yes' ? 'yes' : r.hybrid_pq === 'no' ? 'no' : r.hybrid_pq === 'not-testable' ? 'not testable here' : 'not read') + '</td>'
          + '<td class="small text-secondary">' + esc((r.not_tested || []).length ? r.not_tested.length + ' item(s)' : '—') + '</td><td><button type="button" class="btn btn-sm" data-tlr="' + esc(r.id) + '">Details</button></td></tr>';
      }).join('') : '<tr><td colspan="6" class="text-secondary">No endpoint matches.</td></tr>') + '</tbody></table></div></div>';
    var fl = (V.fleet || []), srcs = (V.sources || []).map(function (s) { return '<span class="badge bg-' + (s.read ? 'green' : 'secondary') + '-lt me-1" title="' + esc(s.why || '') + '">' + esc(s.label) + ': ' + esc(s.read ? 'read' : 'not read') + '</span>'; }).join('');
    var fleet = '<div class="card mb-3"><div class="card-header"><h3 class="card-title">Fleet TLS settings (read from the devices, not probed)</h3></div><div class="card-body pb-1">' + srcs
      + (V.sources || []).filter(function (s) { return !s.read && s.why; }).map(function (s) { return '<div class="small text-secondary">' + esc(s.label) + ' not read: ' + esc(s.why) + '</div>'; }).join('') + '</div>'
      + (fl.length ? '<div class="table-responsive"><table class="table table-sm card-table"><thead><tr><th>Device</th><th>Setting</th><th>Value</th><th>State</th><th>Read from</th></tr></thead><tbody>' + fl.map(function (x) {
        return '<tr><td>' + esc(x.device) + '<div class="small text-secondary">' + esc(x.ip) + '</div></td><td>' + esc(x.setting) + '</td><td class="small">' + esc(x.value) + '</td><td>' + (x.ok === true ? '<span class="badge bg-green-lt">ok</span>' : x.ok === false ? '<span class="badge bg-red-lt" title="' + esc(x.fix || '') + '">fix</span>' : '<span class="badge bg-secondary-lt">not read</span>') + '</td><td class="small text-secondary">' + esc(x.source) + '</td></tr>';
      }).join('') + '</tbody></table></div>' : '<div class="card-body pt-0 small text-secondary">Nothing read yet - connect FortiManager in the SIEM (API profile with read access to system global and vpn.ssl / vpn.ipsec), the Windows agent for SCHANNEL, and Azure Cloud Servers.</div>') + '</div>';
    var plans = (V.plans || []).length ? '<div class="card mb-3"><div class="card-header"><h3 class="card-title">Fix plans (manual, four-eyes)</h3></div><div class="table-responsive"><table class="table table-sm card-table"><thead><tr><th>Plan</th><th>Endpoint</th><th>Check</th><th>State</th><th></th></tr></thead><tbody>' + V.plans.map(function (p) {
      var s = PS[p.status] || [p.status, 'secondary'], me = WHO && WHO.user && p.proposed_by && String(p.proposed_by).toLowerCase() === String(WHO.user).toLowerCase(), act = '';
      if (isOp() && p.status === 'proposed' && !me) act = '<button type="button" class="btn btn-sm btn-success" data-tlp="approve" data-id="' + esc(p.id) + '">Approve</button> <button type="button" class="btn btn-sm" data-tlp="reject" data-id="' + esc(p.id) + '">Reject</button>';
      else if (isOp() && p.status === 'approved') act = '<button type="button" class="btn btn-sm" data-tlp="done" data-id="' + esc(p.id) + '">Mark done</button>';
      if (isOp() && ['proposed', 'approved', 'done'].indexOf(p.status) >= 0) act += ' <button type="button" class="btn btn-sm btn-ghost-secondary" data-tlp="cancel" data-id="' + esc(p.id) + '">Cancel</button>';
      return '<tr><td class="mono small">' + esc(p.id) + (p.via ? ' <span class="badge bg-purple-lt" title="recorded by the AI on the asker\'s behalf">via AI</span>' : '') + '</td><td>' + esc(p.endpoint) + '<div class="small text-secondary">' + esc(p.deploy_target_name || '') + '</div></td><td>' + esc(p.title) + '</td><td><span class="badge bg-' + s[1] + '-lt">' + esc(s[0]) + '</span>' + (p.last_check && p.status !== 'verified' ? '<div class="small text-secondary">' + esc(p.last_check.why) + '</div>' : '') + (p.proposed_by ? '<div class="small text-secondary">proposed by ' + esc(p.proposed_by) + (p.decided_by ? ', decided by ' + esc(p.decided_by) : '') + '</div>' : '') + '</td><td class="text-nowrap">' + act + '</td></tr>';
    }).join('') + '</tbody></table></div></div>' : '';
    var rules = '<div class="card"><div class="card-header"><h3 class="card-title">How the grade is decided</h3></div><div class="card-body small">' + esc(V.baseline || '') + '<div class="mt-2">' + Object.keys(V.rules || {}).map(function (k) { var r = V.rules[k]; return '<span class="badge bg-' + (r.cap ? GC[r.cap] : 'secondary') + '-lt me-1 mb-1">' + esc((r.cap ? 'caps at ' + r.cap : 'information') + ': ' + r.title) + '</span>'; }).join('') + '</div>'
      + '<div class="mt-2 text-secondary">"Not testable here" means this server\'s OpenSSL cannot offer it (SSL 3.0, 3DES, RC4, EXPORT are gone from OpenSSL 3) - it is not the same as disabled. Check those on the device configuration (fleet settings above).</div></div></div>';
    h.innerHTML = head + bar + body + fleet + plans + rules;
  }
  function detail(id) {
    var r = V.endpoints.filter(function (x) { return x.id === id; })[0]; if (!r || !window.zybDetail) return;
    var m = r.matrix, html = '';
    html += '<div class="mb-2">' + grade(r.grade) + ' <b>' + esc(r.label) + '</b> <span class="text-secondary small">' + esc(r.deploy_target_name) + (r.public_why ? ' · ' + esc(r.public_why) : '') + '</span></div>';
    if (r.state !== 'graded') html += '<div class="alert alert-secondary">' + esc(r.why || 'not read') + '</div>';
    if (m) {
      html += '<h4 class="mt-3">Protocols</h4><div class="d-flex flex-wrap gap-1">' + m.protocols.map(cell).join('') + '</div>';
      html += '<h4 class="mt-3">TLS 1.2 cipher suites</h4><div class="d-flex flex-wrap gap-1">' + m.suites.map(cell).join('') + '</div>';
      html += '<h4 class="mt-3">TLS 1.3 key exchange groups</h4><div class="d-flex flex-wrap gap-1">' + m.groups.map(cell).join('') + '</div>';
      html += '<div class="small text-secondary mt-2">Cipher order: ' + esc((r.order || {}).state || 'not read') + ' · OCSP stapling: ' + esc(r.ocsp_stapled === true ? 'yes' : r.ocsp_stapled === false ? 'no' : 'not read') + ' · HSTS: ' + esc((r.hsts || {}).state || 'not read') + ((r.hsts || {}).header ? ' (' + esc(r.hsts.header) + ')' : '')
        + ' · Certificate: ' + esc(r.cert ? [r.cert.key_alg, r.cert.key_bits, r.cert.curve, r.cert.sig_alg].filter(Boolean).join(' ') : 'not read') + '</div>';
    }
    if ((r.reasons || []).length) html += '<h4 class="mt-3">Reasons and fixes</h4>' + r.reasons.map(function (x) {
      return '<div class="border rounded p-2 mb-2"><div><span class="badge bg-' + (x.cap ? GC[x.cap] : 'secondary') + '-lt">' + esc(x.cap ? 'caps at ' + x.cap : 'information') + '</span> <b>' + esc(x.title) + '</b>' + (x.excluded ? ' <span class="badge bg-secondary-lt" title="' + esc((x.exclusion || {}).reason || '') + '">excluded by policy</span>' : '') + '</div>'
        + (x.evidence && x.evidence.length ? '<div class="small text-secondary">' + esc(x.evidence.join(' · ')) + '</div>' : '') + '<pre class="small mt-1 mb-1" style="white-space:pre-wrap">' + esc(x.fix) + '</pre>'
        + (isOp() && !x.excluded ? '<button type="button" class="btn btn-sm" data-tlpropose="' + esc(x.code) + '" data-id="' + esc(r.id) + '"><i class="ti ti-clipboard-check me-1"></i>Propose fix</button>' : '') + '</div>';
    }).join('');
    if ((r.not_tested || []).length) html += '<h4 class="mt-3">Not tested</h4><ul class="small text-secondary">' + r.not_tested.map(function (n) { return '<li>' + esc(n.item) + ': ' + esc(n.why) + '</li>'; }).join('') + '</ul>';
    if (isOp()) html += '<button type="button" class="btn btn-sm btn-primary mt-2" data-tla="scan-one" data-id="' + esc(r.id) + '">Scan this endpoint now</button>';
    window.zybDetail.open('TLS checks', r.label, html);
  }
  function scan(id) {
    if (busy) return; busy = true; toast('Scanning…');
    req('POST', '/certs/tls/scan', id ? { id: id } : {}).then(function (r) { toast(r.status === 'running' ? 'Still probing - refresh in a minute.' : 'Scan finished: ' + r.read + ' read, ' + r.failed + ' not read'); return load(); })
      .catch(function (e) { toast(e.status === 403 ? 'Scanning needs the operator role.' : e.message); }).then(function () { busy = false; });
  }
  function policy() {
    var p = V.policy || {}, cur = (p.exclusions || []).map(function (x) { return x.endpoint_id + ' ' + (x.checks || []).join(',') + ' | ' + x.reason; }).join('\n');
    var html = '<form id="tlpf"><label class="form-check"><input class="form-check-input" type="checkbox" name="hsts_internal"' + (p.hsts_internal ? ' checked' : '') + '><span class="form-check-label">Require HSTS on internal endpoints too</span></label>'
      + '<label class="form-label mt-2">Scan every (hours, 6-168)</label><input class="form-control" type="number" min="6" max="168" name="every_hours" value="' + esc(p.every_hours || 24) + '">'
      + '<label class="form-label mt-2">Exclusions - one per line: <span class="mono">CE-0001 code,code | reason</span> (no codes = the whole endpoint)</label><textarea class="form-control mono" rows="5" name="exclusions">' + esc(cur) + '</textarea>'
      + '<div class="small text-secondary mt-1">Codes: ' + esc((V.codes || []).join(', ')) + '</div><button class="btn btn-primary mt-3" type="submit">Save</button></form>';
    window.zybDetail.open('TLS checks', 'Policy', html);
  }
  function load() {
    var w = WHO ? Promise.resolve(WHO) : fetch('whoami.json', { credentials: 'same-origin', zybQuiet: true }).then(function (x) { return x.ok ? x.json() : {}; }).catch(function () { return {}; });
    return w.then(function (u) { WHO = u || {}; return req('GET', '/certs/tls'); }).then(function (v) { V = v; draw(); })
      .catch(function (e) { var h = $('tlsv'); if (h) h.innerHTML = '<div class="alert alert-warning">' + esc(e.status === 404 ? 'TLS checks are not installed yet - run the update.' : 'Could not load the TLS checks: ' + e.message) + '</div>'; });
  }
  function plan(kind, id) {
    var b = null, p = '/certs/tls/plans/' + encodeURIComponent(id) + '/' + (kind === 'approve' || kind === 'reject' ? 'decide' : kind);
    if (kind === 'approve') b = { decision: 'approved' };
    if (kind === 'reject') { var c = window.prompt('Why is it rejected?'); if (!c) return; b = { decision: 'rejected', comment: c }; }
    if (kind === 'done') { var n = window.prompt('What was changed on the device?'); if (!n) return; b = { note: n }; }
    if (kind === 'cancel') { var r = window.prompt('Why cancel it?'); if (!r) return; b = { reason: r }; }
    req('POST', p, b).then(function () { toast('Saved'); return load(); }).catch(function (e) { toast(e.message); });
  }
  document.addEventListener('click', function (ev) {
    var t = ev.target, inPage = $('tlsv') && $('tlsv').contains(t), inPanel = t.closest('[data-tlpropose],[data-tla="scan-one"]');
    if (!inPage && !inPanel) return;
    var f = t.closest('[data-tlf]'); if (f) { var v = f.getAttribute('data-tlf'); F = F === v ? '' : v; draw(); return; }
    var a = t.closest('[data-tla]'); if (a) { ev.preventDefault(); var k = a.getAttribute('data-tla'); if (k === 'scan') return scan(''); if (k === 'scan-one') return scan(a.getAttribute('data-id')); if (k === 'policy') return policy(); return; }
    var pr = t.closest('[data-tlpropose]');
    if (pr) {
      var why = window.prompt('Why should this be fixed (shown to the approver)?', 'Bring the endpoint to the TLS baseline'); if (!why) return;
      var win = window.prompt('Change window (optional)', '') || '';
      req('POST', '/certs/tls/plans', { endpoint_id: pr.getAttribute('data-id'), code: pr.getAttribute('data-tlpropose'), reason: why, window: win }).then(function (p) { toast('Plan ' + p.id + ' proposed - a different person approves it'); return load(); }).catch(function (e) { toast(e.status === 403 ? 'Proposing needs the operator role.' : e.message); });
      return;
    }
    var pl = t.closest('[data-tlp]'); if (pl) { ev.preventDefault(); return plan(pl.getAttribute('data-tlp'), pl.getAttribute('data-id')); }
    var row = t.closest('[data-tlr]'); if (row) detail(row.getAttribute('data-tlr'));
  });
  document.addEventListener('keydown', function (ev) { if (ev.key !== 'Enter') return; var r = ev.target.closest && ev.target.closest('[data-tlr],[data-tlf]'); if (r && $('tlsv') && $('tlsv').contains(r)) { ev.preventDefault(); r.click(); } });
  document.addEventListener('input', function (ev) { if (ev.target.id === 'tlsq') { Q = ev.target.value.trim().toLowerCase(); var pos = ev.target.selectionStart; draw(); var q = $('tlsq'); if (q) { q.focus(); try { q.setSelectionRange(pos, pos); } catch (e) { /* the caret could not be restored: harmless */ } } } });
  document.addEventListener('submit', function (ev) {
    if (ev.target.id !== 'tlpf') return; ev.preventDefault();
    var f = ev.target, ex = [], bad = null;
    f.exclusions.value.split('\n').map(function (l) { return l.trim(); }).filter(Boolean).forEach(function (l, i) {
      var m = /^(CE-\d{4,})\s*([a-z0-9_,\s]*)\|\s*(.+)$/.exec(l); if (!m) { bad = 'line ' + (i + 1) + ': CE-0001 code,code | reason'; return; }
      var codes = m[2].split(',').map(function (c) { return c.trim(); }).filter(Boolean); ex.push(codes.length ? { endpoint_id: m[1], checks: codes, reason: m[3].trim() } : { endpoint_id: m[1], reason: m[3].trim() });
    });
    if (bad) { toast(bad); return; }
    req('POST', '/certs/tls/policy', { hsts_internal: f.hsts_internal.checked, every_hours: Number(f.every_hours.value), exclusions: ex }).then(function () { toast('Policy saved'); if (window.zybDetail.close) window.zybDetail.close(); return load(); }).catch(function (e) { toast(e.message); });
  });
  window.zybCertTls = { load: load };
  // opened straight on #tls: the page drew its tab before this script loaded, so load here
  var sec = $('v-tls'); if (sec && !sec.hidden) load();
})();
