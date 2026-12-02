// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
/* Microsoft 365 Security page (m365-security.html) over the SIEM's GET /api/soc/m365/security: KPI tiles that open their tab, ranked
 * actions with the Microsoft page that does each (fixed entra / security.microsoft.com links only), Secure Score ring with the weakest
 * controls and the daily trend, and tabs - people at risk (every point in the drawer), detection + alert chains, Defender alerts,
 * risk detections, Conditional Access, MFA, coverage. Names are for analysts and above. Delegated listeners; every value escaped.
 * "Raise the score safely" (GET /api/soc/m365/scoreplan): the Secure Score improvement plan in three columns (safe now / pilot first /
 * plan with the business) with who each control affects, its steps and its Microsoft page (allow-listed admin hosts only), the projected
 * score curve, plan items (propose -> a different person approves -> a person marks done -> verified by the score), tracked changes with
 * the sign-in failure rate before / after, regressions, third party / risk accepted, and the AI Secure Score advisor. */
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var Z = window.zybDetail;
  var esc = function (s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); };
  var V = null, PL = null, TAB = 'people', Q = '', SEV = '', OPENONLY = true;
  // the Microsoft admin hosts a control's own page may be on (the engine keeps the same list); anything else is not rendered as a link
  var MSH = ['security.microsoft.com', 'entra.microsoft.com', 'admin.microsoft.com', 'compliance.microsoft.com', 'purview.microsoft.com', 'intune.microsoft.com', 'endpoint.microsoft.com', 'admin.teams.microsoft.com', 'admin.exchange.microsoft.com', 'portal.azure.com', 'aad.portal.azure.com', 'admin.powerplatform.microsoft.com', 'admin.cloud.microsoft'];
  var msUrl = function (u) { try { var x = new URL(String(u)); return x.protocol === 'https:' && !x.username && !x.password && !x.port && MSH.indexOf(x.hostname.toLowerCase()) >= 0; } catch (e) { return false; /* not a URL: no link */ } };
  var mslink = function (u, t) { return u && msUrl(u) ? '<a href="' + esc(u) + '" target="_blank" rel="noopener noreferrer" class="btn btn-sm"><i class="ti ti-external-link me-1"></i>' + esc(t || 'Open in Microsoft') + '</a>' : ''; };
  var IMP = { Low: 'green', Moderate: 'orange', High: 'red' };
  var MS = /^https:\/\/(entra|security)\.microsoft\.com\//;
  function req(m, url, b) {
    return new Promise(function (ok, bad) {
      var x = new XMLHttpRequest(); x.open(m, url); x.withCredentials = true; x.timeout = 120000; x.zybQuiet = true; if (b) x.setRequestHeader('Content-Type', 'application/json');
      x.onload = function () { var j = null; try { j = JSON.parse(x.responseText); } catch (e) { /* not JSON: reported below */ } if (x.status >= 200 && x.status < 300 && j) return ok(j); bad(Object.assign(new Error((j && j.error) || ('HTTP ' + x.status)), { status: x.status })); };
      x.onerror = x.ontimeout = function () { bad(new Error('the SIEM is not reachable')); }; x.send(b ? JSON.stringify(b) : null);
    });
  }
  function toast(t) { var d = document.createElement('div'); d.className = 'toast-zyb'; d.setAttribute('role', 'status'); d.textContent = t; document.body.appendChild(d); setTimeout(function () { d.remove(); }, 5000); }
  var when = function (s) { var t = s ? Date.parse(s) : NaN; return isFinite(t) ? new Date(t).toISOString().slice(0, 16).replace('T', ' ') : '—'; };
  var nr = function (v, suf) { return v == null ? 'not read' : v + (suf || ''); };
  var badge = function (t, c) { return '<span class="badge bg-' + (c || 'secondary') + '-lt">' + esc(t) + '</span>'; };
  var SB = { high: 'red', medium: 'orange', low: 'yellow', informational: 'secondary' };
  var link = function (u, t) { return u && MS.test(u) ? '<a href="' + esc(u) + '" target="_blank" rel="noopener noreferrer" class="btn btn-sm mt-1"><i class="ti ti-external-link me-1"></i>' + esc(t || 'Open in Microsoft') + '</a>' : ''; };
  function tile(v, l, cls, go) { return '<div class="col-6 col-md-3 col-xl"><div class="card card-sm"' + (go ? ' data-go="' + esc(go) + '" role="button" tabindex="0"' : '') + '><div class="card-body"><div class="au-num' + (cls ? ' ' + cls : '') + '">' + esc(v == null ? '—' : v) + '</div><div class="au-lbl">' + esc(l) + '</div></div></div></div>'; }
  function table(cols, rows, attr, empty) {
    if (!rows || !rows.length) return '<div class="card-body text-secondary">' + esc(empty || 'Nothing to show.') + '</div>';
    return '<div class="table-responsive"><table class="table table-vcenter card-table table-sm"><thead><tr>' + cols.map(function (c) { return '<th>' + esc(c[0]) + '</th>'; }).join('') + '</tr></thead><tbody>'
      + rows.map(function (r, i) { return '<tr' + (attr ? ' ' + attr(r, i) : '') + '>' + cols.map(function (c) { return '<td>' + c[1](r) + '</td>'; }).join('') + '</tr>'; }).join('') + '</tbody></table></div>';
  }
  var hidden = function (x, what) { return x && x.hidden ? '<div class="card-body text-secondary">' + esc(x.count) + ' ' + esc(what) + ' - names are shown to analysts and above (PDPL).</div>' : null; };
  var notRead = function (key) { var c = (V.coverage || []).filter(function (x) { return x.key === key; })[0]; return '<div class="card-body"><div class="alert alert-warning mb-0">Not read from Microsoft Graph' + (c && c.perm ? ' - grant <span class="mono">' + esc(c.perm) + '</span> to the SIEM\'s Entra ID app and give admin consent' : '') + '. This is not zero: nothing was read.</div></div>'; };
  var TABS = [['people', 'People at risk'], ['chains', 'Attack chains'], ['alerts', 'Defender alerts'], ['detections', 'Risk detections'], ['access', 'Conditional Access'], ['mfa', 'MFA'], ['coverage', 'Coverage']];
  var GO = { admins: 'mfa', mfa: 'mfa', chains: 'chains', risky: 'people', alerts: 'alerts', access: 'access', people: 'people', coverage: 'coverage', score: null, trend: null, plan: null };

  function load() {
    loadPlan();
    return req('GET', '/api/soc/m365/security').then(function (v) { V = v; $('err').innerHTML = ''; $('main').hidden = false; draw(); })
      .catch(function (e) { $('main').hidden = true; $('err').innerHTML = '<div class="alert alert-warning">' + esc(e.status === 404 ? 'This SIEM does not have the Microsoft 365 Security analysis yet - update the SIEM.' : e.message) + '</div>'; $('up').textContent = 'not loaded'; });
  }
  function draw() {
    $('up').textContent = V.updated ? 'Graph read ' + when(V.updated) + ' UTC' : '';
    if (!V.configured) { $('kpis').innerHTML = ''; $('acts').innerHTML = '<span class="text-secondary">' + esc(V.note) + '</span>'; $('score').innerHTML = '<span class="text-secondary">Not connected.</span>'; $('tabs').innerHTML = ''; $('th').innerHTML = ''; $('tb').innerHTML = ''; $('note').textContent = ''; return; }
    var k = V.kpis;
    $('kpis').innerHTML = tile(nr(k.score_pct, '%'), 'Secure Score', k.score_pct != null && k.score_pct < 50 ? 'text-orange' : '', null) + tile(nr(k.mfa_pct, '%'), 'MFA coverage', k.mfa_pct != null && k.mfa_pct < 95 ? 'text-orange' : '', 'mfa')
      + tile(nr(k.admins_no_mfa), 'Admins without MFA', k.admins_no_mfa ? 'text-red' : 'text-green', 'mfa') + tile(nr(k.risky_high), 'Users at high risk', k.risky_high ? 'text-red' : '', 'people')
      + tile(nr(k.alerts_open_high), 'Open high alerts', k.alerts_open_high ? 'text-red' : '', 'alerts') + tile(k.chains, 'Detection + alert chains', k.chains ? 'text-red' : '', 'chains')
      + tile(nr(k.ca_enabled), 'CA policies enforced', k.ca_enabled === 0 ? 'text-red' : '', 'access') + tile(k.not_read, 'Datasets not read', k.not_read ? 'text-orange' : 'text-green', 'coverage');
    var pr = function (p) { return p >= 80 ? 'p-hi' : p >= 50 ? 'p-md' : 'p-lo'; };
    $('acts').innerHTML = V.actions.length ? V.actions.map(function (a) { return '<div class="act ' + pr(a.priority) + '"><b>' + esc(a.title) + '</b><div class="mut">' + esc(a.detail) + '</div>' + (GO[a.filter] ? '<button type="button" class="btn btn-sm mt-1 me-1" data-go="' + esc(GO[a.filter]) + '">Show</button>' : '') + (a.plan ? '<button type="button" class="btn btn-sm mt-1 me-1" data-plan="' + esc(a.plan) + '"><i class="ti ti-trending-up me-1"></i>In the plan</button>' : '') + link(a.link) + '</div>'; }).join('') : '<span class="text-green">Nothing needs action in what Graph returned.</span>';
    var s = V.score;
    if (s) { var c = s.pct >= 70 ? '#2fb344' : s.pct >= 45 ? '#f59f00' : '#d63939', H = (V.history || []).filter(function (h) { return h.score_pct != null; }), mx = Math.max.apply(null, H.map(function (h) { return h.score_pct; }).concat([1]));
      $('score').innerHTML = '<div class="row g-2 align-items-center"><div class="col-auto"><div class="ring" style="background:conic-gradient(' + c + ' ' + (s.pct * 3.6) + 'deg,rgba(255,255,255,.08) 0)"><div><div><div class="au-num">' + esc(s.pct) + '%</div><div class="mut">' + esc(s.current) + ' / ' + esc(s.max) + '</div></div></div></div></div>'
        + '<div class="col"><div class="au-lbl mb-1">Weakest controls - where the points are</div>' + (s.weakest.length ? '<div id="weak">' + s.weakest.slice(0, 6).map(function (w) { return '<div class="small mb-1"><span class="chip">' + esc(w.category || '—') + '</span> ' + (w.title ? '<b>' + esc(w.title) + '</b>' : '<span class="mono">' + esc(w.control) + '</span>')
          + (w.available != null ? ' <span class="badge bg-green-lt">+' + esc(w.available) + ' pts available</span> <span class="mut">of ' + esc(w.max) + '</span>' : '') + (w.user_impact ? ' ' + badge('impact ' + w.user_impact, IMP[w.user_impact]) : '')
          + (w.title ? ' <span class="mut mono">' + esc(w.control) + '</span>' : '') + '</div>'; }).join('') + '</div>' : '<span class="mut">Graph listed no control scores.</span>')
        + (s.profiles && !s.profiles.ok ? '<div class="alert alert-warning small mt-2 mb-0" id="weak-perm">Titles, points available and user impact not read - grant <span class="mono">' + esc(s.profiles.perm) + '</span> (Application) to the SIEM\'s Entra ID app and give admin consent.' + (s.profiles.error ? ' <span class="mut">(' + esc(s.profiles.error) + ')</span>' : '') + '</div>' : '') + '</div></div>'
        // fewer than 3 daily samples: the value and when the trend starts - one sample is not a trend (it drew one full-width bar)
        + ((s.trend.enough != null ? s.trend.enough : H.length >= 3) && H.length >= 3 ? '<div class="au-lbl mt-3">Daily trend</div><div class="spark" id="spark" aria-label="Secure Score history">' + H.slice(-60).map(function (h) { return '<i title="' + esc(h.day + ': ' + h.score_pct + '%') + '" style="height:' + Math.max(4, h.score_pct / mx * 100) + '%"></i>'; }).join('') + '</div>'
          + '<div class="mut mt-1">' + esc((s.trend.per_week > 0 ? '+' : '') + s.trend.per_week + ' points a week over ' + s.trend.samples + ' samples' + (s.trend.z != null ? ' · today vs the last 30 days: z ' + s.trend.z : '')) + '</div>'
          : '<div class="au-lbl mt-3">Daily trend</div><div class="small" id="trend-wait"><b>' + esc(s.pct) + '%</b> today · <span class="mut">' + esc(s.trend.why || 'trend after 3 days') + '</span></div>') + link(V.links.score, 'Open Secure Score'); }
    else $('score').innerHTML = notRead('secureScore');
    $('tabs').innerHTML = TABS.map(function (t) { return '<li class="nav-item"><a class="nav-link' + (t[0] === TAB ? ' active' : '') + '" href="#' + t[0] + '" data-tab="' + t[0] + '" role="tab">' + esc(t[1]) + '</a></li>'; }).join('');
    drawTab(); $('askc').hidden = !V.named; $('note').textContent = V.note;
  }
  function bars(L, key, lab) { var mx = Math.max.apply(null, L.map(function (x) { return x.n; }).concat([1])); return L.length ? L.slice(0, 12).map(function (x) { return '<div class="hb"><span title="' + esc(x[key]) + '">' + esc(x[key]) + '</span><div class="bar"><i style="width:' + (x.n / mx * 100) + '%;background:#4299e1"></i></div><b class="small">' + esc(x.n) + '</b></div>'; }).join('') : '<span class="mut">None.</span>'; }
  function drawTab() {
    var th = '', tb = '';
    if (TAB === 'people') {
      th = '<h3 class="card-title">People at risk <span class="mut">one score per person - Entra ID risk, MFA, open alerts, detections, failed sign-ins</span></h3><div class="card-actions"><input class="form-control form-control-sm" id="q" type="search" placeholder="Search name or account" aria-label="Search people" value="' + esc(Q) + '"></div>';
      tb = hidden(V.people, 'person(s) scored, ' + (V.people.high || 0) + ' high') || table([['Person', function (p) { return '<b>' + esc(p.name || p.upn) + '</b><div class="mut">' + esc(p.upn) + '</div>'; }],
        ['Score', function (p) { return '<div class="d-flex align-items-center gap-2"><b>' + esc(p.score) + '</b><div class="bar" style="width:80px"><i style="width:' + p.score + '%;background:' + (p.level === 'high' ? '#d63939' : p.level === 'medium' ? '#f59f00' : '#4299e1') + '"></i></div></div>'; }],
        ['Level', function (p) { return badge(p.level, SB[p.level]); }], ['Why', function (p) { return '<span class="small" title="' + esc(p.why.map(function (w) { return '+' + w.points + ' ' + w.text; }).join('\n')) + '">' + esc(p.why.slice(0, 2).map(function (w) { return w.text; }).join(' · ')) + (p.why.length > 2 ? ' …' : '') + '</span>'; }],
        ['Sources', function (p) { return p.sources.map(function (s2) { return '<span class="chip">' + esc(s2) + '</span>'; }).join(''); }]],
        V.people.filter(function (p) { return !Q || (p.upn + ' ' + p.name).toLowerCase().indexOf(Q) >= 0; }), function (p) { return 'class="rowc" data-person="' + esc(p.upn) + '"'; }, 'No person has a risk signal in what Graph returned.');
    } else if (TAB === 'chains') {
      th = '<h3 class="card-title">Attack chains <span class="mut">a risk detection and a Defender alert on the same account within 24 hours</span></h3>';
      tb = hidden(V.chains, 'chain(s)') || table([['Account', function (c) { return '<b>' + esc(c.upn) + '</b>'; }], ['Risk detection', function (c) { return esc(c.detection) + '<div class="mut">' + esc(when(c.detected)) + '</div>'; }], ['Defender alert', function (c) { return badge(c.severity, SB[c.severity]) + ' ' + esc(c.alert) + '<div class="mut">' + esc(when(c.alerted)) + '</div>'; }], ['Apart', function (c) { return esc(c.hours_apart) + ' h'; }]],
        V.chains, null, 'No account has both a risk detection and a Defender alert within 24 hours.') + (Array.isArray(V.chains) && V.chains.length ? '<div class="card-body pt-0 mut">Treat each as one incident: confirm with the person, revoke sessions and reset the password if it was not them.</div>' : '');
    } else if (TAB === 'alerts') {
      if (!V.alerts) { th = '<h3 class="card-title">Defender alerts</h3>'; tb = notRead('defenderAlerts'); }
      else { var A = V.alerts;
        th = '<h3 class="card-title">Defender alerts <span class="mut">' + esc(A.open) + ' open of ' + esc(A.total) + (A.oldest_open_days != null ? ' · oldest open ' + A.oldest_open_days + ' days' : '') + '</span></h3><div class="card-actions d-flex gap-2 flex-wrap">'
          + ['', 'high', 'medium', 'low'].map(function (s2) { return '<button type="button" class="btn btn-sm' + (SEV === s2 ? ' btn-primary' : '') + '" data-sev="' + s2 + '">' + esc(s2 || 'all') + (s2 ? ' ' + A.by_severity[s2] : '') + '</button>'; }).join('')
          + '<label class="form-check form-switch mb-0 ms-2"><input class="form-check-input" type="checkbox" id="openonly"' + (OPENONLY ? ' checked' : '') + '><span class="form-check-label small">open only</span></label>' + link(V.links.alerts, 'Defender portal') + '</div>';
        tb = '<div class="card-body pb-0"><div class="row g-3"><div class="col-md-6"><div class="au-lbl mb-1">By category</div>' + bars(A.by_category, 'category') + '</div><div class="col-md-6"><div class="au-lbl mb-1">By product</div>' + bars(A.by_product, 'product') + '</div></div></div>'
          + table([['Severity', function (a) { return badge(a.severity, SB[a.severity]); }], ['Alert', function (a) { return esc(a.title) + '<div class="mut">' + esc(a.category) + ' · ' + esc(a.product) + '</div>'; }], ['Status', function (a) { return a.open ? badge(a.status, 'orange') : badge(a.status, 'green'); }], ['Account', function (a) { return esc(a.user || '—'); }], ['Age', function (a) { return esc(a.age_days) + ' d'; }]],
            A.list.filter(function (a) { return (!SEV || a.severity === SEV) && (!OPENONLY || a.open); }), null, 'No alert matches.'); }
    } else if (TAB === 'detections') {
      th = '<h3 class="card-title">Risk detections ' + (V.detections ? '<span class="mut">' + esc(V.detections.open) + ' open of ' + esc(V.detections.total) + '</span>' : '') + '</h3><div class="card-actions">' + link(V.links.detections, 'Identity Protection') + '</div>';
      tb = !V.detections ? notRead('riskDetections') : '<div class="card-body"><div class="row g-3"><div class="col-md-6"><div class="au-lbl mb-1">By type</div>' + bars(V.detections.by_type, 'type') + '</div><div class="col-md-6"><div class="au-lbl mb-1">By country</div>' + bars(V.detections.by_country, 'country') + '</div></div></div>'
        + (hidden(V.detections.recent, 'recent detection(s)') || table([['When', function (x) { return esc(when(x.when)); }], ['Account', function (x) { return esc(x.upn); }], ['Type', function (x) { return esc(x.type); }], ['Level', function (x) { return badge(x.level, SB[x.level]); }], ['State', function (x) { return esc(x.state); }], ['Where', function (x) { return esc(x.where || '—') + (x.ip ? '<div class="mut mono">' + esc(x.ip) + '</div>' : ''); }]], V.detections.recent, null, 'No detection.'));
    } else if (TAB === 'access') {
      th = '<h3 class="card-title">Conditional Access</h3><div class="card-actions">' + link(V.links.ca, 'Conditional Access policies') + '</div>';
      if (!V.access) tb = notRead('conditionalAccess');
      else { var C = V.access;
        tb = '<div class="card-body"><div class="d-flex gap-3 flex-wrap mb-3">' + badge(C.enabled + ' enforced', C.enabled ? 'green' : 'red') + badge(C.report_only + ' report-only', 'orange') + badge(C.disabled + ' off', 'secondary') + '</div>'
          + '<div class="au-lbl mb-1">Baseline protections <span class="mut">(matched by policy name only)</span></div>' + C.baseline.map(function (b) { return '<div class="small mb-1">' + (b.found ? '<span class="text-green">✓</span> ' : b.report_only ? '<span class="text-orange">◐</span> ' : '<span class="text-red">✗</span> ') + '<b>' + esc(b.label) + '</b> <span class="mut">' + esc(b.found ? 'enforced by "' + b.found + '"' : b.report_only ? 'only report-only: "' + b.report_only + '"' : 'no enforced policy with a matching name') + '</span></div>'; }).join('')
          + '<div class="mut mt-1">' + esc(C.note) + '</div>'
          + (C.stale_report_only.length ? '<div class="au-lbl mt-3 mb-1">Report-only for 30+ days</div>' + C.stale_report_only.map(function (p) { return '<div class="small">' + esc(p.name) + ' <span class="mut">' + esc(p.days) + ' days</span></div>'; }).join('') : '')
          + (C.recent_changes.length ? '<div class="au-lbl mt-3 mb-1">Changed in the last 7 days - confirm each was approved</div>' + C.recent_changes.map(function (p) { return '<div class="small">' + esc(p.name) + ' <span class="mut">' + esc(p.state) + ' · ' + esc(when(p.modified)) + '</span></div>'; }).join('') : '') + '</div>'
          + table([['Policy', function (p) { return esc(p.name); }], ['State', function (p) { return p.state === 'enabled' ? badge('enforced', 'green') : p.state === 'disabled' ? badge('off', 'secondary') : badge('report-only', 'orange'); }], ['Last change', function (p) { return esc(when(p.modified)); }]], C.policies, null, 'No Conditional Access policy exists.'); }
    } else if (TAB === 'mfa') {
      th = '<h3 class="card-title">MFA registration</h3><div class="card-actions">' + link(V.links.mfa, 'Registration details') + '</div>';
      if (!V.mfa) tb = notRead('mfa');
      else { var M = V.mfa;
        tb = '<div class="card-body"><div class="d-flex align-items-center gap-3"><div class="au-num">' + esc(M.pct) + '%</div><div class="flex-fill"><div class="bar"><i style="width:' + M.pct + '%;background:' + (M.pct >= 95 ? '#2fb344' : '#f59f00') + '"></i></div><div class="mut mt-1">' + esc(M.registered) + ' of ' + esc(M.users) + ' members registered · ' + esc(M.not_registered) + ' not</div></div></div></div>'
          + '<div class="card-body pt-0"><div class="au-lbl mb-1">Administrators without MFA (first)</div>' + (M.admins.hidden ? '<span class="mut">' + esc(M.admins.count) + ' - names for analysts and above.</span>' : M.admins.length ? M.admins.map(function (u) { return '<div class="small text-red">' + esc(u.name) + ' <span class="mono">' + esc(u.upn) + '</span></div>'; }).join('') : '<span class="text-green small">None.</span>') + '</div>'
          + (hidden(M.list, 'member(s) without MFA') || table([['Member', function (u) { return esc(u.name); }], ['Account', function (u) { return '<span class="mono">' + esc(u.upn) + '</span>'; }], ['Admin', function (u) { return u.admin ? badge('admin', 'red') : ''; }]], M.list, null, 'Every member has MFA.')); }
    } else if (TAB === 'coverage') {
      th = '<h3 class="card-title">What Microsoft Graph gave the SIEM</h3>';
      tb = table([['Dataset', function (c) { return '<b>' + esc(c.label) + '</b>'; }], ['Status', function (c) { return c.ok ? badge(c.stale_since ? 'read (stale since ' + when(c.stale_since) + ')' : 'read', c.stale_since ? 'orange' : 'green') : badge('not read', 'red'); }], ['Permission to grant', function (c) { return c.ok ? '' : '<span class="mono small">' + esc(c.perm || '') + '</span><div class="mut">' + esc(c.error || '') + '</div>'; }]], V.coverage, null, '')
        + '<div class="card-body pt-0 mut">Grant each permission as an <b>Application</b> permission on the SIEM\'s Entra ID app, then <b>Grant admin consent</b>. The SIEM reads Graph every 15 minutes.</div>';
    }
    $('th').innerHTML = th; $('tb').innerHTML = tb;
  }
  // ---------------------------------------------------------------- Raise the score safely (the improvement plan)
  var COLS = [['safe', 'Safe now', 'Low user impact and nobody measured as affected'], ['pilot', 'Pilot first', 'someone is affected, or Microsoft rates it Moderate - stage it'], ['plan', 'Plan with the business', 'High impact or many affected - agree timing and communication']];
  var CC = { now: '#94a3b8', safe: '#2fb344', pilot: '#f59f00', plan: '#d63939' };
  function loadPlan() {
    return req('GET', '/api/soc/m365/scoreplan').then(function (p) { PL = p; drawPlan(); })
      .catch(function (e) { PL = null; $('plan-sub').textContent = ''; $('adv').hidden = true; $('plan-b').innerHTML = '<div class="alert alert-warning mb-0">' + esc(e.status === 404 ? 'This SIEM does not have the Secure Score improvement planner yet - update the SIEM.' : 'The improvement plan was not loaded: ' + e.message) + '</div>'; });
  }
  var allCtl = function () { return PL && PL.columns ? [].concat(PL.columns.safe, PL.columns.pilot, PL.columns.plan, PL.handled || []) : []; };
  var findCtl = function (id) { return allCtl().filter(function (c) { return c.id === id; })[0] || null; };
  var openItem = function (id) { return ((PL && PL.items) || []).filter(function (x) { return x.control === id && (x.status === 'proposed' || x.status === 'approved'); })[0] || null; };
  function affects(a) {
    if (!a) return '<span class="mut">—</span>';
    return a.measured ? '<b>' + esc(a.count) + '</b> <span class="mut">' + esc(a.basis) + '</span>' : '<span class="mut">' + esc(a.basis) + '</span>';
  }
  function curve(P) {
    var C = P.projection.curve, w = 600, h = 120, n = Math.max(1, C.length - 1), X = function (i) { return 12 + i * (w - 24) / n; }, Y = function (v) { return h - 10 - (v || 0) * (h - 20) / 100; };
    return '<svg class="curve" viewBox="0 0 ' + w + ' ' + h + '" preserveAspectRatio="none" role="img" aria-label="Projected Secure Score"><line x1="0" x2="' + w + '" y1="' + Y(100) + '" y2="' + Y(100) + '" stroke="rgba(255,255,255,.12)" stroke-dasharray="4 4"></line>'
      + '<polyline fill="none" stroke="rgba(148,163,184,.6)" stroke-width="2" points="' + C.map(function (p, i) { return X(i).toFixed(1) + ',' + Y(p.pct).toFixed(1); }).join(' ') + '"></polyline>'
      + C.map(function (p, i) { return '<circle cx="' + X(i).toFixed(1) + '" cy="' + Y(p.pct).toFixed(1) + '" r="4" fill="' + (CC[p.cls] || '#94a3b8') + '"><title>' + esc((p.label || '') + ': ' + p.score + ' (' + p.pct + '%)') + '</title></circle>'; }).join('') + '</svg>';
  }
  function card(c) {
    var it = openItem(c.id);
    return '<div class="ctl c-' + esc(c.cls) + '" id="ctl-' + esc(c.id) + '" data-cid="' + esc(c.id) + '"><div class="d-flex justify-content-between gap-2"><b class="small">' + esc(c.title || c.id) + '</b><span class="badge bg-green-lt text-nowrap">+' + esc(c.available) + ' pts</span></div>'
      + '<div class="mut"><span class="mono">' + esc(c.id) + '</span> · ' + esc(c.category || '—') + ' · ' + badge('impact ' + (c.user_impact || 'not rated'), IMP[c.user_impact]) + ' · cost ' + esc(c.cost || '—') + '</div>'
      + '<div class="small mt-1">Affects: ' + affects(c.affected) + '</div><ul class="why">' + (c.reasons || []).map(function (r) { return '<li>' + esc(r) + '</li>'; }).join('') + '</ul>'
      + (c.regression ? '<div class="small text-orange">Regression: ' + esc(c.regression.peak) + ' pts on ' + esc(c.regression.peak_day) + ', back to ' + esc(c.regression.now) + ' since ' + esc(c.regression.dropped_on) + '</div>' : '')
      + '<div class="mt-1 d-flex gap-1 flex-wrap"><button type="button" class="btn btn-sm" data-ctl="' + esc(c.id) + '">Steps</button>' + mslink(c.link, 'Open in Microsoft')
      + (it ? badge(it.id + ' ' + it.status, it.status === 'approved' ? 'green' : 'blue') : PL.can_propose ? '<button type="button" class="btn btn-sm btn-outline-primary" data-propose="' + esc(c.id) + '">Propose</button>' : '') + '</div></div>';
  }
  function drawPlan() {
    var P = PL, b = $('plan-b'); if (!P) return;
    $('adv').hidden = !(P.named && P.configured && P.profiles && P.profiles.ok);
    if (!P.configured) { $('plan-sub').textContent = ''; b.innerHTML = '<span class="text-secondary">' + esc(P.note || 'Microsoft 365 is not connected.') + '</span>'; return; }
    if (!P.score) { $('plan-sub').textContent = 'Secure Score not read'; b.innerHTML = '<div class="alert alert-warning mb-0">' + esc(P.note) + '</div>'; return; }
    if (!P.profiles || !P.profiles.ok) { $('plan-sub').textContent = 'improvement actions not read'; b.innerHTML = '<div class="alert alert-warning mb-0" id="plan-perm"><b>The improvement actions were not read, so there is no plan yet.</b> ' + esc(P.profiles && P.profiles.what) + '<div class="mt-1">Permission to grant: <span class="mono">' + esc(P.profiles && P.profiles.perm) + '</span> (Application) + admin consent' + (P.profiles && P.profiles.error ? ' · Microsoft answered: ' + esc(P.profiles.error) : '') + '</div></div>'; return; }
    var k = P.kpis, pr = P.projection;
    $('plan-sub').textContent = k.safe + ' safe now · ' + k.pilot + ' pilot first · ' + k.plan + ' with the business' + (k.handled ? ' · ' + k.handled + ' handled' : '');
    var h = '<div class="row g-3 align-items-center"><div class="col-lg-5" id="proj"><div class="au-lbl mb-1">Projected score</div>'
      + '<div class="small"><b>' + esc(pr.current) + '</b> today (' + esc(pr.pct) + '%)</div>'
      + '<div class="small"><span class="text-green">●</span> <b>' + esc(pr.after_safe.score) + '</b> (' + esc(pr.after_safe.pct) + '%) after the safe-now set · ' + esc(pr.after_safe.controls) + ' control(s)</div>'
      + '<div class="small"><span class="text-orange">●</span> <b>' + esc(pr.after_pilot.score) + '</b> (' + esc(pr.after_pilot.pct) + '%) after the pilot set · ' + esc(pr.after_pilot.controls) + '</div>'
      + '<div class="small"><span class="text-red">●</span> <b>' + esc(pr.after_plan.score) + '</b> (' + esc(pr.after_plan.pct) + '%) with the business · ' + esc(pr.after_plan.controls) + '</div><div class="mut mt-1">' + esc(pr.note) + '</div></div>'
      + '<div class="col-lg-7">' + curve(P) + '</div></div>';
    h += '<div class="row g-3 mt-1" id="cols">' + COLS.map(function (c) { var L = P.columns[c[0]] || [], pts = Math.round(L.reduce(function (s2, x) { return s2 + (x.available || 0); }, 0) * 10) / 10;
      return '<div class="col-lg-4" data-col="' + c[0] + '"><div class="colh">' + esc(c[1]) + ' <span class="mut">' + L.length + ' · +' + pts + ' pts</span></div><div class="mut mb-2">' + esc(c[2]) + '</div>' + (L.length ? L.map(card).join('') : '<div class="mut">None.</div>') + '</div>'; }).join('') + '</div>';
    // plan items
    var I = P.items || [];
    h += '<div class="au-lbl mt-3 mb-1">Plan items <span class="mut">proposed → approved by a different person (to do in the admin centre) → done by a person → verified by the score</span></div>'
      + (I.length ? table([['Item', function (x) { return '<b>' + esc(x.id) + '</b> ' + esc(x.title) + '<div class="mut">+' + esc(x.points) + ' pts · ' + esc(x.reason) + '</div>'; }],
        ['Status', function (x) { return badge(x.status, { proposed: 'blue', approved: 'green', rejected: 'secondary', done: 'orange', verified: 'green' }[x.status]); }],
        ['People', function (x) { return '<span class="small">proposed by ' + esc(x.proposed_by) + (x.on_behalf_of ? ' for ' + esc(x.on_behalf_of) : '') + (x.decided_by ? '<br>' + esc(x.status === 'rejected' ? 'rejected' : 'approved') + ' by ' + esc(x.decided_by) : '') + (x.done_by ? '<br>done by ' + esc(x.done_by) : '') + '</span>'; }],
        ['Verified', function (x) { return x.status === 'verified' ? '<span class="small">points ' + esc(x.before && x.before.control_score) + ' → ' + esc(x.after && x.after.control_score) + (x.tracking ? '<br>' + esc(x.tracking.verdict) : '') + '</span>' : x.status === 'done' ? '<span class="mut small">waiting for the points to rise</span>' : ''; }],
        ['', function (x) { return (x.status === 'proposed' && PL.can_propose ? '<button type="button" class="btn btn-sm" data-decide="' + esc(x.id) + '">Decide</button>' : '') + (x.status === 'approved' && PL.can_propose ? '<button type="button" class="btn btn-sm" data-done="' + esc(x.id) + '">Mark done</button>' : '') + mslink(x.link, 'Open'); }]], I, null, '')
        : '<div class="mut">No plan item yet - "Propose" on a control records one for a different person to approve.</div>');
    // tracked changes, regressions
    var CH = P.changes || [], RG = P.regressions || [], vb = function (c) { return c.impact ? badge(c.verdict, 'red') : c.verified ? badge(c.verdict, 'green') : badge(c.verdict, 'secondary'); };
    h += '<div class="au-lbl mt-3 mb-1">Changes tracked <span class="mut">a control whose points rose, with the sign-in failure rate before / after (robust z against the 14 days before)</span></div>'
      + (CH.length ? '<div id="changes">' + table([['Control', function (c) { return esc(c.title || c.id) + '<div class="mut mono">' + esc(c.id) + '</div>'; }], ['Day', function (c) { return esc(c.day); }], ['Points', function (c) { return esc(c.points_before) + ' → ' + esc(c.points_after); }],
        ['Score', function (c) { return c.score_before == null ? '—' : esc(c.score_before) + ' → ' + esc(c.score_after == null ? '…' : c.score_after); }], ['Sign-in failures', function (c) { return c.fail_rate_before == null ? '<span class="mut">no samples</span>' : esc(c.fail_rate_before) + '% → ' + (c.fail_rate_after == null ? '…' : esc(c.fail_rate_after) + '%') + (c.z != null ? ' <span class="mut">z ' + esc(c.z) + '</span>' : ''); }], ['Impact', vb]], CH, null, '') + '</div>'
        : '<div class="mut">No control\'s points rose in the last 30 days of history (' + esc(k.history_days) + ' day(s) held).</div>')
      + (RG.length ? '<div class="au-lbl mt-3 mb-1 text-orange">Regressions - points that dropped back after being raised</div><div id="regs">' + RG.map(function (r) { return '<div class="small">' + esc(r.title || r.id) + ' <span class="mut">' + esc(r.peak) + ' pts on ' + esc(r.peak_day) + ' → ' + esc(r.now) + ' since ' + esc(r.dropped_on) + ' (−' + esc(r.lost) + ')</span></div>'; }).join('') + '</div>' : '');
    // handled
    var HD = P.handled || [];
    h += '<div class="au-lbl mt-3 mb-1">Risk accepted / third party <span class="mut">not in the plan; changing the state in Microsoft is done there</span></div>'
      + (HD.length ? '<div id="handled">' + HD.map(function (c) { var x = c.handled; return '<div class="small mb-1">' + badge(x.label, x.state === 'third-party' ? 'blue' : 'orange') + ' <b>' + esc(c.title || c.id) + '</b> <span class="mut">+' + esc(c.available) + ' pts not taken' + (x.vendor ? ' · ' + esc(x.vendor) : '') + ' · ' + esc(x.reason) + (x.by ? ' · ' + esc(x.by) + ' ' + esc(when(x.at)) : '') + (x.source === 'microsoft' ? ' · set in Microsoft' : '') + '</span> <button type="button" class="btn btn-sm" data-ctl="' + esc(c.id) + '">Details</button></div>'; }).join('') + '</div>' + mslink(P.link, 'Change the state in Microsoft Secure Score')
        : '<div class="mut">None.</div>');
    h += '<p class="mut mt-3 mb-0">' + esc(P.note) + '</p>';
    b.innerHTML = h;
    if (P.ai && !P.ai.enabled) $('adv-a').innerHTML = '<div class="mut">' + esc('The advisor is off: ' + P.ai.reason) + '</div>';
  }
  function control(id, focus) {
    var c = findCtl(id); if (!c) return toast('That control is not in the plan (it may be done or handled)');
    var a = c.affected || {}, names = a.names && a.names.length ? '<div class="small mono mt-1">' + a.names.slice(0, 60).map(esc).join('<br>') + (a.names.length > 60 ? '<br>… ' + (a.names.length - 60) + ' more' : '') + '</div>' : a.names_hidden ? '<div class="mut">' + esc(a.names_hidden) + ' account(s) - names are shown to analysts and above (PDPL).</div>' : '';
    var it = openItem(c.id), can = PL.can_propose;
    Z.open('Secure Score control', c.title || c.id, Z.kv([['Control', '<span class="mono">' + esc(c.id) + '</span>'], ['Points', '+' + esc(c.available) + ' available of ' + esc(c.max) + ' (now ' + esc(c.score) + ')'], ['Column', esc(c.cls_label || (c.handled && c.handled.label) || '')], ['User impact', esc(c.user_impact || 'not rated by Microsoft')], ['Cost', esc(c.cost || '—')], ['Tier', esc(c.tier || '—')], ['Threats', esc((c.threats || []).join(', ') || '—')]])
      + Z.sec('Who it affects', affects(a) + names) + (c.reasons ? Z.sec('Why this column', '<ul class="why">' + c.reasons.map(function (r) { return '<li>' + esc(r) + '</li>'; }).join('') + '</ul>') : '')
      + Z.sec('Steps', '<ol class="small mb-0">' + (c.steps || []).map(function (s2) { return '<li>' + esc(s2) + '</li>'; }).join('') + '</ol>')
      + (c.remediation ? Z.sec('How to (Microsoft)', '<div class="small" style="white-space:pre-wrap">' + esc(c.remediation) + '</div>') : '') + (c.remediation_impact ? Z.sec('User impact (Microsoft)', '<div class="small" style="white-space:pre-wrap">' + esc(c.remediation_impact) + '</div>') : '')
      + '<div class="mt-2">' + mslink(c.link, 'Open in Microsoft') + (c.link_kind === 'secure-score' ? '<div class="mut">Microsoft gave no admin page on an allowed host for this control - this opens Secure Score.</div>' : '') + '</div>'
      + (can && !c.handled ? Z.sec('Propose', it ? '<div class="small">' + esc(it.id + ' is ' + it.status) + '</div>' : '<form data-form="propose" data-id="' + esc(c.id) + '"><textarea class="form-control form-control-sm" name="reason" rows="2" minlength="10" maxlength="500" placeholder="Why now (10 characters or more)"></textarea><button type="submit" class="btn btn-sm btn-primary mt-1">Propose for approval</button><div class="mut">A different person approves it - to do in the Microsoft admin centre. Nothing is changed from here.</div></form>') : '')
      + (can ? Z.sec('Third party / risk accepted', '<form data-form="state" data-id="' + esc(c.id) + '"><select class="form-select form-select-sm" name="state"><option value="third-party">Handled by a third party</option><option value="risk-accepted">Risk accepted</option>' + (c.handled && c.handled.source !== 'microsoft' ? '<option value="none">Clear - back into the plan</option>' : '') + '</select><input class="form-control form-control-sm mt-1" name="vendor" maxlength="80" placeholder="Product that covers it (e.g. CrowdStrike, Mimecast)"><textarea class="form-control form-control-sm mt-1" name="reason" rows="2" maxlength="400" placeholder="Reason (10 characters or more)"></textarea><button type="submit" class="btn btn-sm mt-1">Save</button><div class="mut">Recorded and audited here; Microsoft\'s own state is changed in Secure Score.</div></form>') : ''));
    if (focus) { var t = document.querySelector('form[data-form="propose"] textarea'); if (t) t.focus(); }
  }
  function itemForm(id, kind) {
    var x = ((PL && PL.items) || []).filter(function (i) { return i.id === id; })[0]; if (!x) return;
    Z.open(kind === 'decide' ? 'Decide on a plan item' : 'Mark a plan item done', x.id + ' - ' + x.title, Z.kv([['Points', '+' + esc(x.points)], ['Proposed by', esc(x.proposed_by + (x.on_behalf_of ? ' for ' + x.on_behalf_of : ''))], ['Reason', esc(x.reason)]])
      + Z.sec('Steps', '<ol class="small mb-0">' + (x.steps || []).map(function (s2) { return '<li>' + esc(s2) + '</li>'; }).join('') + '</ol>') + mslink(x.link, 'Open in Microsoft')
      + (kind === 'decide' ? '<form data-form="decide" data-id="' + esc(x.id) + '" class="mt-2"><textarea class="form-control form-control-sm" name="comment" rows="2" maxlength="400" placeholder="Comment (needed to reject)"></textarea><button type="submit" class="btn btn-sm btn-success mt-1" name="decision" value="approved">Approve - to do in the admin centre</button> <button type="submit" class="btn btn-sm btn-outline-danger mt-1" name="decision" value="rejected">Reject</button><div class="mut">Four-eyes: who proposed it (or asked the advisor for it) cannot approve it.</div></form>'
        : '<form data-form="done" data-id="' + esc(x.id) + '" class="mt-2"><textarea class="form-control form-control-sm" name="note" rows="2" maxlength="400" placeholder="What was done in the admin centre"></textarea><button type="submit" class="btn btn-sm btn-primary mt-1">Mark done</button><div class="mut">The tracker then checks the control\'s points and the sign-in failure rate.</div></form>'));
  }
  function toPlan(id) {
    $('plan').scrollIntoView({ behavior: 'smooth' });
    if (id && id !== 'plan') { var el = $('ctl-' + id); if (el) { el.classList.add('flash'); setTimeout(function () { el.classList.remove('flash'); }, 2500); } control(id); }
  }
  function submitForm(f, submitter) {
    var id = f.getAttribute('data-id'), kind = f.getAttribute('data-form'), v = function (n) { var e = f.elements[n]; return e ? e.value : ''; }, url, b;
    if (kind === 'propose') { url = '/api/soc/m365/scoreplan/items'; b = { control: id, reason: v('reason') }; }
    else if (kind === 'state') { url = '/api/soc/m365/scoreplan/controls/' + encodeURIComponent(id) + '/state'; b = { state: v('state'), reason: v('reason') || undefined, vendor: v('vendor') || undefined }; }
    else if (kind === 'decide') { url = '/api/soc/m365/scoreplan/items/' + encodeURIComponent(id) + '/decide'; b = { decision: submitter && submitter.value === 'rejected' ? 'rejected' : 'approved', comment: v('comment') || undefined }; }
    else if (kind === 'done') { url = '/api/soc/m365/scoreplan/items/' + encodeURIComponent(id) + '/done'; b = { note: v('note') }; }
    else return;
    req('POST', url, b).then(function (r) { toast(kind === 'propose' ? 'Proposed as ' + r.id + ' - a different person approves it' : kind === 'state' ? 'Saved: ' + (r.state === 'none' ? 'back in the plan' : r.state) : kind === 'decide' ? r.id + ' ' + r.status : r.id + ' marked done - the tracker verifies it'); Z.close(); loadPlan(); })
      .catch(function (e) { toast(e.message); });
  }
  function person(upn) {
    var p = (Array.isArray(V.people) ? V.people : []).filter(function (x) { return x.upn === upn; })[0]; if (!p) return;
    var al = V.alerts && Array.isArray(V.alerts.list) ? V.alerts.list.filter(function (a) { return String(a.user).toLowerCase() === upn.toLowerCase(); }) : [], de = V.detections && Array.isArray(V.detections.recent) ? V.detections.recent.filter(function (x) { return String(x.upn).toLowerCase() === upn.toLowerCase(); }) : [];
    Z.open('Person at risk', p.name || p.upn, '<div class="mb-2"><span class="au-num">' + esc(p.score) + '</span> / 100 ' + badge(p.level, SB[p.level]) + '</div>' + Z.kv(p.why.map(function (w) { return ['+' + w.points, esc(w.text)]; }))
      + (al.length ? '<div class="au-lbl mt-3">Defender alerts</div>' + al.map(function (a) { return '<div class="small">' + badge(a.severity, SB[a.severity]) + ' ' + esc(a.title) + ' <span class="mut">' + esc(a.status) + ' · ' + esc(when(a.created)) + '</span></div>'; }).join('') : '')
      + (de.length ? '<div class="au-lbl mt-3">Risk detections</div>' + de.map(function (x) { return '<div class="small">' + esc(x.type) + ' <span class="mut">' + esc(x.level) + ' · ' + esc(x.where || '') + ' · ' + esc(when(x.when)) + '</span></div>'; }).join('') : '')
      + '<div class="mut mt-3">Indicators, not proof: confirm with the person before acting. Revoking sessions, resetting a password or confirming compromise is done in Microsoft Entra ID.</div>' + link(V.links.risky, 'Open Risky users'));
  }
  function csv() {
    var L = Array.isArray(V.people) ? V.people : [], q = function (v) { var s2 = String(v == null ? '' : v); if (/^[=+\-@\t\r]/.test(s2)) s2 = "'" + s2; return '"' + s2.replace(/"/g, '""') + '"'; };
    if (!L.length) return toast(V.people && V.people.hidden ? 'Names are for analysts and above' : 'Nothing to export');
    var lines = [['account', 'name', 'score', 'level', 'sources', 'why'].map(q).join(',')].concat(L.map(function (p) { return [p.upn, p.name, p.score, p.level, p.sources.join(' '), p.why.map(function (w) { return '+' + w.points + ' ' + w.text; }).join('; ')].map(q).join(','); }));
    var a = document.createElement('a'); a.href = URL.createObjectURL(new Blob(['# Microsoft 365 Security - people at risk, Graph read ' + (V.updated || '') + '. Indicators, not proof.\n' + lines.join('\n') + '\n'], { type: 'text/csv' })); a.download = 'm365-security-' + new Date().toISOString().slice(0, 10) + '.csv'; document.body.appendChild(a); a.click(); a.remove();
  }
  document.addEventListener('click', function (ev) {
    var b;
    if ((b = ev.target.closest('[data-tab]'))) { ev.preventDefault(); TAB = b.getAttribute('data-tab'); return draw(); }
    if ((b = ev.target.closest('[data-go]'))) { TAB = b.getAttribute('data-go'); draw(); return $('tabs').scrollIntoView({ behavior: 'smooth' }); }
    if ((b = ev.target.closest('[data-sev]'))) { SEV = b.getAttribute('data-sev'); return drawTab(); }
    if ((b = ev.target.closest('[data-person]'))) return person(b.getAttribute('data-person'));
    if ((b = ev.target.closest('[data-plan]'))) return toPlan(b.getAttribute('data-plan'));
    if ((b = ev.target.closest('[data-ctl]'))) return control(b.getAttribute('data-ctl'));
    if ((b = ev.target.closest('[data-propose]'))) return control(b.getAttribute('data-propose'), true);
    if ((b = ev.target.closest('[data-decide]'))) return itemForm(b.getAttribute('data-decide'), 'decide');
    if ((b = ev.target.closest('[data-done]'))) return itemForm(b.getAttribute('data-done'), 'done');
  });
  document.addEventListener('submit', function (ev) { var f = ev.target; if (f && f.matches && f.matches('form[data-form]')) { ev.preventDefault(); submitForm(f, ev.submitter); } });
  document.addEventListener('change', function (ev) { if (ev.target.id === 'openonly') { OPENONLY = ev.target.checked; drawTab(); } });
  document.addEventListener('input', function (ev) { if (ev.target.id === 'q') { Q = ev.target.value.toLowerCase(); var pos = ev.target.selectionStart; drawTab(); var q = $('q'); if (q) { q.focus(); q.setSelectionRange(pos, pos); } } });
  document.addEventListener('keydown', function (ev) { if (ev.key === 'Enter' && ev.target.matches && ev.target.matches('[data-go]')) ev.target.click(); });
  $('refresh').addEventListener('click', load); $('csv').addEventListener('click', csv);
  $('af').addEventListener('submit', function (ev) { ev.preventDefault(); $('aa').innerHTML = '<span class="mut">Thinking…</span>'; req('POST', '/api/soc/m365/insights/ask', { question: $('af-q').value }).then(function (r) { $('aa').innerHTML = '<div style="white-space:pre-wrap">' + esc(r.answer) + '</div>'; }).catch(function (e) { $('aa').innerHTML = '<div class="alert alert-warning mb-0">' + esc(e.message) + '</div>'; }); });
  $('adv-f').addEventListener('submit', function (ev) {
    ev.preventDefault(); $('adv-a').innerHTML = '<span class="mut">Thinking…</span>';
    req('POST', '/api/soc/m365/scoreplan/ask', { question: $('adv-q').value }).then(function (r) {
      $('adv-a').innerHTML = '<div style="white-space:pre-wrap">' + esc(r.answer) + '</div>'
        + ((r.picks || []).length ? '<div class="au-lbl mt-2">Recommended</div>' + r.picks.map(function (p) { var c = findCtl(p.control); return '<div class="small mb-1">' + (p.verified && c ? '<button type="button" class="btn btn-sm" data-ctl="' + esc(p.control) + '">' + esc(c.title || p.control) + '</button>' : '<span class="mono">' + esc(p.control) + '</span> ' + badge('not from the data - check it', 'orange')) + ' <span class="mut">' + esc(p.why) + '</span></div>'; }).join('') : '')
        + ((r.cautions || []).length ? '<div class="au-lbl mt-2">Cautions</div>' + r.cautions.map(function (c) { return '<div class="small">' + esc(c) + '</div>'; }).join('') : '')
        + ((r.proposed || []).length ? '<div class="small mt-2">' + badge('proposed ' + r.proposed.join(', '), 'blue') + ' <span class="mut">a different person approves</span></div>' : '')
        + ((r.injection_signals || []).length ? '<div class="small text-orange mt-1">Some data looked like instructions to the AI - it was treated as data. Check the control texts.</div>' : '');
      if ((r.proposed || []).length) loadPlan();
    }).catch(function (e) { $('adv-a').innerHTML = '<div class="alert alert-warning mb-0">' + esc(e.message) + '</div>'; });
  });
  var h = (location.hash || '').slice(1); if (TABS.some(function (t) { return t[0] === h; })) TAB = h;
  load();
})();
