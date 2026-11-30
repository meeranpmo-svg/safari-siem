// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
/* zyb-siem-connect.js - "Connect to SIEM" for a server or VM from any page (Hyper-V, Servers…), the same flow as Server Availability:
 *   1. find the machine in IT Asset Management (by IP, else by short host name), or add it (type server / vm)
 *   2. POST /api/itam/discovery/connect {asset_id, kind} - IT Asset Management registers the SIEM log source (administrators only;
 *      the asset's site must be one of the SIEM sites)
 *   3. show the install command (the agent token is shown ONCE) and the steps
 * Already connected: the source, its state, and "issue a new token" (the old one stops working). A name that already exists offers
 * "use the existing asset" or "a different machine". Every value is escaped; no inline handlers (delegated clicks, data-zsc).
 *   window.zybSiemConnect.open({ name, ip?, os?, site?, service?, type?: 'server'|'vm', dr_site?, onDone?(source_id) })
 */
(function () {
  'use strict';
  if (window.zybSiemConnect) return;
  var Z = function () { return window.zybDetail; };
  var esc = function (v) { return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); };
  var $ = function (i) { return document.getElementById(i); };
  function call(m, url, b) {
    return new Promise(function (ok, bad) {
      var x = new XMLHttpRequest(); x.open(m, url); x.withCredentials = true; x.timeout = 60000; x.zybQuiet = true; if (b) x.setRequestHeader('Content-Type', 'application/json');
      x.onload = function () { var j = null; try { j = JSON.parse(x.responseText); } catch (e) { j = null; /* not JSON: the status says it */ }
        if (x.status >= 200 && x.status < 300) ok(j); else bad(Object.assign(new Error((j && ((j.errors && j.errors.join('; ')) || j.error)) || 'HTTP ' + x.status), { status: x.status })); };
      x.onerror = x.ontimeout = function () { bad(Object.assign(new Error('not reachable'), { status: 0 })); };
      x.send(b ? JSON.stringify(b) : null);
    });
  }
  function toast(t, e) { var d = document.createElement('div'); d.className = 'toast' + (e ? ' err' : ''); d.setAttribute('role', 'status'); d.textContent = t; d.style.cssText = 'position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:#1d2430;border:1px solid #2e3747;border-radius:10px;padding:10px 16px;z-index:10050;max-width:90vw;color:#e7eaf0'; document.body.appendChild(d); setTimeout(function () { d.remove(); }, 4500); }
  function dt(t) { return t ? new Date(t).toLocaleString([], { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : '–'; }
  var KINDS = [['windows', 'Windows server (SIEM agent)'], ['dc', 'Windows domain controller (SIEM agent, AD events)'], ['linux', 'Linux server (syslog)'], ['vmware-esxi-hosts', 'VMware ESXi host (syslog)'], ['syslog', 'Solaris / AIX / other device (syslog)']];
  function sites() { return ((window.ZYB_ORG && window.ZYB_ORG.sites) || []).map(function (x) { return x.name; }); }
  function guessKind(h) {
    var o = (h.os || '').toLowerCase(), n = (h.name + ' ' + (h.service || '')).toLowerCase();
    if (/esx/.test(o)) return 'vmware-esxi-hosts'; if (/solaris|sunos|\baix\b|hp-ux/.test(o)) return 'syslog';
    if (/linux|ubuntu|red ?hat|rhel|centos|debian|suse|unix/.test(o)) return 'linux';
    return /(^|[^a-z])(dc|adc|ad)\d*([^a-z]|$)|asdc|domain controller|active directory/.test(n) ? 'dc' : 'windows';
  }
  function guessSite(h, a) {
    var S = sites(), as = a && a.site; if (as && S.indexOf(as) >= 0) return as;
    var t = ((h.site || '') + ' ' + (as || '')).toLowerCase();
    if (h.dr_site) { var dr = ((window.ZYB_ORG && window.ZYB_ORG.sites) || []).filter(function (x) { return x.kind === 'dr'; })[0]; if (dr) return dr.name; }
    for (var i = 0; i < S.length; i++) if (t.indexOf(S[i].toLowerCase()) >= 0) return S[i];
    return S[0] || '';
  }
  var sn = function (v) { return String(v || '').trim().toLowerCase().split('.')[0]; };
  var live = function (a) { return ['deleted', 'retired', 'disposed', 'lost'].indexOf(a.status) < 0; };
  function findAsset(h) {
    var nm = h.name === h.ip ? '' : sn(h.name);
    return call('GET', '/api/itam/assets?limit=5000&q=' + encodeURIComponent(nm || h.ip || '')).then(function (j) {
      var L = (j && j.assets || []).filter(live);
      return (h.ip ? L.filter(function (a) { return a.mgmt_ip === h.ip; })[0] : null) || (nm ? L.filter(function (a) { return sn(a.name) === nm; })[0] : null) || null;
    }).catch(function () { return null; });
  }
  var SC = null;
  function open(h) {
    if (!Z()) return;
    h = Object.assign({}, h); SC = null;
    Z().open('Connect to SIEM', h.name, '<p class="muted">Checking IT Asset Management and the SIEM…</p>');
    Promise.all([findAsset(h), call('GET', '/api/itam/discovery/connect').catch(function (e) { return { error: e }; }), call('GET', '/api/soc/onboard/catalog').catch(function () { return null; })]).then(function (r) {
      var a = r[0], cn = r[1], cat = r[2], si = (cat && cat.siem) || {}, D = Z();
      if (cn && cn.error && cn.error.status === 403) { D.open('Connect to SIEM', h.name, '<p class="err">Only IT Asset Management administrators can connect servers to the SIEM.</p>'); return; }
      if (cn && cn.error) { D.open('Connect to SIEM', h.name, '<p class="err">IT Asset Management did not answer (' + esc(cn.error.message) + ') - try again.</p>'); return; }
      var con = ((cn && cn.connections) || []).filter(function (c) { return (a && c.asset_id === a.id) || (h.ip && c.mgmt_ip === h.ip); })[0];
      SC = { h: h, asset: a, con: con };
      var siem = D.kv([['SIEM', esc(((window.ZYB_ORG && window.ZYB_ORG.short) || '') + ' SIEM')], ['Server', esc(si.host || '') + (si.ip ? ' <span class="mono">(' + esc(si.ip) + ')</span>' : '')], ['Agent sends to', 'HTTPS 443 → ' + esc(si.host || si.ip || 'the SIEM server')]]);
      if (con) {
        D.open('Connect to SIEM', h.name, D.sec('Already connected', D.kv([['SIEM log source', '<span class="mono">' + esc(con.source_id) + '</span>'], ['Connector', esc(con.kind)], ['State', esc(con.state || 'waiting') + (con.last_seen ? ' · last log ' + esc(dt(con.last_seen)) : ' · no logs received yet')], ['Connected', esc(dt(con.connected_at)) + ' by ' + esc(con.connected_by || '')]]))
          + '<p>The SIEM log source exists but this machine is not sending yet. Install (or restart) the agent on it. The token was shown once when it was connected; to get the install command again, issue a new token (the old one stops working).</p>'
          + '<p><button type="button" class="pri" data-zsc="rot" data-src="' + esc(con.source_id) + '">Issue a new token and show the install command</button></p><div id="zsc-out"></div>' + D.sec('SIEM', siem));
        return;
      }
      var k = guessKind(Object.assign({}, h, { os: h.os || (a && a.os) || '' })), S = sites(), gs = guessSite(h, a);
      D.open('Connect to SIEM', h.name, D.sec(h.type === 'vm' ? 'Virtual machine' : 'Server', D.kv([['Name', esc(h.name)], ['IP', h.ip ? '<span class="mono">' + esc(h.ip) + '</span>' : '<span class="muted">not reported - fine for the Windows agent (it sends to the SIEM over HTTPS); a syslog connector needs it</span>'], ['OS', esc(h.os || (a && a.os) || 'unknown')], ['Site', esc(h.site || (a && a.site) || '–')], ['IT Asset Management', a ? 'asset ' + esc(a.name || a.id) + (a.site ? ' · site ' + esc(a.site) : '') : 'not registered yet - it will be added as a ' + (h.type === 'vm' ? 'virtual machine' : 'server')]]))
        + D.sec('Will be connected to', siem)
        + '<p><label>SIEM site <select id="zsc-site">' + S.map(function (x) { return '<option' + (x === gs ? ' selected' : '') + '>' + esc(x) + '</option>'; }).join('') + '</select></label></p>'
        + '<p><label>Connector <select id="zsc-kind">' + KINDS.map(function (x) { return '<option value="' + x[0] + '"' + (x[0] === k ? ' selected' : '') + '>' + esc(x[1]) + '</option>'; }).join('') + '</select></label></p>'
        + '<p><button type="button" class="pri" data-zsc="go">Connect to this SIEM</button></p><div id="zsc-out"></div>');
    });
  }
  function showSteps(r) {
    var o = $('zsc-out'); if (!o) return; var st = function (x) { return typeof x === 'string' ? x : (x && x.en) || ''; };
    o.innerHTML = (r.token ? '<p style="color:#e3b341">The token in the command below is shown <b>only once</b>. Copy the install command now.</p>' : '')
      + (r.instructions || []).map(function (i, n) { return '<div style="margin:10px 0"><div style="display:flex;align-items:center;gap:8px"><b>' + esc(i.title || 'Install') + '</b><button type="button" class="sm" data-zsc="copy" data-n="' + n + '">Copy</button></div><pre id="zsc-pre-' + n + '" style="white-space:pre-wrap;word-break:break-all;background:#0b0c10;border:1px solid #2e3440;border-radius:8px;padding:10px;font-size:12px">' + esc(i.body || '') + '</pre></div>'; }).join('')
      + ((r.steps || []).length ? Z().sec('Steps', '<ol>' + r.steps.map(function (x) { return '<li>' + esc(st(x)) + '</li>'; }).join('') + '</ol>') : '')
      + '<p class="muted">Once the agent runs, this machine shows "SIEM connected" within a few minutes.</p>';
  }
  function go(b) {
    if (!SC) return; b.disabled = true; b.textContent = 'Connecting…'; var kind = $('zsc-kind').value, site = $('zsc-site').value, h = SC.h;
    if (kind !== 'windows' && kind !== 'dc' && !h.ip && !(SC.asset && SC.asset.mgmt_ip)) { b.disabled = false; b.textContent = 'Connect to this SIEM'; $('zsc-out').innerHTML = '<p class="err">Connector: a syslog connector needs the machine\'s IP, which is not reported. Choose the Windows agent, or add the IP to the asset in IT Asset Management first.</p>'; return; }
    var ensure = SC.asset ? Promise.resolve(SC.asset) : call('POST', '/api/itam/assets', Object.assign({ type: h.type === 'vm' ? 'vm' : 'server', name: h.name, mgmt_ip: h.ip || undefined, os: h.os || '', site: site, status: 'in_use' }, SC.dupOk ? { allow_duplicate: true } : {})).then(function (r) { return r && (r.asset || r); });
    ensure.then(function (a) {
      if (!a || !a.id) throw new Error('the machine could not be added to IT Asset Management'); SC.asset = a;
      return (a.site === site ? Promise.resolve() : call('POST', '/api/itam/assets/' + encodeURIComponent(a.id), { site: site }).then(function () { a.site = site; }))
        .then(function () { return call('POST', '/api/itam/discovery/connect', { asset_id: a.id, kind: kind }); });
    }).then(function (r) { b.textContent = 'Connected as ' + r.source_id; showSteps(r); toast('Connected to the SIEM as ' + r.source_id); if (typeof h.onDone === 'function') h.onDone(r.source_id); })
      .catch(function (e) {
        b.disabled = false; b.textContent = 'Connect to this SIEM'; var m = e.message || '', dup = /already exists \((as_[A-Za-z0-9]+)\)/.exec(m);
        if (dup && !SC.asset) { $('zsc-out').innerHTML = '<p class="err">' + esc(m) + '</p><p><button type="button" class="pri" data-zsc="use" data-id="' + esc(dup[1]) + '">Use the existing asset ' + esc(dup[1]) + '</button> <button type="button" data-zsc="new">It is a different machine - add it</button></p><p class="muted">The existing record keeps its history; its site is set to the SIEM site chosen above.</p>'; return; }
        $('zsc-out').innerHTML = '<p class="err">' + esc(e.status === 403 ? 'Only IT Asset Management administrators can connect machines to the SIEM.' : m) + '</p>' + (/site/.test(m) ? '<p class="muted">The asset\'s site must be one of the SIEM sites: pick the right SIEM site above and try again.</p>' : '');
      });
  }
  function rotate(b) { b.disabled = true; call('POST', '/api/soc/onboard/sources/' + encodeURIComponent(b.getAttribute('data-src')) + '/rotate-token', {}).then(function (r) { b.textContent = 'New token issued'; showSteps(r); }).catch(function (e) { b.disabled = false; $('zsc-out').innerHTML = '<p class="err">' + esc(e.status === 403 ? 'Only SIEM administrators can issue a new token.' : e.message) + '</p>'; }); }
  function copyPre(b) { var t = $('zsc-pre-' + b.getAttribute('data-n')); if (!t) return; var done = function () { b.textContent = 'Copied'; }; if (navigator.clipboard) navigator.clipboard.writeText(t.textContent).then(done, function () { /* clipboard refused: the text stays selectable */ }); }
  document.addEventListener('click', function (e) {
    var b = e.target.closest && e.target.closest('[data-zsc]'); if (!b) return; var a = b.getAttribute('data-zsc');
    if (a === 'go') go(b); else if (a === 'rot') rotate(b); else if (a === 'copy') copyPre(b);
    else if (a === 'use') { b.disabled = true; call('GET', '/api/itam/assets/' + encodeURIComponent(b.getAttribute('data-id'))).then(function (x) { SC.asset = (x && (x.asset || x)) || null; var g = document.querySelector('[data-zsc="go"]'); if (SC.asset && g) go(g); }).catch(function (er) { b.disabled = false; toast(er.message, 1); }); }
    else if (a === 'new') { SC.dupOk = true; var g2 = document.querySelector('[data-zsc="go"]'); if (g2) go(g2); }
  });
  window.zybSiemConnect = { open: open, guessKind: guessKind };
})();
