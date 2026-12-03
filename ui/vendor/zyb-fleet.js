// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
/* zyb-fleet.js - the pieces every "manage it from one place" page shares (FortiGate Administration, H3C Switch Manager, H3C Wireless):
 *   zybFleet.addLink(type)            the onboarding assistant for a new device of that type (Integration Hub)
 *   zybFleet.parse(text, fields)      pasted lines "name, IP, site, role" (comma / tab separated, or spaces when there is no comma)
 *   zybFleet.bulk(el, opts)           the Bulk add form: one device per line, NO credential (each login / key is entered on its own
 *                                     in the assistant); POSTs { devices, site?, role?, confirm_public, type? } to opts.url, shows
 *                                     each added device with its assistant link. The engine checks every line before adding any
 *                                     (net-onboard.js bulk) - the page only parses.
 *   zybFleet.ago(t)                   "12 min ago"
 * Every value that reaches innerHTML is escaped here; no inline handler; nothing is sent anywhere but opts.url. */
(function () {
  'use strict';
  if (window.zybFleet) return;
  var esc = function (s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); };
  function addLink(type) { return 'connections.html?onboard=new&type=' + encodeURIComponent(type) + '#netonboard'; }
  function parse(text, fields) {
    fields = fields || ['name', 'ip', 'site'];
    return String(text || '').split(/\r?\n/).map(function (l) { return l.trim(); }).filter(Boolean).map(function (l) {
      var sep = l.indexOf(',') >= 0 || l.indexOf('\t') >= 0, p = sep ? l.split(/\s*[,\t]\s*/) : l.split(/\s+/), o = {};
      // without a comma the last field takes the rest of the line (a site name with spaces)
      fields.forEach(function (f, i) { var v = i === fields.length - 1 && !sep ? p.slice(i).join(' ') : p[i]; if (v != null && String(v).trim()) o[f] = String(v).trim(); });
      return o;
    });
  }
  function ago(t) { if (!t) return ''; var m = Math.round((Date.now() - (typeof t === 'number' ? t : Date.parse(t))) / 60000); return m < 2 ? 'just now' : m < 90 ? m + ' min ago' : m < 2880 ? Math.round(m / 60) + ' h ago' : Math.round(m / 1440) + ' days ago'; }
  // opts: { url, req(method, url, body) → Promise, fields, what ('FortiGate'), example, roles?: [..], type?, onDone(result), say(err), flash(text) }
  function bulk(el, o) {
    var f = o.fields || ['name', 'ip', 'site'], id = function (k) { return el.id + '-' + k; };
    el.innerHTML = '<div class="form" style="margin:6px 0 10px"><label style="grid-column:1/-1">One ' + esc(o.what) + ' per line: ' + esc(f.join(', ')) + ' (site' + (f.indexOf('role') >= 0 ? ' and role' : '') + ' optional) - no logins, keys or passwords'
      + '<textarea id="' + id('t') + '" placeholder="' + esc(o.example || '') + '"></textarea></label>'
      + '<label>Site for lines without one<input id="' + id('s') + '" maxlength="60"></label>'
      + (o.roles ? '<label>Role for lines without one<select id="' + id('r') + '"><option value="">the usual one</option>' + o.roles.map(function (r) { return '<option>' + esc(r) + '</option>'; }).join('') + '</select></label>' : '')
      + '<label><span><input type="checkbox" id="' + id('p') + '"> a management IP outside the private ranges is intended</span></label>'
      + '<button type="button" class="pri" id="' + id('go') + '">Add and start the assistant</button></div><div id="' + id('res') + '"></div>';
    var go = document.getElementById(id('go'));
    go.addEventListener('click', function () {
      var devs = parse(document.getElementById(id('t')).value, f);
      if (!devs.length) { o.say(new Error('Bulk add: one ' + o.what + ' per line - ' + f.join(', '))); return; }
      var b = { devices: devs, confirm_public: document.getElementById(id('p')).checked }, s = document.getElementById(id('s')).value.trim(), r = o.roles ? document.getElementById(id('r')).value : '';
      if (s) b.site = s; if (r) b.role = r; if (o.type) b.type = o.type; go.disabled = true;
      o.req('POST', o.url, b).then(function (x) {
        document.getElementById(id('t')).value = '';
        document.getElementById(id('res')).innerHTML = '<p class="sm">' + esc(x.note || '') + '</p><ul class="sm bulkres">' + (x.added || []).map(function (d) { return '<li><b>' + esc(d.name) + '</b> ' + esc(d.ip) + (d.site ? ' · ' + esc(d.site) : '') + (d.role ? ' · ' + esc(d.role) : '')
          + ' - <a href="' + esc(/^connections\.html\?onboard=[a-z0-9-]+&step=[a-z]+#netonboard$/.test(d.link) ? d.link : 'connections.html') + '">continue in the assistant →</a></li>'; }).join('') + '</ul>';
        o.flash((x.added || []).length + ' ' + o.what + '(s) added - continue each in the assistant (its login is entered there).'); go.disabled = false; if (o.onDone) o.onDone(x);
      }, function (e) { go.disabled = false; o.say(e); });
    });
  }
  window.zybFleet = { addLink: addLink, parse: parse, bulk: bulk, ago: ago, esc: esc };
})();
