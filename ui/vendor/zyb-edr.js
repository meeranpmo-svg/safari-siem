// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
/* zyb-edr.js - the CrowdStrike Falcon sensor of each machine a page lists (Hyper-V, Server Availability, end-user devices…), from the
 * platform's last Falcon reading (POST /api/itam/falcon/presence - nothing is fetched from Falcon by the page).
 *   A page marks a cell:  <td data-edr-n="<host name>" data-edr-ip="<ip>"></td>   and calls  zybEdr.scan()  after drawing.
 *   scan() asks once for every marked machine (cached 60 s; a redraw repaints from the cache) and fills each cell:
 *     ● Falcon (protected) · Contained · Reduced functionality · Falcon stale · Falcon outdated · No Falcon sensor ·
 *     Falcon not connected · Falcon ? (not read yet / not reachable - never shown as "no sensor")
 *   Clicking a cell opens CrowdStrike Falcon EDR. Values are escaped; no inline handlers.
 */
(function () {
  'use strict';
  if (window.zybEdr) return;
  var esc = function (v) { return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); };
  var CACHE = {}, AT = 0, BUSY = null, TTL = 60000;
  var key = function (n, ip) { return String(n || '').toLowerCase().split('.')[0] + '|' + String(ip || ''); };
  var LOOK = {
    protected: ['#2fd47a', 'rgba(47,212,122,.14)', '● Falcon'], contained: ['#ff5c6c', 'rgba(255,92,108,.16)', '● Contained'],
    rfm: ['#ffb020', 'rgba(255,176,32,.16)', '● Reduced functionality'], stale: ['#ffb020', 'rgba(255,176,32,.16)', '● Falcon stale'],
    outdated: ['#ffb020', 'rgba(255,176,32,.16)', '● Falcon outdated'], none: ['#ff5c6c', 'rgba(255,92,108,.16)', '● No Falcon sensor'],
    'not-connected': ['#8b93a4', 'rgba(140,150,170,.14)', 'Falcon not connected'], unknown: ['#8b93a4', 'rgba(140,150,170,.14)', 'Falcon ?']
  };
  function html(x) {
    if (!x) return '<span style="color:#8b93a4;font-size:12px">checking…</span>';
    var L = LOOK[x.state] || LOOK.unknown;
    return '<a href="crowdstrike.html" class="zedr" data-edr-state="' + esc(x.state) + '" title="' + esc((x.why || '') + (x.prevention ? ' · prevention policy ' + x.prevention : '')) + '" style="display:inline-block;white-space:nowrap;text-decoration:none;font-size:11.5px;font-weight:700;padding:2px 9px;border-radius:999px;color:' + L[0] + ';background:' + L[1] + ';border:1px solid ' + L[0] + '55">' + esc(L[2]) + '</a>';
  }
  function cells() { return [].slice.call(document.querySelectorAll('[data-edr-n],[data-edr-ip]')); }
  function paint() { cells().forEach(function (el) { el.innerHTML = html(CACHE[key(el.getAttribute('data-edr-n'), el.getAttribute('data-edr-ip'))]); }); }
  function scan() {
    var E = cells(); if (!E.length) return Promise.resolve();
    var want = {}, list = [];
    E.forEach(function (el) { var n = el.getAttribute('data-edr-n') || '', ip = el.getAttribute('data-edr-ip') || '', k = key(n, ip); if ((n || ip) && !want[k] && (Date.now() - AT > TTL || !CACHE[k])) { want[k] = 1; list.push({ k: k, m: ip ? { name: n || ip, ip: ip } : { name: n } }); } });
    paint(); if (!list.length) return Promise.resolve();
    if (BUSY) return BUSY.then(scan);
    list = list.slice(0, 1000);
    BUSY = new Promise(function (done) {
      var x = new XMLHttpRequest(); x.open('POST', '/api/itam/falcon/presence'); x.withCredentials = true; x.timeout = 30000; x.zybQuiet = true; x.setRequestHeader('Content-Type', 'application/json');
      var fail = function (why) { list.forEach(function (o) { CACHE[o.k] = { state: 'unknown', why: why }; }); };
      x.onload = function () { var j = null; try { j = JSON.parse(x.responseText); } catch (e) { j = null; /* the status says it */ }
        if (x.status === 200 && j && j.machines) { AT = Date.now(); j.machines.forEach(function (r, i) { if (list[i]) CACHE[list[i].k] = r; }); }
        else fail(x.status === 404 ? 'this platform does not have the Falcon check yet - run the update' : 'the Falcon check answered ' + x.status); };
      x.onerror = x.ontimeout = function () { fail('IT Asset Management is not reachable from this page'); };
      x.onloadend = function () { BUSY = null; paint(); done(); };
      x.send(JSON.stringify({ machines: list.map(function (o) { return o.m; }) }));
    });
    return BUSY;
  }
  window.zybEdr = { scan: scan, html: html, _cache: CACHE };
})();
