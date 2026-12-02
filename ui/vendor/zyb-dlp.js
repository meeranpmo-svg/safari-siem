// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
/* DLP status, shared by the pages that show it (Operations Command first) - READ ONLY. From the DLP Detection & Response
 * overview (GET /api/soc/dlp, engine/dlp/dlp.js): open findings by risk, channel and data type, the channels and what to
 * connect, proposals waiting for a person's approval, the last read.
 *   zybDlp.load()        → Promise<view | null>   (null when not readable: not installed, refused, failed)
 *   zybDlp.summary(view) → null | { connected, read, note, at, tone, state, tile{v,sub,tone}, kpis, channels[], types[], attention[], page }
 * COUNTS ONLY: no person, file, address or matched value is put in the summary - names stay on DLP Detection & Response for
 * operators, where every read that shows them is audited (PDPL). Findings are indicators for a person to review, not proof. */
(function () {
  'use strict';
  // shared: callers at the same moment get one request, and a result is kept 90 s in this page (memory only - nothing is written
  // to the browser's storage); a failed read (null) is not kept, so the next caller asks again. load({ fresh: true }) skips the cache.
  var MEMO = null;
  function load(o) {
    if (MEMO && !(o && o.fresh) && (MEMO.p || Date.now() - MEMO.at < 90000)) return MEMO.p || Promise.resolve(MEMO.v);
    var m = { at: Date.now() };
    m.p = loadRaw().then(function (v) { m.v = v; m.at = Date.now(); m.p = null; if (v == null && MEMO === m) MEMO = null; return v; });
    MEMO = m; return m.p;
  }
  function loadRaw() { return new Promise(function (ok) { var x = new XMLHttpRequest(); x.open('GET', '/api/soc/dlp'); x.withCredentials = true; x.timeout = 45000; x.zybQuiet = true;
    x.onload = function () { var j = null; try { j = JSON.parse(x.responseText); } catch (e) { j = null; /* not readable: no DLP status */ } ok(x.status >= 200 && x.status < 300 ? j : null); };
    x.onerror = x.ontimeout = function () { ok(null); /* the engine did not answer: the page shows no DLP status */ }; x.send(); }); }

  var LIVE = { ok: 1 };
  function summary(v) {
    if (!v || typeof v !== 'object') return null;
    var K = v.kpis || {}, CH = (v.channels || []).filter(function (c) { return c.channel !== 'camera'; });
    var live = CH.filter(function (c) { return LIVE[c.state]; }), failed = CH.filter(function (c) { return c.error || c.state === 'error' || c.state === 'failed'; });
    var read = !!v.at, open = K.open || 0, high = K.high || 0, waiting = typeof K.proposals_waiting === 'number' ? K.proposals_waiting : 0;
    var channels = CH.map(function (c) { return { channel: c.channel, name: c.name || c.channel, state: c.state || 'not read', findings: c.findings || 0, high: c.high || 0, connect: c.connect || '' }; });
    if (!read && !live.length) {
      var first = channels.filter(function (c) { return c.connect; })[0];
      return { connected: false, read: false, at: null, tone: '', state: 'not connected',
        note: 'DLP is installed but has not read any source yet' + (first ? ' - first: ' + first.name + ': ' + first.connect : ' - press Read now on DLP Detection & Response'),
        tile: { v: 'not read yet', sub: 'DLP Detection & Response', tone: '' }, kpis: kp(K, 0, CH.length, waiting), channels: channels, types: [], attention: [], page: 'dlp-center.html' };
    }
    var tone = high ? 'bad' : (open || failed.length || waiting) ? 'warn' : 'ok';
    var att = [];
    // one line for the high-risk findings (by channel), so the approvals waiting and a failed channel still fit a short list
    var hc = channels.filter(function (c) { return c.high; }).sort(function (a, b) { return b.high - a.high; });
    if (high) att.push({ sev: 'high', t: high + ' high-risk DLP finding(s)' + (hc.length ? ' - ' + hc.map(function (c) { return c.name + ' ' + c.high; }).join(', ') : ''),
      todo: 'Review them on DLP Detection & Response (indicators, not proof); containment is a proposal a second person approves' });
    if (waiting) att.push({ sev: 'medium', t: waiting + ' DLP containment proposal(s) waiting for approval', todo: 'A different named person approves or rejects them on DLP Detection & Response' });
    failed.slice(0, 2).forEach(function (c) { att.push({ sev: 'medium', t: 'DLP could not read ' + c.name, todo: c.connect || 'See the channel on DLP Detection & Response' }); });
    var types = (v.types || []).slice(0, 6).map(function (t) { return { type: t.type, name: t.name || t.type, findings: t.findings || 0, items: t.items || 0 }; });
    return { connected: true, read: read, at: v.at || null, note: v.note || '', tone: tone,
      state: high ? high + ' high-risk finding(s)' : open ? open + ' open finding(s)' : 'no open findings',
      tile: { v: String(open), sub: high ? high + ' high risk' : live.length + ' of ' + CH.length + ' channel(s) reading', tone: tone },
      kpis: kp(K, live.length, CH.length, waiting), channels: channels, types: types, attention: att, page: 'dlp-center.html' };
  }
  function kp(K, live, all, waiting) {
    return { open: K.open || 0, high: K.high || 0, medium: K.medium || 0, people: K.people || 0, exposed_files: K.exposed_files || 0, waiting: waiting, channels_live: live, channels: all };
  }
  window.zybDlp = { load: load, summary: summary };
})();
